"""Logowanie przez zewnętrznego dostawcę tożsamości (OIDC) – Keycloak, Authentik itp.

Dostawcę zastępuje tests/fake_idp.py: prawdziwy serwer HTTP, który podpisuje id_token kluczem RSA,
więc aplikacja (Authlib) przechodzi pełną weryfikację: podpis z JWKS, iss, aud, exp, nonce, PKCE.
"""
import json
import logging
import time
from urllib.parse import urlsplit

import httpx
import pytest
from fastapi.testclient import TestClient
from joserfc.jwk import RSAKey

import main
import oidc
import security
import services
from conftest import TEST_PASSWORD, as_user
from fake_idp import CLIENT_ID
from database import SessionLocal
from models import User, UserIdentity

pytestmark = pytest.mark.security


def start_sso(client) -> str:
    """Kliknięcie „Zaloguj przez Keycloak” i logowanie u dostawcy; zwraca adres powrotu do aplikacji."""
    start = client.get("/auth/sso/login", follow_redirects=False)
    assert start.status_code == 302, start.text
    at_idp = httpx.get(start.headers["location"], follow_redirects=False)  # prawdziwe żądanie do dostawcy
    assert at_idp.status_code in (302, 307), at_idp.text
    callback = urlsplit(at_idp.headers["location"])
    return f"{callback.path}?{callback.query}"


def sso_login(client):
    return client.get(start_sso(client), follow_redirects=False)


def assert_failed(res) -> None:
    assert res.status_code == 303 and res.headers["location"] == "/?sso=error"
    assert "session=" not in res.headers.get("set-cookie", "")


def audit_events(caplog) -> list[dict]:
    return [json.loads(r.getMessage()) for r in caplog.records if r.name == "corporatechat.audit"]


# --- Konfiguracja ----------------------------------------------------------------------------------

def test_login_options_are_published(client):
    assert client.get("/auth/config").json() == {
        "local_login": True,
        "sso": {"name": "Keycloak", "login_url": "/auth/sso/login"},
        "password_rules": services.PASSWORD_RULES,
    }


def test_oidc_settings_are_validated():
    base = {"OIDC_ISSUER": "https://keycloak.firma.pl/realms/firma", "OIDC_CLIENT_ID": "chat"}
    assert oidc.settings_from_env({}) is None  # SSO wyłączone
    settings = oidc.settings_from_env(base)
    assert settings.metadata_url == "https://keycloak.firma.pl/realms/firma/.well-known/openid-configuration"
    authentik = oidc.settings_from_env({**base, "OIDC_ISSUER": "https://authentik.firma.pl/application/o/chat/"})
    assert authentik.metadata_url == "https://authentik.firma.pl/application/o/chat/.well-known/openid-configuration"

    for broken in (
        {**base, "OIDC_ISSUER": "http://keycloak.firma.pl/realms/firma"},  # bez TLS
        {**base, "OIDC_CLIENT_ID": ""},
        {**base, "OIDC_SCOPES": "profile email"},                          # bez openid nie ma id_token
        {**base, "OIDC_REDIRECT_URI": "http://chat.firma.pl/auth/sso/callback"},
    ):
        with pytest.raises(RuntimeError):
            oidc.settings_from_env(broken)
    with pytest.raises(RuntimeError):
        security.load_secret_key({"SECRET_KEY": "za-krotki"})


# --- Udane logowanie -------------------------------------------------------------------------------

def test_sso_login_creates_account_and_session(client, idp):
    res = sso_login(client)
    assert res.status_code == 303 and res.headers["location"] == "/"
    assert client.get("/auth/me").json()["username"] == "jan.kowalski"
    with SessionLocal() as db:
        identity = db.query(UserIdentity).one()
        assert (identity.issuer, identity.subject) == (idp.issuer, "id-jan-123")
        assert identity.user.password_hash is None  # konto SSO bez hasła


def test_sso_session_cookie_is_protected(client, idp):
    cookie = sso_login(client).headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie


def test_sso_flow_cookie_is_signed_short_lived_and_lax(client, idp):
    cookie = client.get("/auth/sso/login", follow_redirects=False).headers["set-cookie"].lower()
    assert cookie.startswith("sso_flow=") and "httponly" in cookie and "max-age=600" in cookie
    assert "samesite=lax" in cookie  # powrót od dostawcy to nawigacja z innej witryny


def test_sso_login_again_uses_same_account(client, idp):
    sso_login(client)
    idp.user["preferred_username"] = "jan.nowe-nazwisko"  # zmiana nazwy u dostawcy
    client.cookies.clear()
    sso_login(client)
    assert client.get("/auth/me").json()["username"] == "jan.kowalski"  # konto rozpoznane po `sub`
    with SessionLocal() as db:
        assert db.query(User).filter(User.password_hash.is_(None), User.username != "system").count() == 1


def test_sso_user_can_chat(client, idp):
    sso_login(client)
    client.post("/rooms/general/join")
    assert client.post("/rooms/general/messages", json={"text": "cześć z SSO"}).json()["user"] == "jan.kowalski"


@pytest.mark.parametrize(
    ("claim", "expected"),
    [("jan.kowalski@firma.pl", "jan.kowalski"), ("Jan Kowalski", "JanKowalski"), ("system", "sso-user"), ("", "sso-user")],
)
def test_sso_username_is_derived_safely(client, idp, claim, expected):
    idp.user["preferred_username"] = claim
    sso_login(client)
    assert client.get("/auth/me").json()["username"] == expected


# --- Bezpieczeństwo --------------------------------------------------------------------------------

def test_sso_does_not_take_over_local_account(client, idp):
    """Osoba, która u dostawcy nazywa się jak istniejące konto lokalne, dostaje osobne konto."""
    as_user("jan.kowalski")
    sso_login(client)
    assert client.get("/auth/me").json()["username"] == "jan.kowalski-2"
    local = client.post("/auth/login", json={"username": "jan.kowalski", "password": TEST_PASSWORD})
    assert local.status_code == 200  # konto lokalne nietknięte


def test_sso_account_cannot_log_in_with_password(client, idp):
    sso_login(client)
    client.cookies.clear()
    res = client.post("/auth/login", json={"username": "jan.kowalski", "password": TEST_PASSWORD})
    assert res.status_code == 401


@pytest.mark.parametrize(
    ("tamper", "reason"),
    [
        ({"sign_with": RSAKey.generate_key(2048, parameters={"kid": "klucz-idp"})}, "bad_signature"),  # podrobiony podpis
        ({"claims": {"aud": ["inna-aplikacja"], "azp": CLIENT_ID}}, "'aud'"),  # token dla innej aplikacji
        ({"claims": {"aud": "inna-aplikacja"}}, "'aud'"),
        ({"claims": {"iss": "https://obcy-dostawca.example"}}, "'iss'"),
        ({"claims": {"nonce": "podmieniony"}}, "'nonce'"),        # powtórzenie starego tokenu
        ({"claims": {"exp": int(time.time()) - 3600}}, "expired_token"),
        ({"deny": True}, "access_denied"),                       # odmowa lub brak dostępu do aplikacji
    ],
    ids=["forged-signature", "wrong-audience", "wrong-audience-no-azp", "wrong-issuer", "wrong-nonce", "expired",
         "denied"],
)
def test_sso_invalid_token_is_rejected(client, idp, caplog, tamper, reason):
    caplog.set_level(logging.INFO)
    idp.tamper = tamper
    assert_failed(sso_login(client))
    assert client.get("/auth/me").status_code == 401
    events = audit_events(caplog)
    assert [e["event"] for e in events] == ["sso_failed"]
    assert reason in events[0]["reason"]  # odrzucony z właściwego powodu, a nie np. przez błąd dostawcy


def test_sso_callback_from_another_browser_is_rejected(client, idp):
    """Login CSRF: atakujący nie może „dokończyć” swojego logowania w przeglądarce ofiary."""
    callback = start_sso(client)  # logowanie atakującego
    with TestClient(main.app) as victim:  # przeglądarka ofiary – bez ciasteczka sso_flow
        assert_failed(victim.get(callback, follow_redirects=False))


def test_sso_callback_cannot_be_replayed(client, idp):
    callback = start_sso(client)
    assert client.get(callback, follow_redirects=False).headers["location"] == "/"
    client.cookies.delete("session")
    assert_failed(client.get(callback, follow_redirects=False))


def test_sso_provider_unreachable(client, idp, monkeypatch):
    async def unreachable(*args, **kwargs):
        raise httpx.ConnectError("dostawca niedostępny")

    monkeypatch.setattr(main.sso.client, "load_server_metadata", unreachable)
    res = client.get("/auth/sso/login", follow_redirects=False)
    assert res.status_code == 303 and res.headers["location"] == "/?sso=error"


def test_local_login_can_be_disabled(client, monkeypatch):
    monkeypatch.setattr(main.login_settings, "env_value", "0")  # jak LOCAL_LOGIN=0
    assert client.get("/auth/config").json()["local_login"] is False
    assert client.post("/users", json={"username": "ala", "password": TEST_PASSWORD}).status_code == 403
    assert client.post("/auth/login", json={"username": "ala", "password": TEST_PASSWORD}).status_code == 403


# --- Prawdziwa przeglądarka ------------------------------------------------------------------------

@pytest.mark.browser
def test_sso_login_in_browser(live_server, open_page, idp):
    """Pełny przepływ w Chromium: aplikacja (127.0.0.1) i dostawca (localhost) to różne witryny,
    jak czat i firmowy Keycloak – sprawdza m.in., czy ciasteczka SameSite przetrwają przekierowania."""
    page = open_page(live_server, "czat")
    page.wait_for_selector("#ssoBtn:not(.hidden)")
    assert page.text_content("#ssoBtn") == "Zaloguj przez Keycloak"
    page.click("#ssoBtn")
    page.wait_for_selector("#app:not(.hidden)")
    assert page.text_content("#me") == "jan.kowalski"
    assert page.url == live_server + "/"

    page.locator("#rooms li", has_text="#general").first.click()
    page.wait_for_function("() => !document.getElementById('text').disabled")  # WebSocket z ciasteczkiem sesji
    page.fill("#text", "wiadomość po SSO")
    page.press("#text", "Enter")
    page.wait_for_function("() => document.body.innerText.includes('wiadomość po SSO')")


@pytest.mark.browser
def test_sso_error_is_shown_in_browser(live_server, open_page, idp):
    idp.tamper = {"claims": {"aud": "inna-aplikacja"}}
    page = open_page(live_server, "czat")
    page.wait_for_selector("#ssoBtn:not(.hidden)")
    page.click("#ssoBtn")
    page.wait_for_selector("#auth:not(.hidden)")
    page.wait_for_function("() => document.getElementById('authError').textContent.includes('SSO')")
    assert page.url == live_server + "/"  # kod błędu usunięty z adresu
