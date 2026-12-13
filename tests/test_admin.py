"""Panel administratora: klucz instalacyjny, konto i sesja administratora, zalogowani użytkownicy, konfiguracja SSO."""
import ipaddress
import json
import logging
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from starlette.websockets import WebSocketDisconnect

import main
import oidc
import services
from conftest import TEST_PASSWORD, as_user, forged_identity, session_cookie
from database import SessionLocal, users_engine
from fake_idp import CLIENT_ID, CLIENT_SECRET
from models import Admin, AdminSession, AdminSetupKey, User
from security import SecretBox, hash_password, hash_token
from test_sso import sso_login

pytestmark = pytest.mark.security

ROOT = Path(__file__).resolve().parents[1]
ADMIN_PASSWORD = "Haslo-Administratora-2026"
KEY_RE = re.compile(r"^\s{4,}(\S{40,})\s*$", re.M)  # klucz w ramce wypisywanej na konsolę


def new_setup_key() -> str:
    with SessionLocal() as db:
        return services.issue_admin_setup_key(db)


def setup_admin(client, username="szef", key=None, password=ADMIN_PASSWORD):
    return client.post("/admin/api/setup", json={"username": username, "password": password,
                                                 "setup_key": key or new_setup_key()})


def admin_headers(username="szef") -> dict:
    """Sesja panelu dla administratora utworzonego bezpośrednio w bazie."""
    with SessionLocal() as db:
        user = services._find_user(db, username)
        if user is None:
            user = User(username=username, password_hash=hash_password(ADMIN_PASSWORD))
            db.add_all([user, Admin(user=user)])
            db.commit()
        token = services.create_admin_session(db, user.id)
    return {"Cookie": f"{main.ADMIN_COOKIE}={token}"}


def audit_records(caplog) -> list[dict]:
    return [json.loads(r.getMessage()) for r in caplog.records if r.name == "corporatechat.audit"]


@pytest.fixture
def panel_sso(monkeypatch):
    """Dostawca SSO zarządzany z panelu (bez zmiennych OIDC_*, które ustawia conftest)."""
    saved = (main.sso.env_settings, main.sso.settings, main.sso.client, main.sso.source)
    main.sso.env_settings = None
    main.sso.use_panel_settings(None)
    yield main.sso
    main.sso.env_settings, main.sso.settings, main.sso.client, main.sso.source = saved


def idp_form(idp, **changes) -> dict:
    return {"enabled": True, "provider_name": "Firmowy Keycloak", "issuer": idp.issuer, "client_id": CLIENT_ID,
            "client_secret": CLIENT_SECRET, **changes}


# --- Klucz instalacyjny przy pierwszym uruchomieniu ------------------------------------------------

def test_setup_key_is_shown_at_first_start(capfd, caplog, client):
    """Fixture `client` uruchamia aplikację na pustej bazie – klucz trafia na konsolę."""
    caplog.set_level(logging.INFO)
    output = capfd.readouterr().err
    assert "Klucz instalacyjny administratora" in output
    key = KEY_RE.search(output).group(1)
    assert client.get("/admin/api/status").json() == {"setup_required": True, "password_rules": services.PASSWORD_RULES}
    assert setup_admin(client, key=key).status_code == 201
    assert client.get("/admin/api/status").json()["setup_required"] is False
    assert key not in " ".join(r.getMessage() for r in caplog.records)  # klucz nie trafia do logów (SIEM)
    with users_engine.connect() as conn:
        stored = conn.execute(text("SELECT key_hash FROM admin_setup_keys")).scalars().all()
    assert key not in stored


def test_restart_keeps_earlier_startup_key_valid(capfd, client):
    """Drugie uruchomienie (przeładowanie, proces kończący się błędem zajętego portu) nie unieważnia klucza,
    który administrator przepisuje z konsoli działającego serwera. Po założeniu konta klucze z konsoli wygasają."""
    first = KEY_RE.search(capfd.readouterr().err).group(1)
    with TestClient(main.app):  # ponowne uruchomienie aplikacji
        pass
    second = KEY_RE.search(capfd.readouterr().err).group(1)
    assert first != second
    assert setup_admin(client, key=first).status_code == 201
    assert setup_admin(client, username="drugi", key=second).status_code == 403


def test_setup_key_copied_with_whitespace_is_accepted(capfd, client):
    key = KEY_RE.search(capfd.readouterr().err).group(1)
    assert re.fullmatch(r"[0-9a-f]{48}", key)  # bez myślników: dwuklik w terminalu zaznacza cały klucz
    assert setup_admin(client, key=f"  {key[:20]}\n{key[20:]} ").status_code == 201


def test_panel_keys_survive_first_admin_creation(capfd, client):
    """Klucz wygenerowany w panelu dla kolejnego administratora działa, mimo że klucze z konsoli wygasły."""
    startup_key = KEY_RE.search(capfd.readouterr().err).group(1)
    assert setup_admin(client, key=startup_key).status_code == 201
    with SessionLocal() as db:
        admin_id = db.query(User).filter_by(username="szef").one().id
        panel_key = services.issue_admin_setup_key(db, created_by=admin_id)
    assert setup_admin(client, username="drugi", key=panel_key).status_code == 201


def test_no_setup_key_once_admin_exists(capfd, client):
    capfd.readouterr()
    assert setup_admin(client).status_code == 201
    with TestClient(main.app):
        pass
    assert "Klucz instalacyjny" not in capfd.readouterr().err
    with SessionLocal() as db:
        assert services.issue_startup_setup_key(db) is None


def test_admin_key_command_prints_working_key(client):
    """`python main.py admin-key` – awaryjny klucz z konsoli serwera."""
    # UTF-8 po obu stronach: na Windows konsola procesu potomnego domyślnie używa cp1250 (znaki „–”, „ł”).
    env = {**os.environ, "PYTHONPATH": str(ROOT), "PYTHONIOENCODING": "utf-8"}
    result = subprocess.run([sys.executable, "main.py", "admin-key"], cwd=ROOT, env=env, capture_output=True,
                            text=True, encoding="utf-8", timeout=60)
    assert result.returncode == 0, result.stderr
    key = KEY_RE.search(result.stderr).group(1)
    assert setup_admin(client, key=key).status_code == 201


# --- Zakładanie konta administratora ---------------------------------------------------------------

@pytest.mark.parametrize("key", ["", "zgadniety-klucz", "x" * 43])
def test_setup_requires_valid_key(client, key):
    new_setup_key()  # ważny klucz istnieje, ale nie ten
    res = client.post("/admin/api/setup", json={"username": "intruz", "password": ADMIN_PASSWORD, "setup_key": key})
    assert res.status_code == 403
    with SessionLocal() as db:
        assert not services.admin_exists(db)


def test_setup_key_is_single_use(client):
    key = new_setup_key()
    assert setup_admin(client, "szef", key).status_code == 201
    assert setup_admin(client, "drugi", key).status_code == 403


def test_setup_key_expires(client):
    key = new_setup_key()
    with SessionLocal() as db:
        for row in db.query(AdminSetupKey):
            row.expires_at = services.utcnow() - services.SETUP_KEY_TTL
        db.commit()
    assert setup_admin(client, key=key).status_code == 403


def test_invalid_account_data_does_not_burn_key(client):
    key = new_setup_key()
    assert setup_admin(client, "zła spacja", key).status_code == 422
    assert setup_admin(client, "szef", key, password="krotkie").status_code == 422
    assert setup_admin(client, "szef", key).status_code == 201


def test_setup_attempts_are_throttled(client):
    codes = [client.post("/admin/api/setup", json={"username": "x", "password": ADMIN_PASSWORD,
                                                   "setup_key": f"zgaduje-{i}"}).status_code
             for i in range(main.admin_setup_limiter.limit + 1)]
    assert codes[-1] == 429


def test_admin_session_cookie_is_protected(client):
    cookie = setup_admin(client).headers["set-cookie"].lower()
    assert cookie.startswith(f"{main.ADMIN_COOKIE}=")
    assert "path=/admin" in cookie and "httponly" in cookie and "samesite=strict" in cookie
    assert "max-age" not in cookie and "expires" not in cookie  # znika po zamknięciu przeglądarki


# --- Dostęp do panelu ------------------------------------------------------------------------------

ADMIN_ENDPOINTS = [("GET", "/admin/api/me"), ("GET", "/admin/api/users"), ("GET", "/admin/api/admins"),
                   ("GET", "/admin/api/sso"), ("POST", "/admin/api/setup-keys"),
                   ("DELETE", "/admin/api/users/ala/sessions"), ("PUT", "/admin/api/login-settings")]


@pytest.mark.parametrize(("method", "path"), ADMIN_ENDPOINTS, ids=[p for _, p in ADMIN_ENDPOINTS])
def test_admin_api_requires_admin_session(client, method, path):
    as_user("ala")
    setup_admin(client)
    client.cookies.clear()
    body = {"local_login": True} if method == "PUT" else None
    attempts = {
        "brak sesji": {},
        "sesja czatu zwykłego użytkownika": as_user("ala"),
        "sesja czatu administratora (bez ponownego hasła)": as_user("szef"),
        "podrobiony nick": forged_identity("szef"),
        "zmyślony token": {"Cookie": f"{main.ADMIN_COOKIE}=zgadniety"},
    }
    for name, headers in attempts.items():
        assert client.request(method, path, json=body, headers=headers).status_code == 401, name


def test_admin_login_requires_admin_role(client, caplog):
    caplog.set_level(logging.INFO)
    as_user("ala")
    setup_admin(client)
    client.cookies.clear()
    wrong_password = client.post("/admin/api/login", json={"username": "szef", "password": "Zle-Haslo-123"})
    not_admin = client.post("/admin/api/login", json={"username": "ala", "password": TEST_PASSWORD})
    assert wrong_password.status_code == not_admin.status_code == 401
    assert wrong_password.json() == not_admin.json()  # nie zdradza, kto jest administratorem
    ok = client.post("/admin/api/login", json={"username": "szef", "password": ADMIN_PASSWORD})
    assert ok.status_code == 200 and client.get("/admin/api/me").json()["username"] == "szef"
    assert [e["event"] for e in audit_records(caplog)].count("admin_login_failed") == 2


def test_admin_login_is_throttled(client):
    setup_admin(client)
    codes = {client.post("/admin/api/login", json={"username": "szef", "password": f"Zgaduje-{i}-xxxx"}).status_code
             for i in range(main.admin_login_limiter.limit + 2)}
    assert codes == {401, 429}


def test_admin_session_expires_after_inactivity(client):
    headers = admin_headers()
    assert client.get("/admin/api/me", headers=headers).status_code == 200
    with SessionLocal() as db:
        for session in db.query(AdminSession):
            session.expires_at = services.utcnow()
        db.commit()
    assert client.get("/admin/api/me", headers=headers).status_code == 401


def test_admin_session_has_absolute_limit(client):
    headers = admin_headers()
    with SessionLocal() as db:
        for session in db.query(AdminSession):
            session.created_at = services.utcnow() - services.ADMIN_SESSION_MAX
        db.commit()
    client.get("/admin/api/me", headers=headers)  # przedłużenie nie wychodzi poza limit
    assert client.get("/admin/api/me", headers=headers).status_code == 401


def test_admin_logout_and_lost_role_end_access(client):
    headers = admin_headers()
    assert client.post("/admin/api/logout", headers=headers).status_code == 204
    assert client.get("/admin/api/me", headers=headers).status_code == 401

    headers = admin_headers()
    with SessionLocal() as db:
        db.query(Admin).delete()
        db.commit()
    assert client.get("/admin/api/me", headers=headers).status_code == 401


def test_admin_changes_require_same_origin(client):
    res = client.put("/admin/api/login-settings", json={"local_login": True},
                     headers={**admin_headers(), "Origin": "https://evil.example"})
    assert res.status_code == 403


def test_admin_panel_can_be_limited_to_networks(client, monkeypatch):
    monkeypatch.setattr(main, "ADMIN_ALLOWED_NETWORKS", [ipaddress.ip_network("10.0.0.0/8")])
    for path in ("/admin", "/admin/api/status"):
        assert client.get(path).status_code == 404  # spoza sieci panel „nie istnieje”
    with TestClient(main.app, client=("10.1.2.3", 50000)) as inside:
        assert inside.get("/admin").status_code == 200
        assert inside.get("/admin/api/status").status_code == 200


def test_admin_page_is_served_with_security_headers(client):
    res = client.get("/admin")
    assert res.status_code == 200 and "Panel administratora" in res.text
    assert res.headers["cache-control"] == "no-store"
    assert "frame-ancestors 'none'" in res.headers["content-security-policy"]


# --- Zalogowani użytkownicy ------------------------------------------------------------------------

def test_logged_in_users_are_listed(client):
    as_user("ala")
    ola = as_user("ola")
    as_user("ola")  # druga sesja (np. drugie urządzenie)
    with SessionLocal() as db:
        expired = User(username="dawniej", password_hash=None)
        db.add(expired)
        db.commit()
        services.create_session(db, expired.id)
    with users_engine.begin() as conn:
        conn.execute(text("UPDATE sessions SET expires_at = '2000-01-01 00:00:00' WHERE user_id = "
                          "(SELECT id FROM users WHERE username = 'dawniej')"))

    with client.websocket_connect("/ws/general", headers=ola) as ws:
        ws.receive_json()
        users = {u["username"]: u for u in client.get("/admin/api/users", headers=admin_headers()).json()}
    assert set(users) == {"ala", "ola"}  # wygasła sesja się nie liczy
    assert users["ola"]["sessions"] == 2 and users["ola"]["online_rooms"] == ["general"]
    assert users["ala"]["online_rooms"] == [] and users["ala"]["method"] == "hasło"


def test_sso_users_are_marked(client, idp):
    sso_login(client)
    users = client.get("/admin/api/users", headers=admin_headers()).json()
    assert [(u["username"], u["method"]) for u in users] == [("jan.kowalski", "sso")]


def test_admin_can_log_user_out_everywhere(client, caplog):
    caplog.set_level(logging.INFO)
    ala = as_user("ala")
    with client.websocket_connect("/ws/general", headers=ala) as ws:
        ws.receive_json()
        assert client.delete("/admin/api/users/ala/sessions", headers=admin_headers()).status_code == 204
        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_json()
    assert exc.value.code == 4401
    assert client.get("/rooms", headers=ala).status_code == 401
    event = next(e for e in audit_records(caplog) if e["event"] == "admin_revoked_sessions")
    assert (event["user"], event["target"], event["sessions"]) == ("szef", "ala", 1)


def test_new_admin_with_key_generated_in_panel(client, caplog):
    caplog.set_level(logging.INFO)
    res = client.post("/admin/api/setup-keys", headers=admin_headers())
    assert res.status_code == 201
    key = res.json()["setup_key"]
    assert key not in " ".join(r.getMessage() for r in caplog.records)
    client.cookies.clear()
    assert setup_admin(client, "drugi", key).status_code == 201
    admins = [a["username"] for a in client.get("/admin/api/admins").json()]
    assert admins == ["szef", "drugi"]


# --- Spięcie z dostawcą tożsamości -----------------------------------------------------------------

def test_env_sso_is_read_only_in_panel(client):
    headers = admin_headers()
    view = client.get("/admin/api/sso", headers=headers).json()
    assert view["source"] == "env" and view["managed_by_env"] and view["client_secret_set"]
    assert CLIENT_SECRET not in json.dumps(view)  # sekret nigdy nie wraca do przeglądarki
    assert view["callback_url"] == "http://testserver/auth/sso/callback"
    res = client.put("/admin/api/sso", json={"enabled": False}, headers=headers)
    assert res.status_code == 409


def test_panel_connects_identity_provider(client, idp, panel_sso, caplog):
    caplog.set_level(logging.INFO)
    headers = admin_headers()
    assert client.get("/auth/config").json()["sso"] is None

    test = client.post("/admin/api/sso/test", json=idp_form(idp), headers=headers)
    assert test.status_code == 200 and test.json()["issuer"] == idp.issuer

    saved = client.put("/admin/api/sso", json=idp_form(idp), headers=headers)
    assert saved.status_code == 200 and saved.json()["source"] == "panel"
    assert client.get("/auth/config").json()["sso"]["name"] == "Firmowy Keycloak"  # działa bez restartu

    sso_login(client)  # pełne logowanie przez dostawcę skonfigurowanego w panelu
    assert client.get("/auth/me").json()["username"] == "jan.kowalski"
    event = next(e for e in audit_records(caplog) if e["event"] == "sso_configured")
    assert event["issuer"] == idp.issuer and event["client_secret_set"] is True
    assert CLIENT_SECRET not in " ".join(r.getMessage() for r in caplog.records)


def test_panel_sso_secret_is_encrypted_and_kept(client, idp, panel_sso):
    headers = admin_headers()
    client.put("/admin/api/sso", json=idp_form(idp), headers=headers)
    with users_engine.connect() as conn:
        stored = conn.execute(text("SELECT value FROM app_settings WHERE key = 'sso'")).scalar_one()
    assert CLIENT_SECRET not in stored and json.loads(stored)["client_secret"]

    client.put("/admin/api/sso", json=idp_form(idp, client_secret="", provider_name="Inna nazwa"), headers=headers)
    assert main.sso.settings.client_secret == CLIENT_SECRET  # puste pole = sekret bez zmian
    client.put("/admin/api/sso", json=idp_form(idp, client_secret="", clear_secret=True), headers=headers)
    assert main.sso.settings.client_secret is None


def test_panel_sso_survives_restart_and_detects_changed_key(client, idp, panel_sso):
    client.put("/admin/api/sso", json=idp_form(idp), headers=admin_headers())
    main.sso.use_panel_settings(None)
    with TestClient(main.app):  # restart: konfiguracja wczytana z bazy
        assert main.sso.enabled and main.sso.settings.client_secret == CLIENT_SECRET
    with SessionLocal() as db:
        restored = services.load_panel_sso(db, SecretBox("inny-klucz-aplikacji-" * 3, "oidc-client-secret"))
    assert restored.secret_lost and restored.settings.client_secret is None


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"issuer": "http://keycloak.firma.pl/realms/firma"}, "https://"),
        ({"issuer": ""}, "issuer"),
        ({"client_id": ""}, "Client ID"),
        ({"scopes": "profile email"}, "openid"),
    ],
)
def test_panel_rejects_invalid_sso_config(client, idp, panel_sso, changes, message):
    res = client.put("/admin/api/sso", json=idp_form(idp, **changes), headers=admin_headers())
    assert res.status_code == 422 and message in res.json()["detail"]
    assert not main.sso.enabled


def test_panel_connection_test_reports_problems(client, idp, panel_sso):
    headers = admin_headers()
    unreachable = client.post("/admin/api/sso/test", json=idp_form(idp, issuer="http://localhost:9"), headers=headers)
    assert unreachable.status_code == 422 and "Brak połączenia" in unreachable.json()["detail"]
    mismatch = client.post("/admin/api/sso/test", json=idp_form(idp, issuer=idp.issuer + "/"), headers=headers)
    assert mismatch.status_code == 422 and "issuer" in mismatch.json()["detail"]


def test_password_login_can_be_switched_off_in_panel(client, idp, panel_sso):
    headers = admin_headers()
    as_user("ala")
    off = {"local_login": False}
    assert client.put("/admin/api/login-settings", json=off, headers=headers).status_code == 422  # brak SSO

    client.put("/admin/api/sso", json=idp_form(idp), headers=headers)
    assert client.put("/admin/api/login-settings", json=off, headers=headers).status_code == 200
    assert client.get("/auth/config").json()["local_login"] is False
    assert client.post("/auth/login", json={"username": "ala", "password": TEST_PASSWORD}).status_code == 403
    # administrator nadal loguje się do panelu (dostęp awaryjny), a SSO nie da się teraz wyłączyć
    assert client.post("/admin/api/login", json={"username": "szef", "password": ADMIN_PASSWORD}).status_code == 200
    assert client.put("/admin/api/sso", json={"enabled": False}, headers=headers).status_code == 422


# --- Przeglądarka ----------------------------------------------------------------------------------

@pytest.mark.browser
def test_admin_panel_in_browser(live_server, open_page, panel_sso, idp, monkeypatch):
    """Pierwsze uruchomienie w przeglądarce: konto z kluczem, lista zalogowanych, spięcie z dostawcą."""
    # Spowolniona konfiguracja SSO odtwarza wyścig: formularz pokazuje się, zanim przyjdą dane z serwera.
    # Wcześniej spóźniona odpowiedź nadpisywała wpisane już pola (np. pustą nazwą dostawcy).
    real_sso_view = main._sso_view

    def slow_sso_view(*args, **kwargs):
        time.sleep(0.5)
        return real_sso_view(*args, **kwargs)

    monkeypatch.setattr(main, "_sso_view", slow_sso_view)
    key = new_setup_key()
    as_user("ala")
    page = open_page(live_server + "/admin", "panel")
    page.wait_for_selector("#adminSetup:not(.hidden)")
    page.fill("#setupKey", key)
    page.fill("#setupUsername", "szef")
    page.fill("#setupPassword", ADMIN_PASSWORD)
    page.fill("#setupPassword2", ADMIN_PASSWORD)
    page.click("#adminSetup button[type=submit]")
    page.wait_for_selector("#panel:not(.hidden)")
    assert page.text_content("#adminName") == "szef"
    page.wait_for_function("() => document.getElementById('usersTable').textContent.includes('ala')")

    payload = '<img src=x onerror="top.__xss=1">'  # nazwa dostawcy trafia też do ekranu logowania czatu
    page.fill("#ssoName", payload[:40])
    page.fill("#ssoIssuer", idp.issuer)
    page.fill("#ssoClientId", CLIENT_ID)
    page.fill("#ssoClientSecret", CLIENT_SECRET)
    page.check("#ssoEnabled")
    page.click("#testSso")
    page.wait_for_function("() => document.getElementById('ssoResult').textContent.includes('Połączenie działa')")
    page.click("#saveSso")
    page.wait_for_function("() => document.getElementById('ssoResult').textContent.includes('Zapisano')")

    chat = open_page(live_server, "czat")
    chat.wait_for_selector("#ssoBtn:not(.hidden)")
    assert chat.text_content("#ssoName") == payload[:40]
    assert chat.evaluate("() => window.__xss") is None and chat.locator("#auth img").count() == 0
    assert page.evaluate("() => window.__xss") is None


@pytest.mark.browser
def test_admin_setup_requires_password_twice(live_server, open_page):
    """Przy różnych hasłach konto nie powstaje, a jednorazowy klucz instalacyjny nadal działa."""
    key = new_setup_key()
    page = open_page(live_server + "/admin", "panel")
    page.wait_for_selector("#adminSetup:not(.hidden)")
    page.fill("#setupKey", key)
    page.fill("#setupUsername", "szef")
    page.fill("#setupPassword", ADMIN_PASSWORD)
    page.fill("#setupPassword2", ADMIN_PASSWORD + "x")
    page.click("#adminSetup button[type=submit]")
    page.wait_for_function("() => document.getElementById('authError').textContent.includes('nie są takie same')")
    assert page.input_value("#setupPassword2") == ""
    with SessionLocal() as db:
        assert db.query(Admin).count() == 0
        assert db.query(AdminSetupKey).filter_by(key_hash=hash_token(key)).count() == 1  # klucz nie został zużyty

    page.fill("#setupPassword", "krotkie")  # komunikat z mechanizmu tworzenia konta, nie dymek przeglądarki
    page.fill("#setupPassword2", "krotkie")
    page.click("#adminSetup button[type=submit]")
    page.wait_for_function("() => document.getElementById('authError').textContent.includes('od 12 do 128 znaków')")

    page.fill("#setupPassword", ADMIN_PASSWORD)
    page.fill("#setupPassword2", ADMIN_PASSWORD)
    page.click("#adminSetup button[type=submit]")
    page.wait_for_selector("#panel:not(.hidden)")
    assert page.text_content("#adminName") == "szef"

