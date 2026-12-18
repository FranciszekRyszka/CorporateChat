"""Panel administratora: klucz instalacyjny, konto i sesja administratora, zalogowani użytkownicy, konfiguracja SSO."""
import asyncio
import ipaddress
import json
import logging
import os
import re
import socket
import subprocess
import sys
import time
from datetime import timedelta
from pathlib import Path

import httpcore2
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, text
from starlette.websockets import WebSocketDisconnect

import main
import oidc
import services
from conftest import TEST_PASSWORD, as_user, forged_identity, session_cookie
from database import SessionLocal, users_engine
from fake_idp import CLIENT_ID, CLIENT_SECRET
from models import Admin, AdminSession, AdminSetupKey, AuthSession, TemporaryPassword, User, UserBlock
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
    assert len(KEY_RE.findall(result.stderr)) == 1, result.stderr  # jeden klucz – polecenie wykonuje się raz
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
                   ("GET", "/admin/api/sso"), ("POST", "/admin/api/setup-keys"), ("PUT", "/admin/api/login-settings"),
                   ("POST", "/admin/api/users/ala/block"), ("DELETE", "/admin/api/users/ala/block"),
                   ("POST", "/admin/api/users/ala/temporary-password"), ("GET", "/admin/api/archive"),
                   ("PUT", "/admin/api/archive")]
PUT_BODIES = {"/admin/api/login-settings": {"local_login": True}, "/admin/api/archive": {"after_days": 14}}


@pytest.mark.parametrize(("method", "path"), ADMIN_ENDPOINTS, ids=[p for _, p in ADMIN_ENDPOINTS])
def test_admin_api_requires_admin_session(client, method, path):
    as_user("ala")
    setup_admin(client)
    client.cookies.clear()
    body = PUT_BODIES.get(path) if method == "PUT" else None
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

def test_all_users_are_listed(client):
    """Panel pokazuje wszystkich użytkowników – także bez ważnej sesji – ale nie konto techniczne `system`."""
    as_user("ala")
    ola = as_user("ola")
    as_user("ola")  # druga sesja (np. drugie urządzenie)
    with SessionLocal() as db:
        db.add(User(username="dawniej", password_hash=hash_password(TEST_PASSWORD)))
        db.commit()
    headers = admin_headers()
    with client.websocket_connect("/ws/general", headers=ola) as ws:
        ws.receive_json()
        users = {u["username"]: u for u in client.get("/admin/api/users", headers=headers).json()}
    assert set(users) == {"ala", "ola", "dawniej", "szef"}
    assert users["ola"]["sessions"] == 2 and users["ola"]["online_rooms"] == ["general"]
    assert users["dawniej"]["sessions"] == 0 and users["dawniej"]["online_rooms"] == []
    assert users["ala"]["method"] == "hasło" and users["ala"]["blocked"] is False
    assert users["szef"]["admin"] is True and users["szef"]["is_me"] is True and users["ala"]["is_me"] is False


def test_users_have_activity_status(client):
    """Wszyscy zarejestrowani są na liście; aktywni (otwarty czat) odróżnieni od zalogowanych bez czatu i nieaktywnych."""
    as_user("ala")
    ola = as_user("ola")
    with SessionLocal() as db:
        db.add(User(username="dawniej", password_hash=hash_password(TEST_PASSWORD)))
        db.commit()
    headers = admin_headers()
    with client.websocket_connect("/ws/general", headers=ola) as ws:
        ws.receive_json()
        users = {u["username"]: u for u in client.get("/admin/api/users", headers=headers).json()}
    assert users["ola"]["status"] == "online" and users["ola"]["in_panel"] is False
    assert users["ala"]["status"] == "zalogowany"
    assert users["dawniej"]["status"] == "offline"
    # Administrator przeglądający panel jest aktywny, choć nie ma otwartego czatu (sesja panelu jest osobna).
    assert users["szef"]["status"] == "online" and users["szef"]["in_panel"] is True and users["szef"]["sessions"] == 0
    # Po zamknięciu czatu ola ma nadal ważną sesję, ale nie jest już aktywna.
    users = {u["username"]: u for u in client.get("/admin/api/users", headers=headers).json()}
    assert users["ola"]["status"] == "zalogowany"
    # Zablokowanie kończy sesje – konto zostaje na liście jako nieaktywne.
    assert client.post("/admin/api/users/ala/block", headers=headers).status_code == 204
    users = {u["username"]: u for u in client.get("/admin/api/users", headers=headers).json()}
    assert users["ala"]["status"] == "offline" and users["ala"]["blocked"] is True

    # Po wylogowaniu z panelu (i wygaśnięciu sesji panelu) administrator jest nieaktywny.
    other = admin_headers("kierownik")
    assert client.post("/admin/api/logout", headers={**headers, "Origin": "http://testserver"}).status_code == 204
    users = {u["username"]: u for u in client.get("/admin/api/users", headers=other).json()}
    assert users["szef"]["status"] == "offline" and users["szef"]["in_panel"] is False
    with SessionLocal() as db:
        for session in db.scalars(select(AdminSession)):
            session.expires_at = services.utcnow() - timedelta(minutes=1)
        db.commit()
    with SessionLocal() as db:
        statuses = {u.username: u.in_panel for u in services.list_users(db)}
    assert statuses["kierownik"] is False


def test_sso_users_are_marked(client, idp):
    sso_login(client)
    users = {u["username"]: u for u in client.get("/admin/api/users", headers=admin_headers()).json()}
    assert users["jan.kowalski"]["method"] == "sso" and users["szef"]["method"] == "hasło"


# --- Blokowanie kont -------------------------------------------------------------------------------

def test_admin_can_block_user(client, caplog):
    caplog.set_level(logging.INFO)
    ala = as_user("ala")
    with client.websocket_connect("/ws/general", headers=ala) as ws:
        ws.receive_json()
        assert client.post("/admin/api/users/ala/block", headers=admin_headers()).status_code == 204
        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_json()
    assert exc.value.code == 4401  # połączenie zamknięte od razu
    assert client.get("/rooms", headers=ala).status_code == 401  # sesja unieważniona
    login = client.post("/auth/login", json={"username": "ala", "password": TEST_PASSWORD})
    assert login.status_code == 403 and "zablokowane" in login.json()["detail"]
    users = {u["username"]: u for u in client.get("/admin/api/users", headers=admin_headers()).json()}
    assert users["ala"]["blocked"] is True and users["ala"]["sessions"] == 0
    event = next(e for e in audit_records(caplog) if e["event"] == "admin_blocked_user")
    assert (event["user"], event["target"], event["sessions"]) == ("szef", "ala", 1)


@pytest.mark.parametrize("action", ["block", "temporary-password"])
def test_ws_of_session_created_during_block_is_closed(client, monkeypatch, action):
    """Wyścig: logowanie (/auth/login, /auth/sso/callback) kończy się w tej samej chwili co blokada albo nadanie hasła
    tymczasowego – nowej sesji nie ma jeszcze na liście sesji do zamknięcia. Jej WebSocket i tak musi zostać zamknięty,
    inaczej dalej dostawałby wiadomości z pokoju."""
    as_user("ala")
    late = as_user("ala")  # sesja „z równoległego logowania”
    late_hash = hash_token(late["Cookie"].split("=", 1)[1])
    end_all = services._end_all_sessions
    monkeypatch.setattr(services, "_end_all_sessions",
                        lambda db, user_id: [h for h in end_all(db, user_id) if h != late_hash])
    with client.websocket_connect("/ws/general", headers=late) as ws:
        ws.receive_json()
        res = client.post(f"/admin/api/users/ala/{action}", headers=admin_headers())
        assert res.status_code in (201, 204)
        # Najpierw lista połączeń (przy błędzie test kończy się od razu, zamiast czekać na wiadomość bez końca).
        assert main.manager.online_users("general") == set()
        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_json()
    assert exc.value.code == 4401


@pytest.mark.parametrize("action", ["block", "temporary-password"])
def test_login_finishing_during_block_gets_no_session(client, monkeypatch, action):
    """Wyścig po stronie logowania: hasło sprawdzone, zanim administrator zablokował konto (albo nadał hasło
    tymczasowe), a sesja zapisywana już po tym. Logowanie musi się nie udać i nie zostawić ważnej sesji."""
    as_user("ala")
    authenticate = services.authenticate

    def admin_acts_meanwhile(db, *args, **kwargs):
        user = authenticate(db, *args, **kwargs)
        assert client.post(f"/admin/api/users/ala/{action}", headers=admin_headers()).status_code in (201, 204)
        return user

    monkeypatch.setattr(services, "authenticate", admin_acts_meanwhile)
    login = client.post("/auth/login", json={"username": "ala", "password": TEST_PASSWORD})
    assert login.status_code in (401, 403), login.text
    assert main.SESSION_COOKIE not in login.cookies
    with SessionLocal() as db:
        user_id = services._find_user(db, "ala").id
        assert db.scalar(select(func.count()).select_from(AuthSession).where(AuthSession.user_id == user_id)) == 0


def test_sso_login_finishing_during_block_gets_no_session(client, idp, monkeypatch):
    """To samo dla /auth/sso/callback: konto SSO zablokowane po sprawdzeniu blokady, przed zapisem sesji."""
    sso_login(client)  # pierwsze logowanie zakłada konto jan.kowalski
    client.cookies.clear()
    login_with_identity = services.login_with_identity

    def admin_blocks_meanwhile(db, *args, **kwargs):
        user = login_with_identity(db, *args, **kwargs)
        assert client.post("/admin/api/users/jan.kowalski/block", headers=admin_headers()).status_code == 204
        return user

    monkeypatch.setattr(services, "login_with_identity", admin_blocks_meanwhile)
    res = sso_login(client)
    assert res.status_code == 303 and res.headers["location"] == "/?sso=blocked"
    with SessionLocal() as db:
        user_id = services._find_user(db, "jan.kowalski").id
        assert db.scalar(select(func.count()).select_from(AuthSession).where(AuthSession.user_id == user_id)) == 0


def test_blocked_status_is_revealed_only_after_correct_password(client):
    as_user("ala")
    client.post("/admin/api/users/ala/block", headers=admin_headers())
    wrong = client.post("/auth/login", json={"username": "ala", "password": "Zle-Haslo-2026!!"})
    assert wrong.status_code == 401 and "zablokowane" not in wrong.json()["detail"]  # bez enumeracji


def test_unblocked_user_can_log_in_again(client):
    as_user("ala")
    headers = admin_headers()
    client.post("/admin/api/users/ala/block", headers=headers)
    assert client.delete("/admin/api/users/ala/block", headers=headers).status_code == 204
    assert client.post("/auth/login", json={"username": "ala", "password": TEST_PASSWORD}).status_code == 200


def test_blocked_session_is_rejected_even_if_it_survived(client):
    """Obrona w głąb: sesja zablokowanego konta jest nieważna, nawet gdyby nie została usunięta."""
    ala = as_user("ala")
    with SessionLocal() as db:
        db.add(UserBlock(user_id=services._find_user(db, "ala").id))
        db.commit()
    assert client.get("/rooms", headers=ala).status_code == 401


def test_blocked_sso_user_cannot_log_in(client, idp):
    sso_login(client)
    client.cookies.clear()
    client.post("/admin/api/users/jan.kowalski/block", headers=admin_headers())
    res = sso_login(client)
    assert res.status_code == 303 and res.headers["location"] == "/?sso=blocked"
    assert "session=" not in res.headers.get("set-cookie", "")


def test_blocked_admin_loses_panel_access(client):
    second = admin_headers("drugi")
    client.post("/admin/api/users/drugi/block", headers=admin_headers())
    assert client.get("/admin/api/me", headers=second).status_code == 401
    assert client.post("/admin/api/login", json={"username": "drugi", "password": ADMIN_PASSWORD}).status_code == 403


@pytest.mark.parametrize(("path", "code"), [("szef", 403), ("system", 422), ("nikt", 404)])
def test_block_rejects_own_system_and_missing_accounts(client, path, code):
    assert client.post(f"/admin/api/users/{path}/block", headers=admin_headers()).status_code == code


# --- Hasło tymczasowe ------------------------------------------------------------------------------

def issue_temporary_password(client, username="ala") -> str:
    res = client.post(f"/admin/api/users/{username}/temporary-password", headers=admin_headers())
    assert res.status_code == 201, res.json()
    assert res.json()["valid_hours"] == 72
    return res.json()["temporary_password"]


def test_temporary_password_meets_password_rules(client):
    as_user("ala")
    for _ in range(20):  # losowe – kilka prób
        temporary = issue_temporary_password(client)
        assert services.validate_password(temporary, "ala") == temporary
        assert not set(temporary) & set("IlO0")  # bez znaków łatwych do pomylenia


def test_temporary_password_forces_new_password(client, caplog):
    caplog.set_level(logging.INFO)
    ala = as_user("ala")
    temporary = issue_temporary_password(client)
    assert client.get("/rooms", headers=ala).status_code == 401  # dotychczasowe sesje zakończone
    assert client.post("/auth/login", json={"username": "ala", "password": TEST_PASSWORD}).status_code == 401

    first = client.post("/auth/login", json={"username": "ala", "password": temporary})
    assert first.status_code == 403 and first.json()["password_change_required"] is True
    assert "session=" not in first.headers.get("set-cookie", "")

    weak = client.post("/auth/login", json={"username": "ala", "password": temporary, "new_password": "krotkie"})
    assert weak.status_code == 422
    same = client.post("/auth/login", json={"username": "ala", "password": temporary, "new_password": temporary})
    assert same.status_code == 422 and "inne niż hasło tymczasowe" in same.json()["detail"]

    new_password = "Wlasne-Nowe-Haslo-99"
    ok = client.post("/auth/login", json={"username": "ala", "password": temporary, "new_password": new_password})
    assert ok.status_code == 200 and "session=" in ok.headers["set-cookie"]
    client.cookies.clear()
    assert client.post("/auth/login", json={"username": "ala", "password": temporary}).status_code == 401
    assert client.post("/auth/login", json={"username": "ala", "password": new_password}).status_code == 200
    assert temporary not in " ".join(r.getMessage() for r in caplog.records)  # hasło nie trafia do logów


def test_temporary_password_expires(client):
    as_user("ala")
    temporary = issue_temporary_password(client)
    with SessionLocal() as db:
        db.get(TemporaryPassword, services._find_user(db, "ala").id).expires_at = services.utcnow()
        db.commit()
    res = client.post("/auth/login", json={"username": "ala", "password": temporary, "new_password": "Wlasne-Nowe-Haslo-99"})
    assert res.status_code == 401 and "wygasło" in res.json()["detail"]


def test_temporary_password_is_required_before_panel_login(client):
    """Obrona w głąb: panel nie wpuszcza z hasłem tymczasowym, choć panel nie nadaje go już administratorom."""
    admin_headers("drugi")
    with SessionLocal() as db:
        user = services._find_user(db, "drugi")
        user.password_hash = services.hash_password("Tymczasowe-Haslo-12!")
        db.add(TemporaryPassword(user_id=user.id, expires_at=services.utcnow() + services.TEMPORARY_PASSWORD_TTL))
        db.commit()
    res = client.post("/admin/api/login", json={"username": "drugi", "password": "Tymczasowe-Haslo-12!"})
    assert res.status_code == 403 and "logowaniu do czatu" in res.json()["detail"]


def test_temporary_password_not_for_other_admins(client):
    """Znając hasło tymczasowe, administrator mógłby działać jako inny administrator (cudze nazwisko w audycie)."""
    admin_headers("drugi")
    res = client.post("/admin/api/users/drugi/temporary-password", headers=admin_headers("szef"))
    assert res.status_code == 409 and "admin-key" in res.json()["detail"]
    with SessionLocal() as db:
        assert db.get(TemporaryPassword, services._find_user(db, "drugi").id) is None
    assert client.post("/admin/api/login", json={"username": "drugi", "password": ADMIN_PASSWORD}).status_code == 200


@pytest.mark.parametrize(("username", "code"), [("szef", 403), ("jan.kowalski", 409)], ids=["siebie", "sso"])
def test_temporary_password_not_for_self_or_sso(client, idp, username, code):
    sso_login(client)
    res = client.post(f"/admin/api/users/{username}/temporary-password", headers=admin_headers())
    assert res.status_code == code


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


# --- Ochrona przed SSRF: adres dostawcy z panelu ----------------------------------------------------

@pytest.mark.parametrize("address", [
    "127.0.0.1", "10.1.2.3", "172.16.0.9", "192.168.1.10", "169.254.169.254", "100.64.0.1", "0.0.0.0",
    "224.0.0.1", "::1", "fe80::1", "fd00::5", "::ffff:127.0.0.1", "::ffff:169.254.169.254",
    "64:ff9b::a9fe:a9fe", "2002:7f00:1::1",
])
def test_non_public_addresses_are_blocked(monkeypatch, address):
    """Loopback, sieci prywatne, link-local (metadane chmury), CGNAT, multicast – także ukryte w adresach IPv6."""
    monkeypatch.setattr(oidc, "ALLOWED_NETWORKS", [])
    assert not oidc.address_allowed(ipaddress.ip_address(address))


@pytest.mark.parametrize("address", ["8.8.8.8", "2606:4700:4700::1111", "::ffff:8.8.8.8"])
def test_public_addresses_are_allowed(monkeypatch, address):
    monkeypatch.setattr(oidc, "ALLOWED_NETWORKS", [])
    assert oidc.address_allowed(ipaddress.ip_address(address))


def test_operator_can_allow_internal_network(monkeypatch):
    """Firmowy Keycloak w sieci wewnętrznej: operator dopuszcza jego sieć – i tylko ją."""
    monkeypatch.setattr(oidc, "ALLOWED_NETWORKS", oidc.parse_networks("10.20.0.0/16, 192.168.5.10"))
    assert oidc.address_allowed(ipaddress.ip_address("10.20.3.4"))
    assert oidc.address_allowed(ipaddress.ip_address("192.168.5.10"))
    for other in ("10.21.0.1", "192.168.5.11", "169.254.169.254", "127.0.0.1"):
        assert not oidc.address_allowed(ipaddress.ip_address(other))
    with pytest.raises(RuntimeError, match="OIDC_ALLOWED_NETWORKS"):
        oidc.parse_networks("10.0.0.0/33")


@pytest.mark.parametrize("issuer", ["https://169.254.169.254/latest", "https://10.0.0.5", "https://[::1]:8443",
                                    "https://[::ffff:7f00:1]", "http://localhost:8080", "https://intranet.localhost"])
def test_panel_rejects_internal_issuer_address(client, panel_sso, monkeypatch, issuer):
    """Adres IP albo localhost wpisany wprost – odmowa już przy zapisie i teście połączenia."""
    monkeypatch.setattr(oidc, "ALLOWED_NETWORKS", [])
    headers = admin_headers()
    form = {"enabled": True, "issuer": issuer, "client_id": CLIENT_ID}
    for method, path in (("PUT", "/admin/api/sso"), ("POST", "/admin/api/sso/test")):
        res = client.request(method, path, json=form, headers=headers)
        assert res.status_code == 422 and "sieci niepublicznej" in res.json()["detail"], (method, res.text)
    assert not main.sso.enabled


def test_panel_provider_domain_resolving_to_internal_address_is_blocked(client, idp, panel_sso, monkeypatch):
    """Nazwa domenowa rozwiązywana na adres wewnętrzny (np. przez DNS atakującego): kontrola przy połączeniu,
    zanim cokolwiek zostanie wysłane – aplikacja nie łączy się z usługą wewnętrzną."""
    monkeypatch.setattr(oidc, "ALLOWED_NETWORKS", [])

    async def resolve_to_internal(host, port, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]

    monkeypatch.setattr(oidc.anyio, "getaddrinfo", resolve_to_internal)
    form = idp_form(idp, issuer="https://sso.firma-zewnetrzna.pl")
    res = client.post("/admin/api/sso/test", json=form, headers=admin_headers())
    assert res.status_code == 422 and "sieci niepublicznej (127.0.0.1)" in res.json()["detail"]


def test_saved_panel_provider_cannot_reach_internal_network(client, idp, panel_sso, monkeypatch):
    """Także logowanie (konfiguracja, token, JWKS przez Authlib) idzie przez kontrolę adresów: dostawca zapisany,
    gdy sieć była dopuszczona, przestaje działać po jej wycofaniu, a do usługi nie trafia żadne żądanie."""
    headers = admin_headers()
    assert client.put("/admin/api/sso", json=idp_form(idp), headers=headers).status_code == 200
    monkeypatch.setattr(oidc, "ALLOWED_NETWORKS", [])
    idp.reset()
    res = client.get("/auth/sso/login", follow_redirects=False)
    assert res.status_code == 303 and res.headers["location"] == "/?sso=error"
    assert idp.discovery_requests == 0


def test_env_provider_is_not_limited(client, idp, monkeypatch):
    """Dostawcę ze zmiennych OIDC_* ustawia operator serwera – jego sieć nie wymaga OIDC_ALLOWED_NETWORKS."""
    monkeypatch.setattr(oidc, "ALLOWED_NETWORKS", [])
    assert main.sso.source == "env"
    assert main.sso.client.client_cls is not oidc.GuardedOAuth2Client
    assert client.get("/auth/sso/login", follow_redirects=False).status_code == 302


def test_connection_goes_to_checked_address(monkeypatch):
    """DNS rebinding: połączenie idzie do adresu IP, który przeszedł kontrolę, a nie do nazwy rozwiązywanej ponownie."""
    monkeypatch.setattr(oidc, "ALLOWED_NETWORKS", [])
    connected = []

    async def resolve(host, port, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.215.14", port))]

    async def fake_connect(self, host, port, **kwargs):
        connected.append((host, port))
        return "strumień"

    monkeypatch.setattr(oidc.anyio, "getaddrinfo", resolve)
    monkeypatch.setattr(httpcore2.AnyIOBackend, "connect_tcp", fake_connect)
    backend = oidc._GuardedNetworkBackend()
    assert asyncio.run(backend.connect_tcp("sso.firma.pl", 443)) == "strumień"
    assert connected == [("93.184.215.14", 443)]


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


@pytest.mark.browser
def test_admin_blocks_user_and_issues_temporary_password_in_browser(live_server, open_page):
    """Panel: blokada zalogowanej osoby rozłącza jej czat; po odblokowaniu hasło tymczasowe i ustawienie własnego."""
    as_user("ala")
    admin_headers("szef")  # konto administratora z hasłem ADMIN_PASSWORD

    chat = open_page(live_server, "czat-ali")
    chat.fill("#username", "ala")
    chat.fill("#password", TEST_PASSWORD)
    chat.click("#loginBtn")
    chat.locator("#rooms li", has_text="#general").first.click()
    chat.wait_for_function("() => !document.getElementById('text').disabled")

    panel = open_page(live_server + "/admin", "panel")
    panel.accept_dialogs = True  # potwierdzenia „Zablokować konto?”, „Nadać hasło tymczasowe?”
    panel.wait_for_selector("#adminLogin:not(.hidden)")
    panel.fill("#loginUsername", "szef")
    panel.fill("#loginPassword", ADMIN_PASSWORD)
    panel.click("#adminLogin button[type=submit]")
    panel.wait_for_selector("#panel:not(.hidden)")
    row = panel.locator("#usersTable tr", has_text="ala")
    # Wszystkie konta na liście, z informacją o aktywności (ala ma otwarty czat, szef tylko panel).
    assert row.locator(".status.online").text_content() == "aktywny"
    assert row.locator(".status-rooms").text_content() == "#general"
    me = panel.locator("#usersTable tr", has_text="szef")  # administrator w panelu też jest aktywny
    assert me.locator(".status.online").text_content() == "aktywny"
    assert me.locator(".status-rooms").text_content() == "panel administratora"
    assert "Aktywni teraz: 2" in panel.text_content("#usersSummary")

    row.get_by_role("button", name="Zablokuj").click()
    row.locator(".badge.blocked").wait_for()
    chat.wait_for_selector("#auth:not(.hidden)")  # czat rozłączony od razu
    chat.wait_for_function("() => document.getElementById('authError').textContent.includes('zablokowane')")
    chat.fill("#username", "ala")
    chat.fill("#password", TEST_PASSWORD)
    chat.click("#loginBtn")
    chat.wait_for_function("() => document.getElementById('authError').textContent.includes('zablokowane')")

    row.get_by_role("button", name="Odblokuj").click()
    row.get_by_role("button", name="Zablokuj").wait_for()
    row.get_by_role("button", name="Hasło tymczasowe").click()
    panel.wait_for_selector("#tempPasswordBox:not(.hidden)")
    temporary = panel.text_content("#tempPassword")
    assert services.validate_password(temporary, "ala") == temporary
    row.locator(".badge.pending").wait_for()

    chat.fill("#password", temporary)
    chat.click("#loginBtn")
    chat.wait_for_selector("#newPassword:visible")  # serwer wymaga własnego hasła
    chat.fill("#newPassword", "Wlasne-Nowe-Haslo-99")
    chat.fill("#newPassword2", "Wlasne-Nowe-Haslo-98")
    chat.click("#changeBtn")
    chat.wait_for_function("() => document.getElementById('authError').textContent.includes('nie są takie same')")
    chat.fill("#newPassword2", "Wlasne-Nowe-Haslo-99")
    chat.click("#changeBtn")
    chat.wait_for_selector("#app:not(.hidden)")
    assert chat.text_content("#me") == "ala"
    assert chat.evaluate("() => window.__xss") is None



@pytest.mark.browser
def test_one_time_secrets_disappear_after_panel_logout(live_server, open_page):
    """Hasło tymczasowe i klucz dla nowego administratora nie zostają w stronie po wylogowaniu – kolejna osoba
    logująca się w tej przeglądarce nie może ich zobaczyć."""
    as_user("ala")
    admin_headers("szef")
    panel = open_page(live_server + "/admin", "panel")
    panel.accept_dialogs = True

    def log_in():
        panel.wait_for_selector("#adminLogin:not(.hidden)")
        panel.fill("#loginUsername", "szef")
        panel.fill("#loginPassword", ADMIN_PASSWORD)
        panel.click("#adminLogin button[type=submit]")
        panel.wait_for_selector("#panel:not(.hidden)")

    log_in()
    panel.locator("#usersTable tr", has_text="ala").get_by_role("button", name="Hasło tymczasowe").click()
    panel.wait_for_selector("#tempPasswordBox:not(.hidden)")
    temporary = panel.text_content("#tempPassword")
    panel.click("#newSetupKey")
    panel.wait_for_selector("#newKeyBox:not(.hidden)")
    key = panel.text_content("#newKey")
    assert temporary and key

    panel.click("#adminLogout")
    log_in()
    assert panel.locator("#tempPasswordBox").is_hidden() and panel.locator("#newKeyBox").is_hidden()
    page_text = panel.evaluate("() => document.body.textContent")
    assert temporary not in page_text and key not in page_text
