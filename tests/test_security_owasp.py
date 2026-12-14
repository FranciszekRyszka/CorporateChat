"""Testy bezpieczeństwa na podstawie owasp.md (OWASP Top 10:2025).

Każdy test sprawdza zachowanie, którego wymagamy od bezpiecznej aplikacji, a w nazwie ma
identyfikator znaleziska z owasp.md (np. A01-1).

Luki jeszcze nienaprawione oznacza się `known_vuln(...)` (xfail strict=True):
- dopóki luka istnieje, test kończy się jako "xfailed" i nie psuje zestawu,
- po naprawie test zaczyna przechodzić, pytest zgłasza XPASS(strict) jako błąd,
  co przypomina, żeby zdjąć znacznik i zaktualizować owasp.md.
Wszystkie luki z owasp.md są naprawione (2026-11-28), więc obecnie żaden test nie ma tego znacznika.

Uruchomienie samych testów bezpieczeństwa: python -m pytest -m security -rxX
"""
import ast
import json
import logging
import re
from pathlib import Path
from urllib.parse import quote

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import main
import services
from conftest import TEST_PASSWORD, as_user, forged_identity, session_cookie
from database import SessionLocal
from models import ArchivedMessage, AuthSession, Message, User

ROOT = Path(__file__).resolve().parents[1]
MAIN_SOURCE = (ROOT / "main.py").read_text(encoding="utf-8")
INDEX_HTML = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
APP_JS = (ROOT / "static" / "app.js").read_text(encoding="utf-8")

pytestmark = pytest.mark.security


def known_vuln(finding: str, reason: str):
    return pytest.mark.xfail(strict=True, reason=f"owasp.md {finding}: {reason}")


@pytest.fixture
def raw_client(client):
    """Klient, który zamiast rzucać wyjątek serwera zwraca odpowiedź 500 (jak prawdziwy serwer)."""
    return TestClient(main.app, raise_server_exceptions=False)


def make_secret_room(client, name="zarzad", owner="prezes", text="Plan zwolnień Q1") -> dict:
    """Pokój z poufną wiadomością; zwraca tę wiadomość."""
    client.post("/rooms", json={"name": name, "description": "poufne"}, headers=as_user(owner))
    return client.post(f"/rooms/{name}/messages", json={"text": text}, headers=as_user(owner)).json()


def room_names(client, username="obserwator") -> list[str]:
    return [r["name"] for r in client.get("/rooms", headers=as_user(username)).json()]


def system_session() -> dict:
    """Sesja konta technicznego `system` utworzona z pominięciem logowania – obrona w głąb dla A01-1."""
    with SessionLocal() as db:
        system = db.query(User).filter_by(username=services.SYSTEM_USER).one()
        return session_cookie(services.create_session(db, system.id))


# --- A07 Authentication Failures -----------------------------------------------------------------

def test_a07_1_rest_identity_header_alone_is_not_accepted(client):
    make_secret_room(client)
    res = client.post("/rooms/zarzad/messages", json={"text": "Zatwierdzam przelew"}, headers=forged_identity("prezes"))
    assert res.status_code == 401


def test_a07_1_websocket_username_param_alone_is_not_accepted(client):
    make_secret_room(client)
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws/zarzad?username=prezes") as ws:
            ws.receive_json()


def test_a07_1_websocket_ignores_username_param(client):
    """Nick w adresie nie zmienia tożsamości – liczy się tylko sesja."""
    with client.websocket_connect("/ws/general?username=prezes", headers=as_user("ala")) as ws:
        assert ws.receive_json()["text"].startswith("ala ")


def test_a07_1_wrong_password_and_unknown_user_get_same_answer(client):
    as_user("ala")
    wrong_password = client.post("/auth/login", json={"username": "ala", "password": "Zle-Haslo-2026"})
    unknown_user = client.post("/auth/login", json={"username": "nikt", "password": TEST_PASSWORD})
    assert wrong_password.status_code == unknown_user.status_code == 401
    assert wrong_password.json() == unknown_user.json()  # brak enumeracji kont


def test_a07_1_session_cookie_is_protected(client):
    res = client.post("/users", json={"username": "ala", "password": TEST_PASSWORD})
    cookie = res.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie and "path=/" in cookie


def test_a07_1_session_cookie_is_secure_over_https(client):
    with TestClient(main.app, base_url="https://testserver") as https_client:
        res = https_client.post("/users", json={"username": "ala", "password": TEST_PASSWORD})
    assert "secure" in res.headers["set-cookie"].lower()


def test_a07_1_expired_session_is_rejected(client):
    headers = as_user("ala")
    with SessionLocal() as db:
        for session in db.query(AuthSession):
            session.expires_at = services.utcnow() - services.SESSION_TTL
        db.commit()
    assert client.get("/rooms", headers=headers).status_code == 401


def test_a07_1_logout_invalidates_session(client):
    headers = as_user("ala")
    assert client.post("/auth/logout", headers=headers).status_code == 204
    assert client.get("/rooms", headers=headers).status_code == 401


def test_a07_1_system_account_cannot_log_in(client):
    res = client.post("/auth/login", json={"username": "system", "password": TEST_PASSWORD})
    assert res.status_code == 401


# --- A01 Broken Access Control -------------------------------------------------------------------

def test_a01_1_system_nick_cannot_delete_default_room(client):
    res = client.delete("/rooms/general", headers=forged_identity("system"))
    assert res.status_code in (401, 403, 422)
    assert "general" in room_names(client)


def test_a01_1_system_nick_cannot_delete_messages_in_default_room(client):
    client.post("/rooms/general/join", headers=as_user("ala"))
    msg = client.post("/rooms/general/messages", json={"text": "ważne"}, headers=as_user("ala")).json()
    assert client.delete(f"/messages/{msg['id']}", headers=forged_identity("system")).status_code in (401, 403, 422)


def test_a01_1_default_room_is_protected_even_for_system_session(client):
    """Nawet z sesją konta `system` (właściciela) pokoju domyślnego nie da się usunąć."""
    assert client.delete("/rooms/general", headers=system_session()).status_code == 403
    assert "general" in room_names(client)


def test_a01_1_system_nick_cannot_register(client):
    for nick in ("system", "System", "SYSTEM"):
        assert client.post("/users", json={"username": nick, "password": TEST_PASSWORD}).status_code == 422


@pytest.mark.parametrize("path", ["/rooms", "/rooms/zarzad/messages", "/rooms/zarzad/members"])
def test_a01_2_room_data_requires_authorization(client, path):
    make_secret_room(client)
    assert client.get(path).status_code in (401, 403)


def test_a01_2_non_member_cannot_read_history(client):
    make_secret_room(client)
    res = client.get("/rooms/zarzad/messages", headers=as_user("intruz"))
    assert res.status_code in (401, 403)


def test_a01_2_non_member_cannot_list_members(client):
    make_secret_room(client)
    assert client.get("/rooms/zarzad/members", headers=as_user("intruz")).status_code in (401, 403)


def test_a01_3_outsider_cannot_join_private_room(client):
    client.post("/rooms", json={"name": "zarzad", "description": "poufne", "private": True}, headers=as_user("prezes"))
    assert client.post("/rooms/zarzad/join", headers=as_user("intruz")).status_code == 403


def test_a01_3_private_room_is_hidden_and_closed_for_outsiders(client):
    prezes = as_user("prezes")
    client.post("/rooms", json={"name": "zarzad", "private": True}, headers=prezes)
    client.post("/rooms/zarzad/messages", json={"text": "Plan zwolnień Q1"}, headers=prezes)
    intruz = as_user("intruz")
    assert "zarzad" not in [r["name"] for r in client.get("/rooms", headers=intruz).json()]
    assert client.get("/rooms/zarzad/messages", headers=intruz).status_code == 403
    assert client.post("/rooms/zarzad/members", json={"username": "intruz"}, headers=intruz).status_code == 403
    with client.websocket_connect("/ws/zarzad", headers=intruz) as ws:
        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_json()
    assert exc.value.code == 4403


def test_a01_4_websocket_same_origin_is_accepted(client):
    with client.websocket_connect("/ws/general", headers={"Origin": "http://testserver", **as_user("ala")}) as ws:
        assert ws.receive_json()["type"] == "system"


@pytest.mark.parametrize("origin", ["https://evil.example", "http://testserver.evil.example", "null"])
def test_a01_4_websocket_foreign_origin_is_rejected(client, origin):
    make_secret_room(client)
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws/zarzad", headers={"Origin": origin, **as_user("prezes")}) as ws:
            ws.receive_json()  # podatna wersja oddaje tu historię pokoju


def test_a01_4_cross_site_request_is_rejected(client):
    """CSRF: żądanie zmieniające dane z obcej strony jest odrzucane mimo ważnej sesji."""
    res = client.post("/rooms", json={"name": "csrf"}, headers={"Origin": "https://evil.example", **as_user("ala")})
    assert res.status_code == 403
    assert "csrf" not in room_names(client)
    same_site = client.post("/rooms", json={"name": "ok"}, headers={"Origin": "http://testserver", **as_user("ala")})
    assert same_site.status_code == 201


def test_a01_5_message_existence_is_not_revealed(client):
    msg = make_secret_room(client)
    as_user("obcy")
    missing = client.delete("/messages/999999", headers=as_user("obcy")).status_code
    existing = client.delete(f"/messages/{msg['id']}", headers=as_user("obcy")).status_code
    assert missing == existing


# --- A02 Security Misconfiguration ---------------------------------------------------------------

def test_a02_1_unknown_host_header_is_rejected(client):
    assert client.get("/rooms", headers={"Host": "attacker.example"}).status_code == 400


@pytest.mark.parametrize(
    "header, is_valid",
    [
        ("content-security-policy", lambda v: "default-src" in v or "script-src" in v),
        ("x-content-type-options", lambda v: v.lower() == "nosniff"),
        ("x-frame-options", lambda v: v.upper() in ("DENY", "SAMEORIGIN")),
        ("referrer-policy", lambda v: bool(v.strip())),
    ],
    ids=["csp", "nosniff", "frame-options", "referrer-policy"],
)
def test_a02_2_security_headers_are_set(client, header, is_valid):
    value = client.get("/").headers.get(header)
    assert value is not None and is_valid(value)


def test_a02_2_csp_blocks_inline_scripts_and_framing(client):
    csp = client.get("/").headers["content-security-policy"]
    directives = dict(d.strip().split(" ", 1) for d in csp.split(";") if d.strip())
    assert "'unsafe-inline'" not in csp and "'unsafe-eval'" not in csp
    assert directives["script-src"] == "'self'" and directives["frame-ancestors"] == "'none'"
    for html in (INDEX_HTML, (ROOT / "static" / "admin.html").read_text(encoding="utf-8")):
        assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html)  # brak skryptów inline
        assert not re.search(r"<style|\sstyle\s*=", html)          # brak stylów inline


def test_a02_2_api_responses_are_not_cached(client):
    assert client.get("/rooms", headers=as_user("ala")).headers["cache-control"] == "no-store"
    assert client.get("/").headers["cache-control"] == "no-store"


def test_static_files_are_revalidated(client):
    """Po aktualizacji przeglądarka od razu pobiera nowy app.js zamiast trzymać starą wersję w pamięci podręcznej."""
    for path in ("/static/app.js", "/static/style.css"):
        res = client.get(path)
        assert res.headers["cache-control"] == "no-cache" and res.headers.get("etag")


def test_a02_2_hsts_over_https(client):
    with TestClient(main.app, base_url="https://testserver") as https_client:
        assert "max-age=" in https_client.get("/").headers["strict-transport-security"]


@pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json"])
def test_a02_3_api_docs_are_disabled(client, path):
    assert client.get(path).status_code == 404


# --- A03 Software Supply Chain Failures ----------------------------------------------------------

def _requirements(filename: str) -> list[str]:
    lines = [line.split("#")[0].strip() for line in (ROOT / filename).read_text().splitlines()]
    return [line for line in lines if line and not line.startswith("-")]


@pytest.mark.parametrize("filename", ["requirements.txt", "requirements-dev.txt"])
def test_a03_1_dependencies_are_pinned(filename):
    unpinned = [req for req in _requirements(filename) if not re.search(r"==\s*[\w.]+", req)]
    assert unpinned == []


def test_a03_frontend_loads_no_third_party_code():
    external = re.findall(r"<(?:script|link|iframe)[^>]+(?:src|href)\s*=\s*[\"']?(?:https?:)?//", INDEX_HTML, re.I)
    assert external == []
    assert not re.search(r"\b(?:import|fetch)\s*\(\s*[\"'`](?:https?:)?//", APP_JS)


# --- A04 Cryptographic Failures ------------------------------------------------------------------

def test_a04_1_frontend_uses_wss_over_https():
    assert re.search(r"location\.protocol\s*===\s*[\"']https:[\"']\s*\?\s*[\"']wss[\"']", APP_JS)


def test_a04_1_server_binds_to_localhost_by_default():
    """`python main.py` bez zmiennej HOST słucha tylko lokalnie; 0.0.0.0 ustawia dopiero obraz Dockera."""
    run_calls = [
        node for node in ast.walk(ast.parse(MAIN_SOURCE))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "run"
    ]
    assert len(run_calls) == 1 and ast.unparse(run_calls[0]) == "uvicorn.run(app, **server_options())"
    assert main.server_options({})["host"] == "127.0.0.1"


# --- A05 Injection (XSS: tests/test_security_xss.py) ---------------------------------------------

SQLI_PAYLOADS = ["' OR '1'='1", "general' --", "1; DROP TABLE messages; --", '" OR ""="', "1 UNION SELECT * FROM users"]


@pytest.mark.parametrize("payload", SQLI_PAYLOADS)
def test_a05_sql_injection_payloads_are_harmless(raw_client, payload):
    c = raw_client
    ala = as_user("ala")
    assert c.get(f"/rooms/{quote(payload, safe='')}/messages", headers=ala).status_code in (404, 422)
    assert c.get(f"/rooms/general/messages?before_id={quote(payload)}", headers=ala).status_code == 422
    assert c.post("/users", json={"username": payload, "password": TEST_PASSWORD}).status_code == 422
    assert c.post("/auth/login", json={"username": payload, "password": payload}).status_code == 401
    assert c.post("/rooms", json={"name": payload}, headers=ala).status_code == 422

    # treść wiadomości trafia do bazy dosłownie i nie narusza tabel
    c.post("/rooms/general/join", headers=ala)
    res = c.post("/rooms/general/messages", json={"text": payload}, headers=ala)
    assert res.status_code == 201 and res.json()["text"] == payload
    assert [m["text"] for m in c.get("/rooms/general/messages", headers=ala).json()] == [payload]
    assert room_names(c) == list(services.DEFAULT_ROOMS)


def test_a05_no_raw_sql_in_code():
    for path in ["main.py", "services.py", "database.py", "models.py", "security.py"]:
        source = (ROOT / path).read_text(encoding="utf-8")
        assert not re.search(r"\btext\s*\(\s*f?[\"']", source), path
        assert not re.search(r"\.execute\s*\(\s*(?:f[\"']|[\"'][^\"']*[\"']\s*(?:%|\.format|\+))", source), path


@pytest.mark.parametrize("char", ["\u202e", "\u2066", "\u200b", "\x00", "\ufeff"],
                         ids=["RLO", "LRI", "ZWSP", "NUL", "BOM"])
def test_a05_1_bidi_and_invisible_chars_are_rejected(client, char):
    client.post("/rooms/general/join", headers=as_user("ala"))
    res = client.post("/rooms/general/messages", json={"text": f"plik{char}gpj.exe"}, headers=as_user("ala"))
    assert res.status_code == 422 or char not in res.json()["text"]


def test_a05_1_invisible_chars_removed_from_room_description(client):
    res = client.post("/rooms", json={"name": "spoof", "description": "opis\u202eexe.txt"}, headers=as_user("ala"))
    assert res.status_code == 201 and "\u202e" not in res.json()["description"]


# --- A06 Insecure Design -------------------------------------------------------------------------

def test_a06_1_message_flood_is_throttled(client):
    spammer = as_user("spammer")
    client.post("/rooms/general/join", headers=spammer)
    codes = {
        client.post("/rooms/general/messages", json={"text": "x" * 2000}, headers=spammer).status_code
        for _ in range(100)
    }
    assert 429 in codes


def test_a06_1_websocket_flood_is_throttled(client):
    with client.websocket_connect("/ws/general", headers=as_user("spammer")) as ws:
        ws.receive_json()  # system: dołączenie
        for i in range(main.message_limiter.limit + 1):
            ws.send_text(f"spam {i}")
        events = [ws.receive_json() for _ in range(main.message_limiter.limit + 1)]
    assert events[-1]["type"] == "error"


def test_a06_1_mass_account_creation_is_throttled(client):
    codes = {client.post("/users", json={"username": f"bot{i}", "password": TEST_PASSWORD}).status_code
             for i in range(main.registration_limiter.limit + 5)}
    assert 429 in codes


def test_a06_1_password_guessing_is_throttled(client):
    as_user("prezes")
    codes = {client.post("/auth/login", json={"username": "prezes", "password": f"Zgaduje-Haslo-{i}"}).status_code
             for i in range(main.login_limiter.limit + 5)}
    assert codes == {401, 429}


def test_a06_1_oversized_request_body_is_rejected(client):
    huge = {"text": "x" * (main.MAX_BODY_BYTES + 1)}
    assert client.post("/rooms/general/messages", json=huge, headers=as_user("ala")).status_code == 413


def test_a06_1_oversized_chunked_body_is_rejected(client):
    """Bez nagłówka Content-Length (Transfer-Encoding: chunked) limit też działa."""
    def chunks():
        for _ in range(main.MAX_BODY_BYTES // 1024 + 1):
            yield b"x" * 1024

    headers = {**as_user("ala"), "Content-Type": "application/json"}
    assert client.post("/rooms/general/messages", content=chunks(), headers=headers).status_code == 413


def test_a06_1_oversized_input_is_rejected(client):
    client.post("/rooms/general/join", headers=as_user("ala"))
    long_text = {"text": "x" * (services.MAX_MESSAGE + 1)}
    assert client.post("/rooms/general/messages", json=long_text, headers=as_user("ala")).status_code == 422
    long_desc = {"name": "dlugi", "description": "x" * (services.MAX_DESCRIPTION + 1)}
    assert client.post("/rooms", json=long_desc, headers=as_user("ala")).status_code == 422


def _blocking_calls_in_async_handlers() -> list[str]:
    """Wywołania services.* (synchroniczne zapytania do bazy) bezpośrednio w `async def`."""
    offenders = []
    for func in ast.walk(ast.parse(MAIN_SOURCE)):
        if not isinstance(func, ast.AsyncFunctionDef):
            continue
        for node in ast.walk(func):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "services"
                and node.func.attr != "iso"
            ):
                offenders.append(f"{func.name}:{node.lineno} services.{node.func.attr}()")
    return offenders


def test_a06_2_async_handlers_do_not_block_event_loop():
    assert _blocking_calls_in_async_handlers() == []


def test_a06_3_usernames_differing_only_in_case_conflict(client):
    assert client.post("/users", json={"username": "prezes", "password": TEST_PASSWORD}).status_code == 201
    assert client.post("/users", json={"username": "Prezes", "password": TEST_PASSWORD}).status_code == 409


def test_a06_4_orphaned_message_does_not_crash_server(raw_client):
    with SessionLocal() as db:
        orphan = Message(room_id=999_999, user_id=999_999, text="sierota")
        db.add(orphan)
        db.commit()
        orphan_id = orphan.id
    assert raw_client.delete(f"/messages/{orphan_id}", headers=as_user("ala")).status_code in (403, 404)


def test_a06_4_orphaned_messages_are_archived(client):
    """Wiadomość bez pokoju (awaria między zapisami do dwóch baz) trafia przy archiwizacji do archiwum, niewidoczna."""
    with SessionLocal() as db:
        db.add(Message(room_id=999_999, user_id=1, text="sierota"))
        db.commit()
        assert services.archive_messages(db) == 1
        assert db.query(Message).count() == 0
        assert db.query(ArchivedMessage).one().reason == "usunięty pokój"


# --- A08 Software or Data Integrity Failures -----------------------------------------------------

def test_a08_1_deleted_message_is_kept_for_audit(client):
    msg = make_secret_room(client)
    assert client.delete(f"/messages/{msg['id']}", headers=as_user("prezes")).status_code == 204
    assert client.get("/rooms/zarzad/messages", headers=as_user("prezes")).json() == []  # znika z czatu...
    with SessionLocal() as db:
        kept = db.get(Message, msg["id"])  # ...ale zostaje w bazie, z datą i autorem usunięcia
        assert kept is not None and kept.text == "Plan zwolnień Q1"
        assert kept.deleted_at is not None and kept.deleted_by == kept.user_id


def test_a08_1_author_comes_from_session_not_from_client(client):
    client.post("/rooms/general/join", headers=as_user("ala"))
    res = client.post("/rooms/general/messages", json={"text": "hej", "user": "prezes"}, headers=as_user("ala"))
    assert res.status_code == 422  # nieznane pole odrzucone
    res = client.post("/rooms/general/messages", json={"text": "hej"}, headers={**as_user("ala"), **forged_identity("prezes")})
    assert res.json()["user"] == "ala"


# --- A09 Security Logging and Alerting Failures --------------------------------------------------

def test_a09_1_security_events_are_logged(client, caplog):
    caplog.set_level(logging.INFO)
    client.post("/rooms", json={"name": "tmp"}, headers=as_user("ala"))
    client.delete("/rooms/tmp", headers=as_user("ola"))  # odmowa dostępu
    client.delete("/rooms/tmp", headers=as_user("ala"))  # usunięcie pokoju
    app_logs = " ".join(
        r.getMessage() for r in caplog.records if not r.name.startswith(("httpx", "httpcore", "asyncio"))
    )
    assert "tmp" in app_logs and "ola" in app_logs and "ala" in app_logs


def test_a09_1_failed_login_and_rejected_websocket_are_logged(client, caplog):
    caplog.set_level(logging.INFO)
    client.post("/auth/login", json={"username": "prezes", "password": "Zgaduje-Haslo-1"})
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws/general", headers={"Origin": "https://evil.example"}) as ws:
            ws.receive_json()
    events = [json.loads(r.getMessage())["event"] for r in caplog.records if r.name == "corporatechat.audit"]
    assert "login_failed" in events and "websocket_rejected" in events
    assert all(r.levelno == logging.WARNING for r in caplog.records if r.name == "corporatechat.audit")


def test_a09_1_anonymous_visit_is_not_logged_but_bad_session_is(client, caplog):
    """Zwykła wizyta przed zalogowaniem to nie incydent; nieważny token sesji – tak (mniej szumu w SIEM)."""
    caplog.set_level(logging.INFO)
    client.get("/auth/me")
    assert not [r for r in caplog.records if r.name == "corporatechat.audit"]
    client.get("/auth/me", headers=session_cookie("zgadniety-token"))
    assert [json.loads(r.getMessage())["path"] for r in caplog.records if r.name == "corporatechat.audit"] == ["/auth/me"]


def test_a09_1_message_text_is_not_logged(client, caplog):
    caplog.set_level(logging.INFO)
    msg = make_secret_room(client)
    client.delete(f"/messages/{msg['id']}", headers=as_user("prezes"))
    assert "Plan zwolnień" not in " ".join(r.getMessage() for r in caplog.records)


# --- A10 Mishandling of Exceptional Conditions ---------------------------------------------------

def test_a10_1_concurrent_registration_does_not_crash(raw_client, monkeypatch):
    raw_client.post("/users", json={"username": "wyscig", "password": TEST_PASSWORD})
    real_find_user = services._find_user
    calls = []

    def stale_find_user(db, username):
        # Symulacja równoległego żądania: pierwszy SELECT nie widzi jeszcze rekordu.
        calls.append(username)
        return None if len(calls) == 1 else real_find_user(db, username)

    monkeypatch.setattr(services, "_find_user", stale_find_user)
    res = raw_client.post("/users", json={"username": "wyscig", "password": TEST_PASSWORD})
    assert res.status_code == 409 and len(calls) == 1  # wyścig dotarł do INSERT i został obsłużony


def test_a10_2_unexpected_ws_error_leaves_no_ghost_connection(client, monkeypatch):
    def failing_post_message(*args, **kwargs):
        raise ValueError("symulowana awaria bazy")

    try:
        with client.websocket_connect("/ws/general", headers=as_user("ola")) as ws:
            ws.receive_json()  # system: dołączenie
            monkeypatch.setattr(services, "post_message", failing_post_message)
            ws.send_text("hej")
            ws.receive_json()
    except Exception:
        pass  # sposób zgłoszenia błędu klientowi nie jest tu sprawdzany
    assert "ola" not in main.manager.online_users("general")


def _silent_broad_excepts() -> list[int]:
    """Linie z `except Exception` / gołym `except`, które nie logują błędu."""
    lines = []
    for node in ast.walk(ast.parse(MAIN_SOURCE)):
        if not isinstance(node, ast.ExceptHandler):
            continue
        broad = node.type is None or (isinstance(node.type, ast.Name) and node.type.id in ("Exception", "BaseException"))
        logs = any(
            isinstance(call, ast.Call)
            and isinstance(call.func, ast.Attribute)
            and call.func.attr in ("debug", "info", "warning", "error", "exception", "critical")
            for stmt in node.body
            for call in ast.walk(stmt)
        )
        if broad and not logs:
            lines.append(node.lineno)
    return lines


def test_a10_3_broad_exceptions_are_logged():
    assert _silent_broad_excepts() == []
