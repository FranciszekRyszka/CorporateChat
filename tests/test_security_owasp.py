"""Testy bezpieczeństwa na podstawie owasp.md (OWASP Top 10:2025).

Każdy test sprawdza zachowanie, którego wymagamy od bezpiecznej aplikacji, a w nazwie ma
identyfikator znaleziska z owasp.md (np. A01-1).

Luki jeszcze nienaprawione są oznaczone `known_vuln(...)` (xfail strict=True):
- dopóki luka istnieje, test kończy się jako "xfailed" i nie psuje zestawu,
- po naprawie test zaczyna przechodzić, pytest zgłasza XPASS(strict) jako błąd,
  co przypomina, żeby zdjąć znacznik i zaktualizować owasp.md.

Uruchomienie samych testów bezpieczeństwa: python -m pytest -m security -rxX
"""
import ast
import logging
import re
from pathlib import Path
from urllib.parse import quote

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import main
import services
from conftest import as_user
from database import SessionLocal
from models import Message

ROOT = Path(__file__).resolve().parents[1]
MAIN_SOURCE = (ROOT / "main.py").read_text(encoding="utf-8")
INDEX_HTML = (ROOT / "static" / "index.html").read_text(encoding="utf-8")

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


def room_names(client) -> list[str]:
    return [r["name"] for r in client.get("/rooms").json()]


# --- A07 Authentication Failures -----------------------------------------------------------------

@known_vuln("A07-1", "tożsamość pochodzi z nagłówka X-Username, bez hasła ani tokenu")
def test_a07_1_rest_identity_header_alone_is_not_accepted(client):
    make_secret_room(client)
    res = client.post("/rooms/zarzad/messages", json={"text": "Zatwierdzam przelew"}, headers=as_user("prezes"))
    assert res.status_code == 401


@known_vuln("A07-1", "tożsamość WebSocketu pochodzi z parametru ?username=")
def test_a07_1_websocket_username_param_alone_is_not_accepted(client):
    make_secret_room(client)
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws/zarzad?username=prezes") as ws:
            ws.receive_json()


# --- A01 Broken Access Control -------------------------------------------------------------------

@known_vuln("A01-1", "_existing_user nie blokuje zastrzeżonego nicku 'system'")
def test_a01_1_system_nick_cannot_delete_default_room(client):
    res = client.delete("/rooms/general", headers=as_user("system"))
    assert res.status_code in (403, 422)
    assert "general" in room_names(client)


@known_vuln("A01-1", "nick 'system' jest właścicielem pokoi domyślnych")
def test_a01_1_system_nick_cannot_delete_messages_in_default_room(client):
    client.post("/rooms/general/join", headers=as_user("ala"))
    msg = client.post("/rooms/general/messages", json={"text": "ważne"}, headers=as_user("ala")).json()
    assert client.delete(f"/messages/{msg['id']}", headers=as_user("system")).status_code in (403, 422)


def test_a01_1_system_nick_cannot_register(client):
    assert client.post("/users", json={"username": "system"}).status_code == 422


@known_vuln("A01-2", "historia i członkowie są dostępni bez tożsamości i członkostwa")
@pytest.mark.parametrize("path", ["/rooms/zarzad/messages", "/rooms/zarzad/members"])
def test_a01_2_room_data_requires_authorization(client, path):
    make_secret_room(client)
    assert client.get(path).status_code in (401, 403)


@known_vuln("A01-2", "dowolny istniejący użytkownik czyta pokoje, do których nie należy")
def test_a01_2_non_member_cannot_read_history(client):
    make_secret_room(client)
    client.post("/users", json={"username": "intruz"})
    res = client.get("/rooms/zarzad/messages", headers=as_user("intruz"))
    assert res.status_code in (401, 403)


@known_vuln("A01-3", "brak pokoi prywatnych - każdy może sam dołączyć do dowolnego pokoju")
def test_a01_3_outsider_cannot_join_private_room(client):
    client.post("/rooms", json={"name": "zarzad", "description": "poufne", "private": True}, headers=as_user("prezes"))
    assert client.post("/rooms/zarzad/join", headers=as_user("intruz")).status_code == 403


def test_a01_4_websocket_same_origin_is_accepted(client):
    with client.websocket_connect("/ws/general?username=ala", headers={"Origin": "http://testserver"}) as ws:
        assert ws.receive_json()["type"] == "system"


@known_vuln("A01-4", "brak weryfikacji nagłówka Origin (Cross-Site WebSocket Hijacking)")
def test_a01_4_websocket_foreign_origin_is_rejected(client):
    make_secret_room(client)
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws/zarzad?username=ofiara", headers={"Origin": "https://evil.example"}) as ws:
            ws.receive_json()  # podatna wersja oddaje tu historię pokoju


@known_vuln("A01-5", "404 dla nieistniejącej i 403 dla cudzej wiadomości zdradza jej istnienie")
def test_a01_5_message_existence_is_not_revealed(client):
    msg = make_secret_room(client)
    client.post("/users", json={"username": "obcy"})
    missing = client.delete("/messages/999999", headers=as_user("obcy")).status_code
    existing = client.delete(f"/messages/{msg['id']}", headers=as_user("obcy")).status_code
    assert missing == existing


# --- A02 Security Misconfiguration ---------------------------------------------------------------

@known_vuln("A02-1", "brak TrustedHostMiddleware - podatność na DNS rebinding")
def test_a02_1_unknown_host_header_is_rejected(client):
    assert client.get("/rooms", headers={"Host": "attacker.example"}).status_code == 400


@known_vuln("A02-2", "brak nagłówków bezpieczeństwa")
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


@known_vuln("A02-3", "dokumentacja API jest publiczna")
@pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json"])
def test_a02_3_api_docs_are_disabled(client, path):
    assert client.get(path).status_code == 404


# --- A03 Software Supply Chain Failures ----------------------------------------------------------

def _requirements(filename: str) -> list[str]:
    lines = [line.split("#")[0].strip() for line in (ROOT / filename).read_text().splitlines()]
    return [line for line in lines if line and not line.startswith("-")]


@known_vuln("A03-1", "zależności bez przypiętych wersji")
@pytest.mark.parametrize("filename", ["requirements.txt", "requirements-dev.txt"])
def test_a03_1_dependencies_are_pinned(filename):
    unpinned = [req for req in _requirements(filename) if not re.search(r"==\s*[\w.]+", req)]
    assert unpinned == []


def test_a03_frontend_loads_no_third_party_code():
    external = re.findall(r"<(?:script|link|iframe)[^>]+(?:src|href)\s*=\s*[\"']?(?:https?:)?//", INDEX_HTML, re.I)
    assert external == []


# --- A04 Cryptographic Failures ------------------------------------------------------------------

def test_a04_1_frontend_uses_wss_over_https():
    assert re.search(r"location\.protocol\s*===\s*[\"']https:[\"']\s*\?\s*[\"']wss[\"']", INDEX_HTML)


def test_a04_1_server_binds_to_localhost_by_default():
    run_calls = [
        node for node in ast.walk(ast.parse(MAIN_SOURCE))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "run"
    ]
    hosts = [kw.value.value for call in run_calls for kw in call.keywords if kw.arg == "host"]
    assert hosts == ["127.0.0.1"]


# --- A05 Injection (XSS: tests/test_security_xss.py) ---------------------------------------------

SQLI_PAYLOADS = ["' OR '1'='1", "general' --", "1; DROP TABLE messages; --", '" OR ""="', "1 UNION SELECT * FROM users"]


@pytest.mark.parametrize("payload", SQLI_PAYLOADS)
def test_a05_sql_injection_payloads_are_harmless(raw_client, payload):
    c = raw_client
    assert c.get(f"/rooms/{quote(payload, safe='')}/messages").status_code in (404, 422)
    assert c.get(f"/rooms/general/messages?before_id={quote(payload)}").status_code == 422
    assert c.post("/users", json={"username": payload}).status_code == 422
    assert c.post("/rooms", json={"name": payload}, headers=as_user("ala")).status_code == 422

    # treść wiadomości trafia do bazy dosłownie i nie narusza tabel
    c.post("/rooms/general/join", headers=as_user("ala"))
    res = c.post("/rooms/general/messages", json={"text": payload}, headers=as_user("ala"))
    assert res.status_code == 201 and res.json()["text"] == payload
    assert [m["text"] for m in c.get("/rooms/general/messages").json()] == [payload]
    assert room_names(c) == list(services.DEFAULT_ROOMS)


def test_a05_no_raw_sql_in_code():
    for path in ["main.py", "services.py", "database.py", "models.py"]:
        source = (ROOT / path).read_text(encoding="utf-8")
        assert not re.search(r"\btext\s*\(\s*f?[\"']", source), path
        assert not re.search(r"\.execute\s*\(\s*(?:f[\"']|[\"'][^\"']*[\"']\s*(?:%|\.format|\+))", source), path


@known_vuln("A05-1", "znaki sterujące Unicode (bidi, zerowej szerokości) są przyjmowane")
@pytest.mark.parametrize("char", ["‮", "⁦", "​"], ids=["RLO", "LRI", "ZWSP"])
def test_a05_1_bidi_and_invisible_chars_are_rejected(client, char):
    client.post("/rooms/general/join", headers=as_user("ala"))
    res = client.post("/rooms/general/messages", json={"text": f"plik{char}gpj.exe"}, headers=as_user("ala"))
    assert res.status_code == 422 or char not in res.json()["text"]


# --- A06 Insecure Design -------------------------------------------------------------------------

@known_vuln("A06-1", "brak rate limitingu")
def test_a06_1_message_flood_is_throttled(client):
    client.post("/rooms/general/join", headers=as_user("spammer"))
    codes = {
        client.post("/rooms/general/messages", json={"text": "x" * 2000}, headers=as_user("spammer")).status_code
        for _ in range(100)
    }
    assert 429 in codes


@known_vuln("A06-1", "brak limitu zakładania kont")
def test_a06_1_mass_account_creation_is_throttled(client):
    codes = {client.post("/users", json={"username": f"bot{i}"}).status_code for i in range(100)}
    assert 429 in codes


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


@known_vuln("A06-2", "synchroniczne zapytania do bazy blokują pętlę zdarzeń")
def test_a06_2_async_handlers_do_not_block_event_loop():
    assert _blocking_calls_in_async_handlers() == []


@known_vuln("A06-3", "nicki rozróżniają wielkość liter")
def test_a06_3_usernames_differing_only_in_case_conflict(client):
    client.post("/users", json={"username": "prezes"})
    assert client.post("/users", json={"username": "Prezes"}).status_code == 409


@known_vuln("A06-4", "osierocona wiadomość (pokój usunięty w drugiej bazie) powoduje błąd 500")
def test_a06_4_orphaned_message_does_not_crash_server(raw_client):
    with SessionLocal() as db:
        orphan = Message(room_id=999_999, user_id=999_999, text="sierota")
        db.add(orphan)
        db.commit()
        orphan_id = orphan.id
    raw_client.post("/users", json={"username": "ala"})
    assert raw_client.delete(f"/messages/{orphan_id}", headers=as_user("ala")).status_code in (403, 404)


# --- A08 Software or Data Integrity Failures -----------------------------------------------------

@known_vuln("A08-1", "wiadomości są usuwane fizycznie, bez śladu do audytu")
def test_a08_1_deleted_message_is_kept_for_audit(client):
    msg = make_secret_room(client)
    assert client.delete(f"/messages/{msg['id']}", headers=as_user("prezes")).status_code == 204
    assert client.get("/rooms/zarzad/messages").json() == []  # znika z czatu...
    with SessionLocal() as db:
        assert db.get(Message, msg["id"]) is not None  # ...ale zostaje w bazie


# --- A09 Security Logging and Alerting Failures --------------------------------------------------

@known_vuln("A09-1", "brak logów zdarzeń bezpieczeństwa")
def test_a09_1_security_events_are_logged(client, caplog):
    caplog.set_level(logging.INFO)
    client.post("/rooms", json={"name": "tmp"}, headers=as_user("ala"))
    client.post("/users", json={"username": "ola"})
    client.delete("/rooms/tmp", headers=as_user("ola"))  # odmowa dostępu
    client.delete("/rooms/tmp", headers=as_user("ala"))  # usunięcie pokoju
    app_logs = " ".join(
        r.getMessage() for r in caplog.records if not r.name.startswith(("httpx", "httpcore", "asyncio"))
    )
    assert "tmp" in app_logs and "ola" in app_logs and "ala" in app_logs


# --- A10 Mishandling of Exceptional Conditions ---------------------------------------------------

@known_vuln("A10-1", "wyścig SELECT-INSERT w get_or_create_user kończy się IntegrityError i 500")
def test_a10_1_concurrent_registration_does_not_crash(raw_client, monkeypatch):
    raw_client.post("/users", json={"username": "wyscig"})
    real_find_user = services._find_user
    calls = []

    def stale_find_user(db, username):
        # Symulacja równoległego żądania: pierwszy SELECT nie widzi jeszcze rekordu.
        calls.append(username)
        return None if len(calls) == 1 else real_find_user(db, username)

    monkeypatch.setattr(services, "_find_user", stale_find_user)
    assert raw_client.post("/users", json={"username": "wyscig"}).status_code in (200, 409)


@known_vuln("A10-2", "nieobsłużony wyjątek w pętli WebSocket zostawia połączenie w menedżerze")
def test_a10_2_unexpected_ws_error_leaves_no_ghost_connection(client, monkeypatch):
    def failing_post_message(*args, **kwargs):
        raise ValueError("symulowana awaria bazy")

    try:
        with client.websocket_connect("/ws/general?username=ola") as ws:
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


@known_vuln("A10-3", "szerokie `except Exception` połykają błędy bez logowania")
def test_a10_3_broad_exceptions_are_logged():
    assert _silent_broad_excepts() == []
