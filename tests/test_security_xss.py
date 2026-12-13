"""Testy Cross-Site Scripting (OWASP A05:2025 Injection, CWE-79).

Scenariusz: atakujący zapisuje w czacie złośliwy JavaScript (wiadomość, opis pokoju, nick, nazwa
pokoju), który miałby się wykonać w przeglądarkach innych użytkowników - przy wczytaniu historii
(stored XSS) albo od razu po rozesłaniu wiadomości przez WebSocket.

Trzy warstwy:
1. API - dane są zapisywane i zwracane dosłownie, ale tylko jako JSON, nigdy jako HTML.
2. Statyczna analiza frontendu - brak niebezpiecznych miejsc wstawiania danych do DOM.
3. Prawdziwa przeglądarka (Playwright) - payloady wyświetlone u ofiary się nie wykonują.
   Testy przeglądarkowe są pomijane, gdy brak Playwrighta lub przeglądarki
   (Chromium z `playwright install chromium`, Edge albo Chrome).
"""
import re
from pathlib import Path
from urllib.parse import quote

import httpx
import pytest

import services
from conftest import TEST_PASSWORD, as_user
from database import SessionLocal

ROOT = Path(__file__).resolve().parents[1]
INDEX_HTML = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
ADMIN_HTML = (ROOT / "static" / "admin.html").read_text(encoding="utf-8")
# Cały JavaScript frontendu: czat (app.js), panel administratora (admin.js) i ewentualne skrypty inline w HTML.
INDEX_JS = "\n".join(
    [(ROOT / "static" / name).read_text(encoding="utf-8") for name in ("app.js", "admin.js")]
    + re.findall(r"<script[^>]*>(.*?)</script>", INDEX_HTML + ADMIN_HTML, re.S)
)

pytestmark = pytest.mark.security

# Udany payload ustawia top.__xss (działa też z wnętrza iframe), zamiast wywoływać alert().
MARK = "top.__xss=(top.__xss||0)+1"
XSS_PAYLOADS = [
    f"<script>{MARK}</script>",
    f'<img src=x onerror="{MARK}">',
    f'<svg onload="{MARK}"></svg>',
    f'<iframe srcdoc="<script>{MARK}</script>"></iframe>',
    f'<details open ontoggle="{MARK}">x</details>',
    f'"><img src=x onerror="{MARK}">',
    f'</span><img src=x onerror="{MARK}">',
    f'<a href="javascript:{MARK}">kliknij</a>',
    f'<input autofocus onfocus="{MARK}">',
    "${" + MARK + "}",
    "{{constructor.constructor('" + MARK + "')()}}",
]
PAYLOAD_IDS = [f"p{i}" for i in range(len(XSS_PAYLOADS))]
INJECTED_ELEMENTS = "script, img, svg, iframe, details, a, input"


def is_json(response) -> bool:
    return response.headers["content-type"].startswith("application/json")


# --- 1. API ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("payload", XSS_PAYLOADS, ids=PAYLOAD_IDS)
def test_xss_message_is_stored_verbatim_and_served_as_json(client, payload):
    attacker = as_user("atakujacy")
    client.post("/rooms/general/join", headers=attacker)
    res = client.post("/rooms/general/messages", json={"text": payload}, headers=attacker)
    assert res.status_code == 201 and is_json(res)
    history = client.get("/rooms/general/messages", headers=attacker)
    assert is_json(history)
    assert history.json()[-1]["text"] == payload  # bez zmian - kodowanie to zadanie warstwy wyświetlania


@pytest.mark.parametrize("payload", XSS_PAYLOADS, ids=PAYLOAD_IDS)
def test_xss_message_over_websocket_is_delivered_as_data(client, payload):
    with client.websocket_connect("/ws/general", headers=as_user("ofiara")) as victim:
        victim.receive_json()  # system: dołączenie ofiary
        with client.websocket_connect("/ws/general", headers=as_user("atakujacy")) as attacker:
            victim.receive_json()  # system: dołączenie atakującego
            attacker.receive_json()
            attacker.send_text(payload)
            msg = victim.receive_json()
    assert msg["type"] == "message" and msg["text"] == payload


@pytest.mark.parametrize("payload", XSS_PAYLOADS, ids=PAYLOAD_IDS)
def test_xss_in_username_is_rejected(client, payload):
    assert client.post("/users", json={"username": payload, "password": TEST_PASSWORD}).status_code == 422
    assert client.post("/auth/login", json={"username": payload, "password": TEST_PASSWORD}).status_code == 401


@pytest.mark.parametrize("payload", XSS_PAYLOADS, ids=PAYLOAD_IDS)
def test_xss_in_websocket_username_is_ignored(client, payload):
    """Nick z adresu WebSocketu nie trafia nigdzie – tożsamość i nick pochodzą z sesji."""
    with client.websocket_connect(f"/ws/general?username={quote(payload)}", headers=as_user("ofiara")) as ws:
        joined = ws.receive_json()
    assert joined["text"] == "ofiara dołączył(a) do #general"
    assert payload not in str(joined)


@pytest.mark.parametrize("payload", XSS_PAYLOADS, ids=PAYLOAD_IDS)
def test_xss_in_room_name_is_rejected(client, payload):
    assert client.post("/rooms", json={"name": payload}, headers=as_user("ala")).status_code == 422


def test_xss_in_room_description_is_served_as_json(client):
    payload = XSS_PAYLOADS[1]
    res = client.post("/rooms", json={"name": "xss", "description": payload}, headers=as_user("atakujacy"))
    assert res.status_code == 201 and res.json()["description"] == payload
    rooms = client.get("/rooms", headers=as_user("ofiara"))
    assert is_json(rooms)
    assert any(r["description"] == payload for r in rooms.json())


@pytest.mark.parametrize(
    "path",
    [
        "/rooms/{p}/messages",
        "/rooms/general/messages?limit={p}",
        "/rooms/general/messages?before_id={p}",
        "/rooms/{p}/members",
        "/messages/{p}",
    ],
)
def test_xss_reflected_in_errors_only_as_json(client, path):
    url = path.format(p=quote(XSS_PAYLOADS[0], safe=""))
    method = "DELETE" if url.startswith("/messages/") else "GET"
    res = client.request(method, url, headers=as_user("ala"))  # zalogowany, żeby dotrzeć do walidacji
    assert res.status_code >= 400
    assert is_json(res)  # przeglądarka nie zinterpretuje odbitego payloadu jako HTML


def test_xss_index_does_not_reflect_query_string(client):
    res = client.get("/?q=" + quote(XSS_PAYLOADS[0]))
    assert XSS_PAYLOADS[0] not in res.text and MARK not in res.text


# --- 2. Statyczna analiza frontendu ---------------------------------------------------------------

DANGEROUS_SINKS = {
    "innerHTML/outerHTML z danymi": r"\.(?:inner|outer)HTML\s*\+?=(?!\s*([\"'])\1\s*;)",
    "insertAdjacentHTML": r"\binsertAdjacentHTML\s*\(",
    "document.write": r"\bdocument\.write(?:ln)?\s*\(",
    "eval": r"\beval\s*\(",
    "new Function": r"\bnew\s+Function\s*\(",
    "setTimeout/setInterval z kodem w napisie": r"\bset(?:Timeout|Interval)\s*\(\s*[\"'`]",
    "srcdoc": r"\.srcdoc\s*=",
    "createContextualFragment": r"\bcreateContextualFragment\s*\(",
    "DOMParser.parseFromString": r"\bparseFromString\s*\(",
    "jQuery .html()": r"\.html\s*\(",
    "href/src z danymi": r"\.(?:href|src|action)\s*=",
    "setAttribute dla on*/href/src": r"\bsetAttribute\s*\(\s*[\"'](?:on|href|src)",
    "outerHTML/innerHTML w szablonie": r"`[^`]*<[a-z][^`]*\$\{",
}


@pytest.mark.parametrize("sink", DANGEROUS_SINKS, ids=list(DANGEROUS_SINKS))
def test_xss_frontend_has_no_dangerous_dom_sink(sink):
    matches = [m.group(0) for m in re.finditer(DANGEROUS_SINKS[sink], INDEX_JS)]
    assert matches == [], f"{sink}: {matches}"


def test_xss_frontend_renders_user_data_as_text():
    # Dane z serwera trafiają do DOM przez textContent / createTextNode, a nie jako HTML.
    # u.username, a.username, config.* – panel administratora (nicki użytkowników, ustawienia dostawcy).
    for field in ["m.text", "m.user", "r.name", "r.description", "m.username", "u.username", "a.username",
                  "config.provider_name", "config.issuer", "config.callback_url"]:
        uses = re.findall(rf"[^\n]*\b{re.escape(field)}\b[^\n]*", INDEX_JS)
        assert uses, field
        for line in uses:
            assert "innerHTML" not in line and "insertAdjacentHTML" not in line, line


@pytest.mark.parametrize("html", [INDEX_HTML, ADMIN_HTML], ids=["index.html", "admin.html"])
def test_xss_frontend_has_no_inline_event_handlers_in_markup(html):
    markup = re.sub(r"<script[^>]*>.*?</script>", "", html, flags=re.S)
    assert not re.search(r"<[^>]+\son[a-z]+\s*=", markup, re.I)


# --- 3. Prawdziwa przeglądarka (Playwright) -------------------------------------------------------

def enter_room(page, nick: str, room: str) -> None:
    """Logowanie przez formularz (konto z hasłem TEST_PASSWORD) i wejście do pokoju."""
    as_user(nick)  # zakłada konto, jeśli go nie ma
    page.fill("#username", nick)
    page.fill("#password", TEST_PASSWORD)
    page.click("#loginBtn")
    page.locator("#rooms li", has_text=f"#{room}").first.click()
    page.wait_for_function("() => !document.getElementById('text').disabled")


def seed_messages(nick: str, room: str, texts: list[str]) -> None:
    """Zapisuje wiadomości z pominięciem limitu wiadomości HTTP, tą samą logiką co API."""
    as_user(nick)
    with SessionLocal() as db:
        user = services._find_user(db, nick)
        services.join_room(db, user.id, room)
        for text in texts:
            services.post_message(db, user.id, room, text)


def assert_not_executed(page) -> None:
    page.wait_for_timeout(500)  # czas na onerror/onload/ontoggle/autofocus
    assert page.evaluate("() => window.__xss") is None, "payload XSS wykonał się w przeglądarce"
    assert page.dialogs == []
    assert page.locator(f"#messages :is({INJECTED_ELEMENTS})").count() == 0
    assert page.locator(f"header :is({INJECTED_ELEMENTS}), #rooms :is({INJECTED_ELEMENTS})").count() == 0


def wait_for_messages(page, count: int) -> None:
    page.wait_for_function(f"() => document.querySelectorAll('#messages .msg.message').length >= {count}")


def message_texts(page) -> str:
    return "\n".join(page.locator("#messages .msg.message .body").all_text_contents())


@pytest.mark.browser
def test_xss_stored_in_history_does_not_execute_for_victim(live_server, open_page):
    with httpx.Client(base_url=live_server) as api:
        attacker = as_user("atakujacy")
        api.post("/rooms/general/join", headers=attacker)
        for payload in XSS_PAYLOADS:
            assert api.post("/rooms/general/messages", json={"text": payload}, headers=attacker).status_code == 201

    victim = open_page(live_server, "ofiara")
    enter_room(victim, "ofiara", "general")
    wait_for_messages(victim, len(XSS_PAYLOADS))
    assert_not_executed(victim)
    shown = message_texts(victim)
    assert all(payload in shown for payload in XSS_PAYLOADS)  # wyświetlone dosłownie, jako tekst


@pytest.mark.browser
def test_xss_sent_live_over_websocket_does_not_execute(live_server, open_page):
    victim = open_page(live_server, "ofiara")
    enter_room(victim, "ofiara", "general")
    attacker = open_page(live_server, "atakujacy")
    enter_room(attacker, "atakujacy", "general")

    for payload in XSS_PAYLOADS:
        attacker.fill("#text", payload)
        attacker.press("#text", "Enter")

    for page in (victim, attacker):
        wait_for_messages(page, len(XSS_PAYLOADS))
        assert_not_executed(page)
    shown = message_texts(victim)
    assert all(payload in shown for payload in XSS_PAYLOADS)


@pytest.mark.browser
def test_xss_in_room_description_does_not_execute(live_server, open_page):
    payload = XSS_PAYLOADS[1]
    with httpx.Client(base_url=live_server) as api:
        res = api.post("/rooms", json={"name": "xss", "description": payload}, headers=as_user("atakujacy"))
        assert res.status_code == 201

    victim = open_page(live_server, "ofiara")
    enter_room(victim, "ofiara", "xss")
    assert_not_executed(victim)
    assert victim.locator("#desc").text_content() == payload
    assert victim.locator("#rooms li", has_text="#xss").get_attribute("title") == payload


@pytest.mark.browser
def test_xss_in_older_history_page_does_not_execute(live_server, open_page):
    """Ścieżka "Załaduj starsze" wstawia wiadomości innym kodem niż bieżący czat."""
    # 50 wypełniaczy wypycha payloady poza pierwszą stronę historii.
    seed_messages("atakujacy", "general", XSS_PAYLOADS + [f"wypełniacz {i}" for i in range(50)])

    victim = open_page(live_server, "ofiara")
    enter_room(victim, "ofiara", "general")
    wait_for_messages(victim, 50)
    victim.click("#loadOlder")
    wait_for_messages(victim, 50 + len(XSS_PAYLOADS))
    assert_not_executed(victim)
    assert all(payload in message_texts(victim) for payload in XSS_PAYLOADS)
