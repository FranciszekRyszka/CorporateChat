import pytest
from starlette.websockets import WebSocketDisconnect

import main
from conftest import as_user, session_cookie


def test_ws_join_history_and_broadcast(client):
    client.post("/rooms/general/join", headers=as_user("ala"))
    client.post("/rooms/general/messages", json={"text": "stara"}, headers=as_user("ala"))

    with client.websocket_connect("/ws/general", headers=as_user("ola")) as ws:
        assert ws.receive_json()["text"] == "stara"
        assert ws.receive_json()["type"] == "system"  # ola dołączyła

        ws.send_text("cześć")
        msg = ws.receive_json()
        assert msg["type"] == "message"
        assert msg["user"] == "ola"
        assert msg["room"] == "general"

        members = {m["username"]: m["online"] for m in client.get("/rooms/general/members", headers=as_user("ola")).json()}
        assert members == {"ala": False, "ola": True}

        ws.send_text("   ")
        assert ws.receive_json()["type"] == "error"
        ws.send_bytes(b"binarne")
        assert ws.receive_json()["type"] == "error"


def test_ws_receives_rest_events(client):
    client.post("/rooms/general/join", headers=as_user("ala"))
    with client.websocket_connect("/ws/general", headers=as_user("ola")) as ws:
        ws.receive_json()  # system: dołączenie
        msg = client.post("/rooms/general/messages", json={"text": "z REST"}, headers=as_user("ala")).json()
        assert ws.receive_json()["id"] == msg["id"]
        client.delete(f"/messages/{msg['id']}", headers=as_user("ala"))
        assert ws.receive_json() == {"type": "deleted", "id": msg["id"]}


def test_ws_room_deleted(client):
    client.post("/rooms", json={"name": "tmp"}, headers=as_user("ala"))
    with client.websocket_connect("/ws/tmp", headers=as_user("ola")) as ws:
        ws.receive_json()  # system: dołączenie
        assert client.delete("/rooms/tmp", headers=as_user("ala")).status_code == 204
        assert ws.receive_json()["type"] == "room_deleted"
        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_json()
        assert exc.value.code == 4410


def test_ws_closed_after_logout(client):
    ola = as_user("ola")
    with client.websocket_connect("/ws/general", headers=ola) as ws:
        ws.receive_json()  # system: dołączenie
        assert client.post("/auth/logout", headers=ola).status_code == 204
        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_json()
        assert exc.value.code == 4401


def test_ws_session_ended_while_joining_is_closed(client, monkeypatch):
    """Wylogowanie lub blokada konta między sprawdzeniem sesji a rejestracją połączenia: close_session go nie widzi,
    więc połączenie musi zostać zamknięte przy ponownym sprawdzeniu – inaczej dostawałoby wiadomości z pokoju."""
    ola = as_user("ola")
    join = main._join_over_websocket

    def join_then_session_ends(token, room):
        joined = join(token, room)
        main._delete_session(token)  # np. blokada konta przez administratora w tej samej chwili
        return joined

    monkeypatch.setattr(main, "_join_over_websocket", join_then_session_ends)
    with client.websocket_connect("/ws/general", headers=ola) as ws:
        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_json()
        assert exc.value.code == 4401
    assert main.manager.online_users("general") == set()


@pytest.mark.parametrize(
    ("url", "user", "code"),
    [
        ("/ws/nie-ma", "ala", 4404),
        ("/ws/general", None, 4401),           # bez sesji
        ("/ws/general", "nieważny-token", 4401),
    ],
    ids=["missing-room", "no-session", "invalid-session"],
)
def test_ws_rejects_bad_input(client, url, user, code):
    if user is None:
        headers = {}
    elif user == "nieważny-token":
        headers = session_cookie("nieistniejacy-token")
    else:
        headers = as_user(user)
    with client.websocket_connect(url, headers=headers) as ws:
        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_json()
        assert exc.value.code == code
