import pytest
from starlette.websockets import WebSocketDisconnect

from conftest import as_user


def test_ws_join_history_and_broadcast(client):
    client.post("/rooms/general/join", headers=as_user("ala"))
    client.post("/rooms/general/messages", json={"text": "stara"}, headers=as_user("ala"))

    with client.websocket_connect("/ws/general?username=ola") as ws:
        assert ws.receive_json()["text"] == "stara"
        assert ws.receive_json()["type"] == "system"  # ola dołączyła

        ws.send_text("cześć")
        msg = ws.receive_json()
        assert msg["type"] == "message"
        assert msg["user"] == "ola"
        assert msg["room"] == "general"

        members = {m["username"]: m["online"] for m in client.get("/rooms/general/members").json()}
        assert members == {"ala": False, "ola": True}

        ws.send_text("   ")
        assert ws.receive_json()["type"] == "error"


def test_ws_receives_rest_events(client):
    client.post("/rooms/general/join", headers=as_user("ala"))
    with client.websocket_connect("/ws/general?username=ola") as ws:
        ws.receive_json()  # system: dołączenie
        msg = client.post("/rooms/general/messages", json={"text": "z REST"}, headers=as_user("ala")).json()
        assert ws.receive_json()["id"] == msg["id"]
        client.delete(f"/messages/{msg['id']}", headers=as_user("ala"))
        assert ws.receive_json() == {"type": "deleted", "id": msg["id"]}


def test_ws_room_deleted(client):
    client.post("/rooms", json={"name": "tmp"}, headers=as_user("ala"))
    with client.websocket_connect("/ws/tmp?username=ola") as ws:
        ws.receive_json()  # system: dołączenie
        assert client.delete("/rooms/tmp", headers=as_user("ala")).status_code == 204
        assert ws.receive_json()["type"] == "room_deleted"
        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_json()
        assert exc.value.code == 4410


@pytest.mark.parametrize(
    ("url", "code"),
    [("/ws/nie-ma?username=ala", 4404), ("/ws/general?username=", 4422), ("/ws/general?username=system", 4422)],
)
def test_ws_rejects_bad_input(client, url, code):
    with client.websocket_connect(url) as ws:
        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_json()
        assert exc.value.code == code
