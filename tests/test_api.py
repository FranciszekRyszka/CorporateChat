from conftest import as_user


def test_index_served(client):
    res = client.get("/")
    assert res.status_code == 200
    assert "CorporateChat" in res.text


def test_default_rooms(client):
    rooms = {r["name"]: r for r in client.get("/rooms").json()}
    assert set(rooms) == {"general", "projekt-alpha", "projekt-beta"}
    assert rooms["general"]["owner"] == "system"


def test_register_user(client):
    res = client.post("/users", json={"username": "ala"})
    assert res.status_code == 200
    assert res.json()["username"] == "ala"
    assert client.post("/users", json={"username": "ala"}).status_code == 200


def test_invalid_and_reserved_usernames(client):
    assert client.post("/users", json={"username": ""}).status_code == 422
    assert client.post("/users", json={"username": "zła spacja"}).status_code == 422
    assert client.post("/users", json={"username": "x" * 33}).status_code == 422
    res = client.post("/users", json={"username": "system"})
    assert res.status_code == 422
    assert isinstance(res.json()["detail"], str)


def test_create_room(client):
    res = client.post("/rooms", json={"name": " Nowy-Pokoj ", "description": "opis"}, headers=as_user("ala"))
    assert res.status_code == 201
    body = res.json()
    assert body["name"] == "nowy-pokoj"
    assert body["owner"] == "ala"
    assert body["members"] == 1
    members = client.get("/rooms/nowy-pokoj/members").json()
    assert [m["username"] for m in members] == ["ala"]


def test_create_room_validation(client):
    assert client.post("/rooms", json={"name": "ok"}).status_code == 422  # brak nicku
    assert client.post("/rooms", json={"name": "zła nazwa"}, headers=as_user("ala")).status_code == 422
    assert client.post("/rooms", json={"name": "a", "description": "x" * 201}, headers=as_user("ala")).status_code == 422
    assert client.post("/rooms", json={"name": "general"}, headers=as_user("ala")).status_code == 409


def test_delete_room_permissions(client):
    client.post("/rooms", json={"name": "tmp"}, headers=as_user("ala"))
    assert client.delete("/rooms/tmp", headers=as_user("ola")).status_code == 403
    assert client.delete("/rooms/general", headers=as_user("ala")).status_code == 403
    assert client.delete("/rooms/tmp", headers=as_user("ala")).status_code == 204
    assert client.get("/rooms/tmp/messages").status_code == 404
    assert client.delete("/rooms/tmp", headers=as_user("ala")).status_code == 404


def test_only_members_can_post(client):
    assert client.post("/rooms/general/messages", json={"text": "hej"}, headers=as_user("ala")).status_code == 403
    assert client.post("/rooms/general/join", headers=as_user("ala")).status_code == 200
    res = client.post("/rooms/general/messages", json={"text": "  hej  "}, headers=as_user("ala"))
    assert res.status_code == 201
    assert res.json()["text"] == "hej"
    assert res.json()["user"] == "ala"


def test_message_validation(client):
    client.post("/rooms/general/join", headers=as_user("ala"))
    assert client.post("/rooms/general/messages", json={"text": "   "}, headers=as_user("ala")).status_code == 422
    assert client.post("/rooms/general/messages", json={"text": "x" * 2001}, headers=as_user("ala")).status_code == 422
    assert client.post("/rooms/nie-ma/messages", json={"text": "x"}, headers=as_user("ala")).status_code == 404


def test_history_pagination(client):
    client.post("/rooms/general/join", headers=as_user("ala"))
    ids = [
        client.post("/rooms/general/messages", json={"text": f"m{i}"}, headers=as_user("ala")).json()["id"]
        for i in range(5)
    ]
    last_two = client.get("/rooms/general/messages?limit=2").json()
    assert [m["id"] for m in last_two] == ids[-2:]
    older = client.get(f"/rooms/general/messages?limit=2&before_id={ids[-2]}").json()
    assert [m["id"] for m in older] == ids[1:3]


def test_delete_message_permissions(client):
    client.post("/rooms", json={"name": "zespol"}, headers=as_user("szef"))
    client.post("/rooms/zespol/join", headers=as_user("ala"))
    client.post("/rooms/zespol/join", headers=as_user("ola"))
    msg1 = client.post("/rooms/zespol/messages", json={"text": "a"}, headers=as_user("ala")).json()["id"]
    msg2 = client.post("/rooms/zespol/messages", json={"text": "b"}, headers=as_user("ala")).json()["id"]

    assert client.delete(f"/messages/{msg1}", headers=as_user("ola")).status_code == 403
    assert client.delete(f"/messages/{msg1}", headers=as_user("ala")).status_code == 204  # autor
    assert client.delete(f"/messages/{msg2}", headers=as_user("szef")).status_code == 204  # właściciel
    assert client.delete(f"/messages/{msg2}", headers=as_user("szef")).status_code == 404
    assert client.get("/rooms/zespol/messages").json() == []
