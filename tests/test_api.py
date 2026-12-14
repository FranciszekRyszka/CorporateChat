import pytest

from conftest import TEST_PASSWORD, as_user


def register(client, username, password=TEST_PASSWORD):
    return client.post("/users", json={"username": username, "password": password})


def test_index_served(client):
    res = client.get("/")
    assert res.status_code == 200
    assert "CorporateChat" in res.text
    assert client.get("/static/app.js").status_code == 200
    assert client.get("/static/style.css").status_code == 200


def test_default_rooms(client):
    rooms = {r["name"]: r for r in client.get("/rooms", headers=as_user("ala")).json()}
    assert set(rooms) == {"general", "projekt-alpha", "projekt-beta"}
    assert rooms["general"]["owner"] == "system"
    assert rooms["general"]["private"] is False


def test_register_logs_in(client):
    res = register(client, "ala")
    assert res.status_code == 201
    assert res.json()["username"] == "ala"
    assert "session=" in res.headers["set-cookie"]
    assert client.get("/auth/me").json()["username"] == "ala"  # ciasteczko z rejestracji
    assert register(client, "ala").status_code == 409


def test_login_and_logout(client):
    register(client, "ala")
    client.cookies.clear()
    assert client.get("/auth/me").status_code == 401

    assert client.post("/auth/login", json={"username": "ala", "password": "zle-haslo-123"}).status_code == 401
    res = client.post("/auth/login", json={"username": "ALA", "password": TEST_PASSWORD})  # nick bez względu na wielkość liter
    assert res.status_code == 200 and res.json()["username"] == "ala"
    assert client.get("/auth/me").status_code == 200

    assert client.post("/auth/logout").status_code == 204
    assert client.get("/auth/me").status_code == 401


def test_password_cannot_be_changed_at_login_without_temporary_password(client):
    """`new_password` działa tylko po nadaniu hasła tymczasowego – zwykłe logowanie go nie ignoruje po cichu."""
    register(client, "ala")
    client.cookies.clear()
    res = client.post("/auth/login", json={"username": "ala", "password": TEST_PASSWORD, "new_password": "Inne-Haslo-Ali-99"})
    assert res.status_code == 422 and "hasła tymczasowego" in res.json()["detail"]
    assert "set-cookie" not in res.headers
    assert client.post("/auth/login", json={"username": "ala", "password": TEST_PASSWORD}).status_code == 200
    # Przy złym haśle odpowiedź ta sama co zawsze (bez zdradzania, czy konto istnieje).
    res = client.post("/auth/login", json={"username": "ala", "password": "zle-haslo-123", "new_password": "Inne-Haslo-Ali-99"})
    assert res.status_code == 401


def test_invalid_and_reserved_usernames(client):
    assert register(client, "").status_code == 422
    assert register(client, "zła spacja").status_code == 422
    assert register(client, "x" * 33).status_code == 422
    res = register(client, "system")
    assert res.status_code == 422
    assert isinstance(res.json()["detail"], str)


def test_password_rules(client):
    assert register(client, "ala", "krotkie").status_code == 422
    assert register(client, "ala", "x" * 129).status_code == 422
    assert register(client, "dlugi.nick.ala", "Dlugi.Nick.Ala").status_code == 422  # hasło = nick


@pytest.mark.parametrize(
    ("password", "missing"),
    [
        ("dlugiehaslomalymi", "wielkich liter, cyfr, znaków specjalnych"),
        ("Jedna-wielka-12", "wielkich liter"),
        ("WIELKIE-LITERY-12", "małych liter"),
        ("Tylko-Jedna-Cyfra1", "cyfr"),
        ("BezZnakow1234ab", "znaków specjalnych"),
        ("Spacje To Nie Znaki 12", "znaków specjalnych"),  # spacja nie jest znakiem specjalnym
    ],
    ids=["same-male", "jedna-wielka", "bez-malych", "jedna-cyfra", "bez-specjalnych", "spacje"],
)
def test_password_complexity_is_required(client, password, missing):
    res = register(client, "ala", password)
    assert res.status_code == 422
    assert res.json()["detail"].startswith(f"Za słabe hasło – za mało {missing}.")


def test_complex_password_with_polish_letters_is_accepted(client):
    assert register(client, "ala", "ŻółwieŻyją-12!").status_code == 201


def test_create_room(client):
    res = client.post("/rooms", json={"name": " Nowy-Pokoj ", "description": "opis"}, headers=as_user("ala"))
    assert res.status_code == 201
    body = res.json()
    assert body["name"] == "nowy-pokoj"
    assert body["owner"] == "ala"
    assert body["members"] == 1
    members = client.get("/rooms/nowy-pokoj/members", headers=as_user("ala")).json()
    assert [m["username"] for m in members] == ["ala"]


def test_create_room_validation(client):
    assert client.post("/rooms", json={"name": "ok"}).status_code == 401  # bez logowania
    assert client.post("/rooms", json={"name": "zła nazwa"}, headers=as_user("ala")).status_code == 422
    assert client.post("/rooms", json={"name": "a", "description": "x" * 201}, headers=as_user("ala")).status_code == 422
    assert client.post("/rooms", json={"name": "general"}, headers=as_user("ala")).status_code == 409


def test_delete_room_permissions(client):
    client.post("/rooms", json={"name": "tmp"}, headers=as_user("ala"))
    assert client.delete("/rooms/tmp", headers=as_user("ola")).status_code == 403
    assert client.delete("/rooms/general", headers=as_user("ala")).status_code == 403
    assert client.delete("/rooms/tmp", headers=as_user("ala")).status_code == 204
    assert client.get("/rooms/tmp/messages", headers=as_user("ala")).status_code == 404
    assert client.delete("/rooms/tmp", headers=as_user("ala")).status_code == 404


def test_only_members_can_post(client):
    ala = as_user("ala")
    assert client.post("/rooms/general/messages", json={"text": "hej"}, headers=ala).status_code == 403
    assert client.post("/rooms/general/join", headers=ala).status_code == 200
    res = client.post("/rooms/general/messages", json={"text": "  hej  "}, headers=ala)
    assert res.status_code == 201
    assert res.json()["text"] == "hej"
    assert res.json()["user"] == "ala"


def test_message_validation(client):
    ala = as_user("ala")
    client.post("/rooms/general/join", headers=ala)
    assert client.post("/rooms/general/messages", json={"text": "   "}, headers=ala).status_code == 422
    assert client.post("/rooms/general/messages", json={"text": "x" * 2001}, headers=ala).status_code == 422
    assert client.post("/rooms/nie-ma/messages", json={"text": "x"}, headers=ala).status_code == 404


def test_multiline_message_and_emoji_are_kept(client):
    ala = as_user("ala")
    client.post("/rooms/general/join", headers=ala)
    text = "linia 1\nlinia 2 👩‍💻"  # ZWJ w emoji złożonym zostaje
    assert client.post("/rooms/general/messages", json={"text": text}, headers=ala).json()["text"] == text


def test_history_pagination(client):
    ala = as_user("ala")
    client.post("/rooms/general/join", headers=ala)
    ids = [client.post("/rooms/general/messages", json={"text": f"m{i}"}, headers=ala).json()["id"] for i in range(5)]
    last_two = client.get("/rooms/general/messages?limit=2", headers=ala).json()
    assert [m["id"] for m in last_two] == ids[-2:]
    older = client.get(f"/rooms/general/messages?limit=2&before_id={ids[-2]}", headers=ala).json()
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
    assert client.get("/rooms/zespol/messages", headers=as_user("szef")).json() == []


def test_private_room_invitation(client):
    szef = as_user("szef")
    res = client.post("/rooms", json={"name": "zarzad", "private": True}, headers=szef)
    assert res.status_code == 201 and res.json()["private"] is True
    as_user("ola")  # konto musi istnieć, żeby je zaprosić

    assert "zarzad" not in [r["name"] for r in client.get("/rooms", headers=as_user("ola")).json()]
    assert client.post("/rooms/zarzad/members", json={"username": "ola"}, headers=as_user("ola")).status_code == 403

    added = client.post("/rooms/zarzad/members", json={"username": "ola"}, headers=szef)
    assert added.status_code == 201 and added.json()["username"] == "ola"
    assert "zarzad" in [r["name"] for r in client.get("/rooms", headers=as_user("ola")).json()]
    assert client.post("/rooms/zarzad/messages", json={"text": "dzięki"}, headers=as_user("ola")).status_code == 201

    assert client.post("/rooms/zarzad/members", json={"username": "nikt"}, headers=szef).status_code == 404
