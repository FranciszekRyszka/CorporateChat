from argon2 import PasswordHasher, extract_parameters
from sqlalchemy import inspect, text

from conftest import TEST_PASSWORD, as_user
from database import archive_engine, messages_engine, users_engine
from security import PASSWORD_HASH_PARAMETERS


def test_tables_are_split_between_databases(client):
    assert set(inspect(users_engine).get_table_names()) == {
        "users", "user_identities", "sessions", "rooms", "room_members",
        "admins", "admin_sessions", "admin_setup_keys", "app_settings", "user_blocks", "temporary_passwords",
    }
    assert set(inspect(messages_engine).get_table_names()) == {"messages"}
    columns = {c["name"] for c in inspect(messages_engine).get_columns("messages")}
    assert columns == {"id", "user_id", "room_id", "text", "created_at", "deleted_at", "deleted_by"}
    assert set(inspect(archive_engine).get_table_names()) == {"archived_messages"}


def test_message_stored_with_user_and_room_ids(client):
    client.post("/rooms/general/join", headers=as_user("ala"))
    msg = client.post("/rooms/general/messages", json={"text": "hej"}, headers=as_user("ala")).json()

    with users_engine.connect() as conn:
        user_id = conn.execute(text("SELECT id FROM users WHERE username = 'ala'")).scalar_one()
        room_id = conn.execute(text("SELECT id FROM rooms WHERE name = 'general'")).scalar_one()
    with messages_engine.connect() as conn:
        row = conn.execute(text("SELECT user_id, room_id, text, created_at FROM messages WHERE id = :id"),
                           {"id": msg["id"]}).one()
    assert (row.user_id, row.room_id, row.text) == (user_id, room_id, "hej")
    assert row.created_at is not None


def test_deleting_room_moves_its_messages_to_archive(client):
    ala = as_user("ala")
    client.post("/rooms", json={"name": "tmp"}, headers=ala)
    client.post("/rooms/general/join", headers=ala)
    client.post("/rooms/tmp/messages", json={"text": "do usunięcia"}, headers=ala)
    client.post("/rooms/general/messages", json={"text": "zostaje"}, headers=ala)

    assert client.delete("/rooms/tmp", headers=ala).status_code == 204

    with messages_engine.connect() as conn:
        current = conn.execute(text("SELECT text FROM messages")).scalars().all()
    with archive_engine.connect() as conn:
        archived = conn.execute(text("SELECT text, room_name, reason, deleted_at FROM archived_messages")).all()
    assert current == ["zostaje"]
    assert [(a.text, a.room_name, a.reason) for a in archived] == [("do usunięcia", "tmp", "usunięty pokój")]
    assert archived[0].deleted_at is not None  # zachowana do audytu (owasp.md A08-1), oznaczona jako usunięta

    # Nowy pokój o tej samej nazwie dostaje nowe id i nie przejmuje starej historii.
    client.post("/rooms", json={"name": "tmp"}, headers=ala)
    assert client.get("/rooms/tmp/messages", headers=ala).json() == []


def test_session_token_is_stored_only_as_hash(client):
    cookie = as_user("ala")["Cookie"]
    token = cookie.split("=", 1)[1]
    with users_engine.connect() as conn:
        stored = conn.execute(text("SELECT token_hash FROM sessions")).scalars().all()
        password_hash = conn.execute(text("SELECT password_hash FROM users WHERE username = 'ala'")).scalar_one()
    assert token not in stored and len(stored) == 1 and len(stored[0]) == 64
    assert password_hash.startswith("$argon2id$")


def stored_password_hash(username: str) -> str:
    with users_engine.connect() as conn:
        return conn.execute(text("SELECT password_hash FROM users WHERE username = :u"), {"u": username}).scalar_one()


def test_registration_stores_salted_argon2id_hash(client):
    for username in ("ala", "ola"):  # to samo hasło u dwóch osób
        assert client.post("/users", json={"username": username, "password": TEST_PASSWORD}).status_code == 201
    ala, ola = stored_password_hash("ala"), stored_password_hash("ola")

    assert ala != ola  # każdy hash ma własną losową sól
    assert TEST_PASSWORD not in ala
    assert extract_parameters(ala) == PASSWORD_HASH_PARAMETERS  # Argon2id, 64 MiB, t=3, p=4
    assert PasswordHasher().verify(ala, TEST_PASSWORD)


def test_weak_password_hash_is_upgraded_on_login(client):
    weak_hash = PasswordHasher(time_cost=1, memory_cost=8192, parallelism=1).hash(TEST_PASSWORD)
    client.post("/users", json={"username": "ala", "password": TEST_PASSWORD})
    with users_engine.begin() as conn:
        conn.execute(text("UPDATE users SET password_hash = :h WHERE username = 'ala'"), {"h": weak_hash})

    # Nieudane logowanie niczego nie zmienia.
    assert client.post("/auth/login", json={"username": "ala", "password": "Zle-Haslo-2026"}).status_code == 401
    assert stored_password_hash("ala") == weak_hash

    assert client.post("/auth/login", json={"username": "ala", "password": TEST_PASSWORD}).status_code == 200
    upgraded = stored_password_hash("ala")
    assert upgraded != weak_hash
    assert extract_parameters(upgraded) == PASSWORD_HASH_PARAMETERS
    # Po przeliczeniu hasło nadal działa, a kolejne logowanie nie zmienia już hasha.
    assert client.post("/auth/login", json={"username": "ala", "password": TEST_PASSWORD}).status_code == 200
    assert stored_password_hash("ala") == upgraded
