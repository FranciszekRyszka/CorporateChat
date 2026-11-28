from sqlalchemy import inspect, text

from conftest import as_user
from database import messages_engine, users_engine


def test_tables_are_split_between_databases(client):
    assert set(inspect(users_engine).get_table_names()) == {
        "users", "user_identities", "sessions", "rooms", "room_members",
        "admins", "admin_sessions", "admin_setup_keys", "app_settings",
    }
    assert set(inspect(messages_engine).get_table_names()) == {"messages"}
    columns = {c["name"] for c in inspect(messages_engine).get_columns("messages")}
    assert columns == {"id", "user_id", "room_id", "text", "created_at", "deleted_at", "deleted_by"}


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


def test_deleting_room_hides_its_messages_in_messages_db(client):
    ala = as_user("ala")
    client.post("/rooms", json={"name": "tmp"}, headers=ala)
    client.post("/rooms/general/join", headers=ala)
    client.post("/rooms/tmp/messages", json={"text": "do usunięcia"}, headers=ala)
    client.post("/rooms/general/messages", json={"text": "zostaje"}, headers=ala)

    assert client.delete("/rooms/tmp", headers=ala).status_code == 204

    with messages_engine.connect() as conn:
        visible = conn.execute(text("SELECT text FROM messages WHERE deleted_at IS NULL")).scalars().all()
        archived = conn.execute(text("SELECT text FROM messages WHERE deleted_at IS NOT NULL")).scalars().all()
    assert visible == ["zostaje"]
    assert archived == ["do usunięcia"]  # zachowana do audytu (owasp.md A08-1)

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
