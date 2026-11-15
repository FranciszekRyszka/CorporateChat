from sqlalchemy import inspect, text

from conftest import as_user
from database import messages_engine, users_engine


def test_tables_are_split_between_databases(client):
    assert set(inspect(users_engine).get_table_names()) == {"users", "rooms", "room_members"}
    assert set(inspect(messages_engine).get_table_names()) == {"messages"}
    columns = {c["name"] for c in inspect(messages_engine).get_columns("messages")}
    assert columns == {"id", "user_id", "room_id", "text", "created_at"}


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


def test_deleting_room_removes_its_messages_from_messages_db(client):
    client.post("/rooms", json={"name": "tmp"}, headers=as_user("ala"))
    client.post("/rooms/general/join", headers=as_user("ala"))
    client.post("/rooms/tmp/messages", json={"text": "do usunięcia"}, headers=as_user("ala"))
    client.post("/rooms/general/messages", json={"text": "zostaje"}, headers=as_user("ala"))

    assert client.delete("/rooms/tmp", headers=as_user("ala")).status_code == 204

    with messages_engine.connect() as conn:
        texts = conn.execute(text("SELECT text FROM messages")).scalars().all()
    assert texts == ["zostaje"]

    # Nowy pokój o tej samej nazwie nie przejmuje starej historii.
    client.post("/rooms", json={"name": "tmp"}, headers=as_user("ala"))
    assert client.get("/rooms/tmp/messages").json() == []
