"""Archiwum wiadomości (archive.db): wiadomości starsze niż ARCHIVE_AFTER_DAYS i wiadomości usuniętych pokoi."""
from datetime import timedelta

from fastapi.testclient import TestClient
from sqlalchemy import text

import main
import services
from conftest import as_user
from database import SessionLocal, archive_engine, messages_engine
from models import ArchivedMessage, Message
from test_admin import admin_headers

OLD = services.ARCHIVE_AFTER + timedelta(days=1)


def post_messages(username: str, room: str, texts: list[str]) -> list[int]:
    """Wiadomości zapisane tą samą logiką co API, bez limitu wiadomości HTTP."""
    as_user(username)
    with SessionLocal() as db:
        user = services._find_user(db, username)
        services.join_room(db, user.id, room)
        return [services.post_message(db, user.id, room, t).id for t in texts]


def make_old(ids: list[int], age: timedelta = OLD) -> None:
    """Przestawia datę wysłania wiadomości w przeszłość (SQLite trzyma czas UTC bez strefy)."""
    when = (services.utcnow() - age).strftime("%Y-%m-%d %H:%M:%S.%f")
    with messages_engine.begin() as conn:
        for message_id in ids:
            conn.execute(text("UPDATE messages SET created_at = :when WHERE id = :id"), {"when": when, "id": message_id})


def archive() -> int:
    with SessionLocal() as db:
        return services.archive_messages(db)


def history(client, room="general", username="ala", **params) -> list[dict]:
    res = client.get(f"/rooms/{room}/messages", params=params, headers=as_user(username))
    assert res.status_code == 200, res.json()
    return res.json()


def test_old_messages_are_archived_and_stay_readable(client):
    ids = post_messages("ala", "general", ["stara 1", "stara 2", "nowa"])
    make_old(ids[:2])
    assert archive() == 2

    with messages_engine.connect() as conn:
        assert conn.execute(text("SELECT text FROM messages")).scalars().all() == ["nowa"]
    with archive_engine.connect() as conn:
        rows = conn.execute(text("SELECT id, text, username, room_name, reason FROM archived_messages ORDER BY id")).all()
    assert [(r.id, r.text, r.username, r.room_name, r.reason) for r in rows] == [
        (ids[0], "stara 1", "ala", "general", "wiek"), (ids[1], "stara 2", "ala", "general", "wiek")]

    shown = history(client)
    assert [(m["text"], m["archived"]) for m in shown] == [("stara 1", True), ("stara 2", True), ("nowa", False)]


def test_messages_younger_than_threshold_stay(client):
    ids = post_messages("ala", "general", ["prawie stara"])
    make_old(ids, services.ARCHIVE_AFTER - timedelta(hours=1))
    assert archive() == 0
    assert history(client)[0]["archived"] is False


def test_load_older_crosses_archive_boundary(client):
    ids = post_messages("ala", "general", [f"m{i}" for i in range(60)])
    make_old(ids[:40])
    assert archive() == 40
    first_page = history(client, limit=50)
    assert [m["id"] for m in first_page] == ids[10:]  # 30 z archiwum + 20 bieżących, w jednej kolejności
    older = history(client, limit=50, before_id=first_page[0]["id"])
    assert [m["id"] for m in older] == ids[:10] and all(m["archived"] for m in older)


def test_archived_messages_are_read_only(client):
    ids = post_messages("ala", "general", ["stara"])
    make_old(ids)
    archive()
    assert client.delete(f"/messages/{ids[0]}", headers=as_user("ala")).status_code == 404
    assert history(client)[0]["text"] == "stara"


def test_archived_messages_are_sent_over_websocket(client):
    ids = post_messages("ala", "general", ["stara", "nowa"])
    make_old(ids[:1])
    archive()
    with client.websocket_connect("/ws/general", headers=as_user("ala")) as ws:
        frames = [ws.receive_json(), ws.receive_json()]
    assert [(f["text"], f["archived"]) for f in frames] == [("stara", True), ("nowa", False)]


def test_deleted_messages_stay_hidden_in_archive(client):
    ids = post_messages("ala", "general", ["usunięta", "zostaje"])
    assert client.delete(f"/messages/{ids[0]}", headers=as_user("ala")).status_code == 204
    make_old(ids)
    assert archive() == 2
    assert [m["text"] for m in history(client)] == ["zostaje"]


def test_private_room_deletion_archives_messages_invisibly(client):
    szef = as_user("szef")
    client.post("/rooms", json={"name": "zarzad", "private": True}, headers=szef)
    ids = post_messages("szef", "zarzad", ["stara poufna", "nowa poufna"])
    make_old(ids[:1])
    archive()  # pierwsza już w archiwum z powodu wieku

    assert client.delete("/rooms/zarzad", headers=szef).status_code == 204
    with messages_engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM messages")).scalar_one() == 0
    with archive_engine.connect() as conn:
        rows = dict(conn.execute(text("SELECT text, reason FROM archived_messages")).all())
    assert rows == {"stara poufna": "wiek", "nowa poufna": "usunięty pokój"}

    # Nowy pokój o tej samej nazwie ma nowe id – żadna z archiwalnych wiadomości nie jest w nim widoczna.
    client.post("/rooms", json={"name": "zarzad", "private": True}, headers=szef)
    assert history(client, room="zarzad", username="szef") == []


def test_archiving_survives_crash_between_databases(client):
    """Awaria po zapisie do archiwum, a przed usunięciem z bazy wiadomości: wiadomość jest w obu miejscach."""
    ids = post_messages("ala", "general", ["w dwóch bazach"])
    make_old(ids)
    with SessionLocal() as db:
        message = db.get(Message, ids[0])
        db.add(ArchivedMessage(id=message.id, user_id=message.user_id, username="ala", room_id=message.room_id,
                               room_name="general", text=message.text, created_at=message.created_at, reason="wiek"))
        db.commit()
    assert [m["text"] for m in history(client)] == ["w dwóch bazach"]  # pokazana raz
    assert archive() == 1  # kolejne uruchomienie dokańcza przeniesienie bez błędu
    with messages_engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM messages")).scalar_one() == 0
    with archive_engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM archived_messages")).scalar_one() == 1


def test_messages_are_archived_at_startup(client):
    ids = post_messages("ala", "general", ["sprzed miesiąca"])
    make_old(ids)
    with TestClient(main.app):  # ponowne uruchomienie aplikacji
        pass
    with archive_engine.connect() as conn:
        assert conn.execute(text("SELECT text FROM archived_messages")).scalars().all() == ["sprzed miesiąca"]


def test_admin_sees_archive_statistics(client):
    ids = post_messages("ala", "general", ["a", "b"])
    make_old(ids)
    archive()
    stats = client.get("/admin/api/archive", headers=admin_headers()).json()
    assert stats == {"after_days": services.ARCHIVE_AFTER.days, "total": 2, "by_reason": {"wiek": 2}}
