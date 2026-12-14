"""Archiwum wiadomości (archive.db): wiadomości starsze niż ARCHIVE_AFTER_DAYS i wiadomości usuniętych pokoi."""
import json
import logging
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

import main
import services
from conftest import as_user
from database import SessionLocal, archive_engine, messages_engine
from models import ArchivedMessage, Message
from test_admin import ADMIN_PASSWORD, admin_headers, audit_records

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
    assert stats == {"after_days": services.ARCHIVE_AFTER.days, "default_days": services.ARCHIVE_AFTER.days,
                     "min_days": 1, "max_days": 3650, "total": 2, "by_reason": {"wiek": 2}}


# --- Okres archiwizacji ustawiany w panelu administratora ------------------------------------------

def set_archive_days(client, days, **headers):
    return client.put("/admin/api/archive", json={"after_days": days}, headers={**admin_headers(), **headers})


def test_admin_shortens_archive_period(client, caplog):
    caplog.set_level(logging.INFO)
    ids = post_messages("ala", "general", ["sprzed 3 tygodni", "sprzed tygodnia"])
    make_old(ids[:1], timedelta(days=21))
    make_old(ids[1:], timedelta(days=7))
    assert archive() == 0  # domyślnie 30 dni

    res = set_archive_days(client, 14)
    assert res.status_code == 200
    assert res.json()["after_days"] == 14 and res.json()["archived_now"] == 1  # od razu, bez czekania godziny
    assert [(m["text"], m["archived"]) for m in history(client)] == [("sprzed 3 tygodni", True), ("sprzed tygodnia", False)]

    event = next(e for e in audit_records(caplog) if e["event"] == "archive_settings_changed")
    assert (event["user"], event["previous_days"], event["after_days"], event["archived_now"]) == ("szef", 30, 14, 1)


def test_archive_period_is_kept_and_used_later(client):
    assert set_archive_days(client, 14).status_code == 200
    with SessionLocal() as db:
        assert services.archive_after(db) == timedelta(days=14)
    ids = post_messages("ala", "general", ["sprzed 15 dni"])
    make_old(ids, timedelta(days=15))
    with TestClient(main.app):  # ponowne uruchomienie – ustawienie z bazy, nie domyślne 30 dni
        pass
    assert history(client)[0]["archived"] is True
    assert client.get("/admin/api/archive", headers=admin_headers()).json()["after_days"] == 14


def test_longer_period_does_not_restore_archived_messages(client):
    ids = post_messages("ala", "general", ["sprzed 20 dni"])
    make_old(ids, timedelta(days=20))
    assert set_archive_days(client, 14).json()["archived_now"] == 1
    assert set_archive_days(client, 60).json()["archived_now"] == 0
    assert history(client)[0]["archived"] is True  # zostaje w archiwum, tylko do odczytu


@pytest.mark.parametrize("days", [0, -5, 3651, 1.5], ids=["zero", "ujemne", "ponad-10-lat", "ulamek"])
def test_archive_period_out_of_range_is_rejected(client, days):
    res = set_archive_days(client, days)
    assert res.status_code == 422
    assert res.json()["detail"] == "Okres archiwizacji: od 1 do 3650 dni"
    assert client.get("/admin/api/archive", headers=admin_headers()).json()["after_days"] == 30


@pytest.mark.parametrize("days", ["14", True, None], ids=["tekst", "bool", "brak"])
def test_archive_period_must_be_a_number(client, days):
    assert set_archive_days(client, days).status_code == 422


def test_archive_period_change_requires_same_origin(client):
    assert set_archive_days(client, 1, Origin="https://evil.example").status_code == 403
    with SessionLocal() as db:
        assert services.archive_after(db) == services.ARCHIVE_AFTER


def test_corrupted_archive_setting_falls_back_to_default(client):
    with SessionLocal() as db:
        services._save_setting(db, services.ARCHIVE_SETTING, "dwa tygodnie", None)
        assert services.archive_after(db) == services.ARCHIVE_AFTER
        db.get(services.AppSetting, services.ARCHIVE_SETTING).value = json.dumps(0)
        db.commit()
        assert services.archive_after(db) == services.ARCHIVE_AFTER


@pytest.mark.browser
def test_admin_changes_archive_period_in_browser(live_server, open_page):
    ids = post_messages("ala", "general", ["sprzed 20 dni"])
    make_old(ids, timedelta(days=20))
    admin_headers("szef")  # konto administratora z hasłem ADMIN_PASSWORD

    panel = open_page(live_server + "/admin", "panel")
    panel.accept_dialogs = True  # potwierdzenie „trafią do archiwum od razu”
    panel.wait_for_selector("#adminLogin:not(.hidden)")
    panel.fill("#loginUsername", "szef")
    panel.fill("#loginPassword", ADMIN_PASSWORD)
    panel.click("#adminLogin button[type=submit]")
    panel.wait_for_selector("#panel:not(.hidden)")
    panel.wait_for_function("() => document.getElementById('archiveDays').value === '30'")

    panel.fill("#archiveDays", "0")
    panel.click("#saveArchive")
    panel.wait_for_function("() => document.getElementById('archiveResult').textContent.includes('od 1 do 3650 dni')")

    panel.fill("#archiveDays", "14")
    panel.click("#saveArchive")
    panel.wait_for_function("() => document.getElementById('archiveResult').textContent.includes('Przeniesiono teraz: 1')")
    assert "starsze niż 14 dni" in panel.text_content("#archiveInfo")
    assert "W archiwum: 1." in panel.text_content("#archiveInfo")
    with SessionLocal() as db:
        assert services.archive_after(db) == timedelta(days=14)


def test_concurrent_archiving_does_not_fail(client):
    """Zadanie co godzinę i zmiana okresu w panelu mogą archiwizować równocześnie – bez IntegrityError i duplikatów."""
    import threading

    ids = post_messages("ala", "general", [f"m{i}" for i in range(300)])
    make_old(ids)
    start, results, errors = threading.Barrier(4), [], []

    def run():
        start.wait()
        try:
            results.append(archive())
        except Exception as exc:  # noqa: BLE001 – każdy błąd ma oblać test
            errors.append(exc)

    threads = [threading.Thread(target=run) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == []
    with archive_engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM archived_messages")).scalar_one() == 300
    with messages_engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM messages")).scalar_one() == 0
