"""Logika biznesowa i walidacja CorporateChat.

Funkcje zgłaszają DomainError (z kodem HTTP), który main.py zamienia na odpowiedź JSON
albo na kod zamknięcia WebSocketu (4000 + kod HTTP).
"""
import re
from datetime import datetime, timezone

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from models import Message, Room, RoomMember, User

SYSTEM_USER = "system"
DEFAULT_ROOMS = {
    "general": "Ogólne rozmowy całej firmy",
    "projekt-alpha": "Zespół projektu Alpha",
    "projekt-beta": "Zespół projektu Beta",
}
USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,32}$")
ROOM_NAME_RE = re.compile(r"^[a-z0-9_-]{1,32}$")
MAX_DESCRIPTION = 200
MAX_MESSAGE = 2000
DEFAULT_HISTORY = 50


# --- Błędy ---------------------------------------------------------------------------------------

class DomainError(Exception):
    status_code = 400


class ValidationError(DomainError):
    status_code = 422


class NotFound(DomainError):
    status_code = 404


class Forbidden(DomainError):
    status_code = 403


class Conflict(DomainError):
    status_code = 409


# --- Pomocnicze ----------------------------------------------------------------------------------

def iso(dt: datetime) -> str:
    """Data w ISO 8601 z UTC. SQLite gubi strefę czasową, więc naiwne daty traktujemy jako UTC."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


def normalize_username(username: str | None) -> str:
    username = (username or "").strip()
    if not USERNAME_RE.match(username):
        raise ValidationError("Nick: 1-32 znaki, dozwolone litery, cyfry, '.', '-' i '_'")
    return username


def normalize_room_name(name: str | None) -> str:
    name = (name or "").strip().lower()
    if not ROOM_NAME_RE.match(name):
        raise ValidationError("Nazwa pokoju: 1-32 znaki, dozwolone małe litery, cyfry, '-' i '_'")
    return name


def _find_user(db: Session, username: str) -> User | None:
    return db.scalar(select(User).where(User.username == username))


def _find_room(db: Session, name: str) -> Room | None:
    return db.scalar(select(Room).where(Room.name == name))


def get_room(db: Session, name: str) -> Room:
    room = _find_room(db, normalize_room_name(name))
    if room is None:
        raise NotFound("Pokój nie istnieje")
    return room


def _is_member(db: Session, room: Room, user: User) -> bool:
    return db.scalar(
        select(RoomMember.id).where(RoomMember.room_id == room.id, RoomMember.user_id == user.id)
    ) is not None


def _existing_user(db: Session, username: str) -> User:
    """Użytkownik działający w imieniu żądania; nieistniejący nie ma żadnych uprawnień."""
    user = _find_user(db, normalize_username(username))
    if user is None:
        raise Forbidden("Brak uprawnień")
    return user


# --- Inicjalizacja -------------------------------------------------------------------------------

def seed(db: Session) -> None:
    """Tworzy użytkownika `system` i domyślne pokoje (idempotentnie)."""
    system = _find_user(db, SYSTEM_USER)
    if system is None:
        system = User(username=SYSTEM_USER)
        db.add(system)
        db.flush()
    for name, description in DEFAULT_ROOMS.items():
        if _find_room(db, name) is None:
            db.add(Room(name=name, description=description, owner=system))
    db.commit()


# --- Użytkownicy ---------------------------------------------------------------------------------

def get_or_create_user(db: Session, username: str | None) -> User:
    username = normalize_username(username)
    if username.lower() == SYSTEM_USER:
        raise ValidationError(f"Nick '{SYSTEM_USER}' jest zarezerwowany")
    user = _find_user(db, username)
    if user is None:
        user = User(username=username)
        db.add(user)
        db.commit()
    return user


# --- Pokoje --------------------------------------------------------------------------------------

def list_rooms(db: Session) -> list[Room]:
    return list(db.scalars(select(Room).order_by(Room.created_at, Room.id)))


def create_room(db: Session, name: str, description: str | None, username: str) -> Room:
    name = normalize_room_name(name)
    description = (description or "").strip()
    if len(description) > MAX_DESCRIPTION:
        raise ValidationError(f"Opis pokoju może mieć maks. {MAX_DESCRIPTION} znaków")
    user = get_or_create_user(db, username)
    if _find_room(db, name) is not None:
        raise Conflict("Pokój o tej nazwie już istnieje")
    room = Room(name=name, description=description, owner=user)
    room.members.append(RoomMember(user=user))
    db.add(room)
    db.commit()
    return room


def delete_room(db: Session, room_name: str, username: str) -> str:
    room = get_room(db, room_name)
    user = _existing_user(db, username)
    if room.owner_id != user.id:
        raise Forbidden("Tylko właściciel może usunąć pokój")
    name = room.name
    # Wiadomości są w drugiej bazie, więc kaskada w bazie ich nie obejmie.
    db.execute(delete(Message).where(Message.room_id == room.id))
    db.delete(room)
    db.commit()
    return name


def list_members(db: Session, room_name: str) -> list[RoomMember]:
    return list(get_room(db, room_name).members)


def join_room(db: Session, room_name: str, username: str) -> tuple[Room, User]:
    normalize_username(username)  # błędny nick zgłaszamy zanim cokolwiek zapiszemy
    room = get_room(db, room_name)
    user = get_or_create_user(db, username)
    if not _is_member(db, room, user):
        db.add(RoomMember(room=room, user=user))
        db.commit()
    return room, user


# --- Wiadomości ----------------------------------------------------------------------------------

def get_history(
    db: Session, room_name: str, limit: int = DEFAULT_HISTORY, before_id: int | None = None
) -> list[Message]:
    """Ostatnie `limit` wiadomości (opcjonalnie starszych niż `before_id`), od najstarszej."""
    room = get_room(db, room_name)
    query = select(Message).where(Message.room_id == room.id)
    if before_id is not None:
        query = query.where(Message.id < before_id)
    messages = list(db.scalars(query.order_by(Message.id.desc()).limit(limit)))
    messages.reverse()
    return messages


def post_message(db: Session, room_name: str, username: str, text: str | None) -> Message:
    text = (text or "").strip()
    if not text:
        raise ValidationError("Wiadomość nie może być pusta")
    if len(text) > MAX_MESSAGE:
        raise ValidationError(f"Wiadomość może mieć maks. {MAX_MESSAGE} znaków")
    room = get_room(db, room_name)
    user = _existing_user(db, username)
    if not _is_member(db, room, user):
        raise Forbidden("Tylko członkowie pokoju mogą pisać wiadomości")
    message = Message(room_id=room.id, user_id=user.id, text=text)
    db.add(message)
    db.commit()
    return message


def delete_message(db: Session, message_id: int, username: str) -> str:
    message = db.get(Message, message_id)
    if message is None:
        raise NotFound("Wiadomość nie istnieje")
    user = _existing_user(db, username)
    if user.id not in (message.user_id, message.room.owner_id):
        raise Forbidden("Wiadomość może usunąć tylko autor lub właściciel pokoju")
    room_name = message.room.name
    db.delete(message)
    db.commit()
    return room_name


def message_to_dict(message: Message) -> dict:
    return {
        "type": "message",
        "id": message.id,
        "room": message.room.name,
        "user": message.user.username,
        "text": message.text,
        "ts": iso(message.created_at),
    }
