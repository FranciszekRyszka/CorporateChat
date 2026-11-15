"""Modele ORM.

Baza użytkowników: users, rooms, room_members.
Baza wiadomości: messages (user_id, room_id, treść, czas wysłania).

Wiadomości są w osobnej bazie, więc messages.user_id i messages.room_id nie mają kluczy obcych
(baza nie może ich sprawdzić). Spójność pilnuje services.py, np. usuwając wiadomości razem z pokojem.
"""
from datetime import datetime, timezone

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from database import MessagesBase, UsersBase


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


# --- Baza użytkowników ---------------------------------------------------------------------------

class User(UsersBase):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(32), unique=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    memberships: Mapped[list["RoomMember"]] = relationship(back_populates="user", cascade="all, delete-orphan")


class Room(UsersBase):
    __tablename__ = "rooms"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(32), unique=True, index=True)
    description: Mapped[str] = mapped_column(String(200), default="")
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    owner: Mapped[User] = relationship()
    members: Mapped[list["RoomMember"]] = relationship(
        back_populates="room", cascade="all, delete-orphan", order_by="RoomMember.joined_at"
    )


class RoomMember(UsersBase):
    __tablename__ = "room_members"
    __table_args__ = (UniqueConstraint("room_id", "user_id", name="uq_room_member"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    room_id: Mapped[int] = mapped_column(ForeignKey("rooms.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    joined_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    room: Mapped[Room] = relationship(back_populates="members")
    user: Mapped[User] = relationship(back_populates="memberships")


# --- Baza wiadomości -----------------------------------------------------------------------------

class Message(MessagesBase):
    __tablename__ = "messages"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(Integer, index=True)
    room_id: Mapped[int] = mapped_column(Integer, index=True)
    text: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    # Relacje tylko do odczytu, ładowane osobnym zapytaniem do bazy użytkowników
    # (JOIN między dwiema bazami nie jest możliwy).
    user: Mapped[User] = relationship(
        User, primaryjoin=lambda: Message.user_id == User.id, foreign_keys=lambda: [Message.user_id], viewonly=True
    )
    room: Mapped[Room] = relationship(
        Room, primaryjoin=lambda: Message.room_id == Room.id, foreign_keys=lambda: [Message.room_id], viewonly=True
    )
