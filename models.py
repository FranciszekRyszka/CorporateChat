"""Modele ORM.

Baza użytkowników: users, user_identities (konta SSO), sessions, rooms, room_members,
admins, admin_sessions, admin_setup_keys, app_settings (panel administratora).
Baza wiadomości: messages (user_id, room_id, treść, czas wysłania, znacznik usunięcia).
Archiwum: archived_messages (wiadomości starsze niż ARCHIVE_AFTER_DAYS i wiadomości usuniętych pokoi).

Wiadomości są w osobnej bazie, więc messages.user_id i messages.room_id nie mają kluczy obcych
(baza nie może ich sprawdzić). Spójność pilnuje services.py.

Tabele z `sqlite_autoincrement` nigdy nie używają ponownie identyfikatora usuniętego wiersza,
więc nowy pokój nie „odziedziczy” zachowanych do audytu wiadomości usuniętego pokoju.
"""
from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from database import ArchiveBase, MessagesBase, UsersBase


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


# --- Baza użytkowników ---------------------------------------------------------------------------

class User(UsersBase):
    __tablename__ = "users"
    __table_args__ = {"sqlite_autoincrement": True}

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(32))
    # Hash Argon2id; NULL dla konta technicznego `system`, na które nie da się zalogować.
    password_hash: Mapped[str | None] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    memberships: Mapped[list["RoomMember"]] = relationship(back_populates="user", cascade="all, delete-orphan")


# Nicki unikalne bez względu na wielkość liter: „Prezes” nie może istnieć obok „prezes” (owasp.md A06-3).
Index("uq_users_username_lower", func.lower(User.username), unique=True)


class UserIdentity(UsersBase):
    """Konto u zewnętrznego dostawcy tożsamości (OIDC: Keycloak, Authentik…) przypisane do użytkownika.

    Użytkownika rozpoznajemy po parze (issuer, subject) – `sub` jest stały i unikalny u dostawcy,
    w przeciwieństwie do nicku czy e-maila, które można zmienić. Osobna tabela, więc istniejące bazy
    nie wymagają zmian kolumn.
    """

    __tablename__ = "user_identities"
    __table_args__ = (UniqueConstraint("issuer", "subject", name="uq_identity_issuer_subject"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    issuer: Mapped[str] = mapped_column(String(255))
    subject: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    user: Mapped[User] = relationship()


class AuthSession(UsersBase):
    """Sesja logowania. W bazie jest tylko skrót SHA-256 tokenu, więc wyciek bazy nie daje gotowych sesji."""

    __tablename__ = "sessions"

    id: Mapped[int] = mapped_column(primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)

    user: Mapped[User] = relationship()


# --- Panel administratora ------------------------------------------------------------------------

class Admin(UsersBase):
    """Uprawnienia administratora. Osobna tabela zamiast kolumny w users – istniejące bazy nie wymagają zmian."""

    __tablename__ = "admins"

    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    user: Mapped[User] = relationship()


class AdminSession(UsersBase):
    """Sesja panelu administratora – osobna od sesji czatu, krótka i wymagająca ponownego podania hasła."""

    __tablename__ = "admin_sessions"

    id: Mapped[int] = mapped_column(primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))

    user: Mapped[User] = relationship()


class AdminSetupKey(UsersBase):
    """Jednorazowy klucz do założenia konta administratora. W bazie tylko skrót SHA-256."""

    __tablename__ = "admin_setup_keys"

    id: Mapped[int] = mapped_column(primary_key=True)
    key_hash: Mapped[str] = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))  # NULL: przy starcie


class UserBlock(UsersBase):
    """Zablokowane konto: nie loguje się żadną drogą (hasło, SSO), a jego sesje są nieważne.
    Osobna tabela zamiast kolumny w users – istniejące bazy nie wymagają zmian."""

    __tablename__ = "user_blocks"

    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    blocked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    blocked_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))


class TemporaryPassword(UsersBase):
    """Hasło ustawione przez administratora: działa raz – przy logowaniu użytkownik musi ustawić własne.

    Samo hasło to zwykły hash w users.password_hash; ten wiersz oznacza, że jest tymczasowe i do kiedy ważne.
    """

    __tablename__ = "temporary_passwords"

    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    created_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class AppSetting(UsersBase):
    """Ustawienia zmieniane w panelu administratora (wartość w JSON; sekrety zaszyfrowane)."""

    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(Text)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    updated_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))


class Room(UsersBase):
    __tablename__ = "rooms"
    __table_args__ = {"sqlite_autoincrement": True}

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(32), unique=True, index=True)
    description: Mapped[str] = mapped_column(String(200), default="")
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    # Prywatny: niewidoczny na liście dla obcych, dołączyć można tylko z zaproszenia właściciela.
    is_private: Mapped[bool] = mapped_column(Boolean, default=False)
    # Chroniony: pokój domyślny, którego nie da się usunąć niezależnie od tożsamości (owasp.md A01-1).
    is_protected: Mapped[bool] = mapped_column(Boolean, default=False)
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
    __table_args__ = (Index("ix_messages_room_id_id", "room_id", "id"), {"sqlite_autoincrement": True})

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(Integer, index=True)
    room_id: Mapped[int] = mapped_column(Integer)
    text: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    # Usunięcie jest logiczne: wiadomość znika z czatu, ale zostaje do audytu (owasp.md A08-1).
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    deleted_by: Mapped[int | None] = mapped_column(Integer)

    # Relacje tylko do odczytu, ładowane osobnym zapytaniem do bazy użytkowników
    # (JOIN między dwiema bazami nie jest możliwy). Dla osieroconej wiadomości mają wartość None.
    user: Mapped[User | None] = relationship(
        User, primaryjoin=lambda: Message.user_id == User.id, foreign_keys=lambda: [Message.user_id], viewonly=True
    )
    room: Mapped[Room | None] = relationship(
        Room, primaryjoin=lambda: Message.room_id == Room.id, foreign_keys=lambda: [Message.room_id], viewonly=True
    )


# --- Archiwum ------------------------------------------------------------------------------------

ARCHIVE_REASON_AGE = "wiek"
ARCHIVE_REASON_ROOM_DELETED = "usunięty pokój"


class ArchivedMessage(ArchiveBase):
    """Wiadomość przeniesiona z bazy wiadomości. Zachowuje oryginalne `id`, więc historia czatu łączy bieżące
    i zarchiwizowane wiadomości w jednej kolejności. Nick i nazwa pokoju są kopią do audytu – pokój mógł zostać usunięty.

    Widoczność w czacie: tylko powód „wiek”, nieusunięte i tylko w istniejącym pokoju (tylko do odczytu).
    Wiadomości usuniętych pokoi (prywatnych i publicznych) są w archiwum, ale niewidoczne dla użytkowników.
    """

    __tablename__ = "archived_messages"
    __table_args__ = (Index("ix_archived_messages_room_id_id", "room_id", "id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    user_id: Mapped[int] = mapped_column(Integer)
    username: Mapped[str | None] = mapped_column(String(32))
    room_id: Mapped[int] = mapped_column(Integer)
    room_name: Mapped[str | None] = mapped_column(String(32))
    text: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    deleted_by: Mapped[int | None] = mapped_column(Integer)
    archived_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    reason: Mapped[str] = mapped_column(String(32))

