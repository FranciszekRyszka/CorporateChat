"""Dwie bazy danych, silniki SQLAlchemy, fabryka sesji i zależność FastAPI dostarczająca sesję.

- baza użytkowników (USERS_DATABASE_URL, domyślnie users.db): users, rooms, room_members
- baza wiadomości (MESSAGES_DATABASE_URL, domyślnie messages.db): messages

Jedna sesja obsługuje obie bazy: każdy model trafia do bazy według klasy bazowej,
z której dziedziczy (UsersBase albo MessagesBase).
"""
import os
from collections.abc import Iterator

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

USERS_DATABASE_URL = os.getenv("USERS_DATABASE_URL", "sqlite:///./users.db")
MESSAGES_DATABASE_URL = os.getenv("MESSAGES_DATABASE_URL", "sqlite:///./messages.db")


def _make_engine(url: str) -> Engine:
    if not url.startswith("sqlite"):
        return create_engine(url)
    # SQLite domyślnie nie pozwala używać połączenia z innego wątku niż ten, który je utworzył,
    # a FastAPI obsługuje zwykłe (sync) endpointy w puli wątków.
    engine = create_engine(url, connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _enable_sqlite_foreign_keys(dbapi_connection, _connection_record) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    return engine


users_engine = _make_engine(USERS_DATABASE_URL)
messages_engine = _make_engine(MESSAGES_DATABASE_URL)


class UsersBase(DeclarativeBase):
    """Modele zapisywane w bazie użytkowników."""


class MessagesBase(DeclarativeBase):
    """Modele zapisywane w bazie wiadomości."""


SessionLocal = sessionmaker(
    binds={UsersBase: users_engine, MessagesBase: messages_engine},
    autoflush=False,
    expire_on_commit=False,
)


def create_all() -> None:
    UsersBase.metadata.create_all(users_engine)
    MessagesBase.metadata.create_all(messages_engine)


def drop_all() -> None:
    MessagesBase.metadata.drop_all(messages_engine)
    UsersBase.metadata.drop_all(users_engine)


def get_db() -> Iterator[Session]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
