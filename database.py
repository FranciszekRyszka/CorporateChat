"""Trzy bazy danych, silniki SQLAlchemy, fabryka sesji i zależność FastAPI dostarczająca sesję.

- baza użytkowników (USERS_DATABASE_URL, domyślnie users.db): users, sessions, rooms, room_members, panel administratora
- baza wiadomości (MESSAGES_DATABASE_URL, domyślnie messages.db): messages – bieżący czat
- archiwum (ARCHIVE_DATABASE_URL, domyślnie archive.db): archived_messages – wiadomości starsze niż ARCHIVE_AFTER_DAYS
  i wiadomości usuniętych pokoi; osobny plik, który można osobno zabezpieczyć, zaszyfrować i backupować

Jedna sesja obsługuje wszystkie bazy: każdy model trafia do bazy według klasy bazowej,
z której dziedziczy (UsersBase, MessagesBase albo ArchiveBase).
"""
import os
from collections.abc import Iterator
from pathlib import Path

from sqlalchemy import Engine, create_engine, event, inspect
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

# Domyślne pliki baz leżą obok kodu, a nie w katalogu, z którego uruchomiono serwer (owasp.md A04-2).
# DATA_DIR przenosi je (razem z plikiem klucza aplikacji – security.py) do osobnego katalogu, np. wolumenu /data
# w kontenerze, gdzie kod jest tylko do odczytu. Zmienne *_DATABASE_URL mają pierwszeństwo.
BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.getenv("DATA_DIR") or BASE_DIR)
USERS_DATABASE_URL = os.getenv("USERS_DATABASE_URL", f"sqlite:///{(DATA_DIR / 'users.db').as_posix()}")
MESSAGES_DATABASE_URL = os.getenv("MESSAGES_DATABASE_URL", f"sqlite:///{(DATA_DIR / 'messages.db').as_posix()}")
ARCHIVE_DATABASE_URL = os.getenv("ARCHIVE_DATABASE_URL", f"sqlite:///{(DATA_DIR / 'archive.db').as_posix()}")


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
archive_engine = _make_engine(ARCHIVE_DATABASE_URL)


class UsersBase(DeclarativeBase):
    """Modele zapisywane w bazie użytkowników."""


class MessagesBase(DeclarativeBase):
    """Modele zapisywane w bazie wiadomości."""


class ArchiveBase(DeclarativeBase):
    """Modele zapisywane w archiwum wiadomości."""


SessionLocal = sessionmaker(
    binds={UsersBase: users_engine, MessagesBase: messages_engine, ArchiveBase: archive_engine},
    autoflush=False,
    expire_on_commit=False,
)

_BASES = ((UsersBase, users_engine), (MessagesBase, messages_engine), (ArchiveBase, archive_engine))


def _restrict_file_permissions(engine: Engine) -> None:
    """Plik bazy SQLite czytelny tylko dla konta, na którym działa serwer (owasp.md A04-2)."""
    path = engine.url.database
    if engine.url.get_backend_name() == "sqlite" and path and path != ":memory:" and os.name == "posix":
        os.chmod(path, 0o600)


def _check_schema(base: type[DeclarativeBase], engine: Engine) -> None:
    """create_all nie dodaje kolumn do istniejących tabel; zamiast tajemniczych błędów SQL zgłaszamy jasny komunikat.

    Sprawdzane przed create_all, żeby nie zmieniać bazy, której i tak nie da się użyć.
    """
    inspector = inspect(engine)
    for table in base.metadata.sorted_tables:
        if not inspector.has_table(table.name):
            continue
        existing = {column["name"] for column in inspector.get_columns(table.name)}
        missing = sorted(set(table.columns.keys()) - existing)
        if missing:
            raise RuntimeError(
                f"Nieaktualny schemat bazy ({engine.url.database}): w tabeli '{table.name}' brakuje kolumn "
                f"{', '.join(missing)}. Aplikacja nie ma migracji – usuń pliki users.db i messages.db "
                "(stracisz zapisane dane) i uruchom ją ponownie."
            )


def create_all() -> None:
    for base, engine in _BASES:
        _check_schema(base, engine)
    for base, engine in _BASES:
        base.metadata.create_all(engine)
        _restrict_file_permissions(engine)


def drop_all() -> None:
    ArchiveBase.metadata.drop_all(archive_engine)
    MessagesBase.metadata.drop_all(messages_engine)
    UsersBase.metadata.drop_all(users_engine)


def get_db() -> Iterator[Session]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
