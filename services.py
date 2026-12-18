"""Logika biznesowa, walidacja i autoryzacja CorporateChat.

Funkcje zgłaszają DomainError (z kodem HTTP), który main.py zamienia na odpowiedź JSON
albo na kod zamknięcia WebSocketu (4000 + kod HTTP).

Tożsamość użytkownika to zawsze `user_id` z uwierzytelnionej sesji (main.py), nigdy nick
podany przez klienta. Identyfikatory znalezisk w komentarzach odnoszą się do dokumentacja/owasp.md.
"""
import json
import logging
import os
import re
import secrets
import threading
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

import oidc
from models import (ARCHIVE_REASON_AGE, ARCHIVE_REASON_ROOM_DELETED, Admin, AdminSession, AdminSetupKey, AppSetting,
                    ArchivedMessage, AuthSession, Message, Room, RoomMember, TemporaryPassword, User, UserBlock,
                    UserIdentity, utcnow)
from security import SecretBox, hash_password, hash_token, new_session_token, password_needs_rehash, verify_password

SYSTEM_USER = "system"
RESERVED_USERNAMES = {SYSTEM_USER}
DEFAULT_ROOMS = {
    "general": "Ogólne rozmowy całej firmy",
    "projekt-alpha": "Zespół projektu Alpha",
    "projekt-beta": "Zespół projektu Beta",
}
USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,32}$")
ROOM_NAME_RE = re.compile(r"^[a-z0-9_-]{1,32}$")
MIN_PASSWORD = 12
MAX_PASSWORD = 128
# Złożoność hasła: z każdego rodzaju znaków co najmniej MIN_PER_CHARACTER_KIND.
# Litery liczą się także polskie (Ą, ź); spacja nie jest znakiem specjalnym.
MIN_PER_CHARACTER_KIND = 2
PASSWORD_CHARACTER_KINDS = (
    ("wielkich liter", str.isupper),
    ("małych liter", str.islower),
    ("cyfr", str.isdecimal),
    ("znaków specjalnych", lambda char: not char.isalnum() and not char.isspace()),
)
PASSWORD_RULES = (f"od {MIN_PASSWORD} do {MAX_PASSWORD} znaków, w tym co najmniej 2 wielkie litery, 2 małe litery, "
                  "2 cyfry i 2 znaki specjalne (np. ! ? # - _)")
MAX_DESCRIPTION = 200
MAX_MESSAGE = 2000
DEFAULT_HISTORY = 50
SESSION_TTL = timedelta(hours=int(os.getenv("SESSION_TTL_HOURS", "12")))
# Sesja panelu administratora: wygasa po bezczynności i najpóźniej po ADMIN_SESSION_MAX od zalogowania.
ADMIN_SESSION_IDLE = timedelta(minutes=int(os.getenv("ADMIN_SESSION_MINUTES", "15")))
ADMIN_SESSION_MAX = timedelta(hours=4)
SETUP_KEY_TTL = timedelta(hours=24)
TEMPORARY_PASSWORD_TTL = timedelta(hours=72)
# Wiadomości starsze niż próg trafiają do archive.db; w czacie zostają widoczne tylko do odczytu.
# ARCHIVE_AFTER to wartość domyślna (zmienna ARCHIVE_AFTER_DAYS); administrator może ją zmienić w panelu (archive_after).
ARCHIVE_AFTER = timedelta(days=int(os.getenv("ARCHIVE_AFTER_DAYS", "30")))
ARCHIVE_AFTER_DAYS_MIN, ARCHIVE_AFTER_DAYS_MAX = 1, 3650
ARCHIVE_BATCH = 500

logger = logging.getLogger("corporatechat")

# Znaki formatujące (Unicode Cf) dozwolone w tekście: łącznik zerowej szerokości tworzy emoji złożone (👩‍💻).
ALLOWED_FORMAT_CHARS = {"‍"}
LINE_BREAKS = {"\n", " ", " "}


# --- Błędy ---------------------------------------------------------------------------------------

class DomainError(Exception):
    status_code = 400


class ValidationError(DomainError):
    status_code = 422


class Unauthorized(DomainError):
    status_code = 401


class Forbidden(DomainError):
    status_code = 403


class NotFound(DomainError):
    status_code = 404


class Conflict(DomainError):
    status_code = 409


class TooManyRequests(DomainError):
    status_code = 429


class AccountBlocked(Forbidden):
    """Konto zablokowane przez administratora. Zgłaszane dopiero po poprawnym haśle – nie zdradza, kto jest zablokowany."""


class PasswordChangeRequired(Forbidden):
    """Hasło jest tymczasowe (ustawione przez administratora) – logowanie wymaga podania nowego hasła."""

    extra = {"password_change_required": True}


# --- Pomocnicze ----------------------------------------------------------------------------------

def as_utc(dt: datetime) -> datetime:
    """SQLite gubi strefę czasową, więc naiwne daty z bazy traktujemy jako UTC."""
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


def iso(dt: datetime) -> str:
    return as_utc(dt).isoformat()


def normalize_username(username: str | None) -> str:
    """Jedno miejsce walidacji nicku dla wszystkich ścieżek, łącznie z blokadą nicków zastrzeżonych (A01-1)."""
    username = (username or "").strip()
    if not USERNAME_RE.match(username):
        raise ValidationError("Nick: 1-32 znaki, dozwolone litery, cyfry, '.', '-' i '_'")
    if username.lower() in RESERVED_USERNAMES:
        raise ValidationError(f"Nick '{username}' jest zarezerwowany")
    return username


def normalize_room_name(name: str | None) -> str:
    name = (name or "").strip().lower()
    if not ROOM_NAME_RE.match(name):
        raise ValidationError("Nazwa pokoju: 1-32 znaki, dozwolone małe litery, cyfry, '-' i '_'")
    return name


def validate_password(password: str | None, username: str) -> str:
    """Reguły hasła dla wszystkich nowych kont (czat i administrator). Komunikat mówi, czego brakuje."""
    password = password or ""
    if not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
        raise ValidationError(f"Hasło musi mieć od {MIN_PASSWORD} do {MAX_PASSWORD} znaków")
    if password.strip().lower() == username.lower():
        raise ValidationError("Hasło nie może być takie samo jak nick")
    missing = [name for name, is_kind in PASSWORD_CHARACTER_KINDS
               if sum(1 for char in password if is_kind(char)) < MIN_PER_CHARACTER_KIND]
    if missing:
        raise ValidationError(f"Za słabe hasło – za mało {', '.join(missing)}. Wymagane: {PASSWORD_RULES}")
    return password


def clean_text(value: str | None, *, multiline: bool) -> str:
    """Normalizuje tekst (NFC) i usuwa znaki niewidoczne i sterujące (A05-1).

    Usuwane: znaki sterujące (Cc), formatujące (Cf, m.in. RLO/LRI i znaki zerowej szerokości – poza ZWJ),
    prywatnego użytku (Co) i pojedyncze surogaty (Cs). Zostają znaki nowej linii (tylko gdy `multiline`).
    To nie jest obrona przed XSS – tę zapewnia frontend, wstawiając dane wyłącznie jako tekst.
    """
    value = unicodedata.normalize("NFC", (value or "").replace("\r\n", "\n").replace("\r", "\n"))
    kept = []
    for char in value:
        if char in LINE_BREAKS:
            kept.append("\n" if multiline else " ")
        elif char == "\t":
            kept.append(" ")
        elif unicodedata.category(char) in ("Cc", "Co", "Cs") or (
            unicodedata.category(char) == "Cf" and char not in ALLOWED_FORMAT_CHARS
        ):
            continue
        else:
            kept.append(char)
    return "".join(kept).strip()


def _commit_or_conflict(db: Session, message: str) -> None:
    """Zatwierdza zmiany; naruszenie unikalności z równoległego żądania zamienia na 409 zamiast 500 (A10-1)."""
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise Conflict(message) from None


def _find_user(db: Session, username: str) -> User | None:
    return db.scalar(select(User).where(func.lower(User.username) == username.lower()))


def _find_room(db: Session, name: str) -> Room | None:
    return db.scalar(select(Room).where(Room.name == name))


def _user(db: Session, user_id: int) -> User:
    user = db.get(User, user_id)
    if user is None:
        raise Unauthorized("Zaloguj się ponownie")
    return user


def _get_room(db: Session, name: str) -> Room:
    room = _find_room(db, normalize_room_name(name))
    if room is None:
        raise NotFound("Pokój nie istnieje")
    return room


def _is_member(db: Session, room: Room, user_id: int) -> bool:
    return db.scalar(
        select(RoomMember.id).where(RoomMember.room_id == room.id, RoomMember.user_id == user_id)
    ) is not None


def _require_member(db: Session, room: Room, user_id: int) -> None:
    """Dostęp do treści pokoju mają tylko jego członkowie (A01-2)."""
    if not _is_member(db, room, user_id):
        raise Forbidden("Nie należysz do tego pokoju")


def _require_owner(room: Room, user_id: int, message: str) -> None:
    if room.owner_id != user_id:
        raise Forbidden(message)


# --- Inicjalizacja -------------------------------------------------------------------------------

def seed(db: Session) -> None:
    """Tworzy konto `system` i chronione pokoje domyślne, sprząta wygasłe sesje i osierocone wiadomości."""
    system = db.scalar(select(User).where(User.username == SYSTEM_USER))
    if system is None:
        system = User(username=SYSTEM_USER, password_hash=None)  # bez hasła: nie da się na nie zalogować
        db.add(system)
        db.flush()
    for name, description in DEFAULT_ROOMS.items():
        room = _find_room(db, name)
        if room is None:
            db.add(Room(name=name, description=description, owner=system, is_protected=True))
        else:
            room.is_protected = True
    db.execute(delete(AuthSession).where(AuthSession.expires_at <= utcnow()))
    db.execute(delete(AdminSession).where(AdminSession.expires_at <= utcnow()))
    db.execute(delete(AdminSetupKey).where(AdminSetupKey.expires_at <= utcnow()))
    db.commit()


# --- Konta i sesje (A07-1) -----------------------------------------------------------------------

def _check_new_account(db: Session, username: str | None, password: str | None) -> tuple[str, str]:
    """Wspólne reguły nowego konta (czat i administrator): poprawny nick, hasło zgodne z polityką, wolny nick."""
    username = normalize_username(username)
    password = validate_password(password, username)
    if _find_user(db, username) is not None:
        raise Conflict("Nick jest zajęty")
    return username, password


def register_user(db: Session, username: str | None, password: str | None) -> User:
    username, password = _check_new_account(db, username, password)
    user = User(username=username, password_hash=hash_password(password))
    db.add(user)
    _commit_or_conflict(db, "Nick jest zajęty")
    return user


def authenticate(db: Session, username: str | None, password: str | None, new_password: str | None = None) -> User:
    """Ten sam komunikat i podobny czas odpowiedzi dla złego nicku i złego hasła – bez enumeracji kont.

    Blokada konta i hasło tymczasowe są sprawdzane dopiero po poprawnym haśle. Przy haśle tymczasowym logowanie
    wymaga `new_password` – staje się ono hasłem użytkownika, a hasło tymczasowe przestaje działać.
    """
    try:
        user = _find_user(db, normalize_username(username))
    except ValidationError:
        user = None
    if not verify_password(user.password_hash if user else None, password or ""):
        raise Unauthorized("Nieprawidłowy nick lub hasło")
    if is_blocked(db, user.id):
        raise AccountBlocked("Konto jest zablokowane – skontaktuj się z administratorem")
    temporary = db.get(TemporaryPassword, user.id)
    if temporary is not None:
        if as_utc(temporary.expires_at) <= utcnow():
            raise Unauthorized("Hasło tymczasowe wygasło – poproś administratora o nowe")
        if new_password is None:
            raise PasswordChangeRequired("Hasło ustawione przez administratora jest tymczasowe – ustaw własne hasło")
        new_password = validate_password(new_password, user.username)
        if new_password == password:
            raise ValidationError("Nowe hasło musi być inne niż hasło tymczasowe")
        user.password_hash = hash_password(new_password)
        db.delete(temporary)
        db.commit()
        return user
    if new_password is not None:
        # Bez hasła tymczasowego hasła nie zmienia się przy logowaniu – inaczej żądanie „zmieniające” hasło
        # kończyłoby się zwykłym logowaniem, a dziennik audytu zapisałby zmianę, której nie było.
        raise ValidationError("Hasło zmienia się przy logowaniu tylko po nadaniu hasła tymczasowego")
    if password_needs_rehash(user.password_hash):
        # Hash ze starszymi parametrami przeliczamy teraz, póki znamy hasło – w bazie nie zostają słabe hashe.
        user.password_hash = hash_password(password)
        db.commit()
    return user


_ANY_PASSWORD = object()


def create_session(db: Session, user_id: int, password_hash: str | None | object = _ANY_PASSWORD) -> str:
    """Nowy token przy każdym logowaniu (brak session fixation). Zwraca token; w bazie zostaje tylko skrót.

    Wyścig z panelem: hasło (albo tożsamość SSO) sprawdzono chwilę wcześniej, a administrator mógł w międzyczasie
    zablokować konto lub nadać hasło tymczasowe i usunąć wszystkie sesje – ta by przetrwała. Dlatego blokada
    i hasło (`password_hash` – skrót, który właśnie sprawdzono) są sprawdzane jeszcze raz już po zapisie sesji,
    w tej samej transakcji. Zapis rozpoczyna transakcję zapisu, więc blokada albo jest już w bazie i ją tu widać,
    albo zostanie zapisana po tej sesji – i wtedy usunie ją razem z pozostałymi.
    """
    token = new_session_token()
    db.add(AuthSession(token_hash=hash_token(token), user_id=user_id, expires_at=utcnow() + SESSION_TTL))
    db.flush()
    db.expire_all()  # odczyty niżej z bazy, nie z obiektów wczytanych przed zapisem
    blocked = db.scalar(select(UserBlock.user_id).where(UserBlock.user_id == user_id)) is not None
    current_hash = db.scalar(select(User.password_hash).where(User.id == user_id))
    if blocked:
        db.rollback()
        raise AccountBlocked("Konto jest zablokowane – skontaktuj się z administratorem")
    if password_hash is not _ANY_PASSWORD and current_hash != password_hash:
        db.rollback()
        raise Unauthorized("Hasło zostało właśnie zmienione przez administratora – zaloguj się ponownie")
    db.commit()
    return token


def get_session_user(db: Session, token: str | None) -> User | None:
    if not token:
        return None
    session = db.scalar(select(AuthSession).where(AuthSession.token_hash == hash_token(token)))
    if session is None:
        return None
    if as_utc(session.expires_at) <= utcnow():
        db.delete(session)
        db.commit()
        return None
    if is_blocked(db, session.user_id):  # obrona w głąb: blokada usuwa sesje, ale tu też jej pilnujemy
        return None
    return session.user


def delete_session(db: Session, token: str | None) -> None:
    if token:
        db.execute(delete(AuthSession).where(AuthSession.token_hash == hash_token(token)))
        db.commit()


# --- Logowanie przez zewnętrznego dostawcę tożsamości (OIDC) -------------------------------------

_MAX_USERNAME_SUFFIX = 99


def _username_from_claim(value: str | None) -> str:
    """Nick z claimu dostawcy (np. `preferred_username`) dopasowany do reguł aplikacji."""
    value = (value or "").strip().split("@")[0]  # e-mail → część przed @
    value = re.sub(r"[^A-Za-z0-9._-]", "", value)[:29]  # zapas na przyrostek „-NN”
    if not value or value.lower() in RESERVED_USERNAMES:
        return "sso-user"
    return value


def _free_username(db: Session, base: str) -> str:
    for candidate in [base, *(f"{base}-{n}" for n in range(2, _MAX_USERNAME_SUFFIX + 1))]:
        if _find_user(db, candidate) is None:
            return candidate
    raise Conflict("Nie udało się dobrać wolnego nicku – skontaktuj się z administratorem")


def login_with_identity(db: Session, issuer: str, subject: str, preferred_username: str | None) -> User:
    """Użytkownik dla tożsamości z dostawcy OIDC; przy pierwszym logowaniu zakłada konto.

    Konto SSO nigdy nie przejmuje istniejącego konta o tym samym nicku – dostaje wolny nick z przyrostkiem
    (np. `ala-2`). Inaczej ktoś, kto u dostawcy nazwie się „prezes”, przejąłby lokalne konto prezesa.
    Konto SSO nie ma hasła, więc nie da się na nie zalogować hasłem.
    """
    if not issuer or not subject:
        raise Unauthorized("Dostawca tożsamości nie podał identyfikatora użytkownika")
    identity = db.scalar(select(UserIdentity).where(UserIdentity.issuer == issuer, UserIdentity.subject == subject))
    if identity is not None:
        if is_blocked(db, identity.user_id):
            raise AccountBlocked("Konto jest zablokowane – skontaktuj się z administratorem")
        return identity.user
    user = User(username=_free_username(db, _username_from_claim(preferred_username)), password_hash=None)
    db.add_all([user, UserIdentity(user=user, issuer=issuer, subject=subject)])
    try:
        db.commit()
    except IntegrityError:
        # Równoległe pierwsze logowanie tej samej osoby (dwie karty) albo wyścig o ten sam nick.
        db.rollback()
        identity = db.scalar(select(UserIdentity).where(UserIdentity.issuer == issuer, UserIdentity.subject == subject))
        if identity is None:
            raise Conflict("Spróbuj zalogować się ponownie") from None
        return identity.user
    return user


# --- Administratorzy ------------------------------------------------------------------------------

def admin_exists(db: Session) -> bool:
    return db.scalar(select(Admin.user_id).limit(1)) is not None


def is_admin(db: Session, user_id: int) -> bool:
    return db.get(Admin, user_id) is not None


def issue_admin_setup_key(db: Session, created_by: int | None = None) -> str:
    """Nowy jednorazowy klucz do założenia konta administratora (ważny SETUP_KEY_TTL). Zwraca klucz; w bazie skrót.

    Klucz szesnastkowy (192 bity): bez myślników i podkreśleń, więc dwuklik w terminalu zaznacza go w całości.
    """
    key = secrets.token_hex(24)
    db.add(AdminSetupKey(key_hash=hash_token(key), expires_at=utcnow() + SETUP_KEY_TTL, created_by=created_by))
    db.commit()
    return key


def issue_startup_setup_key(db: Session) -> str | None:
    """Klucz pokazywany przy starcie, dopóki nie ma żadnego administratora. Gdy administrator istnieje, zwraca None.

    Wcześniejsze klucze startowe zostają ważne (do wygaśnięcia po SETUP_KEY_TTL albo założenia pierwszego konta):
    drugie uruchomienie aplikacji – np. przeładowanie w trybie --reload albo proces, który zaraz kończy się błędem
    zajętego portu – nie może unieważnić klucza, który administrator właśnie przepisuje z konsoli działającego serwera.
    """
    if admin_exists(db):
        return None
    return issue_admin_setup_key(db)


def create_admin_account(db: Session, username: str | None, password: str | None, setup_key: str | None) -> User:
    """Konto administratora – tylko z ważnym kluczem instalacyjnym, który zostaje przy tym zużyty."""
    setup_key = "".join((setup_key or "").split())  # spacje i znaki nowej linii z kopiowania z konsoli
    key_row = db.scalar(select(AdminSetupKey).where(AdminSetupKey.key_hash == hash_token(setup_key)))
    if key_row is None or as_utc(key_row.expires_at) <= utcnow():
        raise Forbidden("Nieprawidłowy lub wygasły klucz instalacyjny")
    username, password = _check_new_account(db, username, password)
    # Zużycie klucza w tej samej transakcji: przy dwóch równoczesnych próbach tylko jedna usunie wiersz.
    if db.execute(delete(AdminSetupKey).where(AdminSetupKey.id == key_row.id)).rowcount != 1:
        db.rollback()
        raise Forbidden("Nieprawidłowy lub wygasły klucz instalacyjny")
    user = User(username=username, password_hash=hash_password(password))
    db.add_all([user, Admin(user=user)])
    # Pozostałe klucze z konsoli (start serwera, `python main.py admin-key`) nie są już potrzebne;
    # klucze wygenerowane w panelu dla kolejnych administratorów (created_by) zostają ważne.
    db.execute(delete(AdminSetupKey).where(AdminSetupKey.created_by.is_(None)))
    _commit_or_conflict(db, "Nick jest zajęty")
    return user


def authenticate_admin(db: Session, username: str | None, password: str | None) -> User:
    """Logowanie do panelu: hasło i uprawnienia administratora. Ten sam komunikat, gdy brakuje któregoś z nich."""
    try:
        user = authenticate(db, username, password)
    except Unauthorized:
        raise Unauthorized("Nieprawidłowy nick, hasło lub brak uprawnień administratora") from None
    except PasswordChangeRequired:
        raise PasswordChangeRequired("Hasło jest tymczasowe – ustaw własne przy logowaniu do czatu, "
                                     "a potem zaloguj się do panelu") from None
    if not is_admin(db, user.id):
        raise Unauthorized("Nieprawidłowy nick, hasło lub brak uprawnień administratora")
    return user


def create_admin_session(db: Session, user_id: int) -> str:
    token = new_session_token()
    db.add(AdminSession(token_hash=hash_token(token), user_id=user_id, expires_at=utcnow() + ADMIN_SESSION_IDLE))
    db.commit()
    return token


def get_admin_session_user(db: Session, token: str | None) -> User | None:
    """Administrator z sesji panelu. Każde użycie przedłuża sesję o ADMIN_SESSION_IDLE, ale nie dłużej niż ADMIN_SESSION_MAX."""
    if not token:
        return None
    session = db.scalar(select(AdminSession).where(AdminSession.token_hash == hash_token(token)))
    if session is None:
        return None
    now = utcnow()
    if as_utc(session.expires_at) <= now or not is_admin(db, session.user_id) or is_blocked(db, session.user_id):
        db.delete(session)
        db.commit()
        return None
    session.expires_at = min(now + ADMIN_SESSION_IDLE, as_utc(session.created_at) + ADMIN_SESSION_MAX)
    db.commit()
    return session.user


def delete_admin_session(db: Session, token: str | None) -> None:
    if token:
        db.execute(delete(AdminSession).where(AdminSession.token_hash == hash_token(token)))
        db.commit()


@dataclass(frozen=True)
class UserSummary:
    username: str
    method: str  # "sso" albo "hasło"
    admin: bool
    blocked: bool
    password_change_pending: bool  # administrator nadał hasło tymczasowe, użytkownik jeszcze go nie zmienił
    sessions: int  # ważne sesje czatu
    created_at: datetime
    in_panel: bool = False  # ma ważną sesję panelu administratora (osobną od sesji czatu)


def list_users(db: Session) -> list[UserSummary]:
    """Wszyscy użytkownicy poza kontem technicznym `system`, alfabetycznie."""
    sessions = dict(db.execute(
        select(AuthSession.user_id, func.count(AuthSession.id))
        .where(AuthSession.expires_at > utcnow()).group_by(AuthSession.user_id)
    ).all())
    in_panel = set(db.scalars(select(AdminSession.user_id).where(AdminSession.expires_at > utcnow())))
    sso_users = set(db.scalars(select(UserIdentity.user_id)))
    admins = set(db.scalars(select(Admin.user_id)))
    blocked = set(db.scalars(select(UserBlock.user_id)))
    temporary = set(db.scalars(select(TemporaryPassword.user_id)))
    users = db.scalars(select(User).where(User.username != SYSTEM_USER).order_by(func.lower(User.username)))
    return [
        UserSummary(user.username, "sso" if user.id in sso_users else "hasło", user.id in admins, user.id in blocked,
                    user.id in temporary, sessions.get(user.id, 0), as_utc(user.created_at),
                    user.id in in_panel and user.id in admins)
        for user in users
    ]


def list_admins(db: Session) -> list[tuple[User, datetime]]:
    return [(admin.user, as_utc(admin.created_at)) for admin in db.scalars(select(Admin).order_by(Admin.created_at))]


def is_blocked(db: Session, user_id: int) -> bool:
    return db.get(UserBlock, user_id) is not None


def _managed_user(db: Session, admin_id: int, username: str | None, own_account_error: str) -> User:
    """Użytkownik, którym administrator zarządza z panelu. Konto `system` odrzuca już normalize_username."""
    user = _find_user(db, normalize_username(username))
    if user is None:
        raise NotFound("Użytkownik nie istnieje")
    if user.id == admin_id:
        raise Forbidden(own_account_error)
    return user


def _end_all_sessions(db: Session, user_id: int) -> list[str]:
    """Usuwa sesje czatu i panelu użytkownika (bez commit). Zwraca skróty tokenów czatu – do zamknięcia WebSocketów."""
    hashes = list(db.scalars(select(AuthSession.token_hash).where(AuthSession.user_id == user_id)))
    db.execute(delete(AuthSession).where(AuthSession.user_id == user_id))
    db.execute(delete(AdminSession).where(AdminSession.user_id == user_id))
    return hashes


def block_user(db: Session, admin_id: int, username: str | None) -> tuple[str, int, list[str]]:
    """Blokuje konto i kończy wszystkie jego sesje. Zwraca nick, id konta i skróty usuniętych tokenów sesji czatu."""
    user = _managed_user(db, admin_id, username, "Nie możesz zablokować własnego konta")
    if not is_blocked(db, user.id):
        db.add(UserBlock(user_id=user.id, blocked_by=admin_id))
    user_id, name = user.id, user.username
    hashes = _end_all_sessions(db, user.id)
    try:
        db.commit()
    except IntegrityError:  # równoległa blokada tego samego konta – efekt jest ten sam
        db.rollback()
    return name, user_id, hashes


def unblock_user(db: Session, admin_id: int, username: str | None) -> str:
    user = _managed_user(db, admin_id, username, "Nie możesz odblokować własnego konta")
    db.execute(delete(UserBlock).where(UserBlock.user_id == user.id))
    db.commit()
    return user.username


# Hasło tymczasowe: bez znaków łatwych do pomylenia przy przepisywaniu (I/l/1, O/0).
_TEMPORARY_PASSWORD_ALPHABETS = ("ABCDEFGHJKLMNPQRSTUVWXYZ", "abcdefghijkmnpqrstuvwxyz", "23456789", "!#%*+-=?@_")


def _generate_temporary_password(length: int = 16) -> str:
    """Losowe hasło spełniające reguły złożoności: po MIN_PER_CHARACTER_KIND znaków z każdego rodzaju."""
    chars = [secrets.choice(alphabet) for alphabet in _TEMPORARY_PASSWORD_ALPHABETS
             for _ in range(MIN_PER_CHARACTER_KIND)]
    every = "".join(_TEMPORARY_PASSWORD_ALPHABETS)
    chars += [secrets.choice(every) for _ in range(length - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def issue_temporary_password(db: Session, admin_id: int, username: str | None) -> tuple[str, int, str, list[str]]:
    """Nadaje hasło tymczasowe (ważne TEMPORARY_PASSWORD_TTL) i kończy wszystkie sesje użytkownika.

    Zwraca nick, id konta, hasło (pokazywane administratorowi raz, w bazie tylko hash) i skróty tokenów sesji czatu.
    """
    user = _managed_user(db, admin_id, username, "Własne hasło zmienia się przy logowaniu, nie w panelu")
    if db.scalar(select(UserIdentity.id).where(UserIdentity.user_id == user.id)) is not None:
        raise Conflict("Konto logowane przez SSO – hasło zmienia się u dostawcy tożsamości")
    if is_admin(db, user.id):
        # Znając hasło tymczasowe, administrator mógłby zalogować się jako inny administrator i działać pod jego
        # nazwiskiem (dziennik audytu przypisałby mu cudze zmiany). Dostęp odzyskuje się kluczem: `python main.py admin-key`.
        raise Conflict("Konto administratora – hasła tymczasowego nie można nadać. Dostęp odzyskuje się nowym kontem "
                       "z klucza instalacyjnego (python main.py admin-key na serwerze)")
    password = validate_password(_generate_temporary_password(), user.username)
    user.password_hash = hash_password(password)
    expires_at = utcnow() + TEMPORARY_PASSWORD_TTL
    temporary = db.get(TemporaryPassword, user.id)
    if temporary is None:
        db.add(TemporaryPassword(user_id=user.id, created_by=admin_id, expires_at=expires_at))
    else:
        temporary.created_at, temporary.created_by, temporary.expires_at = utcnow(), admin_id, expires_at
    user_id, name = user.id, user.username
    hashes = _end_all_sessions(db, user.id)
    db.commit()
    return name, user_id, password, hashes


# --- Ustawienia z panelu administratora ------------------------------------------------------------

SSO_SETTING = "sso"
LOCAL_LOGIN_SETTING = "local_login"
ARCHIVE_SETTING = "archive_after_days"


def _setting(db: Session, key: str):
    row = db.get(AppSetting, key)
    return json.loads(row.value) if row else None


def _save_setting(db: Session, key: str, value, admin_id: int | None) -> None:
    row = db.get(AppSetting, key)
    if row is None:
        db.add(AppSetting(key=key, value=json.dumps(value), updated_by=admin_id))
    else:
        row.value = json.dumps(value)
        row.updated_by = admin_id
    db.commit()


@dataclass(frozen=True)
class PanelSso:
    settings: oidc.OidcSettings
    secret_lost: bool  # sekret zapisany innym kluczem aplikacji – trzeba go wpisać ponownie


def load_panel_sso(db: Session, box: SecretBox) -> PanelSso | None:
    data = _setting(db, SSO_SETTING)
    if not data:
        return None
    secret, secret_lost = None, False
    if data.get("client_secret"):
        secret = box.decrypt(data["client_secret"])
        secret_lost = secret is None
        if secret_lost:
            logger.warning("Nie można odszyfrować sekretu klienta SSO – zmienił się klucz aplikacji; wpisz go ponownie w panelu")
    try:
        settings = oidc.build_settings(data.get("issuer"), data.get("client_id"), secret, data.get("provider_name"),
                                       data.get("scopes"), data.get("username_claim"), data.get("redirect_uri"))
    except oidc.OidcConfigError as exc:
        logger.warning("Zapisana konfiguracja SSO jest niepoprawna: %s", exc)
        return None
    return PanelSso(settings, secret_lost)


def save_panel_sso(db: Session, box: SecretBox, admin_id: int, settings: oidc.OidcSettings | None) -> None:
    """Zapisuje konfigurację dostawcy (None = wyłączenie SSO). Sekret klienta trafia do bazy zaszyfrowany."""
    if settings is None:
        row = db.get(AppSetting, SSO_SETTING)
        if row is not None:
            db.delete(row)
            db.commit()
        return
    _save_setting(db, SSO_SETTING, {
        "issuer": settings.issuer,
        "client_id": settings.client_id,
        "client_secret": box.encrypt(settings.client_secret) if settings.client_secret else None,
        "provider_name": settings.provider_name,
        "scopes": settings.scopes,
        "username_claim": settings.username_claim,
        "redirect_uri": settings.redirect_uri,
    }, admin_id)


def load_local_login(db: Session) -> bool | None:
    value = _setting(db, LOCAL_LOGIN_SETTING)
    return value if isinstance(value, bool) else None


def save_local_login(db: Session, admin_id: int, enabled: bool) -> None:
    _save_setting(db, LOCAL_LOGIN_SETTING, enabled, admin_id)


# --- Pokoje --------------------------------------------------------------------------------------

def list_rooms(db: Session, user_id: int) -> list[Room]:
    """Pokoje publiczne i prywatne, do których użytkownik należy."""
    my_rooms = select(RoomMember.room_id).where(RoomMember.user_id == user_id)
    return list(db.scalars(
        select(Room).where(or_(Room.is_private.is_(False), Room.id.in_(my_rooms))).order_by(Room.created_at, Room.id)
    ))


def create_room(db: Session, user_id: int, name: str | None, description: str | None, private: bool = False) -> Room:
    name = normalize_room_name(name)
    description = clean_text(description, multiline=False)
    if len(description) > MAX_DESCRIPTION:
        raise ValidationError(f"Opis pokoju może mieć maks. {MAX_DESCRIPTION} znaków")
    user = _user(db, user_id)
    if _find_room(db, name) is not None:
        raise Conflict("Pokój o tej nazwie już istnieje")
    room = Room(name=name, description=description, owner=user, is_private=private)
    room.members.append(RoomMember(user=user))
    db.add(room)
    _commit_or_conflict(db, "Pokój o tej nazwie już istnieje")
    return room


def delete_room(db: Session, user_id: int, room_name: str) -> str:
    room = _get_room(db, room_name)
    if room.is_protected:
        raise Forbidden("Pokoju domyślnego nie można usunąć")
    _require_owner(room, user_id, "Tylko właściciel może usunąć pokój")
    name, room_id = room.name, room.id
    # Najpierw pokój, potem archiwizacja jego wiadomości (osobne bazy, osobne transakcje). Gdyby archiwizacja się
    # nie udała, zostaną wiadomości bez pokoju: nie są nigdzie widoczne, a archive_messages przeniesie je później.
    db.delete(room)
    db.commit()
    while batch := list(db.scalars(select(Message).where(Message.room_id == room_id).limit(ARCHIVE_BATCH))):
        _move_to_archive(db, batch, ARCHIVE_REASON_ROOM_DELETED, {room_id: name}, deleted_by=user_id)
    return name


def list_members(db: Session, user_id: int, room_name: str) -> list[RoomMember]:
    room = _get_room(db, room_name)
    _require_member(db, room, user_id)
    return list(room.members)


def join_room(db: Session, user_id: int, room_name: str) -> Room:
    """Samodzielnie można dołączyć tylko do pokoju publicznego; do prywatnego dodaje właściciel (A01-3)."""
    room = _get_room(db, room_name)
    if _is_member(db, room, user_id):
        return room
    if room.is_private:
        raise Forbidden("To pokój prywatny – dołączyć można tylko z zaproszenia właściciela")
    db.add(RoomMember(room=room, user_id=user_id))
    try:
        db.commit()
    except IntegrityError:  # równoległe dołączenie tego samego użytkownika – jest już członkiem
        db.rollback()
    return room


def add_member(db: Session, user_id: int, room_name: str, username: str | None) -> RoomMember:
    room = _get_room(db, room_name)
    _require_owner(room, user_id, "Tylko właściciel może dodawać członków")
    invited = _find_user(db, normalize_username(username))
    if invited is None:
        raise NotFound("Użytkownik nie istnieje")
    membership = db.scalar(select(RoomMember).where(RoomMember.room_id == room.id, RoomMember.user_id == invited.id))
    if membership is None:
        membership = RoomMember(room=room, user=invited)
        db.add(membership)
        _commit_or_conflict(db, "Użytkownik już należy do pokoju")
    return membership


# --- Wiadomości ----------------------------------------------------------------------------------

def get_history(
    db: Session, user_id: int, room_name: str, limit: int = DEFAULT_HISTORY, before_id: int | None = None
) -> list[Message]:
    """Ostatnie `limit` widocznych wiadomości (opcjonalnie starszych niż `before_id`), od najstarszej.

    Łączy bieżące wiadomości z zarchiwizowanymi z powodu wieku (tylko do odczytu). Archiwizacja zachowuje id,
    więc obie bazy dają jedną ciągłą historię, także przy „Załaduj starsze”.
    """
    room = _get_room(db, room_name)
    _require_member(db, room, user_id)
    current = select(Message).where(Message.room_id == room.id, Message.deleted_at.is_(None))
    archived = select(ArchivedMessage).where(ArchivedMessage.room_id == room.id, ArchivedMessage.deleted_at.is_(None),
                                             ArchivedMessage.reason == ARCHIVE_REASON_AGE)
    if before_id is not None:
        current = current.where(Message.id < before_id)
        archived = archived.where(ArchivedMessage.id < before_id)
    candidates = [*db.scalars(current.order_by(Message.id.desc()).limit(limit)),
                  *db.scalars(archived.order_by(ArchivedMessage.id.desc()).limit(limit))]
    # sorted jest stabilne: przy tym samym id (awaria w trakcie przenoszenia) wygrywa wiadomość z bieżącej bazy.
    newest, seen = [], set()
    for message in sorted(candidates, key=lambda m: m.id, reverse=True):
        if message.id not in seen:
            seen.add(message.id)
            newest.append(message)
    newest = newest[:limit]
    newest.reverse()
    return newest


def post_message(db: Session, user_id: int, room_name: str, text: str | None) -> Message:
    text = clean_text(text, multiline=True)
    if not text:
        raise ValidationError("Wiadomość nie może być pusta")
    if len(text) > MAX_MESSAGE:
        raise ValidationError(f"Wiadomość może mieć maks. {MAX_MESSAGE} znaków")
    room = _get_room(db, room_name)
    if not _is_member(db, room, user_id):
        raise Forbidden("Tylko członkowie pokoju mogą pisać wiadomości")
    message = Message(room_id=room.id, user_id=user_id, text=text)
    db.add(message)
    db.commit()
    return message


def delete_message(db: Session, user_id: int, message_id: int) -> str:
    """Usuwa wiadomość logicznie: znika z czatu, zostaje w bazie z datą i autorem usunięcia (A08-1).

    Kto nie należy do pokoju, dostaje 404 tak jak dla nieistniejącej wiadomości (A01-5).
    """
    message = db.get(Message, message_id)
    room = message.room if message is not None and message.deleted_at is None else None
    if room is None or not _is_member(db, room, user_id):  # room is None także dla osieroconej wiadomości (A06-4)
        raise NotFound("Wiadomość nie istnieje")
    if user_id not in (message.user_id, room.owner_id):
        raise Forbidden("Wiadomość może usunąć tylko autor lub właściciel pokoju")
    message.deleted_at = utcnow()
    message.deleted_by = user_id
    db.commit()
    return room.name


def message_to_dict(message: Message | ArchivedMessage) -> dict:
    if isinstance(message, ArchivedMessage):  # tylko do odczytu; nick i pokój z kopii zapisanej przy archiwizacji
        room, user, archived = message.room_name, message.username, True
    else:
        room, user, archived = message.room.name, message.user.username if message.user else None, False
    return {
        "type": "message",
        "id": message.id,
        "room": room,
        "user": user or "[usunięty]",
        "text": message.text,
        "ts": iso(message.created_at),
        "archived": archived,
    }


# --- Archiwum ------------------------------------------------------------------------------------

# Archiwizację uruchamiają: start serwera, zadanie co godzinę, zmiana okresu w panelu i usunięcie pokoju – czasem
# równocześnie. Bez blokady dwa wątki zapisałyby do archiwum tę samą wiadomość, a drugi dostałby IntegrityError.
# Blokada w procesie wystarcza, bo aplikacja działa jako jeden proces (dokumentacja/kubernetes.md, sekcja 3).
_archive_lock = threading.Lock()


def _move_to_archive(db: Session, messages: list[Message], reason: str, room_names: dict[int, str],
                     deleted_by: int | None = None) -> None:
    with _archive_lock:
        _move_to_archive_locked(db, messages, reason, room_names, deleted_by)


def _move_to_archive_locked(db: Session, messages: list[Message], reason: str, room_names: dict[int, str],
                            deleted_by: int | None) -> None:
    """Przenosi wiadomości do archive.db: najpierw zapis w archiwum, potem usunięcie z bazy wiadomości.

    To dwie bazy bez wspólnej transakcji, więc kolejność gwarantuje, że wiadomość nie zginie: po awarii między
    krokami jest w obu miejscach, historia pokazuje ją raz, a kolejne przeniesienie pominie zapis i dokończy usuwanie.
    `deleted_by` (usunięcie pokoju) oznacza nieusunięte dotąd wiadomości jako usunięte przez tę osobę.
    """
    ids = [message.id for message in messages]
    already = set(db.scalars(select(ArchivedMessage.id).where(ArchivedMessage.id.in_(ids))))
    usernames = dict(db.execute(select(User.id, User.username).where(User.id.in_({m.user_id for m in messages}))).all())
    now = utcnow()
    for message in messages:
        if message.id in already:
            continue
        deleted_at, deleted_by_user = message.deleted_at, message.deleted_by
        if deleted_by is not None and deleted_at is None:
            deleted_at, deleted_by_user = now, deleted_by
        db.add(ArchivedMessage(
            id=message.id, user_id=message.user_id, username=usernames.get(message.user_id),
            room_id=message.room_id, room_name=room_names.get(message.room_id), text=message.text,
            created_at=message.created_at, deleted_at=deleted_at, deleted_by=deleted_by_user,
            archived_at=now, reason=reason,
        ))
    db.commit()
    db.execute(delete(Message).where(Message.id.in_(ids)), execution_options={"synchronize_session": False})
    db.commit()
    db.expunge_all()


def archive_messages(db: Session, now: datetime | None = None) -> int:
    """Przenosi do archiwum wiadomości starsze niż archive_after(db) (widoczne dalej tylko do odczytu) oraz wiadomości,
    których pokój nie istnieje (np. po awarii przy usuwaniu pokoju – niewidoczne). Zwraca liczbę przeniesionych."""
    cutoff = (now or utcnow()) - archive_after(db)
    room_names = dict(db.execute(select(Room.id, Room.name)).all())
    moved = 0
    while True:
        batch = list(db.scalars(
            select(Message)
            .where(or_(Message.created_at < cutoff, Message.room_id.not_in(list(room_names))))
            .order_by(Message.id).limit(ARCHIVE_BATCH)
        ))
        if not batch:
            return moved
        for reason in (ARCHIVE_REASON_AGE, ARCHIVE_REASON_ROOM_DELETED):
            group = [m for m in batch if (m.room_id in room_names) == (reason == ARCHIVE_REASON_AGE)]
            if group:
                _move_to_archive(db, group, reason, room_names)
        moved += len(batch)


def _archive_days_in_range(days) -> bool:
    return isinstance(days, int) and not isinstance(days, bool) and ARCHIVE_AFTER_DAYS_MIN <= days <= ARCHIVE_AFTER_DAYS_MAX


def archive_after(db: Session) -> timedelta:
    """Po jakim czasie wiadomość trafia do archiwum: ustawienie z panelu, a bez niego ARCHIVE_AFTER_DAYS."""
    days = _setting(db, ARCHIVE_SETTING)
    return timedelta(days=days) if _archive_days_in_range(days) else ARCHIVE_AFTER


def save_archive_after(db: Session, admin_id: int, days: int) -> None:
    """Nowy próg działa od następnej archiwizacji. Wydłużenie nie przywraca do czatu wiadomości już zarchiwizowanych."""
    if not _archive_days_in_range(days):
        raise ValidationError(f"Okres archiwizacji: od {ARCHIVE_AFTER_DAYS_MIN} do {ARCHIVE_AFTER_DAYS_MAX} dni")
    _save_setting(db, ARCHIVE_SETTING, days, admin_id)


def archive_stats(db: Session) -> dict:
    """Dla panelu administratora: ile wiadomości jest w archiwum (według powodu) i po ilu dniach trafiają tam z czatu."""
    by_reason = dict(db.execute(
        select(ArchivedMessage.reason, func.count(ArchivedMessage.id)).group_by(ArchivedMessage.reason)
    ).all())
    return {"after_days": archive_after(db).days, "default_days": ARCHIVE_AFTER.days,
            "min_days": ARCHIVE_AFTER_DAYS_MIN, "max_days": ARCHIVE_AFTER_DAYS_MAX,
            "total": sum(by_reason.values()), "by_reason": by_reason}
