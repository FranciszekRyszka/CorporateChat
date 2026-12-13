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
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

import oidc
from models import (Admin, AdminSession, AdminSetupKey, AppSetting, AuthSession, Message, Room, RoomMember, User,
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
    hide_orphaned_messages(db)


def hide_orphaned_messages(db: Session) -> int:
    """Ukrywa wiadomości, których pokój już nie istnieje (np. po awarii między zapisami do dwóch baz, A06-4)."""
    room_ids = list(db.scalars(select(Room.id)))
    result = db.execute(
        update(Message)
        .where(Message.deleted_at.is_(None), Message.room_id.not_in(room_ids))
        .values(deleted_at=utcnow())
    )
    db.commit()
    return result.rowcount


# --- Konta i sesje (A07-1) -----------------------------------------------------------------------

def register_user(db: Session, username: str | None, password: str | None) -> User:
    username = normalize_username(username)
    password = validate_password(password, username)
    if _find_user(db, username) is not None:
        raise Conflict("Nick jest zajęty")
    user = User(username=username, password_hash=hash_password(password))
    db.add(user)
    _commit_or_conflict(db, "Nick jest zajęty")
    return user


def authenticate(db: Session, username: str | None, password: str | None) -> User:
    """Ten sam komunikat i podobny czas odpowiedzi dla złego nicku i złego hasła – bez enumeracji kont."""
    try:
        user = _find_user(db, normalize_username(username))
    except ValidationError:
        user = None
    if not verify_password(user.password_hash if user else None, password or ""):
        raise Unauthorized("Nieprawidłowy nick lub hasło")
    if password_needs_rehash(user.password_hash):
        # Hash ze starszymi parametrami przeliczamy teraz, póki znamy hasło – w bazie nie zostają słabe hashe.
        user.password_hash = hash_password(password)
        db.commit()
    return user


def create_session(db: Session, user_id: int) -> str:
    """Nowy token przy każdym logowaniu (brak session fixation). Zwraca token; w bazie zostaje tylko skrót."""
    token = new_session_token()
    db.add(AuthSession(token_hash=hash_token(token), user_id=user_id, expires_at=utcnow() + SESSION_TTL))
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
    username = normalize_username(username)
    password = validate_password(password, username)
    if _find_user(db, username) is not None:
        raise Conflict("Nick jest zajęty")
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
    if as_utc(session.expires_at) <= now or not is_admin(db, session.user_id):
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
class LoggedInUser:
    username: str
    method: str  # "sso" albo "hasło"
    sessions: int
    last_login: datetime
    expires_at: datetime
    admin: bool


def list_logged_in_users(db: Session) -> list[LoggedInUser]:
    """Użytkownicy z ważną sesją czatu, od ostatnio zalogowanego."""
    rows = db.execute(
        select(User, func.count(AuthSession.id), func.max(AuthSession.created_at), func.max(AuthSession.expires_at))
        .join(AuthSession, AuthSession.user_id == User.id)
        .where(AuthSession.expires_at > utcnow())
        .group_by(User.id)
        .order_by(func.max(AuthSession.created_at).desc())
    ).all()
    sso_users = set(db.scalars(select(UserIdentity.user_id)))
    admins = set(db.scalars(select(Admin.user_id)))
    return [
        LoggedInUser(user.username, "sso" if user.id in sso_users else "hasło", count, as_utc(last), as_utc(expires),
                     user.id in admins)
        for user, count, last, expires in rows
    ]


def list_admins(db: Session) -> list[tuple[User, datetime]]:
    return [(admin.user, as_utc(admin.created_at)) for admin in db.scalars(select(Admin).order_by(Admin.created_at))]


def revoke_user_sessions(db: Session, username: str | None) -> tuple[str, list[str]]:
    """Wylogowuje użytkownika ze wszystkich urządzeń. Zwraca nick i skróty unieważnionych tokenów (do zamknięcia WebSocketów)."""
    user = _find_user(db, normalize_username(username))
    if user is None:
        raise NotFound("Użytkownik nie istnieje")
    hashes = list(db.scalars(select(AuthSession.token_hash).where(AuthSession.user_id == user.id)))
    db.execute(delete(AuthSession).where(AuthSession.user_id == user.id))
    db.commit()
    return user.username, hashes


# --- Ustawienia z panelu administratora ------------------------------------------------------------

SSO_SETTING = "sso"
LOCAL_LOGIN_SETTING = "local_login"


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
    # Najpierw pokój, potem jego wiadomości (osobna baza, osobna transakcja). Gdyby drugi zapis się nie udał,
    # zostaną wiadomości bez pokoju: nie są nigdzie widoczne, a hide_orphaned_messages ukryje je przy starcie.
    db.delete(room)
    db.commit()
    db.execute(
        update(Message)
        .where(Message.room_id == room_id, Message.deleted_at.is_(None))
        .values(deleted_at=utcnow(), deleted_by=user_id)
    )
    db.commit()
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
    """Ostatnie `limit` widocznych wiadomości (opcjonalnie starszych niż `before_id`), od najstarszej."""
    room = _get_room(db, room_name)
    _require_member(db, room, user_id)
    query = select(Message).where(Message.room_id == room.id, Message.deleted_at.is_(None))
    if before_id is not None:
        query = query.where(Message.id < before_id)
    messages = list(db.scalars(query.order_by(Message.id.desc()).limit(limit)))
    messages.reverse()
    return messages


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


def message_to_dict(message: Message) -> dict:
    return {
        "type": "message",
        "id": message.id,
        "room": message.room.name,
        "user": message.user.username if message.user else "[usunięty]",
        "text": message.text,
        "ts": iso(message.created_at),
    }
