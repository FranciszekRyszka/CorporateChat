"""Mechanizmy bezpieczeństwa niezależne od logiki biznesowej.

- hasła: Argon2id (owasp.md A07-1),
- tokeny sesji i klucze jednorazowe: losowe, w bazie tylko ich skrót SHA-256,
- klucz aplikacji (SECRET_KEY) i szyfrowanie sekretów zapisywanych w bazie,
- limity zapytań w oknie czasowym (owasp.md A06-1),
- dziennik audytu w formacie JSON (owasp.md A09-1).
"""
import base64
import hashlib
import json
import logging
import os
import secrets
import threading
import time
from collections import deque
from collections.abc import Mapping
from pathlib import Path

from argon2 import PasswordHasher, profiles
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.fernet import Fernet, InvalidToken

# Profil RFC 9106 „low memory” (Argon2id, 64 MiB, t=3, p=4, sól 16 B) ustawiony jawnie, a nie przez domyślne
# wartości biblioteki: zmiana parametrów jest wtedy świadoma, a stare hashe przelicza password_needs_rehash.
PASSWORD_HASH_PARAMETERS = profiles.RFC_9106_LOW_MEMORY
_password_hasher = PasswordHasher.from_parameters(PASSWORD_HASH_PARAMETERS)
# Hash weryfikowany, gdy użytkownik nie istnieje – logowanie trwa wtedy tyle samo,
# więc czas odpowiedzi nie zdradza, czy konto istnieje.
_DUMMY_HASH = _password_hasher.hash(secrets.token_urlsafe(16))

audit_logger = logging.getLogger("corporatechat.audit")


def hash_password(password: str) -> str:
    return _password_hasher.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    """Sprawdza hasło. Dla braku konta (`None`) liczy hash i tak, żeby czas odpowiedzi był taki sam."""
    if password_hash is None:
        _matches(_DUMMY_HASH, password)
        return False
    return _matches(password_hash, password)


def password_needs_rehash(password_hash: str) -> bool:
    """Czy hash ma inne parametry niż obecne (np. słabsze, sprzed zmiany profilu) i trzeba go przeliczyć.

    Wywoływać tylko po udanej weryfikacji – wtedy znamy hasło i wiemy, że hash jest poprawny.
    """
    return _password_hasher.check_needs_rehash(password_hash)


def _matches(password_hash: str, password: str) -> bool:
    try:
        return _password_hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def new_session_token() -> str:
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def tokens_equal(a: str, b: str) -> bool:
    """Porównanie w stałym czasie – czas odpowiedzi nie zdradza, ile znaków się zgadza."""
    return secrets.compare_digest(a.encode(), b.encode())


# --- Klucz aplikacji i szyfrowanie sekretów --------------------------------------------------------

MIN_SECRET_KEY = 32
DEFAULT_SECRET_KEY_FILE = Path(__file__).resolve().parent / ".secret_key"


def load_secret_key(env: Mapping[str, str] = os.environ, path: Path | None = None) -> str:
    """Klucz aplikacji: ze zmiennej SECRET_KEY, a bez niej z pliku tworzonego przy pierwszym starcie.

    Klucz podpisuje ciasteczko logowania SSO i szyfruje sekret klienta OIDC zapisany w bazie, więc musi być
    stały między restartami. Plik `.secret_key` (uprawnienia 0600, w .gitignore) leży obok kodu, ścieżkę zmienia
    SECRET_KEY_FILE (albo DATA_DIR – wtedy `DATA_DIR/.secret_key`). Na serwerze lepiej podać SECRET_KEY z menedżera sekretów.
    """
    key = env.get("SECRET_KEY", "").strip()
    if key:
        if len(key) < MIN_SECRET_KEY:
            raise RuntimeError(f"SECRET_KEY musi mieć co najmniej {MIN_SECRET_KEY} znaki")
        return key
    path = path or Path(env.get("SECRET_KEY_FILE", "") or (Path(env["DATA_DIR"]) / ".secret_key" if env.get("DATA_DIR")
                                                         else DEFAULT_SECRET_KEY_FILE))
    if path.exists():
        key = path.read_text(encoding="utf-8").strip()
        if len(key) < MIN_SECRET_KEY:
            raise RuntimeError(f"Plik {path} zawiera za krótki klucz – usuń go, aplikacja utworzy nowy")
        return key
    key = secrets.token_urlsafe(48)
    # O_EXCL: nie nadpisujemy pliku utworzonego równolegle; 0o600: czytelny tylko dla konta serwera.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as file:
        file.write(key)
    logging.getLogger("corporatechat").info("Utworzono klucz aplikacji w %s", path)
    return key


class SecretBox:
    """Szyfrowanie sekretów zapisywanych w bazie (Fernet: AES-128-CBC + HMAC-SHA256) kluczem pochodnym od klucza aplikacji.

    Chroni np. sekret klienta OIDC przed wyciekiem z kopii zapasowej samej bazy. Po zmianie klucza aplikacji
    zapisanych sekretów nie da się odczytać – trzeba je wpisać ponownie.
    """

    def __init__(self, secret_key: str, purpose: str) -> None:
        derived = hashlib.sha256(f"corporatechat:{purpose}:{secret_key}".encode()).digest()
        self._fernet = Fernet(base64.urlsafe_b64encode(derived))

    def encrypt(self, value: str) -> str:
        return self._fernet.encrypt(value.encode()).decode()

    def decrypt(self, token: str) -> str | None:
        try:
            return self._fernet.decrypt(token.encode()).decode()
        except InvalidToken:
            return None


# --- Limity zapytań i audyt ------------------------------------------------------------------------

class RateLimiter:
    """Przesuwne okno: najwyżej `limit` zdarzeń na klucz w ciągu `window` sekund.

    Stan jest w pamięci procesu (jak menedżer połączeń WebSocket), więc przy kilku instancjach
    aplikacji limit trzeba przenieść np. do Redisa albo na reverse proxy.
    """

    def __init__(self, limit: int, window: float) -> None:
        self.limit = limit
        self.window = window
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()  # zwykłe endpointy FastAPI działają w puli wątków

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            hits = self._hits.setdefault(key, deque())
            while hits and hits[0] <= now - self.window:
                hits.popleft()
            if len(hits) >= self.limit:
                return False
            hits.append(now)
            if len(self._hits) > 10_000:
                self._purge(now)
            return True

    def _purge(self, now: float) -> None:
        """Usuwa klucze bez zdarzeń w bieżącym oknie, żeby słownik nie rósł bez końca."""
        for key in [k for k, hits in self._hits.items() if not hits or hits[-1] <= now - self.window]:
            del self._hits[key]

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


def audit(event: str, *, user: str | None = None, ip: str | None = None, level: int = logging.INFO, **fields) -> None:
    """Zdarzenie bezpieczeństwa jako jedna linia JSON (czas dodaje formatter). Bez treści wiadomości.

    Odmowy i podejrzane zdarzenia logujemy na poziomie WARNING, żeby SIEM mógł na nie alarmować.
    """
    record = {"event": event, "user": user, "ip": ip, **fields}
    audit_logger.log(level, json.dumps(record, ensure_ascii=False, default=str))
