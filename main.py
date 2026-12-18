"""CorporateChat - czat tekstowy z pokojami projektowymi.

Uruchomienie:
    pip install -r requirements.txt
    python main.py
Następnie otwórz http://127.0.0.1:8000 w przeglądarce.

Identyfikatory znalezisk w komentarzach (np. A07-1) odnoszą się do dokumentacja/owasp.md.
"""
import asyncio
import ipaddress
import logging
import os
import sys
import threading
from collections.abc import Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import uvicorn
from fastapi import APIRouter, Depends, FastAPI, Query, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text as sql_text
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import Headers
from starlette.middleware.sessions import SessionMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.types import ASGIApp, Message, Receive, Scope, Send

import oidc
import services
from database import SessionLocal, archive_engine, create_all, get_db, messages_engine, users_engine
from models import Room, User
from schemas import (AdminSetup, ArchiveSettingsIn, Credentials, LoginCredentials, LoginSettingsIn, MemberAdd, MemberOut, MessageCreate,
                     MessageOut, RoomCreate, RoomOut, SsoConfigIn, UserOut)
from security import RateLimiter, SecretBox, audit, hash_token, load_secret_key

STATIC_DIR = Path(__file__).parent / "static"
SESSION_COOKIE = "session"

# --- Konfiguracja (zmienne środowiskowe) ---------------------------------------------------------

# Nazwy hostów, pod którymi serwer odpowiada – ochrona przed DNS rebinding (A02-1).
ALLOWED_HOSTS = [h.strip() for h in os.getenv("ALLOWED_HOSTS", "localhost,127.0.0.1").split(",") if h.strip()]
# Dokumentacja API (/docs, /redoc, /openapi.json) tylko na żądanie, np. w środowisku deweloperskim (A02-3).
ENABLE_API_DOCS = os.getenv("ENABLE_API_DOCS") == "1"
# Flaga Secure ciasteczka sesji: "1" zawsze, "0" nigdy, domyślnie gdy żądanie przyszło przez HTTPS (A04-1).
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "auto")
# Logowanie hasłem (konta lokalne): LOCAL_LOGIN=0/1 ma pierwszeństwo, bez niej decyduje panel administratora.
LOCAL_LOGIN_ENV = os.getenv("LOCAL_LOGIN")
# Panel administratora tylko z tych sieci (np. "10.0.0.0/8,192.168.1.0/24"); spoza nich odpowiada 404. Puste = bez ograniczeń.
ADMIN_ALLOWED_NETWORKS = [
    ipaddress.ip_network(net.strip(), strict=False)
    for net in os.getenv("ADMIN_ALLOWED_NETWORKS", "").split(",") if net.strip()
]
ADMIN_COOKIE = "admin_session"
MAX_BODY_BYTES = 64 * 1024  # limit ciała żądania HTTP (A06-1)
WS_MAX_SIZE = 64 * 1024     # limit ramki WebSocket przy uruchomieniu przez `python main.py` (A06-1)
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

CONTENT_SECURITY_POLICY = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; "
    "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)
SECURITY_HEADERS = {
    "Content-Security-Policy": CONTENT_SECURITY_POLICY,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}

# Limity zapytań (A06-1). Stan w pamięci procesu – przy wielu instancjach przenieść na proxy lub do Redisa.
message_limiter = RateLimiter(limit=20, window=10)         # wiadomości na użytkownika (REST i WebSocket razem)
registration_limiter = RateLimiter(limit=10, window=3600)  # nowe konta z jednego adresu IP
login_limiter = RateLimiter(limit=20, window=300)          # próby logowania z jednego adresu IP
room_limiter = RateLimiter(limit=10, window=3600)          # nowe pokoje na użytkownika
admin_login_limiter = RateLimiter(limit=10, window=900)    # logowanie do panelu z jednego adresu IP
admin_setup_limiter = RateLimiter(limit=5, window=900)     # próby użycia klucza instalacyjnego z jednego adresu IP
RATE_LIMITERS = (message_limiter, registration_limiter, login_limiter, room_limiter, admin_login_limiter,
                 admin_setup_limiter)

logger = logging.getLogger("corporatechat")


def configure_logging() -> None:
    """Logi aplikacji i audytu (logger `corporatechat.audit`) na standardowe wyjście błędów (A09-1)."""
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
        logger.addHandler(handler)
    logger.setLevel(logging.INFO)


configure_logging()

# Klucz aplikacji (SECRET_KEY albo plik .secret_key): podpisuje ciasteczko logowania SSO, szyfruje sekret klienta w bazie.
SECRET_KEY = load_secret_key()
secret_box = SecretBox(SECRET_KEY, "oidc-client-secret")

# Dostawca SSO (OIDC), np. Keycloak lub Authentik: ze zmiennych OIDC_* albo z panelu administratora.
sso = oidc.SsoProvider(oidc.settings_from_env())


class LoginSettings:
    """Czy działa logowanie hasłem w czacie. Konto administratora loguje się do panelu zawsze (dostęp awaryjny)."""

    def __init__(self, env_value: str | None) -> None:
        self.env_value = env_value
        self.panel_value: bool | None = None

    @property
    def managed_by_env(self) -> bool:
        return self.env_value is not None

    @property
    def local_login(self) -> bool:
        if self.managed_by_env:
            return self.env_value != "0"
        return True if self.panel_value is None else self.panel_value


login_settings = LoginSettings(LOCAL_LOGIN_ENV)


# --- Połączenia WebSocket ------------------------------------------------------------------------

@dataclass(frozen=True)
class Connection:
    username: str
    session: str  # skrót tokenu sesji, żeby po wylogowaniu zamknąć tylko połączenia tej sesji
    user_id: int  # blokada i hasło tymczasowe zamykają wszystkie połączenia konta, także z sesji spoza listy


class ConnectionManager:
    """Aktywne połączenia WebSocket: pokój -> {websocket: połączenie}.

    Zmieniany w pętli zdarzeń, ale czytany także ze zwykłych endpointów działających w puli wątków
    (liczniki online), więc dostęp do słownika chroni blokada. Wysyłanie odbywa się poza blokadą.
    """

    def __init__(self) -> None:
        self.active: dict[str, dict[WebSocket, Connection]] = {}
        self._lock = threading.Lock()

    def connect(self, room: str, ws: WebSocket, connection: Connection) -> None:
        with self._lock:
            self.active.setdefault(room, {})[ws] = connection

    def disconnect(self, room: str, ws: WebSocket) -> None:
        with self._lock:
            conns = self.active.get(room)
            if conns is not None:
                conns.pop(ws, None)
                if not conns:
                    self.active.pop(room, None)

    def clear(self) -> None:
        with self._lock:
            self.active.clear()

    def online_users(self, room: str) -> set[str]:
        with self._lock:
            return {conn.username for conn in self.active.get(room, {}).values()}

    def online_rooms(self) -> dict[str, list[str]]:
        """Nick -> pokoje, w których użytkownik jest teraz połączony (dla panelu administratora)."""
        with self._lock:
            rooms: dict[str, set[str]] = {}
            for room, conns in self.active.items():
                for conn in conns.values():
                    rooms.setdefault(conn.username, set()).add(room)
        return {username: sorted(names) for username, names in rooms.items()}

    def _sockets(self, room: str) -> list[WebSocket]:
        with self._lock:
            return list(self.active.get(room, {}))

    async def broadcast(self, room: str, payload: dict) -> None:
        for ws in self._sockets(room):
            try:
                await ws.send_json(payload)
            except Exception as exc:  # zerwane połączenie nie może przerwać rozsyłania do pozostałych
                logger.warning("Nie udało się wysłać zdarzenia do #%s: %r – rozłączam klienta", room, exc)
                self.disconnect(room, ws)

    async def close_room(self, room: str) -> None:
        with self._lock:
            sockets = list(self.active.pop(room, {}))
        for ws in sockets:
            await close_quietly(ws, 4410, "Pokój został usunięty")

    async def _close_matching(self, predicate, reason: str) -> int:
        with self._lock:
            matching = [(room, ws) for room, conns in self.active.items() for ws, conn in conns.items()
                        if predicate(conn)]
        for room, ws in matching:
            self.disconnect(room, ws)
            await close_quietly(ws, 4401, reason)
        return len(matching)

    async def close_session(self, session: str, reason: str = "Wylogowano") -> None:
        await self._close_matching(lambda conn: conn.session == session, reason)

    async def close_user(self, user_id: int, reason: str) -> int:
        """Wszystkie połączenia konta – po blokadzie i haśle tymczasowym.

        Nie według listy sesji usuniętych w bazie: logowanie kończące się w tej samej chwili mogło zapisać sesję,
        której na liście nie było, i otworzyć z nią WebSocket. Połączenie zarejestrowane już po tym zamknięciu
        zamyka ponowne sprawdzenie sesji w websocket_endpoint (blokada jest wtedy zapisana w bazie).
        """
        return await self._close_matching(lambda conn: conn.user_id == user_id, reason)


async def close_quietly(ws: WebSocket, code: int, reason: str = "") -> None:
    try:
        await ws.close(code=code, reason=reason)
    except Exception as exc:  # połączenie mogło już zostać zamknięte przez klienta
        logger.debug("Zamknięcie WebSocketu (kod %s) nie powiodło się: %r", code, exc)


manager = ConnectionManager()


# --- Pomocnicze ----------------------------------------------------------------------------------

@dataclass(frozen=True)
class CurrentUser:
    id: int
    username: str


def client_ip(conn: Request | WebSocket) -> str | None:
    return conn.client.host if conn.client else None


def is_same_origin(headers: Headers) -> bool:
    """Czy żądanie przeglądarki pochodzi z tej samej strony (A01-4, CSRF).

    Przeglądarki zawsze wysyłają `Origin` przy WebSocket i przy żądaniach POST/DELETE, więc jego brak oznacza
    klienta spoza przeglądarki (np. curl), którego te ataki nie dotyczą. `Host` sprawdza wcześniej TrustedHostMiddleware.
    """
    origin = headers.get("origin")
    if origin is None:
        return True
    return urlsplit(origin).netloc.lower() == headers.get("host", "").lower()


def system_event(text: str, type_: str = "system") -> dict:
    return {"type": type_, "id": None, "user": "system", "text": text, "ts": datetime.now(timezone.utc).isoformat()}


def user_to_out(user: User) -> UserOut:
    return UserOut(username=user.username, created_at=services.iso(user.created_at))


def room_to_out(room: Room) -> RoomOut:
    return RoomOut(
        name=room.name,
        description=room.description,
        owner=room.owner.username,
        private=room.is_private,
        members=len(room.members),
        online=len(manager.online_users(room.name)),
        created_at=services.iso(room.created_at),
    )


def set_session_cookie(response: Response, request: Request, token: str) -> None:
    secure = COOKIE_SECURE == "1" or (COOKIE_SECURE == "auto" and request.url.scheme == "https")
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=int(services.SESSION_TTL.total_seconds()),
        httponly=True,       # niedostępne dla JavaScriptu – XSS nie wykradnie sesji
        samesite="strict",   # niewysyłane z żądaniami z innych stron (CSRF)
        secure=secure,
        path="/",
    )


def current_user(request: Request, db: Session = Depends(get_db)) -> CurrentUser:
    """Tożsamość wyłącznie z sesji w ciasteczku, nigdy z nagłówka ani parametru od klienta (A07-1)."""
    user = services.get_session_user(db, request.cookies.get(SESSION_COOKIE))
    if user is None:
        raise services.Unauthorized("Zaloguj się")
    request.state.user = user.username  # dla dziennika audytu
    return CurrentUser(user.id, user.username)


# Operacje na bazie dla endpointów `async def`. Zapytania SQLAlchemy są synchroniczne, więc wykonujemy je
# w puli wątków (run_in_threadpool), żeby nie blokowały pętli zdarzeń obsługującej wszystkich klientów (A06-2).

def _post_message(user_id: int, room: str, text: str) -> dict:
    if not message_limiter.allow(f"user:{user_id}"):
        raise services.TooManyRequests("Za dużo wiadomości – zwolnij")
    with SessionLocal() as db:
        return services.message_to_dict(services.post_message(db, user_id, room, text))


def _post_message_in_session(token: str | None, room: str, text: str) -> dict:
    """Wiadomość z WebSocketu: sesja sprawdzana przy każdej wiadomości, więc wygasła sesja przestaje działać."""
    with SessionLocal() as db:
        user = services.get_session_user(db, token)
        if user is None:
            raise services.Unauthorized("Sesja wygasła – zaloguj się ponownie")
        user_id = user.id
    return _post_message(user_id, room, text)


def _delete_message(user_id: int, message_id: int) -> str:
    with SessionLocal() as db:
        return services.delete_message(db, user_id, message_id)


def _delete_room(user_id: int, room: str) -> str:
    with SessionLocal() as db:
        return services.delete_room(db, user_id, room)


def _delete_session(token: str | None) -> None:
    with SessionLocal() as db:
        services.delete_session(db, token)


def _session_is_valid(token: str | None) -> bool:
    with SessionLocal() as db:
        return services.get_session_user(db, token) is not None


@dataclass(frozen=True)
class WebSocketJoin:
    room: str
    user_id: int
    username: str
    history: list[dict]


def _join_over_websocket(token: str | None, room: str) -> WebSocketJoin:
    with SessionLocal() as db:
        user = services.get_session_user(db, token)
        if user is None:
            raise services.Unauthorized("Zaloguj się")
        joined = services.join_room(db, user.id, room)
        history = [services.message_to_dict(m) for m in services.get_history(db, user.id, joined.name)]
        return WebSocketJoin(joined.name, user.id, user.username, history)


# --- Aplikacja i middleware ----------------------------------------------------------------------

def _init_database() -> str | None:
    """Tabele, dane startowe, ustawienia z panelu. Zwraca klucz instalacyjny, gdy nie ma jeszcze administratora."""
    create_all()
    with SessionLocal() as db:
        services.seed(db)
        panel_sso = services.load_panel_sso(db, secret_box)
        sso.use_panel_settings(panel_sso.settings if panel_sso else None)
        login_settings.panel_value = services.load_local_login(db)
        if not login_settings.local_login and not sso.enabled:
            logger.warning("Logowanie hasłem jest wyłączone, a SSO nie jest skonfigurowane – do czatu nikt się nie zaloguje")
        setup_key = services.issue_startup_setup_key(db)
    _archive_messages()  # przy starcie, potem co ARCHIVE_INTERVAL_SECONDS (archive_periodically)
    return setup_key


ARCHIVE_INTERVAL_SECONDS = 3600


def _archive_messages() -> int:
    with SessionLocal() as db:
        moved = services.archive_messages(db)
        days = services.archive_after(db).days
    if moved:
        logger.info("Zarchiwizowano %d wiadomości (starsze niż %d dni lub z usuniętych pokoi)", moved, days)
    return moved


async def archive_periodically() -> None:
    """Archiwizacja w tle; błąd jest logowany i nie zatrzymuje serwera – kolejna próba za godzinę."""
    while True:
        await asyncio.sleep(ARCHIVE_INTERVAL_SECONDS)
        try:
            await run_in_threadpool(_archive_messages)
        except Exception as exc:
            logger.error("Archiwizacja wiadomości nie powiodła się: %r", exc)


def announce_setup_key(key: str, reason: str) -> None:
    """Klucz instalacyjny na konsolę serwera – celowo nie przez logi, które mogą trafiać do SIEM lub zewnętrznych systemów."""
    line = "=" * 72
    print(
        f"\n{line}\n  CorporateChat – {reason}\n\n"
        f"  Klucz instalacyjny administratora (jednorazowy, ważny {int(services.SETUP_KEY_TTL.total_seconds() // 3600)} h):\n\n"
        f"      {key}\n\n"
        "  Otwórz /admin w przeglądarce i załóż konto administratora tym kluczem.\n"
        f"{line}\n",
        file=sys.stderr,
        flush=True,
    )
    audit("admin_setup_key_issued", reason=reason)


@asynccontextmanager
async def lifespan(app: FastAPI):
    setup_key = await run_in_threadpool(_init_database)
    if setup_key:
        announce_setup_key(setup_key, "brak konta administratora")
    archiver = asyncio.create_task(archive_periodically())
    try:
        yield
    finally:
        archiver.cancel()
        try:
            await archiver
        except asyncio.CancelledError:
            pass


app = FastAPI(
    title="CorporateChat",
    lifespan=lifespan,
    docs_url="/docs" if ENABLE_API_DOCS else None,
    redoc_url="/redoc" if ENABLE_API_DOCS else None,
    openapi_url="/openapi.json" if ENABLE_API_DOCS else None,
)


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    """Odrzuca żądania zmieniające dane z obcych stron (CSRF) i dodaje nagłówki bezpieczeństwa (A02-2)."""
    if request.method not in SAFE_METHODS and not is_same_origin(request.headers):
        audit("csrf_rejected", ip=client_ip(request), method=request.method, path=request.url.path,
              origin=request.headers.get("origin"), level=logging.WARNING)
        response = JSONResponse(status_code=403, content={"detail": "Żądanie z niedozwolonego źródła"})
    else:
        response = await call_next(request)
    for name, value in SECURITY_HEADERS.items():
        response.headers.setdefault(name, value)
    if request.url.scheme == "https":
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    if request.url.path.startswith("/static/"):
        # Przeglądarka może trzymać kopię, ale przy każdym użyciu pyta serwer (ETag → 304), więc po aktualizacji
        # od razu dostaje nowy app.js – bez tego mogła długo używać starej wersji z pamięci podręcznej.
        response.headers.setdefault("Cache-Control", "no-cache")
    else:
        response.headers.setdefault("Cache-Control", "no-store")  # strona i odpowiedzi API zawierają prywatne dane
    return response


class BodySizeLimitMiddleware:
    """Odrzuca ciała żądań HTTP większe niż `max_bytes` kodem 413, także wysyłane bez Content-Length (A06-1).

    Ciało (najwyżej `max_bytes`) jest wczytywane przed wywołaniem aplikacji i podawane jej z bufora,
    więc limit działa niezależnie od tego, jak aplikacja obsługuje błędy odczytu.
    """

    def __init__(self, app: ASGIApp, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        declared = Headers(scope=scope).get("content-length")
        if declared is not None and (not declared.isdigit() or int(declared) > self.max_bytes):
            await self._reject(scope, receive, send)
            return

        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return  # klient zerwał połączenie w trakcie wysyłania
            body += message.get("body", b"")
            if len(body) > self.max_bytes:
                await self._reject(scope, receive, send)
                return
            if not message.get("more_body", False):
                break

        replayed = False

        async def buffered_receive() -> Message:
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return await receive()  # dalej: np. http.disconnect

        await self.app(scope, buffered_receive, send)

    @staticmethod
    async def _reject(scope: Scope, receive: Receive, send: Send) -> None:
        response = JSONResponse(status_code=413, content={"detail": "Za duże żądanie"})
        await response(scope, receive, send)


# Ostatnio dodany middleware działa jako pierwszy: najpierw kontrola Host, potem limit rozmiaru.
# Ciasteczko na czas logowania SSO (state, nonce, code_verifier), ustawiane dopiero przy logowaniu przez SSO.
# SameSite=Lax, bo powrót od dostawcy to nawigacja z innej domeny – ciasteczko Strict nie zostałoby wysłane.
app.add_middleware(
    SessionMiddleware,
    secret_key=SECRET_KEY,
    session_cookie="sso_flow",
    max_age=600,
    same_site="lax",
    https_only=COOKIE_SECURE == "1",
)
app.add_middleware(BodySizeLimitMiddleware, max_bytes=MAX_BODY_BYTES)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=ALLOWED_HOSTS)


def _is_security_event(request: Request, status_code: int) -> bool:
    """401 bez ciasteczka to zwykła wizyta niezalogowanej osoby – logujemy tylko nieważne lub wygasłe sesje."""
    if status_code == 401:
        return SESSION_COOKIE in request.cookies or ADMIN_COOKIE in request.cookies
    return status_code in (403, 429)


@app.exception_handler(services.DomainError)
async def domain_error_handler(request: Request, exc: services.DomainError):
    if _is_security_event(request, exc.status_code):
        audit("rate_limited" if exc.status_code == 429 else "access_denied",
              user=getattr(request.state, "user", None), ip=client_ip(request), method=request.method,
              path=request.url.path, status=exc.status_code, reason=str(exc), level=logging.WARNING)
    # Niektóre błędy niosą dodatkowe pole dla interfejsu, np. password_change_required przy haśle tymczasowym.
    return JSONResponse(status_code=exc.status_code, content={"detail": str(exc), **getattr(exc, "extra", {})})


@app.exception_handler(Exception)
async def unexpected_error_handler(request: Request, exc: Exception):
    # Pełny ślad stosu zapisuje Uvicorn; tu tylko krótka informacja i odpowiedź JSON bez szczegółów (A10-3).
    logger.error("Nieobsłużony błąd %s %s: %r", request.method, request.url.path, exc)
    return JSONResponse(status_code=500, content={"detail": "Błąd serwera"})


# --- Endpointy HTTP ------------------------------------------------------------------------------

@app.get("/", include_in_schema=False)
def index():
    return FileResponse(STATIC_DIR / "index.html")


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


def _databases_respond() -> bool:
    try:
        for engine in (users_engine, messages_engine, archive_engine):
            with engine.connect() as conn:
                conn.execute(sql_text("SELECT 1"))
    except Exception as exc:
        logger.error("Kontrola stanu: baza nie odpowiada: %r", exc)
        return False
    return True


@app.get("/healthz", include_in_schema=False)
def healthz():
    """Kontrola stanu dla HEALTHCHECK Dockera i sond Kubernetesa: czy odpowiadają wszystkie trzy bazy.
    Bez szczegółów błędu w odpowiedzi (A10-3) – te trafiają do logu."""
    if not _databases_respond():
        return JSONResponse(status_code=503, content={"status": "error"})
    return {"status": "ok"}


def require_local_login() -> None:
    if not login_settings.local_login:
        raise services.Forbidden("Logowanie hasłem jest wyłączone – zaloguj się przez SSO")


@app.get("/auth/config")
def auth_config():
    """Dostępne sposoby logowania i reguły hasła dla nowych kont – dla ekranu logowania."""
    provider = {"name": sso.settings.provider_name, "login_url": "/auth/sso/login"} if sso.enabled else None
    return {"local_login": login_settings.local_login, "sso": provider, "password_rules": services.PASSWORD_RULES}


@app.post("/users", response_model=UserOut, status_code=201)
def register_user(body: Credentials, request: Request, response: Response, db: Session = Depends(get_db)):
    require_local_login()
    ip = client_ip(request)
    if not registration_limiter.allow(f"ip:{ip}"):
        raise services.TooManyRequests("Za dużo nowych kont z tego adresu – spróbuj później")
    user = services.register_user(db, body.username, body.password)
    audit("user_registered", user=user.username, ip=ip)
    set_session_cookie(response, request, services.create_session(db, user.id))
    return user_to_out(user)


@app.post("/auth/login", response_model=UserOut)
def login(body: LoginCredentials, request: Request, response: Response, db: Session = Depends(get_db)):
    require_local_login()
    ip = client_ip(request)
    if not login_limiter.allow(f"ip:{ip}"):
        raise services.TooManyRequests("Za dużo prób logowania – spróbuj za kilka minut")
    try:
        user = services.authenticate(db, body.username, body.password, body.new_password)
    except services.Unauthorized:
        audit("login_failed", user=body.username[:64], ip=ip, level=logging.WARNING)
        raise
    except services.AccountBlocked:
        audit("login_blocked", user=body.username[:64], ip=ip, level=logging.WARNING)
        raise
    verified_hash = user.password_hash  # hasło sprawdzone przed chwilą; commit niżej odświeżyłby obiekt z bazy
    services.delete_session(db, request.cookies.get(SESSION_COOKIE))  # poprzednia sesja z tej przeglądarki
    try:
        token = services.create_session(db, user.id, password_hash=verified_hash)
    except services.DomainError:
        audit("login_raced", user=user.username, ip=ip, level=logging.WARNING)
        raise
    set_session_cookie(response, request, token)
    audit("login", user=user.username, ip=ip, password_changed=body.new_password is not None or None)
    return user_to_out(user)


@app.post("/auth/logout", status_code=204)
async def logout(request: Request, user: CurrentUser = Depends(current_user)):
    token = request.cookies.get(SESSION_COOKIE)
    await run_in_threadpool(_delete_session, token)
    await manager.close_session(hash_token(token))
    audit("logout", user=user.username, ip=client_ip(request))
    response = Response(status_code=204)
    response.delete_cookie(SESSION_COOKIE, path="/", httponly=True, samesite="strict")
    return response


def require_sso() -> None:
    if not sso.enabled:
        raise services.NotFound("Logowanie SSO nie jest skonfigurowane")


def sso_failed(request: Request, reason: str, code: str = "error") -> RedirectResponse:
    """Powrót na stronę logowania. Szczegóły tylko w logu – adres zawiera stały kod, nie tekst od dostawcy."""
    audit("sso_failed", ip=client_ip(request), reason=reason[:200], level=logging.WARNING)
    return RedirectResponse(f"/?sso={code}", status_code=303)


def _sso_session(issuer: str | None, subject: str | None, preferred_username: str | None) -> tuple[str, str]:
    with SessionLocal() as db:
        user = services.login_with_identity(db, issuer or "", subject or "", preferred_username)
        return user.username, services.create_session(db, user.id)


@app.get("/auth/sso/login", include_in_schema=False)
async def sso_login(request: Request):
    require_sso()
    redirect_uri = sso.settings.redirect_uri or str(request.url_for("sso_callback"))
    try:
        return await sso.client.authorize_redirect(request, redirect_uri)
    except Exception as exc:  # np. dostawca niedostępny albo błędny OIDC_ISSUER
        logger.warning("Nie udało się rozpocząć logowania SSO: %r", exc)
        return sso_failed(request, f"start: {exc!r}")


@app.get("/auth/sso/callback", name="sso_callback", include_in_schema=False)
async def sso_callback(request: Request):
    """Powrót od dostawcy: wymiana kodu na tokeny, weryfikacja id_token, sesja aplikacji."""
    require_sso()
    try:
        settings, client = sso.settings, sso.client  # konfiguracja może zmienić się w panelu w trakcie logowania
        metadata = await client.load_server_metadata()
        rules = oidc.id_token_rules(settings, metadata["issuer"])
        token = await client.authorize_access_token(request, claims_options=rules)
    except Exception as exc:  # zły state (CSRF), odmowa u dostawcy, błędny podpis / aud / nonce, dostawca niedostępny
        logger.warning("Logowanie SSO odrzucone: %r", exc)
        return sso_failed(request, repr(exc))
    claims = token.get("userinfo") or {}  # zweryfikowane claimy z id_token
    try:
        username, session_token = await run_in_threadpool(
            _sso_session, claims.get("iss"), claims.get("sub"), claims.get(settings.username_claim)
        )
    except services.AccountBlocked as exc:
        return sso_failed(request, str(exc), code="blocked")
    except services.DomainError as exc:
        return sso_failed(request, str(exc))
    response = RedirectResponse("/", status_code=303)
    set_session_cookie(response, request, session_token)
    audit("login", user=username, ip=client_ip(request), method="sso", subject=claims.get("sub"))
    return response


@app.get("/auth/me", response_model=UserOut)
def me(user: CurrentUser = Depends(current_user), db: Session = Depends(get_db)):
    return user_to_out(db.get(User, user.id))


@app.get("/rooms", response_model=list[RoomOut])
def list_rooms(user: CurrentUser = Depends(current_user), db: Session = Depends(get_db)):
    return [room_to_out(room) for room in services.list_rooms(db, user.id)]


@app.post("/rooms", response_model=RoomOut, status_code=201)
def create_room(body: RoomCreate, request: Request, user: CurrentUser = Depends(current_user),
                db: Session = Depends(get_db)):
    if not room_limiter.allow(f"user:{user.id}"):
        raise services.TooManyRequests("Za dużo nowych pokoi – spróbuj później")
    room = services.create_room(db, user.id, body.name, body.description, body.private)
    audit("room_created", user=user.username, ip=client_ip(request), room=room.name, private=room.is_private)
    return room_to_out(room)


@app.delete("/rooms/{room}", status_code=204)
async def delete_room(room: str, request: Request, user: CurrentUser = Depends(current_user)):
    room_name = await run_in_threadpool(_delete_room, user.id, room)
    audit("room_deleted", user=user.username, ip=client_ip(request), room=room_name)
    await manager.broadcast(room_name, system_event(f"Pokój #{room_name} został usunięty", "room_deleted"))
    await manager.close_room(room_name)
    return Response(status_code=204)


@app.get("/rooms/{room}/members", response_model=list[MemberOut])
def list_members(room: str, user: CurrentUser = Depends(current_user), db: Session = Depends(get_db)):
    members = services.list_members(db, user.id, room)
    online = manager.online_users(services.normalize_room_name(room))
    return [
        MemberOut(username=m.user.username, joined_at=services.iso(m.joined_at), online=m.user.username in online)
        for m in members
    ]


@app.post("/rooms/{room}/members", response_model=MemberOut, status_code=201)
def add_member(room: str, body: MemberAdd, request: Request, user: CurrentUser = Depends(current_user),
               db: Session = Depends(get_db)):
    membership = services.add_member(db, user.id, room, body.username)
    audit("member_added", user=user.username, ip=client_ip(request), room=membership.room.name,
          member=membership.user.username)
    return MemberOut(
        username=membership.user.username,
        joined_at=services.iso(membership.joined_at),
        online=membership.user.username in manager.online_users(membership.room.name),
    )


@app.post("/rooms/{room}/join", response_model=RoomOut)
def join_room(room: str, user: CurrentUser = Depends(current_user), db: Session = Depends(get_db)):
    return room_to_out(services.join_room(db, user.id, room))


@app.get("/rooms/{room}/messages", response_model=list[MessageOut])
def room_messages(
    room: str,
    limit: int = Query(50, ge=1, le=200),
    before_id: int | None = Query(None, ge=1),
    user: CurrentUser = Depends(current_user),
    db: Session = Depends(get_db),
):
    return [services.message_to_dict(m) for m in services.get_history(db, user.id, room, limit, before_id)]


@app.post("/rooms/{room}/messages", response_model=MessageOut, status_code=201)
async def post_message(room: str, body: MessageCreate, user: CurrentUser = Depends(current_user)):
    msg = await run_in_threadpool(_post_message, user.id, room, body.text)
    await manager.broadcast(msg["room"], msg)
    return msg


@app.delete("/messages/{message_id}", status_code=204)
async def delete_message(message_id: int, request: Request, user: CurrentUser = Depends(current_user)):
    room_name = await run_in_threadpool(_delete_message, user.id, message_id)
    audit("message_deleted", user=user.username, ip=client_ip(request), room=room_name, message_id=message_id)
    await manager.broadcast(room_name, {"type": "deleted", "id": message_id})
    return Response(status_code=204)


# --- Panel administratora ------------------------------------------------------------------------
#
# Zabezpieczenia: osobna sesja panelu (ponowne podanie hasła, ciasteczko tylko dla /admin, wygasa po
# ADMIN_SESSION_MINUTES bezczynności i najpóźniej po 4 h), uprawnienia sprawdzane po stronie serwera przy
# każdym żądaniu, limity prób logowania i użycia klucza, opcjonalna lista sieci (ADMIN_ALLOWED_NETWORKS),
# kontrola Origin dla zmian (CSRF, security_middleware) i wpis w dzienniku audytu dla każdej akcji.

def admin_network_guard(request: Request) -> None:
    """Spoza dozwolonych sieci panel „nie istnieje” (404), żeby nie zdradzać jego adresu."""
    if not ADMIN_ALLOWED_NETWORKS:
        return
    try:
        address = ipaddress.ip_address(client_ip(request) or "")
    except ValueError:
        address = None
    if address is None or not any(address in network for network in ADMIN_ALLOWED_NETWORKS):
        audit("admin_network_denied", ip=client_ip(request), path=request.url.path, level=logging.WARNING)
        raise services.NotFound("Nie znaleziono")


def current_admin(request: Request, db: Session = Depends(get_db)) -> CurrentUser:
    user = services.get_admin_session_user(db, request.cookies.get(ADMIN_COOKIE))
    if user is None:
        raise services.Unauthorized("Zaloguj się do panelu administratora")
    request.state.user = user.username
    return CurrentUser(user.id, user.username)


def set_admin_cookie(response: Response, request: Request, token: str) -> None:
    secure = COOKIE_SECURE == "1" or (COOKIE_SECURE == "auto" and request.url.scheme == "https")
    # Bez max_age: ciasteczko znika po zamknięciu przeglądarki; ważność pilnuje serwer.
    response.set_cookie(ADMIN_COOKIE, token, httponly=True, samesite="strict", secure=secure, path="/admin")


def clear_admin_cookie(response: Response) -> None:
    response.delete_cookie(ADMIN_COOKIE, path="/admin", httponly=True, samesite="strict")


@app.get("/admin", include_in_schema=False, dependencies=[Depends(admin_network_guard)])
def admin_page():
    return FileResponse(STATIC_DIR / "admin.html")


admin_api = APIRouter(prefix="/admin/api", dependencies=[Depends(admin_network_guard)])


@admin_api.get("/status")
def admin_status(db: Session = Depends(get_db)):
    """Czy trzeba założyć pierwsze konto administratora (ekran z polem na klucz instalacyjny) i reguły hasła."""
    return {"setup_required": not services.admin_exists(db), "password_rules": services.PASSWORD_RULES}


@admin_api.post("/setup", status_code=201)
def admin_setup(body: AdminSetup, request: Request, response: Response, db: Session = Depends(get_db)):
    """Konto administratora z kluczem instalacyjnym (wypisanym na konsoli serwera albo wygenerowanym w panelu)."""
    ip = client_ip(request)
    if not admin_setup_limiter.allow(f"ip:{ip}"):
        raise services.TooManyRequests("Za dużo prób – spróbuj za kilkanaście minut")
    try:
        user = services.create_admin_account(db, body.username, body.password, body.setup_key)
    except services.Forbidden:
        audit("admin_setup_failed", user=body.username[:64], ip=ip, level=logging.WARNING)
        raise
    audit("admin_created", user=user.username, ip=ip)
    set_admin_cookie(response, request, services.create_admin_session(db, user.id))
    return {"username": user.username}


@admin_api.post("/login")
def admin_login(body: Credentials, request: Request, response: Response, db: Session = Depends(get_db)):
    ip = client_ip(request)
    if not admin_login_limiter.allow(f"ip:{ip}"):
        raise services.TooManyRequests("Za dużo prób logowania – spróbuj za kilkanaście minut")
    try:
        user = services.authenticate_admin(db, body.username, body.password)
    except services.Unauthorized:
        audit("admin_login_failed", user=body.username[:64], ip=ip, level=logging.WARNING)
        raise
    services.delete_admin_session(db, request.cookies.get(ADMIN_COOKIE))
    set_admin_cookie(response, request, services.create_admin_session(db, user.id))
    audit("admin_login", user=user.username, ip=ip)
    return {"username": user.username}


@admin_api.post("/logout", status_code=204)
def admin_logout(request: Request, admin: CurrentUser = Depends(current_admin), db: Session = Depends(get_db)):
    services.delete_admin_session(db, request.cookies.get(ADMIN_COOKIE))
    audit("admin_logout", user=admin.username, ip=client_ip(request))
    response = Response(status_code=204)
    clear_admin_cookie(response)
    return response


@admin_api.get("/me")
def admin_me(admin: CurrentUser = Depends(current_admin)):
    return {"username": admin.username, "session_minutes": int(services.ADMIN_SESSION_IDLE.total_seconds() // 60)}


def _activity_status(online_rooms: list[str] | None, sessions: int, in_panel: bool) -> str:
    """"online" – połączony teraz z czatem albo z ważną sesją panelu administratora,
    "zalogowany" – ma ważną sesję czatu, ale czat jest zamknięty, "offline" – bez sesji."""
    if online_rooms or in_panel:
        return "online"
    return "zalogowany" if sessions else "offline"


@admin_api.get("/users")
def admin_users(admin: CurrentUser = Depends(current_admin), db: Session = Depends(get_db)):
    """Wszyscy zarejestrowani użytkownicy (także niezalogowani) ze stanem konta, aktywnością i pokojami online."""
    online = manager.online_rooms()
    return [
        {
            "username": u.username,
            "status": _activity_status(online.get(u.username), u.sessions, u.in_panel),
            "in_panel": u.in_panel,
            "method": u.method,
            "admin": u.admin,
            "blocked": u.blocked,
            "password_change_pending": u.password_change_pending,
            "sessions": u.sessions,
            "created_at": u.created_at.isoformat(),
            "online_rooms": online.get(u.username, []),
            "is_me": u.username == admin.username,
        }
        for u in services.list_users(db)
    ]


def _block_user(admin_id: int, username: str) -> tuple[str, int, list[str]]:
    with SessionLocal() as db:
        return services.block_user(db, admin_id, username)


def _issue_temporary_password(admin_id: int, username: str) -> tuple[str, int, str, list[str]]:
    with SessionLocal() as db:
        return services.issue_temporary_password(db, admin_id, username)


@admin_api.post("/users/{username}/block", status_code=204)
async def admin_block_user(username: str, request: Request, admin: CurrentUser = Depends(current_admin)):
    """Blokuje konto: koniec wszystkich sesji (czat i panel), zamknięte połączenia WebSocket, brak logowania."""
    blocked_user, user_id, token_hashes = await run_in_threadpool(_block_user, admin.id, username)
    await manager.close_user(user_id, reason="Konto zostało zablokowane")
    audit("admin_blocked_user", user=admin.username, ip=client_ip(request), target=blocked_user,
          sessions=len(token_hashes), level=logging.WARNING)
    return Response(status_code=204)


@admin_api.delete("/users/{username}/block", status_code=204)
def admin_unblock_user(username: str, request: Request, admin: CurrentUser = Depends(current_admin),
                       db: Session = Depends(get_db)):
    unblocked_user = services.unblock_user(db, admin.id, username)
    audit("admin_unblocked_user", user=admin.username, ip=client_ip(request), target=unblocked_user)
    return Response(status_code=204)


@admin_api.post("/users/{username}/temporary-password", status_code=201)
async def admin_temporary_password(username: str, request: Request, admin: CurrentUser = Depends(current_admin)):
    """Hasło tymczasowe – pokazywane raz; użytkownik musi je zmienić przy logowaniu. Kończy wszystkie jego sesje."""
    target, user_id, password, token_hashes = await run_in_threadpool(_issue_temporary_password, admin.id, username)
    await manager.close_user(user_id, reason="Administrator zmienił hasło")
    audit("admin_temporary_password", user=admin.username, ip=client_ip(request), target=target,
          sessions=len(token_hashes), level=logging.WARNING)  # samego hasła nie logujemy
    return {"username": target, "temporary_password": password,
            "valid_hours": int(services.TEMPORARY_PASSWORD_TTL.total_seconds() // 3600)}


@admin_api.get("/archive")
def admin_archive(admin: CurrentUser = Depends(current_admin), db: Session = Depends(get_db)):
    """Ile wiadomości jest w archiwum – bez treści (archiwum czyta się bezpośrednio z archive.db)."""
    return services.archive_stats(db)


def _save_archive_period(admin_id: int, days) -> tuple[int, int, dict]:
    with SessionLocal() as db:
        previous = services.archive_after(db).days
        services.save_archive_after(db, admin_id, days)
        moved = services.archive_messages(db)
        return previous, moved, services.archive_stats(db)


@admin_api.put("/archive")
async def admin_save_archive_settings(body: ArchiveSettingsIn, request: Request,
                                      admin: CurrentUser = Depends(current_admin)):
    """Zmiana okresu archiwizacji. Krótszy okres przenosi starsze wiadomości od razu, nie po godzinie."""
    previous, moved, stats = await run_in_threadpool(_save_archive_period, admin.id, body.after_days)
    audit("archive_settings_changed", user=admin.username, ip=client_ip(request), previous_days=previous,
          after_days=body.after_days, archived_now=moved)
    return {**stats, "archived_now": moved}


@admin_api.get("/admins")
def admin_list(admin: CurrentUser = Depends(current_admin), db: Session = Depends(get_db)):
    return [{"username": user.username, "created_at": created.isoformat()} for user, created in services.list_admins(db)]


@admin_api.post("/setup-keys", status_code=201)
def admin_new_setup_key(request: Request, admin: CurrentUser = Depends(current_admin), db: Session = Depends(get_db)):
    """Klucz dla kolejnego administratora – pokazywany tylko raz, w bazie zostaje jego skrót."""
    key = services.issue_admin_setup_key(db, created_by=admin.id)
    audit("admin_setup_key_issued", user=admin.username, ip=client_ip(request), reason="panel")
    return {"setup_key": key, "valid_hours": int(services.SETUP_KEY_TTL.total_seconds() // 3600)}


def _sso_view(request: Request, db: Session) -> dict:
    panel = services.load_panel_sso(db, secret_box)
    settings = sso.settings
    return {
        "source": sso.source,
        "managed_by_env": sso.managed_by_env,
        "enabled": sso.enabled,
        "issuer": settings.issuer if settings else "",
        "client_id": settings.client_id if settings else "",
        "client_secret_set": bool(settings and settings.client_secret),  # sam sekret nigdy nie wraca do przeglądarki
        "secret_lost": bool(panel and panel.secret_lost and sso.source == "panel"),
        "provider_name": settings.provider_name if settings else "",
        "scopes": settings.scopes if settings else oidc.DEFAULT_SCOPES,
        "username_claim": settings.username_claim if settings else oidc.DEFAULT_USERNAME_CLAIM,
        "redirect_uri": (settings.redirect_uri or "") if settings else "",
        "callback_url": str(request.url_for("sso_callback")),
        "local_login": login_settings.local_login,
        "local_login_managed_by_env": login_settings.managed_by_env,
    }


def invalid_sso_config(exc: oidc.OidcConfigError) -> services.ValidationError:
    return services.ValidationError(str(exc))


def _settings_from_form(body: SsoConfigIn, current_secret: str | None) -> oidc.OidcSettings:
    secret = None if body.clear_secret else (body.client_secret or current_secret)
    try:
        settings = oidc.build_settings(body.issuer, body.client_id, secret, body.provider_name, body.scopes,
                                       body.username_claim, body.redirect_uri)
        oidc.check_literal_host(settings.issuer)  # adres IP / localhost od razu; nazwy domenowe – przy połączeniu
        return settings
    except oidc.OidcConfigError as exc:
        raise invalid_sso_config(exc) from None


@admin_api.get("/sso")
def admin_get_sso(request: Request, admin: CurrentUser = Depends(current_admin), db: Session = Depends(get_db)):
    return _sso_view(request, db)


@admin_api.put("/sso")
def admin_save_sso(body: SsoConfigIn, request: Request, admin: CurrentUser = Depends(current_admin),
                   db: Session = Depends(get_db)):
    """Spięcie z dostawcą tożsamości (albo wyłączenie SSO). Zmiana działa od razu, bez restartu."""
    if sso.managed_by_env:
        raise services.Conflict("Dostawca jest ustawiony zmiennymi środowiskowymi OIDC_* – zmień je na serwerze")
    if body.enabled:
        panel = services.load_panel_sso(db, secret_box)
        settings = _settings_from_form(body, panel.settings.client_secret if panel else None)
    else:
        if not login_settings.local_login:
            raise services.ValidationError("Najpierw włącz logowanie hasłem – inaczej nikt nie zaloguje się do czatu")
        settings = None
    services.save_panel_sso(db, secret_box, admin.id, settings)
    sso.use_panel_settings(settings)
    audit("sso_configured", user=admin.username, ip=client_ip(request), enabled=settings is not None,
          issuer=settings.issuer if settings else None, client_id=settings.client_id if settings else None,
          client_secret_set=bool(settings and settings.client_secret))
    return _sso_view(request, db)


@admin_api.post("/sso/test")
async def admin_test_sso(body: SsoConfigIn, request: Request, admin: CurrentUser = Depends(current_admin)):
    """Sprawdza połączenie z dostawcą i jego konfigurację przed zapisaniem."""
    settings = _settings_from_form(body, None)
    try:
        result = await oidc.check_provider(settings)
    except oidc.OidcConfigError as exc:
        audit("sso_test_failed", user=admin.username, ip=client_ip(request), issuer=settings.issuer, reason=str(exc))
        raise invalid_sso_config(exc) from None
    audit("sso_tested", user=admin.username, ip=client_ip(request), issuer=settings.issuer)
    return {"ok": True, **result}


@admin_api.put("/login-settings")
def admin_save_login_settings(body: LoginSettingsIn, request: Request, admin: CurrentUser = Depends(current_admin),
                              db: Session = Depends(get_db)):
    if login_settings.managed_by_env:
        raise services.Conflict("Logowanie hasłem jest ustawione zmienną LOCAL_LOGIN – zmień ją na serwerze")
    if not body.local_login and not sso.enabled:
        raise services.ValidationError("Najpierw skonfiguruj SSO – inaczej nikt nie zaloguje się do czatu")
    services.save_local_login(db, admin.id, body.local_login)
    login_settings.panel_value = body.local_login
    audit("login_settings_changed", user=admin.username, ip=client_ip(request), local_login=body.local_login)
    return {"local_login": login_settings.local_login}


app.include_router(admin_api)


# --- WebSocket -----------------------------------------------------------------------------------

@app.websocket("/ws/{room}")
async def websocket_endpoint(ws: WebSocket, room: str):
    ip = client_ip(ws)
    if not is_same_origin(ws.headers):
        # Cross-Site WebSocket Hijacking (A01-4): odmowa jeszcze przed accept(), klient dostaje HTTP 403.
        audit("websocket_rejected", ip=ip, room=room[:64], origin=ws.headers.get("origin"),
              reason="obcy Origin", level=logging.WARNING)
        await ws.close(code=1008)
        return

    await ws.accept()
    token = ws.cookies.get(SESSION_COOKIE)
    try:
        joined = await run_in_threadpool(_join_over_websocket, token, room)
    except services.DomainError as exc:
        if exc.status_code in (401, 403):
            audit("websocket_rejected", ip=ip, room=room[:64], reason=str(exc), level=logging.WARNING)
        await ws.close(code=4000 + exc.status_code, reason=str(exc))
        return

    room_name, username = joined.room, joined.username
    manager.connect(room_name, ws, Connection(username, hash_token(token), joined.user_id))
    # Sesja mogła zostać zakończona (wylogowanie, blokada konta, hasło tymczasowe) między sprawdzeniem powyżej
    # a rejestracją połączenia – wtedy close_session go nie zobaczył, a gniazdo dostawałoby cudze wiadomości.
    if not await run_in_threadpool(_session_is_valid, token):
        manager.disconnect(room_name, ws)
        await close_quietly(ws, 4401, "Sesja wygasła – zaloguj się ponownie")
        return
    try:
        for msg in joined.history:
            await ws.send_json(msg)
        await manager.broadcast(room_name, system_event(f"{username} dołączył(a) do #{room_name}"))
        while True:
            frame = await ws.receive()
            if frame["type"] == "websocket.disconnect":
                break
            text = frame.get("text")
            if text is None:
                await ws.send_json(system_event("Obsługiwane są tylko wiadomości tekstowe", "error"))
                continue
            try:
                msg = await run_in_threadpool(_post_message_in_session, token, room_name, text)
            except services.Unauthorized as exc:
                await ws.close(code=4401, reason=str(exc))
                break
            except services.DomainError as exc:
                if exc.status_code == 429:
                    audit("rate_limited", user=username, ip=ip, room=room_name, level=logging.WARNING)
                await ws.send_json(system_event(str(exc), "error"))
                continue
            await manager.broadcast(room_name, msg)
    except WebSocketDisconnect:
        pass
    except Exception:
        # Nieoczekiwany błąd (np. zablokowana baza): logujemy i zamykamy połączenie kodem 1011 (A10-2, A10-3).
        logger.exception("Błąd połączenia WebSocket w #%s (użytkownik %s)", room_name, username)
        await close_quietly(ws, 1011, "Błąd serwera")
    finally:
        # Zawsze usuwamy połączenie z menedżera, żeby nie zostawał „duch” online (A10-2).
        manager.disconnect(room_name, ws)
        await manager.broadcast(room_name, system_event(f"{username} opuścił(a) #{room_name}"))


def print_new_admin_key() -> None:
    """`python main.py admin-key`: nowy klucz instalacyjny, np. po utracie dostępu do wszystkich kont administratora.
    Wymaga dostępu do serwera (konsola i pliki bazy), więc nie da się go użyć zdalnie."""
    create_all()
    with SessionLocal() as db:
        key = services.issue_admin_setup_key(db)
    announce_setup_key(key, "nowy klucz wygenerowany poleceniem admin-key")


def server_options(env: Mapping[str, str] = os.environ) -> dict:
    """Ustawienia Uvicorna dla `python main.py` (także w obrazie Dockera).

    HOST: domyślnie tylko lokalnie; w kontenerze 0.0.0.0 (port wystawia dopiero `docker run -p` / Service).
    FORWARDED_ALLOW_IPS: adresy reverse proxy, którym wolno podać prawdziwy adres klienta (X-Forwarded-For)
    i schemat (X-Forwarded-Proto). Nagłówki od innych nadawców są ignorowane – inaczej każdy mógłby podać
    dowolny adres i ominąć ADMIN_ALLOWED_NETWORKS oraz limity prób logowania. Domyślnie tylko localhost.
    """
    return {
        "host": env.get("HOST", "127.0.0.1"),
        "port": int(env.get("PORT", "8000")),
        "ws_max_size": WS_MAX_SIZE,
        "ssl_certfile": env.get("SSL_CERTFILE"),
        "ssl_keyfile": env.get("SSL_KEYFILE"),
        "server_header": False,
        "proxy_headers": True,
        "forwarded_allow_ips": env.get("FORWARDED_ALLOW_IPS", "127.0.0.1,::1"),
        "workers": 1,  # stan w pamięci procesu (WebSocket, limity) – dokumentacja w README, „Ograniczenia”
    }


if __name__ == "__main__" and sys.argv[1:] == ["admin-key"]:
    print_new_admin_key()
elif __name__ == "__main__":
    uvicorn.run(app, **server_options())
