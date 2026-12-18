import contextlib
import os
import re
import socket
import tempfile
import threading
import time
from pathlib import Path

import pytest
import uvicorn


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@contextlib.contextmanager
def serve_in_thread(config: uvicorn.Config):
    """Serwer Uvicorn w wątku w tle (testy przeglądarkowe, nagłówki proxy); zwraca adres i zatrzymuje serwer na końcu."""
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started:
        if time.monotonic() > deadline or not thread.is_alive():
            pytest.fail("Serwer testowy nie wystartował")
        time.sleep(0.05)
    try:
        yield f"http://127.0.0.1:{config.port}"
    finally:
        server.should_exit = True
        thread.join(timeout=10)


# Konfiguracja musi być ustawiona przed importem aplikacji, która czyta ją przy imporcie.
_tmpdir = tempfile.mkdtemp(prefix="corporatechat-tests-")
os.environ["USERS_DATABASE_URL"] = f"sqlite:///{Path(_tmpdir) / 'users.db'}"
os.environ["MESSAGES_DATABASE_URL"] = f"sqlite:///{Path(_tmpdir) / 'messages.db'}"
os.environ["ARCHIVE_DATABASE_URL"] = f"sqlite:///{Path(_tmpdir) / 'archive.db'}"
os.environ["ALLOWED_HOSTS"] = "testserver,127.0.0.1,localhost"  # testserver: domyślny Host w TestClient

# Logowanie SSO przez testowego dostawcę OIDC (tests/fake_idp.py), uruchamianego przez fixture `idp`.
from fake_idp import CLIENT_ID, CLIENT_SECRET, FakeIdP  # noqa: E402

IDP_PORT = _free_port()
os.environ["OIDC_ISSUER"] = f"http://localhost:{IDP_PORT}"
os.environ["OIDC_CLIENT_ID"] = CLIENT_ID
os.environ["OIDC_CLIENT_SECRET"] = CLIENT_SECRET
os.environ["OIDC_PROVIDER_NAME"] = "Keycloak"
# Testowy dostawca działa na localhost – sieć dopuszczona wprost (ochrona przed SSRF blokuje ją domyślnie).
os.environ["OIDC_ALLOWED_NETWORKS"] = "127.0.0.0/8,::1/128"
os.environ["SECRET_KEY"] = "klucz-testowy-do-ciasteczka-sso-0123456789"

from fastapi.testclient import TestClient  # noqa: E402

import main  # noqa: E402
import services  # noqa: E402
from database import SessionLocal, drop_all  # noqa: E402
from models import User  # noqa: E402
from security import hash_password  # noqa: E402

TEST_PASSWORD = "Testowe-Haslo-2026"
_TEST_PASSWORD_HASH = hash_password(TEST_PASSWORD)  # liczony raz – Argon2 celowo jest wolny


def reset_app_state() -> None:
    main.manager.clear()
    for limiter in main.RATE_LIMITERS:
        limiter.reset()
    main.login_settings.panel_value = None


@pytest.fixture
def client():
    drop_all()
    reset_app_state()
    with TestClient(main.app) as test_client:  # lifespan tworzy tabele i domyślne pokoje
        yield test_client


def as_user(username: str) -> dict:
    """Nagłówki zalogowanego użytkownika (konto z hasłem TEST_PASSWORD, tworzone przy pierwszym użyciu).

    Każde wywołanie to nowa sesja, jak po zalogowaniu. Nick przechodzi tę samą walidację co przy rejestracji,
    więc zastrzeżonego nicku `system` nie da się tu użyć.
    """
    with SessionLocal() as db:
        user = services._find_user(db, services.normalize_username(username))
        if user is None:
            user = User(username=username, password_hash=_TEST_PASSWORD_HASH)
            db.add(user)
            db.commit()
        token = services.create_session(db, user.id)
    return session_cookie(token)


def session_cookie(token: str) -> dict:
    return {"Cookie": f"{main.SESSION_COOKIE}={token}"}


def forged_identity(username: str) -> dict:
    """Stary sposób „logowania”: sam nick w nagłówku. Używany w testach, że to już nie działa (owasp.md A07-1)."""
    return {"X-Username": username}


# --- Testowy dostawca OIDC -----------------------------------------------------------------------

@pytest.fixture(scope="session")
def _idp_server():
    server = FakeIdP(IDP_PORT)
    server.start()
    yield server
    server.stop()


@pytest.fixture
def idp(_idp_server):
    """Testowy Keycloak; każdy test zaczyna od domyślnego użytkownika (jan.kowalski) i bez manipulacji."""
    _idp_server.reset()
    return _idp_server


# --- Prawdziwy serwer i przeglądarka (testy z `@pytest.mark.browser`) ------------------------------

# REQUIRE_BROWSER_TESTS=1 (ustawiane w CI): brak Playwrighta lub przeglądarki to błąd, a nie pominięcie testów –
# inaczej potok byłby zielony, choć testy przeglądarkowe w ogóle się nie wykonały.
REQUIRE_BROWSER_TESTS = os.getenv("REQUIRE_BROWSER_TESTS") == "1"
# PLAYWRIGHT_TRACE_DIR: katalog na ślady Playwrighta (zrzuty ekranu, DOM, konsola, sieć) z nieudanych testów.
# Podgląd: `python -m playwright show-trace <plik>.zip` albo https://trace.playwright.dev
PLAYWRIGHT_TRACE_DIR = os.getenv("PLAYWRIGHT_TRACE_DIR")
# PLAYWRIGHT_VIDEO_DIR: katalog na filmy (.webm) ze wszystkich testów przeglądarkowych, także udanych –
# żeby zobaczyć, co test naprawdę robił w przeglądarce. Jeden film na każdą otwartą stronę (np. ofiara i atakujący).
PLAYWRIGHT_VIDEO_DIR = os.getenv("PLAYWRIGHT_VIDEO_DIR")
VIDEO_SIZE = {"width": 1280, "height": 720}


def _browser_unavailable(reason: str):
    if REQUIRE_BROWSER_TESTS:
        pytest.fail(f"{reason} (REQUIRE_BROWSER_TESTS=1)", pytrace=False)
    pytest.skip(reason)


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(item, call):
    """Zapisuje wynik każdej fazy testu w `item`, żeby fixture wiedziała, czy test się nie powiódł."""
    report = yield
    setattr(item, f"report_{report.when}", report)
    return report


@pytest.fixture(scope="module")
def browser():
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        _browser_unavailable("Brak pakietu playwright (pip install -r requirements-dev.txt)")
    with sync_playwright() as pw:
        errors = []
        for options in ({}, {"channel": "msedge"}, {"channel": "chrome"}):
            try:
                instance = pw.chromium.launch(**options)
            except Exception as exc:  # brak tej przeglądarki - próbujemy następnej
                errors.append(str(exc).splitlines()[0])
                continue
            yield instance
            instance.close()
            return
        _browser_unavailable("Brak przeglądarki dla Playwrighta: " + "; ".join(errors))


@pytest.fixture
def live_server():
    """Prawdziwy serwer Uvicorn na wolnym porcie, na pustych bazach testowych."""
    drop_all()
    reset_app_state()
    config = uvicorn.Config(main.app, host="127.0.0.1", port=_free_port(), log_level="warning")
    with serve_in_thread(config) as url:
        yield url


@pytest.fixture
def open_page(browser, request):
    """Otwiera stronę czatu; zbiera okna dialogowe i błędy JS, żeby wykryć wykonanie payloadu."""
    opened = []  # (kontekst, strona, rola)

    def _open(base_url: str, role: str = "strona"):
        """`role` trafia do nazwy filmu, np. „ofiara” i „atakujacy” w testach XSS."""
        options = {}
        if PLAYWRIGHT_VIDEO_DIR:
            options = {"viewport": VIDEO_SIZE, "record_video_size": VIDEO_SIZE,
                       "record_video_dir": PLAYWRIGHT_VIDEO_DIR}  # plik dostaje nazwę testu po zamknięciu strony
        context = browser.new_context(**options)
        if PLAYWRIGHT_TRACE_DIR:
            context.tracing.start(screenshots=True, snapshots=True, sources=True)
        page = context.new_page()
        opened.append((context, page, role))
        page.dialogs = []
        # Okna dialogowe są zapisywane (wykrywanie XSS) i odrzucane; strona z `accept_dialogs = True`
        # je akceptuje – np. potwierdzenia „Zablokować konto?” w panelu administratora.
        page.accept_dialogs = False
        page.on("dialog", lambda d: (page.dialogs.append(d.message),
                                     d.accept() if page.accept_dialogs else d.dismiss()))
        page.goto(base_url + "/")
        return page

    yield _open
    failed = any(getattr(request.node, f"report_{phase}", None) is not None
                 and getattr(request.node, f"report_{phase}").failed for phase in ("setup", "call"))
    name = re.sub(r"[^\w.-]+", "_", request.node.name).strip("_")
    for number, (context, page, role) in enumerate(opened, start=1):
        if PLAYWRIGHT_TRACE_DIR:
            # Ślad zapisujemy tylko dla nieudanych testów; dla udanych tylko kończymy nagrywanie.
            path = Path(PLAYWRIGHT_TRACE_DIR) / f"{name}-strona{number}.zip" if failed else None
            context.tracing.stop(path=path)
        context.close()  # film jest kompletny dopiero po zamknięciu kontekstu
        if PLAYWRIGHT_VIDEO_DIR and page.video:
            suffix = "-NIEUDANY" if failed else ""
            page.video.save_as(Path(PLAYWRIGHT_VIDEO_DIR) / f"{name}-{number}-{role}{suffix}.webm")
            page.video.delete()
