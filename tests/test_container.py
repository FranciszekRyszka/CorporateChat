"""Przygotowanie do uruchomienia w kontenerze (etap 3): konfiguracja serwera, kontrola stanu, nagłówki proxy,
katalog danych oraz statyczne reguły dla Dockerfile, .dockerignore i requirements.lock.

Sam obraz budują i sprawdzają zadania w .github/workflows/ci-cd.yml (Hadolint, Trivy, test dymny kontenera);
te testy działają bez Dockera, więc pilnują reguł także lokalnie i przy każdym uruchomieniu pytest.
"""
import ipaddress
import os
import re
import subprocess
import sys
from pathlib import Path

import httpx
import pytest
import uvicorn

import healthcheck
import main
from conftest import _free_port, serve_in_thread
from database import drop_all

ROOT = Path(__file__).resolve().parent.parent
DOCKERFILE = (ROOT / "Dockerfile").read_text(encoding="utf-8")
DOCKERIGNORE = (ROOT / ".dockerignore").read_text(encoding="utf-8")
LOCK = (ROOT / "requirements.lock").read_text(encoding="utf-8")
DEV_LOCK = (ROOT / "requirements-dev.lock").read_text(encoding="utf-8")
APP_MODULES = sorted(p.name for p in ROOT.glob("*.py"))  # moduły aplikacji (testy są w tests/)


# --- Konfiguracja serwera ------------------------------------------------------------------------

def test_server_listens_locally_unless_host_is_set():
    assert main.server_options({})["host"] == "127.0.0.1"
    assert main.server_options({"HOST": "0.0.0.0", "PORT": "9000"})["host"] == "0.0.0.0"
    assert main.server_options({"PORT": "9000"})["port"] == 9000


def test_server_options_keep_protections():
    options = main.server_options({})
    assert options["ws_max_size"] == main.WS_MAX_SIZE  # limit ramki WebSocket (A06-1)
    assert options["server_header"] is False
    assert options["workers"] == 1  # stan w pamięci procesu – jedna instancja
    # Domyślnie nagłówkom proxy ufamy tylko z localhost, a nie z dowolnego adresu.
    assert options["proxy_headers"] is True and options["forwarded_allow_ips"] == "127.0.0.1,::1"
    assert main.server_options({"FORWARDED_ALLOW_IPS": "10.0.0.5"})["forwarded_allow_ips"] == "10.0.0.5"


@pytest.fixture
def proxied_server(request):
    """Serwer z ustawieniami jak w `python main.py`; parametr: adresy zaufanego proxy."""
    drop_all()
    port = _free_port()
    options = {**main.server_options({"FORWARDED_ALLOW_IPS": request.param}), "port": port}
    options.pop("workers")
    with serve_in_thread(uvicorn.Config(main.app, log_level="warning", **options)) as url:
        yield url


@pytest.mark.parametrize(("proxied_server", "allowed"), [("127.0.0.1", True), ("10.9.9.9", False)],
                         ids=["zaufane-proxy", "obcy-nadawca"], indirect=["proxied_server"])
def test_forwarded_address_is_trusted_only_from_configured_proxy(proxied_server, allowed, monkeypatch):
    """X-Forwarded-For od zaufanego proxy daje prawdziwy adres klienta (tu: z sieci firmowej, więc panel jest dostępny);
    od innego nadawcy jest ignorowany – inaczej każdy ominąłby ADMIN_ALLOWED_NETWORKS jednym nagłówkiem."""
    monkeypatch.setattr(main, "ADMIN_ALLOWED_NETWORKS", [ipaddress.ip_network("10.0.0.0/8")])
    res = httpx.get(proxied_server + "/admin", headers={"X-Forwarded-For": "10.1.2.3"})
    assert res.status_code == (200 if allowed else 404)


# --- Kontrola stanu --------------------------------------------------------------------------------

def test_healthz_reports_ok(client):
    res = client.get("/healthz")
    assert res.status_code == 200 and res.json() == {"status": "ok"}
    assert res.headers["cache-control"] == "no-store"


def test_healthz_reports_broken_database_without_details(client, monkeypatch, tmp_path):
    from sqlalchemy import create_engine

    broken = create_engine(f"sqlite:///{(tmp_path / 'brak' / 'archive.db').as_posix()}")  # katalog nie istnieje
    monkeypatch.setattr(main, "archive_engine", broken)
    res = client.get("/healthz")
    assert res.status_code == 503 and res.json() == {"status": "error"}  # bez ścieżek i treści wyjątku (A10-3)


def test_healthcheck_uses_allowed_host_and_port():
    request = healthcheck.health_request({"ALLOWED_HOSTS": " chat.firma.pl , 127.0.0.1", "PORT": "8080"})
    assert request.full_url == "http://127.0.0.1:8080/healthz"
    assert request.get_header("Host") == "chat.firma.pl"
    assert healthcheck.health_request({"ALLOWED_HOSTS": "*.firma.pl"}).get_header("Host") == "health.firma.pl"
    assert healthcheck.health_request({}).get_header("Host") == "localhost"
    assert healthcheck.health_request({"SSL_CERTFILE": "/c.pem"}).full_url.startswith("https://")


def test_healthcheck_against_running_server(live_server):
    port = live_server.rsplit(":", 1)[1]
    assert healthcheck.main({"PORT": port}) == 0
    assert healthcheck.main({"PORT": str(_free_port())}) == 1  # nikt nie słucha


# --- Katalog danych (wolumen /data w kontenerze) ---------------------------------------------------

def test_data_dir_moves_databases_and_secret_key(tmp_path):
    env = {k: v for k, v in os.environ.items() if not k.endswith("_DATABASE_URL") and k not in ("SECRET_KEY", "SECRET_KEY_FILE")}
    env["DATA_DIR"] = str(tmp_path)
    code = ("import database, security; print(database.USERS_DATABASE_URL); print(database.MESSAGES_DATABASE_URL);"
            "print(database.ARCHIVE_DATABASE_URL); security.load_secret_key()")
    out = subprocess.run([sys.executable, "-c", code], cwd=ROOT, env=env, capture_output=True, text=True, check=True)
    assert out.stdout.split() == [f"sqlite:///{(tmp_path / name).as_posix()}"
                                  for name in ("users.db", "messages.db", "archive.db")]
    key_file = tmp_path / ".secret_key"
    assert key_file.exists()
    if os.name == "posix":
        assert key_file.stat().st_mode & 0o777 == 0o600


# --- Dockerfile ------------------------------------------------------------------------------------

def _instructions(name: str) -> list[str]:
    joined = re.sub(r"\\\n", " ", DOCKERFILE)
    return [line.split(None, 1)[1] for line in joined.splitlines() if line.split(None, 1)[:1] == [name]]


def test_base_images_are_pinned_to_digest():
    images = [line.split()[0] for line in _instructions("FROM")]
    assert len(images) == 2  # multi-stage: etap budujący i obraz końcowy
    assert all(re.fullmatch(r"[\w./:-]+@sha256:[0-9a-f]{64}", image) for image in images), images


def test_final_image_is_distroless_and_python_versions_match():
    builder, final = (line.split()[0] for line in _instructions("FROM"))
    assert final.startswith("gcr.io/distroless/python3-debian13:nonroot@")
    assert builder.startswith("python:3.13-slim-trixie@")  # Python 3.13 = Python z Debiana 13 w distroless


def test_final_image_runs_as_non_root():
    users = _instructions("USER")
    assert users == ["65532:65532"]  # numerycznie – runAsNonRoot w Kubernetesie da się sprawdzić bez /etc/passwd
    final_stage = DOCKERFILE.split("\nFROM ")[-1]
    assert "USER 65532:65532" in final_stage


def test_dockerfile_has_no_secrets_or_risky_instructions():
    assert not _instructions("ADD")  # ADD pobiera z sieci i rozpakowuje archiwa – COPY wystarcza
    assert not _instructions("ARG")
    env = " ".join(_instructions("ENV"))
    assert not re.search(r"(SECRET|PASSWORD|TOKEN|CLIENT_SECRET)\w*=", env)
    assert "--require-hashes" in DOCKERFILE and "--only-binary=:all:" in DOCKERFILE
    assert _instructions("HEALTHCHECK") and _instructions("HEALTHCHECK")[0].endswith('CMD ["python3", "healthcheck.py"]')
    assert _instructions("ENTRYPOINT") == ['["python3", "main.py"]']  # forma exec: bez powłoki, sygnały do Pythona


def test_dockerfile_copies_every_app_module():
    copied = " ".join(_instructions("COPY"))
    missing = [module for module in APP_MODULES if module not in copied]
    assert missing == [], f"Dopisz do COPY w Dockerfile i do .dockerignore: {missing}"


# --- .dockerignore ---------------------------------------------------------------------------------

def test_dockerignore_is_an_allow_list_without_data():
    lines = [line.strip() for line in DOCKERIGNORE.splitlines() if line.strip() and not line.startswith("#")]
    assert lines[0] == "*"  # najpierw wszystko wykluczone
    allowed = sorted(line[1:] for line in lines if line.startswith("!"))
    assert allowed == sorted([*APP_MODULES, "static/", "requirements.lock"])
    for pattern in ("**/*.db", "**/.secret_key", "**/.env"):
        assert pattern in lines


# --- requirements.lock -----------------------------------------------------------------------------

def _locked(text: str = LOCK) -> dict[str, str]:
    return {m[0].lower().replace("_", "-"): m[1] for m in re.findall(r"^([A-Za-z0-9._-]+)==([^\s;\\]+)", text, re.M)}


def test_lock_matches_requirements():
    """Wersje przypięte w requirements.txt muszą być w pliku blokady – inaczej obraz i testy miałyby inne pakiety."""
    pinned = re.findall(r"^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?==(\S+)", (ROOT / "requirements.txt").read_text(), re.M)
    locked = _locked()
    mismatched = {name: version for name, version in pinned if locked.get(name.lower()) != version}
    assert mismatched == {}, "Wygeneruj ponownie requirements.lock (polecenie w nagłówku pliku)"


def test_every_locked_package_has_hashes():
    entries = re.findall(r"^[A-Za-z0-9._-]+==.*?(?=^[A-Za-z0-9]|\Z)", LOCK, re.M | re.S)
    without_hash = [entry.split()[0] for entry in entries if "--hash=sha256:" not in entry]
    assert len(entries) == len(_locked()) >= 30 and without_hash == []


def test_dev_lock_matches_requirements():
    """Narzędzia testowe w CI z pliku blokady z hashami (requirements-dev.lock): wersje z requirements-dev.txt,
    każdy pakiet z hashem, a pakiety aplikacji w tych samych wersjach co w obrazie (requirements.lock)."""
    dev = _locked(DEV_LOCK)
    pinned = re.findall(r"^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?==(\S+)", (ROOT / "requirements-dev.txt").read_text(), re.M)
    assert {name: version for name, version in pinned if dev.get(name.lower()) != version} == {}, \
        "Wygeneruj ponownie requirements-dev.lock (polecenie w nagłówku pliku)"
    assert {name: version for name, version in _locked().items() if dev.get(name) != version} == {}
    entries = re.findall(r"^[A-Za-z0-9._-]+==.*?(?=^[A-Za-z0-9]|\Z)", DEV_LOCK, re.M | re.S)
    assert len(entries) == len(dev) and [e.split()[0] for e in entries if "--hash=sha256:" not in e] == []


def test_ci_installs_dev_tools_only_with_hashes():
    """Żadne `pip install` w potokach nie instaluje pakietów bez kontroli hashy (requirements-dev.txt, nazwa==wersja)."""
    for workflow in (ROOT / ".github" / "workflows").glob("*.yml"):
        for line in workflow.read_text(encoding="utf-8").splitlines():
            if "pip install" in line and not line.lstrip().startswith("#"):
                assert "--require-hashes" in line, f"{workflow.name}: {line.strip()}"


def test_installed_packages_match_lock():
    """Testy działają na tych samych wersjach, co obraz (CI instaluje requirements.lock)."""
    from importlib.metadata import PackageNotFoundError, version

    differences = {}
    for name, locked in _locked().items():
        try:
            installed = version(name)
        except PackageNotFoundError:
            continue  # pakiet tylko dla innej platformy (np. uvloop poza Windows)
        if installed != locked:
            differences[name] = (installed, locked)
    assert differences == {}, "pip install --require-hashes -r requirements.lock"

