"""Przykłady Docker Compose: docker-compose.yml (sama aplikacja) i deploy/authelia/ (Caddy + Authelia + aplikacja).

Testy działają bez Dockera: sprawdzają ograniczenia kontenerów, spójność adresów między plikami (Caddy, Authelia,
zmienne aplikacji), sekrety i certyfikaty z generate_secrets.py oraz konfigurację Authelii wyrenderowaną tak jak
robi to jej filtr szablonów. Uruchomienie stosu i logowanie przez Authelię w przeglądarce sprawdza potok CI/CD
(zadanie „Docker Compose”, skrypt tests/sso_authelia.py).
"""
import base64
import datetime
import hashlib
import importlib.util
import ipaddress
import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

import oidc

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = ROOT / "deploy" / "authelia"
BASIC = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
STACK = yaml.safe_load((EXAMPLE / "docker-compose.yml").read_text(encoding="utf-8"))
CADDYFILE = (EXAMPLE / "Caddyfile").read_text(encoding="utf-8")
AUTHELIA_TEMPLATE = (EXAMPLE / "authelia" / "configuration.yml").read_text(encoding="utf-8")
CHAT_ENV = STACK["services"]["corporatechat"]["environment"]
POSIX = os.name == "posix"

_spec = importlib.util.spec_from_file_location("generate_secrets", EXAMPLE / "generate_secrets.py")
gs = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gs)


@pytest.fixture(scope="module")
def generated(tmp_path_factory):
    base = tmp_path_factory.mktemp("authelia")
    info = gs.generate(base)
    return base, info


def _env_file(path: Path) -> dict[str, str]:
    lines = path.read_text(encoding="utf-8").splitlines()
    return dict(line.split("=", 1) for line in lines if line and not line.startswith("#"))


def _verify_pbkdf2(digest: str, password: str) -> bool:
    """Weryfikacja jak w go-crypt (Authelia): $pbkdf2-sha512$<iteracje>$<sól ab64>$<klucz ab64>."""
    _, name, iterations, salt, key = digest.split("$")
    assert name == "pbkdf2-sha512"
    decode = lambda s: base64.b64decode(s.replace(".", "+") + "=" * (-len(s) % 4))  # noqa: E731
    return hashlib.pbkdf2_hmac("sha512", password.encode(), decode(salt), int(iterations)) == decode(key)


def render_authelia_config(secrets_dir: Path) -> dict:
    """Filtr „template” Authelii dla funkcji użytych w configuration.yml: secret, msquote i mindent.

    secret: zawartość pliku bez końcowych \\n; mindent N "|": dla wartości wieloliniowej "|\\n" + każda linia
    wcięta o N spacji; msquote: wartość jednoliniowa w apostrofach (internal/templates/funcs.go, v4.39.28).
    """
    def substitute(match: re.Match) -> str:
        value = (secrets_dir / Path(match["path"]).name).read_text(encoding="utf-8").rstrip("\n")
        # Podział na filtry po „|” poza cudzysłowami (argument mindent to "|").
        filters = [f.strip() for f in re.split(r'\|(?=(?:[^"]*"[^"]*")*[^"]*$)', match["filters"]) if f.strip()]
        for f in filters:
            if f.startswith("mindent"):
                indent = int(f.split()[1])
                if "\n" in value:
                    value = "|\n" + "\n".join(" " * indent + line for line in value.split("\n"))
            elif f == "msquote":
                if "\n" not in value:
                    value = f"'{value}'"
            else:
                raise AssertionError(f"nieobsługiwany filtr szablonu: {f}")
        return value

    pattern = r'\{\{\s*secret\s+"(?P<path>/secrets/[^"]+)"(?P<filters>[^}]*)\}\}'
    rendered = re.sub(pattern, substitute, AUTHELIA_TEMPLATE)
    assert "{{" not in rendered, "w configuration.yml zostało wyrażenie szablonu, którego test nie zna"
    return yaml.safe_load(rendered)


# --- Ograniczenia kontenerów ---------------------------------------------------------------------

ALL_SERVICES = [("docker-compose.yml", name, svc) for name, svc in BASIC["services"].items()] + \
               [("deploy/authelia/docker-compose.yml", name, svc) for name, svc in STACK["services"].items()]


@pytest.mark.parametrize(("file", "name", "service"), ALL_SERVICES, ids=[f"{f}:{n}" for f, n, _ in ALL_SERVICES])
def test_every_container_is_hardened(file, name, service):
    assert service["read_only"] is True
    assert service["cap_drop"] == ["ALL"]
    assert set(service.get("cap_add", [])) <= {"NET_BIND_SERVICE"}
    assert "no-new-privileges:true" in service["security_opt"]
    assert service["pids_limit"] and service["mem_limit"]
    assert not service.get("privileged") and "network_mode" not in service
    assert service.get("user", "") not in ("root", "0", "0:0")
    for volume in service.get("volumes", []):
        assert "docker.sock" not in volume


@pytest.mark.parametrize(("file", "name", "service"), ALL_SERVICES, ids=[f"{f}:{n}" for f, n, _ in ALL_SERVICES])
def test_ports_are_published_only_on_localhost(file, name, service):
    for port in service.get("ports", []):
        assert port.startswith("127.0.0.1:"), port


def test_caddy_and_authelia_run_as_owner_of_generated_files():
    expected = re.compile(r"\$\{RUN_UID:\?[^}]+\}:\$\{RUN_GID:\?[^}]+\}")
    for name in ("caddy", "authelia"):
        assert expected.fullmatch(STACK["services"][name]["user"])
    # Katalogi tymczasowe Caddy należą do tego samego użytkownika (domyślnie tmpfs ma właściciela root).
    for mount in STACK["services"]["caddy"]["tmpfs"]:
        assert "uid=${RUN_UID}" in mount and "gid=${RUN_GID}" in mount and "mode=0700" in mount


def test_third_party_images_are_pinned_to_digest():
    for name in ("caddy", "authelia"):
        assert re.fullmatch(r"[\w./-]+:[\w.-]+@sha256:[0-9a-f]{64}", STACK["services"][name]["image"])


def test_app_image_is_built_from_this_repository():
    assert BASIC["services"]["corporatechat"]["build"] == "."
    assert STACK["services"]["corporatechat"]["build"] == "../.."
    for compose in (BASIC, STACK):
        assert compose["services"]["corporatechat"]["image"] == "${CORPORATECHAT_IMAGE:-corporatechat:local}"


def test_secrets_are_not_written_into_compose_files():
    for compose in (BASIC, STACK):
        for service in compose["services"].values():
            for key, value in (service.get("environment") or {}).items():
                if key.endswith("_FILE"):  # tylko ścieżka do pliku z sekretem w kontenerze
                    assert str(value).startswith("/"), key
                else:
                    assert not re.search(r"SECRET|PASSWORD|KEY", key), key
    assert STACK["services"]["corporatechat"]["env_file"] == "./secrets/corporatechat.env"


def test_only_caddy_is_reachable_from_host_and_backend_has_no_internet():
    assert STACK["networks"]["backend"]["internal"] is True
    assert [n for n, s in STACK["services"].items() if s.get("ports")] == ["caddy"]
    for name in ("authelia", "corporatechat"):
        assert STACK["services"][name]["networks"] == ["backend"]


def test_app_trusts_forwarded_headers_only_from_caddy():
    caddy_ip = STACK["services"]["caddy"]["networks"]["backend"]["ipv4_address"]
    subnet = ipaddress.ip_network(STACK["networks"]["backend"]["ipam"]["config"][0]["subnet"])
    assert CHAT_ENV["FORWARDED_ALLOW_IPS"] == caddy_ip
    assert ipaddress.ip_address(caddy_ip) in subnet


# --- Spójność adresów: Caddy, Authelia, aplikacja -----------------------------------------------

def test_app_sso_settings_are_valid():
    settings = oidc.settings_from_env(CHAT_ENV | {"OIDC_CLIENT_SECRET": "x"})
    assert settings.issuer == f"https://{gs.AUTH_HOST}:{gs.PORT}"
    assert settings.redirect_uri == f"https://{gs.CHAT_HOST}:{gs.PORT}/auth/sso/callback"
    assert CHAT_ENV["ALLOWED_HOSTS"] == gs.CHAT_HOST


def test_caddy_serves_both_hosts_on_published_port():
    sites = re.findall(r"^(\S+):(\d+) \{", CADDYFILE, flags=re.MULTILINE)
    assert sorted(sites) == sorted([(gs.AUTH_HOST, str(gs.PORT)), (gs.CHAT_HOST, str(gs.PORT))])
    assert f"https_port {gs.PORT}" in CADDYFILE
    assert STACK["services"]["caddy"]["ports"] == [f"127.0.0.1:{gs.PORT}:{gs.PORT}"]
    assert sorted(STACK["services"]["caddy"]["networks"]["backend"]["aliases"]) == [gs.AUTH_HOST, gs.CHAT_HOST]
    assert "reverse_proxy corporatechat:8000" in CADDYFILE and "reverse_proxy authelia:9091" in CADDYFILE
    assert "admin off" in CADDYFILE


def test_authelia_paths_match_mounted_files(generated):
    base, _ = generated
    authelia = STACK["services"]["authelia"]
    assert "./secrets/authelia:/secrets:ro" in authelia["volumes"]
    referenced = set(re.findall(r'secret "/secrets/([^"]+)"', AUTHELIA_TEMPLATE))
    referenced |= {Path(v).name for k, v in authelia["environment"].items() if k.endswith("_FILE")}
    referenced.add(Path(yaml.safe_load(re.sub(r"\{\{.*?\}\}", "''", AUTHELIA_TEMPLATE))
                        ["authentication_backend"]["file"]["path"]).name)
    assert referenced == {p.name for p in (base / "secrets" / "authelia").iterdir()}
    for mount in STACK["services"]["caddy"]["volumes"] + STACK["services"]["corporatechat"]["volumes"]:
        source = mount.split(":")[0]
        if source.startswith("./secrets/"):
            assert (base / source).is_file(), source


def test_authelia_config_matches_app(generated):
    base, _ = generated
    config = render_authelia_config(base / "secrets" / "authelia")
    cookie = config["session"]["cookies"][0]
    assert cookie["authelia_url"] == CHAT_ENV["OIDC_ISSUER"]
    for host in (gs.CHAT_HOST, gs.AUTH_HOST):
        assert host.endswith("." + cookie["domain"])
    assert urlsplit(cookie["default_redirection_url"]).hostname == gs.CHAT_HOST

    oidc_config = config["identity_providers"]["oidc"]
    [client] = oidc_config["clients"]
    assert client["client_id"] == CHAT_ENV["OIDC_CLIENT_ID"]
    assert client["redirect_uris"] == [CHAT_ENV["OIDC_REDIRECT_URI"]]
    assert client["public"] is False and client["token_endpoint_auth_method"] == "client_secret_basic"
    assert client["require_pkce"] is True and client["pkce_challenge_method"] == "S256"  # jak oidc.create_client
    assert set(client["scopes"]) == set(oidc.DEFAULT_SCOPES.split())
    assert client["authorization_policy"] in ("one_factor", "two_factor")
    # Nick (preferred_username) musi być w id_token – aplikacja czyta claimy tylko z niego.
    assert oidc.DEFAULT_USERNAME_CLAIM in oidc_config["claims_policies"][client["claims_policy"]]["id_token"]

    client_secret = _env_file(base / "secrets" / "corporatechat.env")["OIDC_CLIENT_SECRET"]
    assert _verify_pbkdf2(client["client_secret"], client_secret)
    assert len(oidc_config["hmac_secret"]) >= 64
    key = serialization.load_pem_private_key(oidc_config["jwks"][0]["key"].encode(), password=None)
    assert isinstance(key, rsa.RSAPrivateKey) and key.key_size >= 2048
    assert oidc_config["jwks"][0]["algorithm"] == "RS256"

    assert config["authentication_backend"]["password_reset"]["disable"] is True
    # Bez reguł access_control Authelia przyjmuje tylko te dwie wartości (inaczej nie wystartuje).
    assert not config["access_control"].get("rules")
    assert config["access_control"]["default_policy"] in ("one_factor", "two_factor")
    assert config["server"]["disable_healthcheck"] is True  # read_only: obraz nie może zapisać /app/.healthcheck.env
    assert config["storage"]["local"]["path"].startswith("/data/")
    assert config["notifier"]["filesystem"]["filename"].startswith("/data/")
    assert "./data/authelia:/data" in STACK["services"]["authelia"]["volumes"]


# --- generate_secrets.py --------------------------------------------------------------------------

def test_pbkdf2_digest_matches_authelia_reference():
    # Przykład z config.template.yml Authelii: skrót sekretu 'insecure_secret'.
    reference = ("$pbkdf2-sha512$310000$c8p78n7pUMln0jzvd4aK4Q$JNRBzwAo0ek5qKn50cFzzvE9RXV88h1wJn5KGiHrD0YKtZaR"
                 "/nCb2CJPOsKaPK0hjf.9yHxzQGZziziccp6Yng")
    salt = base64.b64decode("c8p78n7pUMln0jzvd4aK4Q==")
    assert gs.pbkdf2_sha512_digest("insecure_secret", salt=salt) == reference
    assert _verify_pbkdf2(reference, "insecure_secret") and not _verify_pbkdf2(reference, "inny")


def test_demo_user_password_matches_users_database(generated):
    base, info = generated
    users = yaml.safe_load((base / "secrets" / "authelia" / "users_database.yml").read_text(encoding="utf-8"))
    user = users["users"][gs.DEMO_USER]
    assert _verify_pbkdf2(user["password"], info["password"])
    assert f"Hasło: {info['password']}" in (base / "secrets" / "konto-testowe.txt").read_text(encoding="utf-8")


def test_secrets_are_random_and_long(generated):
    base, _ = generated
    authelia = base / "secrets" / "authelia"
    values = [(authelia / n).read_text() for n in ("session_secret", "storage_encryption_key", "jwt_secret",
                                                   "oidc_hmac_secret")]
    assert len(set(values)) == 4 and all(len(v) == 64 and v.isalnum() for v in values)
    env = _env_file(base / "secrets" / "corporatechat.env")
    assert len(env["OIDC_CLIENT_SECRET"]) == 64 and len(base64.b64decode(env["SECRET_KEY"])) == 48
    second = gs.random_string()
    assert second not in values


def test_server_certificate_is_signed_by_ca_for_example_hosts_only(generated):
    base, _ = generated
    tls = base / "secrets" / "tls"
    ca = x509.load_pem_x509_certificate((tls / "ca.pem").read_bytes())
    cert = x509.load_pem_x509_certificate((tls / "cert.pem").read_bytes())
    key = serialization.load_pem_private_key((tls / "key.pem").read_bytes(), password=None)

    cert.verify_directly_issued_by(ca)
    assert key.public_key().public_numbers() == cert.public_key().public_numbers()
    assert isinstance(key, ec.EllipticCurvePrivateKey)
    names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(
        x509.DNSName)
    assert sorted(names) == sorted([gs.CHAT_HOST, gs.AUTH_HOST])
    assert cert.not_valid_after_utc - cert.not_valid_before_utc <= datetime.timedelta(days=398)
    assert cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False

    constraints = ca.extensions.get_extension_for_class(x509.NameConstraints)
    assert constraints.critical and constraints.value.permitted_subtrees == [x509.DNSName(gs.DOMAIN)]
    assert ca.extensions.get_extension_for_class(x509.BasicConstraints).value.path_length == 0


def test_ca_private_key_is_not_kept(generated):
    base, _ = generated
    private_keys = sorted(p.relative_to(base).as_posix() for p in base.rglob("*")
                          if p.is_file() and b"PRIVATE KEY" in p.read_bytes())
    assert private_keys == ["secrets/authelia/oidc_jwks.pem", "secrets/tls/key.pem"]


@pytest.mark.skipif(not POSIX, reason="uprawnienia plików POSIX")
def test_secret_files_are_private(generated):
    base, _ = generated
    for path in [base / "secrets", base / "data" / "authelia", *(p for p in base.rglob("*") if p.is_dir())]:
        assert stat.S_IMODE(path.stat().st_mode) == 0o700, path
    for path in base.rglob("*"):
        if path.is_file():
            expected = 0o644 if path.name == "ca.pem" else 0o600
            assert stat.S_IMODE(path.stat().st_mode) == expected, path
    assert (base / ".env").read_text().splitlines()[-2:] == [f"RUN_UID={os.getuid()}", f"RUN_GID={os.getgid()}"]


def test_existing_secrets_are_not_overwritten(generated, capsys):
    base, _ = generated
    before = (base / "secrets" / "authelia" / "storage_encryption_key").read_text()
    assert gs.main(["--output", str(base)]) == 1
    assert "nie nadpisuję" in capsys.readouterr().err
    assert (base / "secrets" / "authelia" / "storage_encryption_key").read_text() == before


def test_force_regenerates_everything(tmp_path):
    first = gs.generate(tmp_path)
    second = gs.generate(tmp_path, force=True)
    assert first["password"] != second["password"]


def test_generated_files_are_ignored_by_git():
    paths = ["deploy/authelia/secrets/tls/key.pem", "deploy/authelia/data/authelia/db.sqlite3",
             "deploy/authelia/.env"]
    result = subprocess.run(["git", "check-ignore", *paths], cwd=ROOT, capture_output=True, text=True)
    if result.returncode == 128:
        pytest.skip("brak repozytorium git")
    assert result.stdout.split() == paths


def test_generate_secrets_runs_as_script(tmp_path):
    result = subprocess.run([sys.executable, str(EXAMPLE / "generate_secrets.py"), "--output", str(tmp_path)],
                            capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    assert "konto-testowe.txt" in result.stdout and (tmp_path / "secrets" / "tls" / "cert.pem").is_file()
