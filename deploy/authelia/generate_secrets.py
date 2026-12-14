"""Sekrety, certyfikaty TLS i konto testowe dla przykładu CorporateChat + Authelia (docker-compose.yml obok).

Uruchomienie (z katalogu projektu, w środowisku z requirements.lock – potrzebny pakiet cryptography):

    python deploy/authelia/generate_secrets.py

Tworzy (katalogi 0700, pliki 0600; wyjątek: publiczny certyfikat CA 0644, bo czyta go kontener aplikacji):

    secrets/authelia/       sekrety Authelii: sesja, klucz szyfrowania bazy, JWT, HMAC OIDC, klucz RSA do podpisu
                            id_token, skrót (PBKDF2-SHA512) sekretu klienta i baza użytkowników z kontem testowym
    secrets/corporatechat.env   OIDC_CLIENT_SECRET (jawny – aplikacja go wysyła) i SECRET_KEY aplikacji
    secrets/tls/            ca.pem (do zaufania w przeglądarce i w aplikacji), cert.pem i key.pem dla Caddy
    secrets/konto-testowe.txt   login i hasło konta testowego
    data/authelia/          baza Authelii (sesje, zgody) – zapis przez kontener
    .env                    RUN_UID, RUN_GID – Caddy i Authelia działają jako Twój użytkownik, nie root

Klucz prywatny CA nie jest nigdzie zapisywany: po podpisaniu certyfikatu serwera znika, więc nikt nie wystawi nim
kolejnych certyfikatów. Dodatkowo CA ma ograniczenie nazw (Name Constraints) do domeny przykładu.

Ponowne uruchomienie nie nadpisuje istniejących sekretów (zmiana klucza szyfrowania zepsułaby bazę Authelii).
`--force` generuje wszystko od nowa – usuń wtedy też data/authelia.
"""
import argparse
import base64
import datetime
import hashlib
import os
import secrets
import stat
import string
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

DOMAIN = "corporatechat.localhost"
PORT = 8443
CHAT_HOST = f"chat.{DOMAIN}"
AUTH_HOST = f"auth.{DOMAIN}"
CLIENT_ID = "corporatechat"
DEMO_USER = "jan"
DEMO_DISPLAY_NAME = "Jan Kowalski"
PBKDF2_ITERATIONS = 310_000   # wartość z przykładu w dokumentacji Authelii dla PBKDF2-SHA512
CERT_DAYS = 365               # przeglądarki nie akceptują certyfikatów serwera ważnych dłużej niż 398 dni
ALPHANUMERIC = string.ascii_letters + string.digits

HERE = Path(__file__).resolve().parent
PRIVATE_DIR = stat.S_IRWXU  # 0700: katalog tylko dla właściciela


def random_string(length: int = 64) -> str:
    return "".join(secrets.choice(ALPHANUMERIC) for _ in range(length))


def _ab64(data: bytes) -> str:
    """Base64 w wariancie crypt (go-crypt, passlib): bez dopełnienia, „+” zamienione na „.”."""
    return base64.b64encode(data).decode().rstrip("=").replace("+", ".")


def pbkdf2_sha512_digest(password: str, salt: bytes | None = None, iterations: int = PBKDF2_ITERATIONS) -> str:
    """Skrót w formacie przyjmowanym przez Authelię: $pbkdf2-sha512$<iteracje>$<sól>$<klucz>."""
    salt = salt if salt is not None else secrets.token_bytes(16)
    key = hashlib.pbkdf2_hmac("sha512", password.encode(), salt, iterations)
    return f"$pbkdf2-sha512${iterations}${_ab64(salt)}${_ab64(key)}"


def tls_material(now: datetime.datetime | None = None) -> dict[str, bytes]:
    """Jednorazowe CA (klucz nie jest zwracany) i certyfikat serwera dla chat. i auth. w domenie przykładu."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    until = now + datetime.timedelta(days=CERT_DAYS)

    ca_key = ec.generate_private_key(ec.SECP384R1())
    ca_name = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CorporateChat (przykład)"),
        x509.NameAttribute(NameOID.COMMON_NAME, f"CorporateChat – lokalne CA dla {DOMAIN}"),
    ])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name).issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(until)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=False, content_commitment=False, key_encipherment=False, data_encipherment=False,
            key_agreement=False, key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False,
        ), critical=True)
        # Nawet zaufane w przeglądarce CA może poświadczać tylko nazwy w domenie przykładu.
        .add_extension(x509.NameConstraints(permitted_subtrees=[x509.DNSName(DOMAIN)], excluded_subtrees=None),
                       critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    server_key = ec.generate_private_key(ec.SECP384R1())
    server_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, CHAT_HOST)]))
        .issuer_name(ca_name)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(until)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(CHAT_HOST), x509.DNSName(AUTH_HOST)]),
                       critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=False, data_encipherment=False,
            key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False,
        ), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    return {
        "ca.pem": ca_cert.public_bytes(pem),
        "cert.pem": server_cert.public_bytes(pem),
        "key.pem": server_key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
    }


def rsa_private_key_pem() -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def users_database(password_digest: str) -> str:
    return (
        "# Konto testowe przykładu (generate_secrets.py). Hasło: secrets/konto-testowe.txt.\n"
        "# Kolejne konto: skrót hasła z `docker compose run --rm authelia authelia crypto hash generate pbkdf2\n"
        "# --variant sha512` albo funkcją pbkdf2_sha512_digest() z generate_secrets.py.\n"
        "users:\n"
        f"  {DEMO_USER}:\n"
        "    disabled: false\n"
        f"    displayname: '{DEMO_DISPLAY_NAME}'\n"
        f"    password: '{password_digest}'\n"
        f"    email: '{DEMO_USER}@{DOMAIN}'\n"
        "    groups: []\n"
    )


def write(path: Path, content: str | bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(mode=PRIVATE_DIR, parents=True, exist_ok=True)
    data = content.encode() if isinstance(content, str) else content
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "wb") as file:
        file.write(data)
    os.chmod(path, mode)  # gdy plik istniał wcześniej z innymi uprawnieniami (umask nie ma tu wpływu)


def run_as() -> tuple[int, int]:
    """UID i GID bieżącego użytkownika – na Windows (Docker Desktop) uprawnienia plików nie są sprawdzane."""
    if hasattr(os, "getuid"):
        return os.getuid(), os.getgid()
    return 1000, 1000


def generate(base: Path, force: bool = False) -> dict[str, str]:
    """Tworzy wszystkie pliki przykładu w katalogu base. Zwraca dane do wyświetlenia (bez sekretów Authelii)."""
    secrets_dir = base / "secrets"
    if secrets_dir.exists() and any(secrets_dir.iterdir()) and not force:
        raise FileExistsError(f"{secrets_dir} już istnieje – nie nadpisuję sekretów (użyj --force)")

    client_secret = random_string(64)
    demo_password = secrets.token_urlsafe(15)
    authelia = secrets_dir / "authelia"
    for name in ("session_secret", "storage_encryption_key", "jwt_secret", "oidc_hmac_secret"):
        write(authelia / name, random_string(64))
    write(authelia / "oidc_jwks.pem", rsa_private_key_pem())
    write(authelia / "oidc_client_secret.digest", pbkdf2_sha512_digest(client_secret))
    write(authelia / "users_database.yml", users_database(pbkdf2_sha512_digest(demo_password)))

    write(secrets_dir / "corporatechat.env",
          "# Sekrety aplikacji (docker compose env_file). Nie commituj, nie wpisuj do docker-compose.yml.\n"
          f"OIDC_CLIENT_SECRET={client_secret}\n"
          f"SECRET_KEY={base64.b64encode(secrets.token_bytes(48)).decode()}\n")

    tls = tls_material()
    write(secrets_dir / "tls" / "ca.pem", tls["ca.pem"], 0o644)  # publiczny – czyta go kontener aplikacji (UID 65532)
    write(secrets_dir / "tls" / "cert.pem", tls["cert.pem"])
    write(secrets_dir / "tls" / "key.pem", tls["key.pem"])
    write(secrets_dir / "konto-testowe.txt",
          f"Login: {DEMO_USER}\nHasło: {demo_password}\nAdres: https://{CHAT_HOST}:{PORT}\n")

    os.chmod(secrets_dir, PRIVATE_DIR)
    for directory in (base / "data", base / "data" / "authelia"):
        directory.mkdir(mode=PRIVATE_DIR, exist_ok=True)
        os.chmod(directory, PRIVATE_DIR)
    uid, gid = run_as()
    write(base / ".env", "# Generuje generate_secrets.py – użytkownik, jako który działają Caddy i Authelia\n"
                         "# (właściciel plików w secrets/ i data/, także katalogów tymczasowych Caddy).\n"
                         f"RUN_UID={uid}\nRUN_GID={gid}\n")
    return {"user": DEMO_USER, "password": demo_password, "url": f"https://{CHAT_HOST}:{PORT}"}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--force", action="store_true", help="wygeneruj wszystko od nowa (usuń też data/authelia)")
    parser.add_argument("--output", type=Path, default=HERE, help=argparse.SUPPRESS)  # dla testów
    args = parser.parse_args(argv)
    try:
        info = generate(args.output, force=args.force)
    except FileExistsError as exc:
        print(exc, file=sys.stderr)
        return 1
    print(f"Gotowe. Uruchom: cd {args.output} && docker compose up -d --build --wait")
    print(f"Czat: {info['url']}  (zaufaj certyfikatowi secrets/tls/ca.pem albo zaakceptuj ostrzeżenie przeglądarki)")
    print(f"Konto testowe w Authelii: {info['user']}, hasło w secrets/konto-testowe.txt")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
