"""Logowanie przez zewnętrznego dostawcę tożsamości – OpenID Connect (Keycloak, Authentik, Entra ID i inne).

Przepływ Authorization Code z PKCE (S256), obsługiwany przez bibliotekę Authlib. Authlib pobiera konfigurację
dostawcy z `<issuer>/.well-known/openid-configuration`, przechowuje `state`, `nonce` i `code_verifier`
w podpisanym ciasteczku (SessionMiddleware) i weryfikuje `id_token`: podpis kluczem z JWKS dostawcy,
`iss`, `aud` (= client_id; reguły z `id_token_rules`), `exp` i `nonce`.

Konfiguracja: zmienne środowiskowe (pierwszeństwo) albo panel administratora – opis w README.
"""
import ipaddress
import os
import socket
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import anyio
import httpcore2
import httpx2
from authlib.integrations.httpx_client import AsyncOAuth2Client
from authlib.integrations.starlette_client import OAuth, StarletteOAuth2App

_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
DEFAULT_SCOPES = "openid profile email"
DEFAULT_USERNAME_CLAIM = "preferred_username"


class OidcConfigError(ValueError):
    """Niepoprawna konfiguracja dostawcy (komunikat do pokazania administratorowi)."""


class BlockedAddressError(OidcConfigError):
    """Adres dostawcy z panelu prowadzi do sieci niepublicznej, a operator nie dopuścił jej w OIDC_ALLOWED_NETWORKS."""


# --- Ochrona przed SSRF ---------------------------------------------------------------------------
# Adres dostawcy wpisany w panelu administratora wskazuje, dokąd serwer wyśle żądania (konfiguracja, tokeny, JWKS).
# Bez ograniczeń konto administratora – albo przejęta sesja panelu – mogłoby kierować serwer do usług wewnętrznych:
# localhost, sieci prywatnych, adresu metadanych chmury 169.254.169.254. Dlatego dla dostawcy z panelu nazwa jest
# rozwiązywana przy każdym połączeniu, wszystkie zwrócone adresy muszą być publiczne (albo w sieciach dopuszczonych
# przez operatora), a połączenie idzie do sprawdzonego adresu IP – druga odpowiedź DNS (DNS rebinding) nic nie zmienia.
# Certyfikat TLS jest nadal sprawdzany względem nazwy z adresu (SNI), nie adresu IP.
# Dostawca ze zmiennych środowiskowych OIDC_* nie jest ograniczany: ustawia go operator, który ma dostęp do serwera.

_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def parse_networks(value: str | None) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """`10.20.0.0/16, 192.168.5.10` – sieci, w których może działać dostawca z panelu (np. firmowy Keycloak)."""
    try:
        return [ipaddress.ip_network(part.strip(), strict=False) for part in (value or "").split(",") if part.strip()]
    except ValueError as exc:
        raise RuntimeError(f"Błędna wartość OIDC_ALLOWED_NETWORKS: {exc}") from None


ALLOWED_NETWORKS = parse_networks(os.environ.get("OIDC_ALLOWED_NETWORKS"))


def _embedded_ipv4(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    """Adres IPv4 ukryty w IPv6 (::ffff:a.b.c.d, 6to4, NAT64) – tam faktycznie trafi połączenie."""
    if ip.version != 6:
        return None
    if ip.ipv4_mapped or ip.sixtofour:
        return ip.ipv4_mapped or ip.sixtofour
    if ip in _NAT64:
        return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return None


def address_allowed(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Publiczny adres unicast albo adres z sieci dopuszczonej przez operatora (OIDC_ALLOWED_NETWORKS).

    `is_global` odrzuca m.in. loopback, sieci prywatne (RFC 1918, fc00::/7), link-local (169.254.0.0/16 – w tym
    metadane chmury – i fe80::/10), 100.64.0.0/10, 0.0.0.0 i zakresy zarezerwowane.
    """
    if any(ip in net for net in ALLOWED_NETWORKS):
        return True
    target = _embedded_ipv4(ip) or ip
    if target is not ip and any(target in net for net in ALLOWED_NETWORKS):
        return True
    return target.is_global and not target.is_multicast


def _check_addresses(host: str, addresses: Iterable[str]) -> list[str]:
    addresses = list(dict.fromkeys(addresses))
    if not addresses:
        raise BlockedAddressError(f"Nie udało się ustalić adresu {host}")
    blocked = [a for a in addresses if not address_allowed(ipaddress.ip_address(a.split("%")[0]))]
    if blocked:
        raise BlockedAddressError(
            f"Adres dostawcy {host} prowadzi do sieci niepublicznej ({', '.join(blocked)}) – dostawca z panelu musi "
            "mieć adres publiczny albo być w sieci dopuszczonej przez operatora serwera (OIDC_ALLOWED_NETWORKS)"
        )
    return addresses


def check_literal_host(url: str) -> None:
    """Szybka kontrola przy zapisie w panelu: adres IP albo `localhost` wpisany wprost. Nazwy domenowe sprawdza
    dopiero połączenie (ich adres może się zmienić, więc kontrola przy zapisie i tak by nie wystarczyła)."""
    host = (urlsplit(url).hostname or "").rstrip(".").lower()
    if host == "localhost" or host.endswith(".localhost"):
        _check_addresses(host, ["127.0.0.1", "::1"])
        return
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return
    _check_addresses(host, [host])


class _GuardedNetworkBackend(httpcore2.AsyncNetworkBackend):
    """Rozwiązuje nazwę, odrzuca adresy niepubliczne i łączy się z adresem IP, który przeszedł kontrolę."""

    def __init__(self) -> None:
        self._backend = httpcore2.AnyIOBackend()

    async def connect_tcp(self, host: str, port: int, timeout: float | None = None,
                          local_address: str | None = None, socket_options=None) -> httpcore2.AsyncNetworkStream:
        try:
            with anyio.fail_after(timeout):
                infos = await anyio.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except (OSError, TimeoutError) as exc:
            raise httpcore2.ConnectError(f"Nie udało się rozwiązać nazwy {host}: {exc}") from None
        addresses = _check_addresses(host, [str(info[4][0]) for info in infos])
        error: Exception | None = None
        for address in addresses:
            try:
                return await self._backend.connect_tcp(address, port, timeout=timeout, local_address=local_address,
                                                       socket_options=socket_options)
            except httpcore2.ConnectError as exc:
                error = exc
        raise error

    async def connect_unix_socket(self, path: str, timeout: float | None = None, socket_options=None):
        raise httpcore2.ConnectError("Połączenia przez gniazdo uniksowe są wyłączone")

    async def sleep(self, seconds: float) -> None:
        await self._backend.sleep(seconds)


class GuardedTransport(httpx2.AsyncHTTPTransport):
    """Transport httpx2 z kontrolą adresów. Certyfikaty jak w zwykłym kliencie (także SSL_CERT_FILE)."""

    def __init__(self) -> None:
        super().__init__()
        self._pool = httpcore2.AsyncConnectionPool(ssl_context=httpx2.create_ssl_context(),
                                                   network_backend=_GuardedNetworkBackend())


def guarded_client_options() -> dict:
    """Opcje klienta httpx2 dla dostawcy z panelu. trust_env=False: bez proxy ze zmiennych HTTP(S)_PROXY,
    bo przez proxy połączenie szłoby z pominięciem kontroli adresu."""
    return {"transport": GuardedTransport(), "trust_env": False}


class GuardedOAuth2Client(AsyncOAuth2Client):
    """Klient Authlib dla dostawcy z panelu – wszystkie jego żądania (konfiguracja, token, JWKS) przez GuardedTransport.
    Authlib tworzy nowego klienta przy każdym żądaniu, więc każdy dostaje własny transport."""

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **{**kwargs, **guarded_client_options()})


@dataclass(frozen=True)
class OidcSettings:
    issuer: str
    client_id: str
    client_secret: str | None = field(default=None, repr=False)  # nie trafia do logów przez repr()
    provider_name: str = "SSO"
    scopes: str = DEFAULT_SCOPES
    username_claim: str = DEFAULT_USERNAME_CLAIM
    redirect_uri: str | None = None

    @property
    def metadata_url(self) -> str:
        return self.issuer.rstrip("/") + "/.well-known/openid-configuration"


def _require_https(url: str, name: str) -> None:
    """Tokeny i kody autoryzacji nie mogą iść otwartym tekstem; http:// tylko dla dostawcy na tym samym komputerze."""
    parts = urlsplit(url)
    if parts.scheme == "https" and parts.hostname:
        return
    if parts.scheme == "http" and parts.hostname in _LOCAL_HOSTS:
        return
    raise OidcConfigError(f"{name} musi zaczynać się od https:// (http:// dozwolone tylko dla localhost): {url}")


def build_settings(
    issuer: str | None,
    client_id: str | None,
    client_secret: str | None = None,
    provider_name: str | None = None,
    scopes: str | None = None,
    username_claim: str | None = None,
    redirect_uri: str | None = None,
) -> OidcSettings:
    """Sprawdzone ustawienia dostawcy – wspólne dla zmiennych środowiskowych i panelu administratora."""
    issuer = (issuer or "").strip()
    client_id = (client_id or "").strip()
    if not issuer:
        raise OidcConfigError("Podaj adres dostawcy (issuer)")
    if not client_id:
        raise OidcConfigError("Podaj Client ID")
    _require_https(issuer, "Adres dostawcy (issuer)")
    redirect_uri = (redirect_uri or "").strip() or None
    if redirect_uri:
        _require_https(redirect_uri, "Adres powrotu (redirect URI)")
    scopes = " ".join((scopes or DEFAULT_SCOPES).split())
    if "openid" not in scopes.split():
        raise OidcConfigError("Zakresy muszą zawierać 'openid' – bez niego dostawca nie wyda id_token")
    username_claim = (username_claim or "").strip() or DEFAULT_USERNAME_CLAIM
    if len(issuer) > 255 or len(client_id) > 255 or len(username_claim) > 64:
        raise OidcConfigError("Za długa wartość w konfiguracji dostawcy")
    return OidcSettings(
        issuer=issuer,
        client_id=client_id,
        client_secret=(client_secret or "").strip() or None,
        provider_name=" ".join((provider_name or "").split())[:40] or "SSO",
        scopes=scopes,
        username_claim=username_claim,
        redirect_uri=redirect_uri,
    )


def settings_from_env(env: Mapping[str, str] = os.environ) -> OidcSettings | None:
    """Ustawienia ze zmiennych środowiskowych albo None, gdy nie ustawiono OIDC_ISSUER."""
    if not env.get("OIDC_ISSUER", "").strip():
        return None
    try:
        return build_settings(
            env.get("OIDC_ISSUER"), env.get("OIDC_CLIENT_ID"), env.get("OIDC_CLIENT_SECRET"),
            env.get("OIDC_PROVIDER_NAME"), env.get("OIDC_SCOPES"), env.get("OIDC_USERNAME_CLAIM"),
            env.get("OIDC_REDIRECT_URI"),
        )
    except OidcConfigError as exc:
        raise RuntimeError(f"Błędna konfiguracja SSO w zmiennych środowiskowych: {exc}") from None


def create_client(settings: OidcSettings, guarded: bool = True) -> StarletteOAuth2App:
    """Klient Authlib. `guarded`: żądania tylko do adresów publicznych (dostawca z panelu, ochrona przed SSRF)."""
    client_kwargs = {"scope": settings.scopes, "code_challenge_method": "S256"}
    if settings.client_secret is None:
        client_kwargs["token_endpoint_auth_method"] = "none"  # klient publiczny – zabezpiecza go samo PKCE
    client = OAuth().register(
        name="sso",
        server_metadata_url=settings.metadata_url,
        client_id=settings.client_id,
        client_secret=settings.client_secret,
        client_kwargs=client_kwargs,
    )
    if guarded:
        client.client_cls = GuardedOAuth2Client
    return client


def id_token_rules(settings: OidcSettings, issuer: str) -> dict:
    """Reguły weryfikacji id_token przekazywane do Authlib.

    Authlib domyślnie sprawdza tylko `iss`; `aud` sprawdza dopiero z jawną regułą. Bez niej przeszedłby
    token wydany dla innej aplikacji, a OIDC Core 3.1.3.7 wymaga, żeby `aud` zawierał nasz client_id.
    """
    return {
        "iss": {"essential": True, "values": [issuer]},
        "aud": {"essential": True, "values": [settings.client_id]},
        "sub": {"essential": True},
    }


class SsoProvider:
    """Aktualny dostawca SSO. Zmienne środowiskowe mają pierwszeństwo przed panelem administratora.

    Konfiguracja jest w pamięci procesu (jak menedżer połączeń); po zmianie w panelu działa od razu,
    przy kilku instancjach każda wczytuje ją z bazy przy starcie.
    """

    def __init__(self, env_settings: OidcSettings | None) -> None:
        self.env_settings = env_settings
        self.settings: OidcSettings | None = None
        self.client: StarletteOAuth2App | None = None
        self.source: str | None = None  # "env", "panel" albo None
        if env_settings:
            self._apply(env_settings, "env")

    def _apply(self, settings: OidcSettings | None, source: str | None) -> None:
        self.settings = settings
        self.client = create_client(settings, guarded=source != "env") if settings else None
        self.source = source if settings else None

    @property
    def enabled(self) -> bool:
        return self.client is not None

    @property
    def managed_by_env(self) -> bool:
        return self.env_settings is not None

    def use_panel_settings(self, settings: OidcSettings | None) -> None:
        """Ustawienia z panelu (None = SSO wyłączone). Ignorowane, gdy dostawcę ustawiono zmiennymi środowiskowymi."""
        if not self.managed_by_env:
            self._apply(settings, "panel")


async def check_provider(settings: OidcSettings, timeout: float = 5.0) -> dict:
    """Sprawdza, czy dostawca odpowiada i ma konfigurację zgodną z wymaganiami aplikacji.

    Adres podaje administrator, a żądanie wysyła serwer (SSRF), dlatego: tylko adres po walidacji
    (https albo localhost), tylko publiczne adresy IP (GuardedTransport), tylko GET pod `.well-known`,
    bez przekierowań, z limitem czasu, a w odpowiedzi tylko wybrane pola – nigdy surowa treść.
    """
    try:
        async with httpx2.AsyncClient(timeout=timeout, follow_redirects=False, **guarded_client_options()) as http:
            response = await http.get(settings.metadata_url, headers={"Accept": "application/json"})
    except httpx2.HTTPError as exc:
        raise OidcConfigError(f"Brak połączenia z dostawcą ({type(exc).__name__})") from None
    if response.status_code != 200:
        raise OidcConfigError(f"Dostawca zwrócił kod {response.status_code} dla {settings.metadata_url}")
    try:
        metadata = response.json()
    except ValueError:
        raise OidcConfigError("Odpowiedź dostawcy nie jest poprawnym JSON-em") from None
    if not isinstance(metadata, dict):
        raise OidcConfigError("Odpowiedź dostawcy nie jest konfiguracją OpenID Connect")

    problems = []
    if metadata.get("issuer") != settings.issuer:
        problems.append(f"issuer dostawcy ({metadata.get('issuer')!r}) różni się od podanego – sprawdź końcowy „/”")
    for endpoint in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
        if not metadata.get(endpoint):
            problems.append(f"brak {endpoint}")
    methods = metadata.get("code_challenge_methods_supported")
    if methods is not None and "S256" not in methods:
        problems.append("dostawca nie obsługuje PKCE S256")
    algorithms = metadata.get("id_token_signing_alg_values_supported") or []
    if algorithms and not any(alg.startswith(("RS", "ES", "PS")) for alg in algorithms):
        problems.append("tokeny nie są podpisywane kluczem asymetrycznym (w Authentiku wybierz Signing Key)")
    if problems:
        raise OidcConfigError("; ".join(problems))
    return {
        "issuer": metadata["issuer"],
        "authorization_endpoint": metadata["authorization_endpoint"],
        "token_endpoint": metadata["token_endpoint"],
        "signing_algorithms": algorithms,
    }
