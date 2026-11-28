"""Logowanie przez zewnętrznego dostawcę tożsamości – OpenID Connect (Keycloak, Authentik, Entra ID i inne).

Przepływ Authorization Code z PKCE (S256), obsługiwany przez bibliotekę Authlib. Authlib pobiera konfigurację
dostawcy z `<issuer>/.well-known/openid-configuration`, przechowuje `state`, `nonce` i `code_verifier`
w podpisanym ciasteczku (SessionMiddleware) i weryfikuje `id_token`: podpis kluczem z JWKS dostawcy,
`iss`, `aud` (= client_id; reguły z `id_token_rules`), `exp` i `nonce`.

Konfiguracja: zmienne środowiskowe (pierwszeństwo) albo panel administratora – opis w README.
"""
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import httpx2
from authlib.integrations.starlette_client import OAuth, StarletteOAuth2App

_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
DEFAULT_SCOPES = "openid profile email"
DEFAULT_USERNAME_CLAIM = "preferred_username"


class OidcConfigError(ValueError):
    """Niepoprawna konfiguracja dostawcy (komunikat do pokazania administratorowi)."""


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


def create_client(settings: OidcSettings) -> StarletteOAuth2App:
    client_kwargs = {"scope": settings.scopes, "code_challenge_method": "S256"}
    if settings.client_secret is None:
        client_kwargs["token_endpoint_auth_method"] = "none"  # klient publiczny – zabezpiecza go samo PKCE
    return OAuth().register(
        name="sso",
        server_metadata_url=settings.metadata_url,
        client_id=settings.client_id,
        client_secret=settings.client_secret,
        client_kwargs=client_kwargs,
    )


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
        self.client = create_client(settings) if settings else None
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
    (https albo localhost), tylko GET pod `.well-known`, bez przekierowań, z limitem czasu, a w odpowiedzi
    tylko wybrane pola – nigdy surowa treść.
    """
    try:
        async with httpx2.AsyncClient(timeout=timeout, follow_redirects=False) as http:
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
