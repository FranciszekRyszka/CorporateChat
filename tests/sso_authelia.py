"""Test przykładu deploy/authelia/ na działającym stosie (potok CI/CD, zadanie „Docker Compose”).

Uruchomienie (po `python deploy/authelia/generate_secrets.py` i `docker compose up -d --wait` w deploy/authelia):

    python tests/sso_authelia.py

Sprawdza TLS z certyfikatem z generate_secrets.py (weryfikacja względem secrets/tls/ca.pem, nie wyłączona),
konfigurację OIDC Authelii widzianą przez aplikację i pełne logowanie w Chromium: czat → „Zaloguj przez Authelia”
→ błędne hasło odrzucone → poprawne hasło → zgoda → powrót do czatu jako zalogowany użytkownik.
Nie jest zbierany przez pytest (nazwa bez przedrostka test_) – wymaga uruchomionych kontenerów.
"""
import json
import re
import ssl
import sys
import urllib.request
from pathlib import Path

from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import Page, expect, sync_playwright

EXAMPLE = Path(__file__).resolve().parent.parent / "deploy" / "authelia"
CHAT = "https://chat.corporatechat.localhost:8443"
AUTH = "https://auth.corporatechat.localhost:8443"
TIMEOUT_MS = 20_000


def check(condition: bool, description: str) -> None:
    print(("OK    " if condition else "BŁĄD  ") + description)
    if not condition:
        raise SystemExit(1)


def get(url: str) -> tuple[int, dict[str, str], bytes]:
    context = ssl.create_default_context(cafile=EXAMPLE / "secrets" / "tls" / "ca.pem")
    with urllib.request.urlopen(url, context=context, timeout=10) as res:  # noqa: S310 – stały adres przykładu
        return res.status, {k.lower(): v for k, v in res.headers.items()}, res.read()


def demo_account() -> tuple[str, str]:
    lines = (EXAMPLE / "secrets" / "konto-testowe.txt").read_text(encoding="utf-8").splitlines()
    fields = dict(line.split(": ", 1) for line in lines)
    return fields["Login"], fields["Hasło"]


def open_page(page: Page, url: str, attempts: int = 5) -> None:
    """Pierwsze otwarcie strony z ponowieniem przy ERR_NETWORK_CHANGED.

    Chromium przerywa żądanie, gdy wykryje zmianę interfejsów sieciowych – a Docker tworzy je chwilę wcześniej
    (sieci i interfejsy kontenerów stosu). To stan maszyny potoku, nie błąd aplikacji, więc tylko ten błąd jest ponawiany.
    """
    for attempt in range(1, attempts + 1):
        try:
            page.goto(url)
            return
        except PlaywrightError as exc:
            if "ERR_NETWORK_CHANGED" not in str(exc) or attempt == attempts:
                raise
            print(f"…     ERR_NETWORK_CHANGED – ponowienie {attempt}/{attempts - 1}")
            page.wait_for_timeout(1000)


def main() -> None:
    status, headers, body = get(CHAT + "/healthz")
    check(status == 200 and json.loads(body) == {"status": "ok"},
          "czat przez Caddy: certyfikat poprawny dla CA z generate_secrets.py, /healthz ok")
    check("server" not in headers, "Caddy nie ujawnia nagłówka Server")
    check("strict-transport-security" in headers, "HSTS (aplikacja widzi https dzięki X-Forwarded-Proto od Caddy)")

    status, _, body = get(AUTH + "/.well-known/openid-configuration")
    metadata = json.loads(body)
    check(metadata["issuer"] == AUTH, f"Authelia: issuer {metadata['issuer']} zgodny z OIDC_ISSUER aplikacji")
    check("S256" in metadata.get("code_challenge_methods_supported", []), "Authelia: PKCE S256")

    status, _, body = get(CHAT + "/auth/config")
    sso = json.loads(body)["sso"]
    check(sso is not None and sso["name"] == "Authelia", "aplikacja: logowanie przez Authelię włączone")

    username, password = demo_account()
    with sync_playwright() as p:
        browser = p.chromium.launch()
        # Przeglądarka w potoku nie ma CA przykładu w magazynie zaufania; sam certyfikat sprawdzono wyżej.
        context = browser.new_context(ignore_https_errors=True, locale="en-US")
        context.set_default_timeout(TIMEOUT_MS)
        page = context.new_page()

        open_page(page, CHAT)
        button = page.locator("#ssoBtn")
        expect(button).to_have_text("Zaloguj przez Authelia")
        button.click()
        page.wait_for_url(AUTH + "/**")
        check(True, "przekierowanie do Authelii")

        page.fill("#username-textfield", username)
        page.fill("#password-textfield", password + "-błędne")
        page.click("#sign-in-button")
        expect(page.get_by_text(re.compile("incorrect username or password", re.IGNORECASE))).to_be_visible()
        check(page.url.startswith(AUTH), "błędne hasło odrzucone przez Authelię")

        page.fill("#password-textfield", password)
        page.click("#sign-in-button")
        page.locator("#openid-consent-accept").click()
        check(True, "Authelia: zgoda na udostępnienie danych aplikacji CorporateChat")

        page.wait_for_url(CHAT + "/")
        expect(page.locator("#me")).to_have_text(username)
        check(True, f"powrót do czatu – zalogowany jako {username} (konto SSO)")

        me = page.request.get(CHAT + "/auth/me")
        check(me.ok and me.json()["username"] == username, "sesja czatu po logowaniu SSO (/auth/me)")
        cookies = {c["name"]: c for c in context.cookies(CHAT)}
        session = cookies.get("session", {})
        check(session.get("httpOnly") and session.get("secure") and session.get("sameSite") == "Strict",
              "ciasteczko sesji: HttpOnly, Secure, SameSite=Strict")
        browser.close()


if __name__ == "__main__":
    main()
    sys.exit(0)
