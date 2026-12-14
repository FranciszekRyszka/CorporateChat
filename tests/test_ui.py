"""Zachowanie interfejsu czatu w prawdziwej przeglądarce (Playwright)."""
import pytest

import services
from conftest import TEST_PASSWORD
from database import SessionLocal


def account_exists(username: str) -> bool:
    with SessionLocal() as db:
        return services._find_user(db, username) is not None


@pytest.mark.browser
def test_registration_requires_password_twice(live_server, open_page):
    page = open_page(live_server, "czat")
    page.wait_for_selector("#authForm:not(.hidden)")
    assert page.locator("#password2").is_hidden()  # przy logowaniu hasło wpisuje się raz
    assert page.locator("#passwordHint").is_hidden()

    page.click("#registerBtn")
    page.wait_for_selector("#password2:visible")
    assert page.text_content("#passwordHint") == f"Hasło: {services.PASSWORD_RULES}; inne niż nick."  # reguły z serwera
    page.fill("#username", "nowa.osoba")
    page.fill("#password", TEST_PASSWORD)
    page.fill("#password2", TEST_PASSWORD + "x")
    page.click("#createBtn")
    page.wait_for_function("() => document.getElementById('authError').textContent.includes('nie są takie same')")
    assert page.locator("#auth").is_visible()
    assert page.input_value("#password2") == ""  # błędne powtórzenie trzeba wpisać od nowa
    assert not account_exists("nowa.osoba")

    page.fill("#password2", TEST_PASSWORD)
    page.press("#password2", "Enter")
    page.wait_for_selector("#app:not(.hidden)")
    assert page.text_content("#me") == "nowa.osoba"
    assert account_exists("nowa.osoba")

    page.click("#logoutBtn")
    page.wait_for_selector("#auth:not(.hidden)")
    assert page.locator("#password2").is_hidden() and page.locator("#loginBtn").is_visible()


@pytest.mark.browser
def test_back_to_login_hides_password_confirmation(live_server, open_page):
    page = open_page(live_server, "czat")
    page.wait_for_selector("#authForm:not(.hidden)")
    page.click("#registerBtn")
    page.wait_for_selector("#password2:visible")
    page.click("#backToLoginBtn")
    assert page.locator("#password2").is_hidden()
    assert page.locator("#loginBtn").is_visible() and page.locator("#createBtn").is_hidden()


@pytest.mark.parametrize(
    ("username", "password", "message"),
    [
        ("nowa.osoba", "krotkie", "Hasło musi mieć od 12 do 128 znaków"),
        ("nowa.osoba", "dlugiehaslomalymi", "Za słabe hasło – za mało wielkich liter, cyfr, znaków specjalnych."),
        ("", "", "Nick: 1-32 znaki"),
        ("Dlugi.Nick.Ala", "dlugi.nick.ala", "Hasło nie może być takie samo jak nick"),
    ],
    ids=["za-krotkie", "za-slabe", "puste", "haslo-jak-nick"],
)
@pytest.mark.browser
def test_registration_shows_server_password_rules(live_server, open_page, username, password, message):
    """Komunikat pochodzi z mechanizmu tworzenia konta (services.py), a nie z walidacji przeglądarki."""
    page = open_page(live_server, "czat")
    page.wait_for_selector("#authForm:not(.hidden)")
    page.click("#registerBtn")
    page.fill("#username", username)
    page.fill("#password", password)
    page.fill("#password2", password)
    page.click("#createBtn")
    page.wait_for_function(f"() => document.getElementById('authError').textContent.includes({message!r})")
    assert page.locator("#auth").is_visible()


@pytest.mark.browser
def test_archived_messages_are_read_only_in_chat(live_server, open_page):
    from test_archive import archive, make_old, post_messages  # te same pomocnicze co w testach archiwum

    ids = post_messages("ala", "general", ["sprzed dwóch miesięcy", "dzisiejsza"])
    make_old(ids[:1])
    assert archive() == 1

    page = open_page(live_server, "czat")
    page.fill("#username", "ala")
    page.fill("#password", TEST_PASSWORD)
    page.click("#loginBtn")
    page.locator("#rooms li", has_text="#general").first.click()
    page.wait_for_function("() => document.querySelectorAll('#messages .msg.message').length >= 2")
    archived = page.locator("#messages .msg.message.archived")
    assert archived.count() == 1 and "sprzed dwóch miesięcy" in archived.text_content()
    assert archived.locator(".tag").text_content() == "archiwum"
    assert archived.locator("button.del").count() == 0  # tylko do odczytu
    assert page.locator("#messages .msg.message:not(.archived) button.del").count() == 1  # własna, bieżąca



@pytest.mark.browser
def test_theme_toggle_switches_and_is_remembered(live_server, open_page):
    """Użytkownik wybiera tryb jasny albo ciemny; wybór działa od razu, w całej stronie i po ponownym wczytaniu."""
    page = open_page(live_server, "czat")
    page.wait_for_selector("#authForm:not(.hidden)")
    toggle = page.locator("#auth .theme-toggle")
    background = "() => getComputedStyle(document.body).backgroundColor"
    page.evaluate("() => document.documentElement.dataset.theme = 'light'")
    light = page.evaluate(background)

    page.evaluate("() => localStorage.removeItem('corporatechat-theme')")
    page.reload()
    page.wait_for_selector("#authForm:not(.hidden)")
    start = page.evaluate("() => document.documentElement.dataset.theme")
    assert start in ("light", "dark")  # bez wyboru – zgodnie z ustawieniem systemu
    if start == "dark":
        toggle.click()
    assert page.evaluate("() => document.documentElement.dataset.theme") == "light"
    assert toggle.text_content() == "Tryb ciemny" and toggle.get_attribute("aria-pressed") == "false"

    toggle.click()
    assert page.evaluate("() => document.documentElement.dataset.theme") == "dark"
    assert toggle.text_content() == "Tryb jasny" and toggle.get_attribute("aria-pressed") == "true"
    page.wait_for_function(f"() => ({background})() !== {light!r}")  # kolory faktycznie się zmieniły

    page.reload()  # wybór zapamiętany w przeglądarce, ustawiony przed narysowaniem strony
    page.wait_for_selector("#authForm:not(.hidden)")
    assert page.evaluate("() => document.documentElement.dataset.theme") == "dark"
    assert page.locator("#auth .theme-toggle").text_content() == "Tryb jasny"

    page.fill("#username", "ala")  # przełącznik jest też w czacie – w nagłówku listy pokoi, nie przy nicku
    page.fill("#password", TEST_PASSWORD)
    page.click("#registerBtn")
    page.fill("#password2", TEST_PASSWORD)
    page.click("#createBtn")
    page.wait_for_selector("#app:not(.hidden)")
    assert page.locator(".me .theme-toggle").count() == 0
    page.click(".side-head .theme-toggle")
    assert page.evaluate("() => [document.documentElement.dataset.theme, localStorage.getItem('corporatechat-theme')]") \
        == ["light", "light"]
