# Testowanie – CorporateChat

Dokument opisuje testy automatyczne projektu: jak je uruchamiać, co sprawdzają i jakie dały wyniki.
Luki bezpieczeństwa, na których opierają się testy bezpieczeństwa, opisuje `owasp.md`.

## Szybki start

```bash
pip install --require-hashes -r requirements-dev.lock   # pytest, httpx, playwright, pip-audit + aplikacja
python -m pytest                       # wszystkie testy
```

Aplikacji **nie trzeba uruchamiać** przed testami – ani dla testów API, ani przeglądarkowych.
Testy nie zapisują nic do `users.db` ani `messages.db` (szczegóły w sekcji „Izolacja”).

| Co uruchomić | Polecenie |
|---|---|
| Wszystkie testy | `python -m pytest` |
| Funkcjonalne | `python -m pytest -m "not security"` |
| Bezpieczeństwa (OWASP + XSS) | `python -m pytest -m security -rxX` |
| Bezpieczeństwa bez przeglądarki | `python -m pytest -m "security and not browser"` |
| Przeglądarkowe (XSS w Playwright) | `python -m pytest -m browser -v` |
| Jeden plik | `python -m pytest tests/test_security_xss.py` |
| Testy pasujące do nazwy | `python -m pytest -k websocket` |
| Pokaż pominięte / xfail / xpass | dodaj `-rsxX` |
| Otwarte luki jako zwykłe błędy | `python -m pytest -m security --runxfail` |
| Skan zależności (znane CVE) | `pip-audit --require-hashes -r requirements.lock` i `pip-audit --require-hashes -r requirements-dev.lock` |
| Jak w CI (brak przeglądarki = błąd, ślady z nieudanych testów) | `REQUIRE_BROWSER_TESTS=1 PLAYWRIGHT_TRACE_DIR=test-results python -m pytest` |

## Struktura

| Plik | Testy | Znaczniki | Zakres |
|---|---|---|---|
| `tests/conftest.py` | – | – | Tymczasowe bazy, fixture `client` (TestClient), `idp` (testowy dostawca OIDC), `live_server`, `browser`, `open_page`, helpery `as_user()`, `forged_identity()`, `session_cookie()` |
| `tests/fake_idp.py` | – | – | Testowy dostawca OpenID Connect zamiast Keycloaka / Authentika |
| `tests/test_api.py` | 23 | – | REST API, konta i sesje, złożoność haseł, reguły biznesowe, pokoje prywatne |
| `tests/test_databases.py` | 6 | – | Podział danych na `users.db`, `messages.db` i `archive.db`, przechowywanie haseł i tokenów |
| `tests/test_archive.py` | 24 | 1 × `browser` | Archiwum wiadomości: wiek, usunięte pokoje, historia tylko do odczytu, odporność na awarię, okres archiwizacji ustawiany w panelu |
| `tests/test_websocket.py` | 8 | – | Czat na żywo przez WebSocket |
| `tests/test_ui.py` | 8 | 8 × `browser` | Interfejs czatu w przeglądarce: zakładanie konta z powtórzeniem hasła, komunikaty o regułach hasła, wiadomości z archiwum, przełącznik trybu jasnego / ciemnego |
| `tests/test_security_owasp.py` | 75 | `security` | Znaleziska z `owasp.md` (A01–A10) |
| `tests/test_security_xss.py` | 82 | `security`, 4 × `browser` | Cross-Site Scripting (czat i panel administratora) |
| `tests/test_sso.py` | 26 | `security`, 2 × `browser` | Logowanie SSO (OpenID Connect) |
| `tests/test_container.py` | 20 | – | Etap 3: konfiguracja serwera w kontenerze (`HOST`, `FORWARDED_ALLOW_IPS`), `/healthz`, `healthcheck.py`, `DATA_DIR`, reguły dla `Dockerfile`, `.dockerignore`, `requirements.lock` i `requirements-dev.lock`; `pip install` w potokach CI tylko z `--require-hashes` |
| `tests/test_admin.py` | 101 | `security`, 4 × `browser` | Panel administratora: użytkownicy, blokady, hasła tymczasowe, ochrona przed SSRF przy adresie dostawcy |
| `tests/test_compose.py` | 28 | – | Przykłady Docker Compose: ograniczenia kontenerów, porty tylko na 127.0.0.1, digesty obrazów, brak sekretów w plikach, spójność adresów (Caddy, Authelia, zmienne aplikacji), konfiguracja Authelii wyrenderowana jak przez jej filtr szablonów, `generate_secrets.py` (skróty PBKDF2 zgodne z Authelią, certyfikaty, uprawnienia plików, brak klucza CA) |
| **Razem** | **401** | | |

`tests/smoke_container.py` i `tests/sso_authelia.py` nie są zbierane przez pytest – to testy uruchomionych kontenerów
w potoku CI/CD (test dymny obrazu i logowanie przez Authelię w przykładzie `deploy/authelia/`).

Znaczniki są zarejestrowane w `pytest.ini`:

- `security` – testy bezpieczeństwa na podstawie `owasp.md`,
- `browser` – testy w prawdziwej przeglądarce (Playwright).

## Izolacja

- `tests/conftest.py` przed importem aplikacji ustawia `USERS_DATABASE_URL` i `MESSAGES_DATABASE_URL` na pliki
  w nowym katalogu tymczasowym (`corporatechat-tests-*`).
- `conftest.py` ustawia też `ALLOWED_HOSTS=testserver,127.0.0.1,localhost` (`testserver` to domyślny `Host` w `TestClient`).
- Fixture `client` przed każdym testem kasuje tabele (`drop_all()`), czyści menedżer połączeń WebSocket i liczniki limitów
  zapytań (`reset_app_state()`) i uruchamia aplikację przez `TestClient` (lifespan tworzy tabele i pokoje domyślne).
  Każdy test startuje od czystego stanu.
- Testy przeglądarkowe używają tych samych tymczasowych baz.
- `conftest.py` włącza SSO (`OIDC_ISSUER=http://localhost:<wolny port>`, client ID i sekret z `fake_idp.py`, `SECRET_KEY`),
  a fixture `idp` uruchamia testowego dostawcę raz na cały przebieg i przed każdym testem przywraca jego stan.

## Logowanie w testach

Aplikacja ustala tożsamość wyłącznie z sesji (owasp.md A07-1), więc testy logują się naprawdę:

- `as_user("ala")` – zakłada konto `ala` z hasłem `TEST_PASSWORD` (przy pierwszym użyciu), tworzy nową sesję
  i zwraca nagłówek `Cookie: session=…`. Nick przechodzi tę samą walidację co przy rejestracji, więc `as_user("system")` się nie uda.
  Hash hasła jest liczony raz na cały przebieg (Argon2 celowo jest wolny).
- `forged_identity("prezes")` – stary sposób „logowania” (`X-Username: prezes`); używany w testach, które sprawdzają,
  że podrobiona tożsamość jest odrzucana.
- `session_cookie(token)` – ciasteczko z dowolnym tokenem, np. zmyślonym albo sesji utworzonej z pominięciem logowania.

## Testy funkcjonalne

**`test_api.py`** – strona główna i pliki `static/`, pokoje domyślne, rejestracja (z zalogowaniem), logowanie i wylogowanie,
niepoprawne i zastrzeżone nicki, zasady haseł (długość, hasło inne niż nick, po 2 wielkie i małe litery, cyfry i znaki
specjalne – komunikat mówi, czego brakuje; polskie litery się liczą, spacja nie), tworzenie pokoju i jego walidacja, uprawnienia do usuwania pokoju,
zmiana hasła przy logowaniu (`new_password`) odrzucana bez hasła tymczasowego,
pisanie tylko przez członków, walidacja wiadomości, wiadomości wielowierszowe i emoji złożone, stronicowanie historii,
uprawnienia do usuwania wiadomości, pokój prywatny i zaproszenie.

**`test_databases.py`** – tabele w odpowiednich bazach (trzech), zapis wiadomości z `user_id` i `room_id`, usunięcie pokoju
przenosi jego wiadomości do `archive.db` (oznaczone jako usunięte, do audytu), a nowy pokój o tej samej nazwie ma pustą
historię; hasło jako hash Argon2id, token sesji tylko jako skrót.

**`test_archive.py`** – wiadomości starsze niż 30 dni trafiają do `archive.db` i dalej są widoczne w historii z `archived: true`;
młodsze zostają; „Załaduj starsze” przechodzi płynnie przez granicę archiwum; wiadomości z archiwum nie da się usunąć;
historia przez WebSocket zawiera archiwum; usunięte wiadomości zostają ukryte także w archiwum; usunięcie pokoju prywatnego
przenosi jego wiadomości do archiwum (niewidoczne, nowy pokój o tej nazwie pusty); awaria między zapisami do dwóch baz
nie dubluje ani nie gubi wiadomości; archiwizacja przy starcie aplikacji; statystyki archiwum w panelu bez treści.
Okres archiwizacji z panelu: skrócenie (np. do 14 dni) przenosi starsze wiadomości od razu i trafia do dziennika audytu;
ustawienie przetrwa restart i działa przy kolejnych archiwizacjach; wydłużenie nie przywraca wiadomości z archiwum;
zakres 1–3650 dni z komunikatem po polsku (także dla ułamka), tekst / `true` / brak wartości odrzucane; zmiana wymaga
tego samego `Origin`; uszkodzona wartość w bazie – powrót do `ARCHIVE_AFTER_DAYS`. Równoległa archiwizacja (4 wątki)
kończy się bez błędu i bez duplikatów.
Daty przestawiane w teście bezpośrednio w `messages.db` (`make_old`) – bez czekania 30 dni.

**`test_websocket.py`** – historia po połączeniu i broadcast, odrzucenie pustej i binarnej wiadomości, zdarzenia z REST
widoczne w WebSocket (nowa i usunięta wiadomość), powiadomienie o usunięciu pokoju, zamknięcie połączenia po wylogowaniu
(`4401`), zamknięcie połączenia, gdy sesja skończyła się w trakcie dołączania (np. blokada konta w tej samej chwili),
odrzucenie nieistniejącego pokoju (`4404`) i braku lub nieważnej sesji (`4401`).

**`test_ui.py`** (przeglądarka) – zakładanie konta wymaga dwukrotnego wpisania hasła: przy różnych hasłach konto nie powstaje
i powtórzenie trzeba wpisać od nowa, przy zgodnych konto powstaje i użytkownik jest zalogowany; po wylogowaniu i po
„Mam już konto” formularz wraca do logowania (hasło wpisywane raz); przy złym nicku lub haśle (za krótkie, puste, takie
jak nick) widać komunikat z mechanizmu tworzenia konta w `services.py`, a nie dymek walidacji przeglądarki; wiadomość
z archiwum ma etykietę „archiwum” i nie ma przycisku „Usuń”.

## Testy bezpieczeństwa – konwencja `xfail`

Testy bezpieczeństwa opisują, **jak powinna zachowywać się bezpieczna aplikacja**. Jeśli luka z `owasp.md`
nie jest jeszcze naprawiona, test ma znacznik (przykład sprzed naprawy):

```python
@known_vuln("A01-1", "_existing_user nie blokuje zastrzeżonego nicku 'system'")
def test_a01_1_system_nick_cannot_delete_default_room(client): ...
```

`known_vuln` to `pytest.mark.xfail(strict=True)`. Wyniki należy czytać tak:

| Wynik | Znaczenie | Co zrobić |
|---|---|---|
| `passed` | Zabezpieczenie działa | Nic |
| `xfailed` | Luka nadal istnieje (znana, opisana w `owasp.md`) | Naprawić według planu w `owasp.md` |
| `XPASS(strict)` → **failed** | Luka została naprawiona | Usunąć `@known_vuln(...)` z testu, zaktualizować `owasp.md` |
| `failed` (bez xfail) | Regresja – zabezpieczenie przestało działać | Naprawić kod |

Dzięki temu zestaw pozostaje zielony mimo znanych luk, a naprawa luki lub regresja są od razu widoczne.

**Stan na 2026-11-28:** wszystkie 33 luki oznaczone wcześniej `known_vuln` zostały naprawione, a znaczniki usunięte.
Każdy z tych testów zaczął przechodzić po naprawie; teraz pilnuje, żeby luka nie wróciła (regresja = `failed`).
Helper `known_vuln` zostaje w pliku dla przyszłych znalezisk.

## `test_security_owasp.py` (75 testów)

Identyfikator znaleziska z `owasp.md` jest w nazwie testu. „Status” to wynik ostatniego uruchomienia;
„nowy” – test dodany przy naprawie, sprawdzający wprowadzony mechanizm.

| Znalezisko | Test | Co sprawdza | Status |
|---|---|---|---|
| A07-1 | `test_a07_1_rest_identity_header_alone_is_not_accepted` | Sam nagłówek `X-Username` nie uwierzytelnia (`401`) | passed |
| A07-1 | `test_a07_1_websocket_username_param_alone_is_not_accepted` | Sam `?username=` nie wpuszcza do WebSocketu | passed |
| A07-1 | `test_a07_1_websocket_ignores_username_param` | `?username=` nie zmienia tożsamości zalogowanego | passed (nowy) |
| A07-1 | `test_a07_1_wrong_password_and_unknown_user_get_same_answer` | Ta sama odpowiedź dla złego hasła i nieistniejącego konta | passed (nowy) |
| A07-1 | `test_a07_1_session_cookie_is_protected` | Ciasteczko sesji `HttpOnly`, `SameSite=Strict` | passed (nowy) |
| A07-1 | `test_a07_1_session_cookie_is_secure_over_https` | Przez HTTPS ciasteczko ma `Secure` | passed (nowy) |
| A07-1 | `test_a07_1_expired_session_is_rejected` | Wygasła sesja → `401` | passed (nowy) |
| A07-1 | `test_a07_1_logout_invalidates_session` | Po wylogowaniu token nie działa | passed (nowy) |
| A07-1 | `test_a07_1_system_account_cannot_log_in` | Na konto `system` nie da się zalogować | passed (nowy) |
| A01-1 | `test_a01_1_system_nick_cannot_delete_default_room` | Podrobiony nick `system` nie usuwa pokoju `general` | passed |
| A01-1 | `test_a01_1_system_nick_cannot_delete_messages_in_default_room` | Podrobiony nick `system` nie usuwa wiadomości | passed |
| A01-1 | `test_a01_1_default_room_is_protected_even_for_system_session` | Nawet z sesją konta `system` pokój domyślny jest chroniony | passed (nowy) |
| A01-1 | `test_a01_1_system_nick_cannot_register` | `system`, `System`, `SYSTEM` – rejestracja odrzucona | passed |
| A01-2 | `test_a01_2_room_data_requires_authorization` (×3) | Lista pokoi, historia i członkowie wymagają logowania | passed |
| A01-2 | `test_a01_2_non_member_cannot_read_history` | Osoba spoza pokoju nie czyta historii | passed |
| A01-2 | `test_a01_2_non_member_cannot_list_members` | Osoba spoza pokoju nie widzi członków | passed (nowy) |
| A01-3 | `test_a01_3_outsider_cannot_join_private_room` | Obcy nie dołącza do pokoju prywatnego | passed |
| A01-3 | `test_a01_3_private_room_is_hidden_and_closed_for_outsiders` | Pokój prywatny niewidoczny na liście, zamknięty dla REST i WebSocketu (`4403`) | passed (nowy) |
| A01-4 | `test_a01_4_websocket_same_origin_is_accepted` | WebSocket z własnego originu działa | passed |
| A01-4 | `test_a01_4_websocket_foreign_origin_is_rejected` (×3) | Obcy origin, podobna domena i `null` odrzucone (CSWSH) | passed |
| A01-4 | `test_a01_4_cross_site_request_is_rejected` | `POST` z obcej strony odrzucony mimo ważnej sesji (CSRF) | passed (nowy) |
| A01-5 | `test_a01_5_message_existence_is_not_revealed` | Ten sam kod dla nieistniejącej i cudzej wiadomości | passed |
| A02-1 | `test_a02_1_unknown_host_header_is_rejected` | Obcy nagłówek `Host` odrzucony (DNS rebinding) | passed |
| A02-2 | `test_a02_2_security_headers_are_set` (×4) | CSP, `nosniff`, `X-Frame-Options`, `Referrer-Policy` | passed |
| A02-2 | `test_a02_2_csp_blocks_inline_scripts_and_framing` | CSP bez `unsafe-inline`/`unsafe-eval`, brak skryptów i stylów inline w HTML | passed (nowy) |
| A02-2 | `test_a02_2_api_responses_are_not_cached` | `Cache-Control: no-store` dla API | passed (nowy) |
| A02-2 | `test_static_files_are_revalidated` | Pliki `static/` z `Cache-Control: no-cache` i `ETag` – po aktualizacji przeglądarka pobiera nowy `app.js` | passed (nowy) |
| A02-2 | `test_a02_2_hsts_over_https` | Przez HTTPS nagłówek HSTS | passed (nowy) |
| A02-3 | `test_a02_3_api_docs_are_disabled` (×3) | `/docs`, `/redoc`, `/openapi.json` wyłączone | passed |
| A03-1 | `test_a03_1_dependencies_are_pinned` (×2) | Wersje w `requirements*.txt` przypięte (`==`) | passed |
| A03 | `test_a03_frontend_loads_no_third_party_code` | Frontend (HTML i `app.js`) nie ładuje kodu z zewnątrz | passed |
| A04-1 | `test_a04_1_frontend_uses_wss_over_https` | Pod HTTPS frontend używa `wss://` | passed |
| A04-1 | `test_a04_1_server_binds_to_localhost_by_default` | Domyślnie serwer słucha tylko na `127.0.0.1` | passed |
| A05 | `test_a05_sql_injection_payloads_are_harmless` (×5) | SQL Injection w ścieżce, parametrach, nicku, logowaniu, nazwie pokoju, treści | passed |
| A05 | `test_a05_no_raw_sql_in_code` | Brak surowego SQL sklejanego z napisów (też w `security.py`) | passed |
| A05-1 | `test_a05_1_bidi_and_invisible_chars_are_rejected` (×5) | Znaki RLO, LRI, ZWSP, NUL, BOM usuwane z wiadomości | passed |
| A05-1 | `test_a05_1_invisible_chars_removed_from_room_description` | To samo dla opisu pokoju | passed (nowy) |
| A06-1 | `test_a06_1_message_flood_is_throttled` | Zalew wiadomościami przez REST kończy się `429` | passed |
| A06-1 | `test_a06_1_websocket_flood_is_throttled` | Zalew przez WebSocket – zdarzenie `error` | passed (nowy) |
| A06-1 | `test_a06_1_mass_account_creation_is_throttled` | Masowe zakładanie kont kończy się `429` | passed |
| A06-1 | `test_a06_1_password_guessing_is_throttled` | Zgadywanie hasła kończy się `429` | passed (nowy) |
| A06-1 | `test_a06_1_oversized_request_body_is_rejected` | Ciało ponad 64 KiB → `413` | passed (nowy) |
| A06-1 | `test_a06_1_oversized_chunked_body_is_rejected` | To samo bez `Content-Length` (chunked) | passed (nowy) |
| A06-1 | `test_a06_1_oversized_input_is_rejected` | Za długa wiadomość i opis odrzucone (`422`) | passed |
| A06-2 | `test_a06_2_async_handlers_do_not_block_event_loop` | Analiza kodu: brak blokujących zapytań w `async def` | passed |
| A06-3 | `test_a06_3_usernames_differing_only_in_case_conflict` | `Prezes` obok `prezes` daje `409` | passed |
| A06-4 | `test_a06_4_orphaned_message_does_not_crash_server` | Wiadomość bez pokoju nie powoduje `500` | passed |
| A06-4 | `test_a06_4_orphaned_messages_are_archived` | Osierocone wiadomości przenoszone do archiwum (niewidoczne) | passed |
| A08-1 | `test_a08_1_deleted_message_is_kept_for_audit` | Usunięta wiadomość zostaje w bazie z datą i autorem usunięcia | passed |
| A08-1 | `test_a08_1_author_comes_from_session_not_from_client` | Autora nie da się podać w żądaniu | passed (nowy) |
| A09-1 | `test_a09_1_security_events_are_logged` | Odmowa dostępu i usunięcie pokoju są logowane | passed |
| A09-1 | `test_a09_1_failed_login_and_rejected_websocket_are_logged` | Nieudane logowanie i odrzucony WebSocket na poziomie `WARNING` | passed (nowy) |
| A09-1 | `test_a09_1_anonymous_visit_is_not_logged_but_bad_session_is` | Wizyta bez sesji nie zaśmieca dziennika, zmyślony token – tak | passed (nowy) |
| A09-1 | `test_a09_1_message_text_is_not_logged` | Treść wiadomości nie trafia do logów | passed (nowy) |
| A10-1 | `test_a10_1_concurrent_registration_does_not_crash` | Wyścig przy rejestracji daje `409`, nie `500` | passed |
| A10-2 | `test_a10_2_unexpected_ws_error_leaves_no_ghost_connection` | Awaria w WebSocket nie zostawia „ducha” online | passed |
| A10-3 | `test_a10_3_broad_exceptions_are_logged` | Analiza kodu: `except Exception` loguje błąd | passed |

Bez testów automatycznych: A04-2 (szyfrowanie baz) i sam TLS z A04-1 – zależą od konfiguracji wdrożenia
(dysk, reverse proxy), a nie od kodu aplikacji.

Techniki użyte do testów trudnych do wywołania:

- **A10-1 (wyścig):** `monkeypatch` podmienia `services._find_user`, żeby pierwszy `SELECT` „nie widział”
  istniejącego rekordu – deterministyczna symulacja równoległego żądania. Test sprawdza też, że podmiana była użyta,
  czyli żądanie naprawdę dotarło do `INSERT`.
- **A01-1 (obrona w głąb):** `system_session()` tworzy sesję konta `system` z pominięciem logowania – symulacja przejętej sesji.
- **A07-1, A02-2 (HTTPS):** `TestClient(base_url="https://testserver")`.
- **A10-2 (awaria w WebSocket):** `monkeypatch` podmienia `services.post_message` na funkcję rzucającą `ValueError`.
- **A06-4 (osierocona wiadomość):** wiadomość wstawiana bezpośrednio do `messages.db` z nieistniejącym `room_id`.
- **A06-2, A10-3:** analiza drzewa składni (`ast`) pliku `main.py`.
- Fixture `raw_client` (`TestClient(raise_server_exceptions=False)`) zwraca `500` tak jak prawdziwy serwer, zamiast rzucać wyjątek w teście.

## `test_security_xss.py` (82 testy)

Scenariusz: atakujący zapisuje w czacie złośliwy JavaScript, który miałby się wykonać w przeglądarkach innych
użytkowników – przy wczytaniu historii (stored XSS) albo od razu po rozesłaniu wiadomości przez WebSocket.

Payloady (11): `<script>`, `<img onerror>`, `<svg onload>`, `<iframe srcdoc>`, `<details ontoggle>`,
wyjście z atrybutu (`"><img …>`), wyjście ze znacznika (`</span><img …>`), link `javascript:`,
`<input autofocus onfocus>`, `${…}` (template literal), `{{constructor.constructor(…)()}}` (template injection).
Udany payload ustawia `top.__xss`, zamiast wywoływać `alert()`.

### Warstwa 1 – API

| Test | Co sprawdza |
|---|---|
| `test_xss_message_is_stored_verbatim_and_served_as_json` (×11) | Treść zapisana dosłownie, zwracana tylko jako `application/json` |
| `test_xss_message_over_websocket_is_delivered_as_data` (×11) | Przez WebSocket payload dociera jako dane JSON |
| `test_xss_in_username_is_rejected` (×11) | Payload w nicku: rejestracja odrzucona (`422`), logowanie nieudane (`401`) |
| `test_xss_in_websocket_username_is_ignored` (×11) | Payload w `?username=` nie trafia do żadnego zdarzenia – nick pochodzi z sesji |
| `test_xss_in_room_name_is_rejected` (×11) | Payload w nazwie pokoju odrzucony (`422`) |
| `test_xss_in_room_description_is_served_as_json` | Opis pokoju zwracany jako JSON |
| `test_xss_reflected_in_errors_only_as_json` (×5) | Payload odbity w błędach (ścieżka, `limit`, `before_id`) tylko w JSON; żądania jako zalogowany, żeby dotrzeć do walidacji |
| `test_xss_index_does_not_reflect_query_string` | Strona główna nie odbija parametrów URL |

### Warstwa 2 – statyczna analiza frontendu (`static/app.js`, `static/admin.js` i pliki HTML)

Kod JavaScript jest w `static/app.js` (czat) i `static/admin.js` (panel administratora) – bez skryptów inline, żeby CSP
mogło je zakazać. Analizowane są oba pliki razem z ewentualnymi skryptami inline z `index.html` i `admin.html`;
sprawdzane pola obejmują też dane wyświetlane w panelu (`u.username`, `a.username`, `config.*`).

| Test | Co sprawdza |
|---|---|
| `test_xss_frontend_has_no_dangerous_dom_sink` (×13) | Brak: `innerHTML`/`outerHTML` z danymi, `insertAdjacentHTML`, `document.write`, `eval`, `new Function`, `setTimeout` z napisem, `srcdoc`, `createContextualFragment`, `parseFromString`, `.html()`, przypisań `href`/`src`, `setAttribute('on…')`, szablonów HTML z `${}` |
| `test_xss_frontend_renders_user_data_as_text` | Pola `m.text`, `m.user`, `r.name`, `r.description`, `m.username` nie trafiają do sinków HTML |
| `test_xss_frontend_has_no_inline_event_handlers_in_markup` | Brak atrybutów `on…=` w HTML |

### Warstwa 3 – prawdziwa przeglądarka (znacznik `browser`)

| Test | Scenariusz |
|---|---|
| `test_xss_stored_in_history_does_not_execute_for_victim` | Atakujący wysyła 11 payloadów przez REST, ofiara otwiera pokój i wczytuje historię |
| `test_xss_sent_live_over_websocket_does_not_execute` | Atakujący i ofiara w jednym pokoju, atakujący wpisuje payloady w formularz czatu |
| `test_xss_in_room_description_does_not_execute` | Payload w opisie pokoju (nagłówek i podpowiedź `title` na liście pokoi) |
| `test_xss_in_older_history_page_does_not_execute` | Payloady na drugiej stronie historii, wczytane przyciskiem „Załaduj starsze” |

Każdy test sprawdza, że: `window.__xss` nie zostało ustawione, nie pojawiło się okno dialogowe,
w czacie, nagłówku i liście pokoi nie powstały elementy `script`, `img`, `svg`, `iframe`, `details`, `a`, `input`,
a payloady są widoczne dosłownie jako tekst.

**Jak działają:**

1. Fixture `live_server` czyści tymczasowe bazy i uruchamia prawdziwy serwer Uvicorn w osobnym wątku,
   na losowym wolnym porcie (działająca aplikacja na porcie 8000 nie przeszkadza). Po teście serwer jest zatrzymywany.
2. Fixture `browser` uruchamia przeglądarkę bez okna, próbując kolejno: Chromium z Playwrighta, Edge, Chrome.
   Bez żadnej przeglądarki testy są pomijane (`skipped`, widać je z `-rs`), a przy `REQUIRE_BROWSER_TESTS=1`
   (ustawiane w CI) – kończą się błędem, żeby potok nie był zielony bez wykonania testów przeglądarkowych.
3. Fixture `open_page` otwiera osobny kontekst przeglądarki dla każdej osoby (ofiara, atakujący) i zbiera okna dialogowe.
4. `enter_room` loguje się przez formularz (`#username`, `#password`, „Zaloguj”) na konto z hasłem `TEST_PASSWORD`
   i wchodzi do pokoju. Testy działają więc pod pełnym CSP i z prawdziwą sesją w ciasteczku.
5. Test „Załaduj starsze” zapisuje 61 wiadomości przez `services.post_message` (ta sama walidacja co API), z pominięciem
   limitu 20 wiadomości na 10 s, który zatrzymałby wysyłanie przez HTTP.

**Wymagania i podgląd:**

- Na macOS, gdzie zwykle nie ma Edge ani Chrome: `python -m playwright install chromium` (pobiera ok. 100 MiB do `~/Library/Caches/ms-playwright`).
- Podgląd w oknie z krokowaniem (Playwright Inspector, przycisk „Resume”):
  - Windows (PowerShell): `$env:PWDEBUG=1; python -m pytest -m browser -k description -v`, wyłączenie: `Remove-Item Env:PWDEBUG`
  - macOS / Linux: `PWDEBUG=1 python -m pytest -m browser -k description -v`
- Ślady z nieudanych testów: przy ustawionym `PLAYWRIGHT_TRACE_DIR` każdy kontekst przeglądarki nagrywa ślad
  (zrzuty ekranu, DOM, konsola, żądania sieciowe), a dla nieudanego testu zapisuje go jako
  `<nazwa_testu>-strona<N>.zip`. Podgląd: `python -m playwright show-trace <plik>.zip` albo https://trace.playwright.dev.

## `test_sso.py` (26 testów) – logowanie przez Keycloak / Authentik

Zamiast prawdziwego dostawcy działa `tests/fake_idp.py`: serwer HTTP z discovery, endpointem autoryzacji (od razu „loguje”
użytkownika `jan.kowalski`), endpointem tokenów (uwierzytelnienie klienta, PKCE S256, zgodność `redirect_uri`, kod jednorazowy)
i JWKS. `id_token` jest naprawdę podpisany RS256, więc aplikacja (Authlib) przechodzi pełną weryfikację.
Dostawca działa pod `localhost`, a aplikacja pod `127.0.0.1` – dla przeglądarki to dwie różne witryny, jak firmowy Keycloak i czat,
więc testy przeglądarkowe sprawdzają też zachowanie ciasteczek `SameSite` przy przekierowaniach.

| Test | Co sprawdza |
|---|---|
| `test_login_options_are_published` | `/auth/config` podaje logowanie hasłem i przycisk „Keycloak” |
| `test_oidc_settings_are_validated` | Adres konfiguracji dla Keycloaka i Authentika; odrzucenie `http://` (poza localhost), braku client ID, zakresu bez `openid`, za krótkiego `SECRET_KEY` |
| `test_sso_login_creates_account_and_session` | Pierwsze logowanie zakłada konto bez hasła z tożsamością (`iss`, `sub`) |
| `test_sso_session_cookie_is_protected` | Ciasteczko sesji po SSO: `HttpOnly`, `SameSite=Strict` |
| `test_sso_flow_cookie_is_signed_short_lived_and_lax` | Ciasteczko logowania: `HttpOnly`, 10 minut, `SameSite=Lax` |
| `test_sso_login_again_uses_same_account` | Kolejne logowanie (także po zmianie nazwy u dostawcy) – to samo konto |
| `test_sso_user_can_chat` | Użytkownik SSO pisze w pokoju |
| `test_sso_username_is_derived_safely` (×4) | Nick z e-maila, ze spacją, zastrzeżony `system`, pusty |
| `test_sso_does_not_take_over_local_account` | Zbieżny nick u dostawcy nie przejmuje konta lokalnego (`jan.kowalski-2`) |
| `test_sso_account_cannot_log_in_with_password` | Na konto SSO nie da się zalogować hasłem |
| `test_sso_invalid_token_is_rejected` (×7) | Podrobiony podpis, obcy `aud` (z `azp` i bez), obcy `iss`, zły `nonce`, wygasły token, odmowa u dostawcy – za każdym razem sprawdzany jest **powód** odrzucenia w dzienniku audytu |
| `test_sso_callback_from_another_browser_is_rejected` | Login CSRF: dokończenie cudzego logowania w innej przeglądarce |
| `test_sso_callback_cannot_be_replayed` | Ponowne użycie adresu powrotu (kodu) |
| `test_sso_provider_unreachable` | Niedostępny dostawca – powrót na ekran logowania, nie błąd 500 |
| `test_local_login_can_be_disabled` | `LOCAL_LOGIN=0`: rejestracja i logowanie hasłem → `403` |
| `test_sso_login_in_browser` (`browser`) | Pełny przepływ w Chromium: przycisk, dostawca, powrót, czat przez WebSocket |
| `test_sso_error_is_shown_in_browser` (`browser`) | Nieudane SSO – komunikat na ekranie logowania, kod błędu usunięty z adresu |

Test `wrong-audience` wykrył, że Authlib domyślnie nie sprawdza `aud` (opis w `owasp.md`, „Status naprawy”).

## `test_admin.py` (101 testów) – panel administratora

| Grupa | Testy | Co sprawdzają |
|---|---|---|
| Klucz instalacyjny | `test_setup_key_is_shown_at_first_start`, `test_restart_keeps_earlier_startup_key_valid`, `test_setup_key_copied_with_whitespace_is_accepted`, `test_panel_keys_survive_first_admin_creation`, `test_no_setup_key_once_admin_exists`, `test_admin_key_command_prints_working_key` | Klucz na konsoli przy pierwszym starcie (a nie w logach i nie jawnie w bazie), klucz sprzed restartu nadal działa, a po założeniu konta klucze z konsoli wygasają (klucze z panelu – nie), klucz szesnastkowy i odporny na odstępy przy wklejaniu, brak klucza, gdy administrator istnieje, polecenie `python main.py admin-key` (uruchamiane jako osobny proces) |
| Zakładanie konta | `test_setup_requires_valid_key` (×3), `test_setup_key_is_single_use`, `test_setup_key_expires`, `test_invalid_account_data_does_not_burn_key`, `test_setup_attempts_are_throttled`, `test_admin_session_cookie_is_protected` | Zły / pusty / zgadywany klucz, jednorazowość, wygaśnięcie, błędne dane nie zużywają klucza, limit prób, ciasteczko `Path=/admin; HttpOnly; SameSite=Strict` bez daty ważności |
| Dostęp do panelu | `test_admin_api_requires_admin_session` (×11 endpointów × 5 prób), `test_admin_login_requires_admin_role`, `test_admin_login_is_throttled`, `test_admin_session_expires_after_inactivity`, `test_admin_session_has_absolute_limit`, `test_admin_logout_and_lost_role_end_access`, `test_admin_changes_require_same_origin`, `test_admin_panel_can_be_limited_to_networks`, `test_admin_page_is_served_with_security_headers` | Bez sesji, z sesją czatu (także samego administratora), z podrobionym nickiem i zmyślonym tokenem – zawsze `401`; ten sam komunikat dla złego hasła i braku roli; limit prób; wygaśnięcie po bezczynności i po 4 h; wylogowanie i odebranie roli; CSRF; `ADMIN_ALLOWED_NETWORKS` (`TestClient(client=("10.1.2.3", …))`); nagłówki strony |
| Użytkownicy | `test_all_users_are_listed`, `test_users_have_activity_status`, `test_sso_users_are_marked`, `test_new_admin_with_key_generated_in_panel` | Wszyscy użytkownicy (także bez sesji, bez konta `system`), liczba sesji, pokoje online, oznaczenie SSO i własnego konta; status aktywności (aktywny / zalogowany / nieaktywny, także po zamknięciu czatu i blokadzie; administrator z sesją panelu aktywny, po wylogowaniu i wygaśnięciu sesji panelu nieaktywny); klucz dla nowego administratora |
| Blokowanie kont | `test_admin_can_block_user`, `test_blocked_status_is_revealed_only_after_correct_password`, `test_unblocked_user_can_log_in_again`, `test_blocked_session_is_rejected_even_if_it_survived`, `test_blocked_sso_user_cannot_log_in`, `test_blocked_admin_loses_panel_access`, `test_block_rejects_own_system_and_missing_accounts` (×3), `test_ws_of_session_created_during_block_is_closed` (×2), `test_login_finishing_during_block_gets_no_session` (×2), `test_sso_login_finishing_during_block_gets_no_session` | Blokada zamyka WebSocket (`4401`) i unieważnia sesje czatu i panelu, brak logowania hasłem i SSO, komunikat o blokadzie tylko po poprawnym haśle, odblokowanie, obrona w głąb dla pozostawionej sesji, zakaz blokady siebie / `system`, wpis audytu; wyścig z równoległym logowaniem (`/auth/login`, `/auth/sso/callback`) przy blokadzie i haśle tymczasowym: WebSocket sesji spoza listy usuniętych zamknięty, logowanie kończące się w tej chwili nie dostaje sesji. Na starym kodzie wszystkie 5 zawodzą |
| Hasło tymczasowe | `test_temporary_password_meets_password_rules`, `test_temporary_password_forces_new_password`, `test_temporary_password_expires`, `test_temporary_password_is_required_before_panel_login`, `test_temporary_password_not_for_self_or_sso` (×2), `test_temporary_password_not_for_other_admins` | Hasło spełnia reguły i nie ma mylących znaków, kończy sesje, logowanie wymaga nowego hasła (reguły, inne niż tymczasowe), stare hasła przestają działać, wygaśnięcie po 72 h, panel też wymaga zmiany, niedostępne dla siebie, kont SSO i innych administratorów (żaden administrator nie przejmie konta innego), hasło nie trafia do logów |
| Spięcie z dostawcą | `test_env_sso_is_read_only_in_panel`, `test_panel_connects_identity_provider`, `test_panel_sso_secret_is_encrypted_and_kept`, `test_panel_sso_survives_restart_and_detects_changed_key`, `test_panel_rejects_invalid_sso_config` (×4), `test_panel_connection_test_reports_problems`, `test_password_login_can_be_switched_off_in_panel` | Zmienne `OIDC_*` mają pierwszeństwo; konfiguracja z panelu działa od razu (pełne logowanie przez testowego dostawcę); sekret w bazie zaszyfrowany, nie wraca do przeglądarki ani do logów; puste pole zostawia sekret; konfiguracja przetrwa restart, zmiana klucza aplikacji jest wykrywana; walidacja; test połączenia wykrywa niedostępnego dostawcę i niezgodny issuer; wyłączenie logowania hasłem (z blokadą odcięcia wszystkich) i awaryjne logowanie administratora |
| Ochrona przed SSRF (adres dostawcy z panelu) | `test_non_public_addresses_are_blocked` (×15), `test_public_addresses_are_allowed` (×3), `test_operator_can_allow_internal_network`, `test_panel_rejects_internal_issuer_address` (×6), `test_panel_provider_domain_resolving_to_internal_address_is_blocked`, `test_saved_panel_provider_cannot_reach_internal_network`, `test_env_provider_is_not_limited`, `test_connection_goes_to_checked_address` | Loopback, sieci prywatne, link-local (metadane chmury), CGNAT, multicast – także jako `::ffff:…`, NAT64 i 6to4 – odrzucone, adresy publiczne dopuszczone; `OIDC_ALLOWED_NETWORKS` dopuszcza tylko wskazane sieci; IP/localhost odrzucane przy zapisie i teście; nazwa rozwiązana na adres wewnętrzny – odmowa przed połączeniem; logowanie przez Authlib też chronione (testowy dostawca nie dostaje żadnego żądania); dostawca z `OIDC_*` bez ograniczeń; połączenie do sprawdzonego IP (DNS rebinding). Sprawdzone mutacyjnie: kontrola wyłączona → 24 testy zawodzą |
| Przeglądarka | `test_admin_panel_in_browser`, `test_admin_setup_requires_password_twice`, `test_admin_blocks_user_and_issues_temporary_password_in_browser`, `test_one_time_secrets_disappear_after_panel_logout` | Blokada zalogowanej osoby rozłącza jej czat i blokuje logowanie, odblokowanie, hasło tymczasowe i ustawienie własnego w czacie; założenie konta kluczem, lista użytkowników, konfiguracja dostawcy formularzem z testem połączenia; payload XSS w nazwie dostawcy nie wykonuje się ani w panelu, ani na ekranie logowania czatu; hasło tymczasowe i klucz dla nowego administratora znikają ze strony po wylogowaniu |

Fixture `panel_sso` wyłącza na czas testu dostawcę ze zmiennych środowiskowych (ustawianego przez `conftest.py`),
żeby sprawdzić konfigurację z panelu, i przywraca go po teście.

## Ciągła integracja (GitHub Actions)

Główny potok to `.github/workflows/ci-cd.yml` (**CI/CD**): uruchamia się przy każdym pushu do `main`, przy każdym pull
requeście i ręcznie. Testy są w `.github/workflows/tests.yml`, wywoływanym przez potok (`workflow_call`; ręcznie:
**Actions** → **Testy** → **Run workflow**). Obraz Dockera powstaje dopiero, gdy testy i skan kodu przejdą.

| Zadanie | Co robi |
|---|---|
| **Testy (Python 3.12 / 3.13 / 3.15)** | Ubuntu 24.04, zależności z `requirements-dev.lock` (`--require-hashes`, pełne drzewo narzędzi testowych; pakiety aplikacji w tych samych wersjach co `requirements.lock` w obrazie), Chromium dla Playwrighta. Dwa kroki: testy bez przeglądarki (`-m "not browser"`) i przeglądarkowe (`-m browser`) – drugi wykonuje się także po błędzie pierwszego. 3.12 – Windows, 3.13 – obraz Dockera, 3.15 – macOS |
| **Audyt zależności (pip-audit)** | Skan `requirements.lock` i `requirements-dev.lock` (całe drzewa zależności, z hashami) w bazie PyPI / OSV; sam pip-audit instalowany z `requirements-dev.lock` |
| **Skan kodu** | Semgrep (`p/python`, `p/owasp-top-ten`, `p/javascript`, `p/xss`, `p/dockerfile`, `p/github-actions`, `p/secrets`; każde znalezisko zatrzymuje potok), Trivy `fs` (zależności, sekrety, konfiguracja; `HIGH`/`CRITICAL` z poprawką), Hadolint (`warning`+). Wyniki SARIF w zakładce *Security* |
| **Obraz** | Budowanie, Trivy `image` (`HIGH`/`CRITICAL` z poprawką), SBOM CycloneDX, uruchomienie z `--read-only`, `--cap-drop ALL`, `no-new-privileges`, limitami, oczekiwanie na `healthy`, kontrola w kontenerze (UID 65532, brak `/bin/sh` i `pip`, kod tylko do odczytu, brak plików z danymi w `/app`, bazy `0600` w `/data`, `CapEff` = 0) i test dymny `tests/smoke_container.py` (HTTP, CSP, rejestracja, ciasteczko `Secure`, WebSocket) |
| **Docker Compose** | Ten sam obraz (artefakt): `docker-compose.yml` – start z `--wait` (stan `healthy`) i test dymny; `deploy/authelia/` – `generate_secrets.py`, start Caddy + Authelia + aplikacji, `tests/sso_authelia.py`: certyfikat sprawdzony względem CA przykładu, issuer i PKCE w konfiguracji Authelii, w Chromium logowanie przez Authelię (błędne hasło odrzucone, poprawne + zgoda), sesja czatu i flagi ciasteczka; logi Caddy i Authelii bez błędów (poza celowo błędnym hasłem). Logi bez klucza instalacyjnego |
| **Publikacja** (tylko push do `main`, po „Obraz” i „Docker Compose”) | Ten sam obraz (artefakt z zadania „Obraz”) do GHCR z tagami `sha-<commit>` i `main`, podpis cosign (keyless) i SBOM jako atestacja |
| **Cotygodniowy skan** (poniedziałek) | Trivy na opublikowanym obrazie `main` |

Szczegóły:

- `REQUIRE_BROWSER_TESTS=1` – brak przeglądarki to błąd, a nie pominięcie 19 testów przeglądarkowych.
- Artefakt `wyniki-testow-python-<wersja>` (14 dni): raporty JUnit obu kroków i ślady Playwrighta z nieudanych testów
  (do obejrzenia w https://trace.playwright.dev).
- Artefakt `nagrania-testow-python-<wersja>` (14 dni): filmy `.webm` ze wszystkich testów przeglądarkowych, także udanych
  (`PLAYWRIGHT_VIDEO_DIR`). Link do pobrania i lista plików są w podsumowaniu przebiegu (zakładka **Summary**).
- Bezpieczeństwo potoku: domyślnie tylko odczyt (`contents: read`); `security-events: write` ma tylko skan kodu,
  `packages: write` i `id-token: write` – tylko publikacja, uruchamiana wyłącznie z `main` (pull requesty nie publikują).
  Skanery jako obrazy przypięte do digestu, skan obrazu z pliku (bez gniazda Dockera), akcje przypięte do pełnych SHA commitów,
  `persist-credentials: false`, limit czasu zadań, brak sekretów – testy używają własnego testowego dostawcy OIDC i tymczasowych baz.
- Pamięć podręczna: paczki pip (klucz: `requirements*.txt`, `requirements*.lock`) i przeglądarki Playwright (klucz: `requirements-dev.txt`).
- Nowy push do tej samej gałęzi przerywa poprzednie uruchomienie (`concurrency`).
- Pliki sprawdzone `actionlint` 1.7.12 i `zizmor` 1.33.1 (jedna wskazówka `low`: składnia `$/` zamiast `./` dla workflow
  z tego repozytorium – bez wpływu na bezpieczeństwo). Lokalnie (2026-12-14, macOS, bez Dockera): Hadolint 2.16.1 i Trivy
  `config` na `Dockerfile` bez uwag, Semgrep z regułami potoku – 0 znalezisk, test dymny na serwerze z ustawieniami obrazu.

### Nagrania testów przeglądarkowych

Każda strona otwarta w teście nagrywa osobny film: `<test>-<nr strony>-<rola>.webm`, np.
`test_xss_sent_live_over_websocket_does_not_execute-1-ofiara.webm` i `…-2-atakujacy.webm`. Film nieudanego testu ma dopisek
`NIEUDANY`. Filmy mają prędkość prawdziwego testu (zwykle 1–3 s) – najlepiej oglądać je zwolnione (VLC, przeglądarka).
Lokalnie: `PLAYWRIGHT_VIDEO_DIR=test-results/nagrania python -m pytest -m browser`.

Film pokazuje, co działo się na ekranie; sprawdzenia, których nie widać (np. czy wykonał się JavaScript), opisuje tabela:

| Test (role na nagraniach) | Co widać na filmie | Co dodatkowo sprawdza test |
|---|---|---|
| `test_xss_stored_in_history_does_not_execute_for_victim` (ofiara) | Ofiara loguje się i otwiera `#general`, gdzie atakujący wcześniej zapisał 11 payloadów XSS – są wyświetlone jako zwykły tekst | `window.__xss` nieustawione, brak okien dialogowych, brak elementów `script`, `img`, `svg`, `iframe`, `details`, `a`, `input` w czacie, nagłówku i liście pokoi |
| `test_xss_sent_live_over_websocket_does_not_execute` (ofiara, atakujący) | Atakujący wpisuje payloady w pole wiadomości, ofiara dostaje je na żywo przez WebSocket | To samo na obu ekranach |
| `test_xss_in_room_description_does_not_execute` (ofiara) | Pokój z payloadem w opisie: opis w nagłówku i podpowiedzi listy pokoi jako tekst | Tekst `#desc` i atrybut `title` są dosłownie równe payloadowi |
| `test_xss_in_older_history_page_does_not_execute` (ofiara) | 50 wiadomości, kliknięcie „Załaduj starsze” – dochodzą starsze z payloadami | Jak wyżej, dla wiadomości wstawianych przez „Załaduj starsze” |
| `test_sso_login_in_browser` (czat) | „Zaloguj przez Keycloak”, przekierowanie do testowego dostawcy i z powrotem, wejście do `#general`, wysłanie wiadomości | Zalogowany `jan.kowalski`, adres bez parametrów, wiadomość przeszła przez WebSocket z ciasteczkiem sesji |
| `test_sso_error_is_shown_in_browser` (czat) | Dostawca zwraca token dla innej aplikacji – czat pokazuje błąd SSO | Komunikat o SSO, kod błędu usunięty z adresu |
| `test_admin_panel_in_browser` (panel, czat) | Konto administratora z kluczem, lista zalogowanych, konfiguracja SSO z payloadem XSS w nazwie, „Sprawdź połączenie”, „Zapisz”; potem ekran logowania czatu z tą nazwą na przycisku | Odpowiedź serwera spowolniona o 0,5 s (wyścig w formularzu), nazwa jako tekst, `window.__xss` nieustawione, brak `img` |
| `test_admin_setup_requires_password_twice` (panel) | Różne hasła → komunikat; za krótkie → komunikat serwera; zgodne → panel | Przy różnych hasłach brak konta administratora i klucz nadal w bazie |
| `test_registration_requires_password_twice` (czat) | „Załóż konto”, podpowiedź z regułami hasła, różne hasła → komunikat, zgodne → czat, wylogowanie | Podpowiedź równa regułom z serwera, brak konta po różnych hasłach, konto po zgodnych, po wylogowaniu tryb logowania |
| `test_back_to_login_hides_password_confirmation` (czat) | „Załóż konto”, potem „Mam już konto” | Pole powtórzenia ukryte, widoczne „Zaloguj” |
| `test_registration_shows_server_password_rules` ×4 (czat) | Za krótkie, za słabe, puste, takie jak nick → komunikat pod formularzem | Treść komunikatu z serwera (`services.validate_password`), formularz nadal widoczny |
| `test_admin_blocks_user_and_issues_temporary_password_in_browser` (czat Ali, panel) | Panel: „Zablokuj” – czat Ali od razu wraca do logowania z komunikatem; „Odblokuj”, „Hasło tymczasowe”; czat: logowanie hasłem tymczasowym, pola „Nowe hasło”, różne hasła → komunikat, zgodne → czat | Hasło tymczasowe spełnia reguły, etykiety „zablokowane” / „hasło tymczasowe” w tabeli, `window.__xss` nieustawione |
| `test_admin_changes_archive_period_in_browser` (panel) | Pole „Archiwizuj wiadomości starsze niż (dni)”: 0 → komunikat serwera; 14 → potwierdzenie, „Przeniesiono teraz: 1” | Opis sekcji z nowym progiem i liczbą w archiwum, ustawienie zapisane w bazie |
| `test_archived_messages_are_read_only_in_chat` (czat) | Wiadomość sprzed ponad 30 dni z etykietą „archiwum” i datą, obok bieżąca | Wiadomość z archiwum bez przycisku „Usuń”, bieżąca własna – z przyciskiem |

## Weryfikacja samych testów

Żeby mieć pewność, że testy wykrywają luki, a nie tylko „przechodzą”:

1. **Przyczyny `xfail`** (przed naprawą, 2026-11-27): `python -m pytest tests/test_security_owasp.py --runxfail` – wszystkie
   33 testy zawodziły na asercji wykrywającej lukę (np. `assert 204 in (403, 422)` dla A01-1, `assert 'ola' not in {'ola'}`
   dla A10-2), a nie na błędzie w samym teście. Po naprawie (2026-11-28) te same testy przechodzą bez znacznika.
2. **Testy mutacyjne XSS** (w kopii projektu w katalogu tymczasowym, bez zmian w repozytorium):

   | Celowo wprowadzona podatność | Wynik testów XSS |
   |---|---|
   | Treść wiadomości wstawiana przez `insertAdjacentHTML` zamiast `createTextNode` | 5 failed: analiza statyczna (2) + przeglądarka (historia, WebSocket, „Załaduj starsze”); w przeglądarce wykonało się 5 payloadów (`window.__xss == 5`) |
   | Opis pokoju wstawiany przez `innerHTML` zamiast `textContent` | 3 failed: analiza statyczna (2) + przeglądarka (opis pokoju); wykonały się 3 payloady |
   | Powtórzenie pierwszej mutacji po przeniesieniu JS do `app.js` (2026-11-28, macOS) | 5 failed – te same testy co wyżej, więc analiza statyczna czyta nowy plik |
3. **Testy mutacyjne panelu administratora** (2026-11-28, macOS, w kopii projektu):

   | Celowo wprowadzona luka | Wynik `test_admin.py` + `test_security_xss.py` |
   |---|---|
   | Konto administratora bez sprawdzania klucza instalacyjnego | 7 failed |
   | Sesja czatu otwiera panel (bez ponownego hasła) | 7 failed |
   | Logowanie do panelu bez sprawdzania roli administratora | 1 failed |
   | Nick w tabeli zalogowanych wstawiany przez `insertAdjacentHTML` | 2 failed (analiza statyczna) |
4. **Scenariusz end-to-end w przeglądarce** (2026-11-28, poza zestawem testów): rejestracja dwóch osób, pokój prywatny,
   zaproszenie przez panel członków, wiadomość na żywo, wylogowanie. Brak naruszeń CSP i błędów JavaScriptu w konsoli.

## Wyniki

**Ostatnie uruchomienie: 2026-12-18, Windows 11** – czyste środowisko wirtualne zainstalowane wyłącznie
z `requirements-dev.lock` (`--require-hashes`), czyli dokładnie te wersje co w CI i obrazie.
Środowisko: Python 3.12.4, pytest 9.2.0, httpx 0.29.0, httpx2 2.18.1, Playwright 1.66.1 (przeglądarka: Edge),
FastAPI 0.168.3, Starlette 1.11.0, SQLAlchemy 2.1.10, Uvicorn 0.58.0, argon2-cffi 25.1.0, Authlib 1.9.12.

| Grupa | Polecenie | Wynik | Czas |
|---|---|---|---|
| Przeglądarkowe | `python -m pytest -m browser` | 19 passed | 29,9 s |
| Bezpieczeństwa bez przeglądarki | `python -m pytest -m "security and not browser"` | 274 passed | 149,4 s |
| Funkcjonalne | `python -m pytest -m "not security"` | 116 passed, 1 skipped | 36,7 s |
| **Całość** | `python -m pytest` | **400 passed, 1 skipped, 0 failed** | 221,6 s |
| Skan zależności | `pip-audit --require-hashes -r requirements.lock` i `-r requirements-dev.lock` | No known vulnerabilities found (oba) | – |

Grupy się nakładają (10 testów przeglądarkowych to też testy bezpieczeństwa), dlatego ich suma jest większa niż całość.
Pominięty test: `test_secret_files_are_private` w `test_compose.py` – uprawnienia plików POSIX nie istnieją na Windows
(w CI na Linuksie jest wykonywany). Na globalnym Pythonie autora `test_installed_packages_match_lock` nie przechodzi, bo
zainstalowane tam pakiety różnią się od pliku blokady – test działa zgodnie z przeznaczeniem; w środowisku z pliku blokady przechodzi.

**Wnioski:**

- **Wszystkie 33 luki z `owasp.md` naprawione**, a znaleziska z kolejnych przeglądów (`naprawa.md`) – m.in. Blind SSRF
  przy adresie dostawcy OIDC i wyścig blokady konta z logowaniem – mają testy, które zawodzą na kodzie sprzed naprawy.
- **XSS: brak podatności** – 82/82 testy, w tym 4 w przeglądarce pod ścisłym CSP; analiza statyczna obejmuje `app.js` i `admin.js`.
- **SSO (OIDC): 26/26** – pełny przepływ z podpisanym `id_token`, odrzucanie zmanipulowanych tokenów, ochrona przed
  login CSRF i przejęciem kont lokalnych.
- **Panel administratora: 101/101** – klucz instalacyjny, osobna sesja, kontrola dostępu do każdego endpointu, blokady,
  hasła tymczasowe, ochrona przed SSRF.
- **Zależności:** produkcyjne (`requirements.lock`) i narzędzia testowe (`requirements-dev.lock`) instalowane w CI
  tylko z kontrolą hashy; pip-audit bez znanych podatności.
- Poza testami automatycznymi zostają: TLS na serwerze (A04-1) i szyfrowanie dysku (A04-2) – zależą od wdrożenia.

## Historia uruchomień

| Data | System | Wynik | Uwagi |
|---|---|---|---|
| 2026-11-27 | Windows 11 | 113 passed, 33 xfailed | Pierwsze uruchomienie z testami bezpieczeństwa (146 testów) |
| 2026-11-28 | macOS 27.2.1 | 181 passed | Po naprawie luk z `owasp.md`: znaczniki `known_vuln` usunięte, 35 nowych testów (29 bezpieczeństwa, 6 funkcjonalnych) |
| 2026-11-28 | macOS 27.2.1 | 208 passed | Logowanie SSO (OIDC): 26 testów w `test_sso.py`, test pamięci podręcznej plików statycznych |
| 2026-11-28 | macOS 27.2.1 | 251 passed | Panel administratora: 42 testy w `test_admin.py`, analiza XSS obejmuje `admin.js` |
| 2026-11-28 | Windows 11 | 253 passed (1 z 3 uruchomień: 252 passed, 1 failed) | Hashowanie haseł: 2 nowe testy w `test_databases.py` (sól i parametry Argon2id, przeliczanie słabego hasha przy logowaniu); poprawione kodowanie w `test_admin_key_command_prints_working_key` na Windows. Niestabilny `test_admin_panel_in_browser` – zależy od kolejności testów, występuje też bez zmian |
| 2026-11-28 | Windows 11 | 253 passed (2 z 2 uruchomień), `-m browser` 7 passed (3 z 3) | Naprawiony niestabilny `test_admin_panel_in_browser`. Przyczyna to wyścig w `static/admin.js`, a nie kolejność testów: spóźniona konfiguracja SSO z serwera nadpisywała wpisane pola. Formularz jest zablokowany do czasu wczytania danych; test spowalnia odpowiedź serwera o 0,5 s, więc wyścig jest odtwarzany przy każdym uruchomieniu |
| 2026-12-13 | macOS 27.2.1 | 246 passed (bez przeglądarki) + 7 passed (`-m browser`) | Kroki z GitHub Actions uruchomione lokalnie z `REQUIRE_BROWSER_TESTS=1` i `PLAYWRIGHT_TRACE_DIR`; sprawdzone też: brak przeglądarki → błąd zamiast pominięcia, ślad zapisywany tylko dla nieudanego testu |
| 2026-12-13 | GitHub Actions, Ubuntu 24.04 | Python 3.12.16: 246 + 7 passed; Python 3.15.2: 246 + 7 passed; pip-audit: brak znanych podatności | Pierwszy przebieg CI (commit `56c49b3`, run 49103006798, 1 min 38 s). Testy przeglądarkowe wykonane w Chromium (Chrome Headless Shell 159), żaden nie został pominięty. 1 ostrzeżenie `DeprecationWarning` z `fastapi/telemetry` (moduł `opentelemetry._logs`) – z biblioteki, nie z testów |
| 2026-12-13 | macOS 27.2.1 | 255 passed (w tym 9 przeglądarkowych, `REQUIRE_BROWSER_TESTS=1`) | Powtórzenie hasła przy zakładaniu konta: 2 nowe testy w `test_ui.py`; poprawione liczby w tabeli „Struktura” (`test_databases.py` ma 6 testów) |
| 2026-12-13 | macOS 27.2.1 | 256 passed (w tym 10 przeglądarkowych, `REQUIRE_BROWSER_TESTS=1`) | Powtórzenie hasła przy zakładaniu konta administratora: nowy test `test_admin_setup_requires_password_twice` (różne hasła – brak konta, klucz instalacyjny nadal ważny) |
| 2026-12-13 | macOS 27.2.1 | 259 passed (w tym 13 przeglądarkowych, `REQUIRE_BROWSER_TESTS=1`) | Komunikaty o regułach hasła z serwera: 3 nowe przypadki w `test_ui.py`, przypadek za krótkiego hasła w `test_admin_setup_requires_password_twice`. Na kopii ze starą walidacją przeglądarki 2 z 3 nowych przypadków zawodzą |
| 2026-12-13 | macOS 27.2.1 | 267 passed (w tym 14 przeglądarkowych, `REQUIRE_BROWSER_TESTS=1`) | Złożoność hasła: 7 nowych testów w `test_api.py`, przypadek słabego hasła i podpowiedź z regułami w `test_ui.py`; oczekiwane odpowiedzi `/auth/config` i `/admin/api/status` z polem `password_rules` |
| 2026-12-13 | macOS 27.2.1 | 269 passed (w tym 14 przeglądarkowych, `REQUIRE_BROWSER_TESTS=1`) | Klucz instalacyjny: drugie uruchomienie nie unieważnia klucza działającego serwera; `test_restart_replaces_unused_startup_key` zastąpiony przez `test_restart_keeps_earlier_startup_key_valid`, 2 nowe testy |
| 2026-12-13 | macOS 27.2.1 | 269 passed (w tym 14 przeglądarkowych, `REQUIRE_BROWSER_TESTS=1`, z nagrywaniem) | Nagrania testów przeglądarkowych (`PLAYWRIGHT_VIDEO_DIR`): 16 filmów, ok. 2 MB; klatki sprawdzone przez odtworzenie filmów |
| 2026-12-13 | macOS 27.2.1 | 298 passed (w tym 16 przeglądarkowych, `REQUIRE_BROWSER_TESTS=1`, z nagrywaniem) | Blokowanie kont, hasło tymczasowe, lista wszystkich użytkowników, archiwum wiadomości: nowy `test_archive.py` (10), 18 nowych testów panelu, 1 test interfejsu; testy wylogowania z panelu zastąpione blokadą |
| 2026-12-14 | macOS 27.2.1 | 312 passed (w tym 17 przeglądarkowych, `REQUIRE_BROWSER_TESTS=1`) | Okres archiwizacji ustawiany w panelu: 13 nowych testów w `test_archive.py` (w tym przeglądarkowy), `PUT /admin/api/archive` w teście dostępu do panelu |
| 2026-12-14 | Windows 11 | 313 passed (w tym 17 przeglądarkowych, Edge) | Status aktywności użytkowników w panelu: nowy `test_users_have_activity_status`, test przeglądarkowy blokady sprawdza kolumnę „Status” i licznik aktywnych |
| 2026-12-14 | Windows 11 | 313 passed (w tym 17 przeglądarkowych, Edge) | Administrator w panelu widoczny jako aktywny: `test_users_have_activity_status` rozszerzony o sesję panelu (wylogowanie, wygaśnięcie), test przeglądarkowy sprawdza „panel administratora” |
| 2026-12-14 | Windows 11 | 314 passed (w tym 18 przeglądarkowych, Edge) | Gałąź `test-tryb-ciemny`: tryb jasny / ciemny w oryginalnej kolorystyce; nowy `test_theme_toggle_switches_and_is_remembered` (przełączenie, zmiana kolorów, zapamiętanie po odświeżeniu, przełącznik w czacie) |
| 2026-12-14 | Windows 11 | 314 passed (w tym 18 przeglądarkowych, Edge) | Gałąź `test-tryb-ciemny`: przełącznik motywu jako ikona w nagłówku listy pokoi; test sprawdza brak przycisku przy nicku |
| 2026-12-14 | macOS 27.2.1 | 319 passed (w tym 19 przeglądarkowych, `REQUIRE_BROWSER_TESTS=1`) | Ponowny przegląd bezpieczeństwa (`naprawa.md`): 5 nowych testów – hasło tymczasowe nie dla administratorów, sekrety znikają z panelu po wylogowaniu, `new_password` bez hasła tymczasowego, równoległa archiwizacja, sesja zakończona w trakcie dołączania do czatu; każdy sprawdzony mutacyjnie |
| 2026-12-14 | macOS 27.2.1 | 337 passed (w tym 19 przeglądarkowych, `REQUIRE_BROWSER_TESTS=1`) | Etap 3: nowy `test_container.py` (18), `test_a04_1_server_binds_to_localhost_by_default` dostosowany do `HOST`; `.venv` na wersjach z `requirements.lock` |
| 2026-12-14 | macOS 27.2.1 | 364 passed (w tym 19 przeglądarkowych, `REQUIRE_BROWSER_TESTS=1`) | Przykłady Docker Compose: nowy `test_compose.py` (27); `tests/sso_authelia.py` uruchamiany tylko w potoku (lokalnie brak Dockera) |
| 2026-12-18 | Windows 11 | 392 passed, 1 skipped (w tym 19 przeglądarkowych, Edge); `test_installed_packages_match_lock` pominięty | Blind SSRF przy adresie dostawcy OIDC: 29 nowych testów w `test_admin.py`; zdublowane polecenie `admin-key` (test pilnuje jednego klucza). Test zgodności z `requirements.lock` nie przechodzi lokalnie także bez zmian – pakiety w środowisku różnią się od pliku blokady |
| 2026-12-18 | Windows 11 | 397 passed, 1 skipped (w tym 19 przeglądarkowych, Edge); `test_installed_packages_match_lock` pominięty | Wyścig blokady / hasła tymczasowego z równoległym logowaniem: 5 nowych testów w `test_admin.py` (na starym kodzie wszystkie zawodzą) |
| 2026-12-18 | Windows 11, czyste środowisko z `requirements-dev.lock` | 400 passed, 1 skipped (w tym 19 przeglądarkowych, Edge); pip-audit obu plików blokady: brak podatności | `requirements-dev.lock` z hashami i 2 nowe testy w `test_container.py`; ujednolicone liczby testów i sekcja „Wyniki” |
| 2026-12-18 | Windows 11, czyste środowisko z `requirements-dev.lock` | 400 passed, 1 skipped (w tym 19 przeglądarkowych, Edge); pip-audit obu plików blokady: brak podatności | Aktualizacja zależności zamiast PR-ów Dependabota: FastAPI 0.168.3, Starlette 1.11.0, Uvicorn 0.58.0, SQLAlchemy 2.1.10, Authlib 1.9.12, httpx2/httpcore2 2.18.1, httpx 0.29.0, Playwright 1.66.1, pip-audit 2.10.1 |
