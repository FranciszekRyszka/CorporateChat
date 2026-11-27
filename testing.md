# Testowanie – CorporateChat

Dokument opisuje testy automatyczne projektu: jak je uruchamiać, co sprawdzają i jakie dały wyniki.
Luki bezpieczeństwa, na których opierają się testy bezpieczeństwa, opisuje `owasp.md`.

## Szybki start

```bash
pip install -r requirements-dev.txt   # pytest, httpx, playwright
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

## Struktura

| Plik | Testy | Znaczniki | Zakres |
|---|---|---|---|
| `tests/conftest.py` | – | – | Tymczasowe bazy, fixture `client` (TestClient), helper `as_user()` |
| `tests/test_api.py` | 11 | – | REST API i reguły biznesowe |
| `tests/test_databases.py` | 3 | – | Podział danych na `users.db` i `messages.db` |
| `tests/test_websocket.py` | 6 | – | Czat na żywo przez WebSocket |
| `tests/test_security_owasp.py` | 45 | `security` | Znaleziska z `owasp.md` (A01–A10) |
| `tests/test_security_xss.py` | 81 | `security`, 4 × `browser` | Cross-Site Scripting |
| **Razem** | **146** | | |

Znaczniki są zarejestrowane w `pytest.ini`:

- `security` – testy bezpieczeństwa na podstawie `owasp.md`,
- `browser` – testy w prawdziwej przeglądarce (Playwright).

## Izolacja

- `tests/conftest.py` przed importem aplikacji ustawia `USERS_DATABASE_URL` i `MESSAGES_DATABASE_URL` na pliki
  w nowym katalogu tymczasowym (`corporatechat-tests-*`).
- Fixture `client` przed każdym testem kasuje tabele (`drop_all()`), czyści menedżer połączeń WebSocket
  i uruchamia aplikację przez `TestClient` (lifespan tworzy tabele i pokoje domyślne). Każdy test startuje od czystego stanu.
- Testy przeglądarkowe używają tych samych tymczasowych baz.

## Testy funkcjonalne

**`test_api.py`** – strona główna, pokoje domyślne, rejestracja użytkownika, niepoprawne i zastrzeżone nicki,
tworzenie pokoju i jego walidacja, uprawnienia do usuwania pokoju, pisanie tylko przez członków,
walidacja wiadomości, stronicowanie historii, uprawnienia do usuwania wiadomości.

**`test_databases.py`** – tabele w odpowiednich bazach, zapis wiadomości z `user_id` i `room_id`,
usunięcie pokoju usuwa jego wiadomości z drugiej bazy.

**`test_websocket.py`** – historia po połączeniu i broadcast, zdarzenia z REST widoczne w WebSocket
(nowa i usunięta wiadomość), powiadomienie o usunięciu pokoju, odrzucenie złego pokoju lub nicku
(kody zamknięcia `4404`, `4422`).

## Testy bezpieczeństwa – konwencja `xfail`

Testy bezpieczeństwa opisują, **jak powinna zachowywać się bezpieczna aplikacja**. Jeśli luka z `owasp.md`
nie jest jeszcze naprawiona, test ma znacznik:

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

## `test_security_owasp.py` (45 testów)

Identyfikator znaleziska z `owasp.md` jest w nazwie testu. „Status” to wynik ostatniego uruchomienia.

| Znalezisko | Test | Co sprawdza | Status |
|---|---|---|---|
| A07-1 | `test_a07_1_rest_identity_header_alone_is_not_accepted` | Sam nagłówek `X-Username` nie uwierzytelnia (`401`) | xfailed |
| A07-1 | `test_a07_1_websocket_username_param_alone_is_not_accepted` | Sam `?username=` nie wpuszcza do WebSocketu | xfailed |
| A01-1 | `test_a01_1_system_nick_cannot_delete_default_room` | Nick `system` nie usuwa pokoju `general` | xfailed |
| A01-1 | `test_a01_1_system_nick_cannot_delete_messages_in_default_room` | Nick `system` nie usuwa wiadomości w pokojach domyślnych | xfailed |
| A01-1 | `test_a01_1_system_nick_cannot_register` | Nicku `system` nie da się zarejestrować | passed |
| A01-2 | `test_a01_2_room_data_requires_authorization` (×2) | Historia i członkowie wymagają autoryzacji | xfailed |
| A01-2 | `test_a01_2_non_member_cannot_read_history` | Osoba spoza pokoju nie czyta historii | xfailed |
| A01-3 | `test_a01_3_outsider_cannot_join_private_room` | Obcy nie dołącza do pokoju prywatnego | xfailed |
| A01-4 | `test_a01_4_websocket_same_origin_is_accepted` | WebSocket z własnego originu działa | passed |
| A01-4 | `test_a01_4_websocket_foreign_origin_is_rejected` | WebSocket z obcego originu odrzucony (CSWSH) | xfailed |
| A01-5 | `test_a01_5_message_existence_is_not_revealed` | Ten sam kod dla nieistniejącej i cudzej wiadomości | xfailed |
| A02-1 | `test_a02_1_unknown_host_header_is_rejected` | Obcy nagłówek `Host` odrzucony (DNS rebinding) | xfailed |
| A02-2 | `test_a02_2_security_headers_are_set` (×4) | CSP, `nosniff`, `X-Frame-Options`, `Referrer-Policy` | xfailed |
| A02-3 | `test_a02_3_api_docs_are_disabled` (×3) | `/docs`, `/redoc`, `/openapi.json` wyłączone | xfailed |
| A03-1 | `test_a03_1_dependencies_are_pinned` (×2) | Wersje w `requirements*.txt` przypięte (`==`) | xfailed |
| A03 | `test_a03_frontend_loads_no_third_party_code` | Frontend nie ładuje skryptów z zewnątrz | passed |
| A04-1 | `test_a04_1_frontend_uses_wss_over_https` | Pod HTTPS frontend używa `wss://` | passed |
| A04-1 | `test_a04_1_server_binds_to_localhost_by_default` | Domyślnie serwer słucha tylko na `127.0.0.1` | passed |
| A05 | `test_a05_sql_injection_payloads_are_harmless` (×5) | SQL Injection w ścieżce, parametrach, nicku, nazwie pokoju, treści | passed |
| A05 | `test_a05_no_raw_sql_in_code` | Brak surowego SQL sklejanego z napisów | passed |
| A05-1 | `test_a05_1_bidi_and_invisible_chars_are_rejected` (×3) | Znaki RLO, LRI, ZWSP odrzucane lub usuwane | xfailed |
| A06-1 | `test_a06_1_message_flood_is_throttled` | Zalew wiadomościami kończy się `429` | xfailed |
| A06-1 | `test_a06_1_mass_account_creation_is_throttled` | Masowe zakładanie kont kończy się `429` | xfailed |
| A06-1 | `test_a06_1_oversized_input_is_rejected` | Za długa wiadomość i opis odrzucone (`422`) | passed |
| A06-2 | `test_a06_2_async_handlers_do_not_block_event_loop` | Analiza kodu: brak blokujących zapytań w `async def` | xfailed |
| A06-3 | `test_a06_3_usernames_differing_only_in_case_conflict` | `Prezes` obok `prezes` daje `409` | xfailed |
| A06-4 | `test_a06_4_orphaned_message_does_not_crash_server` | Wiadomość bez pokoju nie powoduje `500` | xfailed |
| A08-1 | `test_a08_1_deleted_message_is_kept_for_audit` | Usunięta wiadomość zostaje w bazie do audytu | xfailed |
| A09-1 | `test_a09_1_security_events_are_logged` | Odmowa dostępu i usunięcie pokoju są logowane | xfailed |
| A10-1 | `test_a10_1_concurrent_registration_does_not_crash` | Wyścig przy rejestracji nie daje `500` | xfailed |
| A10-2 | `test_a10_2_unexpected_ws_error_leaves_no_ghost_connection` | Awaria w WebSocket nie zostawia „ducha” online | xfailed |
| A10-3 | `test_a10_3_broad_exceptions_are_logged` | Analiza kodu: `except Exception` loguje błąd | xfailed |

Bez testów automatycznych: A04-2 (szyfrowanie baz) i sam TLS z A04-1 – zależą od konfiguracji wdrożenia
(dysk, reverse proxy), a nie od kodu aplikacji.

Techniki użyte do testów trudnych do wywołania:

- **A10-1 (wyścig):** `monkeypatch` podmienia `services._find_user`, żeby pierwszy `SELECT` „nie widział”
  istniejącego rekordu – deterministyczna symulacja równoległego żądania.
- **A10-2 (awaria w WebSocket):** `monkeypatch` podmienia `services.post_message` na funkcję rzucającą `ValueError`.
- **A06-4 (osierocona wiadomość):** wiadomość wstawiana bezpośrednio do `messages.db` z nieistniejącym `room_id`.
- **A06-2, A10-3:** analiza drzewa składni (`ast`) pliku `main.py`.
- Fixture `raw_client` (`TestClient(raise_server_exceptions=False)`) zwraca `500` tak jak prawdziwy serwer, zamiast rzucać wyjątek w teście.

## `test_security_xss.py` (81 testów)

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
| `test_xss_in_username_is_rejected` (×11) | Payload w nicku odrzucony (`422`) |
| `test_xss_in_websocket_username_is_rejected` (×11) | Payload w `?username=` – zamknięcie kodem `4422` |
| `test_xss_in_room_name_is_rejected` (×11) | Payload w nazwie pokoju odrzucony (`422`) |
| `test_xss_in_room_description_is_served_as_json` | Opis pokoju zwracany jako JSON |
| `test_xss_reflected_in_errors_only_as_json` (×5) | Payload odbity w błędach (ścieżka, `limit`, `before_id`) tylko w JSON |
| `test_xss_index_does_not_reflect_query_string` | Strona główna nie odbija parametrów URL |

### Warstwa 2 – statyczna analiza frontendu (`static/index.html`)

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
   Bez żadnej przeglądarki testy są pomijane (`skipped`, widać je z `-rs`).
3. Fixture `open_page` otwiera osobny kontekst przeglądarki dla każdej osoby (ofiara, atakujący) i zbiera okna dialogowe.

**Wymagania i podgląd:**

- Na macOS, gdzie zwykle nie ma Edge ani Chrome: `python -m playwright install chromium`.
- Podgląd w oknie z krokowaniem (Playwright Inspector, przycisk „Resume”):
  - Windows (PowerShell): `$env:PWDEBUG=1; python -m pytest -m browser -k description -v`, wyłączenie: `Remove-Item Env:PWDEBUG`
  - macOS / Linux: `PWDEBUG=1 python -m pytest -m browser -k description -v`

## Weryfikacja samych testów

Żeby mieć pewność, że testy wykrywają luki, a nie tylko „przechodzą”:

1. **Przyczyny `xfail`:** `python -m pytest tests/test_security_owasp.py --runxfail` – wszystkie 33 testy zawodzą
   na asercji wykrywającej lukę (np. `assert 204 in (403, 422)` dla A01-1, `assert 'ola' not in {'ola'}` dla A10-2),
   a nie na błędzie w samym teście.
2. **Testy mutacyjne XSS** (w kopii projektu w katalogu tymczasowym, bez zmian w repozytorium):

   | Celowo wprowadzona podatność | Wynik testów XSS |
   |---|---|
   | Treść wiadomości wstawiana przez `insertAdjacentHTML` zamiast `createTextNode` | 5 failed: analiza statyczna (2) + przeglądarka (historia, WebSocket, „Załaduj starsze”); w przeglądarce wykonało się 5 payloadów (`window.__xss == 5`) |
   | Opis pokoju wstawiany przez `innerHTML` zamiast `textContent` | 3 failed: analiza statyczna (2) + przeglądarka (opis pokoju); wykonały się 3 payloady |

## Wyniki

**Ostatnie uruchomienie: 2026-11-27, Windows 11.**
Środowisko: Python 3.12.4, pytest 9.1.1, httpx 0.28.1, Playwright 1.65.2, Microsoft Edge 158.0.4370.45
(Chromium z Playwrighta niezainstalowany), FastAPI 0.162.0, Starlette 1.9.0, SQLAlchemy 2.1.6.
Kod aplikacji z commitu `bd015c9` (bez zmian od raportu `owasp.md`).

| Grupa | Polecenie | Wynik | Czas |
|---|---|---|---|
| Przeglądarkowe | `python -m pytest -m browser` | 4 passed | 7,8 s |
| Bezpieczeństwa bez przeglądarki | `python -m pytest -m "security and not browser"` | 89 passed, 33 xfailed | 11,0 s |
| Funkcjonalne | `python -m pytest -m "not security"` | 20 passed | 2,1 s |
| **Całość** | `python -m pytest` | **113 passed, 33 xfailed, 0 failed** | 20,3 s |

**Wnioski:**

- Funkcje aplikacji (REST, WebSocket, dwie bazy) działają poprawnie – 20/20.
- **XSS: brak podatności.** Wszystkie 81 testów XSS przechodzą, w tym 4 w prawdziwej przeglądarce:
  frontend wstawia dane wyłącznie przez `textContent` / `createTextNode`, a API zwraca tylko JSON.
- **SQL Injection: brak podatności** (zapytania parametryzowane przez SQLAlchemy).
- **33 luki z `owasp.md` nadal otwarte** (xfailed), m.in.: brak uwierzytelniania (A07-1), usunięcie pokoju
  domyślnego nickiem `system` (A01-1), odczyt pokoi bez autoryzacji (A01-2), Cross-Site WebSocket Hijacking (A01-4),
  DNS rebinding (A02-1), brak nagłówków bezpieczeństwa (A02-2), brak rate limitingu (A06-1), wyścig zwracający `500` (A10-1).
- Ostrzeżenie `StarletteDeprecationWarning` (httpx w `TestClient`) pochodzi z biblioteki, nie z testów, i nie wpływa na wyniki.

## Historia uruchomień

| Data | System | Wynik | Uwagi |
|---|---|---|---|
| 2026-11-27 | Windows 11 | 113 passed, 33 xfailed | Pierwsze uruchomienie z testami bezpieczeństwa (146 testów) |
