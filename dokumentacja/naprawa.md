# Naprawa – CorporateChat

Dokument opisuje, **jakimi mechanizmami** zamknięto luki z raportu `owasp.md` i jak w naprawie wykorzystano testy
z `testing.md`. Stan kodu: commit `43a82e5` (2026-11-28). Numery znalezisk (np. A07-1) odnoszą się do `owasp.md`;
te same identyfikatory są w komentarzach w kodzie i w nazwach testów.

## Podsumowanie

| | Przed naprawą (commit `772c89b`) | Po naprawie (commit `43a82e5`) |
|---|---|---|
| Znaleziska OWASP Top 10:2025 | 22 otwarte (2 krytyczne, 6 wysokich) | 19 naprawionych, 3 częściowo (zależne od wdrożenia); od etapu 3 – 20 naprawionych, 2 częściowo (A03-1 dokończone) |
| Testy bezpieczeństwa | 33 `xfailed` (otwarte luki) | 0 `xfailed` – wszystkie przechodzą |
| Cały zestaw testów | 113 passed, 33 xfailed | 253 passed |
| Znane podatności w zależnościach (`pip-audit`) | nie sprawdzano | brak (sprawdzone 2026-11-29) |

Najważniejsza zmiana: **tożsamość użytkownika pochodzi wyłącznie z uwierzytelnionej sesji**. Wcześniej wystarczyło
wpisać dowolny nick w nagłówek `X-Username` – z tego jednego błędu wynikała większość pozostałych luk.

## Metoda: testy jako specyfikacja naprawy

1. **Raport (`owasp.md`)** – 22 znaleziska z miejscem w kodzie, PoC, CWE i planem naprawy w kolejności priorytetów.
2. **Testy przed naprawą (`testing.md`)** – każde znalezisko dostało test opisujący zachowanie *bezpiecznej* aplikacji.
   Otwarte luki oznaczono `known_vuln(...)` (`pytest.mark.xfail(strict=True)`), więc test kończył się jako `xfailed`.
3. **Naprawa według planu** – kolejność z `owasp.md`: najpierw uwierzytelnianie (usuwa źródło A01-1, A01-5, A08-1),
   potem autoryzacja, ochrona przeglądarki, odporność, logi i higiena.
4. **Sygnał, że luka jest zamknięta** – test zaczyna przechodzić, a `xfail(strict=True)` zgłasza to jako `XPASS`
   (błąd). Dopiero wtedy znacznik `known_vuln` był usuwany. Dzięki temu żadna luka nie mogła zostać „zamknięta”
   bez działającego testu, a powrót luki (regresja) od razu psuje zestaw.
5. **Weryfikacja samych testów** – testy mutacyjne (celowe wprowadzenie podatności w kopii kodu i sprawdzenie,
   że test ją wykrywa) oraz sprawdzenie powodu każdego `xfail` przez `--runxfail` (opis w `testing.md`).

## Mechanizmy według warstw obrony

### 1. Uwierzytelnianie i sesje (A07-1)

| Mechanizm | Jak działa | Gdzie |
|---|---|---|
| Hasła Argon2id | Hash z losową solą, jawny profil RFC 9106 „low memory” (64 MiB, t=3, p=4). Hash ze starszymi parametrami jest przeliczany przy najbliższym logowaniu. Hasło 12–128 znaków, w tym co najmniej 2 wielkie litery, 2 małe litery, 2 cyfry i 2 znaki specjalne, inne niż nick (`services.validate_password`) | `security.py` (`hash_password`, `verify_password`, `password_needs_rehash`), `services.py` (`validate_password`, `authenticate`) |
| Brak enumeracji kont | Ten sam komunikat dla złego nicku i złego hasła; dla nieistniejącego konta liczony jest hash „na niby”, więc czas odpowiedzi jest podobny | `security.py` (`_DUMMY_HASH`), `services.py` (`authenticate`) |
| Sesja w ciasteczku | Losowy token (`secrets.token_urlsafe(32)`), ciasteczko `HttpOnly` (niedostępne dla JS – XSS nie wykradnie sesji), `SameSite=Strict`, `Secure` przez HTTPS; nowy token przy każdym logowaniu (brak session fixation); wygasanie po 12 h | `main.py` (`set_session_cookie`), `services.py` (`create_session`) |
| Skrót tokenu w bazie | W bazie tylko SHA-256 tokenu sesji i kluczy jednorazowych – wyciek bazy nie daje gotowych sesji | `security.py` (`hash_token`), `models.py` |
| Tożsamość tylko z sesji | Zależność `current_user` czyta wyłącznie ciasteczko; `X-Username` i `?username=` są ignorowane. WebSocket uwierzytelnia ciasteczko, a sesja jest sprawdzana przy każdej wiadomości (wygasła sesja przestaje działać od razu) | `main.py` (`current_user`, `_post_message_in_session`) |
| Wylogowanie | Usuwa sesję z bazy i zamyka WebSockety tej sesji (kod `4401`) | `main.py` (`/auth/logout`, `ConnectionManager.close_session`) |
| SSO – OpenID Connect | Keycloak, Authentik i inni dostawcy OIDC: Authorization Code + PKCE S256, weryfikacja `id_token` (podpis kluczem z JWKS, `iss`, `aud`, `exp`, `nonce`). Konto rozpoznawane po parze (`iss`, `sub`); zbieżny nick nie przejmuje konta lokalnego (przyrostek `-2`); konto SSO nie ma hasła | `oidc.py`, `services.py` (`login_with_identity`), `main.py` (`/auth/sso/*`) |
| Limity prób logowania | Patrz warstwa 5 | `main.py` |
| Blokada konta | Administrator blokuje konto w panelu: koniec wszystkich sesji (czat i panel), zamknięte połączenia WebSocket, brak logowania hasłem i SSO; komunikat o blokadzie dopiero po poprawnym haśle (bez enumeracji); sesja zablokowanego konta jest odrzucana także gdyby przetrwała (obrona w głąb) | `services.py` (`block_user`, `authenticate`, `get_session_user`), `models.py` (`UserBlock`) |
| Hasło tymczasowe | Administrator nadaje losowe hasło spełniające reguły (bez mylących znaków), ważne 72 h, pokazywane raz i niezapisywane w logach; wszystkie sesje kończą się; przy logowaniu trzeba ustawić własne hasło (`new_password`, te same reguły, inne niż tymczasowe); niedostępne dla kont SSO i własnego konta | `services.py` (`issue_temporary_password`, `authenticate`), `models.py` (`TemporaryPassword`) |

### 2. Autoryzacja (A01-1, A01-2, A01-3, A01-5)

| Mechanizm | Jak działa | Gdzie |
|---|---|---|
| Jedno miejsce walidacji nicku | `normalize_username` blokuje zastrzeżone nicki (`system`) bez względu na wielkość liter – dla wszystkich ścieżek, a nie tylko przy rejestracji (A01-1) | `services.py` |
| Konto techniczne bez hasła | `system` ma `password_hash = NULL` – nie da się na nie zalogować | `services.py` (`seed`) |
| Pokoje chronione | Flaga `is_protected` dla pokoi domyślnych, sprawdzana w `delete_room` nawet dla sesji konta `system` | `models.py`, `services.py` |
| Wymóg członkostwa | `_require_member` przed odczytem historii, listy członków i wejściem przez WebSocket (A01-2) | `services.py` |
| Pokoje prywatne | `private: true` – niewidoczne dla obcych, samodzielne dołączenie odrzucane (`403`, WebSocket `4403`), członków dodaje tylko właściciel (A01-3) | `services.py` (`join_room`, `add_member`, `list_rooms`) |
| Najpierw uprawnienia, potem istnienie | Osoba spoza pokoju dostaje `404` tak samo jak dla nieistniejącej wiadomości – brak enumeracji (A01-5) | `services.py` (`delete_message`) |
| Właściciel z bazy, nie z żądania | Usuwanie pokoju i dodawanie członków sprawdza `owner_id` z bazy wobec `user_id` z sesji | `services.py` (`_require_owner`) |

### 3. Ochrona przeglądarki (A01-4, A02-1, A02-2, A02-3)

| Mechanizm | Jak działa | Gdzie |
|---|---|---|
| Kontrola `Origin` (CSWSH) | WebSocket z obcym `Origin` odrzucany przed `accept()` (HTTP 403, wpis w audycie) | `main.py` (`is_same_origin`, `websocket_endpoint`) |
| Kontrola `Origin` (CSRF) | Ta sama kontrola dla `POST`/`PUT`/`DELETE`; dodatkowo ciasteczko `SameSite=Strict` | `main.py` (`security_middleware`) |
| `TrustedHostMiddleware` | Obcy nagłówek `Host` → `400` (ochrona przed DNS rebinding); lista w `ALLOWED_HOSTS` | `main.py` |
| Ścisłe CSP | `default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'` – bez `unsafe-inline`, dlatego JS i CSS przeniesiono z `index.html` do `static/app.js` i `static/style.css` | `main.py` (`CONTENT_SECURITY_POLICY`), `static/` |
| Pozostałe nagłówki | `X-Frame-Options: DENY` (clickjacking), `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, COOP/CORP, HSTS przez HTTPS, `Cache-Control: no-store` dla API i stron, `no-cache` dla plików statycznych | `main.py` (`SECURITY_HEADERS`, `security_middleware`) |
| Dokumentacja API wyłączona | `/docs`, `/redoc`, `/openapi.json` tylko z `ENABLE_API_DOCS=1` | `main.py` |
| Wyświetlanie danych jako tekst (XSS) | Frontend wstawia dane wyłącznie przez `textContent` / `createTextNode` / `replaceChildren` – utrzymane i sprawdzane testami (nie było luki, jest regresja testowana) | `static/app.js`, `static/admin.js` |

### 4. Walidacja danych wejściowych (A05-1, A06-1)

| Mechanizm | Jak działa | Gdzie |
|---|---|---|
| Czyszczenie tekstu Unicode | Normalizacja NFC; usuwane znaki sterujące i formatujące (`Cc`, `Cf`, `Co`, `Cs` – m.in. RLO, LRI, ZWSP, BOM, NUL); zostają ZWJ (emoji złożone) i nowa linia | `services.py` (`clean_text`) |
| Białe listy formatów | Nick: `[A-Za-z0-9._-]{1,32}`, nazwa pokoju: `[a-z0-9_-]{1,32}` | `services.py` |
| Limity długości | Wiadomość 2000, opis 200, hasło 128 znaków; twarde limity w schematach (4096) i `extra="forbid"` – nieznane pola odrzucane | `services.py`, `schemas.py` |
| Zapytania parametryzowane | Wyłącznie SQLAlchemy z parametrami – brak SQL Injection (nie było luki, jest regresja testowana) | wszystkie moduły |

### 5. Odporność na nadużycia (A06-1, A06-2)

| Mechanizm | Jak działa | Gdzie |
|---|---|---|
| Rate limiting | Przesuwne okno czasowe, odpowiedź `429`: wiadomości (20 / 10 s na użytkownika, REST i WebSocket razem), rejestracja (10 / h na IP), logowanie (20 / 5 min na IP), nowe pokoje (10 / h), logowanie do panelu i użycie klucza instalacyjnego | `security.py` (`RateLimiter`), `main.py` |
| Limit ciała żądania | 64 KiB, `413` – także dla żądań bez `Content-Length` (ciało liczone w trakcie odbioru) | `main.py` (`BodySizeLimitMiddleware`) |
| Limit ramki WebSocket | 64 KiB (`ws_max_size`) | `main.py` |
| Baza poza pętlą zdarzeń | W `async def` żadnych synchronicznych zapytań – wykonuje je `run_in_threadpool`; jedno wolne zapytanie nie blokuje wszystkich klientów | `main.py` |
| Unikalność nicków bez względu na wielkość liter | Unikalny indeks na `lower(username)` – `Prezes` obok `prezes` → `409` (A06-3) | `models.py`, `services.py` |

### 6. Integralność danych i spójność (A06-4, A08-1, A10-1)

| Mechanizm | Jak działa | Gdzie |
|---|---|---|
| Usuwanie logiczne | `deleted_at`, `deleted_by`: wiadomość znika z czatu, ale zostaje w bazie do audytu | `services.py`, `models.py` |
| Archiwum (`archive.db`) | Wiadomości starsze niż 30 dni (okres 1–3650 dni ustawia administrator w panelu – zmiana w dzienniku audytu; domyślnie `ARCHIVE_AFTER_DAYS`) przenoszone przy starcie i co godzinę – w czacie dalej widoczne tylko do odczytu; usunięcie pokoju (prywatnego i publicznego) od razu przenosi jego wiadomości do archiwum, niewidoczne dla użytkowników. Kopia nicku i nazwy pokoju do audytu, oryginalne id | `services.py` (`archive_messages`, `_move_to_archive`, `get_history`), `models.py` (`ArchivedMessage`) |
| Spójność baz | Przenoszenie do archiwum: najpierw zapis w `archive.db`, potem usunięcie z `messages.db` – po awarii wiadomość jest w obu miejscach, historia pokazuje ją raz, a kolejna archiwizacja dokańcza; wiadomości bez pokoju trafiają do archiwum; osierocona wiadomość daje `404` zamiast `500`; `AUTOINCREMENT` – nowy pokój nie dostaje id usuniętego | `services.py` |
| Obsługa wyścigów | `IntegrityError` z równoległego żądania → `rollback()` i `409` zamiast `500`; atomowe zużycie klucza instalacyjnego | `services.py` (`_commit_or_conflict`, `create_admin_account`) |
| Kontrola schematu bazy | Stara baza bez nowych kolumn – czytelny komunikat przy starcie zamiast błędów SQL (sprawdzane przed `create_all`, więc stara baza nie jest zmieniana) | `database.py` (`_check_schema`) |

### 7. Logowanie i obsługa błędów (A09-1, A10-2, A10-3)

| Mechanizm | Jak działa | Gdzie |
|---|---|---|
| Dziennik audytu | Logger `corporatechat.audit`, jedna linia JSON na zdarzenie (zdarzenie, użytkownik, IP, obiekt): rejestracja, logowanie i nieudane logowanie, wylogowanie, pokoje, członkowie, usunięcie wiadomości, odmowy `401`/`403`, limity `429`, odrzucone WebSockety i żądania CSRF, akcje administratora. Odmowy na poziomie `WARNING` (do alertów w SIEM). Bez treści wiadomości, haseł i kluczy | `security.py` (`audit`), `main.py` |
| Brak „duchów” online | `manager.disconnect()` w bloku `finally`; nieoczekiwany wyjątek logowany i zamknięcie kodem `1011`; menedżer połączeń chroniony blokadą (czytany też z puli wątków) | `main.py` (`websocket_endpoint`, `ConnectionManager`) |
| Żadnego cichego połykania błędów | Każde szerokie `except` loguje błąd; nieobsłużony błąd HTTP zwraca JSON `500` bez szczegółów (ślad stosu tylko w logu serwera) | `main.py` |

### 8. Kryptografia i sekrety (A04-1, A04-2)

| Mechanizm | Jak działa | Gdzie |
|---|---|---|
| TLS | `SSL_CERTFILE` / `SSL_KEYFILE` dla Uvicorna; przez HTTPS: HSTS, ciasteczko `Secure`, `wss://`; domyślnie serwer słucha tylko na `127.0.0.1` | `main.py`, README |
| Klucz aplikacji | `SECRET_KEY` albo plik `.secret_key` tworzony przy pierwszym starcie (uprawnienia 0600, w `.gitignore`, minimum 32 znaki) | `security.py` (`load_secret_key`) |
| Szyfrowanie sekretów w bazie | Sekret klienta OIDC zaszyfrowany (Fernet: AES-128-CBC + HMAC-SHA256, klucz pochodny od klucza aplikacji), nigdy nie wraca do przeglądarki | `security.py` (`SecretBox`), `services.py` |
| Pliki baz | Ścieżki obok kodu (nie w katalogu roboczym), uprawnienia 0600 na systemach POSIX | `database.py` |

### 9. Łańcuch dostaw (A03-1)

| Mechanizm | Jak działa | Gdzie |
|---|---|---|
| Przypięte wersje | Wszystkie bezpośrednie zależności z `==` (test `test_a03_1_dependencies_are_pinned`) | `requirements*.txt` |
| Skaner znanych podatności | `pip-audit -r requirements.txt -r requirements-dev.txt` – wynik 2026-11-29: brak znanych podatności | `requirements-dev.txt` |
| Pliki blokady z hashami (etap 3, 2026-12-18) | `requirements.lock` (obraz, CI) i `requirements-dev.lock` (narzędzia testowe w CI) – pełne drzewa z SHA-256, instalacja tylko z `--require-hashes`; pip-audit obu plików w potoku | `requirements*.lock`, `.github/workflows/` |
| Brak kodu z CDN | Frontend nie ładuje skryptów ani stylów z zewnątrz (test `test_a03_frontend_loads_no_third_party_code`) | `static/` |

## Mapa: znalezisko → mechanizm → test

| Znalezisko | Status | Główny mechanizm | Przykładowy test (`tests/`) |
|---|---|---|---|
| A07-1 Brak uwierzytelniania | Naprawione | Hasła Argon2id, sesja `HttpOnly`, SSO OIDC | `test_security_owasp.py::test_a07_1_rest_identity_header_alone_is_not_accepted` |
| A01-1 Nick `system` | Naprawione | `normalize_username`, `is_protected` | `test_a01_1_system_nick_cannot_delete_default_room` |
| A01-2 Odczyt bez autoryzacji | Naprawione | `_require_member` | `test_a01_2_non_member_cannot_read_history` |
| A01-3 Pozorne członkostwo | Naprawione | Pokoje prywatne | `test_a01_3_outsider_cannot_join_private_room` |
| A01-4 CSWSH | Naprawione | Kontrola `Origin` | `test_a01_4_websocket_foreign_origin_is_rejected` |
| A01-5 IDOR i enumeracja | Naprawione | Najpierw uprawnienia, `404` | `test_a01_5_message_existence_is_not_revealed` |
| A02-1 DNS rebinding | Naprawione | `TrustedHostMiddleware` | `test_a02_1_unknown_host_header_is_rejected` |
| A02-2 Nagłówki | Naprawione | CSP i nagłówki w `security_middleware` | `test_a02_2_security_headers_are_set` |
| A02-3 Dokumentacja API | Naprawione | `ENABLE_API_DOCS` | `test_a02_3_api_docs_are_disabled` |
| A03-1 Zależności | Naprawione | Przypięte wersje, `requirements.lock` i `requirements-dev.lock` z hashami (`--require-hashes` w obrazie i CI), Dependabot, `pip-audit` | `test_a03_1_dependencies_are_pinned`, `test_lock_matches_requirements`, `test_every_locked_package_has_hashes`, `test_dev_lock_matches_requirements`, `test_ci_installs_dev_tools_only_with_hashes` |
| A04-1 Otwarty tekst | Częściowo | TLS w Uvicornie, HSTS, `Secure` | `test_a04_1_frontend_uses_wss_over_https` |
| A04-2 Dane w spoczynku | Częściowo | Uprawnienia 0600, skróty zamiast sekretów | – (zależy od wdrożenia) |
| A05-1 Znaki Unicode | Naprawione | `clean_text` | `test_a05_1_bidi_and_invisible_chars_are_rejected` |
| A06-1 Brak limitów | Naprawione | `RateLimiter`, limity rozmiaru | `test_a06_1_message_flood_is_throttled` |
| A06-2 Blokowanie pętli | Naprawione | `run_in_threadpool` | `test_a06_2_async_handlers_do_not_block_event_loop` |
| A06-3 Wielkość liter w nickach | Naprawione | Indeks na `lower(username)` | `test_a06_3_usernames_differing_only_in_case_conflict` |
| A06-4 Dwie bazy | Naprawione | Kolejność zapisów, `hide_orphaned_messages` | `test_a06_4_orphaned_message_does_not_crash_server` |
| A08-1 Trwałe usuwanie | Naprawione | Usuwanie logiczne, archiwum `archive.db` | `test_a08_1_deleted_message_is_kept_for_audit`, `tests/test_archive.py` |
| A09-1 Brak logów | Naprawione | Dziennik audytu JSON | `test_a09_1_security_events_are_logged` |
| A10-1 Wyścig | Naprawione | `_commit_or_conflict` | `test_a10_1_concurrent_registration_does_not_crash` |
| A10-2 „Duch” online | Naprawione | `disconnect()` w `finally` | `test_a10_2_unexpected_ws_error_leaves_no_ghost_connection` |
| A10-3 Ciche błędy | Naprawione | Logowanie w każdym `except` | `test_a10_3_broad_exceptions_are_logged` |

XSS (opisany w `owasp.md` jako wynik negatywny) pilnuje 82 testów w `test_security_xss.py`, w tym w prawdziwej przeglądarce.

## Luki znalezione w trakcie naprawy

Naprawa i testy wykryły problemy, których nie było w pierwotnym raporcie:

| Problem | Jak wykryty | Naprawa |
|---|---|---|
| Authlib domyślnie nie sprawdza `aud` w `id_token` – przechodził token wydany dla innej aplikacji (CWE-287) | Test `test_sso_invalid_token_is_rejected[wrong-audience]` | Jawne reguły `iss`/`aud`/`sub` w `oidc.id_token_rules` (OIDC Core 3.1.3.7) |
| Test połączenia z dostawcą w panelu wysyła żądanie z serwera pod adres od administratora (SSRF, CWE-918) | Przegląd nowej funkcji | Tylko `https://` (lub localhost), tylko GET pod `.well-known`, bez przekierowań, limit czasu, bez zwracania surowej odpowiedzi |
| Wyścig blokady konta (i hasła tymczasowego) z równoległym logowaniem: sesja zapisana po odczycie listy sesji do usunięcia przetrwała, jej WebSocket dalej odbierał wiadomości, a `/auth/login` i `/auth/sso/callback` wydawały sesję zablokowanemu kontu (CWE-362) | Zgłoszenie użytkownika (2026-12-18) | Blokada i hasło tymczasowe zamykają wszystkie WebSockety konta (`close_user` według id, nie listy sesji); `create_session` sprawdza blokadę i skrót hasła ponownie po zapisie sesji, w tej samej transakcji zapisu |
| Blind SSRF: `https://` z dowolną nazwą rozwiązywaną na adres wewnętrzny (sieci prywatne, localhost, `169.254.169.254`), także w logowaniu przez Authlib (CWE-918) | Zgłoszenie użytkownika (2026-12-18) | `GuardedTransport` w `oidc.py`: DNS przy połączeniu, tylko adresy publiczne lub `OIDC_ALLOWED_NETWORKS`, połączenie do sprawdzonego IP, bez proxy; IP/localhost odrzucane przy zapisie |
| Limit ciała żądań bez `Content-Length` dawał `400` zamiast `413` | Samokontrola podczas naprawy | `BodySizeLimitMiddleware` liczy ciało w trakcie odbioru |
| Sprawdzanie schematu po `create_all` zmieniało starą bazę | Samokontrola | Kontrola schematu przed `create_all` |
| Menedżer połączeń czytany z puli wątków bez blokady | Samokontrola | `threading.Lock` w `ConnectionManager` |
| Wizyty niezalogowanych zaśmiecały dziennik audytu | Samokontrola | `401` logowane tylko przy nieważnej lub wygasłej sesji |
| Brak przeliczania hashy haseł ze starszymi parametrami | Przegląd hashowania (2026-11-28) | `password_needs_rehash` w `authenticate` |
| Wyścig w panelu administratora: spóźniona konfiguracja SSO nadpisywała wpisane pola | Niestabilny `test_admin_panel_in_browser` | Formularz zablokowany do czasu wczytania danych (`setSsoFormDisabled`) |

## Nowe funkcje zabezpieczone od początku

Panel administratora (`/admin`) to nowa powierzchnia ataku, więc dostał zabezpieczenia od razu:
konto administratora tylko z jednorazowym kluczem instalacyjnym (konsola serwera, ważny 24 h, w bazie skrót, poza logami),
osobna sesja z ponownym podaniem hasła (ciasteczko tylko dla `/admin`, 15 min bezczynności, maks. 4 h),
kontrola roli przy każdym żądaniu, ten sam komunikat dla złego hasła i braku roli, limity prób,
opcjonalna lista sieci `ADMIN_ALLOWED_NETWORKS` (spoza niej `404`), kontrola `Origin`, ścisłe CSP i audyt każdej akcji.

## Weryfikacja naprawy

| Sprawdzenie | Wynik |
|---|---|
| Cały zestaw (`python -m pytest`, Windows 11, 2026-11-28) | 253 passed – 2 z 2 uruchomień |
| Testy przeglądarkowe (`-m browser`) | 7 passed – 3 z 3 uruchomień |
| Testy bezpieczeństwa | `test_security_owasp.py` 75, `test_security_xss.py` 82, `test_sso.py` 26, `test_admin.py` 42 – wszystkie przechodzą, brak `xfail` |
| Testy mutacyjne XSS | Treść wiadomości lub opis pokoju wstawiane jako HTML – wykryte w analizie statycznej i w przeglądarce |
| Testy mutacyjne panelu | Usunięcie sprawdzania klucza, roli administratora, wymogu sesji panelu, wstawianie nicku jako HTML – każde wykryte |
| `pip-audit` (2026-11-29) | Brak znanych podatności |

## Ponowny przegląd bezpieczeństwa (2026-12-14)

Po dodaniu blokowania kont, haseł tymczasowych, archiwum i ustawień archiwizacji w panelu kod przeskanowano ponownie.

**Narzędzia automatyczne** – bez znalezisk wymagających poprawek:

| Narzędzie | Zakres | Wynik |
|---|---|---|
| `pip-audit` | `requirements.txt`, `requirements-dev.txt` | Brak znanych podatności |
| Bandit 1.9 | kod aplikacji (bez testów) | 2 × B105 (Low) – fałszywe alarmy: `"none"` to metoda uwierzytelnienia klienta OIDC, `True` to flaga w odpowiedzi JSON, nie hasła |
| Semgrep (`p/python`, `p/owasp-top-ten`, `p/javascript`, `p/xss`, `p/github-actions`, `p/secrets`) | 26 plików: Python, JS, HTML, workflow | 0 znalezisk |

**Przegląd ręczny** – skanery nie widzą błędów w logice uprawnień i współbieżności. Znalezione i naprawione:

| # | Problem | Skutek | Naprawa | Test |
|---|---|---|---|---|
| 1 | Administrator mógł nadać hasło tymczasowe **innemu administratorowi** (A01, A07) | Znając to hasło, mógł zalogować się jako inny administrator i działać pod jego nazwiskiem – dziennik audytu przypisałby mu cudze zmiany | Hasło tymczasowe tylko dla kont bez roli administratora (`409`); administrator bez dostępu dostaje nowe konto z klucza `python main.py admin-key` | `test_temporary_password_not_for_other_admins` |
| 2 | **Jednorazowe sekrety zostawały w stronie panelu** po wylogowaniu lub wygaśnięciu sesji (A02, A07) | Hasło tymczasowe i klucz dla nowego administratora były w DOM ukrytego panelu i pojawiały się z powrotem po zalogowaniu kolejnej osoby w tej samej przeglądarce | `clearOneTimeSecrets()` przy każdym przejściu do ekranu logowania | `test_one_time_secrets_disappear_after_panel_logout` (przeglądarka) |
| 3 | Pole `new_password` przy logowaniu bez hasła tymczasowego było **po cichu ignorowane** (A09) | Logowanie się udawało, a dziennik audytu zapisywał `password_changed: true` – fałszywy wpis o zmianie hasła | Takie żądanie dostaje `422` (dopiero po poprawnym haśle – bez enumeracji kont) | `test_password_cannot_be_changed_at_login_without_temporary_password` |
| 4 | **Wyścig przy archiwizacji** – start serwera, zadanie co godzinę, zmiana okresu w panelu i usunięcie pokoju mogły przenosić te same wiadomości równocześnie (A06) | Drugi wątek dostawał `IntegrityError` (duplikat klucza w archiwum): błąd `500` w panelu albo przerwana archiwizacja w tle | Blokada `_archive_lock` wokół przenoszenia (aplikacja działa jako jeden proces – `kubernetes.md`) | `test_concurrent_archiving_does_not_fail` (4 wątki, 300 wiadomości) |
| 5 | **Okno wyścigu przy dołączaniu do czatu** – sesja zakończona (wylogowanie, blokada, hasło tymczasowe) między sprawdzeniem sesji a rejestracją połączenia WebSocket (A07) | `close_session` nie widział jeszcze połączenia, więc zablokowana osoba nadal dostawała wiadomości z pokoju (do pierwszej własnej wiadomości) | Ponowne sprawdzenie sesji tuż po rejestracji połączenia; nieważna → zamknięcie `4401` | `test_ws_session_ended_while_joining_is_closed` |

Każdy z nowych testów sprawdzono mutacyjnie: po wyłączeniu poprawki test oblewa (wyścig archiwizacji – w 3 z 3 prób),
po przywróceniu przechodzi. Cały zestaw: 319 passed (19 przeglądarkowych), macOS.

**Ryzyko zaakceptowane (z założenia funkcji):** administrator, który nada hasło tymczasowe zwykłemu użytkownikowi, zna je
i mógłby zalogować się jako ta osoba. Ogranicza to dziennik audytu (`admin_temporary_password` z nazwą administratora),
unieważnienie wszystkich sesji użytkownika i to, że jego dotychczasowe hasło przestaje działać – zauważy to przy
najbliższym logowaniu.

## Co zostaje po stronie wdrożenia

Dwa znaleziska są naprawione „częściowo” – kod robi swoją część, resztę trzeba skonfigurować na serwerze
(trzecie, A03-1, było częściowe po pierwszej naprawie i zostało dokończone w etapie 3):

- **A04-1 TLS:** reverse proxy (nginx, Caddy, Traefik) z certyfikatem albo `SSL_CERTFILE`/`SSL_KEYFILE`; `ALLOWED_HOSTS`
  z nazwą serwera; `COOKIE_SECURE=1`.
- **A04-2 Dane w spoczynku:** szyfrowanie wolumenu (BitLocker / LUKS / FileVault), kopie zapasowe baz z kontrolą dostępu.
- **A03-1 Łańcuch dostaw (naprawione):** zrobione w etapie 3 – `requirements.lock` z hashami SHA-256 całego drzewa zależności
  (obraz Dockera i testy w CI instalują go z `--require-hashes`), od 2026-12-18 także `requirements-dev.lock` dla
  narzędzi testowych w CI (wcześniej instalowanych z `requirements-dev.txt` bez hashy), Dependabot, `pip-audit` i Trivy w potoku CI/CD,
  obrazy bazowe i narzędzia przypięte do digestu, opublikowany obraz podpisany (cosign) z SBOM.

Ograniczenia architektury (opisane w README): limity zapytań i połączenia WebSocket są w pamięci jednego procesu –
przy kilku instancjach trzeba je przenieść na proxy lub do Redisa; okres retencji usuniętych wiadomości trzeba ustalić
z polityką firmy.
