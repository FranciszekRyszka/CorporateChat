# CorporateChat

Czat tekstowy dla pracowników z podziałem na pokoje projektowe, zbudowany na FastAPI, WebSocketach i SQLite (SQLAlchemy).
Wersja po audycie bezpieczeństwa: luki z raportu `dokumentacja/owasp.md` są naprawione (szczegóły w sekcji „Status naprawy” raportu).

## Funkcje

- Konta z hasłem i sesja w ciasteczku `HttpOnly`. W bazie jest tylko hash hasła: Argon2id (profil RFC 9106
  „low memory”: 64 MiB, t=3, p=4) z losową solą. Hash ze starszymi parametrami jest przeliczany przy najbliższym logowaniu.
- Logowanie przez firmowe SSO (OpenID Connect): Keycloak, Authentik, Authelia (gotowy przykład w Docker Compose) i inni dostawcy OIDC.
- Panel administratora (`/admin`): wszyscy użytkownicy, blokowanie kont, hasło tymczasowe, spięcie z dostawcą tożsamości,
  liczba wiadomości w archiwum i okres archiwizacji.
- Pokoje projektowe: domyślnie `general`, `projekt-alpha`, `projekt-beta`; użytkownicy tworzą własne, publiczne lub prywatne.
- Pokoje prywatne: niewidoczne dla obcych, członków dodaje właściciel.
- Wiadomości w czasie rzeczywistym (WebSocket), zapisywane w osobnej bazie SQLite.
- Historia z paginacją („Załaduj starsze”), licznik osób online, lista członków.
- Usuwanie wiadomości i pokoi zgodnie z uprawnieniami; usunięte wiadomości zostają w bazie do audytu.
- Archiwum (`archive.db`): wiadomości starsze niż 30 dni (w czacie widoczne dalej tylko do odczytu) i wiadomości
  usuniętych pokoi (niewidoczne dla użytkowników).
- Dziennik audytu zdarzeń bezpieczeństwa (JSON).
- Interfejs w przeglądarce, bez zależności frontendowych i bez kodu z zewnętrznych serwerów.
- Tryb jasny i ciemny do wyboru (okrągły przycisk z księżycem / słońcem: na ekranie logowania, w czacie nad listą pokoi i w nagłówku panelu);
  wybór zapamiętuje przeglądarka, a bez wyboru obowiązuje ustawienie systemu.

## Reguły biznesowe

- **Konto**: nick 1-32 znaki (litery, cyfry, `.`, `-`, `_`), unikalny bez względu na wielkość liter (`Ala` = `ala`).
  Hasło 12–128 znaków, w tym co najmniej 2 wielkie litery, 2 małe litery, 2 cyfry i 2 znaki specjalne, inne niż nick (spacja nie liczy się jako znak specjalny). Nick `system` jest zarezerwowany.
- **Sesja**: po rejestracji lub logowaniu; ważna 12 godzin (`SESSION_TTL_HOURS`), kończy się wylogowaniem.
  Tożsamość pochodzi wyłącznie z sesji – nick podany przez klienta nie ma znaczenia.
- **Pokój**: nazwa 1-32 znaki (małe litery, cyfry, `-`, `_`), unikalna; opis do 200 znaków. Twórca zostaje właścicielem i członkiem.
  Pokój publiczny widzą wszyscy zalogowani i każdy może do niego dołączyć; prywatny widzą tylko członkowie, a dodaje ich właściciel.
- **Usuwanie pokoju**: tylko właściciel. Pokoi domyślnych nie da się usunąć. Połączeni użytkownicy dostają powiadomienie.
- **Członkostwo**: czytać historię, widzieć członków i pisać mogą tylko członkowie. Wejście do pokoju publicznego przez WebSocket
  automatycznie do niego dołącza; przez REST służy do tego `POST /rooms/{room}/join`.
- **Wiadomość**: niepusta, maks. 2000 znaków. Znaki niewidoczne i sterujące (np. odwracające kierunek tekstu) są usuwane.
  Usunąć ją może autor albo właściciel pokoju – znika z czatu, ale zostaje w bazie z datą i autorem usunięcia.
- **Archiwum**: wiadomości starsze niż 30 dni trafiają do `archive.db` – przy starcie serwera i co godzinę. Okres (1–3650 dni,
  np. 14 = dwa tygodnie) zmienia administrator w panelu; bez tego ustawienia obowiązuje `ARCHIVE_AFTER_DAYS`.
  W czacie są dalej widoczne, tylko do odczytu (etykieta „archiwum”, bez „Usuń”). Usunięcie pokoju – prywatnego lub
  publicznego – od razu przenosi jego wiadomości do archiwum; tych użytkownicy już nie widzą.
- **Blokada konta** (panel administratora): zablokowane konto nie loguje się hasłem ani przez SSO, wszystkie jego sesje
  (czat i panel) kończą się od razu. Komunikat o blokadzie pojawia się dopiero po poprawnym haśle.
- **Hasło tymczasowe** (panel administratora): zastępuje dotychczasowe hasło, kończy sesje użytkownika i działa 72 h;
  przy logowaniu użytkownik musi ustawić własne hasło (te same reguły złożoności). Nie dotyczy kont SSO.
- **Limity**: 20 wiadomości na 10 s na użytkownika, 10 nowych kont na godzinę z jednego adresu IP,
  20 prób logowania na 5 min z jednego adresu IP, 10 nowych pokoi na godzinę na użytkownika; ciało żądania do 64 KiB.

Reguły są zaimplementowane w `services.py`, mechanizmy bezpieczeństwa w `security.py` i `main.py`.

## Struktura projektu

```
main.py            # aplikacja FastAPI: endpointy REST, WebSocket, middleware bezpieczeństwa, menedżer połączeń
services.py        # logika biznesowa, walidacja i autoryzacja
security.py        # hasła (Argon2id), tokeny sesji, limity zapytań, dziennik audytu
oidc.py            # logowanie SSO (OpenID Connect): konfiguracja, weryfikacja id_token, test połączenia
models.py          # modele ORM – baza 1 (users.db): users, user_identities, sessions, admins, admin_sessions,
                   #   admin_setup_keys, user_blocks, temporary_passwords, app_settings, rooms, room_members;
                   #   baza 2 (messages.db): messages; baza 3 (archive.db): archived_messages
schemas.py         # schematy Pydantic odpowiedzi/żądań
database.py        # trzy bazy: silniki SQLAlchemy i wspólna sesja
healthcheck.py     # kontrola stanu kontenera (HEALTHCHECK w Dockerfile)
static/            # interfejs: czat (index.html, app.js, style.css), panel (admin.html, admin.js, admin.css),
                   #   motyw jasny / ciemny (theme.js),
                   #   czcionki Overpass i Overpass Mono serwowane lokalnie (fonts/, licencja OFL)
tests/             # testy pytest
Dockerfile         # obraz: multi-stage, distroless, bez roota (patrz „Docker”)
.dockerignore      # lista plików dozwolonych w obrazie (bez baz, klucza, testów)
docker-compose.yml # uruchomienie przez Docker Compose (patrz „Docker Compose”)
deploy/authelia/   # przykład: Caddy (TLS) + Authelia (logowanie OIDC) + aplikacja w Docker Compose
requirements.lock  # pełne drzewo zależności z hashami SHA-256 (obraz i CI)
.github/workflows/ # GitHub Actions: potok CI/CD (ci-cd.yml) i testy (tests.yml)
.github/dependabot.yml # cotygodniowe aktualizacje akcji, obrazów bazowych i zależności
dokumentacja/      # raport OWASP, opis testów, historia promptów, założenia projektu
```

## Uruchomienie

Wymagany Python 3.10+.

```bash
python -m venv .venv
.venv\Scripts\activate        # Windows
# source .venv/bin/activate   # Linux / macOS
pip install --require-hashes -r requirements.lock   # dokładnie te wersje co w obrazie i CI
python main.py
```

Następnie otwórz http://127.0.0.1:8000 i załóż konto. Aby sprawdzić czat, otwórz drugie okno prywatne (osobne ciasteczka)
i załóż drugie konto.

Aplikacja korzysta z trzech baz danych, tworzonych automatycznie przy starcie obok kodu aplikacji:

| Plik | Zmienna środowiskowa | Tabele |
|---|---|---|
| `users.db` | `USERS_DATABASE_URL` | `users` (id, nick, hash hasła), `user_identities` (konta SSO: issuer, sub), `sessions` (skróty tokenów sesji), `rooms` (id, nazwa, opis, właściciel, prywatny, chroniony), `room_members` (członkostwo) |
| `messages.db` | `MESSAGES_DATABASE_URL` | `messages` (id, `user_id`, `room_id`, treść, czas wysłania, czas i autor usunięcia) |
| `archive.db` | `ARCHIVE_DATABASE_URL` | `archived_messages` (wiadomości z `messages` z tym samym id, kopią nicku i nazwy pokoju, powodem i czasem archiwizacji) |

W `users.db` są też tabele panelu administratora, m.in. `user_blocks` (zablokowane konta) i `temporary_passwords`
(hasła tymczasowe do zmiany przy logowaniu). Archiwum to osobny plik, który można osobno zabezpieczyć, zaszyfrować
i backupować; czat czyta z niego tylko wiadomości zarchiwizowane z powodu wieku.

Inną lokalizację (lub inną bazę obsługiwaną przez SQLAlchemy) ustawisz zmienną, np. `MESSAGES_DATABASE_URL=sqlite:////srv/chat/messages.db`.
Na Linuksie i macOS pliki baz dostają uprawnienia `0600` (tylko konto, na którym działa serwer).

`messages.user_id` i `messages.room_id` wskazują na rekordy w drugiej bazie, więc nie są kluczami obcymi. Spójność pilnuje aplikacja:
usunięcie pokoju przenosi jego wiadomości do archiwum, a archiwizacja przenosi tam też wiadomości, których pokój nie istnieje.
Przenoszenie między bazami jest odporne na awarię: najpierw zapis w archiwum, potem usunięcie z `messages.db`.

**Aktualizacja ze starszej wersji:** schemat baz się zmienił, a aplikacja nie ma migracji. Przy starcie ze starymi plikami
zgłosi błąd z nazwą brakującej kolumny – usuń wtedy `users.db` i `messages.db` (dane zostaną utracone).
Blokady, hasła tymczasowe i archiwum to nowe tabele i nowy plik – istniejące bazy działają z nimi bez zmian.

### Konfiguracja

| Zmienna | Domyślnie | Znaczenie |
|---|---|---|
| `ALLOWED_HOSTS` | `localhost,127.0.0.1` | Nazwy hostów, pod którymi serwer odpowiada (ochrona przed DNS rebinding); na serwerze np. `chat.firma.pl` |
| `COOKIE_SECURE` | `auto` | Flaga `Secure` ciasteczka sesji: `auto` – gdy żądanie przyszło przez HTTPS, `1` – zawsze, `0` – nigdy |
| `SESSION_TTL_HOURS` | `12` | Czas ważności sesji |
| `ENABLE_API_DOCS` | wyłączone | `1` włącza `/docs`, `/redoc` i `/openapi.json` (tylko do pracy lokalnej) |
| `LOCAL_LOGIN` | `1` | `0` wyłącza konta lokalne (rejestracja i logowanie hasłem) – zostaje tylko SSO |
| `OIDC_*` | brak | Logowanie SSO – patrz niżej (można też ustawić w panelu administratora) |
| `SECRET_KEY` | plik `.secret_key` | Klucz aplikacji (min. 32 znaki): podpisuje ciasteczko logowania SSO i szyfruje sekret klienta zapisany w panelu. Bez zmiennej aplikacja tworzy przy pierwszym starcie plik `.secret_key` (uprawnienia `0600`, w `.gitignore`); ścieżkę zmienia `SECRET_KEY_FILE` |
| `ADMIN_ALLOWED_NETWORKS` | bez ograniczeń | Sieci, z których dostępny jest panel administratora, np. `10.0.0.0/8,192.168.1.0/24`; spoza nich panel odpowiada `404` |
| `ADMIN_SESSION_MINUTES` | `15` | Bezczynność, po której wygasa sesja panelu (najpóźniej po 4 h od zalogowania) |
| `SSL_CERTFILE`, `SSL_KEYFILE` | brak | Certyfikat i klucz TLS dla `python main.py` (HTTPS i `wss://` bez reverse proxy) |
| `HOST` | `127.0.0.1` | Adres, na którym słucha `python main.py`; w obrazie Dockera `0.0.0.0` |
| `PORT` | `8000` | Port dla `python main.py` |
| `FORWARDED_ALLOW_IPS` | `127.0.0.1,::1` | Adresy reverse proxy, którym wolno podać prawdziwy adres klienta i schemat (`X-Forwarded-For`, `X-Forwarded-Proto`); od innych nadawców te nagłówki są ignorowane |
| `DATA_DIR` | katalog kodu | Katalog na bazy i plik `.secret_key` (w obrazie `/data`); zmienne `*_DATABASE_URL` i `SECRET_KEY_FILE` mają pierwszeństwo |
| `USERS_DATABASE_URL`, `MESSAGES_DATABASE_URL`, `ARCHIVE_DATABASE_URL` | pliki obok kodu | Adresy baz danych |
| `ARCHIVE_AFTER_DAYS` | `30` | Po ilu dniach wiadomość trafia do archiwum (w czacie zostaje tylko do odczytu); wartość domyślna – ustawienie z panelu ma pierwszeństwo |

### Logowanie przez SSO (Keycloak, Authentik, Authelia)

Aplikacja obsługuje dowolnego dostawcę OpenID Connect: przepływ Authorization Code z PKCE (S256), biblioteka Authlib.
Weryfikowany jest `id_token`: podpis kluczem dostawcy (JWKS), `iss`, `aud` (musi zawierać nasz client_id), `exp`
i `nonce`; `state` chroni przed CSRF przy logowaniu. Na ekranie logowania pojawia się przycisk „Zaloguj przez …”.

| Zmienna | Wymagana | Znaczenie |
|---|---|---|
| `OIDC_ISSUER` | tak | Adres dostawcy (`https://`), z którego pobierana jest konfiguracja `/.well-known/openid-configuration` |
| `OIDC_CLIENT_ID` | tak | Identyfikator klienta (aplikacji) u dostawcy |
| `OIDC_CLIENT_SECRET` | dla klienta poufnego | Sekret klienta; bez niego klient publiczny (zabezpieczony samym PKCE) |
| `SECRET_KEY` | zalecana | Min. 32 znaki; podpisuje ciasteczko na czas logowania. Bez niej używany jest plik `.secret_key` (patrz „Konfiguracja”); przy kilku instancjach każda musi mieć ten sam klucz. Wygenerujesz go: `python -c "import secrets; print(secrets.token_urlsafe(32))"` |
| `OIDC_PROVIDER_NAME` | nie | Nazwa na przycisku, np. `Keycloak` (domyślnie `SSO`) |
| `OIDC_REDIRECT_URI` | nie | Adres powrotu, gdy serwer nie zna swojego publicznego adresu (np. za proxy); domyślnie `<adres aplikacji>/auth/sso/callback` |
| `OIDC_SCOPES` | nie | Domyślnie `openid profile email` (musi zawierać `openid`) |
| `OIDC_USERNAME_CLAIM` | nie | Claim z nickiem, domyślnie `preferred_username` |
| `OIDC_ALLOWED_NETWORKS` | nie | Sieci niepubliczne, w których może działać dostawca ustawiony **w panelu**, np. `10.20.0.0/16,192.168.5.10` (firmowy Keycloak w sieci wewnętrznej). Domyślnie pusta – patrz niżej |

Zamiast zmiennych środowiskowych dostawcę można ustawić w panelu administratora (sekcja „Dostawca tożsamości”):
te same pola, przycisk „Sprawdź połączenie” i adres powrotu do wpisania u dostawcy. Gdy ustawiono `OIDC_ISSUER`,
zmienne mają pierwszeństwo, a panel pokazuje konfigurację tylko do odczytu.

Adres dostawcy z panelu wskazuje, dokąd serwer wysyła żądania (konfiguracja, tokeny, klucze JWKS), dlatego jest
chroniony przed SSRF: przy każdym połączeniu nazwa jest rozwiązywana w DNS, a połączenie jest odrzucane, gdy którykolwiek
adres jest niepubliczny – loopback, sieci prywatne, link-local (w tym metadane chmury `169.254.169.254`), `100.64.0.0/10`,
także w postaci IPv6 (`::ffff:…`, NAT64, 6to4). Połączenie idzie do sprawdzonego adresu IP (odporne na DNS rebinding),
a certyfikat TLS jest nadal sprawdzany względem nazwy. Adres IP lub `localhost` wpisany wprost jest odrzucany już przy
zapisie. Dostawcę w sieci wewnętrznej dopuszcza operator serwera zmienną `OIDC_ALLOWED_NETWORKS`; żądania do dostawcy
z panelu nie używają proxy ze zmiennych `HTTP(S)_PROXY`. Dostawca ustawiony zmiennymi `OIDC_*` nie jest ograniczany –
ustawia go operator, który i tak ma dostęp do serwera.

**Keycloak** (realm `firma`):

1. *Clients → Create client*: typ *OpenID Connect*, Client ID np. `corporatechat`.
2. *Client authentication*: **On** (klient poufny), *Standard flow*: **On**, pozostałe przepływy wyłączone.
3. *Valid redirect URIs*: `https://chat.firma.pl/auth/sso/callback` (dokładny adres, bez `*`);
   *Web origins*: `https://chat.firma.pl`.
4. *Advanced → Proof Key for Code Exchange Code Challenge Method*: `S256`.
5. Sekret z zakładki *Credentials* do `OIDC_CLIENT_SECRET`.

```bash
OIDC_ISSUER=https://keycloak.firma.pl/realms/firma
OIDC_CLIENT_ID=corporatechat
OIDC_CLIENT_SECRET=<sekret z Keycloaka>
OIDC_PROVIDER_NAME=Keycloak
SECRET_KEY=<losowe 32+ znaków>
```

**Authentik** (aplikacja o slugu `corporatechat`):

1. *Applications → Providers → Create → OAuth2/OpenID Provider*: *Client type* **Confidential**,
   *Redirect URIs*: `https://chat.firma.pl/auth/sso/callback` (tryb *Strict*).
2. *Signing Key*: wybierz certyfikat (np. *authentik Self-signed Certificate*) – tokeny podpisane RS256.
   Bez klucza Authentik podpisuje tokeny sekretem klienta (HS256), czego aplikacja nie przyjmie.
3. *Applications → Create*: slug `corporatechat`, provider z punktu 1; dostęp ogranicz w *Policy / Group bindings*.

```bash
OIDC_ISSUER=https://authentik.firma.pl/application/o/corporatechat/
OIDC_CLIENT_ID=<Client ID z providera>
OIDC_CLIENT_SECRET=<Client Secret z providera>
OIDC_PROVIDER_NAME=Authentik
SECRET_KEY=<losowe 32+ znaków>
```

**Authelia** – gotowy, działający przykład w Docker Compose: `deploy/authelia/` (opis w sekcji „Docker Compose”).
Dwie rzeczy, o których łatwo zapomnieć przy własnej konfiguracji: Authelia 4.39 domyślnie nie umieszcza
`preferred_username` w `id_token` (potrzebna polityka `claims_policies` z `id_token: ['preferred_username', …]`),
a domyślna polityka klienta to `two_factor`. `OIDC_ISSUER` to adres Authelii bez końcowego `/`.

**Konta SSO:**

- Użytkownik jest rozpoznawany po parze (`iss`, `sub`), a nie po nicku czy e-mailu – zmiana nazwy u dostawcy
  nie tworzy nowego konta. Nick jest ustalany przy pierwszym logowaniu z `preferred_username`.
- Konto SSO **nie przejmuje** istniejącego konta lokalnego o tym samym nicku – dostaje wolny nick z przyrostkiem (`jan-2`).
  Inaczej ktoś, kto u dostawcy nazwie się jak prezes, przejąłby jego lokalne konto.
- Konto SSO nie ma hasła – nie da się na nie zalogować hasłem. Przy pełnym przejściu na SSO ustaw `LOCAL_LOGIN=0`.
- Kto ma dostęp do czatu, decyduje dostawca (przypisanie aplikacji do grup w Keycloaku / Authentiku).
- Wylogowanie kończy sesję w czacie, ale nie u dostawcy (brak RP-Initiated Logout) – na wspólnym komputerze
  trzeba wylogować się też z Keycloaka / Authentika.

### Panel administratora

Adres: `/admin` (np. http://127.0.0.1:8000/admin).

**Pierwsze uruchomienie.** Dopóki nie ma żadnego administratora, przy każdym starcie aplikacja wypisuje na konsolę
(standardowe wyjście błędów) jednorazowy klucz instalacyjny:

```
========================================================================
  CorporateChat – brak konta administratora

  Klucz instalacyjny administratora (jednorazowy, ważny 24 h):

      Xn3…

  Otwórz /admin w przeglądarce i załóż konto administratora tym kluczem.
========================================================================
```

W `/admin` wpisz klucz, nick i hasło – powstaje konto administratora. Klucz działa raz i jest ważny 24 h; każdy kolejny
start bez administratora wypisuje nowy klucz, a wcześniejsze nadal działają (przeładowanie albo przypadkowe drugie
uruchomienie nie unieważnia klucza, który właśnie przepisujesz). Po założeniu konta klucze z konsoli przestają działać.
Klucz ma 48 znaków szesnastkowych (dwuklik w terminalu zaznacza go w całości); odstępy przy wklejaniu są pomijane.
Klucz nie trafia do dziennika audytu (logi mogą iść do SIEM),
a w bazie jest tylko jego skrót. Nowy klucz można też wygenerować na serwerze: `python main.py admin-key`
(np. po utracie dostępu do wszystkich kont administratora) albo w panelu – dla kolejnego administratora.

**Co jest w panelu:**

- **Użytkownicy** – wszystkie zarejestrowane konta (także niezalogowane) ze **statusem aktywności**: *aktywny* (ma teraz
  otwarty czat – z listą pokoi – albo, w przypadku administratora, ważną sesję panelu), *zalogowany* (ważna sesja, czat zamknięty), *nieaktywny* (bez sesji) i licznikiem nad
  tabelą; do tego sposób logowania (hasło / SSO), data założenia, liczba ważnych sesji, stan konta (zablokowane, hasło tymczasowe). Akcje:
  **Zablokuj / Odblokuj** (blokada kończy wszystkie sesje i zamyka połączenia) oraz **Hasło tymczasowe** (pokazywane raz;
  użytkownik ustawia własne przy logowaniu). Własnego konta nie da się z panelu zablokować ani zresetować.
- **Archiwum wiadomości** – ile wiadomości jest w `archive.db` i z jakiego powodu (bez treści – tę czyta się z pliku bazy)
  oraz **okres archiwizacji** w dniach (1–3650). Skrócenie przenosi starsze wiadomości od razu (po potwierdzeniu),
  wydłużenie nie przywraca do czatu wiadomości już zarchiwizowanych. Ustawienie jest w `users.db` (`app_settings`).
- **Dostawca tożsamości (SSO)** – spięcie z Keycloakiem, Authentikiem lub innym dostawcą OIDC, test połączenia,
  włączanie i wyłączanie logowania hasłem w czacie. Zmiany działają od razu, bez restartu.
- **Administratorzy** – lista i jednorazowy klucz dla nowego administratora (pokazywany tylko raz).

**Zabezpieczenia panelu:**

- Osobne konto i osobna sesja: do panelu trzeba się zalogować hasłem administratora, nawet będąc zalogowanym w czacie
  (sesja czatu ani SSO nie otwierają panelu). Konto administratora działa też, gdy SSO jest zepsute albo logowanie hasłem
  w czacie jest wyłączone – to dostęp awaryjny.
- Ciasteczko `admin_session`: tylko dla ścieżki `/admin`, `HttpOnly`, `SameSite=Strict`, bez daty ważności (znika po zamknięciu
  przeglądarki); sesja wygasa po 15 min bezczynności i najpóźniej po 4 h.
- Uprawnienia sprawdzane po stronie serwera przy każdym żądaniu; ten sam komunikat dla złego hasła i braku uprawnień.
- Limity: 10 prób logowania i 5 prób użycia klucza na 15 min z jednego adresu IP.
- `ADMIN_ALLOWED_NETWORKS` – panel tylko z wybranych sieci (spoza nich `404`); zalecane na serwerze.
- Zmiany tylko z tej samej strony (kontrola `Origin`), ścisłe CSP, każda akcja w dzienniku audytu (bez kluczy i sekretów).
- Sekret klienta OIDC zapisany w panelu jest w bazie zaszyfrowany kluczem aplikacji i nigdy nie wraca do przeglądarki.

### Wdrożenie

- Uruchamiaj za reverse proxy z TLS (nginx, Caddy, Traefik) albo z `SSL_CERTFILE` / `SSL_KEYFILE`. Proxy musi przekazywać
  oryginalny nagłówek `Host` (sprawdzane `Origin` i `ALLOWED_HOSTS`) oraz `X-Forwarded-Proto` / `X-Forwarded-For`
  (ufamy im tylko od adresów z `FORWARDED_ALLOW_IPS`, domyślnie `127.0.0.1` – podaj tam adres swojego proxy).
- Przy uruchomieniu przez `uvicorn main:app` dodaj `--ws-max-size 65536 --no-server-header` (przy `python main.py` są ustawione w kodzie).
- Limity zapytań i połączenia WebSocket są w pamięci jednego procesu – uruchamiaj jedną instancję (jeden worker)
  albo przenieś limity na proxy / do Redisa.
- Dziennik audytu (logger `corporatechat.audit`, linie JSON na stderr) kieruj do SIEM; odmowy i limity mają poziom `WARNING`.

### Docker

Obraz (`Dockerfile`) jest budowany w dwóch etapach: zależności instalowane z `requirements.lock` z kontrolą hashy
w `python:3.13-slim`, a obraz końcowy to **distroless** (`gcr.io/distroless/python3-debian13:nonroot`) – sam Python,
bez powłoki, menedżera pakietów i `pip`. Aplikacja działa jako użytkownik **65532 (nie root)**, kod jest tylko do odczytu,
a dane (trzy bazy i `.secret_key`) są na wolumenie `/data`. Obrazy bazowe są przypięte do digestu. `.dockerignore`
to lista plików dozwolonych – bazy, klucz, `.env`, testy i `.venv` nie trafią do obrazu.

```bash
docker build -t corporatechat .
docker run -d --name corporatechat \
  --read-only --tmpfs /tmp:size=16m \
  --cap-drop ALL --security-opt no-new-privileges \
  --pids-limit 256 --memory 512m --cpus 1 \
  -v corporatechat-data:/data -p 127.0.0.1:8000:8000 \
  -e SECRET_KEY="$(openssl rand -base64 48)" \
  corporatechat
```

Obraz opublikowany przez potok: `docker pull ghcr.io/franciszekryszka/corporatechat:main` (podpis sprawdzisz
poleceniem `cosign verify` z podsumowania przebiegu w GitHub Actions).

- Na serwerze dodaj `-e ALLOWED_HOSTS=chat.firma.pl` i `-e FORWARDED_ALLOW_IPS=<adres reverse proxy>`. TLS kończy się
  na proxy; obraz ma `COOKIE_SECURE=1`, więc ciasteczka sesji idą tylko przez HTTPS.
- `SECRET_KEY` przekazuj z menedżera sekretów (np. `--env-file` z uprawnieniami `0600`, Docker/Kubernetes secrets),
  nigdy przez `Dockerfile`. Bez niej klucz powstaje w `/data/.secret_key`.
- Konto administratora: klucz instalacyjny pojawia się w `docker logs` przy pierwszym starcie. Jeśli logi kontenera
  trafiają do zewnętrznego systemu, wygeneruj nowy klucz poleceniem `docker exec corporatechat python3 main.py admin-key`
  i użyj go od razu.
- `HEALTHCHECK` sprawdza `/healthz` (czy odpowiadają trzy bazy); `docker ps` pokazuje stan `healthy`.
- Jedna instancja na jeden wolumen – SQLite nie obsługuje kilku serwerów na tych samych plikach (patrz „Ograniczenia”).
- Debugowanie: obraz nie ma powłoki – do kontroli plików użyj `docker exec corporatechat python3 -c "..."`
  albo tymczasowo wariantu `gcr.io/distroless/python3-debian13:debug-nonroot`.

### Docker Compose

**Sama aplikacja** – `docker-compose.yml` w katalogu głównym (te same ograniczenia co w `docker run` wyżej):

```bash
docker compose up -d --build --wait          # http://localhost:8000
docker compose logs corporatechat            # klucz instalacyjny konta administratora (pierwszy start)
docker compose down                          # dane zostają na wolumenie corporatechat-data (-v usuwa)
```

Obraz z GHCR zamiast budowania: `CORPORATECHAT_IMAGE=ghcr.io/franciszekryszka/corporatechat:main docker compose pull`,
potem `up -d --no-build` z tą samą zmienną.

**Z logowaniem przez Authelię** – `deploy/authelia/`: Caddy (TLS, reverse proxy), Authelia (dostawca OpenID Connect)
i aplikacja. Przykład lokalny pod adresami `https://chat.corporatechat.localhost:8443` i
`https://auth.corporatechat.localhost:8443` (Chrome, Edge i Firefox kierują `*.localhost` na 127.0.0.1;
w Safari dopisz obie nazwy do `/etc/hosts`).

```bash
python deploy/authelia/generate_secrets.py   # raz: sekrety, certyfikaty, konto testowe (w .venv z requirements.lock)
cd deploy/authelia
docker compose up -d --build --wait
cat secrets/konto-testowe.txt                # login i hasło do Authelii
```

Na stronie czatu: **Zaloguj przez Authelia** → login i hasło → zgoda na udostępnienie danych → powrót do czatu jako
użytkownik `jan` (konto SSO). Przeglądarka ostrzeże o certyfikacie, dopóki nie zaimportujesz `secrets/tls/ca.pem`
jako zaufanego CA (to CA może poświadczać tylko nazwy w `corporatechat.localhost`, a jego klucz prywatny nie jest
zapisywany).

- **Sekrety** tworzy `generate_secrets.py` w `deploy/authelia/secrets/` (katalogi `0700`, pliki `0600`, w `.gitignore`):
  sekrety Authelii, klucz RSA do podpisu `id_token`, sekret klienta OIDC (Authelia zna tylko jego skrót PBKDF2-SHA512),
  `SECRET_KEY` aplikacji. Do plików konfiguracyjnych nie trafia żaden sekret – Authelia czyta je z plików
  (`AUTHELIA_*_FILE` i filtr szablonów), aplikacja z `env_file`. Ponowne uruchomienie nie nadpisuje sekretów (`--force`).
- **Sieci**: na hoście wystawiony jest tylko Caddy (`127.0.0.1:8443`). Authelia i aplikacja są w sieci wewnętrznej
  bez dostępu do internetu; aplikacja łączy się z Authelią przez Caddy pod publicznym adresem (issuer musi się zgadzać)
  i sprawdza jej certyfikat (`SSL_CERT_FILE`). Nagłówkom `X-Forwarded-*` ufa tylko od adresu Caddy.
- **Kontenery**: wszystkie bez roota (Caddy i Authelia jako Twój użytkownik – `RUN_UID`/`RUN_GID` w `.env`, aplikacja jako 65532),
  system plików tylko do odczytu, `cap_drop: ALL`, `no-new-privileges`, limity pamięci i procesów, obrazy przypięte do digestu.
- **Konta** Authelii są w `secrets/authelia/users_database.yml`; kolejne dodasz ze skrótem hasła z
  `docker compose run --rm authelia authelia crypto hash generate pbkdf2 --variant sha512`.
- **Do produkcji**: własna domena zamiast `corporatechat.localhost` (Caddyfile, `configuration.yml`, zmienne
  `corporatechat` w `docker-compose.yml`), certyfikat z Let's Encrypt (usuń `tls …` i `auto_https …` w Caddyfile,
  wystaw porty 80/443), `authorization_policy: two_factor`, powiadomienia przez SMTP zamiast pliku, `LOCAL_LOGIN=0`
  przy pełnym przejściu na SSO.

Tryb deweloperski z automatycznym przeładowaniem:

```bash
uvicorn main:app --reload
```

## Testy

```bash
pip install --require-hashes -r requirements-dev.lock   # narzędzia testowe + aplikacja, z hashami (jak w CI)
python -m pytest
```

Testy używają osobnych, tymczasowych baz i nie ruszają `users.db` ani `messages.db`. Szczegóły: `dokumentacja/testing.md`.

### Testy bezpieczeństwa

```bash
python -m pytest -m security -rxX
```

- `tests/test_security_owasp.py` – testy znalezisk z `dokumentacja/owasp.md` (identyfikator w nazwie testu, np. `test_a01_1_...`).
- `tests/test_security_xss.py` – Cross-Site Scripting: API, statyczna analiza frontendu i prawdziwa przeglądarka (Playwright).

Testy opisują zachowanie bezpiecznej aplikacji. Nowo znalezioną, jeszcze nienaprawioną lukę oznacza się `known_vuln(...)`
(`xfail(strict=True)`): wynik `xfailed` oznacza, że luka nadal istnieje, a po naprawie pytest zgłasza `XPASS(strict)` jako błąd –
wtedy usuń znacznik i zaktualizuj `owasp.md`. Obecnie wszystkie luki są naprawione i żaden test nie ma tego znacznika.

Testy przeglądarkowe (`-m browser`) używają Chromium z Playwrighta, a gdy go nie ma – zainstalowanego Edge lub Chrome
(`python -m playwright install chromium`, jeśli nie ma żadnej). Bez przeglądarki są pomijane.

Skan zależności pod kątem znanych podatności: `pip-audit --require-hashes -r requirements.lock` i `pip-audit --require-hashes -r requirements-dev.lock`.
Po zmianie `requirements.txt` lub `requirements-dev.txt` pliki blokady generuje się ponownie poleceniami z ich nagłówków.

### GitHub Actions

Potok `.github/workflows/ci-cd.yml` (**CI/CD**) przy każdym pushu do `main` i pull requeście:

1. **Testy** (`tests.yml`): wszystkie testy – także przeglądarkowe w Chromium (Playwright) – na Pythonie 3.12, 3.13 (wersja
   z obrazu) i 3.15, na zależnościach z `requirements.lock`, oraz `pip-audit`. Brak przeglądarki jest błędem, a nie pominięciem.
2. **Skan kodu**, równolegle z testami: Semgrep (SAST: Python, JS – XSS, Dockerfile, workflow, sekrety), Trivy (podatne
   zależności, sekrety, błędna konfiguracja) i Hadolint. Wyniki w zakładce *Security → Code scanning*.
3. **Obraz** – dopiero gdy 1 i 2 przejdą: budowanie, skan obrazu Trivy (`HIGH`/`CRITICAL` z dostępną poprawką zatrzymują
   potok), uruchomienie z ograniczeniami z sekcji „Docker”, kontrola uprawnień w kontenerze (nie root, brak powłoki i `pip`,
   kod tylko do odczytu, brak capabilities) i test dymny (`tests/smoke_container.py`: HTTP, rejestracja, WebSocket).
4. **Docker Compose** – oba przykłady na tym samym obrazie: `docker-compose.yml` z testem dymnym oraz
   `deploy/authelia/` z pełnym logowaniem przez Authelię w Chromium (`tests/sso_authelia.py`: TLS, OIDC, błędne
   i poprawne hasło, zgoda, sesja czatu).
5. **Publikacja** – tylko z `main`, po zadaniach 3 i 4: ten sam, sprawdzony obraz trafia do `ghcr.io/franciszekryszka/corporatechat`
   (tagi `sha-<commit>` i `main`), podpisany cosign (bez kluczy, tożsamość OIDC potoku) z dołączonym SBOM (CycloneDX).

Co poniedziałek potok skanuje też opublikowany obraz (nowe CVE w niezmienionym obrazie). Dependabot co tydzień proponuje
aktualizacje akcji, obrazów bazowych i zależności – najwcześniej 7 dni po publikacji wersji (`cooldown`, ochrona przed
złośliwym wydaniem, które zwykle zostaje wycofane w ciągu kilku dni). Opis: `dokumentacja/testing.md`, sekcja „Ciągła integracja”.

## API

Endpointy poza `/`, `/static/*`, `GET /auth/config`, `POST /users`, `POST /auth/login` i `/auth/sso/*` wymagają zalogowania (ciasteczko `session`).
Żądania zmieniające dane (`POST`, `DELETE`) z obcej strony (nagłówek `Origin` innej domeny) są odrzucane.

| Metoda | Ścieżka | Opis |
|---|---|---|
| `GET` | `/` | Interfejs czatu (HTML) |
| `POST` | `/users` | Rejestracja i zalogowanie, body: `{"username": "ala", "password": "..."}` |
| `POST` | `/auth/login` | Logowanie, body jak wyżej; ustawia ciasteczko sesji. Przy haśle tymczasowym `403` z `"password_change_required": true` – ponowne żądanie z `"new_password": "..."` ustawia własne hasło i loguje |
| `POST` | `/auth/logout` | Wylogowanie (unieważnia sesję i zamyka jej połączenia WebSocket) |
| `GET` | `/auth/me` | Zalogowany użytkownik |
| `GET` | `/auth/config` | Dostępne sposoby logowania: `{"local_login": true, "sso": {"name": "Keycloak", "login_url": "/auth/sso/login"}}` |
| `GET` | `/auth/sso/login` | Przekierowanie do dostawcy SSO |
| `GET` | `/auth/sso/callback` | Powrót od dostawcy; ustawia sesję i przekierowuje na `/` (przy błędzie na `/?sso=error`) |
| `GET` | `/admin` | Panel administratora (HTML) |

API panelu (`/admin/api/...`) wymaga sesji panelu (ciasteczko `admin_session`), poza `status`, `setup` i `login`:

| Metoda | Ścieżka | Opis |
|---|---|---|
| `GET` | `/admin/api/status` | `{"setup_required": true}`, dopóki nie ma administratora |
| `POST` | `/admin/api/setup` | Konto administratora, body: `{"setup_key": "...", "username": "...", "password": "..."}` |
| `POST` | `/admin/api/login`, `/admin/api/logout` | Logowanie do panelu (hasło administratora) i wylogowanie |
| `GET` | `/admin/api/me` | Zalogowany administrator i czas bezczynności sesji |
| `GET` | `/admin/api/users` | Wszyscy użytkownicy ze stanem konta, liczbą sesji i statusem (`online` / `zalogowany` / `offline`) |
| `POST`, `DELETE` | `/admin/api/users/{username}/block` | Zablokowanie (koniec wszystkich sesji) / odblokowanie konta |
| `POST` | `/admin/api/users/{username}/temporary-password` | Hasło tymczasowe: `{"temporary_password": "...", "valid_hours": 72}`, pokazywane raz |
| `GET` | `/admin/api/archive` | Liczba wiadomości w archiwum według powodu (bez treści) i okres archiwizacji |
| `PUT` | `/admin/api/archive` | `{after_days}` – nowy okres archiwizacji (1–3650 dni); od razu archiwizuje i zwraca `archived_now` |
| `GET` | `/admin/api/admins` | Administratorzy |
| `POST` | `/admin/api/setup-keys` | Jednorazowy klucz dla nowego administratora |
| `GET`, `PUT` | `/admin/api/sso` | Konfiguracja dostawcy tożsamości (sekret tylko do zapisu) |
| `POST` | `/admin/api/sso/test` | Test połączenia z dostawcą |
| `PUT` | `/admin/api/login-settings` | Logowanie hasłem w czacie, body: `{"local_login": false}` |
| `GET` | `/rooms` | Pokoje publiczne i prywatne, do których należysz (opis, właściciel, prywatny, liczba członków i osób online) |
| `POST` | `/rooms` | Utworzenie pokoju, body: `{"name": "nazwa", "description": "...", "private": false}` |
| `DELETE` | `/rooms/{room}` | Usunięcie pokoju (tylko właściciel, nie dotyczy pokoi domyślnych) |
| `GET` | `/rooms/{room}/members` | Członkowie pokoju ze statusem online (dla członków) |
| `POST` | `/rooms/{room}/members` | Dodanie członka, body: `{"username": "ola"}` (tylko właściciel) |
| `POST` | `/rooms/{room}/join` | Dołączenie do pokoju publicznego |
| `GET` | `/rooms/{room}/messages?limit=50&before_id=` | Historia, od najstarszej; `before_id` do paginacji (dla członków) |
| `POST` | `/rooms/{room}/messages` | Wysłanie wiadomości, body: `{"text": "..."}` (też trafia do WebSocketów) |
| `DELETE` | `/messages/{id}` | Usunięcie wiadomości (autor lub właściciel pokoju) |
| `WS` | `/ws/{room}` | Połączenie z pokojem (tożsamość z ciasteczka sesji) |

Kody błędów: `401` brak lub nieważna sesja, `403` brak uprawnień, `404` nie istnieje, `409` nazwa zajęta,
`413` za duże żądanie, `422` niepoprawne dane, `429` przekroczony limit. Treść błędu: `{"detail": "opis"}`.

### WebSocket

Po połączeniu serwer wysyła ostatnie 50 wiadomości, a potem zdarzenia na bieżąco. Klient wysyła zwykły tekst. Zdarzenia serwera to JSON z polem `type`:

| `type` | Znaczenie |
|---|---|
| `message` | Wiadomość: `{"type": "message", "id": 1, "room": "general", "user": "ala", "text": "cześć", "ts": "2026-10-24T12:00:00+00:00"}` |
| `system` | Ktoś dołączył lub wyszedł |
| `deleted` | Usunięto wiadomość o podanym `id` |
| `room_deleted` | Pokój usunięto; serwer zamyka połączenie (kod 4410) |
| `error` | Wiadomość odrzucona (np. pusta, za długa, przekroczony limit) |

Połączenie z obcej strony (`Origin` innej domeny) jest odrzucane przed nawiązaniem (HTTP 403). W pozostałych przypadkach
serwer zamyka połączenie kodem `4000 + kod HTTP`: `4401` brak lub wygaśnięcie sesji (także po wylogowaniu),
`4403` pokój prywatny, `4404` pokój nie istnieje.

## Ograniczenia

- SSO tylko przez OpenID Connect (bez SAML); jeden dostawca naraz; wylogowanie nie kończy sesji u dostawcy.
- Brak migracji schematu (tabele tworzy `create_all` przy starcie); po zmianie modeli usuń `users.db` i `messages.db`.
- Zapis do kilku baz nie jest jedną transakcją: przy awarii w trakcie usuwania pokoju jego wiadomości mogą zostać
  w `messages.db` do najbliższej archiwizacji (start serwera albo co godzinę). W czacie nie są widoczne, bo pokój już nie istnieje.
- Pliki baz nie są szyfrowane – szyfrowanie zapewnia system (BitLocker, LUKS, FileVault) albo docelowo PostgreSQL.
- Limity zapytań i połączenia WebSocket są w pamięci jednego procesu, więc aplikacja nie skaluje się na wiele instancji.
- Archiwum i usunięte wiadomości są przechowywane bez limitu czasu; okres retencji (i usuwania z `archive.db`) trzeba
  ustalić zgodnie z polityką firmy. Archiwum nie ma przeglądarki w panelu – treść czyta się bezpośrednio z pliku bazy.
