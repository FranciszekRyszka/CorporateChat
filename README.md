# CorporateChat

Czat tekstowy z podziałem na pokoje projektowe, zbudowany na FastAPI, WebSocketach i SQLite (SQLAlchemy). Wersja robocza (MVP).

## Funkcje

- Pokoje projektowe: domyślnie `general`, `projekt-alpha`, `projekt-beta`; użytkownicy mogą tworzyć własne, z opisem.
- Wiadomości w czasie rzeczywistym (WebSocket), zapisywane w osobnej bazie SQLite.
- Historia z paginacją ("Załaduj starsze").
- Członkostwo w pokojach i licznik osób online.
- Usuwanie wiadomości i pokoi zgodnie z uprawnieniami.
- Interfejs w przeglądarce, bez dodatkowych zależności frontendowych.

## Reguły biznesowe

- **Użytkownik**: identyfikowany nickiem (1-32 znaki: litery, cyfry, `.`, `-`, `_`). Konto zakłada się automatycznie przy pierwszym użyciu. Nick `system` jest zarezerwowany.
- **Pokój**: nazwa 1-32 znaki (małe litery, cyfry, `-`, `_`), unikalna; opis do 200 znaków. Twórca zostaje właścicielem i członkiem pokoju.
- **Usuwanie pokoju**: tylko właściciel; usuwa też historię. Połączeni użytkownicy dostają powiadomienie. Pokoje domyślne należą do użytkownika `system`, więc nie da się ich usunąć.
- **Członkostwo**: pisać mogą tylko członkowie. Wejście do pokoju przez WebSocket automatycznie do niego dołącza; przez REST służy do tego `POST /rooms/{room}/join`.
- **Wiadomość**: niepusta, maks. 2000 znaków. Usunąć ją może autor albo właściciel pokoju.

Reguły są zaimplementowane w `services.py`.

## Struktura projektu

```
main.py            # aplikacja FastAPI: endpointy REST, WebSocket, menedżer połączeń
services.py        # logika biznesowa i walidacja
models.py          # modele ORM: users, rooms, room_members (baza 1), messages (baza 2)
schemas.py         # schematy Pydantic odpowiedzi/żądań
database.py        # dwie bazy: silniki SQLAlchemy i wspólna sesja
static/index.html  # interfejs czatu
tests/             # testy pytest
```

## Uruchomienie

Wymagany Python 3.10+.

```bash
python -m venv .venv
.venv\Scripts\activate        # Windows
# source .venv/bin/activate   # Linux / macOS
pip install -r requirements.txt
python main.py
```

Następnie otwórz http://127.0.0.1:8000. Aby sprawdzić czat, otwórz dwie karty z różnymi nickami.

Aplikacja korzysta z dwóch baz danych, tworzonych automatycznie przy starcie:

| Plik | Zmienna środowiskowa | Tabele |
|---|---|---|
| `users.db` | `USERS_DATABASE_URL` | `users` (id, nick), `rooms` (id, nazwa, opis, właściciel), `room_members` (członkostwo) |
| `messages.db` | `MESSAGES_DATABASE_URL` | `messages` (id, `user_id`, `room_id`, treść, czas wysłania) |

Inną lokalizację (lub inną bazę obsługiwaną przez SQLAlchemy) ustawisz zmienną, np. `MESSAGES_DATABASE_URL=sqlite:///./archiwum.db`.

`messages.user_id` i `messages.room_id` wskazują na rekordy w drugiej bazie, więc nie są kluczami obcymi. Spójność pilnuje aplikacja: usunięcie pokoju usuwa też jego wiadomości.

Tryb deweloperski z automatycznym przeładowaniem:

```bash
uvicorn main:app --reload
```

## Testy

```bash
pip install -r requirements-dev.txt
python -m pytest
```

Testy używają osobnych, tymczasowych baz i nie ruszają `users.db` ani `messages.db`.

### Testy bezpieczeństwa

```bash
python -m pytest -m security -rxX
```

- `tests/test_security_owasp.py` – po jednym teście na każde znalezisko z `owasp.md` (identyfikator w nazwie testu, np. `test_a01_1_...`).
- `tests/test_security_xss.py` – Cross-Site Scripting: API, statyczna analiza frontendu i prawdziwa przeglądarka (Playwright).

Testy opisują zachowanie bezpiecznej aplikacji. Luki jeszcze nienaprawione są oznaczone jako `xfail(strict=True)`:
wynik `xfailed` oznacza, że luka nadal istnieje. Po naprawie test zaczyna przechodzić, pytest zgłasza `XPASS(strict)`
jako błąd – wtedy usuń znacznik `known_vuln(...)` z testu i zaktualizuj `owasp.md`.

Testy przeglądarkowe (`-m browser`) używają Chromium z Playwrighta, a gdy go nie ma – zainstalowanego Edge lub Chrome
(`python -m playwright install chromium`, jeśli nie ma żadnej). Bez przeglądarki są pomijane.

## API

Endpointy, które działają w imieniu użytkownika, przyjmują nick w nagłówku `X-Username`.

| Metoda | Ścieżka | Opis |
|---|---|---|
| `GET` | `/` | Interfejs czatu (HTML) |
| `POST` | `/users` | Rejestracja / pobranie użytkownika, body: `{"username": "ala"}` |
| `GET` | `/rooms` | Lista pokoi (opis, właściciel, liczba członków i osób online) |
| `POST` | `/rooms` | Utworzenie pokoju, body: `{"name": "nazwa", "description": "..."}` |
| `DELETE` | `/rooms/{room}` | Usunięcie pokoju (tylko właściciel) |
| `GET` | `/rooms/{room}/members` | Członkowie pokoju ze statusem online |
| `POST` | `/rooms/{room}/join` | Dołączenie do pokoju |
| `GET` | `/rooms/{room}/messages?limit=50&before_id=` | Historia, od najstarszej; `before_id` do paginacji |
| `POST` | `/rooms/{room}/messages` | Wysłanie wiadomości, body: `{"text": "..."}` (też trafia do WebSocketów) |
| `DELETE` | `/messages/{id}` | Usunięcie wiadomości (autor lub właściciel pokoju) |
| `WS` | `/ws/{room}?username=nick` | Połączenie z pokojem |

Kody błędów: `403` brak uprawnień, `404` nie istnieje, `409` nazwa zajęta, `422` niepoprawne dane. Treść błędu: `{"detail": "opis"}`.

### WebSocket

Po połączeniu serwer wysyła ostatnie 50 wiadomości, a potem zdarzenia na bieżąco. Klient wysyła zwykły tekst. Zdarzenia serwera to JSON z polem `type`:

| `type` | Znaczenie |
|---|---|
| `message` | Wiadomość: `{"type": "message", "id": 1, "room": "general", "user": "ala", "text": "cześć", "ts": "2026-10-24T12:00:00+00:00"}` |
| `system` | Ktoś dołączył lub wyszedł |
| `deleted` | Usunięto wiadomość o podanym `id` |
| `room_deleted` | Pokój usunięto; serwer zamyka połączenie (kod 4410) |
| `error` | Wiadomość odrzucona (np. pusta) |

Gdy pokój nie istnieje albo nick jest niepoprawny, serwer zamyka połączenie z kodem `4000 + kod HTTP` (np. `4404`, `4422`).

Dokumentacja interaktywna: http://127.0.0.1:8000/docs.

## Ograniczenia

- Brak uwierzytelniania: nick w nagłówku/parametrze nie jest weryfikowany, każdy może się podać za kogokolwiek.
- Brak migracji schematu (tabele tworzy `create_all` przy starcie); po zmianie modeli usuń `users.db` i `messages.db`.
- Zapis do dwóch baz nie jest jedną transakcją: przy awarii w trakcie usuwania pokoju jego wiadomości mogą zostać usunięte, a pokój nie.
- Zapytania do bazy są synchroniczne, a połączenia WebSocket trzymane w pamięci jednego procesu, więc aplikacja nie skaluje się na wiele instancji.
