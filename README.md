# CorporateChat

Prosty czat tekstowy z podziałem na pokoje projektowe, zbudowany na FastAPI i WebSocketach. Wersja robocza (MVP).

## Funkcje

- Pokoje projektowe: domyślnie `general`, `projekt-alpha`, `projekt-beta`, można dodawać nowe.
- Wiadomości w czasie rzeczywistym (WebSocket).
- Historia ostatnich 100 wiadomości w każdym pokoju.
- Komunikaty o wejściu i wyjściu użytkowników.
- Licznik osób online w każdym pokoju.
- Interfejs w przeglądarce, bez dodatkowych zależności frontendowych.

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

Tryb deweloperski z automatycznym przeładowaniem:

```bash
uvicorn main:app --reload
```

## API

| Metoda | Ścieżka | Opis |
|---|---|---|
| `GET` | `/` | Interfejs czatu (HTML) |
| `GET` | `/rooms` | Lista pokoi z liczbą osób online |
| `POST` | `/rooms` | Utworzenie pokoju, body: `{"name": "nazwa"}` |
| `GET` | `/rooms/{room}/messages` | Historia wiadomości pokoju |
| `WS` | `/ws/{room}?username=nick` | Połączenie z pokojem |

Nazwa pokoju może zawierać litery, cyfry, `-` i `_` (maks. 32 znaki). Zajęta nazwa zwraca `409`, niepoprawna `422`, nieistniejący pokój `404`.

Przez WebSocket klient wysyła zwykły tekst, a serwer odsyła JSON:

```json
{"type": "message", "user": "ala", "text": "cześć", "ts": "2026-10-24T12:00:00+00:00"}
```

Pole `type` ma wartość `message` (wiadomość użytkownika) albo `system` (komunikat serwera).

Dokumentacja interaktywna jest dostępna pod http://127.0.0.1:8000/docs.

## Ograniczenia

- Brak logowania, nick jest dowolny.
- Dane są przechowywane tylko w pamięci i znikają po restarcie.
- Aplikacja działa w jednym procesie, bez skalowania na wiele instancji.
