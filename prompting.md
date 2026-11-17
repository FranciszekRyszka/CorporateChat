# Historia promptów – CorporateChat

Podsumowanie promptów wysłanych do Claude Code (model Claude Opus 5.5) podczas tworzenia projektu.
Godziny są w czasie lokalnym, odczytane z zapisu sesji (z dokładnością do minuty).

| # | Data i godzina | Prompt | Efekt |
|---|---|---|---|
| 1 | 2026-10-24, 16:44 | „Napisz działającą aplikację w pythonie, wykorzystującą FastAPI, która będzie działać jako prosty czat tekstowy z podziałem na pokoje projektowe. Zrób to jako szybki kod (Draft/MVP)” | Plan MVP, potem jednoplikowa aplikacja `main.py` + `requirements.txt` |
| 2 | 2026-10-24, 16:48 | „utwórz plik .gitignore oraz plik readme.md” | `.gitignore` i `README.md` |
| 3 | 2026-10-24, 17:00 | „aplikacja ma realizować podstawową logikę biznesową oraz ma posiadać komunikację z bazą danych. Bazą danych może być SQLite” | Podział na moduły, baza SQLite przez SQLAlchemy, reguły biznesowe, testy |
| 4 | 2026-11-17, 21:03 | „Zrob podsumowanie tych promptow i zapisz to do pliku prompting.md…” | Ten plik |

## Szczegóły

### 1. Szkielet czatu (2026-10-24, 16:44)

Prompt w trybie planowania: najpierw powstał plan, a po jego zatwierdzeniu kod.

- `main.py`: FastAPI z czatem przez WebSocket (`/ws/{room}?username=...`), pokojami w pamięci
  (`general`, `projekt-alpha`, `projekt-beta`), historią ostatnich 100 wiadomości i adresami
  `GET/POST /rooms` oraz `GET /rooms/{room}/messages`.
- Interfejs w HTML i czystym JavaScripcie wbudowany w `main.py`: nick, lista pokoi, tworzenie pokoju.
- `requirements.txt`: `fastapi`, `uvicorn[standard]`.
- Sprawdzone szybkim testem `TestClient` (REST i przesyłanie wiadomości między dwoma klientami).

### 2. Pliki projektu (2026-10-24, 16:48)

- `.gitignore`: pliki tymczasowe Pythona, środowiska wirtualne, `.env`, `.idea/`, `.vscode/`, pliki systemowe.
- `README.md`: opis, uruchomienie, tabela API, format wiadomości, ograniczenia.

### 3. Logika biznesowa i baza danych (2026-10-24, 17:00)

- Podział na moduły: `database.py`, `models.py` (users, rooms, room_members, messages), `schemas.py`,
  `services.py` (logika biznesowa), `main.py` (API), `static/index.html` (interfejs).
- Reguły: walidacja nicku i nazwy pokoju, właściciel pokoju, pisanie tylko przez członków,
  limit długości wiadomości, usuwanie wiadomości przez autora lub właściciela, usuwanie pokoju tylko przez właściciela.
- Nowe adresy API: `POST /users`, `DELETE /rooms/{room}`, `GET /rooms/{room}/members`,
  `POST /rooms/{room}/join`, `POST /rooms/{room}/messages`, `DELETE /messages/{id}`; nick w nagłówku `X-Username`.
- Stronicowanie historii (`before_id`), licznik osób online.
- 11 testów pytest w `tests/` na osobnej bazie; `requirements-dev.txt`; aktualizacja README i `.gitignore` (`*.db`).

### 4. Podsumowanie promptów (2026-11-17, 21:03)

Utworzenie tego pliku.

## Uwagi

- Między 24.10 a 17.11 kod zmieniono poza tą sesją (m.in. podział na dwie bazy: `users.db` i `messages.db`).
  Tych zmian nie ma w tabeli, bo nie powstały z powyższych promptów.
- Pominięto komendy Claude Code, które nie były promptami (`/rename`, `/login`).
