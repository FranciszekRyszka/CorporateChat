# Historia promptów – CorporateChat

Podsumowanie promptów wysłanych do Claude Code (model Claude Opus 5.5) podczas tworzenia projektu.
Godziny są w czasie lokalnym, odczytane z zapisu sesji (z dokładnością do minuty).

| # | Data i godzina | Prompt | Efekt |
|---|---|---|---|
| 1 | 2026-10-24, 16:44 | „Napisz działającą aplikację w pythonie, wykorzystującą FastAPI, która będzie działać jako prosty czat tekstowy z podziałem na pokoje projektowe. Zrób to jako szybki kod (Draft/MVP)” | Plan MVP, potem jednoplikowa aplikacja `main.py` + `requirements.txt` |
| 2 | 2026-10-24, 16:48 | „utwórz plik .gitignore oraz plik readme.md” | `.gitignore` i `README.md` |
| 3 | 2026-10-24, 17:00 | „aplikacja ma realizować podstawową logikę biznesową oraz ma posiadać komunikację z bazą danych. Bazą danych może być SQLite” | Podział na moduły, baza SQLite przez SQLAlchemy, reguły biznesowe, testy |
| 4 | 2026-11-14, 19:14 | „przy próbie uruchomienia kodu, wyskakuje mi komunikat o braku modułu services. Zainstalowałem requirements.txt” | Diagnoza: modułów `services`, `database`, `models`, `schemas` nie ma w repozytorium |
| 5 | 2026-11-14, 19:28 | „napisz je od nowa wszystkie brakujace pliki” | Odtworzone moduły, `static/index.html`, 17 testów |
| 6 | 2026-11-14, 19:31 | „ERROR: [Errno 48] error while attempting to bind on address ('127.0.0.1', 8000): address already in use” | Port blokował testowy serwer z promptu 5; zatrzymany ręcznie |
| 7 | 2026-11-14, 19:33 | „zrob commit” | Commit `fe64ad6` na gałęzi `dodanie-brakujacych-modulow` |
| 8 | 2026-11-14, 19:35 | „scal z main i wypchnij” | Scalenie z `main` i push |
| 9 | 2026-11-15, 15:21 | „chciałbym, żeby ta aplikacja miała dwie bazy danych…” | Podział na `users.db` i `messages.db`, 20 testów |
| 10 | 2026-11-15, 15:26 | „zrób commit i wypchnij” | Commit `ef2e9a1` na `main` i push |
| 11 | 2026-11-15, 15:27 | „usuń stary plik chat.db” | Usunięty `chat.db` |
| 12 | 2026-11-15, 15:27 | „usuń gałąź dodanie-brakujacych-modulow” | Usunięta lokalna gałąź |
| 13 | 2026-11-17, 21:03 | „Zrob podsumowanie tych promptow i zapisz to do pliku prompting.md…” | Ten plik |
| 14 | 2026-11-17, 21:21 | „sprawdz plik prompting.md ktory dotyczy historii promptow dla tego projektu. Porownaj go ze stanem obecnej sesji i ewentualnie dopisz dodatkowe rzeczy…” | Dopisane wpisy 4–12 i 14 |
| 15 | 2026-11-17, 21:32 | „Zachowuj się jak Red Teamer/specjalista od cyberbezpieczeństwa z 10 letnim doswiadczeniem. Przeprowadz statyczna analize kodu (SAST) i wskaz luki z listy OWASP Top 10…” | Raport `owasp.md`: 22 znaleziska w 10 kategoriach OWASP Top 10:2025, potwierdzone PoC |
| 16 | 2026-11-27, 18:08 | „Na podstawie pliku owasp.md przygotuj automatyczne testy np. w pythonie. Weź pod uwagę również możliwosc ataków typu Cross-Site Scripting (XSS)…” | 126 testów bezpieczeństwa (`test_security_owasp.py`, `test_security_xss.py`), w tym XSS w przeglądarce (Playwright) |
| 17 | 2026-11-27, 18:23 | „Jak mogę testować tą aplikację ze znacznikiem browser? Czy przy takim tescie aplikacja powinna być uruchomiona?” | Instrukcja uruchamiania testów `-m browser`; aplikacji nie trzeba uruchamiać |
| 18 | 2026-11-27, 18:25 | „dodaj poprzednią wiadomosc do prompting.md” | Dopisane wpisy 17 i 18 |
| 19 | 2026-11-27, 18:26 | „chce, zebys przetestowal ta aplikacje tymi testami, zarowno browser jak i security. Jezeli sa jeszcze inne testy, chcialbym, zebys je rowniez wykonal…” | Uruchomione wszystkie testy: 113 passed, 33 xfailed (otwarte luki), 0 failed |
| 20 | 2026-11-27, 18:30 | „Zapisz wszystkie niezbędne informacje do pliku testing.md, wraz z informacjami o wykonanych testach. Zapisz tą wiadomosc, jak i kazda następną do pliku prompting.md” | Plik `testing.md` |
| 21 | 2026-11-28, 14:54 | „Utwórz katalog dokumentacja. Przenieś pliki owasp.md, prompting.md, testing.md oraz zalozenia.md do katalogu dokumentacja…” | Pliki `.md` w katalogu `dokumentacja/`, commit |

## Szczegóły

### 1. Szkielet czatu (2026-10-24, 16:44)

System: Windows.

Prompt w trybie planowania: najpierw powstał plan, a po jego zatwierdzeniu kod.

- `main.py`: FastAPI z czatem przez WebSocket (`/ws/{room}?username=...`), pokojami w pamięci
  (`general`, `projekt-alpha`, `projekt-beta`), historią ostatnich 100 wiadomości i adresami
  `GET/POST /rooms` oraz `GET /rooms/{room}/messages`.
- Interfejs w HTML i czystym JavaScripcie wbudowany w `main.py`: nick, lista pokoi, tworzenie pokoju.
- `requirements.txt`: `fastapi`, `uvicorn[standard]`.
- Sprawdzone szybkim testem `TestClient` (REST i przesyłanie wiadomości między dwoma klientami).

### 2. Pliki projektu (2026-10-24, 16:48)

System: Windows.

- `.gitignore`: pliki tymczasowe Pythona, środowiska wirtualne, `.env`, `.idea/`, `.vscode/`, pliki systemowe.
- `README.md`: opis, uruchomienie, tabela API, format wiadomości, ograniczenia.

### 3. Logika biznesowa i baza danych (2026-10-24, 17:00)

System: Windows.

- Podział na moduły: `database.py`, `models.py` (users, rooms, room_members, messages), `schemas.py`,
  `services.py` (logika biznesowa), `main.py` (API), `static/index.html` (interfejs).
- Reguły: walidacja nicku i nazwy pokoju, właściciel pokoju, pisanie tylko przez członków,
  limit długości wiadomości, usuwanie wiadomości przez autora lub właściciela, usuwanie pokoju tylko przez właściciela.
- Nowe adresy API: `POST /users`, `DELETE /rooms/{room}`, `GET /rooms/{room}/members`,
  `POST /rooms/{room}/join`, `POST /rooms/{room}/messages`, `DELETE /messages/{id}`; nick w nagłówku `X-Username`.
- Stronicowanie historii (`before_id`), licznik osób online.
- 11 testów pytest w `tests/` na osobnej bazie; `requirements-dev.txt`; aktualizacja README i `.gitignore` (`*.db`).

### 4. Brak modułu `services` (2026-11-14, 19:14)

System: macOS.

- Przyczyna: w commicie `5b00da2` trafiły do repozytorium tylko `main.py`, `README.md`, `requirements.txt`
  i `.gitignore`. Moduły z promptu 3 (`services.py`, `database.py`, `models.py`, `schemas.py`),
  `static/index.html`, `tests/` i `requirements-dev.txt` nie zostały zacommitowane.
- Bez zmian w kodzie; zaproponowane skopiowanie plików z innego komputera albo napisanie ich od nowa.

### 5. Odtworzenie brakujących plików (2026-11-14, 19:28)

System: macOS.

- Pliki napisane od nowa na podstawie `main.py` i README (`main.py` bez zmian):
  `database.py`, `models.py`, `schemas.py`, `services.py`, `static/index.html`.
- Interfejs: opisy pokoi, usuwanie pokoju, lista członków ze statusem online, „Załaduj starsze”, usuwanie wiadomości.
- 17 testów pytest (REST i WebSocket) na tymczasowej bazie; `requirements-dev.txt` (`pytest`, `httpx`), `pytest.ini`.
- Sprawdzone uruchomieniem `python main.py`.

### 6. Zajęty port 8000 (2026-11-14, 19:31)

System: macOS.

- Port zajmował testowy serwer uruchomiony przy prompcie 5: `pkill -f "python main.py"` go nie zatrzymał,
  bo na macOS proces nazywa się `Python`.
- Zatrzymanie procesu przez Claude zablokowały uprawnienia; użytkownik zamknął go ręcznie (`kill`).

### 7–8. Commit i scalenie (2026-11-14, 19:33 i 19:35)

System: macOS.

- Commit `fe64ad6` „Dodanie brakujących modułów, interfejsu i testów” na gałęzi `dodanie-brakujacych-modulow`.
- Scalenie z `main` (fast-forward) i push na GitHub.

### 9. Dwie bazy danych (2026-11-15, 15:21)

System: macOS.

Przed zmianą Claude zapytał, czy zachować opisy, właścicieli i członkostwo pokoi (wymaga to trzeciej tabeli
w pierwszej bazie). Wybrano zachowanie wszystkich funkcji.

- `users.db` (`USERS_DATABASE_URL`): `users`, `rooms`, `room_members`.
- `messages.db` (`MESSAGES_DATABASE_URL`): `messages` z `user_id`, `room_id`, treścią i czasem wysłania (`created_at`).
- `database.py`: dwa silniki i jedna sesja kierująca modele do właściwej bazy.
- `user_id` i `room_id` w `messages` nie są kluczami obcymi; `services.py` przy usuwaniu pokoju
  jawnie usuwa jego wiadomości z drugiej bazy.
- 3 nowe testy podziału baz (razem 20); aktualizacja README (tabela baz, ograniczenie: brak wspólnej transakcji).
- Bez migracji danych z dawnego `chat.db`.

### 10–12. Commit i porządki (2026-11-15, 15:26–15:27)

System: macOS.

- Commit `ef2e9a1` „Podział danych na dwie bazy: użytkownicy i wiadomości” bezpośrednio na `main` i push.
- Usunięty `chat.db` (dane testowe: 2 użytkowników, 4 wiadomości; nieużywany po prompcie 9).
- Usunięta scalona gałąź `dodanie-brakujacych-modulow` (istniała tylko lokalnie).

### 13. Podsumowanie promptów (2026-11-17, 21:03)

System: Windows.

Utworzenie tego pliku.

### 14. Uzupełnienie historii (2026-11-17, 21:21)

System: macOS.

Porównanie pliku z sesją na macOS i dopisanie wpisów 4–12 oraz tego wpisu.

### 15. Analiza bezpieczeństwa SAST (2026-11-17, 21:32)

System: Windows.

- Ręczny przegląd kodu (commit `772c89b`) w roli red teamera, klasyfikacja według OWASP Top 10:2025
  (z odpowiednikami z 2021) i CWE, z oceną krytyczności, miejscem w kodzie, PoC i zaleceniem naprawy.
- Znaleziska potwierdzone lokalnym PoC (`TestClient` na tymczasowych bazach, bez zmian w kodzie i w `users.db` / `messages.db`).
- Najważniejsze: brak uwierzytelniania (tożsamość z nagłówka `X-Username`), usunięcie pokoi domyślnych
  nickiem `system` (wbrew README), odczyt wszystkich pokoi bez logowania, Cross-Site WebSocket Hijacking,
  DNS rebinding, brak rate limitingu, wyścig zwracający błąd 500.
- Wyniki negatywne: brak SQL Injection, XSS i path traversal.
- Plan naprawy w kolejności priorytetów.

### 16. Automatyczne testy bezpieczeństwa (2026-11-27, 18:08)

System: Windows.

- `tests/test_security_owasp.py` (45 testów): po jednym teście na każde znalezisko z `owasp.md`, z identyfikatorem
  w nazwie. Testy sprawdzają zachowanie bezpiecznej aplikacji; 33 testy otwartych luk oznaczone `xfail(strict=True)`,
  więc po naprawie luki pytest zgłosi `XPASS` i przypomni o zdjęciu znacznika.
- `tests/test_security_xss.py` (81 testów): XSS w wiadomościach (REST i WebSocket), opisie pokoju, nicku, nazwie pokoju
  i odbitych błędach; statyczne wyszukiwanie niebezpiecznych miejsc w JS (`innerHTML`, `eval`, `insertAdjacentHTML` itd.);
  testy w prawdziwej przeglądarce (Playwright na Edge): historia, wiadomości na żywo, opis pokoju, „Załaduj starsze”.
- Wynik: 113 testów przechodzi, 33 `xfailed` (otwarte luki). Brak podatności XSS.
- Weryfikacja testów: każdy `xfail` zawodzi na asercji wykrywającej lukę (`--runxfail`); celowo wprowadzony XSS
  (wiadomość i opis pokoju wstawiane jako HTML, w kopii projektu) testy wykryły w analizie statycznej i w przeglądarce.
- `playwright` w `requirements-dev.txt`, znaczniki `security` i `browser` w `pytest.ini`, sekcja w README.
- Bez zmian w kodzie aplikacji.

### 17. Uruchamianie testów przeglądarkowych (2026-11-27, 18:23)

System: Windows.

Pytanie, bez zmian w plikach. Odpowiedź:

- Uruchomienie: `python -m pytest -m browser -v` (4 testy), pojedynczy test przez `-k`, np. `-k websocket`.
- Aplikacji nie trzeba uruchamiać: fixture `live_server` w `tests/test_security_xss.py` dla każdego testu
  czyści tymczasowe bazy, startuje własny serwer Uvicorn na losowym wolnym porcie i zatrzymuje go po teście.
  Działająca aplikacja na porcie 8000 nie przeszkadza, a `users.db` i `messages.db` pozostają nietknięte.
- Przeglądarka: Chromium z Playwrighta, a gdy go nie ma – Edge lub Chrome; na macOS może być potrzebne
  `python -m playwright install chromium`. Bez przeglądarki testy są pomijane (`skipped`, widać je z `-rs`).
- Podgląd w oknie: zmienna `PWDEBUG=1` (okno przeglądarki i Playwright Inspector, krokowanie przyciskiem „Resume”).

### 18. Dopisanie pytania do historii (2026-11-27, 18:25)

System: Windows.

Dopisanie wpisów 17 i 18.

### 19. Uruchomienie wszystkich testów (2026-11-27, 18:26)

System: Windows.

Bez zmian w kodzie. Wyniki:

| Grupa | Polecenie | Wynik |
|---|---|---|
| Przeglądarkowe (XSS, Playwright na Edge) | `python -m pytest -m browser` | 4 passed |
| Bezpieczeństwa bez przeglądarki | `python -m pytest -m "security and not browser"` | 89 passed, 33 xfailed |
| Funkcjonalne (`test_api.py`, `test_databases.py`, `test_websocket.py`) | `python -m pytest -m "not security"` | 20 passed |
| Całość | `python -m pytest` | 113 passed, 33 xfailed, 0 failed |

- Brak podatności XSS (wszystkie testy XSS, w tym przeglądarkowe, przechodzą).
- 33 `xfailed` to luki z `owasp.md`, które nadal są otwarte (A01–A10, m.in. brak uwierzytelniania i usunięcie
  pokoju domyślnego nickiem `system`); żadna nie została naprawiona od czasu raportu.

### 20. Dokumentacja testów (2026-11-27, 18:30)

System: Windows.

- `testing.md`: szybki start i tabela poleceń, struktura testów (146 w 5 plikach), izolacja baz testowych,
  konwencja `xfail` dla otwartych luk i jak czytać wyniki, tabela testów OWASP z mapowaniem na `owasp.md`
  i statusem, testy XSS w trzech warstwach, działanie testów przeglądarkowych i podgląd (`PWDEBUG`),
  weryfikacja samych testów (`--runxfail`, testy mutacyjne), wyniki z wersjami środowiska, historia uruchomień.
- Od tego promptu każdy kolejny prompt jest dopisywany do `prompting.md`.

### 21. Katalog dokumentacja (2026-11-28, 14:54)

System: macOS.

- Nowy katalog `dokumentacja/`; przeniesione do niego (`git mv`) `owasp.md`, `prompting.md`, `testing.md`
  i `zalozenia.md`. `README.md` zostaje w głównym katalogu.
- Treść przeniesionych plików bez zmian (poza tym wpisem); pliki nie miały względnych linków, więc nic się nie zepsuło.
- Commit z wiadomością „Przeniesienie plików md do katalogu dokumentacja w celu zwiększenia przejrzystości repozytorium”.

## Uwagi

- Prompty 1–3, 13, 15–20 wykonano na Windows, a prompty 4–12, 14 i 21 w osobnej sesji Claude Code na macOS.
- Pominięto komendy Claude Code, które nie były promptami (`/rename`, `/login`).
