# Etap 3 (OPS): plan wdrożenia – bezpieczny obraz Dockera i potok CI/CD

Dokument opisuje, **jak** zbudujemy i zautomatyzujemy wdrożenie CorporateChat w fazie 3 (`zalozenia.md`).
To plan, a nie gotowa implementacja. Część „Decyzje do podjęcia” zbiera to, co trzeba ustalić przed pisaniem kodu.

> **Stan realizacji (2026-12-14, prompt 62):** kroki 1–5 z sekcji 5 zrealizowane w kodzie, decyzje z sekcji 7 – według
> rekomendacji (distroless z Pythonem 3.13, budowanie + publikacja w GHCR bez wdrażania, SARIF w zakładce *Security*,
> próg `HIGH`+`CRITICAL` z poprawką). Pliki: `Dockerfile`, `.dockerignore`, `requirements.lock`, `healthcheck.py`,
> `.semgrepignore`, `.github/workflows/ci-cd.yml`, `.github/dependabot.yml`, `tests/test_container.py`,
> `tests/smoke_container.py`; opis w README („Docker”, „GitHub Actions”) i `testing.md`.
> Zmiany względem planu: zamiast czterech zmiennych ścieżek w obrazie – jedna `DATA_DIR` (Trivy uznawał
> `SECRET_KEY_FILE` w `ENV` za wyciek sekretu); `requirements.lock` uniwersalny (wszystkie platformy, Python 3.12+), więc
> testy w CI używają tych samych wersji co obraz; zamiast `/healthz` pomijanego przez kontrolę hosta – `healthcheck.py`
> wysyła nagłówek `Host` z `ALLOWED_HOSTS`; publikowany jest ten sam obraz, który przeszedł skan (artefakt), a SBOM
> i podpis dołącza cosign. Weryfikacja bramek celowymi błędami (sekcja 4, pkt 2) – po pierwszym przebiegu potoku.

Wymagania z `zalozenia.md` dla tej części:

- bezpieczny `Dockerfile`: zasada *rootless*, *multi-stage build*, okrojony obraz bazowy, *least privilege*;
- potok CI/CD w GitHub Actions, który **przed zbudowaniem obrazu** uruchamia narzędzia skanujące (np. Semgrep, Trivy).

Logiczna architektura sieciowa i opis środowiska chmurowego (podsieci, WAF, sekrety) to osobny punkt fazy 3.
Tutaj są tylko założenia, które z niego wynikają dla obrazu (sekcja 6).

---

## 1. Punkt wyjścia: co w aplikacji ma znaczenie dla kontenera

Przejrzałem kod pod kątem uruchamiania w kontenerze. Wnioski, które kształtują plan:

| Obserwacja | Gdzie | Konsekwencja dla obrazu |
|---|---|---|
| Serwer startuje przez `uvicorn.run(host="127.0.0.1")` | `main.py` (koniec pliku) | W kontenerze `127.0.0.1` jest nieosiągalne z zewnątrz. Potrzebna zmienna `HOST` (domyślnie nadal `127.0.0.1` lokalnie, `0.0.0.0` w obrazie). Zostawiamy `python main.py`, bo tam są już `ws_max_size` i `server_header=False`. Wywołanie `uvicorn` z CLI powielałoby te ustawienia |
| Trzy bazy SQLite i plik `.secret_key` domyślnie **obok kodu** | `database.py`, `security.py` | Kod w obrazie ma być tylko do odczytu, a dane na osobnym wolumenie `/data`. Ścieżki ustawimy w obrazie zmiennymi `USERS_DATABASE_URL`, `MESSAGES_DATABASE_URL`, `ARCHIVE_DATABASE_URL`, `SECRET_KEY_FILE`. Kod się nie zmienia |
| `chmod 0600` na plikach baz i klucza | `database.py`, `security.py` | Działa, o ile właścicielem `/data` jest użytkownik kontenera, nie root |
| Stan w pamięci procesu: połączenia WebSocket, limity zapytań | `main.py` (`ConnectionManager`, limitery) | **Jeden proces i jedna replika** (`--workers 1`). Skalowanie poziome wymagałoby Redisa i bazy sieciowej zamiast SQLite. Zapisujemy to jako ograniczenie |
| Archiwizacja co godzinę w tle | `main.py` (`archive_periodically`) | To samo: tylko jedna instancja, inaczej dwie archiwizowałyby równolegle |
| IP klienta: `request.client.host` | `main.py` (`client_ip`) | Za reverse proxy, WAF lub load balancerem każde IP to adres proxy. Ucierpiałyby `ADMIN_ALLOWED_NETWORKS`, limity prób logowania i dziennik audytu. Trzeba włączyć `proxy_headers` w uvicornie i ufać `X-Forwarded-For` **tylko** od adresu proxy (`FORWARDED_ALLOW_IPS`), nie od każdego |
| Ciasteczka `Secure` przy `COOKIE_SECURE=auto` tylko dla `https` | `main.py` | TLS kończy się na proxy, więc do kontenera przychodzi `http`. W obrazie ustawiamy `COOKIE_SECURE=1` |
| `ALLOWED_HOSTS` domyślnie `localhost,127.0.0.1` | `main.py` | Wymagana zmienna przy wdrożeniu (nazwa domeny). Obraz nie zgaduje |
| Klucz instalacyjny administratora wypisywany na `stderr` | `main.py` (`announce_setup_key`) | W kontenerze trafia do `docker logs`, a stamtąd często do zbiorczych logów chmury. Klucz jest jednorazowy i ważny 24 h, ale opiszemy bezpieczniejszą drogę: `docker exec … python main.py admin-key` po starcie i wyłączenie przekazywania logów na czas instalacji |
| Brak pliku `.dockerignore` | – | Bez niego `COPY . .` wciągnąłby do obrazu `users.db`, `messages.db`, `.secret_key`, `.venv`, `tests/`, `Screeny/`, `.git`. **To konkretny wyciek danych.** `.dockerignore` będzie listą dozwolonych plików, nie zakazanych |
| Zależności z natywnymi rozszerzeniami (`argon2-cffi`, `pydantic-core`, `uvloop`, `httptools`) | `requirements.txt` | Instalujemy gotowe koła (wheels) w etapie budującym. W obrazie końcowym nie ma kompilatora ani `pip` |
| Testy w CI na Pythonie 3.12 i 3.15 | `.github/workflows/tests.yml` | Obraz powinien mieć wersję Pythona, która jest testowana (sekcja 2.1) |

## 2. Dockerfile

### 2.1. Obraz bazowy

| Wariant | Co zawiera | Plusy | Minusy |
|---|---|---|---|
| **A. `gcr.io/distroless/python3-debian13:nonroot`** (rekomendowany) | Interpreter Python, glibc, certyfikaty CA. Bez powłoki, menedżera pakietów i `pip` | Najmniejsza powierzchnia ataku. Bez powłoki nie da się „wejść” do kontenera po przejęciu aplikacji. Wbudowany użytkownik `nonroot` (UID 65532). Mało CVE w skanach | Python w wersji z Debiana (13 → 3.13), więc do macierzy CI trzeba dodać 3.13. Debugowanie tylko przez wariant `:debug-nonroot`. `HEALTHCHECK` bez `curl`, przez Pythona |
| B. `python:3.12-slim` (Debian) z ręcznym utwardzeniem | Pełny Debian slim: `bash`, `apt`, `pip` | Ta sama wersja co w CI, łatwiej debugować | Więcej pakietów i CVE. `pip`, `apt` i powłokę trzeba usuwać i pilnować samemu |
| C. Chainguard / Wolfi `cgr.dev/chainguard/python` | Minimalny, często łatany | Bardzo mało CVE | Darmowy jest tylko tag `latest` (wersja Pythona „pływa”). Mniej znany prowadzącym |

Rekomendacja: **A**. W ocenie najważniejsze są wymogi „okrojony obraz bazowy” i *least privilege*, a distroless jest ich
podręcznikowym przykładem. Etap budujący to `python:3.13-slim-trixie` (ten sam Python i Debian co obraz końcowy,
więc koła binarne pasują). Oba obrazy są przypięte do **digestu** (`@sha256:…`), nie do taga, zgodnie z konwencją
z `tests.yml` (owasp.md A03). Aktualizacje proponuje Dependabot (sekcja 3.4).

Przy implementacji trzeba sprawdzić, że `python3-debian13` jest dostępny i ma Pythona 3.13. Jeśli nie, alternatywą
jest wariant B z tą samą listą utwardzeń.

### 2.2. Etapy (multi-stage build)

```
┌─ etap "builder" (python:3.13-slim-trixie@sha256:…) ────────────────────────┐
│ pip install --require-hashes --no-deps --target /install -r requirements.lock │
│ COPY kod (tylko lista z .dockerignore)                                       │
│ python -m compileall (bajtkod gotowy, bo system plików będzie tylko do odczytu) │
│ mkdir /data (właściciel 65532)                                               │
└──────────────────────────────────────────────────────────────────────────────┘
                     │ COPY --from=builder (tylko /install, /app, /data)
┌─ etap końcowy (distroless python3-debian13:nonroot@sha256:…) ──────────────┐
│ USER 65532:65532 · WORKDIR /app · VOLUME /data · EXPOSE 8000              │
│ ENTRYPOINT ["python3", "main.py"]                                         │
└──────────────────────────────────────────────────────────────────────────────┘
```

Szkic (do dopracowania przy implementacji):

```dockerfile
# syntax=docker/dockerfile:1
FROM python:3.13-slim-trixie@sha256:<digest> AS builder
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /src
COPY requirements.lock .
RUN pip install --require-hashes --no-deps --only-binary=:all: --target /install -r requirements.lock
COPY main.py database.py models.py schemas.py services.py security.py oidc.py ./
COPY static/ static/
RUN python -m compileall -q /src /install && mkdir -p /data

FROM gcr.io/distroless/python3-debian13:nonroot@sha256:<digest>
LABEL org.opencontainers.image.source="https://github.com/FranciszekRyszka/CorporateChat"
ENV PYTHONPATH=/opt/deps PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    HOST=0.0.0.0 PORT=8000 COOKIE_SECURE=1 \
    USERS_DATABASE_URL=sqlite:////data/users.db \
    MESSAGES_DATABASE_URL=sqlite:////data/messages.db \
    ARCHIVE_DATABASE_URL=sqlite:////data/archive.db \
    SECRET_KEY_FILE=/data/.secret_key
COPY --from=builder /install /opt/deps
COPY --from=builder /src /app
COPY --from=builder --chown=65532:65532 /data /data
WORKDIR /app
USER 65532:65532
VOLUME ["/data"]
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD ["python3", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/auth/config', timeout=2).status == 200 else 1)"]
ENTRYPOINT ["python3", "main.py"]
```

Do rozstrzygnięcia przy implementacji:

- `HEALTHCHECK` przechodzi przez `TrustedHostMiddleware` (`Host: 127.0.0.1`), więc `127.0.0.1` musi zostać
  w `ALLOWED_HOSTS` obok domeny. Prościej może być dodać lekki endpoint `/healthz` pomijany przez middleware hosta.
- Szkic kopiuje pliki `*.py` wymienione z nazwy. Przy implementacji zostawimy jedną z dwóch metod: listę w `Dockerfile`
  albo `.dockerignore` w trybie „wszystko zabronione poza…”. Druga warstwa ochrony to test w potoku: obraz nie zawiera
  `*.db`, `.secret_key`, `tests/`.

### 2.3. Least privilege: lista kontrolna

Obraz:

- [ ] użytkownik inny niż root (`USER 65532`, numerycznie, żeby `runAsNonRoot` w Kubernetesie dało się sprawdzić);
- [ ] brak powłoki, `pip`, `apt`, kompilatora i narzędzi sieciowych w obrazie końcowym;
- [ ] kod i zależności należą do roota i są **tylko do odczytu** dla użytkownika aplikacji. Zapisywalne jest tylko `/data`;
- [ ] obrazy bazowe przypięte do digestu;
- [ ] zależności zainstalowane z **hashami** (`--require-hashes`). Plik `requirements.lock` generuje `pip-compile --generate-hashes`
      (dziś `requirements.txt` przypina wersje, ale nie hashe – owasp.md A03-1);
- [ ] brak sekretów w warstwach: `SECRET_KEY` i sekret OIDC tylko w czasie uruchomienia, nigdy jako `ARG` lub `ENV` w `Dockerfile`;
- [ ] etykiety OCI (`source`, `revision`, `created`) dla śledzenia pochodzenia.

Uruchomienie (dokumentujemy w README i używamy w teście dymnym w potoku):

```bash
docker run --read-only --tmpfs /tmp:size=16m \
  --cap-drop ALL --security-opt no-new-privileges \
  --pids-limit 256 --memory 512m --cpus 1 \
  -v corporatechat-data:/data -p 127.0.0.1:8000:8000 \
  -e ALLOWED_HOSTS=chat.firma.pl,127.0.0.1 -e SECRET_KEY=… \
  -e FORWARDED_ALLOW_IPS=<adres proxy> \
  ghcr.io/franciszekryszka/corporatechat:<sha>
```

Port 8000 jest powyżej 1024, więc `NET_BIND_SERVICE` nie jest potrzebne i można zdjąć wszystkie uprawnienia (capabilities).

Argon2id zużywa 64 MiB na każde hashowanie. Przy limicie `--memory 512m` jednocześnie zmieści się kilka logowań.
Ten limit współgra z limiterem prób logowania z fazy 2.

### 2.4. Drobne zmiany w kodzie aplikacji

Tylko konfiguracja, bez zmian w logice:

1. `HOST` (domyślnie `127.0.0.1`, więc lokalne uruchamianie się nie zmienia) i `FORWARDED_ALLOW_IPS` w `uvicorn.run`
   (`proxy_headers=True`, `forwarded_allow_ips=…`). Domyślnie pusto, czyli nagłówkom proxy nie ufamy.
2. Opcjonalnie `/healthz` (patrz 2.2).
3. Testy: `HOST` i `FORWARDED_ALLOW_IPS` (sfałszowany `X-Forwarded-For` z niezaufanego adresu jest ignorowany, z zaufanego
   jest używany, w tym przez `ADMIN_ALLOWED_NETWORKS`).

## 3. Potok CI/CD (GitHub Actions)

### 3.1. Kolejność: najpierw skan, potem budowanie

```
push / pull_request
   │
   ├─ testy (3.12, 3.13*, 3.15)       ─┐  istniejący tests.yml (*nowa wersja – ta z obrazu)
   ├─ audyt-zaleznosci (pip-audit)     │  istniejący
   └─ skan-kodu (NOWY)                 │
        ├─ Semgrep (SAST)              │
        ├─ Trivy fs: zależności, sekrety, błędna konfiguracja (Dockerfile, YAML)
        └─ Hadolint (Dockerfile)       │
                                       ▼  needs: wszystkie powyższe zielone
                          obraz (NOWY): build → Trivy image → test dymny
                                       │
                                       ▼  tylko push do main (nie PR)
                          publikacja: GHCR + SBOM + provenance + podpis cosign
```

„Przed zbudowaniem obrazu” realizuje `needs:`. Zadanie `obraz` w ogóle nie startuje, jeśli skan kodu albo testy
znajdą problem. Dodatkowo obraz jest skanowany **po** zbudowaniu, a przed publikacją. Skan kodu nie widzi pakietów
systemowych obrazu bazowego, a skan obrazu widzi.

### 3.2. Narzędzia i progi

| Narzędzie | Co sprawdza | Kiedy potok się zatrzymuje | Wynik |
|---|---|---|---|
| **Semgrep** (`p/python`, `p/owasp-top-ten`, `p/xss`, `p/javascript`, `p/dockerfile`, `p/github-actions`) | SAST kodu Pythona, JS (`static/*.js` – XSS: `innerHTML`, `eval`) i definicji workflow (wstrzykiwanie `${{ }}` do `run:`) | Każde znalezisko o ważności `ERROR`. Wyjątki tylko komentarzem `nosemgrep` z uzasadnieniem | SARIF → zakładka *Security → Code scanning* |
| **Trivy `fs`** | Podatne zależności (`requirements*.txt`), sekrety w repozytorium, błędna konfiguracja `Dockerfile` | `HIGH`/`CRITICAL` z dostępną poprawką (`--ignore-unfixed`); każdy sekret | SARIF + tabela w logu |
| **Hadolint** | Dobre praktyki `Dockerfile` (przypięte wersje, `USER`, brak `latest`) | Poziom `warning` i wyżej | SARIF |
| **pip-audit** (istniejący) | Zależności Pythona w bazie PyPI / OSV | Każda znana podatność | Log |
| **Trivy `image`** | Pakiety systemowe i Pythona **w zbudowanym obrazie** | `HIGH`/`CRITICAL` z poprawką. Plik `.trivyignore` z datą wygaśnięcia i uzasadnieniem dla świadomie zaakceptowanych | SARIF + artefakt |
| **Test dymny** | Kontener z flagami z 2.3: start, `GET /` = 200, nagłówki CSP, `whoami` ≠ root (`docker inspect` → `User`), zapis tylko w `/data`, brak `*.db` / `.secret_key` / `tests/` w obrazie, WebSocket | Każdy błąd | Log |

Semgrep i Trivy częściowo pokrywają się z pip-audit i testami statycznymi XSS z fazy 2. To celowe: różne narzędzia
mają różne bazy reguł, a raport fazy 3 pokaże, co które wykryło.

### 3.3. Bezpieczeństwo samego potoku

- Akcje przypięte do pełnych SHA (konwencja z `tests.yml`), obrazy narzędzi (Semgrep, Trivy) do digestu.
  Przy skanerach ma to szczególne znaczenie: działają z dostępem do kodu i tokenu.
- `permissions:` minimalne **na zadanie**: domyślnie `contents: read`, `security-events: write` tylko dla wysyłki SARIF,
  `packages: write` i `id-token: write` tylko w zadaniu publikacji.
- Publikacja **tylko** z `push` do `main`. PR-y (także z forków) budują i skanują obraz, ale nie mają uprawnień do rejestru.
- Bez `pull_request_target` i bez wstawiania `${{ github.event.* }}` bezpośrednio do `run:` (przez `env:`, jak dziś).
- Tagi obrazu: `sha-<commit>` (niezmienny, ten wdrażamy) i `main` (wskaźnik ostatniej wersji). Bez `latest`.
- `docker/build-push-action` z `provenance: mode=max` i `sbom: true` (atestacje SLSA i SBOM dołączone do obrazu)
  plus podpis **cosign keyless** (OIDC GitHub, bez kluczy do przechowywania). Środowisko docelowe może weryfikować
  podpis przed uruchomieniem.
- `concurrency` jak w `tests.yml`. Cache warstw `type=gha`.

### 3.4. Utrzymanie

- **Dependabot** (`.github/dependabot.yml`) dla `github-actions`, `docker` (digesty obrazów bazowych) i `pip`, raz w tygodniu.
  Każda propozycja przechodzi pełny potok.
- Cotygodniowy `schedule:` ze skanem Trivy **opublikowanego** obrazu. Nowe CVE pojawiają się także w obrazie, którego
  nikt nie zmieniał.

### 3.5. Układ plików

| Plik | Zawartość |
|---|---|
| `Dockerfile` | Sekcja 2 |
| `.dockerignore` | Lista dozwolonych plików |
| `requirements.lock` | Zależności produkcyjne z hashami (`pip-compile --generate-hashes`) |
| `.github/workflows/tests.yml` | Istniejące testy + Python 3.13 w macierzy |
| `.github/workflows/obraz.yml` (nowy) | `skan-kodu` → `obraz` → `publikacja`. Wywołuje `tests.yml` przez `workflow_call`, żeby `needs:` obejmowało testy bez ich dublowania |
| `.github/dependabot.yml` | Sekcja 3.4 |
| `.trivyignore`, `.semgrepignore` | Świadome wyjątki z uzasadnieniem (na start puste; `.semgrepignore` pomija `tests/`) |
| `dokumentacja/testing.md`, `README.md` | Opis potoku, uruchomienie kontenera, zmienne |

## 4. Weryfikacja

1. **Lokalnie** (wymaga Dockera, którego na tym Macu teraz nie ma – patrz „Decyzje”): `docker build`, `hadolint`, `trivy image`,
   uruchomienie z flagami z 2.3, logowanie, czat w przeglądarce, panel administratora z kluczem z `docker exec … admin-key`.
2. **W potoku:** celowe błędy na osobnej gałęzi, żeby udowodnić, że bramki działają. Tak samo w fazie 2 sprawdzaliśmy,
   że testy wykrywają luki (`testing.md`, „Weryfikacja samych testów”):
   - `innerHTML` w `app.js` → Semgrep zatrzymuje potok;
   - starsza wersja zależności ze znanym CVE → Trivy fs / pip-audit;
   - `USER root` albo `FROM python:latest` → Hadolint / Trivy misconfig;
   - wpisany „sekret” (testowy token) → Trivy secret;
   - obraz bazowy ze znanym CVE → Trivy image, brak publikacji.
3. Wyniki i zrzuty z zakładek *Actions* i *Security* trafią do dokumentacji (raport fazy 3, katalog `Screeny/Etap3_*`).

## 5. Kolejność prac

1. `requirements.lock` z hashami, `.dockerignore`, `HOST` / `FORWARDED_ALLOW_IPS` (+ testy).
2. `Dockerfile` (wariant A), lokalne budowanie i test dymny.
3. Zadanie `skan-kodu` (Semgrep, Trivy fs, Hadolint) i obsługa znalezisk, które pojawią się przy pierwszym uruchomieniu.
   Spodziewam się kilku do przejrzenia, np. reguł o `subprocess` w testach albo o SQL w testach z `text()`.
4. Zadania `obraz` (build, Trivy image, test dymny) i `publikacja` (GHCR, SBOM, provenance, cosign).
5. Dependabot, cotygodniowy skan, dokumentacja, weryfikacja bramek z sekcji 4.

Każdy krok to osobny commit, żeby historia pokazywała, co wprowadziło który mechanizm.

## 6. Założenia przekazywane do architektury sieciowej

Szczegóły będą w osobnym dokumencie. Z perspektywy obrazu:

- jedna replika aplikacji z trwałym dyskiem (`/data`). SQLite **nie** na sieciowym systemie plików (NFS/EFS), bo blokady plików
  są tam zawodne. Kopie zapasowe `/data` (w tym osobno `archive.db`);
- ruch z internetu tylko przez load balancer / reverse proxy z TLS i WAF w podsieci publicznej. Kontener w podsieci
  prywatnej, bez publicznego IP;
- proxy musi przepuszczać WebSocket (`Upgrade`) i podawać `X-Forwarded-For` / `X-Forwarded-Proto`. Jego adres trafia do
  `FORWARDED_ALLOW_IPS`;
- `/admin` dodatkowo ograniczone do sieci firmowej (`ADMIN_ALLOWED_NETWORKS` i/lub reguła WAF);
- `SECRET_KEY` i sekret klienta OIDC z menedżera sekretów chmury (np. Azure Key Vault, AWS Secrets Manager) jako zmienne
  w czasie uruchomienia. Nigdy w obrazie, repozytorium ani zmiennych potoku poza GitHub Secrets;
- logi kontenera (w tym dziennik audytu JSON `corporatechat.audit`) do usługi logów chmury lub SIEM. Patrz uwaga o kluczu instalacyjnym w sekcji 1.

## 7. Decyzje do podjęcia

| # | Pytanie | Rekomendacja |
|---|---|---|
| 1 | Obraz bazowy: distroless (A), `python:slim` (B) czy Chainguard (C)? | **A**, z Pythonem 3.13 dodanym do macierzy testów |
| 2 | Czy potok ma tylko budować i publikować obraz w GHCR, czy też **wdrażać** do konkretnej chmury? | Na teraz budowanie + publikacja. Wdrożenie po zaprojektowaniu architektury sieciowej i wyborze dostawcy. Do tego potrzebne konto chmurowe i federacja OIDC GitHub → chmura, bez stałych kluczy |
| 3 | Lokalny Docker na macOS (Docker Desktop, OrbStack lub Colima) do testów przed pushem? | Tak – OrbStack albo Colima (lżejsze). Bez tego obraz da się sprawdzić tylko w GitHub Actions |
| 4 | Wyniki skanów w zakładce *Security* (SARIF)? Repozytorium jest publiczne, więc code scanning jest dostępny bez opłat, ale znaleziska są widoczne dla każdego | Tak. To jawny projekt zaliczeniowy, a zakładka dobrze dokumentuje działanie bramek |
| 5 | Próg Trivy: `CRITICAL` czy `HIGH`+`CRITICAL` (tylko z dostępną poprawką)? | `HIGH`+`CRITICAL`, `--ignore-unfixed` |
