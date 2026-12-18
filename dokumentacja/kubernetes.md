# Kubernetes i wysoka dostępność: czy CorporateChat może przetrwać awarię serwera?

Pytanie: czy da się uruchomić CorporateChat w Kubernetesie tak, żeby usługa działała dalej, gdy jeden serwer
lub kontener przestanie działać? Taka konfiguracja wymaga replikacji danych. Czy trzeba wtedy zmienić bazę danych?

**Krótka odpowiedź:** tak, Kubernetes jest możliwy, ale **prawdziwa wysoka dostępność (kilka działających replik)
wymaga zmiany bazy danych z SQLite na serwerową, np. PostgreSQL**. Równie ważne, choć mniej oczywiste: aplikacja
trzyma część stanu w pamięci procesu (połączenia czatu, limity zapytań, konfigurację SSO). Ten stan też trzeba
wyprowadzić na zewnątrz, inaczej nawet ze wspólną bazą repliki nie będą działać poprawnie.

Dokument uzupełnia `implementacja.md` (obraz i potok CI/CD) – tamten plan zakłada jedną replikę i SQLite.

---

## 1. Dlaczego SQLite nie wystarczy przy kilku replikach

SQLite to biblioteka zapisująca bazę do **lokalnego pliku**. Nie ma serwera, przez który łączyłoby się kilka procesów na różnych maszynach.

| Pomysł | Dlaczego nie działa |
|---|---|
| Kilka podów, każdy z własnym plikiem `users.db` | Każdy pod ma inne dane: konto założone na jednym nie istnieje na drugim, wiadomości się rozjeżdżają |
| Kilka podów, jeden wolumen sieciowy (NFS, EFS, Azure Files) z tym samym plikiem | Dokumentacja SQLite odradza to wprost: blokady plików na sieciowych systemach plików są zawodne, a skutkiem może być **uszkodzenie bazy**. Ponadto wolumeny `ReadWriteOnce` (dyski blokowe) da się podłączyć tylko do jednego węzła |
| Replikacja pliku (np. Litestream do S3) | Litestream to **kopia zapasowa** (ciągła, co kilka sekund), a nie replikacja do pracy kilku instancji. Odtwarzanie po awarii jest szybkie, ale zapis nadal robi jedna instancja |

Istnieją rozproszone warianty SQLite (rqlite, dqlite, LiteFS – Raft lub replikacja z jednym zapisującym). Na tle
PostgreSQL to rozwiązania niszowe:

- inny sposób łączenia (rqlite przez HTTP, więc SQLAlchemy wymaga osobnego sterownika);
- przy LiteFS zapis nadal tylko na jednym węźle (przekierowanie zapisów);
- mniej narzędzi, mniej doświadczenia w zespołach i mniej usług zarządzanych w chmurze.

Do projektu zaliczeniowego to więcej ryzyka niż korzyści.

## 2. Trzy możliwe poziomy

### Poziom 0 – jedna replika z automatycznym odtworzeniem (bez zmiany bazy)

- `StatefulSet` z `replicas: 1`, dysk `PersistentVolumeClaim` (blokowy, replikowany przez dostawcę chmury w obrębie strefy).
- Kubernetes sam restartuje kontener po awarii aplikacji (`livenessProbe`). Gdy padnie węzeł, przenosi poda na inny
  i podłącza ten sam dysk.
- Litestream jako kontener pomocniczy (sidecar) wysyła zmiany baz do magazynu obiektów (S3, Azure Blob). Chroni to przed utratą dysku
  lub strefy.

| | |
|---|---|
| Przerwa przy awarii kontenera | kilka sekund (restart) |
| Przerwa przy awarii węzła | **kilka minut** – Kubernetes czeka, aż uzna węzeł za niedostępny, a potem odłącza i podłącza dysk |
| Utrata danych | przy awarii węzła brak (ten sam dysk); przy utracie dysku – ostatnie sekundy (Litestream) |
| Zmiany w kodzie | żadne |

To **nie jest** wysoka dostępność w ścisłym sensie: jest jeden punkt awarii, a w czasie przełączenia usługa nie działa.
Za to jest tanio i prosto, a dla wewnętrznego czatu przerwa rzędu minut po awarii serwera bywa akceptowalna.

### Poziom 1 – kilka replik aplikacji + PostgreSQL z replikacją (rekomendowany docelowo)

```
                 Ingress / load balancer (TLS, WAF, WebSocket)
                    │              │              │
              ┌─────▼────┐   ┌─────▼────┐   ┌─────▼────┐
              │ pod czatu│   │ pod czatu│   │ pod czatu│   Deployment, replicas: 3,
              │  (bez    │   │  (bez    │   │  (bez    │   różne węzły / strefy
              │  danych) │   │  danych) │   │  danych) │   (topologySpreadConstraints)
              └──┬────┬──┘   └──┬────┬──┘   └──┬────┬──┘
                 │    └─────────┼────┴─────────┼────┐
                 ▼              ▼              ▼    ▼
        ┌──────────────────────────────┐   ┌──────────────────┐
        │ PostgreSQL: główny + standby │   │ Redis (Sentinel / │
        │ (replikacja strumieniowa,    │   │ usługa zarządzana)│
        │ automatyczne przełączenie)   │   │ pub/sub + limity  │
        └──────────────────────────────┘   └──────────────────┘
```

- Pody aplikacji są **bezstanowe**, więc każdy może obsłużyć każde żądanie, a awaria jednego nie przerywa usługi
  (poza połączeniami WebSocket na tym podzie – przeglądarka łączy się ponownie).
- PostgreSQL z repliką w drugiej strefie i automatycznym przełączeniem. Dwie drogi:
  - **usługa zarządzana** (Azure Database for PostgreSQL z HA strefowym, AWS RDS Multi-AZ, Cloud SQL HA) – **rekomendowana**:
    dostawca odpowiada za replikację, przełączanie, kopie i łatki;
  - operator w klastrze (np. CloudNativePG) – pełna kontrola, ale replikacja, kopie zapasowe i aktualizacje bazy
    stają się naszym zadaniem.
- Redis do rzeczy, które dziś są w pamięci procesu (sekcja 3).

| | |
|---|---|
| Przerwa przy awarii poda lub węzła | praktycznie brak – ruch idzie do pozostałych replik; użytkownicy z tego poda łączą się ponownie |
| Przerwa przy awarii bazy | ok. 30–120 s na przełączenie na standby (zależnie od usługi) |
| Utrata danych | przy replikacji synchronicznej brak, przy asynchronicznej – ostatnie transakcje |
| Zmiany w kodzie | znaczące, ale dobrze ograniczone (sekcje 3 i 4) |

### Poziom 2 – kilka stref lub regionów aktywnie

Ten poziom wykracza poza potrzeby wewnętrznego czatu i projektu. Wymaga bazy rozproszonej geograficznie (np. CockroachDB,
Spanner, Aurora Global) i rozwiązywania konfliktów. Wymieniam tylko dla porządku.

## 3. Co poza bazą trzeba zmienić, żeby repliki działały

Przegląd `main.py` pokazał stan trzymany w pamięci procesu. Przy jednej instancji to nie problem. Przy kilku replikach
każda z tych rzeczy byłaby **błędem działania lub luką bezpieczeństwa**:

| Stan w pamięci | Gdzie | Co się zepsuje przy kilku replikach | Rozwiązanie |
|---|---|---|---|
| Połączenia WebSocket i rozsyłanie wiadomości (`ConnectionManager`) | `main.py` | Wiadomość wysłana przez Alę (pod A) nie dotrze na żywo do Oli (pod B) – zobaczy ją dopiero po odświeżeniu | Redis pub/sub (lub `LISTEN/NOTIFY` w PostgreSQL): każdy pod publikuje wiadomość, a wszystkie rozsyłają ją swoim klientom |
| Zamykanie sesji przy blokadzie konta lub haśle tymczasowym (`manager.close_session`) | `main.py` | Administrator na podzie A blokuje konto, ale czat zablokowanej osoby na podzie B **zostaje otwarty**. **Luka bezpieczeństwa** | Polecenie „zamknij sesję X” przez ten sam kanał pub/sub. Do tego krótki okres ważności sprawdzania sesji przy każdej wiadomości (już jest – `get_session_user` przy WebSocket) |
| Liczniki „online w pokojach” w panelu i liście pokoi | `main.py` | Każdy pod widzi tylko swoich użytkowników | Zestaw obecności w Redisie (z wygasaniem, gdy pod padnie) |
| Limity zapytań (`RateLimiter` ×6) | `main.py`, `security.py` | Limit prób logowania mnoży się przez liczbę replik (3 repliki = 3× więcej prób zgadywania hasła). **Osłabienie ochrony A07** | Liczniki w Redisie (atomowe `INCR` z wygasaniem) albo limit na Ingressie / WAF dla logowania |
| Konfiguracja SSO i logowania hasłem z panelu (`sso`, `login_settings`) | `main.py` | Administrator wyłącza logowanie hasłem na podzie A, a pod B dalej je przyjmuje (do restartu). **Luka** | Odczyt z bazy z krótkim cache (np. 5 s) albo powiadomienie przez pub/sub po zmianie |
| Archiwizacja co godzinę (`archive_periodically`) | `main.py` | Każda replika archiwizuje równolegle | Kod jest idempotentny, więc wynik byłby poprawny, ale z niepotrzebnym obciążeniem i konfliktami. Lepiej `CronJob` w Kubernetesie albo blokada doradcza PostgreSQL (`pg_try_advisory_lock`) |
| Klucz instalacyjny administratora przy starcie | `main.py` (lifespan) | Każda replika przy pierwszym starcie wypisze własny klucz | Wszystkie klucze są ważne, a zużycie jest atomowe, więc bezpiecznie, tylko mylące. Lepiej `Job` inicjalizujący lub `kubectl exec … admin-key` |
| Klucz aplikacji (`.secret_key`) | `security.py` | Każdy pod wygeneruje własny, więc logowanie SSO rozpoczęte na A nie zakończy się na B, a sekret OIDC zaszyfrowany na A jest nieczytelny na B | `SECRET_KEY` z `Secret` Kubernetesa (najlepiej z menedżera sekretów chmury przez External Secrets / CSI). Ten sam dla wszystkich podów |

Co **już** jest gotowe na repliki:

- sesje logowania są w bazie, a nie w pamięci;
- stan logowania SSO jest w podpisanym ciasteczku, więc wystarczy wspólny `SECRET_KEY`;
- operacje są zabezpieczone przed wyścigami (`IntegrityError` → `409`, atomowe zużycie klucza).

Dzięki temu do sesji nie są potrzebne „lepkie sesje” (sticky sessions) na load balancerze.

## 4. Zmiana SQLite → PostgreSQL: zakres prac

Aplikacja używa SQLAlchemy, więc większość kodu jest niezależna od bazy. Elementy specyficzne dla SQLite:

| Element | Gdzie | Co zrobić |
|---|---|---|
| `PRAGMA foreign_keys=ON`, `check_same_thread`, `chmod 0600` | `database.py` | Już działa tylko dla SQLite (`_make_engine` sprawdza URL). Dla PostgreSQL: pula połączeń (`pool_size`, `pool_pre_ping`), TLS do bazy (`sslmode=verify-full`) |
| `sqlite_autoincrement` (id usuniętych pokoi i wiadomości nie wraca) | `models.py` | W PostgreSQL sekwencje / `IDENTITY` z natury nie używają ponownie numerów – zachowanie to samo |
| Unikalny nick bez względu na wielkość liter (`Index(func.lower(username), unique=True)`) | `models.py` | Indeks funkcyjny działa tak samo w PostgreSQL |
| Strefa czasowa (`DateTime(timezone=True)`; SQLite zapisuje bez strefy) | `models.py`, `services.py` | Sprawdzić porównania dat (wygasanie sesji, archiwizacja). Testy archiwum ustawiają datę surowym SQL w formacie SQLite – do przepisania |
| Trzy osobne bazy (`users`, `messages`, `archive`) i przenoszenie do archiwum „najpierw zapis, potem usunięcie” | `database.py`, `services.py` | W PostgreSQL to mogą być **trzy schematy w jednej bazie**. Przenoszenie do archiwum staje się wtedy jedną transakcją, co upraszcza dzisiejszą logikę odporności na awarię między bazami. Rozdział i osobne uprawnienia zostają (osobne role dla schematów). Jeśli archiwum ma być fizycznie osobne (inne szyfrowanie, inny backup), zostaje dzisiejszy mechanizm idempotentny |
| Brak migracji (`_check_schema` każe usunąć pliki przy zmianie kolumn) | `database.py` | **Alembic**. Przy bazie współdzielonej przez repliki i wdrożeniach bez przerwy (rolling update) migracje muszą być zgodne wstecz (najpierw dodać kolumnę, potem używać, na końcu usuwać starą). Migracje uruchamia `Job` przed wdrożeniem, nie każda replika przy starcie |
| Przeniesienie istniejących danych | – | Jednorazowy skrypt (SQLAlchemy: odczyt z SQLite → zapis do PostgreSQL, z zachowaniem id i ustawieniem sekwencji) albo `pgloader` |
| Testy | `tests/` | Uruchamiane na SQLite i PostgreSQL (w CI kontener `postgres` jako `services:` w GitHub Actions). Testy surowym SQL do ujednolicenia |

Szacunek: zmiana bazy to kilka dni pracy z testami. Wyprowadzenie stanu z pamięci (sekcja 3) – podobnie.
Obie rzeczy są potrzebne **razem**: sama zmiana bazy bez sekcji 3 dałaby aplikację, która uruchamia się na wielu replikach, ale działa błędnie.

## 5. Kubernetes: najważniejsze elementy (poziom 1)

Najważniejsze obiekty i ustawienia bezpieczeństwa w Kubernetesie:

- **`Deployment`** czatu, `replicas: 3`, `topologySpreadConstraints` (różne węzły i strefy), `PodDisruptionBudget`
  (`minAvailable: 2` – aktualizacja węzłów nie wyłączy wszystkich naraz), `RollingUpdate` z `maxUnavailable: 0`.
- **Sondy:** `readinessProbe` (pod dostaje ruch dopiero, gdy połączy się z bazą i Redisem), `livenessProbe` (restart
  zawieszonego procesu), `startupProbe`. Zamykanie z `preStop` i `terminationGracePeriodSeconds`, żeby połączenia
  WebSocket zostały zamknięte, a nie zerwane (przeglądarka połączy się z inną repliką).
- **`securityContext`** zgodny z obrazem z `implementacja.md`:
  `runAsNonRoot: true`, `runAsUser: 65532`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`,
  `capabilities: drop: [ALL]`, `seccompProfile: RuntimeDefault`; przestrzeń nazw z Pod Security Standards **restricted**.
- **Ingress** (np. ingress-nginx lub kontroler chmury) z TLS, obsługą WebSocket (dłuższe limity czasu połączenia)
  i limitem żądań dla `/auth/login`. `/admin` dostępny tylko z sieci firmowej (adnotacja whitelist lub osobny Ingress wewnętrzny).
- **`NetworkPolicy`:** domyślnie wszystko zabronione; pody czatu przyjmują ruch tylko z Ingressu, a łączą się tylko
  z PostgreSQL, Redisem, dostawcą OIDC i DNS.
- **Sekrety:** `SECRET_KEY`, hasło do bazy, sekret OIDC z menedżera sekretów chmury (External Secrets Operator lub
  Secrets Store CSI), nie w manifestach w repozytorium.
- **`HorizontalPodAutoscaler`** opcjonalnie. Przy czacie ograniczeniem jest raczej liczba połączeń WebSocket niż CPU,
  ale Argon2id (64 MiB na logowanie) daje skoki pamięci, więc `resources.requests/limits` muszą to uwzględniać.
- **Potok CI/CD** (rozszerzenie `implementacja.md`): po publikacji obrazu wdrożenie manifestów (Helm/Kustomize)
  przez GitOps (Argo CD / Flux) albo `kubectl`/`helm` z federacją OIDC GitHub → chmura; skan manifestów
  (Trivy `config`, kube-linter / Kubescape) w zadaniu `skan-kodu`, przed budowaniem; weryfikacja podpisu obrazu
  (cosign) w klastrze przez politykę dopuszczania (Kyverno / Sigstore policy-controller).

## 6. Rekomendacja

1. **Teraz (faza 3 projektu):** zostać przy planie z `implementacja.md` – jeden kontener, SQLite. W Kubernetesie byłby to
   **poziom 0** (`StatefulSet` z jedną repliką + Litestream). Odporność na awarię kontenera i węzła przez automatyczne
   odtworzenie, bez zmian w kodzie. W raporcie architektonicznym uczciwie opisać przerwę rzędu minut i jeden punkt awarii.
2. **Jeśli wymagana jest praca bez przerwy:** **poziom 1** – PostgreSQL jako usługa zarządzana z HA, Redis i zmiany
   z sekcji 3 i 4. Odpowiedź na pytanie z promptu brzmi więc: **tak, przy kilku replikach zmiana bazy jest konieczna**,
   a PostgreSQL jest najbezpieczniejszym wyborem: dojrzała replikacja, usługi zarządzane u każdego dostawcy, pełne
   wsparcie SQLAlchemy i Alembica.
3. **Kolejność, gdyby wejść w poziom 1:**
   1. Alembic i testy na PostgreSQL w CI (aplikacja nadal działa na SQLite lokalnie);
   2. stan w pamięci → Redis (pub/sub, obecność, limity, unieważnianie konfiguracji). Testy z **dwiema instancjami**
      aplikacji, np. blokada konta na jednej zamyka czat na drugiej;
   3. archiwizacja jako `CronJob` lub z blokadą doradczą;
   4. manifesty Kubernetesa, skan manifestów i wdrożenie w potoku;
   5. przeniesienie danych i test przełączenia: wyłączenie poda, węzła i podstawowej bazy w trakcie rozmowy na czacie.

## 7. Pytania do decyzji

| # | Pytanie | Rekomendacja |
|---|---|---|
| 1 | Poziom 0 (jedna replika, automatyczne odtworzenie) czy poziom 1 (kilka replik, PostgreSQL + Redis)? | Poziom 0 w fazie 3; poziom 1 jako opisany kierunek rozwoju albo osobny etap, jeśli prowadzący wymaga pracy bez przerwy |
| 2 | PostgreSQL zarządzany czy w klastrze (CloudNativePG)? | Zarządzany – mniej pracy operacyjnej i odpowiedzialności za kopie |
| 3 | Archiwum jako schemat w tej samej bazie czy osobna baza? | Schemat w tej samej bazie z osobną rolą (prostsza, transakcyjna archiwizacja); osobna baza tylko przy wymogu osobnego szyfrowania lub retencji |
| 4 | Lokalny klaster do testów (kind, k3d, minikube) – wymaga Dockera, którego na tym Macu teraz nie ma | kind w GitHub Actions do testów manifestów; lokalnie OrbStack (ma wbudowany Kubernetes) |
