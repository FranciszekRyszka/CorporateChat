# syntax=docker/dockerfile:1
#
# Obraz CorporateChat: multi-stage build, obraz końcowy distroless (bez powłoki, menedżera pakietów i pip),
# uruchamiany jako użytkownik bez uprawnień roota (UID 65532). Plan i uzasadnienie: README.md, „Docker”.
#
# Obrazy bazowe są przypięte do digestu (tag można przestawić, digest nie – owasp.md A03); aktualizacje proponuje
# Dependabot (.github/dependabot.yml). Wersja Pythona w obu etapach musi być ta sama (3.13) – koła binarne
# zależności (argon2, pydantic-core, uvloop) są budowane pod konkretną wersję interpretera.

# --- Etap 1: instalacja zależności i przygotowanie plików --------------------------------------------------------
FROM python:3.15-slim-trixie@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_ROOT_USER_ACTION=ignore

WORKDIR /src

# Zależności przed kodem aplikacji: zmiana kodu nie unieważnia warstwy z zależnościami (szybsze budowanie).
# --require-hashes: każdy plik musi mieć hash z requirements.lock (podmieniony pakiet zostanie odrzucony);
# --only-binary: bez kompilowania ze źródeł, więc w etapie budowania nie jest potrzebny kompilator.
COPY requirements.lock .
RUN python -m pip install --require-hashes --no-deps --only-binary=:all: --target /install -r requirements.lock \
 && rm -rf /install/bin

COPY main.py database.py models.py schemas.py services.py security.py oidc.py healthcheck.py ./
COPY static/ static/

# Bajtkod gotowy w obrazie (system plików kontenera będzie tylko do odczytu). unchecked-hash: ważny niezależnie
# od dat plików po skopiowaniu do kolejnego etapu.
RUN python -m compileall -q --invalidation-mode unchecked-hash /src /install \
 && mkdir -m 0700 /data

# --- Etap 2: obraz końcowy -------------------------------------------------------------------------------------
FROM gcr.io/distroless/python3-debian13:nonroot@sha256:ea9e345788506e3b546f48ac256f461ab4c98bd08360878ae27fb1ec500304f0

LABEL org.opencontainers.image.title="CorporateChat" \
      org.opencontainers.image.description="Wewnętrzny komunikator z pokojami projektowymi (FastAPI)"

# DATA_DIR: bazy i klucz aplikacji na wolumenie /data – jedyne miejsce, w którym aplikacja zapisuje. COOKIE_SECURE=1, bo TLS
# kończy się zwykle na reverse proxy, a do kontenera przychodzi już http. ALLOWED_HOSTS i FORWARDED_ALLOW_IPS
# ustawia się przy uruchomieniu (nazwa serwera i adres proxy nie są znane w czasie budowania).
ENV PYTHONPATH=/opt/deps \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOST=0.0.0.0 \
    PORT=8000 \
    COOKIE_SECURE=1 \
    DATA_DIR=/data

# Kod i zależności należą do roota – użytkownik aplikacji może je tylko czytać. Zapisywalny jest tylko /data.
COPY --from=builder /install /opt/deps
COPY --from=builder /src /app
COPY --from=builder --chown=65532:65532 /data /data

WORKDIR /app
USER 65532:65532
VOLUME ["/data"]
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 CMD ["python3", "healthcheck.py"]

ENTRYPOINT ["python3", "main.py"]
