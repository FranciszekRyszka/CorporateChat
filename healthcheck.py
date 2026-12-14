"""Kontrola stanu kontenera (HEALTHCHECK w Dockerfile): GET /healthz na własnym porcie.

Obraz distroless nie ma powłoki ani curl, więc kontrola jest w Pythonie, bez zależności spoza biblioteki standardowej.
Nagłówek Host to pierwszy wpis z ALLOWED_HOSTS – inaczej TrustedHostMiddleware odrzuciłby żądanie, gdy serwer
ma ustawioną tylko nazwę domeny (np. chat.firma.pl). Kod wyjścia: 0 – zdrowy, 1 – nie.
"""
import os
import ssl
import sys
import urllib.request
from collections.abc import Mapping


def health_request(env: Mapping[str, str] = os.environ) -> urllib.request.Request:
    hosts = [h.strip() for h in env.get("ALLOWED_HOSTS", "localhost").split(",") if h.strip()]
    host = (hosts[0] if hosts else "localhost").replace("*", "health")  # wzorzec *.firma.pl → health.firma.pl
    scheme = "https" if env.get("SSL_CERTFILE") else "http"
    url = f"{scheme}://127.0.0.1:{int(env.get('PORT', '8000'))}/healthz"
    return urllib.request.Request(url, headers={"Host": host})


def main(env: Mapping[str, str] = os.environ) -> int:
    request = health_request(env)
    context = None
    if request.full_url.startswith("https://"):
        # Połączenie z samym sobą przez 127.0.0.1: certyfikat jest wystawiony na nazwę domeny, nie na ten adres.
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(request, timeout=3, context=context) as response:  # noqa: S310 – stały adres lokalny
            return 0 if response.status == 200 else 1
    except OSError:
        return 1


if __name__ == "__main__":
    sys.exit(main())
