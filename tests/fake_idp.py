"""Testowy dostawca tożsamości OpenID Connect – zastępuje Keycloak / Authentik w testach.

Implementuje to, czego używa aplikacja: discovery, endpoint autoryzacji (od razu „loguje” wskazanego
użytkownika), endpoint tokenów (uwierzytelnienie klienta, PKCE S256, zgodność redirect_uri)
i JWKS. `id_token` jest naprawdę podpisany RS256, więc aplikacja weryfikuje go tak samo jak z prawdziwym dostawcą.

`tamper` pozwala zasymulować atak lub błąd, np. podpis obcym kluczem albo zły `aud`.
"""
import base64
import hashlib
import secrets
import threading
import time
from urllib.parse import parse_qs, urlencode

import uvicorn
from joserfc import jwt
from joserfc.jwk import RSAKey
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse
from starlette.routing import Route

CLIENT_ID = "corporatechat"
CLIENT_SECRET = "sekret-klienta-testowego"


class FakeIdP:
    def __init__(self, port: int) -> None:
        self.port = port
        # „localhost”, a aplikacja na 127.0.0.1 – w przeglądarce to dwie różne witryny, jak firmowy Keycloak i czat.
        self.issuer = f"http://localhost:{port}"
        self.key = RSAKey.generate_key(2048, parameters={"kid": "klucz-idp"})
        self.user: dict = {}
        self.tamper: dict = {}
        self.codes: dict[str, dict] = {}
        self.app = Starlette(routes=[
            Route("/.well-known/openid-configuration", self.discovery),
            Route("/authorize", self.authorize),
            Route("/token", self.token, methods=["POST"]),
            Route("/jwks", self.jwks),
        ])
        self._server: uvicorn.Server | None = None

    def reset(self, **user) -> None:
        self.user = {"sub": "id-jan-123", "preferred_username": "jan.kowalski", **user}
        self.tamper = {}
        self.codes.clear()
        self.discovery_requests = 0  # testy SSRF: czy aplikacja w ogóle się tu połączyła

    # --- endpointy ---

    async def discovery(self, request: Request):
        self.discovery_requests += 1
        return JSONResponse({
            "issuer": self.issuer,
            "authorization_endpoint": f"{self.issuer}/authorize",
            "token_endpoint": f"{self.issuer}/token",
            "jwks_uri": f"{self.issuer}/jwks",
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
            "code_challenge_methods_supported": ["S256"],
        })

    async def authorize(self, request: Request):
        q = request.query_params
        if q.get("client_id") != CLIENT_ID or q.get("response_type") != "code":
            return JSONResponse({"error": "invalid_request"}, status_code=400)
        if q.get("code_challenge_method") != "S256" or not q.get("code_challenge"):
            return JSONResponse({"error": "invalid_request", "error_description": "PKCE wymagane"}, status_code=400)
        if self.tamper.get("deny"):
            return RedirectResponse(f"{q['redirect_uri']}?{urlencode({'error': 'access_denied', 'state': q['state']})}")
        code = secrets.token_urlsafe(16)
        self.codes[code] = dict(q)
        return RedirectResponse(f"{q['redirect_uri']}?{urlencode({'code': code, 'state': q['state']})}", status_code=302)

    async def token(self, request: Request):
        form = {k: v[0] for k, v in parse_qs((await request.body()).decode()).items()}  # bez python-multipart
        if not self._client_authenticated(request, form):
            return JSONResponse({"error": "invalid_client"}, status_code=401)
        data = self.codes.pop(form.get("code", ""), None)  # kod jednorazowy
        if data is None or form.get("redirect_uri") != data["redirect_uri"]:
            return JSONResponse({"error": "invalid_grant"}, status_code=400)
        verifier = form.get("code_verifier", "")
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        if challenge != data["code_challenge"]:
            return JSONResponse({"error": "invalid_grant", "error_description": "PKCE"}, status_code=400)

        now = int(time.time())
        claims = {"iss": self.issuer, "aud": CLIENT_ID, "iat": now, "exp": now + 300, "nonce": data.get("nonce"),
                  **self.user}
        claims.update(self.tamper.get("claims", {}))
        signing_key = self.tamper.get("sign_with", self.key)
        id_token = jwt.encode({"alg": "RS256", "kid": "klucz-idp"}, claims, signing_key)
        return JSONResponse({"access_token": secrets.token_urlsafe(16), "token_type": "Bearer",
                             "expires_in": 300, "id_token": id_token})

    async def jwks(self, request: Request):
        return JSONResponse({"keys": [{**self.key.as_dict(private=False), "alg": "RS256", "use": "sig"}]})

    @staticmethod
    def _client_authenticated(request: Request, form) -> bool:
        auth = request.headers.get("authorization", "")
        if auth.startswith("Basic "):
            client_id, _, secret = base64.b64decode(auth[6:]).decode().partition(":")
        else:
            client_id, secret = form.get("client_id"), form.get("client_secret")
        return client_id == CLIENT_ID and secret == CLIENT_SECRET

    # --- serwer ---

    def start(self) -> None:
        self._server = uvicorn.Server(uvicorn.Config(self.app, host="127.0.0.1", port=self.port, log_level="warning"))
        thread = threading.Thread(target=self._server.run, daemon=True)
        thread.start()
        deadline = time.monotonic() + 10
        while not self._server.started:
            if time.monotonic() > deadline or not thread.is_alive():
                raise RuntimeError("Testowy dostawca OIDC nie wystartował")
            time.sleep(0.05)

    def stop(self) -> None:
        if self._server:
            self._server.should_exit = True
