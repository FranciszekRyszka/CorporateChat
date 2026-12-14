"""Test dymny działającego kontenera (potok CI/CD, zadanie „Obraz”): czy aplikacja z obrazu naprawdę działa.

Uruchomienie: python tests/smoke_container.py http://127.0.0.1:8000
Nie jest zbierany przez pytest (nazwa bez przedrostka test_) – wymaga uruchomionego kontenera. Używa tylko biblioteki
standardowej i pakietu websockets z requirements.lock.
"""
import asyncio
import json
import secrets
import sys
import urllib.error
import urllib.request

import websockets

PASSWORD = "Dymny-Test-Haslo-12!"


def request(base: str, path: str, body: dict | None = None) -> tuple[int, dict[str, str], bytes]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base + path, data=data, headers={"Content-Type": "application/json"} if data else {})
    try:
        with urllib.request.urlopen(req, timeout=10) as res:  # noqa: S310 – adres podany w potoku
            return res.status, {k.lower(): v for k, v in res.headers.items()}, res.read()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()


def check(condition: bool, description: str) -> None:
    print(("OK    " if condition else "BŁĄD  ") + description)
    if not condition:
        raise SystemExit(1)


async def chat(base: str, cookie: str, username: str) -> None:
    url = base.replace("http", "ws", 1) + "/ws/general"
    async with websockets.connect(url, additional_headers={"Cookie": cookie, "Origin": base}) as ws:
        joined = json.loads(await asyncio.wait_for(ws.recv(), 10))
        check(joined["type"] == "system" and username in joined["text"], "WebSocket: dołączenie do #general")
        await ws.send("wiadomość z testu dymnego <script>alert(1)</script>")
        message = json.loads(await asyncio.wait_for(ws.recv(), 10))
        check(message["type"] == "message" and message["user"] == username, "WebSocket: wiadomość zapisana i rozesłana")


def main(base: str) -> None:
    status, _, body = request(base, "/healthz")
    check(status == 200 and json.loads(body) == {"status": "ok"}, "/healthz: trzy bazy odpowiadają")

    status, headers, body = request(base, "/")
    check(status == 200 and b"CorporateChat" in body, "strona czatu")
    check("script-src 'self'" in headers.get("content-security-policy", ""), "nagłówek CSP")
    check("server" not in headers, "brak nagłówka Server (wersja serwera nie jest ujawniana)")

    username = f"dymny-{secrets.token_hex(3)}"
    status, headers, _ = request(base, "/users", {"username": username, "password": PASSWORD})
    check(status == 201, f"rejestracja konta {username} (zapis w /data)")
    cookie_header = headers.get("set-cookie", "")
    check("HttpOnly" in cookie_header and "Secure" in cookie_header and "SameSite=strict" in cookie_header,
          "ciasteczko sesji: HttpOnly, Secure (COOKIE_SECURE=1 w obrazie), SameSite=Strict")
    asyncio.run(chat(base, cookie_header.split(";", 1)[0], username))

    status, _, _ = request(base, "/docs")
    check(status == 404, "dokumentacja API wyłączona")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000")
