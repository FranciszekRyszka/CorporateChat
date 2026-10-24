"""CorporateChat - prosty czat tekstowy z pokojami projektowymi (MVP).

Uruchomienie:
    pip install -r requirements.txt
    python main.py
Następnie otwórz http://127.0.0.1:8000 w przeglądarce.
"""
import re
from collections import defaultdict, deque
from datetime import datetime, timezone

import uvicorn
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

HISTORY_LIMIT = 100
ROOM_NAME_RE = re.compile(r"^[a-zA-Z0-9_-]{1,32}$")

app = FastAPI(title="CorporateChat")


class RoomCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=32)


class Message(BaseModel):
    type: str  # "message" | "system"
    user: str
    text: str
    ts: str


class ConnectionManager:
    def __init__(self) -> None:
        self.active: dict[str, set[WebSocket]] = defaultdict(set)

    async def connect(self, room: str, ws: WebSocket) -> None:
        await ws.accept()
        self.active[room].add(ws)

    def disconnect(self, room: str, ws: WebSocket) -> None:
        self.active[room].discard(ws)

    def count(self, room: str) -> int:
        return len(self.active.get(room, ()))

    async def broadcast(self, room: str, msg: Message) -> None:
        payload = msg.model_dump()
        for ws in list(self.active[room]):
            try:
                await ws.send_json(payload)
            except Exception:
                self.disconnect(room, ws)


manager = ConnectionManager()
rooms: dict[str, deque[Message]] = {
    name: deque(maxlen=HISTORY_LIMIT) for name in ("general", "projekt-alpha", "projekt-beta")
}


def make_message(user: str, text: str, type_: str = "message") -> Message:
    return Message(type=type_, user=user, text=text, ts=datetime.now(timezone.utc).isoformat())


def get_room_or_404(room: str) -> deque[Message]:
    if room not in rooms:
        raise HTTPException(status_code=404, detail="Pokój nie istnieje")
    return rooms[room]


@app.get("/rooms")
def list_rooms():
    return [{"name": name, "online": manager.count(name)} for name in rooms]


@app.post("/rooms", status_code=201)
def create_room(body: RoomCreate):
    name = body.name.strip().lower()
    if not ROOM_NAME_RE.match(name):
        raise HTTPException(status_code=422, detail="Dozwolone: litery, cyfry, '-' i '_' (max 32)")
    if name in rooms:
        raise HTTPException(status_code=409, detail="Pokój już istnieje")
    rooms[name] = deque(maxlen=HISTORY_LIMIT)
    return {"name": name, "online": 0}


@app.get("/rooms/{room}/messages", response_model=list[Message])
def room_messages(room: str):
    return list(get_room_or_404(room))


@app.websocket("/ws/{room}")
async def websocket_endpoint(ws: WebSocket, room: str, username: str = "anon"):
    username = username.strip()[:32] or "anon"
    if room not in rooms:
        await ws.close(code=4404)
        return

    await manager.connect(room, ws)
    for msg in rooms[room]:
        await ws.send_json(msg.model_dump())
    await manager.broadcast(room, make_message("system", f"{username} dołączył(a) do #{room}", "system"))

    try:
        while True:
            text = (await ws.receive_text()).strip()
            if not text:
                continue
            msg = make_message(username, text[:2000])
            rooms[room].append(msg)
            await manager.broadcast(room, msg)
    except WebSocketDisconnect:
        manager.disconnect(room, ws)
        await manager.broadcast(room, make_message("system", f"{username} opuścił(a) #{room}", "system"))


INDEX_HTML = """<!doctype html>
<html lang="pl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CorporateChat</title>
<style>
  * { box-sizing: border-box; }
  body { margin: 0; font-family: system-ui, sans-serif; display: flex; height: 100vh; background: #f4f5f7; }
  aside { width: 240px; background: #1f2937; color: #e5e7eb; padding: 16px; display: flex; flex-direction: column; gap: 12px; }
  aside h1 { font-size: 18px; margin: 0; }
  aside input, aside button { width: 100%; padding: 6px 8px; border-radius: 4px; border: none; }
  #rooms { list-style: none; padding: 0; margin: 0; flex: 1; overflow-y: auto; }
  #rooms li { padding: 6px 8px; border-radius: 4px; cursor: pointer; display: flex; justify-content: space-between; }
  #rooms li:hover { background: #374151; }
  #rooms li.active { background: #2563eb; }
  main { flex: 1; display: flex; flex-direction: column; }
  header { padding: 12px 16px; background: #fff; border-bottom: 1px solid #ddd; font-weight: 600; }
  #messages { flex: 1; overflow-y: auto; padding: 16px; }
  .msg { margin-bottom: 8px; }
  .msg .user { font-weight: 600; margin-right: 6px; }
  .msg .ts { color: #888; font-size: 11px; margin-right: 6px; }
  .msg.system { color: #6b7280; font-style: italic; }
  form#send { display: flex; gap: 8px; padding: 12px 16px; background: #fff; border-top: 1px solid #ddd; }
  form#send input { flex: 1; padding: 8px; }
  label { font-size: 12px; color: #9ca3af; }
</style>
</head>
<body>
<aside>
  <h1>CorporateChat</h1>
  <div><label>Twój nick</label><input id="nick" placeholder="np. jan.kowalski"></div>
  <label>Pokoje</label>
  <ul id="rooms"></ul>
  <form id="newRoom">
    <input id="roomName" placeholder="nowy-pokoj">
    <button style="margin-top:6px">+ Utwórz pokój</button>
  </form>
</aside>
<main>
  <header id="title">Wybierz pokój</header>
  <div id="messages"></div>
  <form id="send">
    <input id="text" placeholder="Napisz wiadomość..." autocomplete="off" disabled>
    <button disabled id="sendBtn">Wyślij</button>
  </form>
</main>
<script>
let ws = null, current = null;
const $ = id => document.getElementById(id);
$("nick").value = localStorage.getItem("nick") || "";

async function loadRooms() {
  const res = await fetch("/rooms");
  const list = await res.json();
  $("rooms").innerHTML = "";
  for (const r of list) {
    const li = document.createElement("li");
    li.className = r.name === current ? "active" : "";
    const name = document.createElement("span"); name.textContent = "#" + r.name;
    const online = document.createElement("span"); online.textContent = r.online;
    li.append(name, online);
    li.onclick = () => joinRoom(r.name);
    $("rooms").appendChild(li);
  }
}

function render(m) {
  const div = document.createElement("div");
  div.className = "msg " + m.type;
  const ts = document.createElement("span"); ts.className = "ts";
  ts.textContent = new Date(m.ts).toLocaleTimeString();
  div.appendChild(ts);
  if (m.type === "message") {
    const u = document.createElement("span"); u.className = "user"; u.textContent = m.user + ":";
    div.appendChild(u);
  }
  div.appendChild(document.createTextNode(m.text));
  $("messages").appendChild(div);
  $("messages").scrollTop = $("messages").scrollHeight;
}

function joinRoom(room) {
  const nick = $("nick").value.trim();
  if (!nick) { alert("Najpierw podaj nick"); $("nick").focus(); return; }
  localStorage.setItem("nick", nick);
  if (ws) { ws.onclose = null; ws.close(); }
  current = room;
  $("title").textContent = "#" + room;
  $("messages").innerHTML = "";
  const proto = location.protocol === "https:" ? "wss" : "ws";
  ws = new WebSocket(`${proto}://${location.host}/ws/${encodeURIComponent(room)}?username=${encodeURIComponent(nick)}`);
  ws.onmessage = e => { const m = JSON.parse(e.data); render(m); if (m.type === "system") loadRooms(); };
  ws.onopen = () => { $("text").disabled = $("sendBtn").disabled = false; $("text").focus(); loadRooms(); };
  ws.onclose = () => { $("text").disabled = $("sendBtn").disabled = true; render({type: "system", text: "Rozłączono", ts: new Date().toISOString()}); };
}

$("send").onsubmit = e => {
  e.preventDefault();
  const t = $("text").value.trim();
  if (t && ws && ws.readyState === WebSocket.OPEN) { ws.send(t); $("text").value = ""; }
};

$("newRoom").onsubmit = async e => {
  e.preventDefault();
  const name = $("roomName").value.trim();
  if (!name) return;
  const res = await fetch("/rooms", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({name})});
  if (!res.ok) { alert((await res.json()).detail); return; }
  $("roomName").value = "";
  const r = await res.json();
  await loadRooms();
  joinRoom(r.name);
};

loadRooms();
setInterval(loadRooms, 5000);
</script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def index():
    return INDEX_HTML


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8000)
