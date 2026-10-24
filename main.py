"""CorporateChat - czat tekstowy z pokojami projektowymi (MVP).

Uruchomienie:
    pip install -r requirements.txt
    python main.py
Następnie otwórz http://127.0.0.1:8000 w przeglądarce.
"""
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

import uvicorn
from fastapi import Depends, FastAPI, Header, Query, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from sqlalchemy.orm import Session

import services
from database import Base, SessionLocal, engine, get_db
from models import Room
from schemas import MemberOut, MessageCreate, MessageOut, RoomCreate, RoomOut, UserCreate, UserOut

STATIC_DIR = Path(__file__).parent / "static"


class ConnectionManager:
    """Aktywne połączenia WebSocket: pokój -> {websocket: nick}."""

    def __init__(self) -> None:
        self.active: dict[str, dict[WebSocket, str]] = {}

    def connect(self, room: str, ws: WebSocket, username: str) -> None:
        self.active.setdefault(room, {})[ws] = username

    def disconnect(self, room: str, ws: WebSocket) -> None:
        conns = self.active.get(room)
        if conns is not None:
            conns.pop(ws, None)
            if not conns:
                self.active.pop(room, None)

    def online_users(self, room: str) -> set[str]:
        return set(self.active.get(room, {}).values())

    async def broadcast(self, room: str, payload: dict) -> None:
        for ws in list(self.active.get(room, {})):
            try:
                await ws.send_json(payload)
            except Exception:
                self.disconnect(room, ws)

    async def close_room(self, room: str) -> None:
        for ws in list(self.active.pop(room, {})):
            try:
                await ws.close(code=4410, reason="Pokój został usunięty")
            except Exception:
                pass


manager = ConnectionManager()


def system_event(text: str, type_: str = "system") -> dict:
    return {"type": type_, "id": None, "user": "system", "text": text, "ts": datetime.now(timezone.utc).isoformat()}


def room_to_out(room: Room) -> RoomOut:
    return RoomOut(
        name=room.name,
        description=room.description,
        owner=room.owner.username,
        members=len(room.members),
        online=len(manager.online_users(room.name)),
        created_at=services.iso(room.created_at),
    )


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(engine)
    with SessionLocal() as db:
        services.seed(db)
    yield


app = FastAPI(title="CorporateChat", lifespan=lifespan)


@app.exception_handler(services.DomainError)
async def domain_error_handler(request: Request, exc: services.DomainError):
    return JSONResponse(status_code=exc.status_code, content={"detail": str(exc)})


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(STATIC_DIR / "index.html")


@app.post("/users", response_model=UserOut)
def register_user(body: UserCreate, db: Session = Depends(get_db)):
    user = services.get_or_create_user(db, body.username)
    return UserOut(username=user.username, created_at=services.iso(user.created_at))


@app.get("/rooms", response_model=list[RoomOut])
def list_rooms(db: Session = Depends(get_db)):
    return [room_to_out(room) for room in services.list_rooms(db)]


@app.post("/rooms", response_model=RoomOut, status_code=201)
def create_room(body: RoomCreate, x_username: str = Header(""), db: Session = Depends(get_db)):
    return room_to_out(services.create_room(db, body.name, body.description, x_username))


@app.delete("/rooms/{room}", status_code=204)
async def delete_room(room: str, x_username: str = Header(""), db: Session = Depends(get_db)):
    room_name = services.delete_room(db, room, x_username)
    await manager.broadcast(room_name, system_event(f"Pokój #{room_name} został usunięty", "room_deleted"))
    await manager.close_room(room_name)
    return Response(status_code=204)


@app.get("/rooms/{room}/members", response_model=list[MemberOut])
def list_members(room: str, db: Session = Depends(get_db)):
    members = services.list_members(db, room)
    online = manager.online_users(room.strip().lower())
    return [
        MemberOut(username=m.user.username, joined_at=services.iso(m.joined_at), online=m.user.username in online)
        for m in members
    ]


@app.post("/rooms/{room}/join", response_model=RoomOut)
def join_room(room: str, x_username: str = Header(""), db: Session = Depends(get_db)):
    joined_room, _ = services.join_room(db, room, x_username)
    return room_to_out(joined_room)


@app.get("/rooms/{room}/messages", response_model=list[MessageOut])
def room_messages(
    room: str,
    limit: int = Query(50, ge=1, le=200),
    before_id: int | None = Query(None, ge=1),
    db: Session = Depends(get_db),
):
    return [services.message_to_dict(m) for m in services.get_history(db, room, limit, before_id)]


@app.post("/rooms/{room}/messages", response_model=MessageOut, status_code=201)
async def post_message(room: str, body: MessageCreate, x_username: str = Header(""), db: Session = Depends(get_db)):
    msg = services.message_to_dict(services.post_message(db, room, x_username, body.text))
    await manager.broadcast(msg["room"], msg)
    return msg


@app.delete("/messages/{message_id}", status_code=204)
async def delete_message(message_id: int, x_username: str = Header(""), db: Session = Depends(get_db)):
    room_name = services.delete_message(db, message_id, x_username)
    await manager.broadcast(room_name, {"type": "deleted", "id": message_id})
    return Response(status_code=204)


@app.websocket("/ws/{room}")
async def websocket_endpoint(ws: WebSocket, room: str, username: str = ""):
    await ws.accept()
    try:
        with SessionLocal() as db:
            joined_room, user = services.join_room(db, room, username)
            room_name, username = joined_room.name, user.username
            history = [services.message_to_dict(m) for m in services.get_history(db, room_name)]
    except services.DomainError as exc:
        await ws.close(code=4000 + exc.status_code, reason=str(exc))
        return

    manager.connect(room_name, ws, username)
    for msg in history:
        await ws.send_json(msg)
    await manager.broadcast(room_name, system_event(f"{username} dołączył(a) do #{room_name}"))

    try:
        while True:
            text = await ws.receive_text()
            try:
                with SessionLocal() as db:
                    msg = services.message_to_dict(services.post_message(db, room_name, username, text))
            except services.DomainError as exc:
                await ws.send_json(system_event(str(exc), "error"))
                continue
            await manager.broadcast(room_name, msg)
    except (WebSocketDisconnect, RuntimeError):
        manager.disconnect(room_name, ws)
        await manager.broadcast(room_name, system_event(f"{username} opuścił(a) #{room_name}"))


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8000)
