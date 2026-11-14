"""Schematy Pydantic żądań i odpowiedzi.

Walidacja reguł biznesowych (format nicku, nazwy pokoju, długości) jest w services.py,
żeby REST i WebSocket korzystały z tych samych reguł i komunikatów błędów.
"""
from pydantic import BaseModel


class UserCreate(BaseModel):
    username: str


class UserOut(BaseModel):
    username: str
    created_at: str


class RoomCreate(BaseModel):
    name: str
    description: str = ""


class RoomOut(BaseModel):
    name: str
    description: str
    owner: str
    members: int
    online: int
    created_at: str


class MemberOut(BaseModel):
    username: str
    joined_at: str
    online: bool


class MessageCreate(BaseModel):
    text: str


class MessageOut(BaseModel):
    type: str = "message"
    id: int
    room: str
    user: str
    text: str
    ts: str
