"""Schematy Pydantic żądań i odpowiedzi.

Reguły biznesowe (format nicku, nazwy pokoju, siła hasła) sprawdza services.py, żeby REST
i WebSocket korzystały z tych samych reguł i komunikatów. Tutaj są tylko twarde górne limity
długości, które odrzucają przerośnięte dane, zanim trafią do logiki (owasp.md A06-1).
"""
from pydantic import BaseModel, ConfigDict, Field, StrictFloat, StrictInt

# Zapas ponad limity z services.py: dokładny komunikat o długości daje services, a tu odcinamy nadużycia.
_FIELD_LIMIT = 4096


class _Request(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Credentials(_Request):
    username: str = Field(max_length=_FIELD_LIMIT)
    password: str = Field(max_length=_FIELD_LIMIT)


class LoginCredentials(Credentials):
    """Logowanie do czatu. `new_password` – gdy hasło jest tymczasowe (nadane przez administratora)."""

    new_password: str | None = Field(None, max_length=_FIELD_LIMIT)


class UserOut(BaseModel):
    username: str
    created_at: str


class RoomCreate(_Request):
    name: str = Field(max_length=_FIELD_LIMIT)
    description: str = Field("", max_length=_FIELD_LIMIT)
    private: bool = False


class RoomOut(BaseModel):
    name: str
    description: str
    owner: str
    private: bool
    members: int
    online: int
    created_at: str


class MemberAdd(_Request):
    username: str = Field(max_length=_FIELD_LIMIT)


class MemberOut(BaseModel):
    username: str
    joined_at: str
    online: bool


class MessageCreate(_Request):
    text: str = Field(max_length=_FIELD_LIMIT * 4)


class MessageOut(BaseModel):
    type: str = "message"
    id: int
    room: str
    user: str
    text: str
    ts: str
    archived: bool = False  # z archiwum (starsza niż ARCHIVE_AFTER_DAYS) – tylko do odczytu


# --- Panel administratora ------------------------------------------------------------------------

class AdminSetup(Credentials):
    setup_key: str = Field(max_length=256)


class SsoConfigIn(_Request):
    """Konfiguracja dostawcy z panelu. Pusty `client_secret` zostawia zapisany sekret, `clear_secret` go usuwa."""

    enabled: bool = True
    issuer: str = Field("", max_length=255)
    client_id: str = Field("", max_length=255)
    client_secret: str = Field("", max_length=1024)
    clear_secret: bool = False
    provider_name: str = Field("", max_length=40)
    scopes: str = Field("", max_length=255)
    username_claim: str = Field("", max_length=64)
    redirect_uri: str = Field("", max_length=255)


class LoginSettingsIn(_Request):
    local_login: bool


class ArchiveSettingsIn(_Request):
    # Liczba całkowita i zakres sprawdza services.save_archive_after – z komunikatem po polsku także dla np. 1.5.
    after_days: StrictInt | StrictFloat
