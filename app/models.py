from typing import Literal, Optional, Any
from pydantic import BaseModel, Field


LoginType = Literal["Internal", "ActiveDirectory"]


class LoginRequest(BaseModel):
    login_id: str = Field(..., min_length=1, max_length=128)
    password: str = Field(..., min_length=1, max_length=512)
    login_type: Optional[LoginType] = Field(default=None)


class LoginResponse(BaseModel):
    ok: bool
    login_type: LoginType
    session_id: str
    token_present: bool
    me: Optional[Any] = None


class StatusResponse(BaseModel):
    authenticated: bool
    session_id: Optional[str] = None
    me: Optional[Any] = None
    detail: Optional[str] = None


class LogoutResponse(BaseModel):
    ok: bool


# -------- Neu für WebRTC/SIP.js Test --------

class RtcProfileRequest(BaseModel):
    # SIP.js-relevante Daten für Browser-Login (Test-MVP)
    ws_server: str = Field(..., description="z.B. wss://pbx.example.local:8089/ws")
    sip_uri: str = Field(..., description="z.B. sip:100@pbx.example.local")
    authorization_username: str = Field(..., description="SIP Auth User")
    password: str = Field(..., min_length=1, description="SIP Passwort")
    display_name: Optional[str] = None

    # Optionaler Test-Zielruf (Button 'Test Call')
    target_uri: Optional[str] = Field(default=None, description="z.B. sip:101@pbx.example.local")

    # Optional pro User überschreibbar
    ice_servers: Optional[list[dict[str, Any]]] = None


class RtcProfileResponse(BaseModel):
    ok: bool
    saved: bool


class RtcBootstrapResponse(BaseModel):
    ok: bool
    sip: dict[str, Any]
    webrtc: dict[str, Any]
    test: dict[str, Any]
    warnings: list[str] = []