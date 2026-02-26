from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, HTTPException, Response, Cookie
from fastapi.middleware.cors import CORSMiddleware

from .config import Settings
from .models import (
    LoginRequest,
    LoginResponse,
    LogoutResponse,
    StatusResponse,
    RtcProfileRequest,
    RtcProfileResponse,
    RtcBootstrapResponse,
)
from .sessions import InMemorySessionStore
from .starface_client import StarfaceClient, StarfaceError


settings = Settings()

verify_tls: bool | str = settings.starface_verify_tls
if settings.starface_ca_cert_path:
    verify_tls = settings.starface_ca_cert_path

session_store = InMemorySessionStore(ttl_seconds=settings.session_ttl_seconds)
starface = StarfaceClient(
    base_url=settings.starface_base_url,
    verify_tls=verify_tls,
    timeout_seconds=settings.request_timeout_seconds,
    rest_login_version=settings.starface_rest_login_version,
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    yield


app = FastAPI(title="STARFACE BFF (Login + WebRTC Test Bootstrap)", version="0.2.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[settings.cors_allow_origin],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def _set_session_cookie(resp: Response, session_id: str) -> None:
    resp.set_cookie(
        key=settings.session_cookie_name,
        value=session_id,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
        max_age=settings.session_ttl_seconds,
        path="/",
    )


def _clear_session_cookie(resp: Response) -> None:
    resp.delete_cookie(key=settings.session_cookie_name, path="/")


def _get_session_id_from_cookie(session_cookie: Optional[str]) -> Optional[str]:
    return session_cookie or None


def _require_session(session_cookie: Optional[str]):
    session_id = _get_session_id_from_cookie(session_cookie)
    if not session_id:
        raise HTTPException(status_code=401, detail="Kein Session-Cookie")
    sess = session_store.get(session_id)
    if not sess:
        raise HTTPException(status_code=401, detail="Session nicht gefunden/abgelaufen")
    return session_id, sess


@app.get("/healthz")
async def healthz():
    return {"ok": True, "service": "starface-bff-login-webrtc-mvp"}


@app.post("/api/auth/login", response_model=LoginResponse)
async def login(payload: LoginRequest, response: Response):
    if not settings.starface_base_url:
        raise HTTPException(status_code=500, detail="STARFACE_BASE_URL ist nicht konfiguriert")

    try:
        token, effective_login_type = await starface.login(
            login_id=payload.login_id,
            password=payload.password,
            login_type=payload.login_type,
        )
    except StarfaceError as e:
        status = 401 if (e.status_code in (400, 401, 403)) else 502
        raise HTTPException(
            status_code=status,
            detail={
                "message": str(e),
                "starface_status": e.status_code,
                "starface_payload": e.payload,
            },
        )

    session_id = session_store.create(token)
    _set_session_cookie(response, session_id)

    me = None
    try:
        me = await starface.get_users_me(token)
    except StarfaceError:
        me = None

    return LoginResponse(
        ok=True,
        login_type=effective_login_type,  # type: ignore[arg-type]
        session_id=session_id,
        token_present=True,
        me=me,
    )


@app.get("/api/auth/status", response_model=StatusResponse)
async def auth_status(
    bff_session: Optional[str] = Cookie(default=None, alias=settings.session_cookie_name),
):
    session_id = _get_session_id_from_cookie(bff_session)
    if not session_id:
        return StatusResponse(authenticated=False, detail="Kein Session-Cookie")

    sess = session_store.get(session_id)
    if not sess:
        return StatusResponse(authenticated=False, detail="Session nicht gefunden/abgelaufen")

    try:
        me = await starface.get_users_me(sess.starface_auth_token)
        return StatusResponse(authenticated=True, session_id=session_id, me=me)
    except StarfaceError as e:
        return StatusResponse(
            authenticated=False,
            session_id=session_id,
            detail=f"STARFACE authToken ungültig/abgelaufen ({e.status_code})",
        )


@app.post("/api/auth/logout", response_model=LogoutResponse)
async def logout(
    response: Response,
    bff_session: Optional[str] = Cookie(default=None, alias=settings.session_cookie_name),
):
    session_id = _get_session_id_from_cookie(bff_session)

    if session_id:
        sess = session_store.get(session_id)
        if sess:
            try:
                await starface.logout(sess.starface_auth_token)
            except StarfaceError:
                pass
            session_store.delete(session_id)

    _clear_session_cookie(response)
    return LogoutResponse(ok=True)


# ---------------------------
# Neu: WebRTC/SIP.js Test-Endpunkte
# ---------------------------

@app.post("/api/rtc/profile", response_model=RtcProfileResponse)
async def rtc_save_profile(
    payload: RtcProfileRequest,
    bff_session: Optional[str] = Cookie(default=None, alias=settings.session_cookie_name),
):
    session_id, _ = _require_session(bff_session)

    profile = {
        "ws_server": payload.ws_server,
        "sip_uri": payload.sip_uri,
        "authorization_username": payload.authorization_username,
        "password": payload.password,
        "display_name": payload.display_name,
        "target_uri": payload.target_uri,
        "ice_servers": payload.ice_servers,
    }

    ok = session_store.set_sip_test_profile(session_id, profile)
    if not ok:
        raise HTTPException(status_code=401, detail="Session ungültig")

    return RtcProfileResponse(ok=True, saved=True)


@app.get("/api/rtc/bootstrap", response_model=RtcBootstrapResponse)
async def rtc_bootstrap(
    bff_session: Optional[str] = Cookie(default=None, alias=settings.session_cookie_name),
):
    session_id, sess = _require_session(bff_session)

    profile = session_store.get_sip_test_profile(session_id)
    if not profile:
        raise HTTPException(status_code=400, detail="Kein SIP/WebRTC-Testprofil gesetzt. POST /api/rtc/profile zuerst aufrufen.")

    ws_server = profile.get("ws_server") or settings.webrtc_default_ws_server
    sip_uri = profile.get("sip_uri")
    authorization_username = profile.get("authorization_username")
    password = profile.get("password")
    display_name = profile.get("display_name")

    if not ws_server or not sip_uri or not authorization_username or not password:
        raise HTTPException(status_code=400, detail="Unvollständiges SIP/WebRTC-Profil")

    ice_servers = profile.get("ice_servers") or settings.webrtc_ice_servers or []
    target_uri = profile.get("target_uri") or settings.webrtc_default_target_uri

    warnings: list[str] = []
    if isinstance(ws_server, str) and ws_server.startswith("ws://"):
        warnings.append("ws:// erkannt. Für Browser/WebRTC ist in der Praxis meist wss:// erforderlich (TLS).")
    if not ice_servers:
        warnings.append("Keine ICE-Server konfiguriert. In NAT-/Firmen-Netzen kann Audio scheitern (TURN empfohlen).")
    elif all("turn:" not in str(s.get("urls")) and "turns:" not in str(s.get("urls")) for s in ice_servers):
        warnings.append("Nur STUN konfiguriert. Für robuste Tests in fremden Netzen zusätzlich TURN einplanen.")

    return RtcBootstrapResponse(
        ok=True,
        sip={
            # direkt auf SIP.js abbildbar
            "wsServer": ws_server,
            "uri": sip_uri,
            "authorizationUsername": authorization_username,
            "password": password,
            "displayName": display_name,
            "registerOnStart": True,
        },
        webrtc={
            "iceServers": ice_servers,
            "audio": True,
            "video": False,
        },
        test={
            "targetUri": target_uri,
        },
        warnings=warnings,
    )


@app.get("/api/rtc/preflight")
async def rtc_preflight(
    bff_session: Optional[str] = Cookie(default=None, alias=settings.session_cookie_name),
):
    session_id, _ = _require_session(bff_session)

    profile = session_store.get_sip_test_profile(session_id)
    if not profile:
        return {
            "ok": False,
            "ready": False,
            "checks": [
                {"name": "session", "ok": True},
                {"name": "sip_profile", "ok": False, "detail": "POST /api/rtc/profile fehlt"},
            ],
        }

    checks = []
    ws_server = profile.get("ws_server")
    sip_uri = profile.get("sip_uri")
    auth_user = profile.get("authorization_username")
    pwd = profile.get("password")

    checks.append({"name": "session", "ok": True})
    checks.append({"name": "ws_server", "ok": bool(ws_server), "value": ws_server})
    checks.append({"name": "sip_uri", "ok": bool(sip_uri), "value": sip_uri})
    checks.append({"name": "authorization_username", "ok": bool(auth_user), "value": auth_user})
    checks.append({"name": "password_present", "ok": bool(pwd)})

    ready = all(c["ok"] for c in checks)
    return {"ok": True, "ready": ready, "checks": checks}