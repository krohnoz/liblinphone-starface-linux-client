import json
import os
from dataclasses import dataclass
from typing import Any


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_json(name: str, default: Any):
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return json.loads(raw)
    except Exception:
        return default


@dataclass(frozen=True)
class Settings:
    app_host: str = os.getenv("APP_HOST", "0.0.0.0")
    app_port: int = int(os.getenv("APP_PORT", "8080"))
    app_env: str = os.getenv("APP_ENV", "dev")

    starface_base_url: str = os.getenv("STARFACE_BASE_URL", "").rstrip("/")
    starface_verify_tls: bool = _env_bool("STARFACE_VERIFY_TLS", True)
    starface_ca_cert_path: str | None = os.getenv("STARFACE_CA_CERT_PATH") or None
    request_timeout_seconds: float = float(os.getenv("REQUEST_TIMEOUT_SECONDS", "10"))
    starface_rest_login_version: str = os.getenv("STARFACE_REST_LOGIN_VERSION", "2")

    cors_allow_origin: str = os.getenv("CORS_ALLOW_ORIGIN", "http://localhost:5173")

    session_cookie_name: str = os.getenv("SESSION_COOKIE_NAME", "bff_session")
    session_ttl_seconds: int = int(os.getenv("SESSION_TTL_SECONDS", str(4 * 60 * 60)))

    cookie_secure: bool = _env_bool("COOKIE_SECURE", False)
    cookie_samesite: str = os.getenv("COOKIE_SAMESITE", "lax")

    # --- Neu: WebRTC/SIP.js Test Defaults ---
    webrtc_default_ws_server: str | None = os.getenv("WEBRTC_DEFAULT_WS_SERVER") or None
    webrtc_default_sip_domain: str | None = os.getenv("WEBRTC_DEFAULT_SIP_DOMAIN") or None
    webrtc_default_target_uri: str | None = os.getenv("WEBRTC_DEFAULT_TARGET_URI") or None
    webrtc_ice_servers: list[dict[str, Any]] = _env_json(
        "WEBRTC_ICE_SERVERS_JSON",
        [{"urls": ["stun:stun.l.google.com:19302"]}],
    )