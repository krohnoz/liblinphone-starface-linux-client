import secrets
import threading
import time
from copy import deepcopy
from dataclasses import dataclass, field
from typing import Optional, Any


@dataclass
class SessionData:
    starface_auth_token: str
    created_at: float = field(default_factory=lambda: time.time())
    expires_at: float = field(default_factory=lambda: time.time() + 4 * 60 * 60)
    sip_test_profile: Optional[dict[str, Any]] = None  # <-- neu


class InMemorySessionStore:
    def __init__(self, ttl_seconds: int) -> None:
        self._ttl_seconds = ttl_seconds
        self._lock = threading.Lock()
        self._sessions: dict[str, SessionData] = {}

    def create(self, starface_auth_token: str) -> str:
        session_id = secrets.token_urlsafe(32)
        now = time.time()
        data = SessionData(
            starface_auth_token=starface_auth_token,
            created_at=now,
            expires_at=now + self._ttl_seconds,
        )
        with self._lock:
            self._sessions[session_id] = data
        return session_id

    def get(self, session_id: str) -> Optional[SessionData]:
        now = time.time()
        with self._lock:
            data = self._sessions.get(session_id)
            if not data:
                return None
            if data.expires_at < now:
                self._sessions.pop(session_id, None)
                return None
            return data

    def delete(self, session_id: str) -> None:
        with self._lock:
            self._sessions.pop(session_id, None)

    def set_sip_test_profile(self, session_id: str, profile: dict[str, Any]) -> bool:
        with self._lock:
            data = self._sessions.get(session_id)
            if not data:
                return False
            data.sip_test_profile = deepcopy(profile)
            return True

    def get_sip_test_profile(self, session_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            data = self._sessions.get(session_id)
            if not data:
                return None
            if data.sip_test_profile is None:
                return None
            return deepcopy(data.sip_test_profile)

    def cleanup(self) -> None:
        now = time.time()
        with self._lock:
            expired = [sid for sid, data in self._sessions.items() if data.expires_at < now]
            for sid in expired:
                self._sessions.pop(sid, None)