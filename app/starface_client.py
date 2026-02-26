import base64
import hashlib
from typing import Any, Optional

import httpx


class StarfaceError(Exception):
    def __init__(self, message: str, status_code: int | None = None, payload: Any = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.payload = payload


class StarfaceClient:
    def __init__(
        self,
        base_url: str,
        verify_tls: bool | str,
        timeout_seconds: float = 10.0,
        rest_login_version: str = "2",   # <-- neu
    ) -> None:
        if not base_url:
            raise ValueError("STARFACE_BASE_URL ist leer")
        self.base_url = base_url.rstrip("/")
        self.verify_tls = verify_tls
        self.timeout_seconds = timeout_seconds
        self.rest_login_version = rest_login_version

    def _default_headers(self) -> dict[str, str]:
        # Für Login v2 zwingend nötig
        return {"X-Version": self.rest_login_version}

    async def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=self.base_url,
            verify=self.verify_tls,
            timeout=httpx.Timeout(self.timeout_seconds),
        )

    @staticmethod
    def _sha512_hex(value: str) -> str:
        return hashlib.sha512(value.encode("utf-8")).hexdigest().lower()

    @classmethod
    def build_secret_internal(cls, login_id: str, password: str, nonce: str) -> str:
        pwhash = cls._sha512_hex(password)
        outer = cls._sha512_hex(f"{login_id}{nonce}{pwhash}")
        return f"{login_id}:{outer}"

    @staticmethod
    def build_secret_ad(login_id: str, password: str, nonce: str) -> str:
        raw = f"{login_id}{nonce}{password}".encode("utf-8")
        return base64.b64encode(raw).decode("ascii")

    async def get_login_template(self) -> dict[str, Any]:
        async with await self._client() as client:
            resp = await client.get("/rest/login", headers=self._default_headers())  # <-- Header gesetzt
        if resp.status_code != 200:
            raise StarfaceError("GET /rest/login fehlgeschlagen", resp.status_code, _safe_json(resp))
        data = _safe_json(resp)
        if not isinstance(data, dict) or "nonce" not in data:
            raise StarfaceError("Ungültige Antwort von GET /rest/login", resp.status_code, data)
        return data

    async def login(self, login_id: str, password: str, login_type: Optional[str] = None) -> tuple[str, str]:
        template = await self.get_login_template()
        nonce = template.get("nonce")
        effective_login_type = login_type or template.get("loginType") or "Internal"

        if not nonce:
            raise StarfaceError("STARFACE Login-Template enthält keine nonce", 200, template)

        if effective_login_type == "ActiveDirectory":
            secret = self.build_secret_ad(login_id, password, nonce)
        else:
            effective_login_type = "Internal"
            secret = self.build_secret_internal(login_id, password, nonce)

        body = {
            "loginType": effective_login_type,
            "nonce": nonce,
            "secret": secret,
        }

        headers = {
            **self._default_headers(),                # <-- X-Version: 2
            "Content-Type": "application/json",
        }

        async with await self._client() as client:
            resp = await client.post("/rest/login", json=body, headers=headers)

        data = _safe_json(resp)
        if resp.status_code != 200:
            raise StarfaceError("POST /rest/login fehlgeschlagen", resp.status_code, data)

        token = (data or {}).get("token")
        if not token:
            raise StarfaceError("STARFACE hat kein authToken geliefert", resp.status_code, data)

        return token, effective_login_type

    async def logout(self, auth_token: str) -> None:
        headers = {
            **self._default_headers(),
            "authToken": auth_token,
        }
        async with await self._client() as client:
            resp = await client.delete("/rest/login", headers=headers)
        if resp.status_code not in (200, 204, 401, 403):
            raise StarfaceError("DELETE /rest/login fehlgeschlagen", resp.status_code, _safe_json(resp))

    async def get_users_me(self, auth_token: str) -> dict[str, Any]:
        headers = {
            **self._default_headers(),
            "authToken": auth_token,
        }
        async with await self._client() as client:
            resp = await client.get("/rest/users/me", headers=headers)
        data = _safe_json(resp)
        if resp.status_code != 200:
            raise StarfaceError("GET /rest/users/me fehlgeschlagen", resp.status_code, data)
        return data if isinstance(data, dict) else {"raw": data}


def _safe_json(resp: httpx.Response) -> Any:
    try:
        return resp.json()
    except Exception:
        return {"raw_text": resp.text}