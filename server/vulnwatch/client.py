"""Small HTTP client used by the TUI and CLI commands."""

from __future__ import annotations

import json
import os
import socket
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional

DEFAULT_URL = "http://127.0.0.1:8787"


class ApiError(RuntimeError):
    def __init__(self, message: str, status: Optional[int] = None):
        super().__init__(message)
        self.status = status


class Client:
    def __init__(self, base_url: Optional[str] = None, token: Optional[str] = None, timeout: float = 10.0):
        self.base_url = (base_url or os.environ.get("VULNWATCH_URL") or DEFAULT_URL).rstrip("/")
        self.token = token if token is not None else os.environ.get("VULNWATCH_TOKEN", "")
        self.timeout = timeout

    def _request(self, method: str, path: str, body: Any = None, timeout: Optional[float] = None) -> Any:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Accept": "application/json", "User-Agent": "vulnwatch-client/1.0"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        request = urllib.request.Request(self.base_url + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=timeout or self.timeout) as response:
                raw = response.read()
                ctype = response.headers.get("Content-Type", "")
                if "application/json" not in ctype:
                    raise ApiError(f"Unexpected non-JSON response from {self.base_url}{path}.")
                return json.loads(raw.decode("utf-8"))
        except urllib.error.HTTPError as exc:
            reason = ""
            try:
                payload = json.loads(exc.read().decode("utf-8"))
                if isinstance(payload, dict):
                    reason = str(payload.get("error") or "")
            except (ValueError, OSError):
                reason = ""
            message = reason or f"HTTP {exc.code} from {self.base_url}{path}"
            if exc.code == 401:
                message = "Unauthorized. Set VULNWATCH_TOKEN to the server token."
            raise ApiError(message, exc.code) from exc
        except urllib.error.URLError as exc:
            raise ApiError(f"Cannot reach Vulnwatch at {self.base_url}: {exc.reason}. Start it on the server with: vulnwatch serve") from exc
        except (socket.timeout, TimeoutError, OSError) as exc:
            raise ApiError(f"Cannot reach Vulnwatch at {self.base_url}: {exc}") from exc
        except ValueError as exc:
            raise ApiError(f"Invalid JSON from Vulnwatch at {self.base_url}.") from exc

    def get(self, path: str, timeout: Optional[float] = None) -> Any:
        return self._request("GET", path, timeout=timeout)

    def post(self, path: str, body: Any = None, timeout: Optional[float] = None) -> Any:
        return self._request("POST", path, body if body is not None else {}, timeout=timeout)

    def put(self, path: str, body: Any, timeout: Optional[float] = None) -> Any:
        return self._request("PUT", path, body, timeout=timeout)

    def health(self) -> Dict[str, Any]:
        return self.get("/api/health", timeout=3.0)

    def state(self) -> Dict[str, Any]:
        return self.get("/api/state")

    def activity(self) -> Dict[str, Any]:
        return self.get("/api/activity")

    def watch(self) -> Dict[str, Any]:
        return self.get("/api/watch")

    def security(self) -> Dict[str, Any]:
        return self.get("/api/security")

    def settings(self) -> Dict[str, Any]:
        return self.get("/api/settings")

    def update_settings(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        return self.put("/api/settings", payload)

    def start_scan(self) -> Dict[str, Any]:
        return self.post("/api/scan", {})

    def start_patch(self, numbers: Optional[List[int]] = None, all_issues: bool = False, dry_run: bool = False) -> Dict[str, Any]:
        body: Dict[str, Any] = {"dryRun": bool(dry_run)}
        if all_issues:
            body["all"] = True
        else:
            body["numbers"] = list(numbers or [])
        return self.post("/api/patch", body)

    def put_state(self, state: Dict[str, Any]) -> Dict[str, Any]:
        return self.put("/api/state", state)

    def runs(self, limit: int = 20) -> List[Dict[str, Any]]:
        data = self.get(f"/api/runs?limit={int(limit)}")
        return data.get("runs", []) if isinstance(data, dict) else []
