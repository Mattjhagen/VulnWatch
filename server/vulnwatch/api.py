"""HTTP API and static web UI server for Vulnwatch."""

from __future__ import annotations

import hmac
import json
import logging
import mimetypes
import os
import re
import threading
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional
from urllib.parse import parse_qs, unquote, urlsplit

from . import __version__
from .config import Config
from .service import BusyError, Service, ServiceError

LOG = logging.getLogger("vulnwatch.api")
MAX_BODY = 2 * 1024 * 1024
EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")

FALLBACK_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Vulnwatch</title>
<style>body{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;background:#0b0b0c;color:#e8e8ea;padding:2rem;line-height:1.55}code{background:#1b1b1f;padding:.15rem .4rem}a{color:#9ecbff}</style></head>
<body><h1>Vulnwatch is running</h1>
<p>The web tracker assets are not installed. Run <code>bun run build</code> and point the service at <code>dist/client</code>, or use the terminal interface.</p>
<pre>vulnwatch tui
vulnwatch scan
vulnwatch status</pre>
<p>API: <a href="/api/health">/api/health</a> · <a href="/api/state">/api/state</a> · <a href="/api/activity">/api/activity</a></p>
</body></html>"""


def _is_within(path: str, root: str) -> bool:
    try:
        return os.path.commonpath([os.path.realpath(path), os.path.realpath(root)]) == os.path.realpath(root)
    except ValueError:
        return False


class VulnwatchServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple, service: Service, config: Config):
        self.service = service
        self.config = config
        self.static_root = os.path.realpath(config.static_dir) if config.static_dir else None
        super().__init__(address, Handler)


class Handler(BaseHTTPRequestHandler):
    server_version = "Vulnwatch/" + __version__
    protocol_version = "HTTP/1.1"
    server: VulnwatchServer

    # ------------------------------------------------------------------
    # Low-level helpers
    # ------------------------------------------------------------------

    def log_message(self, fmt: str, *args: Any) -> None:
        LOG.debug("%s - %s", self.address_string(), fmt % args)

    def _send(self, status: int, body: bytes, content_type: str, extra: Optional[Dict[str, str]] = None, send_body: bool = True) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Connection", "close")
        if extra:
            for key, value in extra.items():
                self.send_header(key, value)
        self.end_headers()
        if send_body and body:
            self.wfile.write(body)
        self.close_connection = True

    def _json(self, status: int, payload: Any, send_body: bool = True) -> None:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8", {"Cache-Control": "no-store"}, send_body=send_body)

    def _error(self, status: int, message: str) -> None:
        self._json(status, {"error": message})

    def _authorized(self) -> bool:
        token = self.server.config.token
        if not token:
            return True
        header = self.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return False
        return hmac.compare_digest(header[7:].strip(), token)

    def _require_auth(self) -> bool:
        if self._authorized():
            return True
        self._error(401, "Unauthorized. Send Authorization: Bearer <token>.")
        return False

    def _read_json(self, allow_empty: bool = False) -> tuple:
        """Return (data, ok). Sends the error response itself when not ok."""
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            if allow_empty:
                return {}, True
            self._error(411, "Content-Length is required.")
            return None, False
        try:
            length = int(raw_length)
        except ValueError:
            self._error(400, "Invalid Content-Length.")
            return None, False
        if length < 0:
            self._error(400, "Invalid Content-Length.")
            return None, False
        if length > MAX_BODY:
            # Drain a bounded amount so the client can receive the 413 instead
            # of a TCP reset while it is still writing the request body.
            remaining = min(length, 8 * 1024 * 1024)
            while remaining > 0:
                chunk = self.rfile.read(min(65536, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
            self._error(413, "Request is too large.")
            return None, False
        if length == 0:
            if allow_empty:
                return {}, True
            self._error(400, "A JSON body is required.")
            return None, False
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            self._error(400, "Body must be valid JSON.")
            return None, False
        return data, True

    # ------------------------------------------------------------------
    # GET
    # ------------------------------------------------------------------

    def do_GET(self) -> None:
        self._handle_get(send_body=True)

    def do_HEAD(self) -> None:
        self._handle_get(send_body=False)

    def _handle_get(self, send_body: bool) -> None:
        try:
            parsed = urlsplit(self.path)
            path = unquote(parsed.path)
            if path == "/api/health":
                self._health(send_body)
                return
            if path.startswith("/api/"):
                if not self._require_auth():
                    return
                if path == "/api/state":
                    self._json(200, self.server.service.get_state(), send_body)
                elif path == "/api/activity":
                    self._json(200, self.server.service.activity_snapshot(), send_body)
                elif path == "/api/watch":
                    self._json(200, self.server.service.get_watch(), send_body)
                elif path == "/api/security":
                    self._json(200, self.server.service.get_security(), send_body)
                elif path == "/api/settings":
                    self._json(200, self.server.service.get_settings(), send_body)
                elif path == "/api/runs":
                    query = parse_qs(parsed.query)
                    try:
                        limit = int((query.get("limit") or ["20"])[0])
                    except ValueError:
                        limit = 20
                    self._json(200, {"runs": self.server.service.get_runs(limit)}, send_body)
                else:
                    self._json(404, {"error": "Not found"}, send_body)
                return
            self._serve_static(path, send_body)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            LOG.error("GET failed:\n%s", traceback.format_exc())
            try:
                self._error(500, "Internal server error.")
            except OSError:
                pass

    def _health(self, send_body: bool = True) -> None:
        service = self.server.service
        activity = service.activity_snapshot()
        settings = service.get_settings()
        payload = {
            "ok": True,
            "name": "vulnwatch",
            "version": __version__,
            "hostname": settings.get("hostname"),
            "activity": {
                "running": activity.get("running"),
                "kind": activity.get("kind"),
                "percent": activity.get("percent"),
                "message": activity.get("message"),
                "success": activity.get("success"),
                "error": activity.get("error"),
                "startedAt": activity.get("startedAt"),
                "finishedAt": activity.get("finishedAt"),
            },
            "autoMode": settings.get("autoMode"),
            "interval": settings.get("interval"),
            "lastScanAt": activity.get("lastScanAt"),
            "counts": activity.get("counts"),
        }
        self._json(200, payload, send_body)

    def _serve_static(self, path: str, send_body: bool = True) -> None:
        root = self.server.static_root
        index = os.path.join(root, "index.html") if root else ""
        if not root or not os.path.isfile(index):
            self._send(200, FALLBACK_HTML.encode("utf-8"), "text/html; charset=utf-8", {"Cache-Control": "no-store"}, send_body=send_body)
            return
        rel = path.lstrip("/") or "index.html"
        parts = rel.split("/")
        if any(part in ("..", "") or part.startswith(".") for part in parts):
            self._send(404, b"Not found", "text/plain; charset=utf-8", send_body=send_body)
            return
        target = os.path.realpath(os.path.join(root, rel))
        if not _is_within(target, root):
            self._send(404, b"Not found", "text/plain; charset=utf-8", send_body=send_body)
            return
        if os.path.isdir(target):
            target = os.path.join(target, "index.html")
        is_asset = rel.startswith("assets/")
        if not os.path.isfile(target):
            # Single-page app fallback for /app, /app/board, etc.
            target = index
            is_asset = False
        try:
            with open(target, "rb") as handle:
                body = handle.read()
        except OSError:
            self._send(404, b"Not found", "text/plain; charset=utf-8", send_body=send_body)
            return
        ctype = mimetypes.guess_type(target)[0] or "application/octet-stream"
        if ctype in ("text/html", "text/css", "text/javascript", "application/javascript", "application/json", "image/svg+xml"):
            ctype += "; charset=utf-8"
        cache = "public, max-age=31536000, immutable" if is_asset else "no-store"
        self._send(200, body, ctype, {"Cache-Control": cache}, send_body=send_body)

    # ------------------------------------------------------------------
    # PUT
    # ------------------------------------------------------------------

    def do_PUT(self) -> None:
        try:
            path = unquote(urlsplit(self.path).path)
            if not path.startswith("/api/"):
                self._error(405, "Method not allowed.")
                return
            if not self._require_auth():
                return
            if path == "/api/state":
                data, ok = self._read_json()
                if not ok:
                    return
                try:
                    state = self.server.service.merge_state(data)
                except ValueError as exc:
                    self._error(400, str(exc))
                    return
                self._json(200, state)
            elif path == "/api/settings":
                data, ok = self._read_json()
                if not ok:
                    return
                try:
                    settings = self.server.service.update_settings(data)
                except ServiceError as exc:
                    self._error(400, str(exc))
                    return
                self._json(200, settings)
            else:
                self._error(404, "Not found")
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            LOG.error("PUT failed:\n%s", traceback.format_exc())
            try:
                self._error(500, "Internal server error.")
            except OSError:
                pass

    # ------------------------------------------------------------------
    # POST
    # ------------------------------------------------------------------

    def do_POST(self) -> None:
        try:
            path = unquote(urlsplit(self.path).path)
            if not path.startswith("/api/"):
                self._error(405, "Method not allowed.")
                return
            if path == "/api/subscribe":
                data, ok = self._read_json()
                if not ok:
                    return
                email = data.get("email").strip() if isinstance(data, dict) and isinstance(data.get("email"), str) else ""
                if not EMAIL_RE.match(email) or len(email) > 254:
                    self._error(400, "Enter a valid email address.")
                    return
                self._json(200, {"ok": True, "demo": True})
                return
            if not self._require_auth():
                return
            if path == "/api/scan":
                _data, ok = self._read_json(allow_empty=True)
                if not ok:
                    return
                try:
                    self.server.service.start_scan("api")
                except BusyError as exc:
                    self._error(409, str(exc))
                    return
                self._json(202, {"ok": True, "started": True, "activity": self.server.service.activity_snapshot()})
            elif path == "/api/patch":
                data, ok = self._read_json()
                if not ok:
                    return
                if not isinstance(data, dict):
                    self._error(400, "Body must be a JSON object.")
                    return
                all_issues = data.get("all") is True
                dry_run = data.get("dryRun") is True
                numbers = data.get("numbers")
                try:
                    self.server.service.start_patch(numbers, all_issues=all_issues, dry_run=dry_run)
                except BusyError as exc:
                    self._error(409, str(exc))
                    return
                except ServiceError as exc:
                    self._error(400, str(exc))
                    return
                self._json(202, {"ok": True, "started": True, "activity": self.server.service.activity_snapshot()})
            else:
                self._error(404, "Not found")
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            LOG.error("POST failed:\n%s", traceback.format_exc())
            try:
                self._error(500, "Internal server error.")
            except OSError:
                pass


def create_server(config: Config, service: Optional[Service] = None) -> VulnwatchServer:
    service = service or Service(config)
    return VulnwatchServer((config.host, config.port), service, config)
