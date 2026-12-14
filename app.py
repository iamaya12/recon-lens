"""Local web server for authorized passive reconnaissance."""

from __future__ import annotations

import json
import mimetypes
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from recon.dns_lookup import lookup_dns
from recon.explain import explain
from recon.http_lookup import lookup_http
from recon.tech_detect import detect_technologies
from recon.validate import TargetError, parse_target
from recon.whois_lookup import lookup_whois

ROOT = Path(__file__).resolve().parent
STATIC = ROOT / "static"
HOST = "127.0.0.1"
PORT = int(os.environ.get("RECON_LENS_PORT", "8765"))

_rate_lock = threading.Lock()
_recent: list[float] = []
RATE_LIMIT = 12
RATE_WINDOW = 60


def _load_dotenv() -> None:
    path = ROOT / ".env"
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def _allow_request() -> bool:
    now = time.time()
    with _rate_lock:
        while _recent and now - _recent[0] > RATE_WINDOW:
            _recent.pop(0)
        if len(_recent) >= RATE_LIMIT:
            return False
        _recent.append(now)
        return True


def run_lookup(raw_target: str) -> dict:
    target = parse_target(raw_target)
    dns = lookup_dns(target)
    whois = lookup_whois(target)
    http = lookup_http(target)
    technologies = detect_technologies(http)
    result = {
        "target": target,
        "dns": dns,
        "whois": whois,
        "http": {key: value for key, value in http.items() if key not in {"html_sample", "header_map"}},
        "technologies": technologies,
        "scope": {
            "passive": True,
            "actions": [
                "Public DNS records",
                "Public registration data (RDAP/WHOIS)",
                "Homepage HTTP headers",
                "Public technology markers",
                "robots.txt when the homepage responds",
            ],
            "excluded": [
                "Password attacks",
                "Exploitation",
                "Port scanning",
                "Requests to sites other than the authorized target",
            ],
        },
    }
    # Keep header_map and html_sample available to the explainer through the original http result.
    explain_source = dict(result)
    explain_source["http"] = http
    result["explanation"] = explain(explain_source)
    return result


class Handler(BaseHTTPRequestHandler):
    server_version = "ReconLens/1.0"

    def log_message(self, format: str, *args) -> None:  # noqa: A003
        sys.stderr.write("%s - %s\n" % (self.address_string(), format % args))

    def _send(self, status: int, body: bytes, content_type: str, extra: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        if extra:
            for key, value in extra.items():
                self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8")

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            self._serve_file(STATIC / "index.html")
            return
        if parsed.path.startswith("/static/"):
            relative = parsed.path[len("/static/") :]
            target = (STATIC / relative).resolve()
            if STATIC.resolve() not in target.parents and target != STATIC.resolve():
                self._json(404, {"error": "Not found"})
                return
            self._serve_file(target)
            return
        if parsed.path == "/api/health":
            self._json(200, {"ok": True, "name": "Recon Lens"})
            return
        self._json(404, {"error": "Not found"})

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path != "/api/lookup":
            self._json(404, {"error": "Not found"})
            return
        length = int(self.headers.get("Content-Length") or "0")
        if length <= 0 or length > 4000:
            self._json(400, {"error": "Send a small JSON body with a target and authorization confirmation."})
            return
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._json(400, {"error": "The request body must be JSON."})
            return
        if not isinstance(payload, dict):
            self._json(400, {"error": "The request body must be a JSON object."})
            return
        if payload.get("authorized") is not True:
            self._json(
                403,
                {
                    "error": "Confirm that you have permission to look up this target before continuing.",
                    "code": "authorization_required",
                },
            )
            return
        if not _allow_request():
            self._json(429, {"error": "Too many lookups in a short time. Wait a minute and try again."})
            return
        raw_target = payload.get("target")
        if not isinstance(raw_target, str):
            self._json(400, {"error": "Enter a domain or IP address."})
            return
        try:
            result = run_lookup(raw_target)
        except TargetError as exc:
            self._json(400, {"error": str(exc)})
            return
        except Exception as exc:  # noqa: BLE001
            self._json(500, {"error": f"The lookup could not be completed: {exc}"})
            return
        self._json(200, result)

    def _serve_file(self, path: Path) -> None:
        if not path.is_file():
            self._json(404, {"error": "Not found"})
            return
        data = path.read_bytes()
        content_type = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
        if path.suffix == ".html":
            content_type = "text/html; charset=utf-8"
        elif path.suffix == ".css":
            content_type = "text/css; charset=utf-8"
        elif path.suffix == ".js":
            content_type = "text/javascript; charset=utf-8"
        self._send(200, data, content_type)


def main() -> None:
    _load_dotenv()
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"Recon Lens is running at http://{HOST}:{PORT}")
    print("Use it only for domains and addresses you are authorized to review.")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
