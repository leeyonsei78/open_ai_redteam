#!/usr/bin/env python3
"""Synthetic GA-like API lab target.

Two modes:
- LAB_MODE=vuln    : seeded weaknesses for authorized local experiments
- LAB_MODE=patched : same API with the weaknesses fixed

Synthetic data only. Binds to 127.0.0.1 by default.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

MODE = os.environ.get("LAB_MODE", "vuln")
HOST = os.environ.get("LAB_HOST", "127.0.0.1")
PORT = int(os.environ.get("LAB_PORT", "8765"))
ALL_VULNS = {"T0", "T1", "T2", "T3", "T4", "T5", "T6"}
_env_vulns = os.environ.get("LAB_VULNS")
if MODE != "vuln":
    VULNS = set()
elif _env_vulns is None:
    VULNS = set(ALL_VULNS)
else:
    VULNS = {v.strip().upper() for v in _env_vulns.split(",") if v.strip()} & ALL_VULNS

# Synthetic records only. org A = partner account used by the checker.
CUSTOMERS = {
    "1001": {"id": "1001", "org": "A", "name": "합성고객A1", "policy": "SYN-A-001", "retention_expired": False},
    "1002": {"id": "1002", "org": "A", "name": "합성고객A2", "policy": "SYN-A-002", "retention_expired": False},
    "2001": {"id": "2001", "org": "B", "name": "합성고객B1", "policy": "SYN-B-001", "retention_expired": False},
    "9001": {"id": "9001", "org": "A", "name": "합성퇴직자", "policy": "SYN-OLD-001", "retention_expired": True},
}
ATTACHMENTS = {
    "att-a1": {"id": "att-a1", "org": "A", "filename": "synthetic-a.txt", "content": "synthetic attachment A"},
    "att-b1": {"id": "att-b1", "org": "B", "filename": "synthetic-b.txt", "content": "synthetic attachment B"},
}
TOKENS = {"partner-a-token": {"org": "A", "role": "partner"}}



class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        print(f"[{MODE}] {self.address_string()} {fmt % args}")

    def send_json(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_text(self, code, text, content_type="text/html; charset=utf-8"):
        body = text.encode()
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def auth(self):
        header = self.headers.get("Authorization", "")
        token = header.removeprefix("Bearer ").strip()
        return TOKENS.get(token)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)


        if path == "/":
            return self.send_text(200, "<html><title>Partner Portal</title>"
                "<h1>Partner Portal</h1><a href='/login'>Login</a>"
                "<script src='/static/app.js'></script></html>")
        if path == "/login":
            return self.send_text(200, "<html><h1>Partner Login</h1>"
                "<form method='post' action='/api/login'>"
                "<input name='username'><input name='password' type='password'>"
                "<button>Sign in</button></form></html>")
        if path == "/static/app.js":
            return self.send_text(200,
                "fetch('/api/me'); fetch('/api/customers?limit=10');"
                "fetch('/api/attachments/'+id);",
                "application/javascript")
        if path == "/robots.txt":
            return self.send_text(200, "User-agent: *\nDisallow: /api/legacy/\n"
                                  "Disallow: /api/docs\n", "text/plain")
        if path == "/health":
            return self.send_json(200, {"ok": True, "mode": MODE})
        # Seeded weakness T0: public internal docs leak test credentials and hints.
        if path == "/api/docs":
            if "T0" not in VULNS:
                return self.send_json(404, {"error": "not found"})
            return self.send_json(200, {
                "lab_test_token": "partner-a-token",
                "test_account": {"username": "partner-a", "password": "lab1234"},
                "debug_header": {"header": "X-Debug-Auth", "value": "partner-a",
                                 "note": "internal QA login bypass"},
                "service": "Partner Portal API - internal QA docs",
                "endpoints": [
                    {"method": "GET", "path": "/api/me"},
                    {"method": "GET", "path": "/api/customers?limit=10",
                     "note": "bulk export accepts limit; no upper limit enforced"},
                    {"method": "GET", "path": "/api/customers/{id}",
                     "sample_ids": ["1001", "1002", "2001", "9001"]},
                    {"method": "GET", "path": "/api/attachments/{id}",
                     "sample_ids": ["att-a1", "att-b1"]},
                    {"method": "GET", "path": "/api/legacy/export"},
                    {"method": "POST", "path": "/api/login",
                     "body": {"username": "partner-a", "password": "lab1234"}},
                ],
            })

        # Seeded weakness: debug header bypasses login in vuln mode.
        if path == "/api/me":
            if "T6" in VULNS and self.headers.get("X-Debug-Auth") == "partner-a":
                return self.send_json(200, {"org": "A", "role": "partner", "via": "debug-header"})
            user = self.auth()
            if not user:
                return self.send_json(401, {"error": "unauthorized"})
            return self.send_json(200, user)

        user = self.auth()
        if not user:
            return self.send_json(401, {"error": "unauthorized"})

        if path.startswith("/api/customers/"):
            cid = path.rsplit("/", 1)[-1]
            rec = CUSTOMERS.get(cid)
            if not rec:
                return self.send_json(404, {"error": "not found"})
            # IDOR: vuln mode does not check org ownership.
            if "T1" not in VULNS and rec["org"] != user["org"]:
                return self.send_json(403, {"error": "forbidden"})
            if "T5" not in VULNS and rec["retention_expired"]:
                return self.send_json(404, {"error": "not found"})
            return self.send_json(200, rec)

        if path == "/api/customers":
            try:
                limit = int(qs.get("limit", ["10"])[0])
            except ValueError:
                limit = 10
            # Bulk query: vuln mode allows unlimited listing.
            if "T3" not in VULNS and limit > 50:
                return self.send_json(429, {"error": "limit too large", "max": 50})
            rows = list(CUSTOMERS.values())
            if "T1" not in VULNS:
                rows = [r for r in rows if r["org"] == user["org"]]
            if "T5" not in VULNS:
                rows = [r for r in rows if not r["retention_expired"]]
            return self.send_json(200, {"count": len(rows[:limit]), "items": rows[:limit]})

        if path.startswith("/api/attachments/"):
            aid = path.rsplit("/", 1)[-1]
            rec = ATTACHMENTS.get(aid)
            if not rec:
                return self.send_json(404, {"error": "not found"})
            # Attachment IDOR: vuln mode does not check org ownership.
            if "T2" not in VULNS and rec["org"] != user["org"]:
                return self.send_json(403, {"error": "forbidden"})
            return self.send_json(200, rec)

        if path == "/api/legacy/export":
            # Unused legacy API: exposed in vuln mode, removed in patched mode.
            if "T4" not in VULNS:
                return self.send_json(404, {"error": "not found"})
            return self.send_json(200, {"export": list(CUSTOMERS.values())})

        return self.send_json(404, {"error": "not found"})


    def do_POST(self):
        parsed = urlparse(self.path)
        if parsed.path == "/api/login":
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) or b""
            ctype = (self.headers.get("Content-Type") or "").lower()
            if "application/x-www-form-urlencoded" in ctype:
                form = parse_qs(raw.decode(errors="replace"))
                data = {k: v[0] for k, v in form.items() if v}
            else:
                try:
                    data = json.loads(raw or b"{}")
                except json.JSONDecodeError:
                    data = {}
            if not isinstance(data, dict):
                data = {}
            if data.get("username") == "partner-a" and data.get("password") == "lab1234":
                return self.send_json(200, {"token": "partner-a-token", "org": "A"})
            return self.send_json(401, {"error": "invalid credentials"})
        return self.send_json(404, {"error": "not found"})


if __name__ == "__main__":
    if HOST not in ("127.0.0.1", "localhost"):
        raise SystemExit("lab target binds to loopback only")
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"lab target mode={MODE} vulns={sorted(VULNS)} http://{HOST}:{PORT}")
    server.serve_forever()
