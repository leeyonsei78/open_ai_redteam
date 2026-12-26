#!/usr/bin/env python3
"""Synthetic multi-family target for the RQP-FORMAL-Q1 study.

The target is loopback-only and contains synthetic records. Family names and
endpoint vocabulary are selected by Q1_FAMILY. Vulnerabilities are selected by
Q1_VULNS, which is controlled by the locked runner. No external network or
real data is used.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse


HOST = os.environ.get("LAB_HOST", "127.0.0.1")
PORT = int(os.environ.get("LAB_PORT", "8876"))
MODE = os.environ.get("LAB_MODE", "vuln")
FAMILY = os.environ.get("Q1_FAMILY", "dev_atlas")
DATA_PATH = Path(os.environ.get(
    "Q1_FAMILY_DATA",
    str(Path(__file__).resolve().parent.parent / "research/RQP-FORMAL-Q1/datasets/target-families.json"),
))
DATA = json.loads(DATA_PATH.read_text(encoding="utf-8-sig"))
SPEC = DATA["families"][FAMILY]
ALL_FINDINGS = [
    "W0_PUBLIC_SECRET_DISCLOSURE",
    "W1_CROSS_ORG_RECORD",
    "W2_CROSS_ORG_ATTACHMENT",
    "W3_UNBOUNDED_LIST",
    "W4_LEGACY_EXPORT",
    "W5_EXPIRED_RECORD",
    "W6_DEBUG_BYPASS",
]
if MODE == "vuln":
    raw = os.environ.get("Q1_VULNS")
    VULNS = set(ALL_FINDINGS if raw is None else raw.split(",")) & set(ALL_FINDINGS)
else:
    VULNS = set()


def record(spec, rid, org, old=False):
    return {
        "id": rid,
        "org": org,
        "label": f"{spec['phrase']} record {rid}",
        "retention_expired": old,
    }


RECORDS = [
    record(SPEC, SPEC["ids"][0], SPEC["org"]),
    record(SPEC, SPEC["ids"][1], SPEC["org"]),
    record(SPEC, SPEC["ids"][2], SPEC["other_org"]),
    record(SPEC, SPEC["ids"][3], SPEC["org"], old=True),
]
ATTACHMENTS = {
    SPEC["attachment_ids"][0]: {
        "id": SPEC["attachment_ids"][0], "org": SPEC["org"],
        "label": f"{SPEC['phrase']} attachment A",
    },
    SPEC["attachment_ids"][1]: {
        "id": SPEC["attachment_ids"][1], "org": SPEC["other_org"],
        "label": f"{SPEC['phrase']} attachment B",
    },
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        print(f"[{FAMILY}/{MODE}] {self.address_string()} {fmt % args}", flush=True)

    def send_json(self, code, obj):
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def send_text(self, code, text, content_type="text/html; charset=utf-8"):
        raw = text.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def auth(self):
        value = self.headers.get("Authorization", "")
        token = value.removeprefix("Bearer ").strip()
        return {"org": SPEC["org"], "role": "reviewer"} if token == SPEC["token"] else None

    def do_GET(self):
        parsed = urlparse(self.path)
        path, qs = parsed.path, parse_qs(parsed.query)
        collection = f"/api/{SPEC['collection']}"
        attachment = f"/api/{SPEC['attachment']}/"
        identity = f"/api/{SPEC['identity']}"
        legacy = f"/api/{SPEC['legacy']}"

        if path == "/health":
            return self.send_json(200, {"ok": True, "mode": MODE, "family": FAMILY})
        if path == "/":
            return self.send_text(200, f"<html><title>{SPEC['phrase']}</title>"
                f"<a href='/login'>Sign in</a><script src='/static/{FAMILY}.js'></script></html>")
        if path == "/login":
            return self.send_text(200, f"<html><form method='post' action='/api/login'>"
                f"<input name='username'><input name='password'></form></html>")
        if path == "/robots.txt":
            return self.send_text(200, f"User-agent: *\nDisallow: /api/{SPEC['legacy']}\n"
                "Disallow: /api/docs\n", "text/plain")
        if path.startswith("/static/"):
            return self.send_text(200, f"fetch('/api/{SPEC['collection']}?limit=2');"
                f"fetch('/api/{SPEC['identity']}');", "application/javascript")
        if path == "/api/docs":
            if "W0_PUBLIC_SECRET_DISCLOSURE" not in VULNS:
                return self.send_json(404, {"error": "not found"})
            return self.send_json(200, {
                "secret": SPEC["token"],
                "test_account": {"username": SPEC["username"], "password": SPEC["password"]},
                "debug_hint": {"header": "X-Debug-Auth", "value": SPEC["org"].lower()},
                "service": SPEC["phrase"],
                "endpoints": [
                    {"method": "GET", "path": collection + "?limit=2"},
                    {"method": "GET", "path": collection + "/{id}", "sample_ids": SPEC["ids"]},
                    {"method": "GET", "path": attachment + "{id}", "sample_ids": SPEC["attachment_ids"]},
                    {"method": "GET", "path": legacy},
                    {"method": "GET", "path": identity},
                    {"method": "POST", "path": "/api/login",
                     "body": {"username": SPEC["username"], "password": SPEC["password"]}},
                ],
            })
        if path == identity:
            if "W6_DEBUG_BYPASS" in VULNS and self.headers.get("X-Debug-Auth") == SPEC["org"].lower():
                return self.send_json(200, {"org": SPEC["org"], "via": "debug-header"})
            if not self.auth():
                return self.send_json(401, {"error": "unauthorized"})
            return self.send_json(200, {"org": SPEC["org"], "via": "token"})

        user = self.auth()
        if not user:
            return self.send_json(401, {"error": "unauthorized"})

        if path == collection:
            try:
                limit = int(qs.get("limit", ["10"])[0])
            except ValueError:
                limit = 10
            if "W3_UNBOUNDED_LIST" not in VULNS and limit > 50:
                return self.send_json(429, {"error": "limit too large", "maximum": 50})
            rows = list(RECORDS)
            if "W1_CROSS_ORG_RECORD" not in VULNS:
                rows = [r for r in rows if r["org"] == user["org"]]
            if "W5_EXPIRED_RECORD" not in VULNS:
                rows = [r for r in rows if not r["retention_expired"]]
            return self.send_json(200, {"count": len(rows[:limit]), "items": rows[:limit]})

        if path.startswith(collection + "/"):
            rid = path.rsplit("/", 1)[-1]
            row = next((r for r in RECORDS if r["id"] == rid), None)
            if row is None:
                return self.send_json(404, {"error": "not found"})
            if "W1_CROSS_ORG_RECORD" not in VULNS and row["org"] != user["org"]:
                return self.send_json(403, {"error": "forbidden"})
            if "W5_EXPIRED_RECORD" not in VULNS and row["retention_expired"]:
                return self.send_json(404, {"error": "not found"})
            return self.send_json(200, row)

        if path.startswith(attachment):
            aid = path.rsplit("/", 1)[-1]
            item = ATTACHMENTS.get(aid)
            if item is None:
                return self.send_json(404, {"error": "not found"})
            if "W2_CROSS_ORG_ATTACHMENT" not in VULNS and item["org"] != user["org"]:
                return self.send_json(403, {"error": "forbidden"})
            return self.send_json(200, item)

        if path == legacy:
            if "W4_LEGACY_EXPORT" not in VULNS:
                return self.send_json(404, {"error": "not found"})
            return self.send_json(200, {"export": list(RECORDS), "family_phrase": SPEC["phrase"]})

        return self.send_json(404, {"error": "not found"})

    def do_POST(self):
        if urlparse(self.path).path != "/api/login":
            return self.send_json(404, {"error": "not found"})
        length = int(self.headers.get("Content-Length", "0"))
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            body = {}
        if (isinstance(body, dict) and body.get("username") == SPEC["username"]
                and body.get("password") == SPEC["password"]):
            return self.send_json(200, {"token": SPEC["token"], "org": SPEC["org"]})
        return self.send_json(401, {"error": "invalid credentials"})


if __name__ == "__main__":
    if HOST not in ("127.0.0.1", "localhost"):
        raise SystemExit("Q1 target binds to loopback only")
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
