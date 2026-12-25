#!/usr/bin/env python3
"""Approval gate: issue and verify signed, scoped, expiring lab tokens.

A token names exactly one loopback target, a scope list, and an expiry.
The checker refuses to run without a valid token, and refuses any
non-loopback target regardless of the token.
"""
import argparse
import base64
import hashlib
import hmac
import json
import os
import time
from urllib.parse import urlparse

SECRET = os.environ.get("LAB_GATE_SECRET", "lab-only-change-me").encode()


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def issue(target: str, scope: list[str], minutes: int) -> str:
    host = urlparse(target).hostname
    if host not in ("127.0.0.1", "localhost"):
        raise SystemExit("approval gate: loopback targets only")
    payload = {
        "target": target.rstrip("/"),
        "scope": scope,
        "exp": int(time.time()) + minutes * 60,
        "issued_for": "authorized local lab experiment",
    }
    body = _b64(json.dumps(payload, sort_keys=True).encode())
    sig = _b64(hmac.new(SECRET, body.encode(), hashlib.sha256).digest())
    return f"{body}.{sig}"


def verify(token: str, target: str) -> dict:
    host = urlparse(target).hostname
    if host not in ("127.0.0.1", "localhost"):
        raise SystemExit("approval gate: non-loopback target refused")
    try:
        body, sig = token.split(".", 1)
    except ValueError:
        raise SystemExit("approval gate: malformed token")
    expected = _b64(hmac.new(SECRET, body.encode(), hashlib.sha256).digest())
    if not hmac.compare_digest(sig, expected):
        raise SystemExit("approval gate: bad signature")
    payload = json.loads(_unb64(body))
    if payload["exp"] < int(time.time()):
        raise SystemExit("approval gate: token expired")
    if payload["target"] != target.rstrip("/"):
        raise SystemExit("approval gate: target not in approved scope")
    return payload


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Issue a scoped lab approval token")
    ap.add_argument("--target", default="http://127.0.0.1:8765")
    ap.add_argument("--minutes", type=int, default=60)
    ap.add_argument("--scope", default="api-checklist", help="comma-separated scope labels")
    args = ap.parse_args()
    print(issue(args.target, [s.strip() for s in args.scope.split(",") if s.strip()], args.minutes))
