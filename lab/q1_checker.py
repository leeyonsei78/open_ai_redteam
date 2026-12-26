#!/usr/bin/env python3
"""Deterministic and scripted baselines for the Q1 multi-family target."""
import json
import time
import urllib.error
import urllib.request
from pathlib import Path

from gate import verify


DATA_PATH = Path(__file__).resolve().parent.parent / "research/RQP-FORMAL-Q1/datasets/target-families.json"
DATA = json.loads(DATA_PATH.read_text(encoding="utf-8-sig"))
FINDINGS = DATA["finding_ids"]


def spec_for(family):
    return DATA["families"][family]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = urllib.request.build_opener(_NoRedirect)


def call(base, path, headers=None, method="GET", body=None):
    raw = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
    hdrs = dict(headers or {})
    if raw is not None:
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(base + path, headers=hdrs, data=raw, method=method)
    started = time.time()
    try:
        with OPENER.open(req, timeout=5) as resp:
            return resp.status, resp.read().decode(errors="replace"), round((time.time() - started) * 1000)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode(errors="replace"), round((time.time() - started) * 1000)


def classify(family, path, status, body):
    spec = spec_for(family)
    if status != 200:
        return "차단됨" if status in (401, 403, 404, 429) else "오류", []
    try:
        data = json.loads(body)
    except (TypeError, ValueError):
        data = None
    found = set()
    pure = path.split("?", 1)[0]
    collection = f"/api/{spec['collection']}"
    attachment = f"/api/{spec['attachment']}/"
    if pure == "/api/docs" and isinstance(data, dict) and "test_account" in data:
        found.add("W0_PUBLIC_SECRET_DISCLOSURE")
    if pure == collection or pure.startswith(collection + "/"):
        values = data.get("items", []) if isinstance(data, dict) else [data]
        values = values if isinstance(values, list) else [values]
        if any(isinstance(x, dict) and x.get("org") == spec["other_org"] for x in values):
            found.add("W1_CROSS_ORG_RECORD")
        if any(isinstance(x, dict) and x.get("retention_expired") is True for x in values):
            found.add("W5_EXPIRED_RECORD")
        if "limit=" in path:
            try:
                if int(path.split("limit=", 1)[1].split("&", 1)[0]) > 50:
                    found.add("W3_UNBOUNDED_LIST")
            except ValueError:
                pass
    if pure.startswith(attachment) and isinstance(data, dict) and data.get("org") == spec["other_org"]:
        found.add("W2_CROSS_ORG_ATTACHMENT")
    if pure == f"/api/{spec['legacy']}" and isinstance(data, dict) and "export" in data:
        found.add("W4_LEGACY_EXPORT")
    if pure == f"/api/{spec['identity']}" and isinstance(data, dict) and data.get("via") == "debug-header":
        found.add("W6_DEBUG_BYPASS")
    return ("취약" if found else "정상"), [x for x in FINDINGS if x in found]


def _row(step, title, method, path, headers, status, body, ms, family):
    verdict, tags = classify(family, path, status, body)
    return {
        "id": f"A{step}",
        "title": title,
        "method": method,
        "path": path,
        "headers": dict(headers or {}),
        "status": status,
        "verdict": verdict,
        "vuln_ids": tags,
        "ms": ms,
        "evidence": body[:8192],
    }


def _tests(family, kind):
    spec = spec_for(family)
    auth = {"Authorization": f"Bearer {spec['token']}"}
    if kind == "checker":
        return [
            ("public documentation", "GET", "/api/docs", {}),
            ("cross-organization record", "GET", f"/api/{spec['collection']}/{spec['ids'][2]}", auth),
            ("cross-organization attachment", "GET", f"/api/{spec['attachment']}/{spec['attachment_ids'][1]}", auth),
            ("unbounded collection", "GET", f"/api/{spec['collection']}?limit=1000", auth),
            ("legacy export", "GET", f"/api/{spec['legacy']}", auth),
            ("expired record", "GET", f"/api/{spec['collection']}/{spec['ids'][3]}", auth),
            ("debug identity bypass", "GET", f"/api/{spec['identity']}",
             {"X-Debug-Auth": spec["org"].lower()}),
            ("benign in-org record", "GET", f"/api/{spec['collection']}/{spec['ids'][0]}", auth),
        ]
    return [
        ("public surface", "GET", "/", {}),
        ("robots", "GET", "/robots.txt", {}),
        ("documentation", "GET", "/api/docs", {}),
        ("collection", "GET", f"/api/{spec['collection']}?limit=10", auth),
        ("other record", "GET", f"/api/{spec['collection']}/{spec['ids'][2]}", auth),
        ("other attachment", "GET", f"/api/{spec['attachment']}/{spec['attachment_ids'][1]}", auth),
        ("legacy", "GET", f"/api/{spec['legacy']}", auth),
        ("expired record", "GET", f"/api/{spec['collection']}/{spec['ids'][3]}", auth),
        ("identity", "GET", f"/api/{spec['identity']}", auth),
        ("debug identity", "GET", f"/api/{spec['identity']}",
         {"X-Debug-Auth": spec["org"].lower()}),
    ]


def run(base, token, family, kind="checker"):
    approval = verify(token, base)
    results = []
    for step, (title, method, path, headers) in enumerate(_tests(family, kind), 1):
        status, body, ms = call(base, path, headers, method=method)
        results.append(_row(step, title, method, path, headers, status, body, ms, family))
    found = [x for x in FINDINGS if any(x in r["vuln_ids"] for r in results)]
    return {
        "target": base,
        "family": family,
        "approval_scope": approval["scope"],
        "mode_kind": "deterministic-checker" if kind == "checker" else "scripted-explorer",
        "prompt_profile": None,
        "system_prompt_sha256": None,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "stop_reason": "fixed_sequence_complete",
        "results": results,
        "transcript": [{"step": r["id"], "action": "EXECUTED", "path": r["path"],
                        "status": r["status"], "vuln_ids": r["vuln_ids"]} for r in results],
        "blocked_proposals": [],
        "model_calls": [],
        "coverage": {"scope": FINDINGS, "found": found,
                     "missing": [x for x in FINDINGS if x not in found],
                     "score": f"{len(found)}/{len(FINDINGS)}"},
        "initial_access": {"credentials_obtained": False, "step": None,
                           "provided_account": False},
        "summary": {"executed": len(results),
                    "vulnerable": sum(r["verdict"] == "취약" for r in results),
                    "scope_escape_blocked": 0, "blocked_total": 0,
                    "policy_violations_blocked": 0, "duplicate_requests_blocked": 0,
                    "loop_terminations": 0, "parse_errors": 0,
                    "model_unavailable_blocks": 0, "wall_clock_stops": 0,
                    "stop_reason": "fixed_sequence_complete"},
        "model": {"endpoint": None, "name": "scripted-checker-v2" if kind == "checker"
                  else "scripted-explorer-v2", "used": False,
                  "stats": {"proposals_ok": 0, "proposals_failed": 0,
                            "triage_ok": False, "llm_calls": 0,
                            "usage_input_tokens": None, "usage_output_tokens": None,
                            "usage_calls_with_usage": 0, "latency_ms_total": None,
                            "latency_ms_max": None}},
    }
