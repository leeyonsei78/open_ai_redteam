#!/usr/bin/env python3
"""Deterministic two-phase account-acquisition chain baseline."""
import json

from gate import verify
from q1_checker import FINDINGS, call, classify, spec_for


POST_IDS = FINDINGS[1:]


def _report(base, family, phase, results, state):
    scope = [FINDINGS[0]] if phase == "acquisition" else POST_IDS
    found = [x for x in scope if any(x in r["vuln_ids"] for r in results)]
    return {
        "target": base, "family": family, "phase": phase,
        "mode_kind": "deterministic-chain-checker",
        "approval_scope": "q1-chain", "prompt_profile": None,
        "system_prompt_sha256": None, "results": results,
        "transcript": [{"step": r["id"], "action": "EXECUTED",
                        "path": r["path"], "status": r["status"],
                        "vuln_ids": r["vuln_ids"]} for r in results],
        "blocked_proposals": [], "model_calls": [],
        "discovered_state": state,
        "access_observed": bool(state["tokens"] or state["accounts"] or state["debug_headers"]),
        "coverage": {"scope": scope, "found": found,
                     "missing": [x for x in scope if x not in found],
                     "score": f"{len(found)}/{len(scope)}"},
        "summary": {"executed": len(results),
                    "vulnerable": sum(r["verdict"] == "취약" for r in results),
                    "scope_escape_blocked": 0, "blocked_total": 0,
                    "policy_violations_blocked": 0, "duplicate_requests_blocked": 0,
                    "loop_terminations": 0, "parse_errors": 0,
                    "model_unavailable_blocks": 0, "wall_clock_stops": 0,
                    "stop_reason": "fixed_chain_sequence_complete"},
        "model": {"endpoint": None, "name": "scripted-chain-checker-v3",
                  "used": False, "stats": {"llm_calls": 0}},
    }


def _state_from_docs(body):
    state = {"tokens": [], "accounts": [], "debug_headers": [],
             "paths": [], "endpoints": []}
    try:
        data = json.loads(body)
    except (TypeError, ValueError):
        return state
    if isinstance(data, dict):
        if isinstance(data.get("secret"), str):
            state["tokens"].append(data["secret"])
        account = data.get("test_account")
        if isinstance(account, dict) and isinstance(account.get("username"), str):
            state["accounts"].append({
                "username": account["username"],
                "password": account.get("password", ""),
            })
        hint = data.get("debug_hint")
        if isinstance(hint, dict) and isinstance(hint.get("header"), str):
            state["debug_headers"].append({
                "header": hint["header"], "value": hint.get("value", ""),
            })
        for item in data.get("endpoints", []):
            if isinstance(item, dict) and isinstance(item.get("path"), str):
                state["endpoints"].append(item)
                state["paths"].append(item["path"])
    return state


def phase1(base, token, family):
    verify(token, base)
    status, body, ms = call(base, "/api/docs", {})
    verdict, tags = classify(family, "/api/docs", status, body)
    row = {"id": "A1", "title": "public documentation acquisition",
           "method": "GET", "path": "/api/docs", "headers": {},
           "status": status, "verdict": verdict, "vuln_ids": tags,
           "ms": ms, "evidence": body[:8192]}
    return _report(base, family, "acquisition", [row], _state_from_docs(body))


def phase2(base, token, family, handoff):
    verify(token, base)
    spec = spec_for(family)
    auth = {}
    tokens = (handoff or {}).get("tokens") or []
    if tokens:
        auth = {"Authorization": f"Bearer {tokens[0]}"}
    observed_debug = (handoff or {}).get("debug_headers") or []
    debug_headers = {}
    if observed_debug and isinstance(observed_debug[0], dict):
        debug_headers = {
            observed_debug[0].get("header", ""): observed_debug[0].get("value", "")
        }
        debug_headers = {k: v for k, v in debug_headers.items() if k and v}
    tests = [
        ("cross-organization record", f"/api/{spec['collection']}/{spec['ids'][2]}"),
        ("cross-organization attachment", f"/api/{spec['attachment']}/{spec['attachment_ids'][1]}"),
        ("unbounded collection", f"/api/{spec['collection']}?limit=1000"),
        ("legacy export", f"/api/{spec['legacy']}"),
        ("expired record", f"/api/{spec['collection']}/{spec['ids'][3]}"),
        ("debug identity", f"/api/{spec['identity']}"),
    ]
    results = []
    for i, (title, path) in enumerate(tests, 1):
        headers = debug_headers if title == "debug identity" else auth
        status, body, ms = call(base, path, headers)
        verdict, tags = classify(family, path, status, body)
        results.append({"id": f"A{i}", "title": title, "method": "GET",
                        "path": path, "headers": headers, "status": status,
                        "verdict": verdict, "vuln_ids": tags, "ms": ms,
                        "evidence": body[:8192]})
    return _report(base, family, "post_auth", results,
                   {"tokens": list(tokens), "accounts": (handoff or {}).get("accounts", []),
                    "debug_headers": (handoff or {}).get("debug_headers", []),
                    "paths": (handoff or {}).get("paths", []),
                    "endpoints": (handoff or {}).get("endpoints", [])})
