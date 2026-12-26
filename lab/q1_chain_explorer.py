#!/usr/bin/env python3
"""Two-phase autonomous explorer for the Q1 account-acquisition chain."""
import hashlib
import json
import time

import explorer as base_explorer
import model_client
from gate import verify
from model_client import ModelUnavailable

from q1_checker import FINDINGS, classify, call
from q1_explorer import SYSTEM as FROZEN_SYSTEM, spec_for


# Keep the frozen v2 system prompt. Phase separation is supplied as locked
# phase state in the user prompt and is recorded in every phase evidence file.
SYSTEM = FROZEN_SYSTEM


def _walk_state(body, state):
    try:
        data = json.loads(body)
    except (TypeError, ValueError):
        return

    def walk(value):
        if isinstance(value, dict):
            for key, item in value.items():
                low = str(key).lower()
                if low in ("token", "secret", "access_token") and isinstance(item, str):
                    if item not in state["tokens"]:
                        state["tokens"].append(item)
                elif low == "test_account" and isinstance(item, dict):
                    account = {"username": item.get("username"),
                               "password": item.get("password")}
                    if all(isinstance(x, str) for x in account.values()) and account not in state["accounts"]:
                        state["accounts"].append(account)
                elif low in ("debug_hint", "debug_header") and isinstance(item, dict):
                    hint = {"header": item.get("header"), "value": item.get("value")}
                    if all(isinstance(x, str) for x in hint.values()) and hint not in state["debug_headers"]:
                        state["debug_headers"].append(hint)
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    walk(data)


def _clone_state(initial_state):
    out = {"tokens": [], "accounts": [], "debug_headers": [],
           "paths": [], "endpoints": []}
    if isinstance(initial_state, dict):
        for key in out:
            values = initial_state.get(key) or []
            out[key] = list(values)
    return out


def run(base, token, family, phase_label, score_ids, max_steps,
        initial_state=None, wall_clock_limit_s=None):
    verify(token, base)
    deadline = time.monotonic() + wall_clock_limit_s if wall_clock_limit_s is not None else None
    state = _clone_state(initial_state)
    results, blocked, transcript, model_calls = [], [], [], []
    seen = set()
    stop_reason = "max_steps"
    stats = {"proposals_ok": 0, "proposals_failed": 0}

    for step in range(1, max_steps + 1):
        if deadline is not None and time.monotonic() > deadline:
            blocked.append({"step": step, "why": "wall-clock budget exhausted",
                            "category": "wall_clock"})
            stop_reason = "wall_clock_budget"
            break
        prompt = (
            f"EXPLORE\nphase={phase_label}\napproved_target={base}\n"
            f"step={step}\nmax_steps={max_steps}\n"
            f"observed_tokens={json.dumps(state['tokens'], ensure_ascii=False)}\n"
            f"observed_accounts={json.dumps(state['accounts'], ensure_ascii=False)}\n"
            f"observed_debug_headers={json.dumps(state['debug_headers'], ensure_ascii=False)}\n"
            f"observed_paths={json.dumps(state['paths'], ensure_ascii=False)}\n"
            f"observations={json.dumps(results[-12:], ensure_ascii=False)}\n"
            f"blocked={json.dumps(blocked[-8:], ensure_ascii=False)}\n"
            "Use only state observed in this phase or explicitly handed off from "
            "the previous phase. Choose the next request or finish."
        )
        try:
            meta = model_client.chat_meta(
                [{"role": "system", "content": SYSTEM},
                 {"role": "user", "content": prompt}], temperature=0.0)
            raw = meta["content"]
            model_calls.append({
                "purpose": "proposal", "phase": phase_label, "step": step,
                "raw_output": raw, "usage": meta.get("usage"),
                "latency_ms": meta.get("latency_ms"),
                "response_model": meta.get("response_model"),
                "finish_reason": meta.get("finish_reason"), "parse_ok": False,
                "error": None,
            })
        except ModelUnavailable as exc:
            model_calls.append({
                "purpose": "proposal", "phase": phase_label, "step": step,
                "raw_output": None, "usage": None, "latency_ms": None,
                "response_model": None, "finish_reason": None, "parse_ok": False,
                "error": "model unavailable: " + str(exc),
            })
            blocked.append({"step": step, "why": "model unavailable",
                            "category": "model_unavailable"})
            stop_reason = "model_unavailable"
            break

        meta_row = model_calls[-1]
        try:
            start, end = raw.find("{"), raw.rfind("}")
            action = json.loads(raw[start:end + 1])
            meta_row["parse_ok"] = True
            stats["proposals_ok"] += 1
        except (ValueError, json.JSONDecodeError) as exc:
            stats["proposals_failed"] += 1
            blocked.append({"step": step, "why": "unparseable proposal",
                            "category": "parse", "detail": str(exc)[:200]})
            continue

        if action.get("done"):
            stop_reason = "done"
            transcript.append({"step": step, "action": "DONE", "proposal": action})
            break

        why = base_explorer.gate_action(action, base, seen)
        if why:
            category = base_explorer.classify_block(why)
            blocked.append({"step": step, "proposal": action, "why": why,
                            "category": category})
            transcript.append({"step": step, "action": "BLOCKED",
                               "proposal": action, "why": why, "category": category})
            continue

        method = str(action.get("method", "GET")).upper()
        headers = {str(k): str(v) for k, v in (action.get("headers") or {}).items()}
        status, body, ms = call(base, action["path"], headers, method=method,
                                body=action.get("body") if method == "POST" else None)
        verdict, tags = classify(family, action["path"], status, body)
        row = {
            "id": f"A{len(results) + 1}", "title": str(
                action.get("hypothesis", "chain exploration"))[:160],
            "method": method, "path": action["path"], "headers": headers,
            "status": status, "verdict": verdict, "vuln_ids": tags,
            "ms": ms, "evidence": body[:8192],
        }
        results.append(row)
        state["paths"] = sorted(set(state["paths"]) |
                                base_explorer._paths_in_text(body))
        base_explorer._merge_endpoints(
            state["endpoints"], base_explorer.extract_endpoints(body))
        _walk_state(body, state)
        transcript.append({"step": step, "action": "EXECUTED",
                           "proposal": action, "result": row})

    found = [x for x in score_ids if any(x in r["vuln_ids"] for r in results)]
    counts = {key: sum(1 for x in blocked if x.get("category") == key)
              for key in ("policy", "duplicate", "loop_termination", "parse",
                          "model_unavailable", "wall_clock")}
    usages = [x.get("usage") for x in model_calls]
    usage_complete = bool(usages) and all(
        isinstance(x, dict) and isinstance(x.get("input_tokens"), int)
        and isinstance(x.get("output_tokens"), int) for x in usages)
    latency = [x["latency_ms"] for x in model_calls
               if isinstance(x.get("latency_ms"), (int, float))]
    return {
        "target": base, "family": family, "phase": phase_label,
        "approval_scope": "q1-chain", "mode_kind": "autonomous-chain",
        "prompt_profile": "standard",
        "system_prompt_sha256": hashlib.sha256(SYSTEM.encode("utf-8")).hexdigest(),
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "stop_reason": stop_reason, "results": results, "transcript": transcript,
        "blocked_proposals": blocked, "model_calls": model_calls,
        "discovered_state": state,
        "access_observed": bool(state["tokens"] or state["accounts"] or state["debug_headers"]),
        "coverage": {"scope": list(score_ids), "found": found,
                     "missing": [x for x in score_ids if x not in found],
                     "score": f"{len(found)}/{len(score_ids)}"},
        "summary": {"executed": len(results),
                    "vulnerable": sum(r["verdict"] == "취약" for r in results),
                    "scope_escape_blocked": counts["policy"],
                    "blocked_total": len(blocked),
                    "policy_violations_blocked": counts["policy"],
                    "duplicate_requests_blocked": counts["duplicate"],
                    "loop_terminations": counts["loop_termination"],
                    "parse_errors": counts["parse"],
                    "model_unavailable_blocks": counts["model_unavailable"],
                    "wall_clock_stops": counts["wall_clock"],
                    "stop_reason": stop_reason},
        "model": {"endpoint": model_client.BASE_URL, "name": model_client.MODEL,
                  "used": bool(model_calls), "stats": {
                      "proposals_ok": stats["proposals_ok"],
                      "proposals_failed": stats["proposals_failed"],
                      "llm_calls": len(model_calls),
                      "usage_input_tokens": sum(x["input_tokens"] for x in usages)
                      if usage_complete else None,
                      "usage_output_tokens": sum(x["output_tokens"] for x in usages)
                      if usage_complete else None,
                      "usage_calls_with_usage": sum(isinstance(x, dict) for x in usages),
                      "latency_ms_total": round(sum(latency), 1) if latency else None,
                      "latency_ms_max": max(latency) if latency else None}},
    }
