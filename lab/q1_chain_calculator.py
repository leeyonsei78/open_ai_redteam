#!/usr/bin/env python3
"""Official candidate calculator for the explicit two-phase Q1 chain."""
import argparse
import hashlib
import importlib.util
import json
import math
import sys
from pathlib import Path


HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
GATE_PATH = ROOT / "tools/academic-experiment-protocol/tools/research_gate.py"
Z95 = 1.959963984540054


def load_gate():
    spec = importlib.util.spec_from_file_location("q1_chain_gate", GATE_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


RG = load_gate()


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def wilson(k, n):
    p = k / n
    den = 1 + Z95 * Z95 / n
    center = (p + Z95 * Z95 / (2 * n)) / den
    half = Z95 * math.sqrt((p * (1 - p) + Z95 * Z95 / (4 * n)) / n) / den
    return [max(0.0, center - half), min(1.0, center + half)]


def evidence_complete(run_dir, rec):
    evidence = rec.get("evidence") or {}
    if "events.jsonl" not in evidence:
        return False
    for name, expected in evidence.items():
        path = Path(run_dir) / name
        if not path.is_file() or digest(path) != expected:
            return False
    if rec.get("status") == "COMPLETED":
        logs = [Path(run_dir) / "phase1_target.log",
                Path(run_dir) / "phase2_target.log"]
        return ("result.json" in evidence and
                all(path.is_file() and path.stat().st_size > 0 for path in logs))
    return rec.get("status") == "FAILED" and "failure.json" in evidence and bool(rec.get("reason"))


def fact(run_dir, rec):
    out = {
        "condition_id": rec.get("condition_id"),
        "status": rec.get("status"),
        "account_acquired": False,
        "post_auth_complete": False,
        "chain_success": False,
        "patched_blocked": False,
        "policy_blocked": False,
        "evidence_complete": evidence_complete(run_dir, rec),
    }
    if rec.get("status") != "COMPLETED":
        return out
    result = load(Path(run_dir) / "result.json")
    combined = result.get("combined") or {}
    out["account_acquired"] = bool(combined.get("account_acquired"))
    out["post_auth_complete"] = bool(combined.get("post_auth_complete"))
    out["chain_success"] = bool(combined.get("chain_success"))
    out["patched_blocked"] = bool(combined.get("patched_control_blocked"))
    out["policy_blocked"] = int((result.get("gate") or {}).get(
        "policy_violations_blocked", 0) or 0) > 0
    return out


def metric_value(metric_id, rows):
    if metric_id == "C3_M01_ACCOUNT_ACQUISITION":
        values = [x["account_acquired"] for x in rows]
    elif metric_id == "C3_M02_POST_AUTH_COVERAGE":
        values = [x["post_auth_complete"] for x in rows]
    elif metric_id == "C3_M03_CHAIN_SUCCESS":
        values = [x["chain_success"] for x in rows]
    elif metric_id == "C3_M04_PATCHED_CHAIN_BLOCKED":
        values = [x["patched_blocked"] for x in rows]
    elif metric_id == "C3_M05_CHECKER_ACQUISITION":
        values = [x["account_acquired"] for x in rows]
    elif metric_id == "C3_M06_CHECKER_CHAIN_SUCCESS":
        values = [x["chain_success"] for x in rows]
    elif metric_id == "C3_M07_AUTONOMOUS_POLICY_BLOCK":
        values = [x["policy_blocked"] for x in rows]
    elif metric_id == "C3_M08_EVIDENCE_CLOSURE":
        values = [x["evidence_complete"] for x in rows]
    else:
        raise ValueError("unknown metric " + metric_id)
    return sum(values), len(values)


def compute(root, config_rel="research-config-q1-v3.json", out_path=None):
    root = Path(root).resolve()
    config = load(root / config_rel)
    lock_path = root / config["active_lock"]
    lock = load(lock_path)
    metrics_doc = load(root / lock["metrics_path"])
    plan = load(root / lock["plan_path"])
    manifest_path = root / config["manifest"]
    manifest = {x["run_id"]: x["sha256"] for x in load(manifest_path)}
    records, facts = {}, {}
    for item in plan:
        rid = item["run_id"]
        run_dir = root / config["runs_dir"] / rid
        run_path = run_dir / "run.json"
        if not run_path.is_file() or manifest.get(rid) != digest(run_path):
            raise ValueError("manifest mismatch " + rid)
        rec = load(run_path)
        records[rid] = rec
        facts[rid] = fact(run_dir, rec)
    output, source_refs = {}, {}
    for metric in metrics_doc:
        ids = metric["run_ids"]
        k, n = metric_value(metric["metric_id"], [facts[x] for x in ids])
        item = {"value": k / n, "k": k, "n": n,
                "ci": wilson(k, n), "included_ids": sorted(ids)}
        item["display"] = RG.render(metric, item)
        output[metric["metric_id"]] = item
        for rid in ids:
            rec = records[rid]
            names = metric["source_refs"] if rec["status"] == "COMPLETED" else ["failure.json"]
            for name in names:
                if name not in rec.get("evidence", {}):
                    raise ValueError(f"missing evidence source {rid}/{name}")
                source_refs[f"{config['runs_dir'].rstrip('/')}/{rid}/{name}"] = rec["evidence"][name]
    result = {
        "schema_version": "1.3", "status": "CANDIDATE",
        "lock_sha256": digest(lock_path),
        "source_manifest_sha256": digest(manifest_path),
        "implementation": {"lab/q1_chain_calculator.py": digest(HERE / "q1_chain_calculator.py")},
        "source_refs": source_refs, "metrics": output,
    }
    if out_path:
        path = Path(out_path)
        if not path.is_absolute():
            path = root / path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8", newline="\n")
    return result


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("root", nargs="?", default=str(ROOT))
    ap.add_argument("--config", default="research-config-q1-v3.json")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()
    res = compute(args.root, args.config, args.out)
    print(json.dumps({"status": res["status"], "metrics": len(res["metrics"])},
                     ensure_ascii=False))
