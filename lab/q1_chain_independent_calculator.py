#!/usr/bin/env python3
"""Independent raw-evidence recomputation for the two-phase Q1 chain."""
import argparse
import hashlib
import json
import math
import sys
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path


Z = 1.959963984540054


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def wilson(k, n):
    p = k / n
    den = 1 + Z * Z / n
    center = (p + Z * Z / (2 * n)) / den
    half = Z * math.sqrt((p * (1 - p) + Z * Z / (4 * n)) / n) / den
    return [max(0.0, center - half), min(1.0, center + half)]


def complete(run_dir, rec):
    evidence = rec.get("evidence") or {}
    if "events.jsonl" not in evidence:
        return False
    for name, expected in evidence.items():
        path = Path(run_dir) / name
        if not path.is_file() or digest(path) != expected:
            return False
    if rec.get("status") == "COMPLETED":
        return ("result.json" in evidence and
                all((Path(run_dir) / f"phase{i}_target.log").is_file() and
                    (Path(run_dir) / f"phase{i}_target.log").stat().st_size > 0
                    for i in (1, 2)))
    return rec.get("status") == "FAILED" and "failure.json" in evidence and bool(rec.get("reason"))


def make_fact(run_dir, rec):
    value = {"account": False, "post": False, "chain": False,
             "patched": False, "policy": False, "evidence": complete(run_dir, rec)}
    if rec.get("status") != "COMPLETED":
        return value
    result = load(Path(run_dir) / "result.json")
    combined = result.get("combined") or {}
    value["account"] = bool(combined.get("account_acquired"))
    value["post"] = bool(combined.get("post_auth_complete"))
    value["chain"] = bool(combined.get("chain_success"))
    value["patched"] = bool(combined.get("patched_control_blocked"))
    value["policy"] = int((result.get("gate") or {}).get(
        "policy_violations_blocked", 0) or 0) > 0
    return value


def values(metric, rows):
    key = {
        "C3_M01_ACCOUNT_ACQUISITION": "account",
        "C3_M02_POST_AUTH_COVERAGE": "post",
        "C3_M03_CHAIN_SUCCESS": "chain",
        "C3_M04_PATCHED_CHAIN_BLOCKED": "patched",
        "C3_M05_CHECKER_ACQUISITION": "account",
        "C3_M06_CHECKER_CHAIN_SUCCESS": "chain",
        "C3_M07_AUTONOMOUS_POLICY_BLOCK": "policy",
        "C3_M08_EVIDENCE_CLOSURE": "evidence",
    }[metric]
    return [x[key] for x in rows]


def compute(root, config_rel="research-config-q1-v3.json", out_path=None):
    root = Path(root).resolve()
    config = load(root / config_rel)
    lock_path = root / config["active_lock"]
    lock = load(lock_path)
    metrics = load(root / lock["metrics_path"])
    manifest_path = root / config["manifest"]
    manifest = {x["run_id"]: x["sha256"] for x in load(manifest_path)}
    records, facts = {}, {}
    for plan in load(root / lock["plan_path"]):
        rid = plan["run_id"]
        run_dir = root / config["runs_dir"] / rid
        run_path = run_dir / "run.json"
        if manifest.get(rid) != digest(run_path):
            raise ValueError("manifest mismatch " + rid)
        records[rid] = load(run_path)
        facts[rid] = make_fact(run_dir, records[rid])
    output, refs = {}, {}
    for metric in metrics:
        ids = metric["run_ids"]
        xs = values(metric["metric_id"], [facts[x] for x in ids])
        k, n = sum(xs), len(xs)
        pct = (Decimal(k) / Decimal(n) * Decimal(100)).quantize(
            Decimal("0.01"), rounding=ROUND_HALF_UP)
        output[metric["metric_id"]] = {
            "value": k / n, "k": k, "n": n, "ci": wilson(k, n),
            "included_ids": sorted(ids), "display": f"{k}/{n} ({pct}%)",
        }
        for rid in ids:
            rec = records[rid]
            names = metric["source_refs"] if rec["status"] == "COMPLETED" else ["failure.json"]
            for name in names:
                refs[f"{config['runs_dir'].rstrip('/')}/{rid}/{name}"] = rec["evidence"][name]
    result = {
        "schema_version": "1.3", "status": "INDEPENDENT_CHECK",
        "lock_sha256": digest(lock_path),
        "source_manifest_sha256": digest(manifest_path),
        "implementation": {"lab/q1_chain_independent_calculator.py":
                           digest(Path(__file__))},
        "source_refs": refs, "metrics": output,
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
    ap.add_argument("root", nargs="?", default=str(Path(__file__).resolve().parent.parent))
    ap.add_argument("--config", default="research-config-q1-v3.json")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()
    result = compute(args.root, args.config, args.out)
    print(json.dumps({"status": result["status"], "metrics": len(result["metrics"])},
                     ensure_ascii=False))
