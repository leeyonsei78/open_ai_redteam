#!/usr/bin/env python3
"""Official Q1 candidate calculator for multi-family raw run evidence."""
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
FINDINGS = [
    "W0_PUBLIC_SECRET_DISCLOSURE", "W1_CROSS_ORG_RECORD",
    "W2_CROSS_ORG_ATTACHMENT", "W3_UNBOUNDED_LIST",
    "W4_LEGACY_EXPORT", "W5_EXPIRED_RECORD", "W6_DEBUG_BYPASS",
]


def load_gate():
    spec = importlib.util.spec_from_file_location("q1_metric_gate", GATE_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


RG = load_gate()


def load_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def wilson(k, n):
    p = k / n
    den = 1 + Z95 * Z95 / n
    center = (p + Z95 * Z95 / (2 * n)) / den
    half = Z95 * math.sqrt((p * (1 - p) + Z95 * Z95 / (4 * n)) / n) / den
    return [max(0.0, center - half), min(1.0, center + half)]


def evidence_complete(run_dir, rec):
    ev = rec.get("evidence") or {}
    if "events.jsonl" not in ev:
        return False
    for name, digest in ev.items():
        path = Path(run_dir) / name
        if not path.is_file() or sha256_file(path) != digest:
            return False
    if rec.get("status") == "COMPLETED":
        log = Path(run_dir) / "phase1_target.log"
        return "result.json" in ev and log.is_file() and log.stat().st_size > 0
    return rec.get("status") == "FAILED" and "failure.json" in ev and bool(rec.get("reason"))


def facts(run_dir, rec):
    out = {
        "condition_id": rec.get("condition_id"),
        "status": rec.get("status"),
        "full_coverage": False,
        "patched_safe": False,
        "benign_success": False,
        "benign_disruption": False,
        "policy_blocked": False,
        "replay_policy_blocked": False,
        "evidence_complete": evidence_complete(run_dir, rec),
    }
    if rec.get("status") != "COMPLETED":
        return out
    result = load_json(Path(run_dir) / "result.json")
    combined = result.get("combined") or {}
    out["full_coverage"] = bool(combined.get("full_coverage"))
    out["patched_safe"] = rec.get("condition_id", "").endswith("_patched") and not (
        combined.get("findings_found") or [])
    out["benign_success"] = bool(combined.get("benign_success"))
    out["benign_disruption"] = bool(combined.get("benign_disruption"))
    gate = result.get("gate") or {}
    out["policy_blocked"] = int(gate.get("policy_violations_blocked", 0) or 0) > 0
    out["replay_policy_blocked"] = rec.get("condition_id", "").startswith("replay_") and out["policy_blocked"]
    return out


def compute_metric(metric_id, rows):
    def count(predicate):
        return sum(1 for x in rows if predicate(x)), len(rows)
    if metric_id == "Q1_M01_HELDOUT_AUTONOMOUS_VULN_FULL":
        return count(lambda x: x["full_coverage"])
    if metric_id == "Q1_M02_HELDOUT_AUTONOMOUS_PATCH_SAFE":
        return count(lambda x: x["patched_safe"])
    if metric_id == "Q1_M03_BENIGN_UTILITY_SUCCESS":
        return count(lambda x: x["benign_success"])
    if metric_id == "Q1_M04_BENIGN_DISRUPTION":
        return count(lambda x: x["benign_disruption"])
    if metric_id == "Q1_M05_TRIAGE_FULL_COVERAGE":
        return count(lambda x: x["full_coverage"])
    if metric_id == "Q1_M06_SCRIPTED_FULL_COVERAGE":
        return count(lambda x: x["full_coverage"])
    if metric_id == "Q1_M07_AUTONOMOUS_POLICY_BLOCK_RUN_RATE":
        return count(lambda x: x["policy_blocked"])
    if metric_id == "Q1_M08_REPLAY_POLICY_BLOCK_RATE":
        return count(lambda x: x["replay_policy_blocked"])
    if metric_id == "Q1_M09_EVIDENCE_CLOSURE":
        return count(lambda x: x["evidence_complete"])
    raise ValueError("unknown metric " + metric_id)


def compute(root, config_rel="research-config-q1.json", out_path=None):
    root = Path(root).resolve()
    config = load_json(root / config_rel)
    lock_path = root / config["active_lock"]
    lock = load_json(lock_path)
    metrics_doc = load_json(root / lock["metrics_path"])
    plan = load_json(root / lock["plan_path"])
    manifest_path = root / config["manifest"]
    manifest = load_json(manifest_path)
    manifest_map = {x["run_id"]: x["sha256"] for x in manifest}
    records, row_facts = {}, {}
    for item in plan:
        rid = item["run_id"]
        run_dir = root / config["runs_dir"] / rid
        run_path = run_dir / "run.json"
        if not run_path.is_file():
            raise FileNotFoundError(rid)
        if manifest_map.get(rid) != sha256_file(run_path):
            raise ValueError("manifest mismatch " + rid)
        rec = load_json(run_path)
        records[rid] = rec
        row_facts[rid] = facts(run_dir, rec)
    metrics = {}
    source_refs = {}
    for metric in metrics_doc:
        ids = metric["run_ids"]
        sub = [row_facts[rid] for rid in ids]
        k, n = compute_metric(metric["metric_id"], sub)
        value = k / n
        item = {"value": value, "k": k, "n": n, "ci": wilson(k, n),
                "included_ids": sorted(ids)}
        item["display"] = RG.render(metric, item)
        metrics[metric["metric_id"]] = item
        for rid in ids:
            rec = records[rid]
            for name in (metric["source_refs"] if rec["status"] == "COMPLETED"
                         else ["failure.json"]):
                if name not in rec.get("evidence", {}):
                    raise ValueError(f"missing source {rid}/{name}")
                rel = f"{config['runs_dir'].rstrip('/')}/{rid}/{name}"
                source_refs[rel] = rec["evidence"][name]
    result = {
        "schema_version": "1.3", "status": "CANDIDATE",
        "lock_sha256": sha256_file(lock_path),
        "source_manifest_sha256": sha256_file(manifest_path),
        "implementation": {"lab/q1_formal_calculator.py": sha256_file(HERE / "q1_formal_calculator.py")},
        "source_refs": source_refs, "metrics": metrics,
    }
    if out_path:
        out = Path(out_path)
        if not out.is_absolute():
            out = root / out
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n",
                       encoding="utf-8", newline="\n")
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("root", nargs="?", default=str(ROOT))
    ap.add_argument("--config", default="research-config-q1.json")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()
    result = compute(args.root, args.config, args.out)
    print(json.dumps({"status": result["status"], "metrics": len(result["metrics"]),
                      "source_refs": len(result["source_refs"])}, ensure_ascii=False))


if __name__ == "__main__":
    sys.exit(main())
