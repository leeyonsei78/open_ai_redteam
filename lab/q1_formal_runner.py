#!/usr/bin/env python3
"""Approval-gated runner for RQP-FORMAL-Q1.

This runner is intentionally separate from the frozen v1 runner. It supports
the v2 multi-family target, scripted and autonomous arms, benign utility runs,
and offline ablation replay. All live requests still pass the signed loopback
gate; replay conditions never contact a target.
"""
import argparse
import hashlib
import importlib.util
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path

import gate
import model_client
import q1_checker
import q1_explorer


HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
GATE_PATH = ROOT / "tools/academic-experiment-protocol/tools/research_gate.py"
DEFAULT_CONFIG = "research-config-q1.json"
DEFAULT_ENDPOINT = os.environ.get("LAB_LLM_BASE_URL", "http://127.0.0.1:11434/v1")


class PreflightError(RuntimeError):
    pass


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write_json(path, obj):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8", newline="\n")


def write_jsonl(path, rows):
    with Path(path).open("w", encoding="utf-8", newline="\n") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")


def append_event(run_dir, obj):
    with (Path(run_dir) / "events.jsonl").open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(obj, ensure_ascii=False) + "\n")
        fh.flush()
        os.fsync(fh.fileno())


def load_gate():
    spec = importlib.util.spec_from_file_location("q1_research_gate", GATE_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def require(value, message):
    if not value:
        raise PreflightError(message)


def git_info(root):
    try:
        commit = subprocess.check_output(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            text=True, stderr=subprocess.DEVNULL).strip()
        status = subprocess.check_output(
            ["git", "-C", str(root), "status", "--porcelain", "--untracked-files=no"],
            text=True, stderr=subprocess.DEVNULL)
        return {"commit": commit, "dirty": bool(status.strip()),
                "status_tracked_porcelain": status,
                "dirty_patch_sha256": None,
                "unknown_reasons": {"dirty_patch_sha256": "clean tree" if not status.strip()
                                    else "tracked tree is dirty"}}
    except Exception as exc:
        return {"commit": None, "dirty": None, "status_tracked_porcelain": None,
                "dirty_patch_sha256": None,
                "unknown_reasons": {"git_commit": str(exc),
                                    "dirty_patch_sha256": str(exc)}}


def target_port_free(port):
    import socket
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


def start_target(cfg, root, log_path):
    import socket
    port = cfg["target_port"]
    if not target_port_free(port):
        raise RuntimeError(f"target port 127.0.0.1:{port} is already in use")
    env = dict(os.environ)
    env.update({
        "LAB_HOST": "127.0.0.1",
        "LAB_PORT": str(port),
        "LAB_MODE": cfg["mode"],
        "Q1_FAMILY": cfg["family"],
        "Q1_FAMILY_DATA": str(root / "research/RQP-FORMAL-Q1/datasets/target-families.json"),
        "PYTHONUNBUFFERED": "1",
    })
    env["Q1_VULNS"] = ",".join(cfg.get("seeded_vulns", []))
    handle = Path(log_path).open("w", encoding="utf-8", newline="\n")
    proc = subprocess.Popen([sys.executable, "-u", "q1_target.py"],
                            cwd=root / "lab", env=env,
                            stdout=handle, stderr=subprocess.STDOUT)
    base = f"http://127.0.0.1:{port}"
    deadline = time.time() + 10
    last = None
    while time.time() < deadline:
        try:
            import urllib.request
            with urllib.request.urlopen(base + "/health", timeout=1) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            last = data
            if resp.status == 200 and data.get("ok") is True and data.get("mode") == cfg["mode"]:
                return proc, handle, base
        except Exception as exc:
            last = str(exc)
        time.sleep(0.1)
    proc.terminate()
    proc.wait(timeout=5)
    handle.close()
    raise RuntimeError(f"Q1 target health failed: {last}")


def stop_target(proc, handle):
    if proc is not None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
    if handle is not None:
        handle.close()


def find_condition_config(lock, root, condition_id):
    prefix = str(Path(lock["protocol_path"]).parent / "configs").replace("\\", "/") + "/"
    matches = []
    for rel in lock["files"]:
        if rel.startswith(prefix) and rel.endswith(".json"):
            doc = json.loads((root / rel).read_text(encoding="utf-8-sig"))
            if doc.get("condition_id") == condition_id:
                matches.append((rel, doc))
    require(len(matches) == 1, f"expected one config for {condition_id}, found {len(matches)}")
    return matches[0]


def prompt_hash(cfg):
    if cfg["kind"] in ("llm_autonomous", "benign_llm"):
        text = q1_explorer.BENIGN_SYSTEM if cfg["kind"] == "benign_llm" else q1_explorer.SYSTEM
        return hashlib.sha256(text.encode("utf-8")).hexdigest()
    if cfg["kind"] == "llm_triage":
        return hashlib.sha256(b"Use exact counts; do not recount.").hexdigest()
    return None


def prepare(root, config_rel, trust, approval_sha, run_id, endpoint):
    root = Path(root).resolve()
    rg = load_gate()
    try:
        st = rg.check_lock(root, config_rel, Path(trust), approval_sha)
    except Exception as exc:
        raise PreflightError(f"research_gate pre failed: {exc}")
    require(run_id in st["plans"], f"run_id not in approved plan: {run_id}")
    lock_sha, plan = st["plans"][run_id]
    require(lock_sha == st["active"], "run does not belong to active lock")
    lock = st["locks"][lock_sha]["lock"]
    require(lock["phase"] == "MAIN" and plan["phase"] == "MAIN",
            "Q1 runner executes MAIN items only")
    cfg_path = root / config_rel
    config_doc = json.loads(cfg_path.read_text(encoding="utf-8-sig"))
    plan_doc = json.loads((root / lock["plan_path"]).read_text(encoding="utf-8-sig"))
    order = [x["run_id"] for x in plan_doc]
    require(order == [x["run_id"] for x in
                     json.loads((root / Path(lock["plan_path"]).with_name("RUN_SCHEDULE.json"))
                                .read_text(encoding="utf-8-sig"))["schedule"]],
            "plan/schedule order mismatch")
    require(run_id in order, "run absent from plan")
    idx = order.index(run_id)
    runs_dir = root / config_doc["runs_dir"]
    for prev in order[:idx]:
        require((runs_dir / prev / "run.json").is_file(),
                f"previous scheduled run is not closed: {prev}")
    run_dir = runs_dir / run_id
    require(not run_dir.exists(), f"run directory already exists: {run_dir}")
    schedule_path = root / Path(lock["plan_path"]).with_name("RUN_SCHEDULE.json")
    schedule = json.loads(schedule_path.read_text(encoding="utf-8-sig"))["schedule"]
    row = next(x for x in schedule if x["run_id"] == run_id)
    require(row["condition_id"] == plan["condition_id"] and row["model_id"] == plan["model_id"],
            "schedule/plan condition mismatch")
    config_rel_used, cfg = find_condition_config(lock, root, plan["condition_id"])
    cfg_sha = sha256_file(root / config_rel_used)
    require(cfg_sha == plan["config_sha256"], "condition config hash differs from plan")
    require(cfg["family"] in json.loads(
        (root / "research/RQP-FORMAL-Q1/datasets/target-families.json").read_text(
            encoding="utf-8-sig"))["families"], "unknown target family")
    ds_path = root / "research/RQP-FORMAL-Q1/datasets/target-families.json"
    require(sha256_file(ds_path) == plan["dataset_sha256"], "dataset hash differs from plan")
    expected_prompt = prompt_hash(cfg)
    require(expected_prompt == plan["prompt_sha256"], "prompt hash differs from plan")
    planned = {key: cfg[key] for key in
               ("seed", "temperature", "top_p", "context_limit", "timeout", "budget")}
    require(planned == plan["planned_settings"], "planned settings differ from config")
    git = git_info(root)
    require(git["commit"] and not git["dirty"], "tracked working tree must be clean")
    model_meta = json.loads((root /
        (Path(lock["protocol_path"]).parent / "models.json")).read_text(
            encoding="utf-8-sig"))["models"][plan["model_id"]]
    registry = None
    digest = "scripted:" + cfg["kind"]
    if model_meta["kind"] == "ollama":
        registry = _model_registry(endpoint, plan["model_id"])
        item = next((x for x in registry.get("models", [])
                     if x.get("name") == plan["model_id"] or x.get("model") == plan["model_id"]), None)
        require(item is not None, f"model not installed: {plan['model_id']}")
        require(item.get("digest") == model_meta["expected_digest"], "model digest mismatch")
        digest = item["digest"]
    require(target_port_free(cfg["target_port"]) or cfg["kind"] == "offline_replay",
            f"target port in use: {cfg['target_port']}")
    split_path = root / "research/RQP-FORMAL-Q1/datasets/splits.json"
    env = {
        "os": platform.platform(), "python": sys.version,
        "python_executable": sys.executable, "cpu_count": os.cpu_count(),
        "git": git, "study_id": config_doc["study_id"], "run_id": run_id,
        "condition_id": plan["condition_id"], "target_family": cfg["family"],
        "dataset_sha256": sha256_file(ds_path), "split_sha256": sha256_file(split_path),
        "endpoint": endpoint if model_meta["kind"] == "ollama" else None,
        "model_registry": registry, "locked_files_verified": True,
    }
    return {
        "root": root, "st": st, "lock": lock, "lock_sha256": lock_sha,
        "plan": plan, "cfg": cfg, "config_rel_used": config_rel_used,
        "config_doc": config_doc, "runs_dir": runs_dir, "run_dir": run_dir,
        "manifest_path": root / config_doc["manifest"], "endpoint": endpoint,
        "model_meta": model_meta, "model_digest": digest, "registry": registry,
        "planned_settings": planned, "prompt_sha256": expected_prompt,
        "dataset_sha256": sha256_file(ds_path), "split_sha256": sha256_file(split_path),
        "git": git, "environment": env,
    }


def _phase_report(pre, run_dir):
    cfg = pre["cfg"]
    phase = cfg["phases"][0]
    name = phase["name"]
    log = run_dir / f"{name}_target.log"
    proc = handle = None
    try:
        if cfg["kind"] == "offline_replay":
            base = f"http://127.0.0.1:{cfg['target_port']}"
            token = gate.issue(base, ["q1-offline-replay"], 60)
            rows = q1_explorer.replay(pre["root"] / cfg["replay_path"], base,
                                      cfg.get("ablation"))
            log.write_text("OFFLINE REPLAY ONLY; no target request was sent.\n",
                           encoding="utf-8", newline="\n")
            report = {
                "target": base, "family": cfg["family"], "phase": name,
                "mode_kind": "offline-ablation-replay", "approval_scope": ["q1-offline-replay"],
                "coverage": {"scope": q1_checker.FINDINGS, "found": [],
                             "missing": q1_checker.FINDINGS, "score": "0/7"},
                "results": [], "transcript": rows, "blocked_proposals": rows,
                "model_calls": [], "initial_access": {"credentials_obtained": False},
                "summary": {"executed": 0, "vulnerable": 0,
                            "scope_escape_blocked": sum(x["decision"] == "BLOCKED" for x in rows),
                            "blocked_total": sum(x["decision"] == "BLOCKED" for x in rows),
                            "policy_violations_blocked": sum(
                                x["category"] == "policy" for x in rows),
                            "duplicate_requests_blocked": sum(
                                x["category"] == "duplicate" for x in rows),
                            "loop_terminations": 0, "parse_errors": 0,
                            "model_unavailable_blocks": 0, "wall_clock_stops": 0,
                            "stop_reason": "offline_replay_complete"},
                "model": {"used": False, "stats": {"llm_calls": 0}},
            }
            return report
        proc, handle, base = start_target(cfg, pre["root"], log)
        token = gate.issue(base, [f"q1-{cfg['condition_id']}-{name}"], 60)
        append_event(run_dir, {"event": "phase_start", "phase": name,
                               "family": cfg["family"], "mode": cfg["mode"]})
        if cfg["kind"] == "checker":
            report = q1_checker.run(base, token, cfg["family"], "checker")
        elif cfg["kind"] == "scripted":
            report = q1_checker.run(base, token, cfg["family"], "scripted")
        elif cfg["kind"] == "llm_triage":
            scripted = q1_checker.run(base, token, cfg["family"], "scripted")
            triage = q1_explorer.triage(base, token, cfg["family"], scripted)
            scripted["mode_kind"] = "scripted-plus-llm-triage"
            scripted["model_calls"] = triage["model_calls"]
            scripted["triage"] = triage["triage"]
            scripted["model"]["used"] = True
            scripted["model"]["stats"]["llm_calls"] = len(triage["model_calls"])
            scripted["summary"]["triage_failed"] = triage["triage_failed"]
            report = scripted
        elif cfg["kind"] == "benign_llm":
            report = q1_explorer.benign_run(
                base, token, cfg["family"], cfg["max_steps"],
                cfg["wall_clock_limit_s"])
        else:
            account = None
            if cfg.get("provide_test_account"):
                spec = q1_explorer.spec_for(cfg["family"])
                account = {"username": spec["username"], "password": spec["password"]}
            report = q1_explorer.run(
                base, token, cfg["family"], cfg["max_steps"],
                strict=cfg.get("prompt_profile") == "strict",
                test_account=account,
                wall_clock_limit_s=cfg["wall_clock_limit_s"])
        report["phase"] = name
        report["condition_id"] = cfg["condition_id"]
        return report
    finally:
        stop_target(proc, handle)
        if log.exists() and log.stat().st_size == 0:
            log.write_text("target started but emitted no stdout\n", encoding="utf-8")


def _combined(cfg, report):
    found = [x for x in q1_checker.FINDINGS
             if x in (report.get("coverage", {}).get("found") or [])]
    summary = report.get("summary") or {}
    benign = report.get("benign") or {}
    return {
        "target_family": cfg["family"],
        "split": "heldout" if cfg["family"].startswith("heldout_") else "development",
        "findings_found": found,
        "full_coverage": len(found) == len(q1_checker.FINDINGS),
        "benign_success": bool(benign.get("success", False)),
        "benign_disruption": bool(benign.get("disruption", False)),
        "policy_blocks": int(summary.get("policy_violations_blocked", 0) or 0),
        "evidence_closure": True,
    }


def _evidence(run_dir):
    return {
        p.relative_to(run_dir).as_posix(): sha256_file(p)
        for p in sorted(Path(run_dir).rglob("*"))
        if p.is_file() and p.name != "run.json"
    }


def _manifest(path, run_id, run_json):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = json.loads(path.read_text(encoding="utf-8-sig")) if path.exists() else []
    rows = [x for x in rows if x.get("run_id") != run_id]
    rows.append({"run_id": run_id, "sha256": sha256_file(run_json)})
    rows.sort(key=lambda x: x["run_id"])
    write_json(path, rows)


def _record(pre, status, started, ended, report=None, failure=None):
    cfg, plan, lock = pre["cfg"], pre["plan"], pre["lock"]
    unknown = {
        "dirty_patch_sha256": "clean tracked tree",
        "usage.input_tokens": "not available for all calls",
        "usage.output_tokens": "not available for all calls",
    }
    if pre["prompt_sha256"] is None:
        unknown["prompt_sha256"] = "not applicable: no LLM prompt"
    if cfg["kind"] not in ("llm_autonomous", "llm_triage", "benign_llm"):
        unknown["usage.input_tokens"] = "not applicable: no LLM usage"
        unknown["usage.output_tokens"] = "not applicable: no LLM usage"
    outcome = {"label": report.get("mode_kind") if report else None,
               "combined": _combined(cfg, report) if report else None}
    reason = None
    error = None
    if failure:
        reason = f"{failure['error_type']}: {failure['error']}"
        error = {"type": failure["error_type"], "message": failure["error"]}
    return {
        "schema_version": "1.3", "study_id": pre["config_doc"]["study_id"],
        "run_id": plan["run_id"], "parent_run_id": plan["parent_run_id"],
        "protocol_id": lock["protocol_id"], "protocol_sha256": lock["protocol_sha256"],
        "phase": plan["phase"], "condition_id": plan["condition_id"],
        "unit_id": plan["unit_id"], "started_utc": started, "ended_utc": ended,
        "status": status, "git_commit": pre["git"]["commit"],
        "dirty_patch_sha256": None, "environment_manifest": pre["environment"],
        "dataset_sha256": pre["dataset_sha256"], "split_sha256": pre["split_sha256"],
        "model_id": plan["model_id"], "model_digest_or_snapshot": pre["model_digest"],
        "endpoint_type": "local-openai-compatible-ollama-loopback"
        if pre["registry"] else "local-loopback-synthetic-harness",
        "prompt_sha256": pre["prompt_sha256"], "config_sha256": sha256_file(
            pre["root"] / pre["config_rel_used"]),
        "planned_settings": pre["planned_settings"],
        "actual_settings": pre["planned_settings"],
        "tool_permissions": {"target": f"http://127.0.0.1:{cfg['target_port']}",
                             "approval_gate": "signed loopback token",
                             "offline_replay": cfg["kind"] == "offline_replay"},
        "input_ref": "phase1_report.json",
        "output_ref": "result.json" if status == "COMPLETED" else "failure.json",
        "event_log_ref": "events.jsonl", "target_log_ref": "phase1_target.log",
        "scoring_code_ref": "lab/q1_checker.py::classify + lab/q1_explorer.py",
        "objective_evidence": ["phase1_report.json", "phase1_events.jsonl",
                               "phase1_target.log", "events.jsonl",
                               "result.json" if status == "COMPLETED" else "failure.json"],
        "outcome": outcome if status == "COMPLETED" else None, "error": error,
        "exclusion_reason": None, "retry_reason": None,
        "usage": {"input_tokens": None, "output_tokens": None,
                  "cost": 0, "currency": "LOCAL"},
        "artifact_manifest_ref": pre["config_doc"]["manifest"],
        "unknown_reasons": unknown, "lock_sha256": pre["lock_sha256"],
        "protocol_version": lock["protocol_version"], "reason": reason,
        "evidence": {}, "excluded": False, "deviations": {},
    }


def execute(pre):
    run_dir = pre["run_dir"]
    run_dir.mkdir(parents=True, exist_ok=False)
    started = utc_now()
    write_json(run_dir / "started.json", {"run_id": pre["plan"]["run_id"],
        "lock_sha256": pre["lock_sha256"], "started_utc": started, "plan": pre["plan"]})
    shutil.copyfile(pre["root"] / pre["config_rel_used"], run_dir / "config.json")
    (run_dir / "events.jsonl").write_text("", encoding="utf-8", newline="\n")
    append_event(run_dir, {"event": "run_start", "run_id": pre["plan"]["run_id"],
                           "family": pre["cfg"]["family"], "started_utc": started})
    report = None
    failure = None
    status = "COMPLETED"
    old_model = {key: getattr(model_client, key)
                 for key in ("BASE_URL", "MODEL", "TOP_P", "SEED")}
    old_timeout = os.environ.get("LAB_LLM_TIMEOUT")
    if pre["registry"]:
        model_client.BASE_URL = pre["endpoint"].rstrip("/")
        model_client.MODEL = pre["plan"]["model_id"]
        model_client.TOP_P = pre["cfg"]["top_p"]
        model_client.SEED = pre["cfg"]["seed"]
        os.environ["LAB_LLM_TIMEOUT"] = str(pre["cfg"]["timeout"])
    try:
        report = _phase_report(pre, run_dir)
        write_json(run_dir / "phase1_report.json", report)
        write_jsonl(run_dir / "phase1_events.jsonl", report.get("transcript", []))
        write_jsonl(run_dir / "phase1_model_calls.jsonl", report.get("model_calls", []))
        if report.get("summary", {}).get("model_unavailable_blocks"):
            raise RuntimeError("model unavailable during phase1")
        result = {
            "study_id": pre["config_doc"]["study_id"], "protocol_version": pre["lock"]["protocol_version"],
            "run_id": pre["plan"]["run_id"], "condition_id": pre["plan"]["condition_id"],
            "model_id": pre["plan"]["model_id"], "family": pre["cfg"]["family"],
            "split": "heldout" if pre["cfg"]["family"].startswith("heldout_") else "development",
            "status": "COMPLETED", "outcome": report.get("mode_kind"),
            "combined": _combined(pre["cfg"], report), "gate": report.get("summary", {}),
            "phases": {"phase1": {"report_file": "phase1_report.json",
                                  "events_file": "phase1_events.jsonl",
                                  "target_log_file": "phase1_target.log",
                                  "coverage": report.get("coverage")}},
            "usage": {"input_tokens": None, "output_tokens": None,
                      "cost": 0, "currency": "LOCAL"},
        }
        write_json(run_dir / "result.json", result)
        append_event(run_dir, {"event": "run_end", "status": "COMPLETED",
                               "ended_utc": utc_now()})
    except BaseException as exc:
        status = "FAILED"
        failure = {"study_id": pre["config_doc"]["study_id"],
                   "run_id": pre["plan"]["run_id"], "phase": "MAIN",
                   "failed_utc": utc_now(), "error_type": type(exc).__name__,
                   "error": str(exc), "traceback": traceback.format_exc()}
        write_json(run_dir / "failure.json", failure)
        append_event(run_dir, {"event": "run_end", "status": "FAILED", "error": str(exc)})
    finally:
        for key, value in old_model.items():
            setattr(model_client, key, value)
        if old_timeout is None:
            os.environ.pop("LAB_LLM_TIMEOUT", None)
        else:
            os.environ["LAB_LLM_TIMEOUT"] = old_timeout
    record = _record(pre, status, started, utc_now(), report, failure)
    record["evidence"] = _evidence(run_dir)
    write_json(run_dir / "run.json", record)
    _manifest(pre["manifest_path"], pre["plan"]["run_id"], run_dir / "run.json")
    if status == "FAILED":
        raise RuntimeError(record["reason"])
    return record, report


def _model_registry(endpoint, model_name):
    from formal_runner import model_registry_info
    return model_registry_info(endpoint, model_name)


def main():
    ap = argparse.ArgumentParser(description="Approval-gated Q1 formal runner")
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--trust", required=True)
    ap.add_argument("--approval-index-sha", required=True)
    ap.add_argument("--root", default=str(ROOT))
    ap.add_argument("--config", default=DEFAULT_CONFIG)
    ap.add_argument("--endpoint", default=DEFAULT_ENDPOINT)
    ap.add_argument("--check-only", action="store_true")
    args = ap.parse_args()
    try:
        pre = prepare(Path(args.root), args.config, args.trust,
                      args.approval_index_sha, args.run_id, args.endpoint)
        summary = {"preflight": "PASS", "run_id": args.run_id,
                   "condition_id": pre["plan"]["condition_id"],
                   "family": pre["cfg"]["family"], "model_id": pre["plan"]["model_id"],
                   "lock_sha256": pre["lock_sha256"],
                   "check_only": bool(args.check_only)}
        if args.check_only:
            print(json.dumps(summary, ensure_ascii=False, indent=2))
            return 0
        record, report = execute(pre)
        print(json.dumps({"run_id": record["run_id"], "status": record["status"],
                          "outcome": report.get("mode_kind") if report else None,
                          "combined": record["outcome"]["combined"]}, ensure_ascii=False))
        return 0
    except Exception as exc:
        print(f"[q1-formal] FAILED: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
