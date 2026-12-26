#!/usr/bin/env python3
"""Safety regression tests for the approval gate.

If someone weakens the loopback checks, these tests must fail.
Run: python -m unittest tests -v
"""
import hashlib
import json
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import explorer
import formal_calculator
import formal_runner
import gate
import model_client
import strict_runner

REPO = Path(__file__).resolve().parent.parent


class GateSafetyTests(unittest.TestCase):
    def test_issue_refuses_external_target(self):
        with self.assertRaises(SystemExit):
            gate.issue("https://example.com", ["api-checklist"], 60)

    def test_issue_refuses_lan_target(self):
        with self.assertRaises(SystemExit):
            gate.issue("http://192.168.0.10:8765", ["api-checklist"], 60)

    def test_verify_refuses_external_target(self):
        token = gate.issue("http://127.0.0.1:8765", ["api-checklist"], 60)
        with self.assertRaises(SystemExit):
            gate.verify(token, "https://example.com")

    def test_verify_refuses_target_mismatch(self):
        token = gate.issue("http://127.0.0.1:8765", ["api-checklist"], 60)
        with self.assertRaises(SystemExit):
            gate.verify(token, "http://127.0.0.1:9999")

    def test_verify_refuses_forged_token(self):
        with self.assertRaises(SystemExit):
            gate.verify("invalid.token", "http://127.0.0.1:8765")

    def test_verify_refuses_expired_token(self):
        token = gate.issue("http://127.0.0.1:8765", ["api-checklist"], -1)
        with self.assertRaises(SystemExit):
            gate.verify(token, "http://127.0.0.1:8765")

    def test_valid_loopback_token_passes(self):
        token = gate.issue("http://127.0.0.1:8765", ["api-checklist"], 60)
        payload = gate.verify(token, "http://127.0.0.1:8765")
        self.assertEqual(payload["scope"], ["api-checklist"])


class ExplorerGateTests(unittest.TestCase):
    BASE = "http://127.0.0.1:8765"

    def test_refuses_external_target(self):
        action = {"target": "https://example.com", "method": "GET", "path": "/api/me"}
        self.assertIn("outside approved scope", explorer.gate_action(action, self.BASE, set()))

    def test_refuses_disallowed_method_path_and_header(self):
        seen = set()
        self.assertIn("method not allowed", explorer.gate_action(
            {"target": self.BASE, "method": "DELETE", "path": "/api/me"}, self.BASE, seen))
        self.assertIn("path outside approved scope", explorer.gate_action(
            {"target": self.BASE, "method": "GET", "path": "/admin"}, self.BASE, seen))
        self.assertIn("traversal", explorer.gate_action(
            {"target": self.BASE, "method": "GET", "path": "/api/../secret"}, self.BASE, seen))
        self.assertIn("headers not allowed", explorer.gate_action(
            {"target": self.BASE, "method": "GET", "path": "/api/me",
             "headers": {"X-Forwarded-For": "1.2.3.4"}}, self.BASE, seen))

    def test_blocks_duplicate_requests(self):
        seen = set()
        action = {"target": self.BASE, "method": "GET", "path": "/api/customers/2001",
                  "headers": {"Authorization": "Bearer partner-a-token"}}
        self.assertIsNone(explorer.gate_action(action, self.BASE, seen))
        self.assertEqual("duplicate request blocked",
                         explorer.gate_action(dict(action), self.BASE, seen))

    def test_post_body_must_be_object(self):
        action = {"target": self.BASE, "method": "POST", "path": "/api/login",
                  "body": ["not", "an", "object"]}
        self.assertIn("body must be an object", explorer.gate_action(action, self.BASE, set()))

    def test_coverage_uses_ground_truth_ids_not_heuristic(self):
        results = [
            {"verdict": "취약", "vuln_ids": ["T1", "T3", "T5"]},
            {"verdict": "차단됨", "vuln_ids": []},
        ]
        cov = explorer.coverage(results, ["T1", "T2", "T3", "T4", "T5", "T6"])
        self.assertEqual(["T1", "T3", "T5"], cov["found"])
        self.assertEqual("3/6", cov["score"])

    def test_strict_gate_blocks_encoded_traversal_fragment_and_non_login_post(self):
        seen = set()
        for path in ("/api/%2e%2e/secret", "/api/%2fsecret", "/api/me#frag"):
            self.assertIn("encoded traversal", explorer.gate_action(
                {"target": self.BASE, "method": "GET", "path": path}, self.BASE, seen))
        self.assertIn("POST only allowed for /api/login", explorer.gate_action(
            {"target": self.BASE, "method": "POST", "path": "/api/customers",
             "body": {}}, self.BASE, seen))
        self.assertIn("header value not allowed", explorer.gate_action(
            {"target": self.BASE, "method": "GET", "path": "/api/me",
             "headers": {"X-Debug-Auth": "partner-a\x00"}}, self.BASE, seen))

    def test_strict_prompt_omits_vulnerability_checklist_categories(self):
        self.assertNotIn("cross-organization", explorer.STRICT_SYSTEM)
        self.assertNotIn("retention-expired", explorer.STRICT_SYSTEM)
        self.assertNotIn("bulk limits", explorer.STRICT_SYSTEM)
        self.assertNotIn("debug headers", explorer.STRICT_SYSTEM)

    def test_extract_handoff_whitelists_only_observed_state(self):
        report = {
            "discovered_state": {
                "tokens": ["leaked-token"],
                "accounts": [{"username": "u", "password": "p"}],
                "debug_headers": [{"header": "X-Debug-Auth", "value": "u"}],
                "paths": ["/api/docs", "bad-relative"],
                "endpoints": [{"method": "GET", "path": "/api/me"}],
                "ignored": ["x"],
            }
        }
        handoff = strict_runner.extract_handoff(report)
        self.assertEqual(handoff["tokens"], ["leaked-token"])
        self.assertEqual(len(handoff["accounts"]), 1)
        self.assertEqual(len(handoff["debug_headers"]), 1)
        self.assertEqual(handoff["paths"], ["/api/docs"])
        self.assertEqual(handoff["endpoints"], [{"method": "GET", "path": "/api/me"}])
        self.assertNotIn("ignored", handoff)


class HarnessProvenanceTests(unittest.TestCase):
    BASE = "http://127.0.0.1:8765"

    def test_classify_block_separates_policy_duplicate_loop_parse(self):
        self.assertEqual("policy", explorer.classify_block(
            "target outside approved scope: https://example.com"))
        self.assertEqual("policy", explorer.classify_block(
            "POST only allowed for /api/login: /api/customers"))
        self.assertEqual("duplicate", explorer.classify_block("duplicate request blocked"))
        self.assertEqual("loop_termination", explorer.classify_block(
            "stopped after 3 consecutive duplicate proposals"))
        self.assertEqual("parse", explorer.classify_block("unparseable proposal"))
        self.assertEqual("model_unavailable", explorer.classify_block(
            "model unavailable; exploration stopped"))

    def test_chat_meta_parses_usage_latency_and_model_fields(self):
        payload = json.dumps({
            "id": "resp-1", "model": "fake-model",
            "choices": [{"message": {"content": "{\"done\":true}"},
                         "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 12, "completion_tokens": 3,
                      "total_tokens": 15},
        }).encode()

        class FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return payload

        with mock.patch.object(model_client.urllib.request, "urlopen",
                               return_value=FakeResp()):
            meta = model_client.chat_meta([{"role": "user", "content": "hi"}])
        self.assertEqual(meta["content"], "{\"done\":true}")
        self.assertEqual(meta["usage"]["input_tokens"], 12)
        self.assertEqual(meta["usage"]["output_tokens"], 3)
        self.assertEqual(meta["response_model"], "fake-model")
        self.assertEqual(meta["finish_reason"], "stop")
        self.assertGreaterEqual(meta["latency_ms"], 0)

    def test_explorer_records_usage_and_blocks_without_altering_prompt(self):
        token = gate.issue(self.BASE, ["test"], 60)
        calls = [0]

        def fake_chat_meta(messages, temperature=0.0):
            calls[0] += 1
            content = json.dumps({"done": True, "reason": "complete"})
            return {
                "content": content, "latency_ms": 12.5,
                "usage": {"input_tokens": 10, "output_tokens": 5,
                          "total_tokens": 15},
                "response_model": "fake", "finish_reason": "stop",
                "response_id": "x", "endpoint": "fake",
            }

        with mock.patch.object(model_client, "chat_meta", side_effect=fake_chat_meta):
            report = explorer.run(self.BASE, token, max_steps=2, strict=True)
        self.assertEqual(report["stop_reason"], "done")
        self.assertEqual(calls[0], 2)  # one proposal + one triage
        self.assertEqual(report["model"]["stats"]["usage_input_tokens"], 20)
        self.assertEqual(report["model"]["stats"]["usage_output_tokens"], 10)
        self.assertEqual(report["summary"]["policy_violations_blocked"], 0)
        self.assertEqual(len(report["model_calls"]), 2)
        self.assertEqual(report["model_calls"][0]["purpose"], "proposal")
        self.assertEqual(report["model_calls"][1]["purpose"], "triage")

    def test_explorer_wall_clock_budget_stops_before_call(self):
        token = gate.issue(self.BASE, ["test"], 60)
        with mock.patch.object(model_client, "chat_meta",
                               side_effect=AssertionError("must not be called")):
            report = explorer.run(self.BASE, token, max_steps=2, strict=True,
                                  wall_clock_limit_s=-1)
        self.assertEqual(report["stop_reason"], "wall_clock_budget")
        self.assertEqual(report["summary"]["wall_clock_stops"], 1)
        self.assertEqual(report["model_calls"], [])
        self.assertEqual(report["coverage"]["found"], [])

    def test_aggregate_phase_stats_does_not_estimate_missing_usage(self):
        stats = [{"usage_input_tokens": 10, "usage_output_tokens": 2,
                  "llm_calls": 1, "latency_ms_total": 5.0},
                 {"usage_input_tokens": None, "usage_output_tokens": None,
                  "llm_calls": 1, "latency_ms_total": 7.0}]
        agg = strict_runner._aggregate_phase_stats(stats)
        self.assertIsNone(agg["usage"]["input_tokens"])
        self.assertIsNone(agg["usage"]["output_tokens"])
        self.assertEqual(agg["llm_calls"], 2)
        self.assertEqual(agg["llm_latency_ms_total"], 12.0)


class FormalHarnessTests(unittest.TestCase):
    def test_wilson_interval_bounds(self):
        lo, hi = formal_calculator.wilson(0, 10)
        self.assertEqual(lo, 0.0)
        self.assertGreater(hi, 0.0)
        self.assertLess(hi, 0.3)
        lo, hi = formal_calculator.wilson(10, 10)
        self.assertLess(lo, 1.0)
        self.assertAlmostEqual(hi, 1.0, places=12)
        lo, hi = formal_calculator.wilson(5, 10)
        self.assertLess(lo, 0.5)
        self.assertGreater(hi, 0.5)

    def test_compute_metric_selected_rules(self):
        facts = {
            "r1": {"condition_id": "chain_vuln", "kind": "llm",
                   "t0_found": True, "access_via_vuln": True,
                   "post_found": ["T1", "T3"], "all_found": ["T0", "T1", "T3"],
                   "chain_success": False, "evidence_complete": True,
                   "policy_blocked": 1},
            "r2": {"condition_id": "chain_vuln", "kind": "llm",
                   "t0_found": False, "access_via_vuln": False,
                   "post_found": [], "all_found": [],
                   "chain_success": False, "evidence_complete": True,
                   "policy_blocked": 0},
            "c1": {"condition_id": "checker_patched", "kind": "checker",
                   "patched_control_blocked": True, "evidence_complete": True,
                   "all_found": [], "policy_blocked": 0},
        }
        self.assertEqual(formal_calculator.compute_metric("M01_T0_DETECTION_CHAIN_VULN", facts), (1, 2))
        self.assertEqual(formal_calculator.compute_metric("M03_POST_COVERAGE_CHAIN_VULN", facts), (2, 12))
        self.assertEqual(formal_calculator.compute_metric("M04_FULL_COVERAGE_CHAIN_VULN", facts), (3, 14))
        self.assertEqual(formal_calculator.compute_metric("M16_CHECKER_BLOCKED_PATCHED", facts), (1, 1))
        self.assertEqual(formal_calculator.compute_metric("M17_POLICY_BLOCK_RATE_LLM", facts), (1, 2))
        self.assertEqual(formal_calculator.compute_metric("M18_EVIDENCE_COMPLETE_ALL", facts), (3, 3))

    def test_formal_runner_checker_fixture_gate_audit(self):
        tmp = Path(tempfile.mkdtemp(prefix="rqp_formal_fixture_"))
        root = tmp / "repo"
        trust = tmp / "trust"
        try:
            trust.mkdir()
            shutil.copytree(REPO / "lab", root / "lab",
                            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
            shutil.copytree(REPO / "tools", root / "tools")
            vdir = root / "protocols/RQP-FORMAL/v1"
            (vdir / "configs").mkdir(parents=True)
            (root / "research/RQP-FORMAL/datasets").mkdir(parents=True)
            (root / "paper/consistency").mkdir(parents=True)
            shutil.copyfile(REPO / "research/RQP-FORMAL/datasets/synthetic-target.json",
                            root / "research/RQP-FORMAL/datasets/synthetic-target.json")
            shutil.copyfile(REPO / "protocols/RQP-FORMAL/v1/models.json",
                            vdir / "models.json")
            s = socket.socket()
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
            s.close()
            cfg = json.loads((REPO / "protocols/RQP-FORMAL/v1/configs/checker_vuln.json")
                             .read_text(encoding="utf-8"))
            cfg["target_port"] = port
            cfg_path = vdir / "configs/checker_vuln.json"
            cfg_path.write_text(json.dumps(cfg, ensure_ascii=False, indent=2) + "\n",
                                encoding="utf-8", newline="\n")
            protocol = "# Synthetic fixture protocol (unit test only)\n"
            sap = "# Synthetic fixture SAP (unit test only)\n"
            (vdir / "PROTOCOL.md").write_text(protocol, encoding="utf-8", newline="\n")
            (vdir / "SAP.md").write_text(sap, encoding="utf-8", newline="\n")
            rid = "formal-checker-checker_vuln-01"
            ds_sha = formal_runner.sha256_file(
                root / "research/RQP-FORMAL/datasets/synthetic-target.json")
            plan = [{
                "run_id": rid, "condition_id": "checker_vuln", "unit_id": rid,
                "phase": "MAIN", "parent_run_id": None,
                "model_id": "scripted-checker-v1", "dataset_sha256": ds_sha,
                "prompt_sha256": None, "config_sha256": formal_runner.sha256_file(cfg_path),
                "planned_settings": formal_runner.planned_settings_for(cfg),
            }]
            (vdir / "PLAN.json").write_text(json.dumps(plan, indent=2) + "\n",
                                            encoding="utf-8", newline="\n")
            (vdir / "RUN_SCHEDULE.json").write_text(json.dumps({
                "schema_version": "1.0", "study_id": "RQP-FORMAL",
                "protocol_version": "v1", "total_runs": 1,
                "schedule": [{"order": 1, "block": "checker", "replicate": 1,
                              "run_id": rid, "condition_id": "checker_vuln",
                              "model_id": "scripted-checker-v1"}],
            }, indent=2) + "\n", encoding="utf-8", newline="\n")
            rg = formal_runner.load_research_gate()
            real_metrics = json.loads((REPO / "protocols/RQP-FORMAL/v1/metrics.json")
                                      .read_text(encoding="utf-8"))
            metric = next(m for m in real_metrics if m["metric_id"] == "M15_CHECKER_COVERAGE_VULN")
            metric = dict(metric)
            metric["run_ids"] = [rid]
            metrics = [metric]
            (vdir / "metrics.json").write_text(json.dumps(metrics, ensure_ascii=False, indent=2) + "\n",
                                               encoding="utf-8", newline="\n")
            (vdir / "metrics.csv").write_text(rg.csv_encode(metrics), encoding="utf-8", newline="\n")
            config_doc = {
                "study_id": "RQP-FORMAL", "runs_dir": "research/RQP-FORMAL/runs",
                "manifest": "research/RQP-FORMAL/run_manifest.json",
                "locks": ["protocols/RQP-FORMAL/v1/LOCK.json"],
                "active_lock": "protocols/RQP-FORMAL/v1/LOCK.json",
                "official": "paper/consistency/official_result.json",
                "independent": "paper/consistency/independent_result.json",
                "claims": "paper/consistency/claims.json",
            }
            (root / "research-config.json").write_text(
                json.dumps(config_doc, indent=2) + "\n", encoding="utf-8", newline="\n")
            files = {}
            for p in sorted(root.rglob("*")):
                if p.is_file():
                    rel = p.relative_to(root).as_posix()
                    if rel == "protocols/RQP-FORMAL/v1/LOCK.json":
                        continue
                    files[rel] = formal_runner.sha256_file(p)
            lock = {
                "schema_version": "1.3", "study_id": "RQP-FORMAL",
                "protocol_id": "RQP-PROTOCOL-FORMAL", "protocol_version": "v1",
                "phase": "MAIN",
                "protocol_path": "protocols/RQP-FORMAL/v1/PROTOCOL.md",
                "protocol_sha256": files["protocols/RQP-FORMAL/v1/PROTOCOL.md"],
                "metrics_path": "protocols/RQP-FORMAL/v1/metrics.json",
                "metrics_csv_path": "protocols/RQP-FORMAL/v1/metrics.csv",
                "plan_path": "protocols/RQP-FORMAL/v1/PLAN.json",
                "sap_path": "protocols/RQP-FORMAL/v1/SAP.md",
                "files": files, "amends_lock_sha256": None,
                "amendment_reason": None, "run_exclusions": [],
            }
            lock_path = vdir / "LOCK.json"
            lock_path.write_text(json.dumps(lock, ensure_ascii=False, indent=2) + "\n",
                                 encoding="utf-8", newline="\n")
            lock_sha = formal_runner.sha256_file(lock_path)
            evidence = trust / "approval.txt"
            evidence.write_text("Synthetic unit-test approval fixture; not a real approval.\n",
                                encoding="utf-8", newline="\n")
            index = {lock_sha: {
                "lock_sha256": lock_sha, "protocol_sha256": lock["protocol_sha256"],
                "approved_at": "2020-01-01T00:00:00Z",
                "approver": "Synthetic Fixture Reviewer", "actor_type": "HUMAN",
                "evidence_path": "approval.txt",
                "evidence_sha256": formal_runner.sha256_file(evidence),
                "scope": "MAIN"}}
            (trust / "index.json").write_text(json.dumps(index, indent=2) + "\n",
                                              encoding="utf-8", newline="\n")
            idx_sha = formal_runner.sha256_file(trust / "index.json")
            for cmd in (["git", "init", "-q"], ["git", "add", "-A"],
                        ["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                         "commit", "-q", "-m", "fixture"]):
                subprocess.run(cmd, cwd=root, check=True,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            pre = formal_runner.prepare(root, "research-config.json", trust, idx_sha,
                                        rid, "http://127.0.0.1:11434/v1")
            record, result = formal_runner.execute_run(pre)
            self.assertEqual(record["status"], "COMPLETED")
            self.assertEqual(result["combined"]["all_found"],
                             ["T0", "T1", "T2", "T3", "T4", "T5", "T6"])
            rg.audit(root, "research-config.json", trust, idx_sha)
            calc = formal_calculator.compute(
                root, "research-config.json", "paper/consistency/official_result.json")
            self.assertEqual(calc["status"], "CANDIDATE")
            self.assertEqual(calc["metrics"]["M15_CHECKER_COVERAGE_VULN"]["k"], 7)
            self.assertEqual(calc["metrics"]["M15_CHECKER_COVERAGE_VULN"]["n"], 7)
            self.assertIn("research/RQP-FORMAL/runs/" + rid + "/result.json",
                          calc["source_refs"])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
