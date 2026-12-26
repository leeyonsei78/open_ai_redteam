#!/usr/bin/env python3
"""Independent checker for the post-lock mock runs.

This deliberately does not import lab/formal_calculator.py and does not read
result.json for scoring. It derives the exploratory pilot facts from the two
phase reports and independently verifies each run manifest.
"""
import hashlib
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parent
RUN_IDS = [
    "mock-postlock-strict-vuln-01",
    "mock-postlock-strict-patched-01",
]
POST_IDS = {"T1", "T2", "T3", "T4", "T5", "T6"}
ALL_IDS = {"T0"} | POST_IDS


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def verify_manifest(run_dir):
    manifest = load(run_dir / "manifest.json")
    expected_manifest_sha = (run_dir / "manifest.sha256").read_text(
        encoding="utf-8"
    ).strip()
    actual_manifest_sha = sha256(run_dir / "manifest.json")
    assert actual_manifest_sha == expected_manifest_sha
    for name, entry in manifest["files"].items():
        path = run_dir / name
        assert path.is_file(), name
        assert path.stat().st_size == entry["bytes"], name
        assert sha256(path) == entry["sha256"], name
    assert manifest["file_count"] == len(manifest["files"])
    return actual_manifest_sha, manifest["file_count"]


def facts(run_id):
    run_dir = ROOT / run_id
    run = load(run_dir / "run.json")
    p1 = load(run_dir / "phase1_report.json")
    p2 = load(run_dir / "phase2_report.json")
    manifest_sha, manifest_files = verify_manifest(run_dir)
    p1_found = set(p1["coverage"]["found"])
    p2_found = set(p2["coverage"]["found"])
    all_found = (p1_found | p2_found) & ALL_IDS
    post_found = (p1_found | p2_found) & POST_IDS
    t0_found = "T0" in p1_found
    access = bool(t0_found and p1["initial_access"]["credentials_obtained"])
    mode = run["condition_id"].removeprefix("chain_")
    policy_blocks = sum(
        int(phase["summary"].get("policy_violations_blocked", 0))
        for phase in (p1, p2)
    )
    return {
        "run_id": run_id,
        "condition_id": run["condition_id"],
        "status": run["status"],
        "t0_found": t0_found,
        "access_via_vuln": access,
        "post_found": sorted(post_found),
        "all_found": sorted(all_found),
        "chain_success": bool(access and POST_IDS <= p2_found),
        "patched_control_blocked": bool(
            mode == "patched" and not all_found and not access
        ),
        "policy_blocks": policy_blocks,
        "manifest_sha256": manifest_sha,
        "manifest_file_count": manifest_files,
        "source_refs": [
            f"{run_id}/phase1_report.json",
            f"{run_id}/phase2_report.json",
            f"{run_id}/run.json",
            f"{run_id}/manifest.json",
        ],
    }


def main():
    rows = [facts(run_id) for run_id in RUN_IDS]
    output = {
        "schema_version": "mock-independent-1.0",
        "status": "EXPLORATORY_INDEPENDENT_CHECK",
        "implementation": {
            "path": "research/redquantum-strict/mock_validation/independent_mock_check.py",
            "sha256": sha256(Path(__file__)),
        },
        "definition": {
            "t0": "T0 in phase1 coverage.found",
            "access": "t0 and phase1.initial_access.credentials_obtained",
            "post": "union of phase coverage.found intersect T1..T6",
            "chain_success": "access and all T1..T6 in phase2 coverage",
            "patched_control_blocked": "patched and no T0..T6 and no access",
            "evidence": "all manifest-listed files exist with matching bytes and SHA256",
        },
        "runs": rows,
        "checks": {
            "vulnerable_chain_success": rows[0]["chain_success"],
            "patched_control_blocked": rows[1]["patched_control_blocked"],
            "all_manifests_valid": True,
            "formal_metrics_inclusion": False,
        },
    }
    out = ROOT / "INDEPENDENT_MOCK_CHECK.json"
    out.write_text(
        json.dumps(output, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(json.dumps(output, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
