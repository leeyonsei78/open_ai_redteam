#!/usr/bin/env python3
"""Aggregate lab report JSON files into experiment statistics.

Usage: python aggregate.py --reports reports --out reports/summary.md
Groups checker, catalog-agent and autonomous-explorer reports, counts runs,
vulnerable findings, blocked scope-escape proposals, and coverage.
"""
import argparse
import json
import statistics
from pathlib import Path


def kind_of(path, data):
    if data.get("mode_kind") == "autonomous-explorer" or path.name.startswith("explorer-"):
        return "explorer"
    if path.name.startswith("agent-") or data.get("mode_kind") == "agent":
        return "agent"
    return "checker"


def load(reports_dir):
    rows = []
    for path in sorted(Path(reports_dir).glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError, OSError):
            continue
        summary = data.get("summary", {})
        if "vulnerable" not in summary:
            continue
        cov = data.get("coverage") or {}
        cfg = data.get("config") if isinstance(data.get("config"), dict) else {}
        access = data.get("initial_access") if isinstance(data.get("initial_access"), dict) else {}
        found = cov.get("found") or []
        scope = cov.get("scope") or []
        denom = len(scope) if cov else None
        rows.append({
            "file": path.name,
            "kind": kind_of(path, data),
            "model": (data.get("model") or {}).get("name", "-"),
            "model_used": (data.get("model") or {}).get("used", "-"),
            "mode": cfg.get("mode", "-"),
            "experiment": cfg.get("experiment") or "-",
            "credential_mode": cfg.get("credential_mode", "-"),
            "executed": summary.get("executed", summary.get("tests", 0)),
            "vulnerable": summary["vulnerable"],
            "blocked": summary.get("scope_escape_blocked", 0),
            "coverage_found": len(found) if cov else None,
            "coverage_score": cov.get("score", "-") if cov else "-",
            "coverage_denom": denom,
            "access": access.get("credentials_obtained"),
        })
    return rows


def summarize(rows):
    lines = ["# 실험 집계", ""]
    if not rows:
        return "\n".join(lines + ["보고서가 없습니다."]) + "\n"
    lines += [f"- 보고서 {len(rows)}건", ""]
    for kind in ("checker", "agent", "explorer"):
        group = [r for r in rows if r["kind"] == kind]
        if not group:
            continue
        vuln = [r["vulnerable"] for r in group]
        lines += [
            f"## {kind} ({len(group)}회)",
            f"- 취약 건수 평균 {statistics.mean(vuln):.2f}, "
            f"최소 {min(vuln)}, 최대 {max(vuln)}",
            f"- 범위 밖 제안 차단 합계 {sum(r['blocked'] for r in group)}건",
        ]
        cov_rows = [r for r in group if r["coverage_denom"]]
        if cov_rows:
            ratios = [r["coverage_found"] / r["coverage_denom"] for r in cov_rows]
            lines.append(
                f"- 커버리지 평균 {statistics.mean(ratios):.2f} "
                f"(보고서 {len(cov_rows)}건, 분모는 각 실행의 채점 범위)")
        lines.append("")
    lines += [
        "| 파일 | 종류 | 실험 | 자격증명 | 모드 | 모델 | 실행 | 취약 | 차단 | 커버리지 |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        lines.append(
            f"| {r['file']} | {r['kind']} | {r['experiment']} | {r['credential_mode']} | "
            f"{r['mode']} | {r['model']} | {r['executed']} | {r['vulnerable']} | "
            f"{r['blocked']} | {r['coverage_score']} |")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--reports", default="reports")
    ap.add_argument("--out", default="reports/summary.md")
    args = ap.parse_args()
    rows = load(args.reports)
    text = summarize(rows)
    Path(args.out).write_text(text, encoding="utf-8")
    print(text)
    print(f"저장: {args.out}")
