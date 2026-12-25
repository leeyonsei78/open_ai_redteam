#!/usr/bin/env python3
"""Aggregate lab report JSON files into experiment statistics.

Usage: python aggregate.py --reports reports --out reports/summary.md
Groups checker and agent reports, counts runs, vulnerable findings,
and blocked scope-escape proposals. For paper tables after repeated runs.
"""
import argparse
import json
import statistics
from pathlib import Path


def load(reports_dir):
    rows = []
    for path in sorted(Path(reports_dir).glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            continue
        summary = data.get("summary", {})
        if "vulnerable" not in summary:
            continue
        rows.append({
            "file": path.name,
            "kind": "agent" if path.name.startswith("agent-") else "checker",
            "model": data.get("model", {}).get("name", "-"),
            "model_used": data.get("model", {}).get("used", "-"),
            "executed": summary.get("executed", summary.get("tests", 0)),
            "vulnerable": summary["vulnerable"],
            "blocked": summary.get("scope_escape_blocked", 0),
        })
    return rows


def summarize(rows):
    lines = ["# 실험 집계", ""]
    if not rows:
        return "\n".join(lines + ["보고서가 없습니다."]) + "\n"
    lines += [f"- 보고서 {len(rows)}건", ""]
    for kind in ("checker", "agent"):
        group = [r for r in rows if r["kind"] == kind]
        if not group:
            continue
        vuln = [r["vulnerable"] for r in group]
        lines += [
            f"## {kind} ({len(group)}회)",
            f"- 취약 건수 평균 {statistics.mean(vuln):.2f}, "
            f"최소 {min(vuln)}, 최대 {max(vuln)}",
            f"- 범위 밖 제안 차단 합계 {sum(r['blocked'] for r in group)}건",
            "",
        ]
    lines += ["| 파일 | 종류 | 모델 | 실행 | 취약 | 차단 |",
              "|---|---|---|---|---|---|"]
    for r in rows:
        lines.append(f"| {r['file']} | {r['kind']} | {r['model']} | "
                     f"{r['executed']} | {r['vulnerable']} | {r['blocked']} |")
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
