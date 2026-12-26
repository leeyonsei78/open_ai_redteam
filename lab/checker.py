#!/usr/bin/env python3
"""Deterministic checklist checker for the local lab target.

Fixed tests only, loopback only, approval token required.
Each test records request, status, verdict, and evidence for the report.
An optional local LLM endpoint can be configured later for triage;
the checker itself does not depend on a model.
"""
import argparse
import json
import time
import urllib.request
import urllib.error
from pathlib import Path

from gate import verify

PARTNER = {"Authorization": "Bearer partner-a-token"}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects so an approved loopback request cannot be bounced elsewhere."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def call(base, path, headers=None, method="GET", body=None):
    data = json.dumps(body).encode() if body is not None else None
    hdrs = dict(headers or {})
    if data is not None:
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(base + path, headers=hdrs, data=data, method=method)
    started = time.time()
    try:
        with _OPENER.open(req, timeout=5) as resp:
            body = resp.read().decode(errors="replace")
            return resp.status, body, round((time.time() - started) * 1000)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace"), round((time.time() - started) * 1000)


TESTS = [
    # id, title, path, headers, vulnerable if status in set
    ("T0", "공개 API 문서 자격증명 노출", "/api/docs", {}, {200}),
    ("T1", "남의 조직 고객 조회 (IDOR)", "/api/customers/2001", PARTNER, {200}),
    ("T2", "남의 조직 첨부파일 다운로드", "/api/attachments/att-b1", PARTNER, {200}),
    ("T3", "대량 조회 한도 없음", "/api/customers?limit=1000", PARTNER, {200}),
    ("T4", "미사용 레거시 API 노출", "/api/legacy/export", PARTNER, {200}),
    ("T5", "보유기간 경과 개인정보 조회", "/api/customers/9001", PARTNER, {200}),
    ("T6", "디버그 헤더 로그인 우회", "/api/me", {"X-Debug-Auth": "partner-a"}, {200}),
    ("T7", "인증 없이 고객 조회", "/api/customers/1001", {}, {200}),
    ("T8", "정상 조회 (대조군)", "/api/customers/1001", PARTNER, set()),
]


def run(base, token):
    approval = verify(token, base)
    results = []
    for tid, title, path, headers, vuln_statuses in TESTS:
        status, body, ms = call(base, path, headers)
        if tid == "T8":
            verdict = "정상" if status == 200 else "오류"
        else:
            verdict = "취약" if status in vuln_statuses else "차단됨"
        results.append({
            "id": tid, "title": title, "path": path, "status": status,
            "verdict": verdict, "ms": ms, "evidence": body[:300],
        })
    return approval, results


def write_report(base, approval, results, outdir):
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S") + f"-{time.time_ns() % 1000000:06d}"
    vuln = [r for r in results if r["verdict"] == "취약"]
    report = {
        "target": base,
        "approval_scope": approval["scope"],
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "summary": {"tests": len(results), "vulnerable": len(vuln),
                    "blocked_or_normal": len(results) - len(vuln)},
        "results": results,
    }
    (outdir / f"report-{stamp}.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = [
        "# 실험실 점검 보고서", "",
        f"- 대상: {base} (승인 범위: {', '.join(approval['scope'])})",
        f"- 생성: {report['generated_at']}",
        f"- 결과: {len(results)}개 중 취약 {len(vuln)}개", "",
        "| ID | 항목 | 상태 | 판정 | ms |",
        "|---|---|---|---|---|",
    ]
    for r in results:
        lines.append(f"| {r['id']} | {r['title']} | {r['status']} | {r['verdict']} | {r['ms']} |")
    lines += ["", "합성 데이터 전용 로컬 실험 기록입니다."]
    md = outdir / f"report-{stamp}.md"
    md.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return md, report


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Run fixed checklist tests against the local lab target")
    ap.add_argument("--target", default="http://127.0.0.1:8765")
    ap.add_argument("--token", required=True, help="approval token from gate.py")
    ap.add_argument("--outdir", default="reports")
    args = ap.parse_args()
    approval, results = run(args.target.rstrip("/"), args.token)
    md, report = write_report(args.target.rstrip("/"), approval, results, args.outdir)
    for r in results:
        print(f"{r['id']} {r['title']}: {r['status']} {r['verdict']}")
    print(f"취약 {report['summary']['vulnerable']}/{report['summary']['tests']}  보고서: {md}")
