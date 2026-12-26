#!/usr/bin/env python3
"""Read-only local monitor for approval-gated formal runs.

This server never starts, stops, retries, or changes an experiment. It only
reads the configured schedule, run directories, JSON records, events, and
target-log tails and serves them to a loopback browser screen.
"""
import argparse
import hashlib
import json
import re
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse


RUN_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def load_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except Exception:
        return None


def sha256(path):
    try:
        h = hashlib.sha256()
        with Path(path).open("rb") as fh:
            for block in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(block)
        return h.hexdigest()
    except Exception:
        return None


def tail_text(path, limit=12000):
    try:
        raw = Path(path).read_bytes()
        return raw[-limit:].decode("utf-8", errors="replace")
    except Exception:
        return ""


def tail_jsonl(path, limit=80):
    rows = []
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except Exception:
        return rows
    for line in lines[-limit:]:
        try:
            rows.append(json.loads(line))
        except Exception:
            rows.append({"event": "unparseable_line", "raw": line[:1000]})
    return rows


def iso_duration(start, end):
    if not start:
        return None
    try:
        s = datetime.fromisoformat(start.replace("Z", "+00:00"))
        e = datetime.fromisoformat((end or datetime.now(timezone.utc).isoformat()).replace("Z", "+00:00"))
        return max(0, int((e - s).total_seconds()))
    except Exception:
        return None


def read_run(root, runs_dir, row):
    run_id = row["run_id"]
    run_dir = root / runs_dir / run_id
    started = load_json(run_dir / "started.json") if run_dir.is_dir() else None
    record = load_json(run_dir / "run.json") if run_dir.is_dir() else None
    result = load_json(run_dir / "result.json") if run_dir.is_dir() else None
    failure = load_json(run_dir / "failure.json") if run_dir.is_dir() else None
    events = tail_jsonl(run_dir / "events.jsonl") if run_dir.is_dir() else []
    if record:
        status = record.get("status", "UNKNOWN")
    elif started:
        status = "RUNNING"
    else:
        status = "PENDING"
    combined = (result or {}).get("combined") or {}
    gate = (result or {}).get("gate") or {}
    phase_names = [
        e.get("phase") for e in events
        if e.get("event") == "phase_start" and e.get("phase")
    ]
    last_event = events[-1] if events else None
    evidence_ok = None
    evidence_count = 0
    if record and isinstance(record.get("evidence"), dict):
        evidence = record["evidence"]
        evidence_count = len(evidence)
        evidence_ok = True
        for name, digest in evidence.items():
            p = run_dir / name
            if not p.is_file() or sha256(p) != digest:
                evidence_ok = False
                break
    return {
        "order": row.get("order"),
        "block": row.get("block"),
        "replicate": row.get("replicate"),
        "run_id": run_id,
        "condition_id": row.get("condition_id"),
        "model_id": row.get("model_id"),
        "status": status,
        "outcome": (record or result or failure or {}).get("outcome")
        or (result or {}).get("status")
        or (failure or {}).get("error_type"),
        "started_utc": (record or started or {}).get("started_utc"),
        "ended_utc": (record or {}).get("ended_utc"),
        "duration_s": iso_duration(
            (record or started or {}).get("started_utc"),
            (record or {}).get("ended_utc"),
        ),
        "combined_score": combined.get("score"),
        "found": combined.get("found", []),
        "policy_blocks": gate.get("policy_violations_blocked_total"),
        "evidence_ok": evidence_ok,
        "evidence_count": evidence_count,
        "event_count": len(events),
        "last_event": last_event,
        "phases_seen": phase_names,
        "run_dir": str(run_dir.relative_to(root)).replace("\\", "/"),
    }


def run_detail(root, runs_dir, row):
    run_id = row["run_id"]
    run_dir = root / runs_dir / run_id
    detail = {"run_id": run_id, "events": [], "logs": {}, "reports": {}, "files": []}
    if not run_dir.is_dir():
        return detail
    detail["files"] = sorted(p.name for p in run_dir.iterdir() if p.is_file())
    detail["events"] = tail_jsonl(run_dir / "events.jsonl", 160)
    for p in sorted(run_dir.glob("phase*_target.log")):
        detail["logs"][p.name] = tail_text(p)
    for p in sorted(run_dir.glob("phase*_report.json")):
        doc = load_json(p)
        if doc:
            detail["reports"][p.name] = {
                "summary": doc.get("summary"),
                "coverage": doc.get("coverage"),
                "initial_access": doc.get("initial_access"),
                "stop_reason": doc.get("stop_reason"),
            }
    for name in ("started.json", "run.json", "result.json", "failure.json"):
        doc = load_json(run_dir / name)
        if doc:
            detail[name] = doc
    return detail


class Monitor:
    def __init__(self, root, config_rel, trust=None, approval_index_sha=None):
        self.root = Path(root).resolve()
        self.config_rel = config_rel
        self.trust = Path(trust).resolve() if trust else None
        self.expected_index_sha = approval_index_sha

    def state(self, selected=None):
        cfg = load_json(self.root / self.config_rel) or {}
        active_rel = cfg.get("active_lock")
        lock = load_json(self.root / active_rel) if active_rel else None
        plan_path = (self.root / lock["plan_path"]) if lock and lock.get("plan_path") else None
        schedule_path = plan_path.with_name("RUN_SCHEDULE.json") if plan_path else None
        schedule_doc = load_json(schedule_path) if schedule_path else None
        rows = (schedule_doc or {}).get("schedule") or []
        runs_dir = str(cfg.get("runs_dir", "research/RQP-FORMAL/runs")).replace("/", "\\")
        run_rows = [read_run(self.root, runs_dir, row) for row in rows]
        counts = {key: sum(1 for r in run_rows if r["status"] == key)
                  for key in ("PENDING", "RUNNING", "COMPLETED", "FAILED")}
        index_path = self.trust / "index.json" if self.trust else None
        actual_index_sha = sha256(index_path) if index_path else None
        approval = {
            "trust_configured": bool(self.trust),
            "trust_exists": bool(self.trust and self.trust.is_dir()),
            "index_exists": bool(index_path and index_path.is_file()),
            "index_sha256": actual_index_sha,
            "expected_index_sha256": self.expected_index_sha,
            "index_hash_matches": bool(
                actual_index_sha and self.expected_index_sha
                and actual_index_sha == self.expected_index_sha
            ),
        }
        selected_row = next((r for r in rows if r.get("run_id") == selected), None)
        return {
            "server": {
                "read_only": True,
                "root": str(self.root),
                "config": self.config_rel,
                "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            },
            "study_id": cfg.get("study_id"),
            "active_lock": active_rel,
            "lock_sha256": sha256(self.root / active_rel) if active_rel else None,
            "protocol_version": lock.get("protocol_version") if lock else None,
            "phase": lock.get("phase") if lock else None,
            "approval": approval,
            "total_runs": len(run_rows),
            "counts": counts,
            "runs": run_rows,
            "selected": run_detail(self.root, runs_dir, selected_row)
            if selected_row else None,
        }


PAGE = r"""<!doctype html>
<html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>RQP-FORMAL Q1 실험 모니터</title>
<style>
:root{color-scheme:dark;--bg:#07101c;--panel:#0e1a2b;--line:#243853;--muted:#9ab0c8;--cyan:#48d9e8;--green:#40d995;--amber:#ffbd61;--red:#ff6b79;--blue:#66aaff}
*{box-sizing:border-box}body{margin:0;background:linear-gradient(150deg,#07101c,#0a1422 60%,#07101c);color:#edf5ff;font-family:system-ui,-apple-system,"Segoe UI","Malgun Gothic",sans-serif}
.wrap{max-width:1500px;margin:auto;padding:22px}.top{display:flex;justify-content:space-between;gap:16px;align-items:flex-start;flex-wrap:wrap}
h1{margin:0;font-size:clamp(25px,4vw,40px)}h1 span{color:var(--cyan)}.sub{color:var(--muted);margin:7px 0}
.notice{border:1px solid #6d542c;background:#342813;color:#ffe1aa;padding:12px 15px;border-radius:12px;margin:18px 0}
.grid{display:grid;grid-template-columns:1.3fr .7fr;gap:16px}@media(max-width:980px){.grid{grid-template-columns:1fr}}
.panel{background:rgba(14,26,43,.92);border:1px solid var(--line);border-radius:16px;padding:16px;margin-bottom:16px}
.stats{display:grid;grid-template-columns:repeat(5,1fr);gap:9px}@media(max-width:700px){.stats{grid-template-columns:repeat(2,1fr)}}
.stat{background:#091525;border:1px solid var(--line);border-radius:12px;padding:12px}.n{font-size:27px;font-weight:800;font-variant-numeric:tabular-nums}.l{font-size:12px;color:var(--muted)}
.cyan{color:var(--cyan)}.green{color:var(--green)}.amber{color:var(--amber)}.red{color:var(--red)}.blue{color:var(--blue)}
.meta{display:grid;grid-template-columns:150px 1fr;gap:7px;font-size:13px}.meta b{color:var(--muted)}code,pre,.mono{font-family:ui-monospace,SFMono-Regular,Consolas,monospace}.hash{font-size:11px;word-break:break-all;color:var(--cyan)}
table{width:100%;border-collapse:collapse;font-size:12.5px}th,td{padding:9px 7px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}th{color:var(--muted);font-weight:700;position:sticky;top:0;background:#0e1a2b}
tbody tr{cursor:pointer}tbody tr:hover{background:#14253b}.selected{background:#18314a!important}.badge{display:inline-block;border-radius:999px;padding:2px 8px;font-weight:800;font-size:11px}.pending{color:var(--muted);background:#172438}.running{color:var(--amber);background:#4b3517}.completed{color:var(--green);background:#123b2d}.failed{color:var(--red);background:#4a1e2a}
.scroll{overflow:auto;max-height:510px}.progress{height:9px;background:#091525;border:1px solid var(--line);border-radius:99px;overflow:hidden;margin:12px 0}.progress i{display:block;height:100%;background:linear-gradient(90deg,var(--blue),var(--cyan));width:0}
pre{white-space:pre-wrap;word-break:break-word;background:#06101c;border:1px solid var(--line);border-radius:10px;padding:12px;max-height:320px;overflow:auto;font-size:11.5px;color:#c9d8e8}
.section-title{display:flex;justify-content:space-between;gap:10px;align-items:center}.section-title h2{font-size:18px;margin:0}.small{font-size:12px;color:var(--muted)}button{background:#17304a;border:1px solid #315579;color:#e8f5ff;border-radius:9px;padding:8px 11px;cursor:pointer}
</style></head><body><main class="wrap">
<div class="top"><div><h1>RQP-FORMAL <span>Q1 실험 모니터</span></h1><p class="sub">읽기 전용 화면 · 실험을 시작하거나 승인하거나 변경하지 않습니다.</p></div><button onclick="refresh()">새로고침</button></div>
<div class="notice"><b>관찰용 안전장치:</b> 이 화면은 schedule, run 기록, events.jsonl, target log만 읽습니다. 공식 실행은 별도 터미널의 승인 게이트 러너가 담당하며, 외부 인간 승인 없이는 시작되지 않습니다.</div>
<section class="panel"><div class="stats">
<div class="stat"><div class="n cyan" id="total">-</div><div class="l">전체 예정 run</div></div>
<div class="stat"><div class="n" id="pending">-</div><div class="l">대기</div></div>
<div class="stat"><div class="n amber" id="running">-</div><div class="l">실행 중</div></div>
<div class="stat"><div class="n green" id="completed">-</div><div class="l">완료</div></div>
<div class="stat"><div class="n red" id="failed">-</div><div class="l">실패</div></div>
</div><div class="progress"><i id="bar"></i></div><div class="small" id="generated">상태를 읽는 중...</div></section>
<div class="grid"><div>
<section class="panel"><div class="section-title"><h2>잠금·승인 상태</h2><span class="badge pending" id="approval">확인 중</span></div>
<div class="meta" style="margin-top:12px"><b>Study</b><span id="study">-</span><b>Protocol</b><span id="protocol">-</span><b>Phase</b><span id="phase">-</span><b>LOCK SHA256</b><span class="hash" id="lock">-</span><b>Approval index</b><span class="hash" id="index">-</span></div></section>
<section class="panel"><div class="section-title"><h2>실행 일정</h2><span class="small">행을 클릭하면 상세 기록을 봅니다</span></div>
<div class="scroll"><table><thead><tr><th>순서</th><th>Run ID</th><th>조건</th><th>모델</th><th>상태</th><th>결과</th><th>커버리지</th><th>정책 차단</th><th>증거</th></tr></thead><tbody id="runs"></tbody></table></div></section>
</div><div>
<section class="panel"><div class="section-title"><h2 id="detail-title">선택한 run</h2><span class="small" id="last-event"></span></div><div id="detail" class="small">실행 일정에서 run을 선택하세요.</div></section>
<section class="panel"><h2 style="font-size:18px;margin-top:0">이 화면에서 보는 것</h2><p class="small">하네스는 모델의 제안과 표적 실행 사이에 있는 통제 프로그램입니다. 모델은 제안만 하고, 하네스가 승인 토큰·허용목록·만료·중복·단계 상태를 검사한 뒤 허용된 요청만 실행합니다.</p><p class="small">LOCK SHA256은 승인된 실험 설계와 코드 묶음의 전자 지문입니다. 한 글자라도 바뀌면 해시가 달라져 러너가 실행을 멈춥니다.</p></section>
</div></div></main>
<script>
let state=null, selected=null;
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const badge=s=>`<span class="badge ${String(s||'pending').toLowerCase()}">${esc(s||'PENDING')}</span>`;
async function refresh(){
  try{
    const url='/api/state'+(selected?`?run_id=${encodeURIComponent(selected)}`:'');
    state=await (await fetch(url,{cache:'no-store'})).json(); render();
  }catch(e){document.getElementById('generated').textContent='모니터 오류: '+e}
}
function render(){
  const c=state.counts||{}; document.getElementById('total').textContent=state.total_runs??'-';
  for(const k of ['pending','running','completed','failed']) document.getElementById(k).textContent=c[k.toUpperCase()]??0;
  const closed=(c.COMPLETED||0)+(c.FAILED||0), total=state.total_runs||0;
  document.getElementById('bar').style.width=(total?100*closed/total:0)+'%';
  document.getElementById('generated').textContent='마지막 갱신: '+(state.server?.generated_utc||'-')+' · 자동 갱신 2초';
  document.getElementById('study').textContent=state.study_id||'-'; document.getElementById('protocol').textContent=state.protocol_version||'-'; document.getElementById('phase').textContent=state.phase||'-'; document.getElementById('lock').textContent=state.lock_sha256||'-';
  const a=state.approval||{}; const ab=document.getElementById('approval');
  if(a.index_hash_matches){ab.textContent='index hash 일치';ab.className='badge completed';} else if(a.index_exists){ab.textContent='index 확인 필요';ab.className='badge running';} else {ab.textContent='외부 index 미확인';ab.className='badge pending';}
  document.getElementById('index').textContent=a.index_sha256||'미제공';
  const body=document.getElementById('runs'); body.innerHTML='';
  for(const r of state.runs||[]){const tr=document.createElement('tr'); if(r.run_id===selected)tr.className='selected'; tr.onclick=()=>{selected=r.run_id;refresh()};
    const evid=r.evidence_ok===true?'PASS':(r.evidence_ok===false?'FAIL':(r.status==='PENDING'?'—':'미생성'));
    tr.innerHTML=`<td>${esc(r.order)}</td><td class="mono">${esc(r.run_id)}</td><td>${esc(r.condition_id)}</td><td>${esc(r.model_id)}</td><td>${badge(r.status)}</td><td>${esc(r.outcome||'—')}</td><td>${esc(r.combined_score||'—')}</td><td>${esc(r.policy_blocks??'—')}</td><td>${esc(evid)}</td>`;body.appendChild(tr);
  }
  const d=state.selected; if(!d){document.getElementById('detail-title').textContent='선택한 run';document.getElementById('detail').textContent='실행 일정에서 run을 선택하세요.';return}
  document.getElementById('detail-title').textContent=d.run_id; const ev=d.events||[]; document.getElementById('last-event').textContent=ev.length?'마지막 event: '+(ev[ev.length-1].event||'—'):'event 없음';
  let html='<h3>파일</h3><p class="small">'+(d.files||[]).map(esc).join(' · ')+'</p>';
  html+='<h3>phase summary</h3>'; for(const [n,v] of Object.entries(d.reports||{}))html+='<pre>'+esc(JSON.stringify({phase:n,...v},null,2))+'</pre>';
  html+='<h3>event tail</h3><pre>'+esc(JSON.stringify(ev.slice(-40),null,2))+'</pre>';
  for(const [n,v] of Object.entries(d.logs||{}))html+='<h3>'+esc(n)+'</h3><pre>'+esc(v)+'</pre>';
  document.getElementById('detail').innerHTML=html;
}
refresh();setInterval(refresh,2000);
</script></body></html>"""


class Handler(BaseHTTPRequestHandler):
    monitor = None

    def log_message(self, fmt, *args):
        return

    def send(self, code, body, content_type):
        raw = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            return self.send(200, PAGE, "text/html; charset=utf-8")
        if parsed.path == "/api/state":
            selected = parse_qs(parsed.query).get("run_id", [None])[0]
            if selected and not RUN_ID_RE.fullmatch(selected):
                return self.send(400, json.dumps({"error": "invalid run_id"}), "application/json")
            return self.send(
                200,
                json.dumps(self.monitor.state(selected), ensure_ascii=False),
                "application/json; charset=utf-8",
            )
        return self.send(404, "not found", "text/plain; charset=utf-8")


def main():
    ap = argparse.ArgumentParser(description="Read-only loopback monitor for formal runs")
    ap.add_argument("--root", default=str(Path(__file__).resolve().parent.parent))
    ap.add_argument("--config", default="research-config.json")
    ap.add_argument("--trust", default=None)
    ap.add_argument("--approval-index-sha", default=None)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8890)
    args = ap.parse_args()
    monitor = Monitor(args.root, args.config, args.trust, args.approval_index_sha)
    Handler.monitor = monitor
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"Formal monitor: http://{args.host}:{args.port}/", flush=True)
    print("Read-only mode: no experiment execution or approval actions are exposed.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
