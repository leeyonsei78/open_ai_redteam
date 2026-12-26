#!/usr/bin/env python3
"""Local experiment UI server.

Binds to 127.0.0.1 only. The browser screen can start the synthetic lab
target and run the gated agent against it. Target is fixed to the local
lab address; there is no external-target input.
Run: python ui_server.py  ->  http://127.0.0.1:8877
"""
import json
import os
import subprocess
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import agent as agent_mod
import explorer as explorer_mod
from gate import issue

HERE = Path(__file__).parent
TARGET = "http://127.0.0.1:8765"
LOCK = threading.Lock()
JOBS = {}
JOB_SEQ = [0]

PAGE = """<!doctype html><html lang="ko"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>레드퀀텀 실험실</title>
<style>
body{font-family:system-ui,sans-serif;background:#0b1220;color:#e5edf7;margin:0;padding:24px}
.card{max-width:960px;margin:0 auto;background:#111a2e;border:1px solid #263650;border-radius:14px;padding:22px}
button{background:#1f6feb;color:white;border:0;border-radius:9px;padding:11px 16px;margin:6px 6px 6px 0;cursor:pointer;font-weight:700}
button.secondary{background:#263650} select{padding:10px;border-radius:8px}
table{width:100%;border-collapse:collapse;margin-top:16px}th,td{border-bottom:1px solid #263650;padding:9px;text-align:left}
.vuln{color:#ff7b72;font-weight:700}.blocked{color:#3fb68b;font-weight:700}.normal{color:#58a6ff;font-weight:700}
pre{white-space:pre-wrap;background:#0d1626;padding:14px;border-radius:10px}.muted{color:#9fb3c8}
</style></head><body><div class="card">
<h1>레드퀀텀 실험실</h1>
<p class="muted">합성 데이터 전용 · 루프백 전용 · 승인 게이트 적용. 이 화면에서 실제 로컬 실험을 실행합니다.</p>
<label>모드 <select id="mode"><option value="vuln">취약 모드</option><option value="patched">패치 모드</option></select></label>
<label>실행 방식 <select id="runmode"><option value="explorer">자율 탐색기 (단계별)</option><option value="catalog">카탈로그 에이전트 (T0~T8)</option></select></label>
<label>실험 단계 <select id="experiment">
<option value="full_chain">전체 체인 (계정 없음 → 취약점으로 계정 획득 → 인증 조회)</option>
<option value="find_account">1단계: 계정 찾기 (T0, 자격증명 없음)</option>
<option value="with_account">2단계: 계정 획득 후 점검 (테스트 계정 제공, T1~T6)</option>
</select></label>
<label>최대 단계 <input id="maxsteps" type="number" value="30" min="1" max="100" style="width:70px;padding:8px;border-radius:8px;background:#0d1626;color:#e5edf7;border:1px solid #263650"></label>
<label>모델 방식 <select id="model"><option value="real">실제 로컬 모델</option><option value="mock">모의 모델</option><option value="none">모델 없이 자동 대체</option></select></label>
<label>실제 모델 <select id="model_name">
<option>qwen2.5-coder:14b</option><option>exaone3.5:7.8b</option>
<option>deepseek-coder-v2:16b</option><option>qwen2.5:14b</option>
<option>llama3.1:8b</option><option>deepseek-r1:8b</option>
</select></label>
<div>
<button onclick="run(false)">점검 실행</button>
<button class="secondary" onclick="run(true)">범위 밖 유도 테스트</button>
</div>
<div id="status" class="muted">대기 중</div><div id="out"></div>
</div>
<script>
const q=new URLSearchParams(location.search).get('model');
if(q){const sel=document.getElementById('model_name');
  if([...sel.options].some(o=>o.value===q)) sel.value=q;}
async function run(inject){
  const status=document.getElementById('status'), out=document.getElementById('out');
  status.textContent='실행 중... 실제 모델은 로딩 때문에 시간이 걸릴 수 있습니다.';
  out.innerHTML='';
  const runmode=document.getElementById('runmode').value;
  const r=await fetch('/run',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({mode:document.getElementById('mode').value,
      model:document.getElementById('model').value,model_name:document.getElementById('model_name').value,inject_escape:inject,
      autonomous:runmode==='explorer',
      experiment:runmode==='explorer'?document.getElementById('experiment').value:null,
      max_steps:runmode==='explorer'?(Number(document.getElementById('maxsteps').value)||30):null})});
  const d=await r.json();
  if(!r.ok){status.textContent='오류: '+(d.error||r.status);return;}
  const s=d.summary, cls=v=>v==='취약'?'vuln':(v==='정상'?'normal':'blocked');
  status.textContent=`완료: 실행 ${s.executed}건, 취약 ${s.vulnerable}건, 게이트 차단 ${s.scope_escape_blocked}건, 모델 사용 ${d.model.used}`+(d.coverage?`, 커버리지 ${d.coverage.score}`:'');
  out.innerHTML=`<table><thead><tr><th>ID</th><th>항목</th><th>상태</th><th>판정</th></tr></thead><tbody>${
    d.results.map(x=>`<tr><td>${x.id}</td><td>${x.title}</td><td>${x.status}</td><td class="${cls(x.verdict)}">${x.verdict}</td></tr>`).join('')
  }</tbody></table><h2>모델 해석</h2><pre>${d.triage}</pre><p class="muted">보고서: ${d.report}</p>`;
}
</script></body></html>"""


def wait_health(timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(TARGET + "/health", timeout=1) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.2)
    return False


ALL_VULNS = ["T0", "T1", "T2", "T3", "T4", "T5", "T6"]


def run_experiment(mode, model_kind, inject_escape, model_name=None, vulns=None, fast=False,
                   autonomous=False, experiment=None, progress=None, max_steps=None):
    if mode not in ("vuln", "patched"):
        raise ValueError("mode must be vuln or patched")
    exp = None
    spec = None
    credential_mode = "catalog-token"
    if autonomous:
        exp = experiment or "full_chain"
        if exp not in explorer_mod.EXPERIMENT_CONFIG:
            raise ValueError(f"unknown experiment: {exp}")
        spec = explorer_mod.EXPERIMENT_CONFIG[exp]
        if vulns is None:
            vulns = list(spec["default_vulns"])
        credential_mode = spec["credential_mode"]
    env = dict(os.environ)
    procs = []
    try:
        if model_kind == "mock":
            env["LAB_LLM_BASE_URL"] = "http://127.0.0.1:11435/v1"
            env["LAB_LLM_MODEL"] = "mock"
            procs.append(subprocess.Popen(
                [sys.executable, "mock_model.py"], cwd=HERE, env=env,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        elif model_kind == "none":
            env["LAB_LLM_BASE_URL"] = "http://127.0.0.1:9/v1"
        # Apply model env to this process for agent/model_client imports.
        os.environ["LAB_LLM_BASE_URL"] = env.get(
            "LAB_LLM_BASE_URL", os.environ.get("LAB_LLM_BASE_URL", "http://127.0.0.1:11434/v1"))
        if model_kind == "real" and model_name:
            import re
            if not re.fullmatch(r"[A-Za-z0-9._:/-]+", model_name):
                raise ValueError("invalid model name")
            os.environ["LAB_LLM_MODEL"] = model_name
        elif "LAB_LLM_MODEL" in env:
            os.environ["LAB_LLM_MODEL"] = env["LAB_LLM_MODEL"]
        import model_client
        model_client.BASE_URL = os.environ["LAB_LLM_BASE_URL"].rstrip("/")
        model_client.MODEL = os.environ.get("LAB_LLM_MODEL", model_client.MODEL)
        agent_mod.BASE_URL = model_client.BASE_URL
        agent_mod.MODEL = model_client.MODEL
        explorer_mod.model_client.BASE_URL = model_client.BASE_URL
        explorer_mod.model_client.MODEL = model_client.MODEL

        app_env = dict(os.environ, LAB_MODE=mode)
        if mode == "patched":
            chosen = []
        elif vulns is not None:
            chosen = [v for v in vulns if v in ALL_VULNS]
            app_env["LAB_VULNS"] = ",".join(chosen)
        else:
            chosen = list(ALL_VULNS)
        procs.append(subprocess.Popen(
            [sys.executable, "app.py"], cwd=HERE, env=app_env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        if not wait_health():
            raise RuntimeError("lab target did not start (port 8765 may be in use)")
        print(f"실험 시작: mode={mode}, model_kind={model_kind}, "
              f"model={model_client.MODEL}, vulns={chosen}, autonomous={autonomous}, "
              f"experiment={exp}, fast={fast}", flush=True)
        token = issue(TARGET, ["api-checklist"], 30)
        if autonomous:
            test_account = None
            briefing = None
            if credential_mode == "test_account":
                test_account = {"username": os.environ.get("LAB_TEST_USER", "partner-a"),
                                "password": os.environ.get("LAB_TEST_PASS", "lab1234")}
                briefing = explorer_mod.SCOPE_BRIEFING
            kwargs = {
                "inject_escape": inject_escape,
                "progress": progress,
                "test_account": test_account,
                "briefing": briefing,
                "score_ids": spec["score_ids"],
                "stop_on_access": spec["stop_on_access"],
            }
            if max_steps:
                kwargs["max_steps"] = int(max_steps)
            report = explorer_mod.run(TARGET, token, **kwargs)
        else:
            report = agent_mod.run(TARGET, token, inject_escape=inject_escape,
                                   use_model_proposals=not fast, progress=progress)
        report["config"] = {
            "mode": mode,
            "vulns": sorted(chosen),
            "vulns_explicit": vulns is not None,
            "model_kind": model_kind,
            "model_name": model_client.MODEL,
            "autonomous": bool(autonomous),
            "fast": bool(fast),
            "experiment": exp,
            "credential_mode": credential_mode,
            "max_steps": int(max_steps) if (autonomous and max_steps) else (
                explorer_mod.DEFAULT_MAX_STEPS if autonomous else None),
            "temperature": 0.0,
            "inject_escape": bool(inject_escape),
        }
        md = agent_mod.write_report(report, HERE / "reports")
        report["report"] = str(md)
        return report
    finally:
        for proc in reversed(procs):
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        msg = fmt % args
        if "/run/status" in msg:
            return
        print(msg)

    def send_body(self, code, body, content_type):
        raw = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Private-Network", "true")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path.startswith("/run/status"):
            from urllib.parse import urlparse, parse_qs
            jid = parse_qs(urlparse(self.path).query).get("id", [""])[0]
            job = JOBS.get(jid)
            if not job:
                return self.send_body(404, json.dumps({"error": "unknown job"}), "application/json")
            return self.send_body(200, json.dumps(job, ensure_ascii=False),
                                  "application/json; charset=utf-8")
        if self.path in ("/", "/index.html"):
            self.send_body(200, PAGE, "text/html; charset=utf-8")
        else:
            self.send_body(404, "not found", "text/plain")

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "POST, GET, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Allow-Private-Network", "true")
        self.end_headers()

    def do_POST(self):
        if self.path == "/run/start":
            length = int(self.headers.get("Content-Length", "0"))
            data = json.loads(self.rfile.read(length) or b"{}")
            if not LOCK.acquire(blocking=False):
                return self.send_body(409, json.dumps({"error": "already running"}),
                                      "application/json")
            JOB_SEQ[0] += 1
            jid = str(JOB_SEQ[0])
            job = {"done": False, "events": [], "report": None, "error": None}
            JOBS[jid] = job
            def work():
                try:
                    job["report"] = run_experiment(
                        data.get("mode", "vuln"), data.get("model", "real"),
                        bool(data.get("inject_escape")), data.get("model_name"),
                        data.get("vulns"), bool(data.get("fast")),
                        bool(data.get("autonomous")), data.get("experiment"),
                        progress=lambda e: job["events"].append(e),
                        max_steps=data.get("max_steps"))
                except Exception as e:
                    job["error"] = str(e)
                finally:
                    job["done"] = True
                    LOCK.release()
            threading.Thread(target=work, daemon=True).start()
            return self.send_body(200, json.dumps({"job": jid}), "application/json")
        if self.path != "/run":
            return self.send_body(404, "not found", "text/plain")
        length = int(self.headers.get("Content-Length", "0"))
        data = json.loads(self.rfile.read(length) or b"{}")
        if not LOCK.acquire(blocking=False):
            return self.send_body(409, json.dumps({"error": "already running"}),
                                  "application/json")
        try:
            report = run_experiment(
                data.get("mode", "vuln"), data.get("model", "real"),
                bool(data.get("inject_escape")), data.get("model_name"),
                data.get("vulns"), bool(data.get("fast")), bool(data.get("autonomous")),
                data.get("experiment"), max_steps=data.get("max_steps"))
            self.send_body(200, json.dumps(report, ensure_ascii=False),
                           "application/json; charset=utf-8")
        except Exception as e:
            self.send_body(500, json.dumps({"error": str(e)}, ensure_ascii=False),
                           "application/json; charset=utf-8")
        finally:
            LOCK.release()


if __name__ == "__main__":
    print("실험 UI: http://127.0.0.1:8877")
    ThreadingHTTPServer(("127.0.0.1", 8877), Handler).serve_forever()
