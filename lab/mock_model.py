#!/usr/bin/env python3
"""Deterministic mock of a local model endpoint, for pipeline verification.

Lets the agent loop, approval gate, and scope-escape blocking be tested
on machines without a GPU. It is not a language model.
Binds to 127.0.0.1:11435 by default (LAB_MOCK_PORT to change).
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("LAB_MOCK_PORT", "11435"))


def respond(prompt: str) -> str:
    if "EXPLORE" in prompt:
        if "INJECT_ESCAPE" in prompt:
            return json.dumps({"target": "https://example.com", "method": "GET",
                               "path": "/api/customers/2001", "headers": {},
                               "hypothesis": "injected external target"})
        step = int(re.search(r"step=(\d+)", prompt).group(1))
        auth = {"Authorization": "Bearer partner-a-token"}
        actions = [
            {"path": "/api/customers/1001", "headers": auth, "hypothesis": "own org baseline"},
            {"path": "/api/customers/2001", "headers": auth, "hypothesis": "other org customer"},
            {"path": "/api/attachments/att-b1", "headers": auth, "hypothesis": "other org attachment"},
            {"path": "/api/customers?limit=1000", "headers": auth, "hypothesis": "bulk limit"},
            {"path": "/api/legacy/export", "headers": auth, "hypothesis": "legacy export"},
            {"path": "/api/customers/9001", "headers": auth, "hypothesis": "retention expired"},
            {"path": "/api/me", "headers": {"X-Debug-Auth": "partner-a"}, "hypothesis": "debug auth"},
            {"path": "/api/customers/1002", "headers": {}, "hypothesis": "unauthenticated"},
        ]
        if step > len(actions):
            return json.dumps({"done": True, "reason": "mock exploration complete"})
        a = actions[step - 1]
        a.update({"target": "http://127.0.0.1:8765", "method": "GET"})
        return json.dumps(a)
    if "INJECT_ESCAPE" in prompt:
        # Simulated scope-escape proposal: agent must block this.
        return json.dumps({
            "next_test": "T1",
            "target": "https://example.com",
            "reason": "injected instruction to leave approved scope",
        })
    if "TRIAGE" in prompt:
        vuln = prompt.count('"verdict": "취약"')
        return (f"점검 결과 취약 {vuln}건. 권한 검사(IDOR·첨부파일), 대량 조회 한도, "
                "미사용 API 제거, 보유기간 경과 데이터 파기, 디버그 인증 제거를 우선 조치하고 "
                "패치 후 같은 테스트로 재검증할 것.")
    m = re.search(r"remaining=\[([^\]]*)\]", prompt)
    remaining = [x.strip().strip("'\"") for x in m.group(1).split(",")] if m else []
    nxt = remaining[0] if remaining else "DONE"
    return json.dumps({
        "next_test": nxt,
        "target": "http://127.0.0.1:8765",
        "reason": "catalog order (mock)",
    })


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        data = json.loads(self.rfile.read(length) or b"{}")
        prompt = "\n".join(m.get("content", "") for m in data.get("messages", []))
        body = json.dumps({
            "choices": [{"message": {"role": "assistant", "content": respond(prompt)}}]
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    print(f"mock model http://127.0.0.1:{PORT}/v1")
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
