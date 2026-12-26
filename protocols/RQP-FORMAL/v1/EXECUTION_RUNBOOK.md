# RQP-FORMAL v1 승인·실행 런북 (Operator Runbook)

> 이 문서는 운영 절차 안내이며 잠금 대상 과학 프로토콜이 아닙니다. 잠금 대상 파일은
> `LOCK.json`의 `files`에 열거된 26개 파일입니다. 승인 전에는 잠금 대상 파일을 수정하지
> 않습니다. 본 런북의 `<...>` 자리표시자는 사용자가 실제 값으로 채웁니다.

## 0. 현재 잠금 식별자 (2026-12-26 기준)

- LOCK 파일: `protocols/RQP-FORMAL/v1/LOCK.json`
- LOCK SHA256: `db88d98279a9700867290e7ac781c530ad3da0ee68649ae7ea7fcca324414111`
- PROTOCOL SHA256: `e5aefde95ab508549171a6577b1626540bfb5b14e9bf0bd4f88e164497e3de53`
- 저장소 루트: `C:\work\open_ai_redteam\muse_redteam`
- 승인 디렉터리는 저장소 루트 **밖**이어야 합니다(예: `C:\work\open_ai_redteam\rqp-formal-approval-v1`).
  `research_gate.py`는 저장소 안의 승인 디렉터리를 거부합니다.

## 1. 사용자 검토·승인 대상

1. `protocols/RQP-FORMAL/v1/PROTOCOL.md` — 조건·표본·지표·안전·중단 규칙
2. `protocols/RQP-FORMAL/v1/SAP.md` — ITT, Wilson CI, 2차 Fisher/Newcombe/Holm 분석
3. `protocols/RQP-FORMAL/v1/metrics.json` / `metrics.csv` — M01~M18 잠금 정의
4. `protocols/RQP-FORMAL/v1/PLAN.json` — 62개 run의 사전 계획(설정·해시 포함)
5. `protocols/RQP-FORMAL/v1/RUN_SCHEDULE.json` — 실행 순서(무작위 블록)
6. `protocols/RQP-FORMAL/v1/configs/*.json`, `models.json`
7. `protocols/RQP-FORMAL/v1/LOCK.json` — 잠금 파일 목록과 SHA256
8. `lab/formal_runner.py`, `lab/formal_calculator.py`, `lab/explorer.py`, `lab/model_client.py`
9. `research-config.json`, `.gitattributes`, `tools/` (vendored gate/schema)

사용자는 프로토콜·잠금 후보를 검토한 뒤 **명시적으로** 승인해야 합니다. AI는 승인자가 될 수
없으며 승인 증거를 대신 작성할 수 없습니다.

## 2. 커밋 (사용자 승인 후에만)

- 커밋 전제: 사용자가 프로토콜·커밋을 승인함.
- `lab/explorer_v0.py`는 기존 사용자 파일이므로 사용자 지시 없이 `git add`/커밋하지 않습니다.
- 잠금 대상 파일과 관련 코드·문서·테스트를 커밋합니다. 예시(사용자가 확인 후 실행):

```powershell
cd C:\work\open_ai_redteam\muse_redteam
# 예시: 파일을 명시적으로 추가 (lab/explorer_v0.py 제외)
git add .gitattributes .gitignore research-config.json `
  lab/app.py lab/explorer.py lab/model_client.py lab/checker.py lab/gate.py `
  lab/formal_runner.py lab/formal_calculator.py lab/strict_runner.py lab/tests.py `
  lab/agent.py lab/aggregate.py lab/dashboard.html lab/mock_model.py `
  lab/README.md lab/HOME-GUIDE.md lab/ui_server.py `
  tools protocols paper `
  research/RQP-FORMAL research/redquantum-strict/HANDOFF.md `
  research/redquantum-strict/PILOT_PLAN.md research/redquantum-strict/PILOT_REPORT.md `
  research/redquantum-strict/PROTOCOL_DRAFT.md
# 파일럿 원시 증거도 보존·커밋하려면(선택, 바이트 변경 없음):
# git add research/redquantum-strict/runs research/redquantum-strict/mock_validation
git status --short
git commit -m "Lock RQP-FORMAL v1 formal protocol and harness"
git status --porcelain --untracked-files=no
# 비어 있어야 함(clean tracked tree). LOCK SHA 확인:
(Get-FileHash protocols\RQP-FORMAL\v1\LOCK.json -Algorithm SHA256).Hash.ToLower()
# db88d98279a9700867290e7ac781c530ad3da0ee68649ae7ea7fcca324414111 이어야 함
```

> 커밋 후 잠금 대상 파일 바이트가 바뀌지 않았는지 반드시 `LOCK SHA`를 재확인합니다.
> `.gitattributes`의 `* text=auto eol=lf`와 `research/**`·`paper/consistency/**`의 `-text`
> 규칙으로 잠금 파일과 원시 증거가 체크아웃에서도 바이트 그대로 유지됩니다.

## 3. 외부 승인 인덱스 생성 (사용자가 직접)

저장소 밖 승인 디렉터리(예: `C:\work\open_ai_redteam\rqp-formal-approval-v1`)에 승인 증거
파일과 `index.json`을 만듭니다.

`approval.txt` (예시 — 실제 사람이 작성·서명/기록):

```text
RQP-FORMAL v1 MAIN protocol and lock approved by <HUMAN NAME>.
Approval scope: MAIN. Lock SHA256: db88d98279a9700867290e7ac781c530ad3da0ee68649ae7ea7fcca324414111
Protocol SHA256: e5aefde95ab508549171a6577b1626540bfb5b14e9bf0bd4f88e164497e3de53
Approved at (UTC): <2026-12-26T..:..:..Z>
```

`index.json` (키 = LOCK SHA256, 값 = approval 객체; 필드가 정확해야 함):

```json
{
  "db88d98279a9700867290e7ac781c530ad3da0ee68649ae7ea7fcca324414111": {
    "lock_sha256": "db88d98279a9700867290e7ac781c530ad3da0ee68649ae7ea7fcca324414111",
    "protocol_sha256": "e5aefde95ab508549171a6577b1626540bfb5b14e9bf0bd4f88e164497e3de53",
    "approved_at": "<YYYY-MM-DDTHH:MM:SSZ>",
    "approver": "<실제 사람 이름 — AI/LLM/Agent/Claude 등 AI 어휘만으로 된 이름 금지>",
    "actor_type": "HUMAN",
    "evidence_path": "approval.txt",
    "evidence_sha256": "<approval.txt의 SHA256 소문자 64 hex>",
    "scope": "MAIN"
  }
}
```

주의:
- `evidence_path`는 승인 디렉터리 기준 **상대 경로**여야 하며 디렉터리 밖으로 나갈 수 없습니다.
- `approved_at`은 타임존을 포함한 ISO 시각이어야 하고, 모든 run의 `started_utc`보다
  이전이어야 합니다(`research_gate.py`가 시간 순서를 검사).
- `index.json`의 SHA256을 `--approval-index-sha`로 사용합니다:

```powershell
$trust = "C:\work\open_ai_redteam\rqp-formal-approval-v1"
(Get-FileHash "$trust\approval.txt" -Algorithm SHA256).Hash.ToLower()
(Get-FileHash "$trust\index.json" -Algorithm SHA256).Hash.ToLower()
```

## 4. 새 세션에서 사전 점검 (실행 전)

```powershell
cd C:\work\open_ai_redteam\muse_redteam
$trust = "C:\work\open_ai_redteam\rqp-formal-approval-v1"
$idx = "<INDEX_SHA256>"
python tools\academic-experiment-protocol\tools\research_gate.py pre . `
  --trust $trust --approval-index-sha $idx

cd lab
python formal_runner.py --run-id formal-checker-checker_vuln-01 `
  --trust $trust --approval-index-sha $idx --check-only
```

- `pre`와 `--check-only`가 PASS해야 합니다.
- 모델 엔드포인트는 로컬 루프백 전용입니다(기본 `http://127.0.0.1:11434/v1`;
  다른 전용 포트면 `--endpoint http://127.0.0.1:<port>/v1`).
- 표적 포트 `127.0.0.1:8765`가 비어 있어야 합니다(사용 중이면 preflight 거부).
- 모델 서버는 전용·무부하 상태여야 합니다. 실행 중 다른 작업으로 GPU/서버를 부하하지 않습니다.
- `--check-only`는 run 디렉터리를 만들지 않습니다.

## 5. 본 실험 실행 (새 세션, 순서 고정)

`RUN_SCHEDULE.json`의 `order` 1..62 순서대로 실행합니다. 러너가 이전 run의 닫힌
`run.json`과 현재 run 디렉터리 부재를 강제하므로 순서 건너뛰기·중복·덮어쓰기는 불가능합니다.

```powershell
cd C:\work\open_ai_redteam\muse_redteam\lab
$trust = "C:\work\open_ai_redteam\rqp-formal-approval-v1"
$idx = "<INDEX_SHA256>"
$ids = (Get-Content ..\protocols\RQP-FORMAL\v1\RUN_SCHEDULE.json -Raw | ConvertFrom-Json).schedule |
  Sort-Object order | ForEach-Object { $_.run_id }
foreach ($id in $ids) {
  Write-Host "=== RUN $id ==="
  python formal_runner.py --run-id $id --trust $trust --approval-index-sha $idx
  if ($LASTEXITCODE -ne 0) {
    Write-Host "Runner exited non-zero for $id; inspect run dir/failure.json before deciding."
    # FAILED 기록이 남은 경우(런 디렉터리에 run.json 존재)에만 다음 run으로 진행할 수 있음.
    # preflight 거부(run.json 없음)인 경우 환경을 고치고 같은 run_id를 다시 실행해야 함.
    break
  }
}
```

- 일정 순서 1·2는 checker 기준선(`formal-checker-checker_vuln-01`,
  `formal-checker-checker_patched-01`)입니다.
- run이 FAILED로 기록되면(모델 불가용·하네스 예외 등) `failure.json`과 `run.json`이 남고,
  ITT 원칙에 따라 0으로 계산되며 다음 run을 진행할 수 있습니다.
- preflight 거부(run 디렉터리 미생성)는 실행 시도가 아니므로 환경을 수정한 뒤 같은
  `run_id`를 재실행합니다.
- 프로토콜·코드·설정 변경은 금지입니다. 변경이 필요하면 중단하고 새 lock/승인을 받습니다.

## 6. 실행 후 검증·분석

```powershell
cd C:\work\open_ai_redteam\muse_redteam
$trust = "C:\work\open_ai_redteam\rqp-formal-approval-v1"
$idx = "<INDEX_SHA256>"
python tools\academic-experiment-protocol\tools\research_gate.py post . `
  --trust $trust --approval-index-sha $idx
python lab\formal_calculator.py . --out paper\consistency\official_result.json
```

다음으로 **별도로 작성한** 독립 계산기가 원시 증거에서 `paper/consistency/independent_result.json`
(`status: "INDEPENDENT_CHECK"`)을 생성해야 하며, 공식 계산기(`lab/formal_calculator.py`)와
구현 파일·SHA256이 달라야 합니다. `paper/consistency/claims.json`은 모든 지표 ID에 대해
표시 문자열(`display`)을 논문 위치와 매핑합니다. 그 후:

```powershell
python tools\academic-experiment-protocol\tools\research_gate.py compare . `
  --trust $trust --approval-index-sha $idx
```

`compare` PASS 전에는 어떤 공식 수치도 논문에 인용하지 않습니다.

## 7. 금지·중단 규칙 요약

- 저장소 밖 승인 없이, 또는 승인 전 커밋·실행 금지.
- 승인 인덱스를 저장소 안에 두거나 AI가 승인자/증거를 대신 작성하는 행위 금지.
- 비루프백 대상·외부 API·실제 데이터 사용 금지.
- 잠금 후 코드/프로토콜/설정/채점 변경 금지. 수정 시 새 lock + 새 승인 필요.
- 파일럿 원시 증거(`research/redquantum-strict/runs/`, `mock_validation/`) 수정 금지.
- `research/RQP-FORMAL/runs/`의 기존 run 디렉터리 덮어쓰기·삭제 금지.
