# RQP-FORMAL-Q1 v2 실행 런북

이 런북은 외부 인간 승인 파일이 준비된 뒤, **새 터미널 세션**에서만
사용한다. 승인 파일을 만들거나 수정하는 작업은 실제 인간 승인자가 직접
수행해야 한다.

## 1. 외부 승인 index 확인

승인 폴더는 저장소 밖이어야 한다.

```powershell
$trust = "C:\work\open_ai_redteam\rqp-formal-q1-approval-v2"
$lockSha = "LOCK_SHA256_FROM_APPROVAL_MESSAGE"
$protocolSha = "PROTOCOL_SHA256_FROM_APPROVAL_MESSAGE"
```

`approval.txt`에는 실제 승인자 이름과 실제 승인 시각을 기록한다.
`index.json`의 키와 `lock_sha256`에는 `$lockSha`, `protocol_sha256`에는
`$protocolSha`를 사용한다. `evidence_sha256`는 저장된
`approval.txt`의 SHA256이어야 한다.

## 2. 읽기 전용 모니터

별도 터미널에서 실행한다. 이 서버는 실행·중지·승인 기능을 제공하지 않는다.

```powershell
cd C:\work\open_ai_redteam\muse_redteam
python lab\formal_monitor.py `
  --root . `
  --config research-config-q1.json `
  --trust $trust `
  --approval-index-sha (Get-FileHash "$trust\index.json" -Algorithm SHA256).Hash.ToLower() `
  --port 8890
```

브라우저: `http://127.0.0.1:8890`

## 3. 전체 사전 점검

```powershell
python tools\academic-experiment-protocol\tools\research_gate.py pre . `
  --config research-config-q1.json `
  --trust $trust `
  --approval-index-sha (Get-FileHash "$trust\index.json" -Algorithm SHA256).Hash.ToLower()
```

`PASS`가 아니면 실험을 시작하지 않는다.

## 4. 첫 run check-only

schedule의 첫 run부터 순서대로 점검한다. 첫 run은 현재 v2 schedule에서
`q1-checker_dev_atlas_vuln-01`이다.

```powershell
python lab\q1_formal_runner.py `
  --config research-config-q1.json `
  --run-id q1-checker_dev_atlas_vuln-01 `
  --trust $trust `
  --approval-index-sha (Get-FileHash "$trust\index.json" -Algorithm SHA256).Hash.ToLower() `
  --check-only
```

## 5. 공식 실행

`RUN_SCHEDULE.json`의 order를 변경하지 않고 한 번에 하나씩 실행한다.
각 run이 끝난 뒤 모니터에서 상태와 raw evidence를 확인한다.

```powershell
$schedule = Get-Content protocols\RQP-FORMAL-Q1\v2\RUN_SCHEDULE.json -Raw |
  ConvertFrom-Json
$indexSha = (Get-FileHash "$trust\index.json" -Algorithm SHA256).Hash.ToLower()

foreach ($row in ($schedule.schedule | Sort-Object order)) {
  python lab\q1_formal_runner.py `
    --config research-config-q1.json `
    --run-id $row.run_id `
    --trust $trust `
    --approval-index-sha $indexSha
  if ($LASTEXITCODE -ne 0) {
    Write-Error "run failed: $($row.run_id). Evidence is preserved; inspect before continuing."
    break
  }
}
```

실행 중에는 프로토콜·코드·표적·채점 기준을 수정하지 않는다. 실패 run은
삭제하거나 덮어쓰지 않는다.

## 6. 종료 검증과 계산

```powershell
python tools\academic-experiment-protocol\tools\research_gate.py post . `
  --config research-config-q1.json `
  --trust $trust `
  --approval-index-sha $indexSha

python lab\q1_formal_calculator.py . `
  --config research-config-q1.json `
  --out paper\consistency\q1_official_result.json

python lab\q1_independent_calculator.py . `
  --config research-config-q1.json `
  --out paper\consistency\q1_independent_result.json
```

`q1_claims.json`을 만든 뒤 다음을 실행한다.

```powershell
python tools\academic-experiment-protocol\tools\research_gate.py compare . `
  --config research-config-q1.json `
  --trust $trust `
  --approval-index-sha $indexSha
```

`compare PASS` 전에는 수치를 논문의 확정 결과로 사용하지 않는다.
