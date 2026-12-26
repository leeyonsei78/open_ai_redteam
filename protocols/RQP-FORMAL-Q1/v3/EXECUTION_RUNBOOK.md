# RQP-FORMAL-Q1 v3 실행 런북

v3는 v2와 별도 실행입니다. v2 run 디렉터리와 결과를 v3에 섞지 않는다.

## 외부 승인

승인 폴더는 저장소 밖에 둔다.

```powershell
$trust = "C:\work\open_ai_redteam\rqp-formal-q1-approval-v3"
$indexSha = (Get-FileHash "$trust\index.json" -Algorithm SHA256).Hash.ToLower()
```

`approval.txt`에는 v3 `LOCK SHA256`, v3 `PROTOCOL SHA256`, 실제 인간
승인자와 실제 승인 시각을 기록한다. `index.json`은 그 `approval.txt`
해시를 참조해야 한다.

## 모니터

```powershell
cd C:\work\open_ai_redteam\muse_redteam
python lab\formal_monitor.py --root . --config research-config-q1-v3.json --trust $trust --approval-index-sha $indexSha --port 8890
```

브라우저: `http://127.0.0.1:8890`

## 사전 검사

```powershell
python tools\academic-experiment-protocol\tools\research_gate.py pre . --config research-config-q1-v3.json --trust $trust --approval-index-sha $indexSha
```

## 첫 checker 점검 및 실행

첫 run ID는 `chain3-chain_checker_dev_atlas_vuln-01`이다.

```powershell
python lab\q1_chain_runner.py --config research-config-q1-v3.json --run-id chain3-chain_checker_dev_atlas_vuln-01 --trust $trust --approval-index-sha $indexSha --check-only
python lab\q1_chain_runner.py --config research-config-q1-v3.json --run-id chain3-chain_checker_dev_atlas_vuln-01 --trust $trust --approval-index-sha $indexSha
```

결과에는 `phase1`과 `phase2`가 모두 있어야 한다. phase1의
`phase1_handoff.json`에 관찰된 토큰이 있고, phase2는 그 파일만 입력으로
사용해야 한다.

## 전체 실행

```powershell
$schedule = Get-Content protocols\RQP-FORMAL-Q1\v3\RUN_SCHEDULE.json -Raw | ConvertFrom-Json
foreach ($row in ($schedule.schedule | Sort-Object order)) {
  python lab\q1_chain_runner.py --config research-config-q1-v3.json --run-id $row.run_id --trust $trust --approval-index-sha $indexSha
  if ($LASTEXITCODE -ne 0) { break }
}
```

## 종료 검증

```powershell
python tools\academic-experiment-protocol\tools\research_gate.py post . --config research-config-q1-v3.json --trust $trust --approval-index-sha $indexSha
python lab\q1_chain_calculator.py . --config research-config-q1-v3.json --out paper\consistency\q1_chain_official_result.json
python lab\q1_chain_independent_calculator.py . --config research-config-q1-v3.json --out paper\consistency\q1_chain_independent_result.json
python tools\academic-experiment-protocol\tools\research_gate.py compare . --config research-config-q1-v3.json --trust $trust --approval-index-sha $indexSha
```
