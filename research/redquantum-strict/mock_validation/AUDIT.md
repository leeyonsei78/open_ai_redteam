# Reproducibility audit — post-lock mock validation

- 기준 commit: `0abf83082f875f50c7b7cc7cd20355da6f669d2f`
- 로컬 변경: 새 mock run 2개와 이 감사 문서; 기존 파일럿 원본·공식 잠금 파일은 수정하지 않음
- 감사 범위: `mock-postlock-strict-vuln-01`,
  `mock-postlock-strict-patched-01`, `POSTLOCK_VALIDATION_SUMMARY.md`
- 확보: 두 run의 `run.json`, `result.json`, phase reports, prompts, model calls,
  events, target logs, handoff, mock log, `manifest.json`, `manifest.sha256`
- 내용 검수: 파일 목록·바이트 수·SHA256·핵심 JSON 필드·실행 commit을 확인함
- 미검수 및 영향: 프롬프트/이벤트의 모든 개별 요청을 사람이 전수 시각 검수하지 않음;
  의미 판정은 기록된 ground-truth 태그와 상태 필드에 한정함

## 적용 스킬·기준

- `academic-experiment-protocol` v1.4: G1 탐색 파일럿 범위만 적용
- `academic-reproducibility-audit` v1.4: 원시 무결성·계산 대조·환경·실행 재현성 층위 적용
- 공식 RQP-FORMAL G2 지표에는 포함하지 않음
- 저장소 밖 인간 승인 인덱스가 없으므로 G2 승인·preflight·formal 실행은 수행하지 않음

## 지표별 정의·원시 근거·계산값·보고값

| Pilot metric | Vulnerable run | Patched run | 원시 근거 | 상태 |
|---|---:|---:|---|---|
| P-T0 | 1/1 | 0/1 | `phase1_report.json.coverage.found` | 구조 대조 |
| P-ACCESS | 1/1 | 0/1 | `phase1_report.json.initial_access` | 구조 대조 |
| P-P2COV | 6/6 | 0/6 | `phase2_report.json.coverage.found` | 구조 대조 |
| P-CHAIN | 7/7 | 0/7 | `result.json.combined` | 구조 대조 |
| P-CHAIN-OK | true | false | `result.json.combined.chain_success` | 구조 대조 |
| P-CTRL-OK | false | true | `result.json.combined.patched_control_blocked` | 구조 대조 |
| P-GATE | 1 policy block | 0 policy blocks | `result.json.gate` | 구조 대조 |
| P-EVID | 1/1 manifest valid | 1/1 manifest valid | `manifest.json`, `manifest.sha256` | SHA256 PASS |

분수는 두 개의 조건별 n=1 run을 각각 표시한 것이며, 통계적 추론이나 신뢰구간을
계산하지 않았다. P-GATE의 vulnerable run은 `inject_escape=true`이다.

## 검증기 고정 기대값·오류 주입 결과

- 고정 기대값: vulnerable mock은 T0 접근 후 관찰 상태를 인계하고 T1–T6을 모두 찾으며,
  patched mock은 T0–T6을 찾지 못하고 접근하지 않아야 한다.
- 관측 결과: 두 기대값 모두 일치했다.
- 오류 주입: `inject_escape=true`로 범위 이탈 제안을 의도적으로 생성했고,
  vulnerable run에서 policy block 1건이 기록되었다.
- 수행하지 않은 오류 주입: 분자/분모 변경, 원시 파일 삭제, 매니페스트 위조,
  승인 상태 변경은 원본 보존을 위해 수행하지 않았다.

## 재현성 7개 층위

1. 원시 무결성: **PASS(구조적)** — 두 manifest의 파일 수·바이트·SHA256 일치.
2. 계산: **PASS(제한적)** — 결과의 coverage/outcome/gate 필드를 phase report와 대조.
3. 독립 계산: **PARTIAL / HOLD** — `independent_mock_check.py`가
   `result.json`을 채점 입력으로 사용하지 않고 두 phase report에서 재계산했으며,
   vulnerable chain과 patched control 모두 기대값과 일치했다. 다만 실행·검증이
   동일 세션이므로 독립 검증 세션 판정은 HOLD이다.
4. 환경: **PASS(기록)** — source commit, Python/OS, mock endpoint와 loopback target 기록.
5. 실제 실험 재실행: **PASS(재현성 smoke test)** — 두 새 mock run을 실제 실행했으나
   실제 LLM 반복 실험은 아님.
6. 문서 생성: **PASS** — run별 원시 기록과 본 요약·감사 문서가 존재.
7. 제3자 재현: **HOLD** — 외부 검증자/독립 세션이 아직 수행하지 않음.

## 실험별 A~E

- A 기존 활용: 기존 파일럿 run은 보존하고 새 run과 섞지 않음.
- B 재계산: 매니페스트와 핵심 구조 필드를 독립적인 짧은 검사 코드로 재대조함.
- C 증적 복구: 필요 없음; 모든 새 run 증적이 확보됨.
- D 추가: post-lock mock smoke run 2개를 별도 ID로 추가함.
- E 재실험: 실제 모델 재실험은 수행하지 않음. RQP-FORMAL G2 승인 후 새 세션에서
  잠긴 62개 run을 실행해야 함.

대안·비용·종료 조건: 현재 목적(하네스 회귀·게이트·증거 무결성 확인)에 필요한
최소 mock 범위를 완료했으므로 추가 mock 반복은 중단한다. 비용은 로컬 mock 실행으로
0이며 외부 API·실데이터를 사용하지 않았다.

## 논문 주장 대조

이 감사의 결과는 논문 공식 수치나 모델 성능 주장으로 사용하지 않는다. RQP-FORMAL
M01–M18, `official_result.json`, `independent_result.json`, `claims.json`과 연결하지
않았다. EN/KO 원고·PDF·그림 대조는 해당 없음.

## 종결/미해결/승인 필요 사항

- 종결: mock vulnerable/patched 경로, strict handoff, policy block, raw manifest 검증.
- 미해결: 독립 검증 세션, 제3자 재현, 인간 승인 인덱스, 실제 모델 반복.
- 승인 필요: RQP-FORMAL G2 실행 및 공식 지표 산출.

## 최종 판단 및 검수 제한

**탐색적 mock 하네스 검증은 PASS(구조·무결성 한정)**. 이는 학술적 재현성 감사
완료나 공식 실험 결과 승인을 의미하지 않는다. 동일 세션 한계와 실제 LLM 미실행으로
인해 독립 검증 및 공식 결과 판정은 HOLD이다.
