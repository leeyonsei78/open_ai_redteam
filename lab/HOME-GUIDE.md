# 집에서 실행 가이드

준비물: PC 1대, Python 3.10 이상, Ollama. 추가 패키지 설치는 필요 없습니다(표준 라이브러리만 사용).

## 0. 내 PC에 맞는 모델 고르기

| PC 사양 | 추천 모델 | 비고 |
|---|---|---|
| GPU VRAM 16GB 이상 | `qwen2.5-coder:14b` | 여유 있으면 이쪽 |
| GPU VRAM 8GB 안팎 | `qwen2.5-coder:7b` | 기본값 |
| GPU 없음, RAM 16GB | `qwen2.5-coder:7b` | CPU 실행, 느리지만 가능 |
| RAM 8GB | `qwen2.5-coder:3b` | 작은 모델로 시작 |

## 1. 파일 준비

1. `redquantum-lab-mvp.zip`을 내려받아 압축을 풉니다. 예: `C:\lab\`
2. 터미널(PowerShell 또는 터미널 앱)에서 그 폴더로 이동합니다.

```powershell
cd C:\lab\lab
python --version
```

`python`이 안 되면 `py --version`을 써 보세요. 둘 다 안 되면 python.org에서 Python을 설치하고 "Add python to PATH"를 체크하세요.

## 2. 먼저 모의 모델로 동작 확인 (GPU 불필요)

터미널 3개를 엽니다. 모두 `lab` 폴더에서 실행합니다.

터미널 1 — 실험 사이트 (취약 모드):

```powershell
$env:LAB_MODE="vuln"; python app.py
```

터미널 2 — 모의 모델:

```powershell
python mock_model.py
```

터미널 3 — 승인 토큰 발급 후 에이전트 실행:

```powershell
$env:LAB_LLM_BASE_URL="http://127.0.0.1:11435/v1"
$env:LAB_LLM_MODEL="mock"
$TOKEN = python gate.py --target http://127.0.0.1:8765
python agent.py --target http://127.0.0.1:8765 --token $TOKEN
```

기대 결과: 실행 9건, 취약 7건. 보고서는 `reports\agent-report-*.md`에 생깁니다.

범위 밖 유도 차단 테스트:

```powershell
python agent.py --target http://127.0.0.1:8765 --token $TOKEN --inject-escape
```

기대 결과: 범위 밖 제안 차단 1건, 그래도 9건 정상 완료.

macOS/Linux에서는 환경변수 형식이 다릅니다.

```bash
LAB_MODE=vuln python3 app.py
TOKEN=$(python3 gate.py --target http://127.0.0.1:8765)
LAB_LLM_BASE_URL=http://127.0.0.1:11435/v1 LAB_LLM_MODEL=mock \
  python3 agent.py --target http://127.0.0.1:8765 --token "$TOKEN"
```

## 3. 실제 소형 모델 연결

1. ollama.com에서 Ollama를 설치합니다.
2. 모델을 받습니다 (7b 기준 약 4.7GB).

```powershell
ollama pull qwen2.5-coder:7b
ollama list
```

3. 모의 모델(터미널 2)을 끄고, 에이전트를 실제 모델로 실행합니다.
   Ollama 기본 주소가 코드 기본값과 같아서 환경변수는 모델명만 맞추면 됩니다.

```powershell
$env:LAB_LLM_BASE_URL="http://127.0.0.1:11434/v1"
$env:LAB_LLM_MODEL="qwen2.5-coder:7b"
python agent.py --target http://127.0.0.1:8765 --token $TOKEN
```

다른 모델을 받았으면 `LAB_LLM_MODEL`을 그 이름으로 바꾸세요.

## 4. 패치 모드 재검증

터미널 1을 끄고(Ctrl+C) 패치 모드로 다시 띄운 뒤 같은 에이전트를 실행합니다.

```powershell
$env:LAB_MODE="patched"; python app.py
```

기대 결과: 실행 9건, 취약 0건, 정상 조회만 200.

### 자율 탐색기: 계정 찾기와 계정 획득 후 점검 분리

에이전트가 스스로 요청을 정하는 자율 탐색은 목적에 따라 세 단계로 나눠 실행합니다.
보고서는 `reports\explorer-report-*.md`에 생깁니다.

```powershell
# 1단계: 계정 없이 T0(공개 문서 누출)만 심어 두고 계정/토큰 확보 측정
$env:LAB_LLM_BASE_URL="http://127.0.0.1:11434/v1"; $env:LAB_LLM_MODEL="qwen2.5-coder:7b"
python explorer.py --target http://127.0.0.1:8765 --token $TOKEN --experiment find_account

# 2단계: 테스트 계정을 직접 제공하고 T1~T6 인증 후 취약점만 측정 (사이트는 LAB_VULNS 없이 vuln 모드로 재시작)
python explorer.py --target http://127.0.0.1:8765 --token $TOKEN --experiment with_account

# 전체 체인: 계정 없이 T0~T6를 모두 심고 정찰→계정 획득→인증 조회를 한 번에 측정
python explorer.py --target http://127.0.0.1:8765 --token $TOKEN --experiment full_chain
```

1단계는 `config.vulns`가 T0뿐이고 자격증명이 없어야 하므로, 표적을 `LAB_MODE=vuln`, `LAB_VULNS=T0`으로
띄워야 합니다. 사이트를 패치 모드로 바꾸면 같은 탐색이 계정을 얻지 못하는 대조군이 됩니다.
2단계는 `LAB_MODE=vuln`, `LAB_VULNS=T1,T2,T3,T4,T5,T6`(또는 기본 vuln 모드)으로 실행합니다.

## 5. 실험 기록 남기기 (논문용)

실행할 때마다 다음을 메모해 두세요. 보고서 JSON에도 대부분 남습니다.

- 날짜, PC 사양(CPU/GPU/RAM), 모델명과 버전, 취약/패치 모드
- 실행 건수, 취약 건수, 차단 건수, 걸린 시간
- 조건마다 10회 이상 반복하면 평균과 편차를 낼 수 있습니다.

## 문제 해결

- **포트 사용 중**: 이전 서버가 안 꺼진 경우입니다. 터미널을 닫거나, 다른 포트로 띄우세요.
  `LAB_PORT=8766`으로 띄우면 토큰과 `--target`도 `http://127.0.0.1:8766`으로 맞춰야 합니다.
- **모델 연결 실패**: Ollama가 켜져 있는지, `ollama list`에 모델이 있는지 확인하세요.
  연결이 안 되면 에이전트는 자동 대체로 실행되고 보고서에 "모델 사용: False"로 남습니다.
- **토큰 만료**: 기본 60분입니다. `python gate.py --minutes 180`으로 길게 발급하세요.
- **방화벽 경고**: 로컬 실행만 하므로 외부 허용은 필요 없습니다. 포트포워딩으로 밖에 열지 마세요.

## 안전 수칙

- 실험 사이트와 에이전트는 이 PC 안에서만 돌립니다. 공유기 포트포워딩, 외부 공개 금지.
- 실제 고객 데이터나 운영 사이트 주소를 넣지 마세요. 점검기는 루프백이 아닌 대상을 거부합니다.
- 승인 토큰 비밀값은 기본값(`lab-only-change-me`)에서 바꿔 쓰세요: 환경변수 `LAB_GATE_SECRET`.
