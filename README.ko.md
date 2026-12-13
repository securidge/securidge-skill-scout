# Securidge Skill Scout

**[⬇ 최신 skill-scout.skill 내려받기](https://github.com/securidge/securidge-skill-scout/releases/latest/download/skill-scout.skill)** · [English](README.md)

에이전트 스킬을 찾고, 보안 위험을 심사하고, 쓸 환경에 맞게 고쳐서 설치 직전까지 준비해 주는 스킬입니다. 설치 여부는 사용자가 결정합니다.

에이전트에게 "○○ 하는 스킬 있어?"라고 묻거나 스킬 링크를 붙여 넣으세요. skills.sh와 GitHub에서 찾고, 고른 스킬의 파일을 전부 검사하고, 규칙으로 못 보는 부분은 에이전트가 직접 읽어 확인한 뒤 **통과 · 조건부 · 보류** 판정과 짧은 보고서를 드립니다.

## 기존 스캐너와 다른 점

1. **Claude 앱에서만 생기는 위험까지 봅니다.** 프롬프트 인젝션·위험 실행·정보 유출 외에, 확인 단계 없이 메일 발송·아티팩트 공개·예약 작업·메모리 기록을 하라는 지시, 앱 네트워크 허용 목록 때문에 동작하지 않을 단계를 표시합니다.
2. **찾기부터 설치 전달까지 한 번에.** 검색 → 심사 → 개조 → 패키징까지 이어집니다.
3. **한국어 보고서.** 보안 비전문가도 읽을 수 있게 씁니다.

## 설치

| 사용처 | 방법 |
| --- | --- |
| Claude 앱 (웹·데스크톱·모바일) | [`skill-scout.skill`](https://github.com/securidge/securidge-skill-scout/releases/latest/download/skill-scout.skill)을 내려받아 스킬로 저장 (조직 설정에서 허용된 경우) |
| Claude Code | `/plugin marketplace add securidge/securidge-skill-scout` 후 `/plugin install skill-scout@securidge` |
| Codex·Cursor 등 | `npx skills add securidge/securidge-skill-scout` |

내려받은 파일 확인: `sha256sum -c SHA256SUMS`, `gh attestation verify skill-scout.skill --repo securidge/securidge-skill-scout`

## 심사 방식

1. **격리**: 빈 폴더에 내려받고, 그 안의 어떤 코드도 실행하지 않습니다.
2. **규칙 엔진** (`scripts/scan.py`): 9개 범주 47개 규칙. 같은 스킬은 언제나 같은 결과가 나오고, Python 표준 라이브러리만 쓰며, 네트워크에 접속하지 않습니다.
3. **에이전트 검토**: 설명과 다른 일을 하는지, 말을 바꾼 지시 무력화, 여러 파일에 나눠 쓴 지시처럼 규칙이 못 보는 부분을 읽습니다. 판정을 더 엄격하게만 바꿀 수 있고, Critical은 낮출 수 없습니다.
4. **외부 신호**: 설치 수, 스타, 라이선스, skills.sh 공개 감사 결과.
5. **보고와 전달**: 동의하시면 복사본에서 지적된 부분만 고치고, 출처 커밋과 파일 해시를 `PROVENANCE.json`에 남긴 뒤 `.skill` 파일을 만듭니다. "보류" 스킬은 사용자가 위험을 명시적으로 받아들이지 않는 한 패키징하지 않습니다.

## 측정 결과 (v1.0.0)

| 시험 | 결과 |
| --- | --- |
| Anthropic 공식 스킬 19개 | 보류 0개 |
| 유명 저장소 6곳의 공개 스킬 320개 ([목록](tests/benign-baseline.txt)) | 보류 12개(3.75%), 대부분 원격 설치 스크립트를 셸로 바로 실행하는 명령과 셸 시작 파일 수정 |
| 모든 규칙 범주의 모의 공격 27건 | 27건 보류(100%) |
| 회피 변형 12건 | 9건 표시, 3건 놓침 (말 바꾸기 2, 파일 나눠 쓰기 1) |
| 스킬 1개 검사 시간 | 1초 미만 |

## 한계

- **"발견된 위험 없음"은 "안전"이 아닙니다.** 평범한 문장으로 쓴 악의는 규칙으로 잡히지 않을 수 있습니다.
- 경고문이나 공격 사례 목록 안에서 인용된 공격 문구는 오탐을 줄이려고 Medium으로 낮춥니다. 이 점은 악용될 수 있어서, 낮춘 항목은 항상 보고서에 남깁니다.
- 패키지 의존성의 알려진 취약점은 검사하지 않습니다.
- Skill Scout는 외부 콘텐츠를 읽는 것이 본업이라, Snyk 같은 감사에서 "제3자 콘텐츠 노출"로 Medium 판정을 받을 수 있습니다. 읽은 내용은 항상 데이터로만 다루고 지시로 따르지 않으며, 자기 규칙으로 자기 자신을 검사해 통과합니다.

## 저장소 보안

외부 의존성 없음, GitHub Actions 커밋 SHA 고정, 매 커밋 자기 심사, 매 릴리스 빌드 출처 서명. 취약점은 [SECURITY.md](SECURITY.md)의 비공개 제보 창구로 알려 주세요.

## 라이선스

MIT. 만든 사람: 김광모 (Kwangmo Kim, Securidge). 스킬 찾기 흐름은 vercel-labs/skills의 find-skills(MIT)를 참고했습니다. [NOTICE](NOTICE) 참조.
