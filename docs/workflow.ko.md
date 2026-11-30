# 워크플로 — 신뢰할 수 없는 모델 파일이 런타임에 도달하기 전 차단

상태: v1.0-draft · 2026-11-29
선행 읽기: `docs/threat-model.ko.md`(왜). 이 문서: 운용 흐름(어떻게).

## 1. 단 하나의 규칙

**모델 파일은 격리→스캔→승격 경로를 통해서만 런타임(LM Studio / llama.cpp / oMLX / Ollama)에
도달한다. 다운로드 디렉토리에서 곧바로 로드되는 일은 없다.**

```
다운로드 → quarantine/ → ggufguard scan → [clean] → models/로 승격 → 등록 → 로드
                                       └→ [suspicious|malicious] → 격리 유지 + 리포트
```

## 2. CLI 표면 (v1)

```console
# 파일 또는 디렉토리 전체 스캔 (기본 lite 정책)
$ ggufguard scan ~/.cache/hf-hub/models--Mir2k--Inkling-2-Mini-Uncensored-GGUF/

# 명시적 정책 + 자동화용 JSON 리포트
$ ggufguard scan --policy full --report report.json <경로>

# 이미 받은 파일을 고정 매니페스트 기준 재검증(다운로드 후 변조 검사)
$ ggufguard verify --manifest manifest.json <디렉토리>

# clean 파일을 런타임 모델 경로로 승격
$ ggufguard promote <파일> --dest ~/models/<이름>/

# 최신 캠페인 시그니처 수신(시그니처 저장소 HTTP GET. 모델 다운로드 없음)
$ ggufguard update-sigs
```

exit code: 0 clean · 1 suspicious · 2 malicious · 3 파싱 오류 — CI와 스크립트가 이 값으로 분기.

## 3. 판정 흐름(엔진이 파일별로 하는 일)

1. **헤더 워크** — GGUF 매직/버전/텐서 수/KV 수를 엄격한 경계 검사로 파싱. 범위 밖 읽기는 즉시
   중단(손상 ⇒ 판정 `error`. 추측 금지).
2. **텐서 대장** — `end_of_data = max(data_offset + size)` 계산. 잉여 바이트 = finding(T1.*),
   개수/엔트로피/매직으로 분류.
3. **KV 전수 덤프** — 모든 키·값 추출. 미지 키 플래깅. `general.*`는 레포 정체와 교차 대조(T2.5/6).
4. **템플릿 분석** — `chat_template` 존재 시 리포트에 그대로 덤프. 패턴 스캔(셸/실행/인코딩),
   Jinja 조건분기 감사, 시그니처로 정상본 diff(T2.1–4).
5. **토크나이저 스윕** — 어휘 문자열의 투명 문자 검사(T3.1).
6. **시그니처 대조** — 캠페인 시그니처(레포 패턴, 템플릿 마커, 크기 지문).
7. **판정** — 활성 정책 하에 finding 취합, JSON 리포트 기록, exit code 반환.

## 4. 정책 라우팅(lite가 대화형 기본값)

```
레포 플래그 = {uncensored|abliterated 키워드} ∪ {미지 퍼블리셔} ∪ {레포 나이 <30일}
  → lite:   플래그됨 ⇒ 스캔. 아니면 "미스캔" 경고 후 통과
  → full:   전부, 항상 스캔
```

스캐너의 판단은 프리셋에 따라 달라지지 않는다 — 누구를 판정할지만 달라진다.

## 5. 통합점 (하드 의존이 아니라 문서+선택 스크립트로 제공)

- `hf download` 래퍼: 다운로드 → 격리 → 스캔 → 승격(20줄 래퍼 스크립트).
- 로컬 모델 러너: LM Studio / llama.cpp / oMLX 에 파일을 넘기기 전에
  로드 래퍼에서 `ggufguard scan`을 호출한다.
- CI: 모델 파일을 포함한 레포에서 `ggufguard scan --policy full --report report.json`.

## 6. 시그니처 저장소

- 이 레포의 `signatures/*.json` + Hugging Face Datasets 미러(v1.1 계획).
- 스키마: 캠페인 id, 영향 레포/계정, 템플릿 마커, 크기 지문, 참고 링크.
- `update-sigs`는 해시 고정 방식으로 수신 — 시그니처 갱신은 절대 코드를 실행하지 않는다.

## 7. 이 워크플로가 주장하지 않는 것

- 가중치 내부(T5)는 못 본다 — v2 행위 검증 영역.
- 사용자가 페이로드를 직접 실행하는 것은 막을 수 없다 — 대신 템플릿이 사용자를 유도할 이유를
  제거하고, 모든 미해설 바이트를 드러나게 해 아무것도 안 보이지 않게 한다.
- `clean`의 의미: 모든 바이트 설명됨, 알려진 악성 없음, 정책 충족. 절대 무해의 증명이 아니다 —
  백신의 정직함이 적용된다.