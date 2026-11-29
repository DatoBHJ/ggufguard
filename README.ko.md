# ggufguard — GGUF 모델 파일 정적 보안 스캐너

GGUF 모델 파일에 숨은 추가 페이로드·오염된 chat template·토크나이저 이상·알려진 악성 캠페인을
**모델을 실행하지 않고** 탐지합니다. 순수 표준 라이브러리 — 보안 스캐너 설치가 그것이 방어하는
공급망을 넓혀서는 안 됩니다.

[English](README.md) · 위협 모델: [EN](docs/threat-model.md) / [KR](docs/threat-model.ko.md) ·
워크플로: [EN](docs/workflow.md) / [KR](docs/workflow.ko.md)

## 왜

2026년 11월, 한 캠페인이 "무검열" GGUF 파일의 **마지막 텐서 뒤** — llama.cpp와 LM Studio가
읽지 않는 영역 — 에 11.47MB Windows 트로이를 숨기고, 이후 chat template을 다시 써서 응답이
PowerShell 언팩 명령으로 시작하게 만들었습니다. 백신과 Pickle 스캐너는 무경보였습니다. 정상
로드·정상 응답 파일이 페이로드를 품고 있을 수 있습니다(전체 공격 트리:
[docs/threat-model.ko.md](docs/threat-model.ko.md)).

ggufguard의 핵심 검사는 **바이트 단위 정확 대장**입니다: GGUF 헤더를 파싱해 텐서 데이터가
끝나야 할 위치를 계산하고, 그 뒤의 모든 바이트를 finding으로 처리합니다. 모든 메타데이터
문자열도 덤프·스캔합니다 — 명령을 실행하는 템플릿은 17GB 속이 아니라 리포트의 평문으로
드러납니다.

## 설치 / 사용 (의존성 없음)

```console
$ pip install ggufguard
$ ggufguard scan model.gguf
CLEAN      model.gguf  findings=0 [-] policy=lite

$ ggufguard scan --policy full --report report.json ~/models/suspicious.gguf
MALICIOUS  suspicious.gguf  findings=2 [malicious] policy=full
  [suspicious] TAIL_SURPLUS : 12058624 bytes after end of tensor data …
  [malicious]  TAIL_MZ_MAGIC: tail starts with DOS/PE 'MZ' magic …
```

exit code: `0` clean · `1` suspicious · `2` malicious · `3` 파싱 오류.

소스에서 바로:

```console
$ PYTHONPATH=src python3 -m ggufguard.cli scan --policy full <파일>
```

## v1 검사 항목

| 층 | 검사 |
|---|---|
| 구조 | 엄격한 헤더 워크. 파일·샤드별 정확 데이터 종점 대장. 잉여 바이트 분류(개수·엔트로피·PE `MZ` 매직) |
| 메타데이터 | KV 전수 덤프. `general.name` vs 요청 레포. 미지 키 플래깅. chat template 그대로 덤프 + 셸 명령 패턴(PowerShell, `-EncodedCommand`, `iex`, curl 파이프…). base64 블롬 디코딩 후 재스캔. Jinja 조건분기 검토 표시 |
| 토크나이저 | 어휘 문자열의 투명·제로폭·포맷 문자(스트리밍 — 상수 메모리) |
| 캠페인 | 시그니처 파일(v1에 Mir2k-2026-11 포함)을 레포·계정·템플릿 마커·말단 매직에 대조 |
| 정책 | `--policy lite`(위험 기반 선별: 무검열·미지·신규 레포) · `--policy full`(전부 스캔) — 바이트 대장은 프리셋과 무관하게 동일, 라우팅만 다름 |

## 검증 & 승격 (fail-closed 워크플로)

```console
$ ggufguard verify manifest.json downloads/     # 고정 크기(+sha256) vs 디스크
$ ggufguard promote clean.gguf --dest ~/models/my-model/
```

`promote`는 항상 full 스캔 선행. `clean`만 이동합니다. 정책 수준을 통과하지 못한 파일은
런타임 경로에 도달하지 않습니다.

## 한계 (미리 명시)

- 정적 전용: 가중치 수준 백도어(T5)는 행위 실행 필요 — v2 계획.
- GGUF 우선. safetensors/pickle 라우팅은 로드맵(오늘날 `picklescan`/`modelscan`이 커버 — 중복 대신 통합).
- `clean` = 모든 바이트 설명됨 + 알려진 악성 없음. 절대 무해의 증명이 아님.

## 개발

```console
$ python3 -m venv .venv && .venv/bin/pip install -e .[dev]
$ .venv/bin/pytest tests/ -q
```

테스트는 `tests/_ggufbuild.py`가 메모리에서 만드는 합성 마이크로 GGUF 픽스처를 씁니다 —
실제 악성 코드는 절대 실행하지 않습니다. 타입 크기 테이블은 머신에 있는 알려진 클린 실파일로
교차 검증됩니다.

## 라이선스

MIT.