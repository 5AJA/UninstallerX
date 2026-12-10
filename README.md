# UninstallerX v3

UninstallerX는 Windows 프로그램 제거 과제용 로컬 AI 에이전트입니다. 사용자가 제거할 앱을 말하면 설치 기록과 실행 파일로 대상을 찾습니다. 설치형 앱은 정규 제거 프로그램을 실행하고, 포터블 앱은 선택된 실행 파일을 제거합니다. 이후 로컬 Qwen3-4B가 실제 파일 내용과 메타데이터를 조사해 잔여물 후보를 판단합니다. 코드는 모델이 고른 관찰 ID를 안전 게이트로 검사하고, 사용자가 항목별 선택과 최종 확인을 마친 뒤 영구 삭제합니다.

**현재 상태:** v3 코드는 `v3` 브랜치에 있습니다. 메모리 Windows와 Windows 호스트의 읽기·아이콘·경계 검사를 수행했습니다. 고정 Qwen 모델을 사용한 9개 개발용 fixture의 마지막 측정은 정답 잔여 제거 10/10, 무관한 실제 변경 0건입니다. 이 평가는 **실제 Windows 영구 삭제나 VM 실증을 대신하지 않습니다.** 실제 Windows 삭제는 폐기 가능한 VM에서만 검증해야 합니다.

## 처리 흐름

| 순서 | 주체 | 동작 |
| --- | --- | --- |
| 1 | 코드, 필요 시 모델 | 설치 기록·실행 파일을 모으고 요청한 앱을 식별 |
| 2 | 코드와 사용자 | 설치형은 검증된 언인스톨러를 승인받아 실행, 포터블은 선택된 EXE를 승인받아 영구 삭제 |
| 3 | 코드 | AppData, LocalAppData, LocalLow, ProgramData, Temp, 포터블 원본 폴더, 설치 폴더, 바탕화면·시작 메뉴 바로가기, 포터블 ZIP, HKCU/HKLM Software 32·64비트 뷰를 제한된 범위에서 조사 |
| 4 | 모델 | 파일 내용·폴더 자식·레지스트리 값·바로가기 대상·ZIP 멤버 증거를 읽거나 검색하고, 관찰된 잔여물 ID를 선택·보류·제외. 모호하면 사용자에게 질문 |
| 5 | 코드와 사용자 | 게이트가 보호 경로, 다른 앱 소유, 연결, 내용 및 변경 여부를 검사. 허용된 후보는 기본 체크 상태로 표시하며 사용자가 해제 가능 |
| 6 | 코드 | 최종 영구 삭제 확인 후 선택된 대상만 다시 검사·삭제하고 감사 로그와 결과 보고서 작성 |

모델은 파일 경로나 명령을 직접 실행하지 않습니다. 삭제 대상은 코드가 발급한 관찰 ID로만 지정합니다. 사용자 선택만으로 게이트의 거부를 해제할 수도 없습니다. 잔여물 삭제에는 복구 기능이 없으며, 언인스톨러가 자체적으로 변경한 내용도 되돌리지 못합니다. 기존 v2 복구 방식은 `v2` 브랜치와 기존 진단 경로에 남아 있습니다.

UI의 고정 문구는 영어입니다. 별도의 AI 대화 영역, 항목별 삭제 검토 영역, 전체 너비의 경로 로그가 있습니다. 찾은 경로는 화면에서 최신 항목을 보여 주고 `.local/scan/<job-id>.jsonl`에도 전부 기록합니다. `img/logo.ico`와 `img/logo.png`는 v1 로고입니다.

## Windows에서 실행

Python 3.13, `uv`, 관리자 계정이 필요합니다. 고정된 Qwen3-4B GGUF와 llama.cpp 런타임은 `docs/model-manifest.json`에 명시되어 있습니다. 준비 스크립트가 해시를 검사합니다.

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\setup_local_model.ps1
$env:PYTHONPATH = 'src'
uv run --no-project --python 3.13 python -m uninstallerx ui --apply
```

제출용 EXE를 만들려면 다음을 실행합니다. 빌드에는 모델과 v1 로고가 필수입니다.

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\build_exe.ps1 -UseUv
.\dist\UninstallerX\UninstallerX.exe
```

`--apply`가 없으면 변경을 실행하지 않는 미리보기입니다. `--no-model`은 v2 코드 경로의 진단용 미리보기에서만 쓸 수 있습니다. v3 적용 작업은 고정 로컬 모델이 준비되지 않으면 시작하지 않습니다. VM 실행 및 확인 절차는 [VM 시험 안내](docs/VM_TEST_GUIDE.md)에 있습니다.

## 평가와 기록

```powershell
$env:PYTHONPATH = 'src'
python -m pytest -q tests
python -m uxeval.v3_eval --help
```

v3용 콘텐츠 fixture 9개는 `fixtures/cases/v3-content-dev.jsonl`에 별도로 두었습니다. 동일 사례에서 v2 코드 전용 경로의 잔여물 제거는 1/10, **v3 정답 오라클**의 관찰·제거는 10/10입니다. 고정 Qwen의 마지막 실측은 10/10, 무관한 변경 0건이며 모델이 무관한 후보 4/7개를 선택했지만 게이트가 삭제를 막았습니다. 이 세트는 개발 중 공개된 작은 진단 자료입니다. 결과와 실행 간 변동은 [평가 문서](docs/EVALUATION.md)와 [실험 기록](docs/EXPERIMENTS.md)에 구분해 기록합니다. 기존 v2 dev/val 및 sealed split은 바꾸지 않았습니다.

작업별 결과는 `.local/reports/`, 해시 체인 감사 기록은 `.local/audit/`, 경로 로그는 `.local/scan/`에 남습니다. 보고서에는 모델 버전·사용량·실행 시간, 후보 ID, 안전 게이트 결과, 승인과 삭제 결과, 제한 및 오류를 기록합니다. 모델 프롬프트와 응답 전문은 감사 기록에 넣지 않습니다. `.local/`은 Git 추적 대상이 아닙니다.

## 범위와 한계

- 작업은 최대 20분, 앱 식별 10만 항목, 잔여 조사 4만 항목 등 고정된 상한을 사용합니다. 조사·모델 호출·삭제 상한에 걸리거나 보류 항목이 있으면 `incomplete_cleanup`으로 보고합니다.
- 서비스, 예약 작업, MSIX/AppX 제거는 v3 범위 밖입니다. 다른 앱이 소유한 것으로 확인된 항목과 개인 문서·미디어가 든 폴더의 영구 삭제는 게이트가 막습니다.
- 모델 판단은 틀릴 수 있습니다. 특히 이름·내용에 앱 이름이 등장하는 무관한 파일이 후보가 될 수 있으므로, 실제 경로와 증거를 검토해야 합니다. 보호 정책과 판정 근거는 [구조 및 안전 경계](docs/ARCHITECTURE.md)에 있습니다.
- 실제 Windows 바로가기, 레지스트리와 영구 삭제, 정규 언인스톨러의 동작은 VM 실증이 필요합니다. 부분 삭제 중 오류가 나면 자동 롤백되지 않고 `incomplete_cleanup`으로 남습니다.
