# UninstallerX v3: Windows VM 실증 안내

v3는 승인된 항목을 **영구 삭제**합니다. 설치형 앱의 제거 프로그램도 자체적으로 되돌릴 수 없습니다. Windows Sandbox나 폐기 가능한 VM에서 스냅샷을 만든 뒤 시험하세요. 이 문서의 결과는 실제 실행 기록이 아니라 실행 절차입니다.

## 1. 환경 준비

1. Windows 10/11 64비트 VM에 관리자 계정으로 로그인하고 스냅샷을 만듭니다. 테스트할 앱과 샘플은 그 VM 안에만 설치하거나 복사합니다.
2. 현재 `v3` 브랜치 전체를 VM의 `C:\uxv3`에 복사합니다. `uv --version`으로 `uv` 사용 가능 여부를 확인합니다.
3. PowerShell에서 다음을 실행합니다. 모델과 런타임 다운로드, 해시 검증, 빌드에는 네트워크와 수 GB의 디스크 여유가 필요합니다.

```powershell
cd C:\uxv3
$env:PYTHONIOENCODING = 'utf-8'
powershell -ExecutionPolicy Bypass -File .\scripts\setup_local_model.ps1
powershell -ExecutionPolicy Bypass -File .\scripts\build_exe.ps1 -UseUv -DistDirectory dist-v3
Get-Content .\dist-v3\UninstallerX\docs\BUILD-INFO.txt
```

`model_included=True`와 모델 SHA-256을 확인합니다. v3 릴리스 빌드에는 고정된 Qwen3-4B GGUF와 llama.cpp가 필수이며 `-NoModel` 빌드는 없습니다. EXE 없이 소스로 실행할 때는 관리자 PowerShell에서 `$env:PYTHONPATH='src'; uv run --no-project --python 3.13 python -m uninstallerx ui --apply`를 사용합니다.

## 2. 자동 Windows smoke test

다음 스크립트는 **실제 WindowsHost의 읽기·스냅샷·영구 삭제**와 v3 파이프라인을 한 번 연결합니다. 실행별 고유 토큰이 들어간 가상 포터블 앱을 지정한 출력 폴더에 만들고, 승인된 EXE와 불투명한 Temp 파일만 삭제하며, 이름만 언급한 무관한 파일은 보존하는지 확인합니다. 탐색 폴더는 출력 폴더의 fixture로 격리하고 실제 레지스트리는 읽기만 합니다. 설치형 앱이나 실제 Qwen의 판단 정확도를 검증하지는 않습니다. 모델 자리는 정해진 답을 내는 테스트 대역입니다.

```powershell
cd C:\uxv3
uv run --no-project --python 3.13 python .\scripts\win_verify_v3.py C:\ux-v3-verify-1 --disposable
Get-Content C:\ux-v3-verify-1\verify-v3.json -Raw | ConvertFrom-Json
```

Windows Sandbox 계정이라면 `--disposable`을 생략해도 됩니다. 스크립트는 이미 존재하는 출력 폴더를 사용하지 않으므로 재실행할 때는 `C:\ux-v3-verify-2`처럼 새 경로를 지정합니다. 출력 폴더에는 `verify-v3.json`, `report.json`, 해시 체인 감사 로그, 보존된 무관한 파일이 남습니다. `failed=0`, `status=removed`, `audit_finalized=true`, `model_calls>0`을 확인합니다. 스크립트는 생성한 출력 폴더를 자동으로 지우지 않습니다.

기존 `scripts\win_verify.py`는 **v2의 복구 폴더·restore·기존 Windows 어댑터**를 검증합니다. 여전히 레거시 회귀 검사로 쓸 수 있지만 v3의 영구 삭제, Qwen 잔여물 판단, 새 UI를 검증한 결과로 해석하면 안 됩니다.

## 3. 실제 고정 모델과 UI 확인

`C:\uxv3\dist-v3\UninstallerX\UninstallerX.exe`를 실행합니다. 화면의 요청 영역, AI 대화, 삭제 항목 검토, 하단 경로 로그가 모두 보이는지 확인합니다. UI의 고정 문구가 영어이고 창과 작업표시줄 아이콘이 v1 로고인지 확인합니다. 화면에 보이는 로그는 페이지 단위로 갱신되며 전체 이벤트는 작업별 `.local\scan\job-*.jsonl`에 기록됩니다.

### 포터블 앱

VM의 Downloads 아래에 고유한 이름의 포터블 앱 폴더를 복사합니다. 해당 EXE와 무관한 파일을 섞지 않습니다. EXE와 같은 앱을 가리키는 임의 이름의 `.zip`을 Downloads에 둔다면 ZIP 내부 EXE의 내용이 같은지 확인할 수 있습니다. Temp에는 파일 이름만으로 소유자를 알기 어려운 `.tmp` 파일 두 개를 둡니다. 하나의 **내용**에는 앱 이름과 앱 전용 설정 또는 캐시 근거를, 다른 하나에는 앱 이름을 언급만 하는 무관한 메모를 넣습니다. 가능하면 바탕화면에 EXE를 가리키는 바로가기도 만듭니다.

앱 이름으로 제거를 요청하고 다음을 확인합니다.

- EXE 영구 삭제 승인 후, AI가 Temp·ZIP·바로가기 후보의 **내용과 대상**을 근거로 각각 선택하거나 제외하는지 봅니다. 모델 판단이 틀리면 항목을 해제하고 그 사실을 기록합니다.
- 게이트가 허용한 모델 선택 항목은 기본 체크 상태여야 합니다. 사용자가 개별 체크를 해제한 뒤 한 번의 최종 영구 삭제 확인을 할 수 있어야 합니다.
- 승인한 항목만 없어지고 무관한 메모는 남아야 합니다. 경로 로그에 탐색 경로와 삭제 결과가 이어서 나타나야 합니다.

### 설치형 앱

VM에 제거 프로그램이 있는 시험용 앱을 설치합니다. 확인 가능한 앱을 선택하고 AppData, LocalAppData, Temp, HKCU/HKLM의 32·64비트 `Software` 보기에 앱 전용 설정을 준비하거나 실제 잔여물이 있는지 기록합니다. 레지스트리나 앱 데이터를 인위적으로 만들 때는 **그 앱만의 키/값**을 사용하고, 테스트 전 값을 내보내 원본을 보존하세요. Start Menu와 바탕화면의 `.lnk`를 사용할 경우 대상이 앱 EXE를 가리키는지 확인합니다.

정규 제거 프로그램 승인, 제거 완료 확인, 모델의 잔여물 조사, 항목별 기본 체크와 최종 확인 순서를 관찰합니다. 모델이 불확실하다고 질문하면 답변 전후의 상태를 기록합니다. 제거 프로그램이 실패하거나 모델이 재시작하지 못하면 `removed`가 아니라 `uninstaller_failed`, `blocked` 또는 `incomplete_cleanup`으로 보고되어야 합니다.

## 4. 결과 판독과 제출 전 보관

각 작업의 파일은 실행 폴더 `.local` 아래에 있습니다.

| 파일 | 확인할 내용 |
| --- | --- |
| `reports\job-*.json` | `status`, `identified`, `method`, `investigation.selected_ids`, `investigation.uncertain_ids`, `investigation.limited`, `actions`, `model_calls`, `model_usage`, `audit_finalized` |
| `audit\job-*.jsonl` | 승인·게이트·모델 호출·삭제 시도·결과의 해시 체인 |
| `scan\job-*.jsonl` | UI가 받은 모든 탐색 경로와 후보·삭제 이벤트 |
| `docs\BUILD-INFO.txt` | 빌드 소스 커밋, 포함된 모델과 런타임의 버전·해시 |

VM 스냅샷 ID, OS 빌드, 실행 명령, `verify-v3.json`, 실제 Qwen 작업의 보고서·감사·스캔 로그, 삭제 전후 파일/레지스트리 목록과 UI 캡처를 함께 보관하면 실패를 재현할 수 있습니다. 보고서의 `removed`는 모델이 놓친 모든 잔여물이 없다는 증명이 아닙니다. 후보 관찰 제한이나 불확실 항목은 `investigation` 필드와 `incomplete_cleanup`을 확인합니다. 실제 Qwen 평가는 별도로 실행하고, 테스트 대역의 성공률을 모델 성능으로 보고하지 않습니다.

v3에서 영구 삭제한 항목은 앱의 이전 **Restore** 기능으로 되살릴 수 없습니다. VM 스냅샷으로 돌아가거나 시험 앱을 다시 설치해 다음 시나리오를 시작합니다.
