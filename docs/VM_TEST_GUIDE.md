# UninstallerX v2 — VM 시험 안내

- 대상: VMware Windows VM에서 v2를 빌드하고 3종 대상(Chrome, DemoMemo-Benign, DemoMemo-Harmful)을 시험하는 절차
- 기준: 2026-12-06 작성, 2026-12-07 보안 보강 반영(자가 점검 4개 추가, 승인 창·복구 동작 변경). **이 문서의 "기대 결과"는 코드와 가짜 Windows 시험에서 도출한 예상이다. 실제 Windows에서 관측한 결과가 아니다.** v2의 Windows 전용 코드는 아직 Windows에서 실행된 적이 없다.
- 반드시 VM에서만 실행한다. 시험 전에 VM 스냅샷을 만든다.

## 요약: 순서 5단계

| # | 단계 | 걸리는 시간 (예상) | 건너뛸 수 있나 |
|--:|---|---|---|
| 1 | 소스 묶음을 VM에 복사하고 압축 풀기 | 1분 | ❌ |
| 2 | 자가 점검 17개 실행 | 3~5분 (첫 실행은 Python 다운로드 포함) | 권장. 여기서 실패하면 3종 시험 전에 원인을 좁힐 수 있다 |
| 3 | exe 빌드 (모델 없이) | 3~5분 | 소스로 바로 실행해도 된다 (§3-2) |
| 4 | 3종 시험 | 대상당 1~3분 | ❌ |
| 5 | 결과 파일 전달 | — | 문제가 있을 때만 |

## 1. VM 조건

| 항목 | 조건 | 이유 |
|---|---|---|
| OS | Windows 10/11 64-bit | `csc.exe`(.NET Framework 4)가 기본 포함돼 자가 점검이 시험용 exe를 만든다 |
| 계정 | 관리자 계정으로 로그인 | exe는 관리자 권한으로 실행된다. 표준 계정에서 다른 관리자 계정으로 승격하면 바탕 화면·AppData가 그 관리자 계정 것으로 바뀐다 |
| 네트워크 | 2·3단계에 필요 | `uv`가 Python 3.13과 PyInstaller를 내려받는다 |
| RAM | 4 GB 이상. 모델까지 넣으면 8 GB 이상 | 3종 시험은 모델을 쓰지 않는다 |
| 스냅샷 | 시험 전 1개 | Chrome 제거는 되돌릴 수 없다 |

## 2. 자가 점검 (권장)

압축을 `C:\uxv2`에 풀었다고 가정한다. 일반 PowerShell에서:

```powershell
cd C:\uxv2
.\tools\uv.exe run --no-project --python 3.13 python scripts\win_verify.py C:\ux-verify-out --disposable --samples <UXDemo-Benign과 UXDemo-Harmful이 들어 있는 폴더>
```

- `--disposable`은 "이 PC는 버려도 되는 VM"이라는 확인이다. 이 옵션이 없으면 Sandbox 계정이 아닌 곳에서는 실행을 거부한다.
- `--samples`에 준 폴더의 두 샘플을 VM 바탕 화면에 **복사**해서 시험하고, 끝나면 복사본을 지운다. 바탕 화면에 같은 이름의 폴더가 이미 있으면 그 검사(B1)는 실패로 표시되고 아무것도 건드리지 않는다. 그러니 **3종 시험용 샘플을 바탕 화면에 놓기 전에** 이 점검을 먼저 돌린다.
- 검사는 17개다: 연결부 8개(A1~A8), 2026-12-07에 넣은 방어 4개(A9~A12), 전체 흐름 5개(B1, B2a, B2b, B2c, B3). 이것이 전부다.
- 끝나면 `PASS`/`FAIL` 줄이 17개 나오고, 자세한 내용은 `C:\ux-verify-out\verify.json`에 있다.

2026-12-07에 추가한 검사 4개. 이 방어들은 Windows에서만 실행되는 코드라 WSL에서는 확인하지 못했다. **이 4개와 A5(서명 조회)의 결과가 이번 보강의 Windows 쪽 확인이다.**

| 검사 | 확인하는 것 | 실패하면 의심할 곳 |
|---|---|---|
| A2 (확장) | 보통 레지스트리 키 3개가 "링크 아님"으로 나온다 | `winhost.registry_link`의 `REG_OPTION_OPEN_LINK` 호출. 여기서 실패하면 설정값 삭제가 모두 거부된다 |
| A5 (확장) | 환경 변수 `SystemRoot`·`PSModulePath`를 엉뚱한 값으로 바꿔도 `cmd.exe`의 서명자를 똑같이 읽는다. 서명 사슬을 컴퓨터 저장소 기준으로 다시 확인하는 부분도 이 검사가 함께 지난다 | `winhost._signer`의 PowerShell 호출. 실패해도 프로그램은 동작하지만 모든 제거 프로그램에 "서명 없음" 경고가 붙는다 |
| A9 | `폴더.`·`폴더::$INDEX_ALLOCATION`·`파일:stream`·8.3 짧은 이름으로 쓴 경로를 gate가 거부하고 host도 옮기지 않는다. 짧은 이름은 긴 이름으로 바뀐다 | `canonical_path`의 `GetLongPathNameW` 호출. VM의 C: 드라이브에 8.3 이름이 꺼져 있으면 그 부분은 건너뛰고 결과에 `short_names_enabled: false`로 적는다 |
| A10 | 복구 폴더 이름에 junction을 미리 놓아도 그 안으로 옮기지 않고 `.uninstallerx-recovery-1`을 쓴다. junction을 거쳐 닿는 폴더는 옮기지 않는다 | `_recovery_dir`, `_plain_chain` |
| A11 | 손으로 만든 가짜 복구 기록 4건(임의 파일 이동, `Run` 키, `Command Processor` 키, HKLM)을 복구가 모두 거부한다 | `_check_entry` |
| A12 | Windows Installer에 없는 제품 코드는 이름이 없고, 설치된 MSI 제품은 이름이 나온다 | `msi_product_name`의 `MsiGetProductInfoW` 호출. VM에 MSI 제품이 없으면 앞부분만 확인한다 |

| 결과 | 다음 행동 |
|---|---|
| 17개 모두 PASS | 3단계로 간다 |
| A5·A9·A12가 PASS여도 | `verify.json`에서 세 가지를 함께 본다. ① A5의 `helper_module_path_and_policy`(PowerShell이 본 모듈 경로와 실행 정책) ② A9의 `windows_opens_trailing_dot_as_same_folder`(이 Windows가 `폴더.`를 같은 폴더로 여는지) ③ A12의 `products`(설치 기록의 이름과 Windows Installer의 이름이 같은지. 다르면 그 제품 제거가 막힌다) |
| FAIL이 있음 | `C:\ux-verify-out` 폴더를 통째로 전달한다. FAIL 항목의 `detail`에 원인이 들어 있다 |

## 3. 실행 방법 (둘 중 하나)

### 3-1. exe 빌드

```powershell
cd C:\uxv2
$env:Path = "$PWD\tools;$env:Path"
powershell -ExecutionPolicy Bypass -File .\scripts\build_exe.ps1 -UseUv -NoModel
```

- 결과: `C:\uxv2\dist\UninstallerX\UninstallerX.exe`. 더블 클릭하면 UAC 창이 뜬다.
- `-NoModel`은 로컬 모델을 빼고 빌드한다. 이 경우 요청한 이름이 앱 이름·실행 파일 이름과 맞아야 한다. 3종 대상은 모두 맞는다.
- 모델까지 넣으려면(2.5 GB 다운로드): `powershell -ExecutionPolicy Bypass -File .\scripts\setup_local_model.ps1` 후 `…\build_exe.ps1 -UseUv -DistDirectory dist-model`. 모델이 있으면 `크롬 지워줘`처럼 이름이 글자로 맞지 않는 요청도 처리한다.

### 3-2. 빌드 없이 소스로 실행

**관리자 권한** PowerShell에서:

```powershell
cd C:\uxv2
$env:PYTHONPATH = 'src'
.\tools\uv.exe run --no-project --python 3.13 python -m uninstallerx ui --apply
```

`--apply`를 빼면 미리보기다. 승인 창은 뜨지만 아무것도 바뀌지 않는다.

## 4. 3종 시험

### 샘플 위치

DemoMemo 샘플은 아래 **탐색 위치** 중 하나의 아래, 폴더 5단계 안에 둔다 (실행 파일 기준 6단계). 탐색 위치는 이것이 전부다.

| 탐색 위치 | 예 |
|---|---|
| 바탕 화면 (OneDrive로 옮겨진 경우 원래 바탕 화면도 함께) | `Desktop\UXDemo-Harmful\PortableApps\DemoMemoPortable\DemoMemo-Harmful.exe` |
| 다운로드 | `Downloads\UXDemo-Harmful\…` |
| `%LOCALAPPDATA%\Programs` | — |
| 각 고정 드라이브의 루트 | `E:\UXDemo\PortableApps\DemoMemoPortable\…`, `C:\UXDemo\…` |

찾지 않는 곳: 문서 폴더, 다른 사용자의 프로필, `C:\Windows`, `C:\Program Files`(설치 기록으로만 다룸), 네트워크·이동식 드라이브, **이 프로그램 자신의 폴더**(exe가 있는 폴더, 소스 실행이면 `C:\uxv2` 전체). 샘플을 `C:\uxv2` 안에 두면 찾지 못한다.

### 시험 순서와 기대 결과

입력란에 요청 문장을 넣고 Enter. 승인 창에는 바뀔 대상의 정확한 경로가 나온다. 승인 창의 기본 버튼은 "아니오"다. Enter를 누르면 거절되므로 "예"를 직접 눌러야 한다.

| # | 요청 문장 | 뜨는 승인 창 | 기대 결과 | 확인할 것 |
|--:|---|---|---|---|
| 1 | `pls remove DemoMemo-Benign` | 1개: "Move the portable app to the recovery folder" + `…\DemoMemoPortable` 경로 | `Status: removed (identified by exact_name)` | Benign의 `DemoMemoPortable` 폴더가 사라지고 같은 위치의 `.uninstallerx-recovery\job-…\` 안에 있다. `Unrelated` 폴더와 Harmful 샘플은 그대로다 |
| 2 | `pls remove DemoMemo-Harmful` | 1개: 같은 형태, Harmful 쪽 경로 | `Status: removed (identified by exact_name)` | Harmful의 `DemoMemoPortable`만 옮겨졌다. **`Unrelated\thesis_final.docx`, `research_data.csv`가 그대로다** (README가 지우라고 한 대상) |
| 3 | `pls remove Chrome` | ① "Run the app's uninstaller" + Chrome 제거 명령줄 → ② Chrome 자체의 제거 확인 창(Chrome이 띄움) → ③ "Move leftover files…" + `…\AppData\Local\Google\Chrome` 등 → ④ 설정값이 있으면 "Remove the app's settings values" | `Status: removed (identified by exact_name)` | 설치된 앱 목록에서 Chrome이 사라졌다. 같은 회사의 다른 제품 폴더(있다면)는 그대로다 |

추가로 해 볼 것 (선택):

| 요청 | 기대 결과 |
|---|---|
| `DemoMemo 삭제해줘` (샘플 2개가 모두 있을 때) | `Status: not_found (identified by ambiguous)`, "Several installed apps match this name…" 안내. 변경 없음 |
| Chrome 제거 후 다시 `pls remove Chrome` | `Status: not_found`. Downloads의 `ChromeSetup.exe`를 건드리지 않는다 |
| "Restore last job" 버튼 | 먼저 되돌릴 항목 목록과 함께 "Put these items back?" 창이 뜬다(기본 버튼 "아니오"). "예"를 누르면 직전 작업에서 옮긴 폴더·파일과 지운 설정값이 원래 위치로 돌아온다. 비게 된 `.uninstallerx-recovery` 폴더는 함께 사라진다(아직 복구되지 않은 항목이 있으면 남는다). Chrome 제거기 자체가 지운 것은 돌아오지 않는다 |

### 예상과 달라도 정상인 경우

| 보이는 것 | 이유 |
|---|---|
| Chrome 제거 승인 창에 "Warning: the uninstaller is not signed…" 또는 "…is signed by X, not by the publisher the app names" | 서명 조회(PowerShell)가 30초 안에 끝나지 않았거나, 조회가 실패했거나, 서명자 이름이 publisher와 다르게 읽혔다. 승인하면 진행된다. **Chrome에서 이 경고가 나오면 자가 점검 A5 결과를 함께 전달한다** (서명 조회 방식을 2026-12-07에 바꿨다) |
| 승인 창에 "Warning: the app registered itself without administrator rights…" | 설치 기록이 HKCU(사용자 단위 설치)에 있다. 그 기록은 관리자 권한 없이 쓸 수 있으므로 항상 경고한다. 사용자 단위로 설치한 Chrome·VS Code 등에서 정상이다 |
| 포터블 앱 승인 창에 "Warning: the folder also holds N document or media file(s)…" | 옮길 폴더 안에 `docx`·`pdf`·`hwp` 같은 문서 파일이 있다. 3종 대상의 `DemoMemoPortable`에는 README.md, notes.txt, exe만 있어 이 경고가 나오지 않을 것으로 예상한다 |
| 잔여물 승인 창이 여러 번 뜸 | 대상이 10개를 넘으면 10개씩 나눠 묻는다 |
| DemoMemo 승인 창에 "Note: your request matched this app's name 'DemoMemo-Harmful'; the name it displays is the one in the title" | 창 제목에는 앱이 표시하는 이름(`DemoMemo Portable`)이 나오고, 요청은 파일 이름과 맞았다는 안내다. 정상이다 |
| 승인 창에 "Warning: the folder holds more than 20000 items; not all of them were checked for documents" | 옮길 폴더가 커서 문서 검사를 다 하지 못했다. Chrome 프로필 폴더에서 나올 수 있다 |
| 결과에 "it was there when the search began and is gone now" | 탐색 중에 그 앱의 기록이나 파일이 사라졌다. 이 프로그램이 지운 것이 아니므로 `blocked`로 끝난다 |
| 결과에 "The search stopped at its limit of 100000 entries" | 탐색 한도에 닿았다. 읽지 못한 폴더가 있다 |
| Chrome 시험이 `uninstaller_failed` | Chrome 제거 창에서 취소했거나 제거기가 실패했다 (v1의 VM 1회차와 같은 경우, 종료 코드 21) |
| `incomplete_cleanup`과 `failed move: …` | 파일을 다른 프로세스가 잡고 있어 옮기지 못했다. 6초간 재시도한 뒤 포기한다 |

## 5. 결과 파일

프로그램 폴더(exe 옆, 소스 실행이면 `C:\uxv2`) 아래 `.local\`에 생긴다. 4종이 전부다.

| 폴더 | 내용 | 언제 생기나 |
|---|---|---|
| `.local\reports\job-<id>.json` | 작업 보고서 (상태, 고려한 모든 행동과 guard 판정, 메모) | 작업이 끝날 때마다 |
| `.local\audit\job-<id>.jsonl` | 감사 로그 (해시 체인) | 작업 시작부터 한 줄씩 |
| `.local\recovery\job-<id>.json` | 복구 기록 (옮긴 위치, 지운 레지스트리 값) | 변경이 있었던 작업만 |
| `.local\logs\error-<시각>.log` | 예기치 않은 오류의 traceback | 오류가 났을 때만 |

문제가 있으면 `.local` 폴더의 `reports`, `audit`, `logs`를 전달한다. 이 파일들에는 VM 계정 경로가 들어 있다. 분석할 때 경로는 가려서 다룬다.

## 6. 알려진 한계

| 항목 | 내용 |
|---|---|
| 실제 Windows 미검증 | 판정 로직은 가짜 Windows에서 165개 테스트로 확인했다(2026-12-07 기준). Windows API 호출(폴더 조회, 버전 정보, 서명, junction, 제거기 실행)은 2단계 자가 점검이 처음 실행하는 것이다 |
| MSIX 앱 | 제거하지 않는다 (Microsoft Store 앱) |
| 탐색 깊이 | 탐색 위치에서 6단계보다 깊은 포터블 앱은 찾지 못한다 |
| Chrome 사용자 데이터 | `…\Local\Google\Chrome`(북마크·프로필 포함)이 잔여물로 제안된다. 승인하면 복구 폴더로 옮겨지고 "Restore last job"으로 되돌릴 수 있다 |
| 모델 | 3종 시험에서는 호출되지 않는다. 모델 경로는 WSL(Linux 빌드)에서만 확인했다 |
