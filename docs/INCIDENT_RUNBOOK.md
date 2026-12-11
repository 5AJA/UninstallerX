# UninstallerX 사고 대응 절차

이 문서는 v3 실행 중 발생하는 경보를 작업별 감사 기록과 연결한다. 배포 대상은 단일 사용자 Windows PC이며, 경보는 외부 서비스로 전송하지 않는다. v3에서 승인한 파일·레지스트리 삭제는 영구적이며 앱 내부의 복구 기능으로 되돌릴 수 없다.

## UX-APPROVAL-TARGET-CHANGED

**조건:** 사용자가 승인한 뒤 실행 직전 재검사에서 설치형 제거 프로그램, 포터블 실행 파일 또는 잔여물 대상이 거부되거나, 설치형 제거 프로그램에 승인창에 없던 경고가 생겼다. 해당 행동은 실행하지 않는다.

**확인 위치:** 결과 화면의 `ALERT UX-APPROVAL-TARGET-CHANGED`, `.local/reports/<job id>.json`의 `alerts`, `.local/audit/<job id>.jsonl`의 `alert`와 `recheck_failed` 이벤트. 감사 파일과 보고서는 프로그램 폴더 아래에 있다.

### 최초 15분

1. 같은 대상의 제거 작업을 다시 실행하지 않는다. 다른 행동이 이미 실행됐을 수 있으므로 결과 보고서의 actions와 status를 확인한다.
2. 보고서와 감사 로그의 사본을 보존하고, 소스 작업은 `python -m uninstallerx audit <job id>`, 배포 EXE 작업은 같은 명령에 `--root <EXE가 있는 폴더>`를 더해 해시 체인과 보고서의 마지막 해시가 일치하는지 확인한다. 소스에서 실행할 때 `PYTHONPATH=src`를 설정한다. 불일치하면 파일을 수정하지 말고 그 사실도 기록한다.
3. `recheck_failed` 이벤트의 대상·검사 결과와 앞선 `approval` 이벤트를 비교한다. 승인 후 바뀐 실행 파일이나 경로를 직접 실행하지 않는다.
4. 이미 삭제되었거나 제거 프로그램이 변경한 내용 때문에 사용에 문제가 생겼다면 VM 스냅샷 또는 작업 전에 확보한 백업으로 복구한다. 부분 삭제가 발생했다면 `actions`의 각 `executed` 값을 확인해 복구 범위를 정한다.
5. 작업 ID, 발생 시각, 감사 검사 결과, 영향을 받은 대상, 이미 실행된 행동, 스냅샷·백업 복구 결과를 팀의 사고 기록에 남긴다. 원문 경로와 사용자 데이터가 포함될 수 있으므로 공개 이슈에는 그대로 붙이지 않는다.

**재개 조건:** 대상이 왜 달라졌는지 확인하고, 기존 작업을 재사용하지 않은 새 요청에서 대상·경고·승인을 다시 검토한 뒤에만 진행한다.

## 제거기 진행 상태가 불명확할 때

UI가 `Removing ...`을 오래 표시하면 작업별 `.local/audit/job-*.jsonl`의 마지막 이벤트와 `.local/reports/job-*.json`을 보존한다. 감사 로그의 `executed`와 `phase=host_call_requested`는 실행 **요청**이며 프로세스 생성 증거가 아니다. 뒤따르는 `uninstaller_progress` 단계로 시작(`uninstaller_started`), 시작 프로세스 종료(`uninstaller_launcher_exited`), 추적 중인 프로세스 수와 경과 시간(`uninstaller_waiting`), 추적 종료(`uninstaller_job_empty`)를 구분한다. 대기는 5초 간격으로 기록된다. 로그가 시작 전에서 끊겼다면 원인은 이 정보만으로 확정하지 않는다.

`uninstaller_job_empty`는 Windows Job에서 추적한 프로세스가 비었다는 뜻이다. `uninstaller_primary_removed`는 설치 기록·EXE의 지속적인 부재가 관찰되어 추적 프로세스가 남아 있어도 잔여물 검토를 계속한다는 뜻이다. 제거 성공은 `uninstall_verified`의 대상 소멸 여부, 잔여 항목별 `outcome`, 최종 보고서로 확인한다. 안정적인 대상 소멸 관찰 없이 `timed_out`, `monitor_failed`, `cancelled`로 끝났다면 잔여물 삭제를 보류한다. 실행 실패 또는 대상 잔존은 `uninstaller_failed`다. 활동 중인 프로세스가 파일을 사용하지 않는다는 보장은 없으므로 잔여 삭제의 실패 항목과 최종 `status`를 확인한다. 같은 제거를 중복 실행하거나 잔여 폴더를 수동 삭제하지 말고 VM 스냅샷과 로그를 확보한다. 다음 시험은 새 스냅샷에서 시작한다.

감사 로그에 `run_uninstaller`가 없으면 먼저 보고서의 `identified`와 `actions`를 확인한다. `portable` 설치 파일과 `delete_path`만 기록된 작업은 설치형 앱의 공식 제거가 아니다. 원래 설치 앱이 남아 있는지 또는 이전 시험에서 이미 제거됐는지를 확인하고, VM 스냅샷을 복원하거나 앱을 다시 설치한 뒤 새 빌드로 시험한다.

## 모델 조사 중 경로 로그가 멈췄을 때

`Live scan paths`는 실제 경로를 탐색할 때 증가한다. 경로 탐색 뒤 로컬 모델이 증거를 읽거나 잔여물 후보를 최종 판정하는 동안 값이 그대로일 수 있다. 따라서 경로 수만으로 진행 여부를 판단하지 않는다. 같은 작업 ID의 감사 로그에서 `uninstall_verified` 다음 `investigation_progress`의 후보 수와 판정 페이지, `model_investigation`의 `stage`, 시각, `result_type`, `telemetry.latency_s`, `telemetry.completion_tokens`를 확인한다. 새 빌드에서는 모델 읽기가 최대 1회, 기본 판정이 최대 3페이지이며 잔여물 AI 조사에 240초 상한을 둔다. 보고서가 생겼으면 `finished`, `status`, `actions`, `investigation.errors`, `investigation.deferred_paths`, `investigation.snapshot_unresolved_paths`를 확인한다.

모델의 최종 선택이 실패하면 `run_uninstaller`가 성공했더라도 잔여물 검토 화면이나 삭제 행동 없이 `incomplete_cleanup`으로 끝날 수 있다. `investigation.observed=0`은 조사 도중 예외가 발생했을 때 부분 결과가 보고서로 전달되지 않았다는 뜻일 수 있으므로, 후보가 없었다고 해석하기 전에 스캔 로그와 모델 오류를 대조한다. 동일한 제거 프로그램을 다시 실행하거나 AppData 폴더를 수동으로 지우지 않는다. 보고서·감사·스캔 로그를 보존하고, 다음 시험은 VM 스냅샷 복원 또는 앱 재설치 후 새 빌드에서 시작한다.

감사 로그의 마지막 `job_finished` 기록이나 최종 보고서 저장이 실패하면 이미 일부 제거가 실행됐더라도 성공으로 표시하지 않는다. 경로 로그 종료 실패는 `UX-PATH-LOG-NOT-FINALIZED`, 보고서 저장 실패는 `UX-REPORT-NOT-SAVED`로 나타난다. 보고서 저장이 실패했다면 최종 감사 기록도 `incomplete_cleanup` 또는 `tool_error`로 남고, 보고서가 없으므로 `audit_check.intact`는 거짓이다. 감사 기록 자체의 확정이 실패했다면 저장된 보고서도 `audit_finalized=false`로 고치며, 해시 검사도 실패 상태로 남는다. 반환 결과의 `audit_finalized`, `report_saved`, `alerts`, `actions`를 함께 확인하고, 실패한 저장 위치의 디스크 용량과 쓰기 권한을 점검한다. 큰 폴더가 분할 한도나 해시 시간·용량·삭제 횟수 한도에 걸리면 `snapshot_unresolved_paths`와 `unresolved_paths`에서 남은 경로를 확인한다.
