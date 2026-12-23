# velociraptor-artifacts (한국어)

[![ci](https://github.com/lingxueji587-bot/velociraptor-artifacts/actions/workflows/ci.yml/badge.svg)](https://github.com/lingxueji587-bot/velociraptor-artifacts/actions/workflows/ci.yml)

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

**SilverFox / ValleyRAT** 호스트 점검용 Velociraptor 아티팩트와 KAPE 타깃 모음 —
[silverfox-sweep](https://github.com/lingxueji587-bot/silverfox-sweep) 과 같은 검사 항목을 이미
Velociraptor 나 KAPE 를 쓰는 대응 담당자용으로 패키지한 것.

## 내용

| 경로 | 설명 |
|---|---|
| `artifacts/SilverFox.Host.Triage.yaml` | source 8개를 가진 클라이언트 아티팩트: 서비스, Micrkusite 레지스트리, Run 키, Defender 제외, 예약 작업, 해시 일치, 알려진 경로, 네트워크 |
| `artifacts/SilverFox.Truesight.Driver.yaml` | BYOVD 검사: `TCLService` 서비스 + `TrueSight.sys` 해시(이미지는 `C:\Windows\Temp\ranchserv.jpg`) |
| `targets/SilverFoxTriage.tkape` | KAPE 타깃: 드롭 파일, 작업 파일, Defender / PowerShell 이벤트 로그, Public 폴더 |
| `targets/SilverFoxRegistry.tkape` | KAPE 타깃: SOFTWARE / SYSTEM / SAM / SECURITY / DEFAULT / NTUSER.DAT / UsrClass.dat |
| `iocs/iocs.json` | 아티팩트가 참조하는 지표(해시, 경로, 레지스트리, 서비스, 작업, C2) |
| `tests/test_artifacts.py` | 정적 테스트: YAML 구조, source 쿼리, 정규식 컴파일, IOC 일관성, KAPE 문법 |

## 빠른 시작

Velociraptor(클라이언트, 읽기 전용 — 레지스트리, 파일, netstat 만):

```powershell
# 자신의 server 설정 / definitions 디렉터리를 사용
velociraptor.exe --definitions artifacts query "SELECT * FROM Artifact.SilverFox.Host.Triage()"
velociraptor.exe --definitions artifacts query "SELECT * FROM Artifact.SilverFox.Truesight.Driver()"
```

YAML 을 Velociraptor 아티팩트 정의에 복사한 뒤 GUI 에서 hunt / collection 을 실행해도 된다.

KAPE: `targets/*.tkape` 를 `KAPE\Targets` 에 복사해 타깃 세트에 추가한다.

## 탐지 커버리지

| Artifact source | 찾는 것 | sweep ID |
|---|---|---|
| `Services` | `TCLService`；비바이너리 확장자(`.jpg`, `.png` 등)의 서비스 이미지 | SF-SVC-001, SF-SVC-002 |
| `MicrkusiteRegistry` | `HKCU\Software\Micrkusite`(ehost*, dint, assion, ftime) | SF-REG-001 |
| `RunKeyPersistence` | Run/RunOnce 중 이름에 `*SecurityHealth*` 가 있는 값 | SF-REG-002 |
| `DefenderExclusions` | Defender 제외 키 | SF-REG-003 |
| `ScheduledTasks` | `Task1`, `MicrosoftEdgeUpdateTask[a-z0-9]{6,8}` | SF-TASK-001, SF-TASK-002 |
| `HashHits` | 해시 스캔 glob 에서 알려진 SHA-256 6개 일치 | SF-FILE-001 |
| `KnownPaths` | `C:\Windows\Temp\ranchserv.jpg`, `C:\Program Files\Common Files\scvhost.exe` | SF-FILE-002 |
| `Network` | netstat 에서 `8.218.106.149` 로의 연결 | SF-NET-001 |

## 참고

- 읽기 전용. 메모리를 읽거나, 디스크에 쓰거나, 호스트의 파일을 실행하지 않는다.
- `TrueSight.sys` 는 Adlice RogueKiller 의 정상 컴포넌트다: 해시 일치만으로 결론 내지 말고 `TCLService`
  서비스 이미지 경로(`ranchserv.jpg`)와 함께 판단해야 하며, 해시만으로 차단하면 안 된다.
- `HashHits` 는 설정된 glob 을 순회한다; 큰 엔드포인트에서는 `HashGlobs` 를 환경에 맞게 조정한다.
- 원래 연구의 피해 IP 통계는 이 저장소에 **포함되지 않는다**.

## 테스트

```bash
pip install pyyaml
python -m unittest discover -s tests -v
```

## 범위

방어적 점검 전용. 지표는 공개된 SilverFox / ValleyRAT 연구에서 왔다; 샘플 바이너리는 포함하지 않는다.

## 라이선스

Apache-2.0 — [LICENSE](LICENSE).
