# velociraptor-artifacts

[![ci](https://github.com/lingxueji587-bot/velociraptor-artifacts/actions/workflows/ci.yml/badge.svg)](https://github.com/lingxueji587-bot/velociraptor-artifacts/actions/workflows/ci.yml)

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

Velociraptor artifacts and KAPE targets for **SilverFox / ValleyRAT** host triage — the same checks as
[silverfox-sweep](https://github.com/lingxueji587-bot/silverfox-sweep), packaged for incident responders who
already run Velociraptor or KAPE.

## Contents

| Path | Description |
|---|---|
| `artifacts/SilverFox.Host.Triage.yaml` | One client artifact with 8 sources: services, Micrkusite registry, Run keys, Defender exclusions, scheduled tasks, hash hits, known paths, network |
| `artifacts/SilverFox.Truesight.Driver.yaml` | BYOVD check: `TCLService` service + `TrueSight.sys` driver hash (loaded from `C:\Windows\Temp\ranchserv.jpg`) |
| `targets/SilverFoxTriage.tkape` | KAPE target: dropped files, task files, Defender / PowerShell event logs, Public folder |
| `targets/SilverFoxRegistry.tkape` | KAPE target: SOFTWARE / SYSTEM / SAM / SECURITY / DEFAULT / NTUSER.DAT / UsrClass.dat |
| `iocs/iocs.json` | Indicators used by the artifacts (hashes, paths, registry, service, task pattern, C2) |
| `tests/test_artifacts.py` | Static tests: YAML structure, source queries, regex compilation, IOC consistency, KAPE syntax |

## Quick start

Velociraptor (client, read-only — registry, files, netstat only):

```powershell
# with your own server config / definitions directory
velociraptor.exe --definitions artifacts query "SELECT * FROM Artifact.SilverFox.Host.Triage()"
velociraptor.exe --definitions artifacts query "SELECT * FROM Artifact.SilverFox.Truesight.Driver()"
```

Or copy the YAML files into your Velociraptor artifact definitions and run a hunt / collection from the GUI.

KAPE: copy the `targets/*.tkape` files into your `KAPE\Targets` folder and add them to a target set.

## Detection coverage

| Artifact source | What it looks for | sweep ID |
|---|---|---|
| `Services` | `TCLService`; service image with a non-binary extension (`.jpg`, `.png`, …) | SF-SVC-001, SF-SVC-002 |
| `MicrkusiteRegistry` | `HKCU\Software\Micrkusite` (ehost*, dint, assion, ftime) | SF-REG-001 |
| `RunKeyPersistence` | Run/RunOnce values named `*SecurityHealth*` | SF-REG-002 |
| `DefenderExclusions` | Defender exclusion keys | SF-REG-003 |
| `ScheduledTasks` | `Task1`, `MicrosoftEdgeUpdateTask[a-z0-9]{6,8}` | SF-TASK-001, SF-TASK-002 |
| `HashHits` | SHA-256 of the 6 known SilverFox samples in the hash-scan globs | SF-FILE-001 |
| `KnownPaths` | `C:\Windows\Temp\ranchserv.jpg`, `C:\Program Files\Common Files\scvhost.exe` | SF-FILE-002 |
| `Network` | netstat connections to `8.218.106.149` | SF-NET-001 |

## Notes

- Read-only. The artifact does not read memory, does not write to disk, and does not execute anything from the host.
- `TrueSight.sys` is a legitimate Adlice RogueKiller component: a hash match is a lead, not proof. Correlate with the
  `TCLService` image path (`ranchserv.jpg`). Do not block the driver by hash alone.
- `HashHits` walks the configured globs; set `HashGlobs` to your relevant directories on large endpoints.
- The victim IP statistics from the original research are **not** part of this repository.

## Tests

```bash
pip install pyyaml
python -m unittest discover -s tests -v
```

## Scope

Defensive triage only. Indicators come from the public SilverFox / ValleyRAT research; no sample binaries are included.

## License

Apache-2.0 — [LICENSE](LICENSE).
