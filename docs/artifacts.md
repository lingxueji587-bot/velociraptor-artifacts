# Artifact reference

Two client artifacts, eight + two sources, all read-only.

## SilverFox.Host.Triage

Parameters:

| Name | Default | Notes |
|---|---|---|
| `HashGlobs` | `["C:\\Windows\\Temp\\*.exe", "C:\\Windows\\Temp\\*.jpg", "C:\\Users\\Public\\*.exe", "C:\\Program Files\\Common Files\\*.exe"]` | JSON list, one VQL glob per entry |
| `MaxHashSize` | `134217728` | skip files larger than this (bytes) |
| `C2IP` | `8.218.106.149` | remote address for `netstat()` match |
| `TaskNameRegex` | `^(MicrosoftEdgeUpdateTask[a-z0-9]{6,8}|Task1)$` | matches scheduled task file names |

Sources and the indicator each one answers:

| Source | Query | Indicator |
|---|---|---|
| `Services` | `registry` over `Services\*` | `TCLService`, or an image with a non-binary extension |
| `MicrkusiteRegistry` | `registry` over `HKEY_USERS\*\Software\Micrkusite` | `ehost*`, `dint`, `assion`, `ftime` |
| `RunKeyPersistence` | `registry` over HKLM/HKU `Run` / `RunOnce` | value name containing `SecurityHealth` |
| `DefenderExclusions` | `registry` over Defender `Exclusions\{Paths,Extensions,Processes}` | exclusion entries |
| `ScheduledTasks` | `glob` over `C:\Windows\System32\Tasks\**` | `Task1`, `MicrosoftEdgeUpdateTask<6-8>` |
| `HashHits` | `glob` over `HashGlobs` + `hash().SHA256` | the six known SHA-256 values |
| `KnownPaths` | existence check | `C:\Windows\Temp\ranchserv.jpg`, `C:\Program Files\Common Files\scvhost.exe` |
| `Network` | `netstat()` | connection to `C2IP` |

## SilverFox.Truesight.Driver

| Name | Default |
|---|---|
| `DriverHash` | `1db3ff6e4c3a22a8c34c05328de28e076564166d06fc8cb8ba00d2276c414f3a` |
| `DriverGlobs` | `C:\Windows\Temp\*.sys`, `C:\Windows\Temp\*.jpg` |

`Service` returns the `TCLService` key verbatim (ImagePath included); `DriverFiles` hashes candidate files.

Remember: `TrueSight.sys` is a legitimate Adlice RogueKiller component. A hash hit only becomes malicious in
context — the service image path (`ranchserv.jpg`) is the signal to correlate with.

## KAPE targets

`SilverFoxTriage.tkape` collects the dropped files, task XML files, Defender and PowerShell operational logs and
`C:\Users\Public\*`. `SilverFoxRegistry.tkape` collects the hives needed to check the registry indicators offline
(SOFTWARE, SYSTEM, SAM, SECURITY, DEFAULT, NTUSER.DAT, UsrClass.dat).
