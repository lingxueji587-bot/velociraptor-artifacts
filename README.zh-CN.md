# velociraptor-artifacts

[![ci](https://github.com/lingxueji587-bot/velociraptor-artifacts/actions/workflows/ci.yml/badge.svg)](https://github.com/lingxueji587-bot/velociraptor-artifacts/actions/workflows/ci.yml)

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

面向 **SilverFox / ValleyRAT** 主机排查的 Velociraptor 工件与 KAPE 目标文件 —— 与
[silverfox-sweep](https://github.com/lingxueji587-bot/silverfox-sweep) 相同的检查项，打包给已经在用
Velociraptor 或 KAPE 的应急人员。

## 内容

| 路径 | 说明 |
|---|---|
| `artifacts/SilverFox.Host.Triage.yaml` | 单个客户端工件，含 8 个 source：服务、Micrkusite 注册表、Run 键、Defender 排除项、计划任务、哈希命中、已知路径、网络 |
| `artifacts/SilverFox.Truesight.Driver.yaml` | BYOVD 检查：`TCLService` 服务 + `TrueSight.sys` 驱动哈希（镜像位于 `C:\Windows\Temp\ranchserv.jpg`） |
| `targets/SilverFoxTriage.tkape` | KAPE 目标：落盘文件、计划任务文件、Defender / PowerShell 事件日志、Public 目录 |
| `targets/SilverFoxRegistry.tkape` | KAPE 目标：SOFTWARE / SYSTEM / SAM / SECURITY / DEFAULT / NTUSER.DAT / UsrClass.dat |
| `iocs/iocs.json` | 工件引用的指标（哈希、路径、注册表、服务、任务模式、C2） |
| `tests/test_artifacts.py` | 静态测试：YAML 结构、source 查询、正则编译、IOC 一致性、KAPE 语法 |

## 快速开始

Velociraptor（客户端，只读 —— 仅注册表、文件、netstat）：

```powershell
# 配合你自己的 server 配置 / definitions 目录
velociraptor.exe --definitions artifacts query "SELECT * FROM Artifact.SilverFox.Host.Triage()"
velociraptor.exe --definitions artifacts query "SELECT * FROM Artifact.SilverFox.Truesight.Driver()"
```

或把 YAML 复制到你的 Velociraptor 工件定义里，在 GUI 里发起 hunt / collection。

KAPE：把 `targets/*.tkape` 复制到 `KAPE\Targets` 目录，加入目标集即可。

## 检测覆盖

| 工件 source | 查找内容 | sweep ID |
|---|---|---|
| `Services` | `TCLService`；镜像为非常规二进制扩展名的服务（`.jpg`、`.png` 等） | SF-SVC-001, SF-SVC-002 |
| `MicrkusiteRegistry` | `HKCU\Software\Micrkusite`（ehost*、dint、assion、ftime） | SF-REG-001 |
| `RunKeyPersistence` | Run/RunOnce 下名称含 `*SecurityHealth*` 的值 | SF-REG-002 |
| `DefenderExclusions` | Defender 排除项注册表键 | SF-REG-003 |
| `ScheduledTasks` | `Task1`、`MicrosoftEdgeUpdateTask[a-z0-9]{6,8}` | SF-TASK-001, SF-TASK-002 |
| `HashHits` | 在哈希扫描 glob 中命中 6 个已知银狐样本 SHA-256 | SF-FILE-001 |
| `KnownPaths` | `C:\Windows\Temp\ranchserv.jpg`、`C:\Program Files\Common Files\scvhost.exe` | SF-FILE-002 |
| `Network` | netstat 中连向 `8.218.106.149` 的连接 | SF-NET-001 |

## 说明

- 只读。工件不读内存、不写磁盘、不执行主机上的任何文件。
- `TrueSight.sys` 是 Adlice RogueKiller 的合法组件：哈希命中只是线索，不是结论。请与 `TCLService`
  的服务镜像路径（`ranchserv.jpg`）关联分析，不要仅凭哈希封禁该驱动。
- `HashHits` 会遍历配置的 glob；大端点请按实际目录调整 `HashGlobs`。
- 原始研究中的受害 IP 统计**不在**本仓库中。

## 测试

```bash
pip install pyyaml
python -m unittest discover -s tests -v
```

## 范围

仅用于防御性排查。指标来自公开的银狐 / ValleyRAT 研究；不包含样本二进制。

## 许可证

Apache-2.0 — [LICENSE](LICENSE)。
