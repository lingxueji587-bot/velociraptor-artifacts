# velociraptor-artifacts（日本語）

[![ci](https://github.com/lingxueji587-bot/velociraptor-artifacts/actions/workflows/ci.yml/badge.svg)](https://github.com/lingxueji587-bot/velociraptor-artifacts/actions/workflows/ci.yml)

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

**SilverFox / ValleyRAT** のホスト調査向け Velociraptor アーティファクトと KAPE ターゲット集 ——
[silverfox-sweep](https://github.com/lingxueji587-bot/silverfox-sweep) と同じ検査項目を、すでに
Velociraptor や KAPE を使っているインシデント対応者向けにパッケージしたもの。

## 内容

| パス | 説明 |
|---|---|
| `artifacts/SilverFox.Host.Triage.yaml` | 8 つの source を持つクライアントアーティファクト：サービス、Micrkusite レジストリ、Run キー、Defender 除外、スケジュールタスク、ハッシュ一致、既知パス、ネットワーク |
| `artifacts/SilverFox.Truesight.Driver.yaml` | BYOVD 検査：`TCLService` サービス + `TrueSight.sys` ハッシュ（イメージは `C:\Windows\Temp\ranchserv.jpg`） |
| `targets/SilverFoxTriage.tkape` | KAPE ターゲット：ドロップされたファイル、タスクファイル、Defender / PowerShell イベントログ、Public フォルダ |
| `targets/SilverFoxRegistry.tkape` | KAPE ターゲット：SOFTWARE / SYSTEM / SAM / SECURITY / DEFAULT / NTUSER.DAT / UsrClass.dat |
| `iocs/iocs.json` | アーティファクトが参照する指標（ハッシュ、パス、レジストリ、サービス、タスク、C2） |
| `tests/test_artifacts.py` | 静的テスト：YAML 構造、source クエリ、正規表現コンパイル、IOC 整合性、KAPE 構文 |

## クイックスタート

Velociraptor（クライアント、読み取り専用 —— レジストリ、ファイル、netstat のみ）:

```powershell
# 自分の server 設定 / definitions ディレクトリを使う
velociraptor.exe --definitions artifacts query "SELECT * FROM Artifact.SilverFox.Host.Triage()"
velociraptor.exe --definitions artifacts query "SELECT * FROM Artifact.SilverFox.Truesight.Driver()"
```

YAML を Velociraptor のアーティファクト定義にコピーし、GUI から hunt / collection を実行してもよい。

KAPE：`targets/*.tkape` を `KAPE\Targets` にコピーしてターゲットセットに追加する。

## 検出カバレッジ

| Artifact source | 探すもの | sweep ID |
|---|---|---|
| `Services` | `TCLService`；非バイナリ拡張子（`.jpg`、`.png` など）のサービスイメージ | SF-SVC-001, SF-SVC-002 |
| `MicrkusiteRegistry` | `HKCU\Software\Micrkusite`（ehost*、dint、assion、ftime） | SF-REG-001 |
| `RunKeyPersistence` | Run/RunOnce のうち名前に `*SecurityHealth*` を含む値 | SF-REG-002 |
| `DefenderExclusions` | Defender 除外キー | SF-REG-003 |
| `ScheduledTasks` | `Task1`、`MicrosoftEdgeUpdateTask[a-z0-9]{6,8}` | SF-TASK-001, SF-TASK-002 |
| `HashHits` | ハッシュスキャン glob で 6 つの既知 SHA-256 に一致 | SF-FILE-001 |
| `KnownPaths` | `C:\Windows\Temp\ranchserv.jpg`、`C:\Program Files\Common Files\scvhost.exe` | SF-FILE-002 |
| `Network` | netstat で `8.218.106.149` への接続 | SF-NET-001 |

## 補足

- 読み取り専用。メモリを読む、ディスクに書く、ホスト上のファイルを実行する、のいずれもしない。
- `TrueSight.sys` は Adlice RogueKiller の正規コンポーネント：ハッシュ一致は手掛かりであり結論ではない。
  `TCLService` のサービスイメージパス（`ranchserv.jpg`）と関連付けて判断し、ハッシュだけでブロックしないこと。
- `HashHits` は設定された glob を走査する；大規模な端末では `HashGlobs` を実環境に合わせて調整する。
- 元の調査の被害 IP 統計はこのリポジトリに**含まれない**。

## テスト

```bash
pip install pyyaml
python -m unittest discover -s tests -v
```

## 範囲

防御的な調査用。指標は公開された SilverFox / ValleyRAT 研究に基づく。サンプルバイナリは含まない。

## ライセンス

Apache-2.0 — [LICENSE](LICENSE)。
