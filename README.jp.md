<div align="center">

# maya-scene-kit

Mayaを起動せず、ライセンスも消費せずに`.mb`および`.ma`シーンを検疫・一括パス操作できるツールキット

[English](./README.md) | 日本語

[![Releases](https://img.shields.io/github/v/release/yamahigashi/MayaSceneKit?label=Download&logo=github)](https://github.com/yamahigashi/MayaSceneKit/releases)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20x64-blue)](https://github.com/yamahigashi/MayaSceneKit/releases)
[![Python](https://img.shields.io/badge/python-3.7%2B%20abi3-3776AB?logo=python&logoColor=white)](./docs/python_usage.md)
[![License](https://img.shields.io/github/license/yamahigashi/MayaSceneKit)](./LICENSE)

</div>

`maya-scene-kit`は、Maya本体、`mayapy`ランタイム、Mayaライセンスを必要とせずに、`.mb`および`.ma`形式のMayaシーンファイルを検疫、調査、変換、書き換えるためのスタンドアロンツールキットです。

外注や協力会社から受け取ったシーンを開く前に安全性を検査したい場合や、プロジェクト移管やドライブ変更に伴って大量のバイナリ`.mb`の参照パスを一括修正したい場合に、デスクトップGUI、CLI、Pythonパッケージの3つの入り口から数秒で安全に処理できます。

![MayaSceneKit GUI](docs/assets/Screenshot_71.png)

---

## Mayaを起動せずに処理

従来のCGパイプラインでは、シーンの参照パスを確認したり不要な`scriptNode`を除去したりするだけでも、毎回`mayapy`やMayaバッチを起動する必要がありました。この運用には、フローティングライセンスの消費、起動待ちによる時間的損失、未知のシーンを読み込んだ瞬間に内部スクリプトが発火するリスクが伴います。`maya-scene-kit`は、ノード知識を内蔵したRust製の静的解析エンジンとして動作するため、これら3つの制約を受けずに作業を進められます。

- Mayaランタイムとライセンスが不要: Mayaがインストールされていない確認用PC、ファイルサーバー、ヘッドレスなCI/CDランナー上でも単体で起動します。標準的なMayaノードのスキーマもバイナリに内蔵しているため、外部ランタイムへの依存がありません。
- 開く前の静的検疫: 未知のシーンをMayaで開くと、埋め込まれた`scriptNode`などがその瞬間に実行されるおそれがあります。`maya-scene-kit`はシーン内のコードを一切実行せず、`.ma`、`.mb`、およびそれらが参照するシーンの構造だけを解析するため、Mayaへ読み込む前に不審なスクリプトを検出して除去できます。
- バイナリ`.mb`と`.ma`への直接パス操作: テキスト形式の`.ma`だけでなくバイナリ形式の`.mb`からもリファレンスとテクスチャパスを直接抽出し、シーン全体を再シリアライズせず該当箇所のみを書き換えます。

---

## 主なワークフロー

### 1. シーン検疫とクリーンアップ: `audit`と`clean`

外部納品データや出所不明な`.mb`・`.ma`ファイルを、Mayaへ読み込む前にトリアージします。

- 実行を伴わない静的コード監査: 内蔵ポリシーおよび任意の`--rule`マーカーに基づき、実行可能なシーン要素を検査します。標準内蔵プロファイルは`script`、`expression`、`renderGlobals`ノードを対象とし、デフォルトでリファレンス先シーンも再帰的に検査します。
- `allowlist.json`によるハッシュベースの許可リスト: Autodesk標準の`LookdevXUIConfigurationScriptNode`など既知ノードを初期許可する`allowlist.json`を同梱しています。GUI上からも確認済みスクリプトのSHA-256ハッシュを登録できるため、既知の無害なノードによる誤検知を抑えつつ実運用を回せます。
- スクリプト除去とステージング: CLIやPythonでスクリプトノードを除去できるほか、GUIではコード全文を確認しながら複数ファイルのクリーンアップをステージングし、再監査の結果を確かめてから一括保存できます。

### 2. 外部参照・テクスチャパスの一括管理: `paths`と`replace`

大量の`.mb`・`.ma`ファイルに散らばるパスの確認と、納品・移管時のパスのつなぎ直しであるリパス作業をMayaなしで進めます。

- パス一覧の抽出: シーン参照パスおよび`file`、`psdFileTex`、`movie`などの`fileTextureName`系アセットパスを、単一ファイルまたはフォルダ単位で抽出します。出力形式はテキストとJSONから選べます。
- 対話的リパスとアセット収集: CLIでフォルダ内のパスプレフィックスを一括置換できるほか、GUIでは次の操作を行えます。
  - リテラルおよび`Regex`モードによるBefore/Afterプレビュー付き置換
  - リンク切れとなったMissingファイルの探索
  - 相対パスと絶対パスの相互変換
  - 外部ファイルを指定フォルダへ収集するCollect Files機能
  - パス所有ノードの削除
- バイナリ調査: `inspect`で`.mb`のIFFチャンク構造を調査できます。

---

## インターフェースの比較と選び方

| インターフェース | コマンド・モジュール名 | 主な対象ユーザー | フォルダ一括処理 | 主な特徴 |
| :--- | :--- | :--- | :--- | :--- |
| GUI | `maya-scene-kit-gui` | アーティスト、TA、リードTD | フォルダ自動スキャンと永続キャッシュを内蔵 | Undo/Redo対応の段階的編集、Before/Afterプレビュー、許可リスト管理、リンク切れ探索とファイル収集、保存時バックアップ、日本語・英語・中国語UI対応 |
| CLI | `maya-scene-kit` | Pipeline TD、CI/CD、受入バッチ | `audit`、`paths`、`replace`、`dump`がディレクトリを直接処理 | JSON出力、CIゲートで判定に使える終了コード、`--node-info`や`--allowlist`の指定に対応 |
| Python | `maya_scene_kit` | ツール開発者、DCC連携担当 | スクリプトから制御でき、`audit`は参照先を再帰検査 | 外部Pythonと各世代の`mayapy`のどちらにも導入できるPython 3.7以降共通の単一`abi3` wheel、ZIP展開して`PYTHONPATH`へ追加するだけの運用、Maya `kBeforeOpenCheck`フックへの組み込みに対応 |

---

## クイックスタート

WindowsおよびLinuxで動作するポータブルアーカイブとPython wheelを配布しています。アーカイブにはGUI、CLI、標準の`allowlist.json`が同梱されています。

1. [GitHub Releases](https://github.com/yamahigashi/MayaSceneKit/releases)を開く
2. Windows向けは`maya-scene-kit-vX.Y.Z-windows.zip`、Linux向けは`maya-scene-kit-vX.Y.Z-linux.tar.gz`をダウンロードする
3. 任意のフォルダに展開して実行する。インストーラやMaya環境は不要です

### GUI: 対話的な確認と段階的編集

```powershell
maya-scene-kit-gui.exe
```

基本的な手順は次のとおりです。

1. 対象フォルダを開き、`Auto`を有効にして`.mb`と`.ma`をスキャンします。設定でキャッシュを有効にしている場合、解析結果が保存されるため、2回目以降はキャッシュから速やかに読み込まれます。
2. `Audit`タブで検出されたスクリプトの内容を確認し、必要に応じてクリーンアップのステージングや既知スクリプトの許可登録を行います。
3. `Paths`タブで参照パスとテクスチャパスを一覧確認し、リンク切れ検索、ファイル収集、またはプレビュー付きのパス置換をステージングします。
4. ワークスペース一覧で変更済みのDirty状態のファイルを確認し、選択保存または一括保存を実行します。既存ファイルを上書きする際は、自動バックアップを作成できます。

**パス変数。** `$ASSET_ROOT/...`、`${ASSET_ROOT}/...`、`%ASSET_ROOT%/...` のように
書かれたパスは、設定の「パス変数」で変数を登録すると解決されます。登録されて
いない変数を含む行には `?` の印が付き、その変数名が表示されます。その行を右
クリックすると登録できます。パスの一括変換はこれらの行を変えず、飛ばした件数を
知らせます。

### CLI: バッチ処理とCIパイプライン組み込み

| コマンド | 入力単位 | 用途 |
| :--- | :--- | :--- |
| `audit` | ファイル / ディレクトリ | 内蔵ポリシー、`--rule`マーカー、`--allowlist`に基づき実行可能要素を検疫 |
| `paths` | ファイル / ディレクトリ | `fileTextureName`およびリファレンスパスを抽出。`--kind all\|file\|reference`と`--json`に対応 |
| `replace` | ファイル / ディレクトリ | ファイルおよびリファレンスパスをforensicモードで置換。単体入力には`--out`、ディレクトリ入力には`--out-dir`を指定 |
| `dump` | ファイル / ディレクトリ | `requires`ヘッダとスクリプトノード本文をダンプ出力 |
| `clean` | 単一ファイル | スクリプトノードを除去してforensicモードで保存 |
| `to-ascii` | 単一ファイル | Maya Binary `.mb`をMaya ASCII `.ma`に変換 |
| `inspect` | 単一ファイル | Maya Binary `.mb`のIFFチャンク構造を解析・表示 |

代表的なコマンド例は次のとおりです。

```bash
# 受入フォルダの一括検疫。終了コードは 0 が許可、10 が拒否、20 が要確認
maya-scene-kit audit ./incoming_deliveries --allowlist ./allowlist.json

# フォルダ配下の全シーンからリファレンスパスをJSON形式で抽出
maya-scene-kit paths ./scenes --kind reference --json

# requires と script ノードの内容をテキストに書き出し
maya-scene-kit dump input.mb --out /tmp/scene_dump.txt

# フォルダ配下の全シーンのパスプレフィックスを一括置換して別フォルダへ出力
maya-scene-kit replace ./scenes --rule "V:/dcc=X:/dcc" --out-dir ./scenes_repathed

# 単一ファイルからスクリプトノードを除去
maya-scene-kit clean input.mb output_clean.mb

# .mb から .ma への変換とデコード診断情報のJSON保存
maya-scene-kit to-ascii input.mb output.ma --issues-json /tmp/issues.json

# .mb チャンク構造の調査
maya-scene-kit inspect input.mb --max-depth 2
```

> Tip: 信頼できない未知のシーンを扱う際は、まず`audit`や`dump`から始めてください。書き換え結果を事前に予測しにくい場合は、保存前に差分を確認できるGUI、またはPythonの`preview_replace`と`preview_clean`を利用してください。

### Python: パイプラインとオープン前フックへの組み込み

[GitHub Releases](https://github.com/yamahigashi/MayaSceneKit/releases)の`.whl`を`pip`や`uv`でインストールできます。環境を汚さずに使いたい場合は、wheelをZIP展開して`PYTHONPATH`に追加するだけでも動作します。手順は[docs/python_usage.md](docs/python_usage.md)に記載しています。

```powershell
uv pip install --system .\maya_scene_kit-*.whl
python -c "import maya_scene_kit; print('maya_scene_kit ok')"
```

Mayaやパイプラインツールでシーンを開く前の検疫ゲートは、次のように記述できます。

```python
from maya_scene_kit import audit

report = audit("scene.mb", max_preview=120, allowlist_paths=["allowlist.json"])

if report["blocked_on_uncertainty"]:
    raise RuntimeError("scene requires manual review before open")

if report["disposition"] not in {"allow", "allow_with_notice"}:
    raise RuntimeError(f"audit blocked scene: {report['disposition']}")

# 検疫を通過した場合のみ、Mayaでのオープン・リファレンス読み込み・パブリッシュ処理へ進む
```

他にも`collect_paths`、`preview_replace`、`replace`、`preview_clean`、`clean`、`dump_requires`、`dump_scripts`、`inspect_mb`、`to_ascii`などのAPIを利用できます。Maya起動時に組み込める`MSceneMessage`オープン前チェックコールバックの実装例やAPI詳細は[docs/python_usage.md](docs/python_usage.md)を参照してください。

---

## 安全設計と現在の制限事項

`maya-scene-kit`の検疫と書き換えは、不確実なケースを安全側に倒す保守的な方針で設計されています。実運用へ組み込む前に、次の設計仕様と制限事項を確認してください。

### 設計上の安全ポリシー

- 保守的な`audit`ゲート判定: 解析カバレッジの不足、未知のセマンティクス、パース上限への到達など何らかの事情で不完全な検査となった場合、安全とみなさず`review`または`deny`と判定します。
- シーンからのプラグイン読み込みと外部スクリプト実行の禁止: 設計上、シーン内スクリプトによる`loadPlugin`や`source`の呼び出しは、Maya標準プラグインであっても意図的に`deny`と判定します。環境構築はシーンファイルではなく`Maya.env`、`userSetup`、モジュール、ランチャーなどパイプライン側で行うべきという設計思想に基づきます。詳細は[Loading plugins or sourcing scripts from a scene is denied](docs/advanced_usage.md#loading-plugins-or-sourcing-scripts-from-a-scene-is-denied)を参照してください。

### 現在のスコープと制限事項

- `clean`と`replace`は`forensic`モード限定: 現在、CLIとGUIともに`forensic`モードでのみ動作します。対象バイト範囲の局所的な編集や不完全な`.mb`ツリーの書き換え拒否など安全配慮を行っていますが、調査および実用上の応急対処を目的としているため、Mayaランタイムによる完全な再検証済みリライトを保証するものではありません。
- プロファイルに基づくノード監査範囲: ノード監査は標準内蔵の`script`、`expression`、`renderGlobals`など、実行プロファイルを持つノード種別を対象とします。実行プロファイルを持たないサードパーティ製レンダラ設定ノードやカスタムプラグインノードのコードは監査されません。これらのノードを監査対象に含めるには、`--node-info`でプロファイルを提供してください。詳細は[Audit Model](docs/advanced_usage.md#audit-model)を参照してください。
- パス抽出・置換の対象範囲: 現在`paths`および`replace`が対象とするのは、シーン参照と`file`、`psdFileTex`、`movie`などの`fileTextureName`系属性です。Alembic、GPUキャッシュ、ジオメトリキャッシュなどの別属性パスは抽出・置換できません。

---

## 関連ドキュメント

| ドキュメント | 内容 |
| :--- | :--- |
| [README.md](README.md) | 英語版トップドキュメント |
| [docs/python_usage.md](docs/python_usage.md) | Wheel導入、`pip`不要の展開利用、Python API一覧、Maya `MSceneMessage`オープン前フック実装例 |
| [docs/advanced_usage.md](docs/advanced_usage.md) | CLI全オプション、シンボリックリンク走査仕様、実行モード、Auditモデル詳細、終了コード、`allowlist.json`仕様 |
| [docs/node_info_authoring.md](docs/node_info_authoring.md) | カスタムおよびプラグインノード向け`--node-info` YAMLプロファイルの生成・キュレーション手順 |
| [docs/development.md](docs/development.md) | Rustワークスペース構成、テスト・検証手順、Wheelビルド、リリース手順 |
| [CHANGELOG.md](CHANGELOG.md) | バージョンごとの変更履歴と移行ノート |
| [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) | サードパーティライセンス表記 |
