# 4 プラグイン構成の共通 CLI 仕様と Phase 1.5／Phase 2 実行計画

状態: 完了

本書は、`skills4agy` の 4 プラグイン構成（PR #20 `34b9b68` 反映済み）において、Phase 1.5 の Hook 新設と Phase 2 のバイナリ移行が衝突しないように定める共通 CLI 仕様、品質ゲートとの整合策、配布方針、および進行計画を記録する。
意思決定の経緯と却下案は `docs/decision-records.md` の `ADR-CLI-01` および `ADR-BIN-01` を参照する。

## スコープ境界と反復打ち切り条件

- **主軸**：共通 CLI 仕様の確定、Phase 1.5（`PreInvocation` Teamwork 反復上限ガード）の実装とローカル検証、および PR 作成前の Phase 2 判断（`pretool_guard.py` 遅延 import 検証、`FU-001` 方針整理、`audit_context_metrics` Rust 最小 PoC の Go / No-Go 判定）。
- **非対象**：既存 `pretool_guard.py` の個別難読化構文の追加対応（`FU-002`）、`slop_lint.py` のバイナリ置換、自動アップデータ常駐機構の本実装。
- **反復上限**：主軸外の周辺課題や既存部品の修正ループは最大 2 ラウンドまでとし、3 ラウンド目に入る前に打ち切りを判断する。
- **切り出し先**：主軸外または反復上限に達した残課題は `docs/deferred-followups.md` へ切り出す。

## 4 プラグイン配下のスクリプト分類と Phase 2 対象

### 共有ランタイム（`shared/`）

`sync_shared_runtime.py` は改行正規化（CRLF から LF への変換）後に SHA-256 を照合するため、コンパイル済みバイナリは同期対象へ含めない。
Phase 2 で共有するネイティブロジック（秘密マスク、JSONL 走査、Teamwork 親チェーン解決）は、単一の Rust ワークスペース内で結合して 1 本のマルチコールバイナリ `skills4agy-core` へ集約する。

| 原本パス | 行数 | 同期先プラグイン | 負荷分類 | Phase 2 方針 |
| --- | ---: | --- | --- | --- |
| `shared/decision1_runtime/decision_common.py` | 165 | 全 4 プラグイン | API 補助ライブラリ | Python 維持 |
| `shared/decision1_runtime/decision_hygiene.py` | 209 | 全 4 プラグイン | 共通衛生ライブラリ | Python 維持（規則をネイティブとパリティ同期） |
| `shared/decision1_runtime/run_decisions.py` | 1,044 | 全 4 プラグイン | API 待ち支配 | Python 維持 |
| `shared/audit_runtime/argparse_flag_audit.py` | 758 | `agy-core`、`agy-quality-gate` | 低頻度監査ライブラリ | Python 維持（静的スキーマ読込実装済み） |

### プラグイン固有スクリプト（既存 25 本と新設 1 本）

| プラグイン | スクリプトパス | 行数 | 負荷分類 | 実測中央値 | Phase 2 判定 |
| --- | --- | ---: | --- | --- | --- |
| `agy-quality-gate` | `scripts/pretool_guard.py` | 6,303 | 高頻度フック（`PreToolUse`） | 133.5 ms（直接）／150.4–157.8 ms（`cmd /c`）、最適化試算 69.3 ms（`cmd /c`） | Python 維持（遅延 import と `.pyc` 分離＋`FU-001` を別 PR で実施） |
| `agy-quality-gate` | `scripts/teamwork_iteration_guard.py`（Phase 1.5 新設） | 1,049 | 高頻度フック（`PreInvocation`） | 47.7 ms（直接）／61.5 ms（`cmd /c` 通常）、73.5 ms（`cmd /c --dry-run`）、77.3 ms（`cmd /c` 18 件走査） | Python 維持（G1 基準 100 ms 未満を達成、差し替え可能仕様を維持） |
| `agy-core` | `skills/session-context-audit/scripts/audit_context_metrics.py` | 2,302 | 重量ローカル走査 | 5.0–7.7 s（`--no-full-lookup`）／5.86–6.0 s 温、33.0–62.0 s 冷（full） | 現時点 No-Go 保留（ROI 不足、必要時は先に純 Python 並列化を検討） |
| `agy-core` | `skills/session-log-search/scripts/search_session_logs.py` | 1,779 | 重量ローカル走査 | 3.0–3.1 s 温、8.0 s 冷（`rg`）／3.8–4.3 s（`--no-rg`） | 有力候補（次点） |
| `agy-quality-gate` | `skills/repo-drift-audit/scripts/preflight_drift.py`（`drift_repo.py`、`drift_format.py` 含む） | 2,675 計 | 重量ローカル走査 | 2.28–2.36 s（110 ファイル規模） | 条件付き候補（AST 突合部は Python 維持かスキーマ化） |
| `agy-spec-writing` | `skills/japanese-tech-writing/scripts/slop_lint.py`（`slop_diff.py`、`markdown_visibility.py`、`markdown_bold.py` 含む） | 7,555 計 | ローカル走査 | 単発 152.4–159.1 ms／全リポ一括差分 387–425 ms | Python 維持（`check_hygiene.py` の `importlib` 依存と上流追従性） |
| `agy-quality-gate` | `skills/codebase-contract-extract/scripts/discover_contract_scope.py` | 674 | 低頻度監査 | 97.1–98.2 ms | Python 維持 |
| `agy-core` | `skills/session-handoff/scripts/triage_transcript_decision1.py` | 1,199 | API 待ち支配 | 未計測 | Python 維持 |
| `agy-quality-gate` | `skills/invariant-gate/scripts/check_invariants_decision1.py` | 1,384 | API と `git` 待ち支配 | 未計測 | Python 維持 |
| `agy-quality-gate` | `skills/pr-review-triage/scripts/pr_ops.py` 他 3 本 | 5,124 計 | API と `gh`／`git` 待ち支配 | 未計測 | Python 維持 |
| `agy-quality-gate` | `skills/repo-drift-audit/scripts/screen_drift_decision1.py` | 2,201 | API 待ち支配 | 未計測 | Python 維持 |
| `agy-quality-gate` | `skills/test-suite-pruning/scripts/screen_tests_decision1.py` | 772 | API 待ち支配 | 未計測 | Python 維持 |
| `agy-core` | `skills/plugin-authoring/scripts/` 配下 6 本 | 5,692 計 | 低頻度監査と開発基盤 | `check_hygiene.py` 0.99–1.03 s | Python 維持 |
| `agy-web-cloud` | 固有実行スクリプトなし（`decision1` 同期 3 本のみ） | 0 | API 待ち支配 | 未計測 | Python 維持 |

## 言語非依存の共通 CLI 仕様

### 共通ベース規約

- **文字コードと改行**：標準入出力、標準エラー、出力ファイルはすべて UTF-8（BOM なし）および LF 改行に統一し、Windows の `cp932` 環境でも例外終了させない。
- **厳格 JSON 出力**：標準出力の機械可読 JSON は `NaN` と `Infinity` を拒否する厳格 JSON とし、診断や警告は標準エラーへ分離する。
- **フラグ規約**：新規フラグは `--kebab-case` の長形式のみとし、`argparse` の暗黙短縮マッチに依存しない。
- **自己記述メタフラグ**：全対象 CLI はネットワーク通信やファイル書込を伴わない `--version`、`--help`、`--cli-schema`（終了コード `0`）を実装する。
- **秘密情報マスク**：出力テキストは切り詰めや分割の前に `decision_hygiene.py` 相当の共通規則（URL エンコード済み実値を含む）でマスクする。
- **パイプ切断とパス境界**：`BrokenPipeError`、`EPIPE`、Windows の `EINVAL` でスタックトレースを出さずに安全終了し、信頼パス境界ではシンボリックリンクと Windows リパースポイントを拒否する。
- **シム切替変数**：Phase 2 のシム経由実行では `SKILLS4AGY_BACKEND=auto|native|python`（既定 `auto`）により実装切替と A/B 比較を可能にする。

`--cli-schema` の標準出力は以下の JSON 形式とする。

```json
{
  "schema_version": 1,
  "name": "teamwork_iteration_guard",
  "version": "0.8.2",
  "kind": "hook",
  "root_flags": [
    "--artifact-dir",
    "--brain-root",
    "--cli-schema",
    "--conversation-id",
    "--dry-run",
    "--hard-max-rounds",
    "--help",
    "--invocation-num",
    "--max-invocations",
    "--soft-max-rounds",
    "--state-dir",
    "--teamwork",
    "--transcript",
    "--version"
  ],
  "subcommands": {}
}
```

### Lifecycle Hook 系仕様（`PreToolUse` と `PreInvocation`）

- **標準入力**：Antigravity 公式の camelCase protojson を受け取る。
- **標準出力**：`PreToolUse` は `{"decision": "allow"|"deny"|"ask"|"force_ask", "reason": "..."}`、`PreInvocation` は継続時 `{}` または `{"injectSteps": [...], "terminationBehavior": ""}`、停止時 `{"injectSteps": [{"errorMessage": {"userMessage": "..."}}], "terminationBehavior": "terminate"}` を出力する。
- **終了コード**：正常判定および入力不正や内部障害時のフェイルセーフ降格（`PreToolUse` は `ask`、`PreInvocation` は `{}`）はいずれも `0` とし、CLI フラグ構文誤りのみ `2` を返す。
- **標準エラー**：秘密値をマスクした単一行診断（`<tool_name>: <summary>`）のみ出力する。

### ローカル走査と監査 CLI 系仕様

- **標準出力**：`--format json` 時は厳格 JSON オブジェクト 1 件のみ出力し、既存呼び出し元（`audit_skills_weekly.py` 等）とのトップレベルキー互換を維持する。
- **標準エラー**：`--format json` 時のエラーは `{"status": "error", "exit_code": <int>, "code": "<UPPER_SNAKE>", "error": "<masked>"}`、非 JSON 時は `ERROR [<CODE>]: <masked>` で出力する。
- **終了コード**：`0` は正常完了（`--help`、`--version`、`--cli-schema` を含む）、`1` は検査違反または実行時外部エラー、`2` は引数や入力検証エラー（未知フラグ、ファイル不在、`.env` や秘密パス遮断、非 UTF-8 入力）、`3` は予期しない内部エラー、安全ブロック、パイプ中断とする。

### 呼び出し口構造（`hooks.json` と `SKILL.md`）

Windows の `hooks.json` 実行シェル（`cmd /c`）がスラッシュ区切りの相対バイナリパスを拒否し、`check_plugin.py` がバックスラッシュと `$PLUGIN_ROOT` を禁止して実ファイル存在を要求するため、Phase 1.5 と Phase 2 ともに **既存 `.py` を薄いシム（自動フォールバック付き）として維持する方式** を採用する。
`hooks.json` は `"command": "python scripts/<hook>.py"`、`SKILL.md` は現行の `python "$HOME/.gemini/config/skills4agy/plugins/.../scripts/<tool>.py"` を変更せず維持する。

## Phase 1.5 `PreInvocation` Teamwork 反復上限ガード確定仕様

- **配置先**：`plugins/agy-quality-gate/scripts/teamwork_iteration_guard.py`（および `test_teamwork_iteration_guard.py`、`teamwork_iteration_guard.cli-schema.json`）。
- **`hooks.json` 登録**：`plugins/agy-quality-gate/hooks.json` へトップレベルキー `teamwork-iteration-guard` を独立追加し、フラット配列 `PreInvocation` に `{"type": "command", "command": "python scripts/teamwork_iteration_guard.py", "timeout": 5}` を設定する。
- **軽量起動制約**：`urllib`、`run_decisions.py` 等の重いモジュールをトップレベルで import せず、`decision_hygiene.py` の最小機能または標準ライブラリのみで動作させる。
- **監視対象判定**：`conversationId`、`transcriptPath`、`artifactDirectoryPath` から `brain` ルートを解決し、自身が `teamwork` または `teamwork_orchestrator`（親の `.system_generated/subagents/<id>.json` の `subagentDescriptor.typeName` が `teamwork` または `teamwork_orchestrator`、もしくは直下に `teamwork_reviewer` 等の検証系サブエージェントを持つオーケストレータ会話）である場合にのみ発動する。
  非 Teamwork 会話では即座に `{}` を返す。
- **反復カウント基準（O(1) 計測）**：`transcript.jsonl` 全文を毎ターン再走査せず、`<brain>/<conversationId>/.system_generated/subagents/*.json` の一覧から検証系サブエージェント（`teamwork_reviewer`、`teamwork_challenger`、`teamwork_auditor`）の生成数から算出した検証ラウンド数を計測し、入力 JSON の `invocationNum` を補助上限として併用する。
- **2 段階制御（既定値、フラグや環境変数で上書き可能）**：軟上限と硬上限の 2 段階で制御する。
  - **軟上限（既定：検証ラウンド `> 2`、`--soft-max-rounds` 既定 `2`）**：`ADR-SCOPE-01` と `scope-and-iteration-guard.md` に沿って主軸外課題の `docs/deferred-followups.md` 切り出しを促す `systemMessage` を 1 ラウンドにつき重複抑制しつつ注入し、`terminationBehavior: ""` で続行する。
  - **硬上限（既定：検証ラウンド `> 4` または `invocationNum >= 80`、`--hard-max-rounds` 既定 `4`、`--max-invocations` 既定 `80`）**：`errorMessage` と `terminationBehavior: "terminate"` を返して暴走ループを停止する。
- **状態永続化**：重複警告の抑止と増分追跡のための状態ファイルは `PLUGIN_ROOT` へ一切書かず、`PLUGIN_DATA`（設定時）、未設定時は `artifactDirectoryPath`、それも無効な場合は OS 一時領域の優先順で `conversationId` 単位の極小 JSON を配置する。
  読み書き前後でシンボリックリンクとリパースポイントを拒否し、一時ファイルからの原子的置換で書き込む。
  - 補足：`hooks.md` では `PLUGIN_DATA` がインストール済みプラグイン向けと記載されており、`plugins.json` のローカルパス登録で常時設定されるかは未検証のため、未設定時フォールバックを必須仕様とする。

## 既存品質ゲートと不変条件への対策

| 対象 | 影響 | 対策 |
| --- | --- | --- |
| `pretool_guard.py` | シムが子プロセス起動するネイティブバイナリは `PreToolUse` の監視外となる。`TRUSTED_SCRIPT_DIR_OPTS` にないパス引数を追加すると保護が抜ける | シム自身が実行前に (1) バイナリと親ディレクトリ鎖の非リパースポイント検証、(2) Git 追跡 `shared/native_manifest.json` のピン留め SHA-256 検証をフェイルクローズで実施する。Phase 2 でパス系フラグを新設変更しない |
| `check_plugin.py` と `.github/workflows/ci.yml` | ネイティブソースやマニフェストを `scripts/` 外へ置くと `--version-base` 検知から漏れる | `native/` や `shared/native_manifest.json` 変更時に対象プラグインのバージョン更新を要求するよう `VERSIONED_CONTENT_PATHS` と `ci.yml` の `changes` ジョブを拡張する |
| `check_hygiene.py` | `.rs` や `.toml` が `TEXT_EXTS` と `py_compile` の対象外となる | `slop_lint.py` は Python 維持。Phase 2 導入時に `TEXT_EXTS` へ `.rs` と `.toml` を追加し、CI へ `cargo check --locked` と `cargo clippy --locked` の条件付きジョブを追加する |
| `argparse_flag_audit.py`、`audit_skills_weekly.py`、`drift_repo.py` | シムから `ArgumentParser` を外すと偽陽性、`.py` 廃止で盲点になる | 3 層検査へ移行する。(1) Git 追跡の `.cli-schema.json` を静的優先読込（未配置時は従来どおり Python AST へフォールバック）、(2) 単体テストでライブ `--cli-schema` との完全一致を検証、(3) Python とネイティブ双方へゴールデン入出力パリティ試験を実行する |
| `run_all_tests.py` | ネイティブ単体テストを自動収集しない | ゴールデン入出力契約テストを `test_*_contract.py` として配置し、`ubuntu-latest` と `windows-latest` の双方で Python とネイティブのデュアルラン一致を自動検証する |
| `.agents/invariants.json` | `PRG-001` と `PRG-002` の `path_globs` が `search_session_logs.py` 固定 | `search_session_logs` を移行する際にネイティブソースを `path_globs` へ追加し、代表ケースをゴールデンフィクスチャ化する |

## Phase 2 の Go / No-Go 基準、配布方針、撤退条件

### Go / No-Go 定量基準

1. **G1（Hook 系の Python 先行最適化と `FU-001` 順序）**：`pretool_guard.py` は先に遅延 import（`run_decisions` と `argparse`）およびモジュール分離を実施したうえで計測し、実 Hook 経路のウォーム p95 が 100 ms 以上、かつ `FU-001` 完了後である場合に限りネイティブ移植を検討する。
2. **G2（走査系の実測ボトルネック）**：実データ母集団でウォーム中央値 2.0 秒以上またはコールド 5.0 秒以上、ローカル CPU／I/O 比率 70% 以上、かつネイティブ PoC で 5 倍以上の高速化（またはウォーム中央値 500 ms 以下）を達成すること。
3. **G3（運用と品質の非退行）**：`SKILL.md` と `hooks.json` の互換 100%、両 OS でのゴールデンパリティ 100%、未取得時の Python 自動フォールバック動作、Git へのバイナリ直接コミット 0 件を満たすこと。

### 配布とキャッシュ配置方針

バイナリの Git 直接コミットおよび Git LFS は却下し、**GitHub Releases ＋明示取得＋作業ツリー外キャッシュ＋Python 自動フォールバック** を採用する。
格納先は本番クローン `~/.gemini/config/skills4agy` の外へ分離し、優先順を (1) `SKILLS4AGY_BIN_DIR`、(2) `PLUGIN_DATA/bin/<version>/<os>-<arch>/`、(3) OS 標準ユーザーキャッシュ（Windows：`%LOCALAPPDATA%/skills4agy/bin/<version>/windows-x86_64/`、Linux：`${XDG_CACHE_HOME:-~/.cache}/skills4agy/bin/<version>/linux-x86_64/`）とする。
Hook 実行中の暗黙ネットワーク通信は禁止し、取得は明示コマンド（例：`fetch_native_bin.py`）または開発者向けローカルビルド（`cargo build --release`）に限定する。
言語は `rust-release-distribution` 資産との親和性、ReDoS 耐性を持つ `regex` クレート、並列 JSONL 解析性能、および既存 CI の Linux／Windows マトリクス構成から **Rust を第一推奨** とする。

### 最小 PoC スコープと撤退条件

最小 PoC の対象は、単一 Rust バイナリ `skills4agy-core` 上の `audit-context-metrics` オフライン集計経路のみ（`--classify-decision1` は Python 残置）とし、`audit_context_metrics.py` のシム化とデュアルランパリティ試験までを範囲とする。
以下のいずれかに該当した時点で Phase 2 を撤退し、Python 維持へ戻す。

- 700 MB 級ローカルログ母集団で高速化倍率が 4 倍未満、またはウォーム中央値が 1.0 秒を超過した場合。
- `test_audit_context_metrics.py` およびゴールデンパリティ試験の差分解消が 2 ラウンド以内で収束しない場合。
- CI 実行時間の増分が PR あたり 5 分を超える場合、または Windows 環境でゼロ設定 `git pull` とフォールバック運用を安定維持できない場合。

## PR 前 Phase 2 判断結果と PR 分割（`ADR-BIN-02`）

- **`pretool_guard.py` 遅延 import と `.pyc` 分離検証**：一時コピーによる非破壊実測で `cmd /c` 経由のウォーム中央値が 150.4 ms から 69.3 ms、p95 が 160.9 ms から 96.5 ms（G1 基準 100 ms 未満）へ短縮されることを確認した。
  Hook 系 2 本はいずれも Python 維持とし、ネイティブ移植は行わない。
- **`FU-001` 方針**：許可コマンドの厳格ホワイトリスト化ではなく、動的実行シンク、間接呼び出し、および文字列難読化リテラルの 3 構文クラスを一括で `force_ask` 化する不変条件チェックと既知限界の `REVIEW.md` 明文化（案 A）を採用する。
- **`audit_context_metrics` Rust 最小 PoC**：ウォーム 5.86 秒（CPU 比率 97.2%）は技術基準 G2 の前提を満たすが、Hook 系が Rust 不要となった状況で手動監査 CLI 1 本のためだけに Rust 配布基盤と 2 言語パリティ保守を導入する費用対効果が低いため、現時点は **No-Go（保留）** とする。
- **PR 構成**：本ブランチは Phase 1.5 単独 PR（PR A）として切り出し、`pretool_guard.py` の遅延 import と `.pyc` コア分離（`FU-003`）および `FU-001` 案 A の実装は後続の別 PR（PR B）へ分離する。

## 実行計画チェックリスト

- [x] 4 プラグイン全スクリプトの棚卸し、ホットパスおよび重量走査系の実測、CLI 仕様と Phase 2 Go / No-Go 基準の確定（`ADR-CLI-01`、`ADR-BIN-01`、本書）
- [x] **Phase 1.5 実装**：`plugins/agy-quality-gate/scripts/teamwork_iteration_guard.py`、`.cli-schema.json`、`test_teamwork_iteration_guard.py`、`hooks.json` 更新、`plugin.json` バージョン更新、および `argparse_flag_audit.py` の `.cli-schema.json` 優先読込対応（必要に応じて `shared/` 同期）を実施する
- [x] **Phase 1.5 ローカル検証（PR 未作成）**：`sync_shared_runtime.py --check`、`check_plugin.py --version-base origin/main`、`check_hygiene.py`、`run_all_tests.py`、および `PreInvocation` 応答時間の実測を通過させる
- [x] **PR 前 Phase 2 判断 (1)**：`pretool_guard.py` の遅延 import 最適化（`run_decisions` と `argparse` の遅延化等）の効果を検証する
- [x] **PR 前 Phase 2 判断 (2)**：`docs/deferred-followups.md` の `FU-001`（`is_teamwork=True` 経路のフェイルクローズ化）の方針を整理する
- [x] **PR 前 Phase 2 判断 (3)**：`audit_context_metrics` Rust 最小 PoC の Go / No-Go 判断（実施可否および実施時の実測評価）を行い、PR 構成（Phase 1.5 単独 PR か統合か）を決定する
