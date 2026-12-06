# skills4agy

Antigravity セッション向けに機能別の 5 プラグイン（`agy-core`、`agy-pr-review`、`agy-quality-gate`、`agy-spec-writing`、`agy-web-cloud`）を提供するモノレポです。

## 収録内容

### agy-core

全セッション共通の基盤ルール、セッション管理、Devin CLI 委任、Decision 1 API、プラグイン保守をまとめたプラグインです。

#### ルール

| ルール | 読み込まれる状況 |
| --- | --- |
| `external-agent-devin` | Antigravity から外部の Devin CLI を呼び出す際の無料モデル限定と読み取り専用制約 |
| `register-to-skills4agy` | 再利用可能なルールやスキルを新規作成し、5 プラグインへ振り分けて保存、共有する |
| `scope-and-iteration-guard` | 複数段階の開発や改修に着手するとき、自律実行プロンプトを作成するとき、または検証や修正が 2 ラウンド以上に反復するとき |
| `scoped-secret-provisioning` | ユーザーにシークレットや API トークン、パスワードの登録や発行を依頼する |
| `session-phase-split` | 要件定義、設計、実装、テストなどの開発フェーズが切り替わる、または作業が長期化する |
| `subagent-cleanup` | 使い切った非 browser サブエージェントの完了後終了手順 |
| `verify-file-writes` | `write_file` や `edit_file` でマルチバイト文字を含むファイルを大きく更新する、または文書をレビューする |

#### スキル

| スキル | 内容 |
| --- | --- |
| `devin-cli-delegate` | Antigravity の各実行基盤から Devin CLI（ローカル非対話）へ軽量タスクを委任し統合する手順 |
| `gemini-decisions-api` | Gemini Decision 1（Decisions API）による一括確率判定の実装手順とバッチ検証 CLI |
| `plugin-authoring` | `skills4agy` の 5 プラグインにルールやスキルを追加、変更、共有ランタイム同期、構造検査、および週次 SKILL 監査を実行する手順 |
| `session-context-audit` | 過去セッションの transcript.jsonl を横断解析し、コンテキスト消費、キャッシュヒット率、ルール遵守、品質代理指標の前後比較と Decision 1 タスク層別診断を行う手順と CLI |
| `session-handoff` | 現在のセッションを軽量に区切り、Decision 1 による重要ステップ事前選別 CLI を使い、引き継ぎメモと再開プロンプトで次セッションへ渡す手順 |
| `session-log-search` | 過去の会話ログとアーティファクトを外部依存なしで語句検索し、決定や失敗の前後ターンを予算内で時系列に復元する手順 |
| `windows-cli-pitfalls` | Windows 環境（PowerShell と Git Bash）での文字コード、環境変数、引用、gh CLI の罠と回避策 |

### agy-pr-review

PR レビュー指摘トリアージと Devin Review 状態確認をまとめたプラグインです。
`agy-quality-gate` とは独立して Antigravity App 上でオンオフできるため、Devin Review の利用上限に応じて `pr-review-triage` だけを無効化できます。

#### スキル

| スキル | 内容 |
| --- | --- |
| `pr-review-triage` | PR レビュー指摘の実物照合と反証確認による 5 区分トリアージ、収束制御、統合 PR 運用 CLI（`pr_ops.py`）、Decision 1 一次プリラベル CLI、PR 内再発防止策の引き継ぎと `invariant-gate` 連携 CLI、複数セッション分別、未 Resolve スレッド整理、Stage 3 後の Devin Review 状態確認 CLI、および事後検証の手順 |

### agy-quality-gate

PR 前不変条件検査、境界監査、ドリフト監査、CI と配布設計、`PreToolUse`・`PreInvocation` 安全ガードレールをまとめたプラグインです。

#### ルール

| ルール | 読み込まれる状況 |
| --- | --- |
| `library-license` | 外部ライブラリやパッケージを導入する、バージョンを上げる、またはコードを転用する |
| `pre-pr-verification` | PR の作成や更新前に実装結合点、不変条件検査、境界監査、差分との説明整合、および検証証跡の集約を確認する手順 |
| `test-conventions` | テストコードを作成または修正する、またはテストを実施して結果を報告する |

#### スキル

| スキル | 内容 |
| --- | --- |
| `codebase-contract-extract` | 未知ディレクトリの公開シンボル、不変条件、副作用を根拠引用付きで単発抽出する軽量契約調査手順と BFS スコープ探索 CLI |
| `empirical-code-review` | 変更差分を Read-Only プリフライト CLI、非破壊検証、コード横断追跡と反証確認で精査し、構造化レビューレポートを作成する手順 |
| `github-actions-ci` | GitHub Actions で必須チェックを壊さないジョブスキップ、二層 CI と merge_group 対応、ワークフロー構成検査テスト、権限とロック固定、リリース前後検証、定期監査を設計または監査する手順 |
| `invariant-gate` | 任意の Git リポジトリの git diff とルール文書を Gemini Decision 1 で突合し不変条件の違反候補を抽出する汎用検査スキルと CLI |
| `repo-drift-audit` | リポジトリの文書、スキル、テストとコードの乖離や重複を Decision 1 一次スクリーニングと 2 段サブエージェントで監査する手順 |
| `rust-optimization` | Rust コードの計測駆動パフォーマンス最適化、アロケーション削減、ビルド高速化、clippy 厳格化、参照オラクル固定の 2 段階検証ループ手順と補助 CLI |
| `rust-release-distribution` | Rust アプリの安全なリリース配布、Ed25519 署名検証、2 段階鍵ローテーション、フェイルクローズ自己更新、Windows パッケージング罠、リリースランブックの設計手順 |
| `systems-pre-pr-audit` | 常駐システムと複数モジュール境界における有界性、停止順、時間軸、原子性、認可とタイムアウトの PR 前監査 |
| `test-suite-pruning` | 既存テストスイートの保護対象一次フィルタ CLI、履歴と仕様の裏取りに基づく不要テスト削除、重複統合、孤立補助コード掃除の手順 |

### agy-spec-writing

要件定義、仕様書コールドレビュー、日本語技術文書の文体規範とスロップ検査、出力形式判断、ユーザー作業手順書をまとめたプラグインです。

#### スキル

| スキル | 内容 |
| --- | --- |
| `japanese-tech-writing` | 日本語の技術文書と書籍原稿の文章規範、差分検査、スロップリンター |
| `output-format-escalation` | 説明、調査、分析の成果物における表現形式（文章、図、HTML）の選択基準と納品方法 |
| `requirements-definition` | 要件定義書や仕様書のレビュー、協議、決定記録、実装計画への分解を進める手順 |
| `spec-cold-review` | 実装前の仕様書や計画書を履歴ゼロの視点で監査する手順、Heilmeier と TRIZ の観点、Decision 1 事前検査プリセット |
| `user-work-runbook` | 実装計画内のユーザー手作業をコード裏取りに基づいて手順書化し Artifact で納品する手順 |

### agy-web-cloud

Web UI の簡潔な文言基準、MV3 Chrome 拡張の実 UI テスト、Cloudflare Pages 非公開管理画面と日本近傍リージョン規約をまとめたプラグインです。

#### ルール

| ルール | 読み込まれる状況 |
| --- | --- |
| `cloudflare-pages-private-admin` | Cloudflare Pages の公開アプリに非公開の管理ツールやステージングを併設する |
| `region-near-japan` | クラウドサービスのリソースを作成または移行する際にリージョンを選ぶ |

#### スキル

| スキル | 内容 |
| --- | --- |
| `chrome-extension-real-input-testing` | MV3 Chrome 拡張を実 UI（trusted イベント）で検証する際の環境対策と入力手順 |
| `concise-ui-copy` | UI 作成時に冗長なガイド文や不要なセカンダリラベルを排除する基準と書き換え例、画面の視覚や文言の自動一次検査プリセット |

## 配備と構成

### 本番配備

本番用クローンを `~/.gemini/config/skills4agy`（`main` ブランチ固定）へ配置し、`~/.gemini/config/plugins.json` の `entries` に以下を登録すると、`plugins/` 直下の 5 プラグインが個別に認識されます。

```json
{
  "entries": [
    {
      "path": "~/.gemini/config/skills4agy/plugins"
    }
  ]
}
```

### ディレクトリ構成

- `shared/`: 共有ランタイムの原本（`decision1_runtime/`、`audit_runtime/`）であり、`sync_shared_runtime.py` で各プラグインの `scripts/` へ同期する
- `plugins/<plugin>/plugin.json`: 各プラグインのマニフェスト
- `plugins/agy-quality-gate/hooks.json`: ツール実行前ガードレール（`PreToolUse`）と Teamwork 反復上限ガード（`PreInvocation`）を定義するライフサイクルフック設定（`enabled` で切り替え可能）
- `plugins/agy-core/rules/AGENTS.md`: 全セッションで常時読み込まれる共通ルール
- `plugins/<plugin>/rules/*.md`: `trigger: model_decision` により状況に応じて読み込まれるルール
- `plugins/<plugin>/skills/<name>/SKILL.md`: 専門手順やリファレンス、補助スクリプトをまとめたスキル
