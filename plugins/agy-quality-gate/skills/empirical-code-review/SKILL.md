---
name: empirical-code-review
description: 変更差分を Read-Only プリフライト CLI、非破壊検証、コード横断追跡と反証確認で精査し、構造化レビューレポートを作成する手順。ローカル差分や PR 変更を実証的にコードレビューするときに使用する。既存 PR 指摘のトリアージと返信は pr-review-triage、ルール文書との一括突合は invariant-gate、常駐システム境界監査は systems-pre-pr-audit、仕様書単体レビューは spec-cold-review に委ねる。
---

# 実証的かつ非破壊なコード変更レビュー

ブランチ差分、未コミット変更、または PR 差分を対象に、機械検証（実測）とコード横断追跡（静的立証）を組み合わせて構造化レビューレポートを作成する。
ソースコードやリポジトリ状態へ一切の変更を加えず、確証と反証チェックを通過した指摘だけを報告して誤検知（Slop）を排除することをゴールとする。

## 責任範囲の境界

- **既存 PR 指摘のトリアージと書き込み**：既存レビューコメントの照合、修正反映、返信、Resolve は、対象スキルが利用可能な場合は `pr-review-triage` に委ねる。
  - 本スキルは完全 Read-Only で新規レビューレポートを生成する役割に限定する。
- **ルール文書との確率的一括突合**：`git diff` と規約文書の網羅スクリーニングは `invariant-gate` に委ねる。
  - 抽出された違反候補の二次精査には本スキルの追跡と反証手順を併用できる。
- **常駐システムの境界監査**：有界チャネル、停止順序、時間軸、原子性、ロック競合のドメイン特化監査は `systems-pre-pr-audit` に委ねる。
- **仕様書や計画書単体のレビュー**：コード変更を伴わない設計書や手順書のコールドレビューは、対象スキルが利用可能な場合は `spec-cold-review` に委ねる。
- **リポジトリ全体の契約抽出とドリフト監査**：変更差分外の全体調査は `codebase-contract-extract` と `repo-drift-audit` に委ねる。
- **Windows シェルと日本語文体**：PowerShell の文字コードや引用の罠は `windows-cli-pitfalls`、日本語技術文書の文体規範は `japanese-tech-writing` に委ねる（いずれも対象スキルが利用可能な場合）。

## 厳守事項

1. **非破壊制約（Read-Only）**：ソースコードや設定ファイルの編集や作成、依存関係のインストール、自動整形や自動修正（`--fix`、`--write`）、スナップショット更新、DB マイグレーション、外部通信を伴う実行、`git commit`、`git push`、PR へのコメントや Approve や Merge を行わない。
2. **変更スコープの厳守**：今回の変更によって新たに発生または顕在化した問題だけを指摘する。
   周辺コード確認中に見つけた無関係な既存バグは報告対象外とし、今回の変更が正常動作しない直接原因となる場合だけ言及する。
3. **実証要件（Stop Slop）**：すべての `[Security:*]` と `[Bug:*]` の指摘は次のいずれかの確証レベルを満たす必要がある。
   - **Verified（実測済み）**：既存の型チェック、テスト、静的解析の実際の失敗出力により立証済みであること（実行コマンド、終了コード、失敗出力の一次抜粋を必須とし、`SKIP` 項目と混同しない）。
   - **Traced（コード追跡済み）**：変更箇所の呼び出し元（caller）、呼び出し先（callee）、型定義、排他制御、既存テストを直接読み込み、破綻経路と反証チェック（破綻を防ぐバリデーション、型制約、ガード節、`REVIEW.md` や決定記録の設計例外、既存テスト固定仕様の有無）の両方を立証済みであること。
   - 外部 API 仕様、実行環境、非公開設定に依存し上記を満たせない懸念（`Unverified`）は、`[Security:*]` や `[Bug:*]` に分類せず `[Flag: Investigate]` へ降格する。
   - 裏取りで問題ないと判明した懸念は出力しない。
4. **反証チェックの一次根拠**：反証チェックでは「未検証だった」と書くだけでなく、確認した `file:line`（または 0 件だった `rg` 検索語）、規約文書や決定記録の設計例外確認、既存テストの確認結果を明記する。
5. **Nitpick の除外**：機械的なフォーマッタやリンター領域のスタイル指摘、単なる命名の好み、「テストやコメントを追加しましょう」のような具体性のない一般論は出力しない（プロジェクト規約で明示要求がある場合を除く）。

## 手順

### Step 1: プリフライト CLI による機械的なコンテキスト収集

推測を避けて事実として対象範囲、除外範囲、規約文書、シークレット候補、検証候補を確定するため、同梱の `scripts/prepare_review_context.py` を実行する。

```powershell
$env:PYTHONUTF8="1"; $env:PYTHONIOENCODING="utf-8"
# ブランチ差分（既定: main...HEAD）
python "$HOME/.gemini/config/skills4agy/plugins/agy-quality-gate/skills/empirical-code-review/scripts/prepare_review_context.py" --base main --format json
# 未コミット変更と未追跡ファイル
python "$HOME/.gemini/config/skills4agy/plugins/agy-quality-gate/skills/empirical-code-review/scripts/prepare_review_context.py" --working-tree --format json
# PR 番号または URL（gh CLI 経由・Read-Only）
python "$HOME/.gemini/config/skills4agy/plugins/agy-quality-gate/skills/empirical-code-review/scripts/prepare_review_context.py" --pr 123 --format json
```

1. 出力の `governance_docs` に列挙された規約やセキュリティ文書（`REVIEW.md`、`AGENTS.md`、`SECURITY*.md`、`THREAT_MODEL.md`、`.agents/rules/*.md` など）を読み込み、プロジェクト固有の不変条件と除外ルールを適用する（プロジェクト規約が本スキルの一般基準に優先する）。
2. `excluded_generated`（`linguist-generated`）、`excluded_lockfiles`、`excluded_binaries`、`pure_renames`（`R100`）は詳細分析から除外し、依存関係変更は `changed_manifests` と差分サマリで確認する。
3. `secret_findings` と `dangerous_api_hints` は一次ヒントとして受け取り、実コードで成立有無を裏取りする（プリフライト出力にシークレット実値は含まれない）。

### Step 2: 非破壊の機械検証（実行可能な範囲のみ）

リポジトリに既存の検証手段があり、副作用なく短時間で実行できる場合だけ check-only で実測結果を取得する。

1. ホワイトリスト範囲（`tsc --noEmit --incremental`〔ビルド情報は一時ディレクトリ隔離〕、`cargo check --all-targets --locked --offline`、`go vet ./...`、`ruff check --no-fix --no-cache .`）を実行する場合は、`prepare_review_context.py` に `--run-checks` と必要に応じ `--timeout <sec>` を付与する（`mypy` は設定経由のプラグイン実行リスクを避けるため自動実行せず `SKIP` とし、`--pr` や `--base` で対象コミットと作業ツリーが一致しない場合も `SKIP` とする）。
2. 追加で変更モジュール関連の単体テストを実行する場合は、副作用と外部通信のない範囲に絞り、実行前後で `git status --porcelain` を比較して作業ツリーが変化していないことを確認する。
3. 環境未構築、依存未導入、副作用リスク、長時間実行が見込まれる項目は無理に実行せず `SKIP` と理由を記録する。
4. `working_tree_dirty_after_checks` が `true` になった場合は非破壊制約の侵害疑いとして即座に警告を記録し、追加実行を止める。

### Step 3: 論理グループ化とコードベース横断の裏取り

1. プリフライトの `pure_renames` と `modified_renames` を踏まえ、複数ファイルにまたがる変更を機能や意図の単位でグループ化し、単なるコード移動と実質的なロジック変更を分離する。
2. 実質レビュー対象ファイル（`substantive_files`）の差分を読み、`references/security-checklist.md` に沿ってロジック堅牢性（境界値、エラー伝播、非同期と並行処理、状態遷移、リソース解放、後方互換性、未接続配線、テスト空パス、修正誘発退行）とセキュリティ 9 領域を点検する。
3. 懸念ごとに呼び出し元、呼び出し先、型定義、既存テストを直接読み込み、破綻経路と反証チェックを突き合わせる。
4. 実装直後のセルフレビューや大規模差分では確証バイアスを避けるため、読み取り専用サブエージェント（`research`）へ本スキルとプリフライト JSON のパスを渡して独立精査を委任する。
5. 最終レポートは `references/report-template.md` の構成、重要度順、確証レベル許容表に従って日本語で出力する。

## 原則

- 編集や書き込みを一切行わず、検証コマンド実行前後の `git status --porcelain` 一致で非破壊を担保する。
- `[Security:*]` と `[Bug:*]` は `Verified` または `Traced` の一次根拠と反証チェックを満たす項目だけを残し、未立証の懸念は `[Flag: Investigate]` へ降格する。
- 規約文書、設計例外、既存テストの裏取りを通過しない推測や Nitpick はレポートへ出力しない。
