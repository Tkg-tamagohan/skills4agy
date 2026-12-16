---
name: repo-drift-audit
description: リポジトリ全体の構造調査手順。既存文書やテストとの乖離を 2 段ファンアウトで監査するモード A と、未把握コードの公開仕様、不変条件、副作用をボトムアップ抽出するモード B を備える。ドリフト監査や契約抽出を行うときに使用する。不要テスト整理は test-suite-pruning、差分不変条件検査は invariant-gate に委ねる。
---

# リポジトリ全体のドリフト監査とボトムアップ契約抽出

リポジトリ全体の構造を調査し、既存資産の乖離整理（モード A）または未把握コードの仕様抽出（モード B）を行う手順を定める。
作業目的に応じて最初に次の 2 モードから一方を選ぶ。

| モード | 発火トリガ（利用状況） | 使用する同梱 CLI と参照文書 |
| --- | --- | --- |
| **モード A：ドリフト監査と 2 段ファンアウト** | 既存文書、スキル、テストとコードの乖離や重複を洗い出し、計画と実装の 2 段ファンアウトで整理するとき | `scripts/preflight_drift.py`、`scripts/screen_drift_decision1.py`、`child-prompts.md` |
| **モード B：ボトムアップ契約抽出** | 既存設計文書がない、または未把握のコードベースから公開仕様、不変条件、副作用を推測なしで単一レポートへ抽出するとき | `scripts/discover_contract_scope.py`、`references/extract-prompt.md` |

## 責任範囲の境界

- **Decisions API の一般仕様と汎用バッチ CLI**：対象スキルが利用可能な場合は `gemini-decisions-api` に委ねる。
  本スキルでは決定論的プリフライト CLI（`scripts/preflight_drift.py`）、一次スクリーニング CLI（`scripts/screen_drift_decision1.py`）、および契約スコープ探索 CLI（`scripts/discover_contract_scope.py`）を提供する。
- **実装差分の不変条件検査**：実装フェーズおよび統合後の `git diff` とルール文書の突合は `invariant-gate` に委ねる。
- **不要テストの判定と整理**：不要テストや重複テストの判定基準、`scripts/screen_tests_decision1.py`、統合、孤立補助コードの掃除は `test-suite-pruning` に委ねる。
- **要協議の提示形式**：自律適用と要協議の切り分けおよび推奨案つき選択肢の形式は、対象スキルが利用可能な場合は `requirements-definition` に従う。
- **並列実行と外部委任**：ワーカーの起動と回収は builtin の `run-workflow`（`agent`、`parallel`、`phase`）または `invoke_subagent` に委ね、読み取り専用調査を外部へ逃がす場合は対象スキルが利用可能な場合は `devin-cli-delegate`（既定 `swe-2-max`、同時 2 枠上限）を併用する。
- **トラック分割と排他ファイル境界**：実装フェーズの排他割り当てとファサード化規則は本スキル内で定める。

## モード A：ドリフト監査と 2 段ファンアウト

計画フェーズで各項目の計画書を集めてユーザーに採択させ、実装フェーズで採択項目を排他ファイル単位のトラックへ分けて並列実装する。

### 走査観点

リポジトリの構成に合わせて次の 8 群から取捨選択する。

- **文書ドリフト**：状況記述行の陳腐化、構造図と節番号参照のずれ、廃止用語、README の不一致。
- **残課題帳簿との突合**：解消済みの項目と、直近の作業で未記録になった項目。
- **仕様 ID と実装の機械照合**：文書側とコード側の ID トークンを正規表現で双方向抽出し、死んだ仕様行、未登録 ID、同名衝突、改番に分類する（決定論的照合で完結し確率判定へ回さない）。
- **スキル陳腐化**：`.agents/skills`、`.gemini/config`、プラグインスキル、ルール文書の記述と現行コードの比較。
- **重複**：ファイル単位の重複、スケルトン構造の類似、CSS セレクタ等の共有化余地（ハッシュ比較や静的解析を優先し全ファイル対を確率判定へ送らない）。
- **構造**：大きいファイルの責務評価（1 PR や 1 トラックに収まる分割だけを項目化し、全面再設計は項目にしない）。
- **機械化の検討**：文書化された手順のうち出力が入力と規約から一意に決まる決定論的工程（配置、記帳、採番）をスクリプト化候補として洗い出す。
- **テスト資産の棚卸し**：廃止仕様テスト、空アサーション、実装密結合、重複、孤立補助コード（判定と削除手順は `test-suite-pruning` に従う）。

### モード A 手順

1. 親エージェントが第一走査を行い、各候補項目に証拠（ファイル、行番号、症状）を添えて列挙する。
   - 最初に API キー不要の `scripts/preflight_drift.py scan` を実行し、仕様 ID 双方向照合（`doc_only_ids` と `code_only_ids`）、巨大ファイル抽出（`--loc-threshold`、既定 `800`）、SHA-256 ハッシュ重複、不在パスと不在 CLI フラグを一括検出する（`--spec-id-pattern`、`--exclude-glob`、`--format` は `json`、`markdown`、`candidates-json`）。
   - 対象が 10 件以上ある場合は任意で `scripts/screen_drift_decision1.py`（`gemini-decision-2`、出力トークン 0、`--backend auto`）で優先順位付けや事前分類を行える。
   - `docs`（既定 `--batch-mode chunk`、上限 `--chunk-max-docs 15`、`--paths`、`--batch-mode single`）、`backlog`（チェックボックスや JSON、`--backlog-format` と `--include-tables` で表形式対応）、`candidates`（`preflight_drift.py scan --format candidates-json` を `--stdin` や `--input` で投入、既定 `--batch-mode chunk`、上限 `--chunk-max-items 50`、`--repo`、`--facts-file`、`--git-log-limit` 併用可）の 3 サブコマンドを使い分ける。
   - `.env` 系（雛形除く）や秘密鍵、主要 API トークン混入時、また入力文字数や 1,000 問の上限超過時は API 送信前に終了コード `2` で遮断される。
   - Decisions API は確率に基づく一次スクリーニングであり、`low_priority_clean` もゼロ乖離保証としては扱わず、行番号と症状は実ファイルから確定する。

```powershell
$env:PYTHONUTF8="1"; $env:PYTHONIOENCODING="utf-8"
# 1. キー不要の決定論的プリフライト（最初に必ず実行）
python "$HOME/.gemini/config/skills4agy/plugins/agy-quality-gate/skills/repo-drift-audit/scripts/preflight_drift.py" scan --repo . --format markdown
python "$HOME/.gemini/config/skills4agy/plugins/agy-quality-gate/skills/repo-drift-audit/scripts/preflight_drift.py" scan --repo . --format candidates-json

# 2. Decisions API のドライラン（キー不要）と実 API 一次スクリーニング（--backend auto）
python "$HOME/.gemini/config/skills4agy/plugins/agy-quality-gate/skills/repo-drift-audit/scripts/screen_drift_decision1.py" docs --repo . --dry-run --format table
python "$HOME/.gemini/config/skills4agy/plugins/agy-quality-gate/skills/repo-drift-audit/scripts/screen_drift_decision1.py" backlog --backlog docs/BACKLOG.md --repo . --backlog-format auto --dry-run --format table
python "$HOME/.gemini/config/skills4agy/plugins/agy-quality-gate/skills/repo-drift-audit/scripts/screen_drift_decision1.py" candidates --input candidates.json --repo . --backend auto --format json
```

2. 計画フェーズとして `run_workflow` の `parallel()`（または `invoke_subagent` の `research`）で各項目を 1 ワーカーへ割り当てる。
   - 同ディレクトリの `child-prompts.md` の計画ワーカー定型を使い、現行ブランチで証拠を再検証させたうえで計画書をワーカー自身の `<Worker Artifact Directory>/scratch/plans/<slug>.md` へ書かせる。
   - `finish` スキーマ（`{summary, verdict, plan_path, target_files, provisional_ids, recommendation, requires_discussion, out_of_scope_findings}`）で回収し、`invoke_subagent` 利用時は対象ルール `subagent-cleanup` が利用可能な場合は従って終了する。
3. 計画書を集約書 Artifact（`<Artifact Directory Path>/drift-audit-summary.md`）1 文書へまとめる（総表、推奨案つき要協議一覧、自律適用一覧、新規発見、仮採番一覧 `provisional_ids`、実施順序と競合予測）。
4. ユーザーに採択を仰ぎ、採択項目（`verdict == "confirmed"`）だけを抽出した JSON 配列を `scripts/preflight_drift.py plan-tracks`（`--plans-json` または `--stdin`、`--format` は `json` か `markdown`）へ渡して排他トラック境界と `provisional_ids` 衝突候補を機械算出する。
   - 実装フェーズを別セッションへ切り離す場合は対象ルール・スキル（`session-phase-split`、`session-handoff`）が利用可能な場合は従って引き継ぐ。

```powershell
$env:PYTHONUTF8="1"; $env:PYTHONIOENCODING="utf-8"
python "$HOME/.gemini/config/skills4agy/plugins/agy-quality-gate/skills/repo-drift-audit/scripts/preflight_drift.py" plan-tracks --plans-json plans.json --format markdown
```

5. 実装フェーズでは算出済みの排他ファイル境界に沿って採択項目を 1 ワーカー 1 トラックで並列実装させる。
   - 他トラック所有ファイルへの呼び出しが避けられない場合は公開シグネチャを維持したファサード化（薄い委譲層）で吸収する。
   - 並列実装の既定は `run_workflow` の `parallel()` で `agent(..., workspace="branch")` を指定する方式（`child-prompts.md` の実装ワーカー モード A）とし、独立クローン上で専用ブランチ `audit/<slug>` を作成、編集、テスト、コミットしたうえで PR 作成または `git push -u origin audit/<slug>` を必須とする（一時クローン内の未 push コミットは親から直接参照できない）。
   - 代替方式（`child-prompts.md` の実装ワーカー モード B）として `workspace="share"` でワーカー専用ローカルブランチへコミットする場合は、`run_workflow` 終了後に親からローカルブランチを参照できるかが実行基盤依存で未検証のため、`parallel()` 後段に統合と検証の担当エージェントを設けて統合ブランチへマージまたは `cherry-pick` し `{integrated_branch, merge_status, test_status}` を返させる。
     単一ワークスペースで親が順次統合する場合はブランチ切替、コミット、push を禁止し、未コミット編集とテスト結果を返させる。
   - 計画書の絶対パスを渡し、lint、typecheck、test の全パスおよび `finish` スキーマ（`{summary, branch_or_pr, test_status, notes, blockers}`）での報告を完了条件とし、コミットや PR 作成前に任意で `invariant-gate` を併用する。
6. 各ワーカー出力を回収し、ブランチ統合（または PR 一覧、順次実行時は差分検証と順次コミット、`workspace="share"` は後段統合結果の確認）と、先送り理由および再検討条件を添えた残課題をユーザーへ報告する。

### 設計の要点と検証技法

- 親の走査は行番号ずれや誤検出を含みうるため、ワーカーに必ず証拠を再検証させ、範囲外の発見は `out_of_scope_findings` で回収する。
- 機械検出できる事実は `preflight_drift.py scan` で先に確定し、Decisions API は探索順と配分の最適化に使う。
- 仮採番は `provisional_ids` に記録して先行マージ後に確定し、共有ファイル衝突は `plan-tracks` で同一トラックへ統合して理由と統合順を集約書へ添える。
- 計画書と集約書は Artifact 配下へ置き、作業対象リポジトリへ一時計画書を残さない。
  PR やコード変更以外の作業（設定変更、ユーザー確認）はワーカーへ振らず親が直接行う。
- 挙動不変のリファクタ系トラックでは、新旧ファイルの行をソートした多重集合 diff で増減ゼロを確認する（並べ替えは別途差分で確認）ほか、基準ブランチとの A/B 実機比較で出力一致を確かめる。

## モード B：ボトムアップ契約抽出

既存設計文書がないコードベースから公開インターフェース、不変条件、副作用を推測なしで抽出し、葉から親へ向けて単一の統合レポートへまとめる。
ディレクトリごとの `README.md` を量産して文書ドリフト負債を増やす行為を禁止し、既定の出力先は `<Artifact Directory Path>/scratch/contract-<slug>.md` またはチャット本文とする（リポジトリ内への書込はユーザーが単一パスを明示指定した場合に限る）。

### 1. 決定論的スコープ探索

同梱の `scripts/discover_contract_scope.py` を実行し、後行順（`leaf` -> `intermediate` -> `root`）の対象ディレクトリ一覧、承認要否、推奨実行モード、および優先度付きチャンク計画を取得する。
`os.scandir`（`follow_symlinks=False`）の BFS で走査し、除外ディレクトリ、テスト専用ディレクトリ、`.gitignore` 対象、`.env` 系秘密ファイル、ロックファイル、スタイルシート、非 UTF-8 バイナリを除外したうえでボトムアップ剪定を行う。

```powershell
$env:PYTHONUTF8="1"; $env:PYTHONIOENCODING="utf-8"
python "$HOME/.gemini/config/skills4agy/plugins/agy-quality-gate/skills/repo-drift-audit/scripts/discover_contract_scope.py" --root . --format json
```

ディレクトリ内のファイルはスキーマやビルド定義、エントリーポイント（`main.*`、`index.*`、`lib.*`、`mod.*`、`__init__.py`）、一般ソースコード昇順の順に並び替え、`--chunk-lines`（既定 `1500` 行）以内のチャンクへ梱包する（単一ファイルが上限を超える場合も分割せず 1 チャンクに保持する）。
出力 JSON の `dir_count`、`requires_approval`、`recommended_mode`、`directories` を次工程へ渡す。

### 2. 承認判定と解析モードの選択

1. `requires_approval` が `true`（`dir_count > 15`）の場合は、解析を進める前にユーザーへ対象ディレクトリ数とチャンク数を提示して確認を求める。
2. `recommended_mode` が `"direct"`（`dir_count <= 5`）の場合は、親セッションがチャンク順に対象ファイルを直接読み込み、`references/extract-prompt.md` のスキーマに沿って 3 項目を抽出する。
3. `recommended_mode` が `"delegated"`（`dir_count >= 6`）の場合は、チャンク単位の解析を外部または読み取り専用サブエージェントへ委任する。
   - **Devin CLI を使う場合**：対象スキルが利用可能な場合は `devin-cli-delegate` に従い、`ACP_BACKEND` を除去したうえで `--model swe-2-max` かつ `--permission-mode auto` の読み取り専用で同時実行数を 2 以下に制限して実行する。
   - **サブエージェントを使う場合**：`invoke_subagent`（`TypeName: "research"`）で読み取り専用解析を依頼し、結果受領後は対象ルール `subagent-cleanup` が利用可能な場合は従って `manage_subagents` で終了する。

委任プロンプトには `references/extract-prompt.md` の抽出スキーマと推測禁止規則を含め、プロンプトファイル経由で渡して標準出力から JSON を回収する。

### 3. ボトムアップ統合と実在確認

葉ディレクトリ（`leaf`）の JSON 抽出結果から順に中間ディレクトリ（`intermediate`）とルート（`root`）へ集約し、最終レポートを組み立てる。

1. 各出力の `interface`、`invariants`、`side_effects` について、該当なしが `["None"]` であることを確認する。
2. すべての項目末尾に `[file:symbol_or_flag]` 形式の引用が付いているか点検し、引用を欠く記述やディレクトリ名から推測した記述は削除または実コードで再確認する。
3. 引用中のファイルパス、シンボル名、CLI フラグ名が実際のチャンク内ファイルに存在することを照合してから、`references/extract-prompt.md` の Markdown テンプレートで既定の出力先へ出力する。
