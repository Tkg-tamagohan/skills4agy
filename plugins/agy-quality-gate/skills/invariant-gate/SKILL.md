---
name: invariant-gate
description: git diff とルール文書を Gemini Decision 2 で一括突合し、規約違反候補を抽出する。PR 前や実装完了時の差分検査、または invariants.json や --questions-file 用の質問作成や改訂時に使用する。API 仕様は対象スキルが利用可能な場合は gemini-decisions-api、常駐システム監査は systems-pre-pr-audit に委ねる。
---

# Gemini Decision 2 による汎用不変条件検査

任意のリポジトリの `git diff` とルール文書を 1 回の `gemini-decision-2` 呼び出し（出力トークン 0、最大 1,000 問並列）で突合し、違反候補と警告を抽出する。
対象リポジトリ側の事前設定は不要であり、候補が挙がった項目だけを実コードと照合して二次精査することで、レビューの見落としと確認コストを同時に抑える。

## 責任範囲の境界

- **Decisions API の一般仕様と汎用バッチ CLI**：対象スキルが利用可能な場合は `gemini-decisions-api` に委ねる。
  - 本スキルは `git diff` とルール文書の突合に特化し、REST 送信と事前検証の共通処理はプラグイン共通ランタイム `scripts/decision1/run_decisions.py` を再利用する。
- **常駐システム境界の監査観点**：`systems-pre-pr-audit` に委ねる。
  - `--preset systems-pre-pr`（または `--rules`）で同スキルの Markdown を追加投入できる。

## 3 層のルール収集と差分ガード

同梱スクリプト `scripts/check_invariants_decision1.py` は以下の 3 層で質問を構築する。

1. **自動検出（第 1 層）**：対象リポジトリルートから `AGENTS.md`、`GEMINI.md`、`CLAUDE.md`、`.agents/rules/*.md`、`.agent/rules/*.md`、`_agents/rules/*.md`、`_agent/rules/*.md` を昇順で読み込む。
   リポジトリルートまたは `plugins/*/` 配下にネイティブプラグインのマニフェスト（`plugin.json`、`.antigravity-plugin/plugin.json`、`.gemini-plugin/plugin.json`）または `rules/AGENTS.md` が存在する場合は、該当ディレクトリの `rules/AGENTS.md`、`rules/GEMINI.md`、`rules/*.md` も重複を除いて読み込む。
   いずれも YAML frontmatter、フェンス付きコードブロック内、および除外見出し（`## 対象外`、`## Out of Scope`、`## Non-Goals` 等）節を除いて見出しまたはトップレベル箇条書き単位で抽出する。
2. **追加指定（第 2 層）**：`--rules <path...>` または `--preset systems-pre-pr` で外部や同梱スキルの Markdown（例：`plugins/agy-quality-gate/skills/systems-pre-pr-audit/SKILL.md`）を追加投入できる。
3. **カスタム定義（第 3 層）**：対象リポジトリに `.agents/invariants.json`（または `--questions-file <path>`）があれば読み込み、既存キーの上書き、`path_globs` による変更ファイル限定、個別の `threshold` と `warn_threshold` を適用する。

```json
{
  "questions": {
    "py_no_bare_except": {
      "instructions": "Does the Git diff introduce a bare except clause in Python code?",
      "path_globs": ["src/**/*.py"],
      "threshold": 0.75,
      "warn_threshold": 0.45
    }
  }
}
```

### カスタム質問の作成と改訂

カスタム質問（`.agents/invariants.json` や `--questions-file`）および対応するルール文書（`AGENTS.md` 等）を作成または改訂するときは、実コードと照合して次を揃える。

1. **非テスト実体名の確認と全経路の横断照合**：対象フィールドや関数の全代入箇所と参照箇所を `rg` 等で横断確認し、別経路の正当な無条件リセット、初期化（コンストラクタや `Default` 等）、キャンセル専用の単独ガードなどの例外を洗い出す。
   さらに、`path_globs` がマッチする全ファイル横断で同名のヘルパやラッパー、対象メソッドの同期と非同期の全呼び出し元、条件付きコンパイル分岐（`#[cfg(...)]` 等による非対象環境経路）、上位と下位の委譲ラッパー、および別目的で生値や別状態を利用する正当経路も `rg` で全件洗い出して許容リストへ明記する。
   対象関数、許容リスト、`EXCEPT` 句へ記載する関数名とコンストラクタ名は、同名フィールド名やテスト専用コード（`#[cfg(test)]` 付きのテスト用ラッパー等）を除外し、非テスト実装の実体名であることを `rg` で確認する。
2. **層間の責務境界の書き分け**：`path_globs` が複数層（オーケストレーション層と純粋描画層や純粋ロジック層など）にまたがる場合は、実際に条件を評価する関数と事前計算済みの引数を受け取るだけの関数の責務境界を実コードどおりに書き分け、名指し対象を誤らないようにする。
   純粋層のみの単一ファイル差分では未変更の呼び出し元ファイルが差分に現れず、未変更対向ファイルの除外条件が働かないため、評価責務を持たない関数を適用対象から切り分けて偽陽性を防ぐ。
3. **削除例外句の表記統一と同一ファイル遠隔ハンクの明記**：削除行の除外（`NOT removed '-' lines` や `ignoring '-' lines` 等）を書く場合は、保護対象ガードの単独削除（`-U3` の短い文脈差分を含む）を検知漏れせず一般前置詞の `except` とも紛れないよう、`instructions` と `criteria.true_description` の双方に明示的な削除例外句（`EXCEPT '-' lines` または `except (for) '-' deletions`）を記載する。
   `criteria.false_description` には削除例外と矛盾する無条件の削除行除外を書かず、削除行に言及する場合は `per the EXCEPT clause` 等で削除例外句に従う旨を明記する。
   あわせて、未変更の別ファイルだけでなく同一ファイル内の未変更の遠隔関数やハンク（`untouched distant functions/hunks in the same file`）も除外対象に含める。
4. **三者の一致記載**：条件付きガードの適用境界（特定条件の限定対象など）、網羅的禁止条件、上記の削除例外句や `criteria.false_description` との整合、および未変更ファイルと同一ファイル遠隔ハンクの除外条件を、対応ルール文書（`AGENTS.md` 等）、`instructions`（冒頭質問と本文）、`criteria`（`true_description` と `false_description`）の三者で一貫して一致させる。
   三者の間で条件の抜けや範囲の食い違いがあると、Decisions API（自動判定モデル）で偽陽性や偽陰性が生じる。
5. **閾値の両側明示と順序制約**：`threshold` と `warn_threshold` の片側だけを省略すると評価ランナーの既定値（`0.70` と `0.40`）が補完されて実効値の順序逆転（`warn_threshold >= threshold`）が起き得るため、閾値を指定する場合は双方を明示する。
   `gemini-decision-2` の `noul` は `0.0` から `1.0` の全域を返すため、通過、警告、違反候補の 3 分岐すべてが到達可能になるよう `0.0 < warn_threshold < threshold < 1.0` を満たす（`--model gemini-decision-1` を明示指定する場合のみ `0.01 < warn_threshold < threshold < 0.99` の範囲に収める）。
6. **合成差分による陽性と陰性の検証**：作成または改訂した質問を合成差分で検証するときは、標準の `-U15` に加え、代表的な単独削除ケースの `-U3` による陽性確認と、同一ファイル遠隔ハンク、同名別層ラッパー、条件付き分岐、委譲ラッパー、および別目的の生値利用経路による陰性確認を行い偽陽性ゼロを裏取りする。

### 差分取得と送信前ガード

差分取得では `git -c core.quotePath=false diff --no-ext-diff --unified=15` を UTF-8 で実行し、バイナリ差分とロックファイル（`Cargo.lock`、`package-lock.json`、`pnpm-lock.yaml`、`yarn.lock`、`uv.lock`、`poetry.lock`）を既定除外する。
変更ファイルに `.env` 系（`.env.example` 等の雛形を除く）が含まれる場合、または追加行や文脈行に秘密鍵ヘッダ（`BEGIN ... PRIVATE KEY` 等）や主要 API トークン形式（`AIza...`、`ghp_` や `github_pat_` 等の GitHub トークン、`sk-...`、`AKIA...`、`cog_...`）が含まれる場合は、API 送信前に終了コード `2` で遮断する（エラー出力に実値は出さない）。
テスト用のダミーキーは秘密トークン判定長を下回る短い文字列（例: AIza 以降 20 文字未満）にし、誤って遮断（終了コード 2）を踏まないようにする。
入力文字数が既定上限 `400,000` 文字を超える場合、または質問数が `1,000` 問を超える場合は無言で切り詰めず、終了コード `2` で `--paths` や `--rules` による分割を案内する。

## 実行手順

Windows の PowerShell では実行前に `$env:PYTHONUTF8="1"; $env:PYTHONIOENCODING="utf-8"` を設定する。

```powershell
# 1. キー不要のドライラン（抽出ルールと検証済みペイロードの確認）
$env:PYTHONUTF8="1"; $env:PYTHONIOENCODING="utf-8"
python "$HOME/.gemini/config/skills4agy/plugins/agy-quality-gate/skills/invariant-gate/scripts/check_invariants_decision1.py" --dry-run

# 2. 現在の作業ツリー差分（git diff HEAD、初期コミット前は --cached）を検査
python "$HOME/.gemini/config/skills4agy/plugins/agy-quality-gate/skills/invariant-gate/scripts/check_invariants_decision1.py"

# 3. PR 向けに main との差分を検査し、JSON 形式で出力
python "$HOME/.gemini/config/skills4agy/plugins/agy-quality-gate/skills/invariant-gate/scripts/check_invariants_decision1.py" --base main --format json

# 4. 常駐システム境界プリセットを追加し、対象パスを絞って厳格モードで検査
python "$HOME/.gemini/config/skills4agy/plugins/agy-quality-gate/skills/invariant-gate/scripts/check_invariants_decision1.py" `
  --base main --paths "src/**" --preset systems-pre-pr --strict

# 5. 任意の外部ルールファイルを直接追加して検査
python "$HOME/.gemini/config/skills4agy/plugins/agy-quality-gate/skills/invariant-gate/scripts/check_invariants_decision1.py" `
  --base main --paths "src/**" --rules "$HOME/.gemini/config/skills4agy/plugins/agy-quality-gate/skills/systems-pre-pr-audit/SKILL.md" --strict
```

`--base <ref>` はコミット済み差分（`base...HEAD`）のみを対象とし、未コミットの変更だけでは `skipped_empty_diff` になるため、追跡済みファイルの未コミット変更には引数なし実行（ステージ済みなら `--staged`）や `--diff-file` を使う。
未追跡ファイルも含む作業ツリー全体の検査は、対象プラグインが利用可能な場合は `agy-pr-review` の `pr_ops.py invariant-check` に委ねる。
`agy-pr-review` を無効化している環境では同梱 CLI が未追跡ファイルを自動収集しないため、検査前に対象ファイルをステージして `--staged` を使うか、未追跡ファイルを含む unified diff を外部で生成して `--diff-file` で入力する。
呼び出し経路は `--backend auto`（既定）で `google-genai >= 3.2.0`（`api_version="v1beta"`）を優先し、`ImportError` または `client.decisions` 不在時は `run_decisions.py` 経由の REST へ自動で切り替える。

## 閾値と終了コード

| 条件 | 分類 | 終了コード |
| --- | --- | --- |
| 空差分、またはルール 0 件（通常時） | スキップ | `0` |
| `--dry-run` 検証成功 | ドライラン完了 | `0` |
| 全項目が `noul < 0.40` | 通過 | `0` |
| `0.40 <= noul < 0.70` が 1 件以上（違反候補なし） | 警告 | `0`（`--strict` 時は `1`） |
| `noul >= 0.70` が 1 件以上 | 違反候補 | `1` |
| `GEMINI_API_KEY` 未設定、秘密情報遮断、上限超過、安全フィルタ遮断、通信失敗、不正な閾値やカスタム質問定義、ルール 0 件（`--strict` 時） | 実行エラー | `2` |

## 候補検出時の二次精査手順

`gemini-decision-2` は確率に基づく一次スクリーニングであり、出力をそのまま断定してはいけない。
違反候補（終了コード `1`）または警告が返ったときは、以下の順で実物を裏取りする。

1. 出力された `source_file:start_line-end_line` を開き、該当ルールの原文と適用条件（例外規定や対象範囲）を確認する。
2. `matched_files` の差分と周辺の実コードを読み、ルール違反が実際に成立しているかを一次事実で判定する。
3. 真陽性であれば修正案または修正を実施し、偽陽性であれば理由を簡潔に記録する（繰り返し偽陽性が出る項目は「カスタム質問の作成と改訂」に従い `.agents/invariants.json` の `path_globs`、`threshold`、適用境界や除外条件を調整する）。
4. 終了コード `2` が返った場合は原因（キー未設定、`.env` や秘密鍵および API トークンの混入、上限超過、安全遮断）を解消してから再実行する。
