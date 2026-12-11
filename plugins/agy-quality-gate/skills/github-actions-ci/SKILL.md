---
name: github-actions-ci
description: GitHub Actions の CI、リリース、定期セキュリティ監査の設計と監査手順。必須チェックを壊さない変更判定スキップ、二層 CI と merge_group 対応、ワークフロー構成検査テスト、権限最小化、リネーム検出や除外対象の盲点対策を扱い、CI やリリースワークフローを構築、改善、レビューするときに使用する。
---

# GitHub Actions における CI とリリース基盤の設計

CI やリリースワークフローにおける未検査領域、暗黙の素通り、環境依存ドリフト、および文書変更時の不要ビルドを防ぐための標準構成を定める。
どの対策でも、既存の必須チェックを損なわず安全側へ倒す構成を採る。

## 責任範囲の境界

- **並列監査の構成**：複数のサブエージェントやワークスペースでリポジトリ全体を走査する進行は `repo-drift-audit` に委ねる。
- **テスト記述規約**：テストを仕様書から作成する原則と ID 採番表は `test-conventions` に委ねる。
- **新規パッケージ導入**：CI 改善のために Action 以外の外部パッケージやツールを導入するときは `library-license` に従う。
- **シークレット登録依頼**：署名鍵などの Secrets 登録をユーザーへ案内する手順は、対象ルールが利用可能な場合は `scoped-secret-provisioning` に委ねる。
- **Windows ローカル検証のシェル罠**：PowerShell の引用規則や文字コード対策は、対象スキルが利用可能な場合は `windows-cli-pitfalls` に委ねる。
- **Rust の署名配布と自己更新設計**：ワークフロー骨格、権限最小化、言語非依存の原子的公開順序は本スキルが担い、公開鍵埋め込み、鍵ローテーション、ドライラン一時鍵と埋め込み鍵の整合、Windows 向け Rust パッケージング罠、リリースランブック構成は `rust-release-distribution` に委ねる。

## 必須チェックを壊さない変更ファイル別スキップ

ブランチ保護や Ruleset で必須ステータスチェックを指定しているワークフローへ `on.push.paths-ignore` や `on.pull_request.paths-ignore` を設定すると、ワークフロー自体が起動しない変更時に必須チェックが永久に Pending になりマージ不能になる。
ワークフローは全変更で起動したまま、先頭の `changes` ジョブで実行対象を判定し、末尾の集約ジョブ（`if: always()`）で結果を確定させる。
多段階の実装計画では機能実装の完了を待たず基盤 PR（Phase 0）の時点で最小の静的検査とテスト CI を作成し、以後の全 PR を最初から自動検査する。

1. `changes` ジョブでは `actions/checkout` に `fetch-depth: 0` を指定し、`git diff` で変更ファイルを列挙する。
   - 差分取得の失敗、空リスト、または `push` 時の `before == 0000...`（新規ブランチや初回）では安全側へ倒して全ジョブ `true` を返す。
2. `git diff` には必ず `--no-renames` を指定する。
   - リネーム検出が有効なままだと、コードファイルを `docs/` 配下へ移した際に移動先パスだけが返り、コード側の削除を見落として「文書専用変更」と誤認する。
3. スキーマ仕様書や API 表のようにコード側テストが直接参照する文書（設計書の DDL 節など）が変更された場合は、対応する検証ジョブ（バックエンドテスト等）だけ `true` に残す。
   - テキスト整合性検査のように `git ls-files` 等で拡張子単位にリポジトリ全体を走査するジョブを条件付きにする場合、`changes` 側の判定もディレクトリを限定せず同一拡張子をリポジトリ全体で対象にする。
4. 末尾の集約ジョブには `if: always()` を付け、無条件ジョブは `success`、条件付きジョブは `changes` の出力（`true` なら `success`、`false` なら `skipped`）と一致したときだけ成功にする。

```text
# NG（リネーム元の削除や docs 以外の .html/.md の検査漏れ、必須チェックの永久 Pending を招く）
on: { pull_request: { paths-ignore: ["docs/**"] } }
git diff -z --name-only "$BASE" "$HEAD"

# OK（集約チェックを維持しつつリネーム元削除と検査対象の全拡張子を検出する）
git diff --no-renames -z --name-only "$BASE" "$HEAD"
```

```python
# 集約ジョブ（if: always()）で actual と expected を照合する例
for name, info in needs.items():
    actual = info.get("result")
    expected = (
        ("success" if outputs.get(flag_map[name]) == "true" else "skipped")
        if name in flag_map
        else "success"
    )
    if actual != expected:
        sys.exit(1)
```

## 検査範囲の空白地帯と CLI の罠

型検査や既定テストの設定外に置かれた資産が検証漏れを起こしやすい。

- **`node --check` は先頭引数しか検査しない**：`node --check a.js b.js` は最初の `a.js` だけを構文検査し、`b.js` 以降は構文エラーがあっても素通りする。
  複数ファイルを検証するときは `node --check a.js && node --check b.js` のように 1 ファイルずつ呼ぶ。
- **`tsconfig.json` 除外資産の補完**：ブラウザ拡張やビルド設定ファイルなど型検査対象外の JS へは個別 `node --check` を回し、HTML の DOM ID やマニフェスト参照の実在を単体テストで押さえる。
- **補助スクリプトとテキスト健全性**：CI 用や開発用のスクリプト群にも `python -W error` による `py_compile` と標準ライブラリでの単体テストを用意し、置換文字 `U+FFFD` や競合マーカーの残存、JSON と XML の構文エラー、多言語翻訳の余剰キー不在をあわせて検査する。
  Windows 向けインストーラや PowerShell スクリプトを対象とするテストは Linux ランナーだけで済ませず、`windows-latest` でも実行する。

```json
// NG（2 番目のファイルに構文エラーがあっても終了コード 0 で通る）
"check:js": "node --check a.js b.js"

// OK（全ファイルを個別に構文検査する）
"check:js": "node --check a.js && node --check b.js"
```

## ワークフローの権限最小化と再現性固定

- **最小権限**：ワークフロートップレベルの `permissions` は `contents: read` に固定し、公開処理など書き込みが必要なジョブへだけ `contents: write` を付与する。
- **同時実行制御**：`concurrency.cancel-in-progress` は `${{ github.event_name == 'pull_request' }}` とし、既定ブランチへの連続 push が途中で打ち切られるのを防ぐ。
- **タイムアウト明示**：全ジョブへ妥当な `timeout-minutes` を設定し、ハングしたジョブによる長時間ランナー占有を防ぐ。
- **lockfile 強制**：`pnpm install --frozen-lockfile`、`cargo clippy --locked`、`cargo test --locked` を使い、依存解決の勝手な更新を禁止する。
  ラッパー CLI（`tauri build` 等）経由の場合は `--ci` と `-- --locked` で引数を引き渡す。

## リリースワークフローの事前検証と成果物検証

長時間のクロスプラットフォームビルドを始める前に明らかな不備を弾き、公開直前に配布物全体を検査する。

1. 先頭に `preflight` ジョブを置き、対象コミット（フル `source_sha`）の確定、文書整合、タグ文字列と設定ファイルのバージョン一致（`--expect-tag`）を数秒で確認し、本番リリース経路では本番署名秘密鍵 Secrets の非空を検証する。
   後続の全ジョブの `actions/checkout` は確定した `source_sha` へ固定し、本番リリース時はタグが指すコミットとの一致検証と `git verify-tag` 等によるタグ署名検証を行い、公開時は `gh release create --verify-tag` でリモートタグ実在を確認する。
2. `dry_run` 経路では本番署名秘密鍵 Secrets を参照も検査もせず、専用のテスト鍵識別子（例: `--key-id dry-run-test`）とテスト鍵の存在確認だけを使い、成果物の非信頼境界と本番公開ジョブへの非流入条件を明記する。
3. Linux と Windows が混在するビルドマトリクスでの共通スクリプト検査には `shell: bash` を明示し、Windows 固有のリリース／インストーラスクリプト検証は `windows-latest` でも実行する。
4. `gh release create` や `gh release upload` の直前で検証スクリプトを実行し、署名中間ファイル（`.sig` 等）や廃止拡張子の非残存、自動更新マニフェスト（`latest.json` 等）のバージョン一致と成果物実在、パッケージ内へのテスト混入なしを確認する。
5. 既存リリースのアセット削除では `for x in $names` による空白分割を避け、`while IFS= read -r name` で 1 行ずつ処理する。
6. 本番公開は `gh release view <tag>` で既存の公開済みリリース上書きを拒否したうえで `gh release create <tag> --draft` を作成し、実体成果物とチェックサムを先にアップロードし、参照元となるインデックスやメタデータ（更新マニフェスト、パッケージインデックス等）を末尾にアップロードしてから `gh release edit <tag> --draft=false` で公開する。

## 脆弱性監査の定期分離と重大度管理

- `npm audit`、`pnpm audit`、`cargo audit` などの脆弱性監査を通常 PR の必須条件に入れると、コード変更と無関係な外部アドバイザリの公開時に全 PR のマージが止まる。
- 依存パッケージの脆弱性監査は週次の `schedule` と `workflow_dispatch` を持つ独立ワークフロー（`security.yml`）へ分離する。
- 開発依存に低重大度や中重大度の未修正アドバイザリが残る現実を踏まえ、`--prod` と `--audit-level high` を失敗条件、`--ignore-registry-errors` を一時的なレジストリ障害耐性として設定し、全件サマリは `continue-on-error: true` でログ可視化に留める。

## 二層 CI と merge_group の統合検証

大規模リポジトリやモノレポで全テストと重量級ビルドを毎回の PR push で回し続けると待ち時間が膨らみ、逆に PR 側を薄くしすぎると統合境界で不整合が漏れる。
検証は PR 向けの高速なブランチ検証と、マージ境界向けの完全な統合検証の二層へ分ける。

1. **ブランチ検証（PR の push 時）**：変更されたパッケージとその逆依存パッケージだけを対象にした部分テスト、軽量な型検査、および整合性スクリプトを実行する。
2. **統合境界の全件検証（`main` への `push`、`merge_group`、`workflow_dispatch`、リリース前検証）**：全パッケージの単体テスト、共有資産テスト、および重量級ビルドを省略せず実行する。
3. **版数検査対象とテスト対象の分離**：`changes` ジョブでは構造検査や版数検査の対象集合と、逆依存を展開したテスト実行対象集合を別出力に分ける。
   テストをスキップしてよい条件はルート文書専用ホワイトリストのみの変更へ限定し、未知ファイル、共有資産、CI 定義やテストランナー自身の変更は安全側で全件実行へ倒す。
   対象パッケージにテストファイルが 0 件のケースも変更判定側で実在確認し、空振り失敗を防ぐ。
4. **Merge Queue（`merge_group`）の必須設定**：GitHub Ruleset や Branch Protection で Merge Queue を有効化すると、キュー内の検証は `merge_group` イベントで起動する。
   ワークフローの `on:` に `merge_group:` を書き漏らすと必須チェックが起動せず永久に Pending になる。
   あわせて `changes` ジョブでは `event_name != 'pull_request'` を常に全件実行側へ倒し、`concurrency.cancel-in-progress` は `pull_request` のみに限定してキュー検証の中断を防ぐ。
5. **ウォームキャッシュ運用**：キャッシュキーは lockfile のハッシュへ固定し、PR 経路は読み取り専用または前方一致フォールバックで再利用する。
   基準キャッシュの更新は `main` や `merge_group` 側で行い、キャッシュミス時でも `--locked` や `--frozen-lockfile` により決定論的にビルドできる状態を保つ。

```yaml
# NG（Merge Queue 有効時に必須チェックが起動せず永久 Pending になり、キュー検証も中断されうる）
on:
  pull_request:
  push:
    branches: [main]
concurrency:
  cancel-in-progress: true

# OK（merge_group で全件検証を起動し、キャンセル対象を pull_request のみへ限定する）
on:
  pull_request:
  merge_group:
  push:
    branches: [main]
  workflow_dispatch:
concurrency:
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
```

## ワークフロー定義の構成検査テスト

CI ワークフローの YAML や変更判定の分岐は、レビューの目視だけでは `merge_group` の抜けや逆依存の記載漏れに気付きにくい。
判定ロジックを外出しし、ワークフロー定義そのものも標準ライブラリのみの単体テスト対象に含める。

1. **変更判定スクリプトの外出しと境界テスト**：`changes` ジョブの判定処理を YAML のインライン記述から独立した Python スクリプト（標準ライブラリのみ）へ切り出す。
   純粋関数として分類ロジックを分離しておくと、以下の境界ケースをローカルと CI の双方で高速に回帰検証できる。
   - 非 PR イベント（`push`、`merge_group`、`workflow_dispatch`）での無条件全件実行。
   - 単一パッケージ変更時の対象抽出と、クロス依存を持つパッケージ変更時の逆依存展開（版数検査対象へ逆依存を混ぜないことの確認を含む）。
   - ルート文書ホワイトリストのみ変更時のスキップ、および未知ルートファイル変更時のフェイルクローズ全件実行。
   - 共有資産や CI 定義変更時の全件フォールバック、差分取得不能時とテスト 0 件パッケージ時の安全処理。
2. **ワークフロー YAML の静的構成検査**：同じテストスイートまたは同梱の静的監査 CLI（`scripts/audit_workflows.py`）でワークフロー YAML を標準ライブラリのみで読み込み、以下の構造不変条件を機械検査する。
   - `on:` に `pull_request`、`merge_group`、`push`、`workflow_dispatch` が揃い、`paths-ignore` が使われていないこと。
   - トップレベル `permissions` が `contents: read` のみに絞られ、`concurrency.cancel-in-progress` が `pull_request` 限定であること。
   - 全ジョブへ `timeout-minutes` が設定され、集約ジョブが `if: always()` と全先行ジョブの `needs` 網羅を持ち、キャッシュキーと lockfile 指定が整合していること。

```powershell
$env:PYTHONUTF8="1"; $env:PYTHONIOENCODING="utf-8"
python -B "$HOME/.gemini/config/skills4agy/plugins/agy-quality-gate/skills/github-actions-ci/scripts/audit_workflows.py" --repo . --require-merge-group --format markdown
```

## 原則

- 多段階計画の CI は機能実装を待たず基盤 PR（Phase 0）から導入し、`changes` の判定範囲はジョブ内の走査対象と一致させる。
- 必須ステータスチェックを守るため `paths-ignore` は使わず、`changes`（`fetch-depth: 0` と `--no-renames`）および集約ジョブ（`if: always()`）で安全側スキップを組み立てる。
- PR の差分部分テストと `main` や `merge_group` の全件検証を二層で分け、Merge Queue 有効時は `on.merge_group` と非 PR イベントの全件フォールバックを必須とする。
- ワークフロー定義と変更判定ロジック自体を Python 標準ライブラリの単体テストで回帰検証し、設定の劣化やフォールバック漏れを自動検出する。
- 差分取得不能時や仕様照合対象ドキュメントの変更時は、必ず関連ジョブを実行側へ倒す。
- `node --check` は 1 回の呼び出しにつき先頭 1 ファイルしか見ない仕様を踏まえ、ファイルごとに個別実行する。
- 全ワークフローへ最小 `permissions`、`timeout-minutes`、`pull_request` 限定のキャンセル制御、`--locked` を組み込む。
- リリースは `preflight`（`source_sha` 固定、本番タグ検証、`dry_run` 鍵分離）と公開直前検証の二段で守り、Windows 向けスクリプト検証は `windows-latest` と `python -W error` で押さえ、脆弱性監査は PR と分離して定期実行する。
