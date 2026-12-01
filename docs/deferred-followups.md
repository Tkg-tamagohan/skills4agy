# 後続タスク向け引継ぎ事項（主軸外切り出し一覧）

本ファイルは、各 PR や作業フェーズの主軸（本来の開発目的と変更対象）から外れる既存部品の周辺改善や、反復上限に達して切り出した残課題を、後続タスクや別 PR 向けに引き継ぐための記録である。
各項目は個別パッチの羅列ではなく、切り出し理由、一次根拠、次に扱う際の原則レベルの対応方針と終了条件を記載する。
状態は `open`、`in-progress`、`done`、`wontfix` のいずれかで管理する。

## FU-001: `pretool_guard.py` の `is_teamwork=True` 経路のフェイルクローズ化検討

- **状態**：`done`
- **発生元**：PR #20（4 プラグイン再編、`34b9b68`）
- **切り出し理由**：主軸（4 プラグイン分割）外の既存アーキテクチャ課題であり、静的ブラックリストの逐次拡張では収束しないため（決定記録 `ADR-GUARD-01`）。
- **現象と一次根拠**：`plugins/agy-quality-gate/scripts/pretool_guard.py:5920-5986` はブラックリスト非該当時に `allow` を返す構造のため、動的変数間接参照（`$c='Remove-Item'; &$c`、`@p` スプラッティング、`CMD=rm; $CMD`）や未対応の難読化構文が通過する。
- **原則レベルの対応方針と終了条件**：個別構文の正規表現追加は行わず、`ADR-BIN-02` で採択した案 A に従い、動的実行シンク（パイプ `iex`、`Invoke-Expression`、`eval`、`ScriptBlock::Create` 等）、間接コマンド呼び出し（`& $var`、`&(...)`、`. $var`、`@var` スプラッティング、POSIX コマンド位置 `$CMD`）、および文字列難読化リテラル（bash `$'...'`、コマンドおよびフラグ位置のブレース展開、PowerShell バッククォート難読化）の 3 構文クラスを一括で `force_ask` 化する不変条件チェック（`_detect_teamwork_dynamic_exec_or_obfuscation`）を追加し、残余の既知限界を `REVIEW.md` へ明文化した。
  通常 `/teamwork` 作業コマンドの非退行および 3 構文クラス遮断テスト（`test_p2_53_fu001_dynamic_exec_and_obfuscation_force_ask`）の通過を確認した。

## FU-002: `pretool_guard.py` Iter 12 残課題 6 構文のトリアージ（`FU-001` 方針確定後）

- **状態**：`done`
- **発生元**：PR #20（`34b9b68`）のローカル Teamwork 実行ログ（リポジトリ外成果物 `orchestrator_gen2/GATE_STATUS.md` L118-L124、調査要約は決定記録 `ADR-GUARD-01` および [session](conversation://6f5bf418-c4e1-4e05-a902-ee317979c618) `(6f5bf418-c4e1-4e05-a902-ee317979c618, 116, 118)` に記録）
- **切り出し理由**：Iter 12 でユーザー指示により打ち切った 3 シェル難読化のエッジケース群。
- **現象と一次根拠**：(1) `cmd.exe` 引数位置の連続スラッシュフラグ（`rd /s/q src` 等）、(2) PowerShell パイプおよびフラグ付き `iex`（`'...' | iex`、`iex -Command ('...')`）、(3) 空白なし `&('...')-Flag` および `&$('...')`、(4) bash ブレース展開フラグ（`rm {-r,-f}`、`bash {-c,-x}`）、(5) bash ANSI-C クォート（`$'rm'`、`eval $'...'`）、(6) 動的変数とスプラッティング。
- **原則レベルの対応方針と終了条件**：(2) から (6) の 5 構文は `FU-001` 案 A の 3 構文クラス一括 `force_ask` 化で原則レベル吸収を完了し（`test_p2_53`）、(1) の `cmd.exe` 固有連続スラッシュ記法（`rd /s/q` 等）は静的パーサ肥大化を避けるため明示的な既知限界として `REVIEW.md` の意図的な設計例外節へ記録して仕分けを完了した。

## FU-003: `pretool_guard.py` の遅延 import と `.pyc` コア分離による起動高速化

- **状態**：`done`
- **発生元**：Phase 1.5 の PR 前 Phase 2 判断（`ADR-BIN-02`）
- **切り出し理由**：Phase 1.5（新設 `PreInvocation` ガード）と既存 6,303 行 `pretool_guard.py` の改修を 1 PR に混在させず、レビュー粒度と切り戻し境界を保つため。
- **現象と一次根拠**：現行 `pretool_guard.py` の `cmd /c` 経由ウォーム応答は中央値 150.4 ms（p95 160.9 ms）であり、主因はトップレベル `import run_decisions`（45.2–47.7 ms）、`argparse`（2.1–2.8 ms）、および `__main__` 6,303 行の毎回コンパイルにある。
- **原則レベルの対応方針と終了条件**：`plugins/agy-quality-gate/scripts/pretool_guard.py` を薄いエントリポイント（import 時は `sys.modules[__name__]` を `pretool_guard_core` へ透過エイリアス）とし、本体を `pretool_guard_core.py` へ分離して `.pyc` キャッシュを有効化、`run_decisions` と `argparse` の遅延 import、および静的スキーマ `pretool_guard.cli-schema.json` を実装した（`test_p2_54_fu003_lazy_import_and_cli_schema_contract` 通過）。
