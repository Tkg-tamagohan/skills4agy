# 決定記録（skills4agy）

本ファイルは、`skills4agy` リポジトリにおける設計境界と運用方針の決定を追記専用（ADR 形式）で記録する。
既存の決定を変更する場合は旧項目を上書きせず、`Status / Supersedes` に置き換え元 ID を記した新しい ADR を末尾へ追記する。
関連するレビュー例外は `REVIEW.md`、主軸から切り出した残課題は `docs/deferred-followups.md` を参照する。

## ADR-GUARD-01: pretool_guard.py Stage 1 の静的解析境界とフォールバック方針

- **Status / Supersedes**：`active` / `なし`
- **Decision**：`plugins/agy-quality-gate/scripts/pretool_guard.py` の Stage 1（ローカル静的判定）は、通常モードの明確な安全ホワイトリストおよび主要破壊パターンの高速遮断に責務を限定する。
  動的実行（変数間接参照、スプラッティング、スクリプトブロック動的呼出等）や 3 シェル（PowerShell、cmd.exe、POSIX bash）の網羅的な難読化解除を静的正規表現パーサで追いかけず、未解釈または曖昧な構文は Stage 2 Decision 1 または `force_ask` / `ask` へフォールバックさせる。
- **Rejected Alternatives & Reason**
  - 静的正規表現パーサの逐次拡張で全回避を封じる案：3 種のシェル文法には無限の難読化表現が存在し、フェイルオープンな `is_teamwork=True` ブラックリスト上で 1 構文を塞ぐたびに別構文が通過して収束しなかった。
  - `/teamwork` 自動許可モードを即時廃止する案：通常の自律実行における安全な作業コマンドまで毎回確認待ちとなり、運用上の実用性が大きく低下する。
- **Verbatim Raw Evidence**

```text
PR #20 (aef4a9d..34b9b68) Teamwork 集計と差分実測:
Iter 2-12: 11 ラウンド / 壁時計 182.5 分 (全体の 63.6%)
総コンテキスト: 186,281,562 トークン (全体の 63.2%) / 出力 2,119,988 トークン (71.5%)
pretool_guard.py: 4,593 行 -> 6,303 行 (+1,710 行 / +37.2%)
test_pretool_guard.py: 2,647 行 -> 4,034 行 (+1,387 行 / +52.4%)
Iter 12 終了時点でも新たに 28 件の回避で FAIL、ユーザー指示により打ち切り
```

- **Revert Condition（再検討条件）**：別 PR（`docs/deferred-followups.md` の `FU-001`）で `is_teamwork=True` 経路をフェイルクローズ化、または OS や AST ベースの検査基盤へ移行した場合。
- **Source**：[session](conversation://6f5bf418-c4e1-4e05-a902-ee317979c618) `(6f5bf418-c4e1-4e05-a902-ee317979c618, 117, 119)`、PR #20（コミット `34b9b68`）

## ADR-SCOPE-01: 主軸と非対象の事前定義および主軸外課題の docs/ 切り出し運用

- **Status / Supersedes**：`active` / `なし`
- **Decision**：複数段階の開発や改修、および `/teamwork`、`/swarm`、`/goal` の自律実行では、着手前に主軸、非対象、周辺修正の反復上限（原則 2 ラウンド）、残課題の切り出し先（例：`docs/deferred-followups.md`）を明記する。
  主軸外の既存部品改善や主軸外で 2 ラウンドを超える反復修正は現 PR で抱え込まず、原則レベルの対応方針と一次根拠を添えて後続タスク向けの引継ぎ文書へ切り出す運用を `skills4agy` の共通ルールとスキルへ恒久化する（主軸の必須完了条件に関わる不具合は切り出さず対処を続け、収束しない場合は未達としてユーザーへ判断を仰ぐ）。
- **Rejected Alternatives & Reason**
  - 常時ルール `AGENTS.md` を無変更とし条件付きルールとスキルだけで運用する案：常時適用される最小限の切り出し指針が欠け、単発セッションで周辺修正が拡大する余地が残る。
  - 条件付きルール `scope-and-iteration-guard.md` を新設せず `pre-pr-verification.md` のみ更新する案：`agy-quality-gate` を無効化した環境や、PR 作成前の着手および起動プロンプト作成段階で発火しない。
  - 本 PR 内で `pretool_guard.py` のコード改修も同時実施する案：文書とルールの恒久化という主軸にコード改修が混在し、検証範囲と変更リスクが広がるため別 PR（`FU-001`、`FU-002`）へ切り出した。
- **Verbatim Raw Evidence**

```text
PR #20 経緯の一次確認:
Stage 0-2 + Iter 1 (約 47 分): reviewer=APPROVE, challenger=PASS, auditor=CLEAN
Iter 2-12 (182.5 分): 既存 pretool_guard.py の周辺修正連鎖へ拡大し自律収束せず
ユーザー介入で打ち切り後、本来の Stage 3 (PR, CI, Merge, 移行) は 54.6 分で完了
```

- **Revert Condition（再検討条件）**：導入後の `session-context-audit` または運用実績で、2 ラウンド上限が正当な不具合修正を早期遮断する事例が継続的に観測された場合、または組み込み `/teamwork` 側に同等の収束ガードが標準実装された場合。
- **Source**：[session](conversation://6f5bf418-c4e1-4e05-a902-ee317979c618) `(6f5bf418-c4e1-4e05-a902-ee317979c618, 117, 119)`、[session](conversation://d73a8c9d-fddc-47ea-87a9-48e7a27ffd35) `(d73a8c9d-fddc-47ea-87a9-48e7a27ffd35, 0, 0)`、PR #20（コミット `34b9b68`）

## ADR-CLI-01: Phase 1.5 Hook 連携と Phase 2 バイナリ移行を見据えた共通 CLI 規約と呼び出し口

- **Status / Supersedes**：`active` / `なし`
- **Decision**：Phase 1.5 の `PreInvocation` 反復上限ガードおよび Phase 2 のバイナリ移行候補 CLI では、実装言語に依存しない共通 CLI 規約を採用する。
  標準入出力と出力ファイルは UTF-8（BOM なし）および LF 改行に揃え、全対象 CLI に副作用なしの `--version`、`--help`、`--cli-schema` を必須とする。
  `hooks.json` および `SKILL.md` の呼び出し口は、既存の `.py` を薄いシム（`SKILLS4AGY_BACKEND=auto|native|python` による自動フォールバック付き）として維持し、ネイティブバイナリへ差し替えても呼び出しコマンドを変更しない。
  Phase 1.5 の `PreInvocation` 反復上限ガードは `plugins/agy-quality-gate/hooks.json` のフラット配列へ独立追加し、`teamwork` と `teamwork_orchestrator` の `.system_generated/subagents/*.json` から検証系サブエージェント（`teamwork_reviewer`、`teamwork_challenger`、`teamwork_auditor`）の生成ラウンド数を O(1) で計測しつつ `invocationNum` 上限を補助併用する。
  上限到達時は 2 段階制御（軟上限の既定 2 ラウンド超過で `systemMessage` 切り出し警告を注入し、硬上限の既定 4 ラウンドまたは `invocationNum` 上限で `terminationBehavior: "terminate"` と `errorMessage` により停止）とし、状態は `PLUGIN_DATA`、未設定時は `artifactDirectoryPath` または OS 一時領域へ非リパースポイント検証および原子的書込で保持する。
  Python AST に依存する `argparse_flag_audit.py` の代替として、Git 追跡の静的スキーマファイル（`.cli-schema.json`）、ライブ `--cli-schema` 突合テスト、および Python とネイティブ双方に対するゴールデン入出力パリティ試験の 3 層検査を採用する。
- **Rejected Alternatives & Reason**
  - `hooks.json` や `SKILL.md` からネイティブバイナリを直接呼び出す案：Windows の `hooks.json` 実行シェルである `cmd /c` は `"./cmd/git.exe"` のようなスラッシュ区切り相対パスで終了コード `1` を返して失敗し、`check_plugin.py` はバックスラッシュと `$PLUGIN_ROOT` を禁止しつつプラグイン内実ファイルの存在を要求するため、Windows と Linux のクロス環境で両立しない。
  - PATH 登録済み単一コマンドを `hooks.json` へ直接記述する案：ゼロ設定の `git pull --ff-only` 運用が崩れ、`check_plugin.py` のファイル実在検査も素通りする。
  - `PreInvocation` で毎ターン `transcript.jsonl` 全文を再走査する案：数 MB 級のログに対する毎ターン解析がモデル呼び出し前の遅延を招く。
  - 軟上限で警告のみに留める案、または 2 ラウンド超過で即時停止する案：警告のみでは暴走を物理遮断できず、2 ラウンド即停止では主軸の必須不具合修正まで早期遮断するおそれがある。
- **Verbatim Raw Evidence**

```text
Windows cmd /c 相対 POSIX パス検証 (2026-12-01 実機計測):
cmd /c '"C:/Program Files/Git/cmd/git.exe" --version' -> rc=1
cmd /c 'C:/Program Files/Git/cmd/git.exe --version'   -> rc=1
cmd /c '"./cmd/git.exe" --version'                    -> rc=1
cmd /c 'scripts/pretool_guard.py'                     -> rc=1
cmd /c 'python scripts/pretool_guard.py --help'       -> rc=0

実機 ~/.gemini/antigravity/brain/*/.system_generated/subagents/*.json 集計:
140 teamwork_worker / 80 teamwork_reviewer / 78 teamwork_explorer
 70 teamwork_auditor / 65 teamwork_challenger / 8 teamwork / 8 teamwork_orchestrator
```

- **Revert Condition（再検討条件）**：Antigravity 本体側で `hooks.json` の OS 別コマンド定義や直接バイナリ起動仕様が追加された場合、または組み込み `/teamwork` に同等の反復上限ガードが標準実装された場合。
- **Source**：[session](conversation://eec018c6-26b8-4fb2-9b0c-0d89911bd077)、設計文書 `docs/cli-contract-and-phase2-design.md`

## ADR-BIN-01: Phase 2 バイナリ移行の Go / No-Go 基準、配布方針、および判断順序

- **Status / Supersedes**：`active` / `なし`
- **Decision**：Phase 1.5（`PreInvocation` 反復上限ガード）の実装とローカル検証を完了したあと、PR を作成する前に Phase 2 の判断を実施する。
  Phase 2 の判断では、(1) `pretool_guard.py` の遅延 import 最適化検証、(2) `FU-001`（`is_teamwork=True` 経路のフェイルクローズ化）の方針整理、(3) `audit_context_metrics` を対象とする最小 PoC の Go / No-Go 判断を実施し、その結果を踏まえて PR 構成（Phase 1.5 単独 PR か統合か）を決定する。
  Phase 2 へ進む場合の実装言語は Rust（単一ワークスペース、最小クレート、単一マルチコールバイナリ `skills4agy-core`）を第一推奨とする。
  バイナリは Git へ直接コミットせず、GitHub Releases から作業ツリー外キャッシュ（`SKILLS4AGY_BIN_DIR`、`PLUGIN_DATA/bin/<version>/<os>-<arch>/`、または OS 標準ユーザーキャッシュ）へ明示コマンドで取得する。
  シムは起動前にバイナリおよび親ディレクトリ鎖のリパースポイント非存在と、Git 追跡マニフェスト（`shared/native_manifest.json`）に固定した SHA-256（必要に応じ Ed25519 署名併用）を検証し、未取得や不一致時は Hook 内で通信せず Python 実装へフォールバックする。
  `slop_lint.py`、`discover_contract_scope.py`、および API や外部 CLI 待ちが支配的なスクリプト群はバイナリ化対象外とし Python を維持する。
- **Rejected Alternatives & Reason**
  - `pretool_guard.py` を即座にネイティブ移植する案：実測 152.5–157.8 ms のうち判定本体 `evaluate_stage1` は 0.39–2.05 ms であり、遅延の主因はトップレベル import（`run_decisions` 46.1 ms、`argparse` 14.1 ms、6,303 行 `__main__` コンパイル 26.7 ms）にある。
    `FU-001` 確定前の移植は 2 言語の二重保守を生む。
  - コンパイル済みバイナリを Git 直接コミットまたは Git LFS で配布する案：直接コミットは履歴を永続肥大させ、Git LFS は全環境への `git-lfs` 導入を強制し本番の軽量 `git pull --ff-only` 運用を損なう。
  - `slop_lint.py` をバイナリ置換する案：`check_hygiene.py` の `importlib` インプロセス読込やテストの内部直接 import と密結合しており、全リポ Markdown 一括検査の実測差分も 387–425 ms に収まる。
- **Verbatim Raw Evidence**

```text
計測環境: Windows 10.0.26300 / 16 vCPU / Python 3.11.9 / rg 15.2.0
ローカルログ母集団: 1,133 会話 / transcript.jsonl 239.3 MB + transcript_full.jsonl 464.5 MB (計 703.8 MB)

cmd /c exit 0                                  : med    7.7 ms
rg --version (direct / cmd /c)                 : med    5.9 ms / 18.1 ms
python -c pass / python -B -S -c pass          : med   18.8 ms / 15.2 ms
pretool_guard.py --dry-run (direct / cmd /c)   : med  133.5 ms / 152.5-157.8 ms
  内訳: import 106.2 ms (run_decisions 46.1 ms, argparse 14.1 ms, compile 26.7 ms)
        evaluate_stage1: 0.39 ms (simple) / 2.05 ms (complex)
discover_contract_scope.py --root . json       : med   97.1-98.2 ms
slop_lint.py --strict README.md                : med  152.4-159.1 ms (全リポ一括差分 387-425 ms)
preflight_drift.py scan --repo . json          : med 2283.4-2359.5 ms
search_session_logs.py --stats-only (rg/--no-rg): med 3011.1-3129.0 ms (冷 8035.7 ms) / 3829.2-4258.2 ms
audit_context_metrics.py --no-full-lookup json : med 5010.0-7694.5 ms
audit_context_metrics.py (full lookup) json    : med 5989.2 ms (温) / 32998.0 ms (冷)
```

- **Revert Condition（再検討条件）**：最小 PoC で高速化倍率が 4 倍未満またはウォーム中央値が 1.0 秒超過の場合、パリティ差分が 2 ラウンド以内で収束しない場合、CI 増分が PR あたり 5 分を超える場合、または Windows 環境でゼロ設定 `git pull` とフォールバック運用を安定維持できない場合は Phase 2 を撤退して Python 維持へ戻す。
- **Source**：[session](conversation://eec018c6-26b8-4fb2-9b0c-0d89911bd077)、設計文書 `docs/cli-contract-and-phase2-design.md`

## ADR-BIN-02: PR 前 Phase 2 実測判断結果（Hook 系 Rust 不要、FU-001 方針確定、Rust PoC 保留、PR 段階分離）

- **Status / Supersedes**：`active` / `なし`（`ADR-BIN-01` の判断手順を実行した結果を確定）
- **Decision**：Phase 1.5（`teamwork_iteration_guard.py` および `.cli-schema.json` 優先監査）のローカル検証完了後に実施した PR 前 Phase 2 判断 3 点の結果を受け、以下を決定する。
  1. Hook 系 2 本（`pretool_guard.py` と `teamwork_iteration_guard.py`）はいずれもネイティブ移植を行わず Python を維持する。
     `teamwork_iteration_guard.py` は実測ウォーム p95 が 65.5 ms（18 件走査でも 94.5 ms）で G1 基準（100 ms 以上）を下回り、`pretool_guard.py` も遅延 import と薄いエントリポイントによる `.pyc` キャッシュ分離のシミュレーションでウォーム中央値 69.3 ms、p95 96.5 ms（現行 150.4 ms から 54% 削減）と G1 基準を下回ることを確認した。
  2. `FU-001`（`pretool_guard.py` の `is_teamwork=True` 経路フェイルクローズ化）は、許可コマンドの厳格ホワイトリスト化ではなく、動的実行シンク、間接コマンド呼び出し、および文字列難読化リテラルの 3 構文クラスを一括で `force_ask` へ落とす不変条件チェックを追加し、残余の既知限界を `REVIEW.md` へ明文化する方針（案 A）を採用する。
  3. `audit_context_metrics` の Rust 最小 PoC は現時点で **No-Go（保留）** とする。
     ウォーム実行時間 5.86 秒（CPU 比率 97.2%）は技術的には G2 の前提を満たすものの、Hook 系 2 本が Rust 不要となった状況で、日次から週次実行の手動監査 CLI 1 本のみを理由に Rust ワークスペース、GitHub Releases バイナリ配布、SHA-256 マニフェスト同期、および 2 言語パリティ保守を導入する費用対効果が見合わない。
  4. PR は段階分離する。
     PR A（現ブランチ `feat/phase15-teamwork-iteration-guard`）では Phase 1.5 実装と本判断記録を単独でまとめ、PR B（後続別 PR）で `pretool_guard.py` の遅延 import と `.pyc` コア分離（`FU-003`）および `FU-001` 案 A をセットで実装する。
- **Rejected Alternatives & Reason**
  - Phase 1.5 と `pretool_guard.py` 最適化を 1 本の PR へ統合する案：新設 Hook（`PreInvocation`）のレビューと既存 6,303 行の `PreToolUse` リファクタリングが混在し、差分レビューと切り戻しの粒度が粗くなる。
  - `FU-001` で許可コマンド集合による厳格ホワイトリスト化を採用する案：`/teamwork` が扱う多様なビルドツールや補助コマンドで誤停止が頻発し、自律実行の摩擦と保守コストが増大する。
  - `audit_context_metrics` 単体のために Rust 最小 PoC を即時着手する案：コールド実行では Windows の `io.open` 自体が 53.58 秒（87%）を占めており、ウォーム 5.5 秒短縮のみに対するマルチ言語配布基盤の保守負荷が過大である。
- **Verbatim Raw Evidence**

```text
計測環境: Windows 10.0.26300 / 16 vCPU / Python 3.11.9 / rustc 1.100.0 / cargo 1.100.0

[Phase 1.5 PreInvocation 実測 (runs=15, warmup=2)]
direct: hook fast-path (non-teamwork)       : med= 47.7 ms  p95=100.3 ms
cmd /c: hook fast-path (non-teamwork)       : med= 61.5 ms  p95= 65.5 ms
cmd /c: --dry-run (empty stdin)             : med= 73.5 ms  p95= 79.5 ms
cmd /c: hook teamwork (18 subagents, hard)  : med= 77.3 ms  p95= 94.5 ms

[pretool_guard.py 遅延 import + .pyc 分離シミュレーション (cmd /c, git status, runs=15)]
CURRENT cmd /c pretool_guard                : med=150.4 ms  p95=160.9 ms
SIM A cmd /c (lazy rd+argparse, single)     : med= 95.7 ms  p95=110.4 ms
SIM B cmd /c (lazy rd+argparse + .pyc core) : med= 69.3 ms  p95= 96.5 ms
SIM B direct (lazy rd+argparse + .pyc core) : med= 55.9 ms  p95= 58.8 ms
import 内訳: rd=45.2-47.7 ms, pathlib=6.4 ms, dh=5.9-6.3 ms, argparse=2.1-2.8 ms, dc=0.6-0.7 ms

[audit_context_metrics.py 実測プロファイル (1,131 セッション / transcript.jsonl 251.3 MB)]
ウォーム: discover+sub_types=398.5 ms, analyze(lookup_full=T)=5461.6 ms, analyze(lookup_full=F)=4352.3 ms
          pure open+read seq=123.9 ms (2.8%), 8 threads=98.6 ms -> CPU 比率 97.2%
コールド (cProfile): total=61.97 s のうち io.open (1,969 回)=53.58 s (87%, 27 ms/回)
```

- **Revert Condition（再検討条件）**：ローカルログ母集団の増大により `audit_context_metrics.py` のウォーム実行時間が純 Python 並列化後も 5 秒以上へ悪化した場合、または高頻度実行が必要な複数の走査 CLI で共通の Rust バイナリ投資対効果が成立した場合。
- **Source**：[session](conversation://887318b5-24e0-4db8-95c3-4bc1c1e20e5e)、設計文書 `docs/cli-contract-and-phase2-design.md`、引継ぎ一覧 `docs/deferred-followups.md`
