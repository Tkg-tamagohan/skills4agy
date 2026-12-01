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
