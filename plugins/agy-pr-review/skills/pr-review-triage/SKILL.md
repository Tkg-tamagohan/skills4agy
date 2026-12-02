---
name: pr-review-triage
description: PR レビュー指摘と GraphQL スレッドを実コードや設計例外と反証確認付きで照合し、トリアージ、再発防止策回収、返信、Resolve、push 後の Devin Review 完了判定まで進める手順。PR 指摘整理や未 Resolve 解消を行うときに使用する。
---

# PR レビュー指摘のトリアージとスレッド整理

既存 PR に複数のレビュー指摘（AI レビューや人間レビュー）が蓄積したときは、一覧をそのまま実装対象にせず、実コード、設計例外、GitHub 上のスレッド状態を反証側から照合して分別計画と反映を行う。
ゴールは、既対応指摘の二重作業、誤検知への迎合による退行、セッション間競合を防ぎ、前ラウンドの再発防止策を引き継ぎながら保留合意分を除く全スレッドが実コミットや反証根拠と一致して整理された状態まで完了させることである。
コマンド実行例、定型返信テンプレート、計画 JSON、Devin API の `decision` 分岐詳細、および再発防止ブロック形式は [references/reply-templates.md](references/reply-templates.md) を参照する。

## 責任範囲の境界

- **仕様判断と要協議の提示**：仕様方針、棄却採否、自動 Resolve 可否の確認形式は、対象スキルが利用可能な場合は `requirements-definition` に委ねる。
- **別セッション移行と誤着工防止**：別セッション向け計画の承認扱いと移行手順は、対象ルールが利用可能な場合は `session-phase-split` に委ねる。
- **常駐システムの境界監査**：対象スキルが利用可能な場合は、実装および PR 更新前の境界条件点検を `systems-pre-pr-audit` に委ね、トリアージと修正計画の段階（Stage 1 と Stage 2）では実施しない。
- **実装差分の不変条件検査**：対象スキルが利用可能な場合は、実装差分とルール Markdown の機械突合および二次精査手順を `invariant-gate` に委ね、本スキルは PR 内再発防止策の抽出とルール Markdown 生成までを担う。
- **テスト規約と Windows CLI**：テスト同期要件は `test-conventions` に委ね、文字化け検査と PowerShell や `gh` の引用と UTF-8 扱いは `verify-file-writes` と `windows-cli-pitfalls` に委ねる（いずれも対象ルールまたはスキルが利用可能な場合）。
- **Devin API シークレット登録**：`DEVIN_API_KEY` と `DEVIN_ORG_ID` の新規発行と環境変数登録の案内は、対象ルールが利用可能な場合は `scoped-secret-provisioning` に委ねる。

## Stage 1：実物照合と反証トリアージ

1. `git log`、現行 HEAD の実装とテストコード、対象リポジトリの `REVIEW.md`（意図的な設計例外と除外対象）や決定記録、および GitHub PR の状態を統合 CLI `scripts/pr_ops.py` 経由で突き合わせる。
   - `REVIEW.md` や決定記録は所在が明示されている場合のみ `rg -n` で該当箇所を絞って照合し、所在不明の探索や長大文書の全文読み込みを行わない。
   - `pr_ops.py status --save-pr-json <tmp>/pr.json --output <tmp>/pr-status.json`（複数 Bot 混在時は `--guardrail-author <login>` を併用）で PR 情報、GraphQL `reviewThreads`、既存再発防止策を一括取得し、`scripts/pr_guardrails.py extract --input pr.json --format summary` で有効な再発防止策と失効履歴を確認する。
2. 指摘件数が 5 件以上のときは、任意で `scripts/triage_decision1.py`（`--input`、`--pr-json`、`--cwd`、`--dry-run` / `--output`）を使い一次プリラベルする。
   - 秘密情報混入時は送信前に終了コード `2` で遮断される。
   - 信頼度 `0.80` 以上、区分 `other` 以外、要確認度 `0.50` 未満をすべて満たす項目は確定候補、残りは重点精査対象（`needs_deep_review: true`）に振り分け、`dispatch_mode` は Stage 2 の作業振り分け参考値として使う。
   - プリラベルに誤検知や設計例外の専用区分はないため、`unfixed_reproduces` 等も次手順の反証確認を通してから採否を決める。
3. 未解消に見える指摘は修正方針を立てる前に次の 3 点で反証側から点検する。
   - **到達可能性の反証**：呼び出し元の型制約、前段の入力検証、ロック取得順序、実行環境前提で発火条件がすでに遮断されていないか確認する。
   - **設計例外と決定記録の照合**：`REVIEW.md` の除外対象や意図的な設計例外、既存決定記録の却下案に対する重複指摘でないか `rg -n` で確認する。
   - **迎合修正による退行点検**：共有スクリプトのシグネチャや終了コードの後方互換性、フェイルクローズ原則、不要な複雑性増大を招かないか確認する。
4. 各指摘を次の 5 区分に仕分け、根拠コミットまたは反証根拠、行番号と回帰テスト ID、関連再発防止策 ID（該当時）、担当区分（「要協議」または「自律適用」を 5 区分と直交させて扱う）を一覧表にする。
   - **現行 HEAD で再現する未修正**：発火経路が実在し退行もないことを確認し、最小限の修正方針を確定する。
   - **主訴解消済みだが残存リスク追補**：既対応コミットと実在する残存境界条件を切り分ける。
   - **現行 HEAD で完全解消済み**：対応コミットと既存回帰テスト ID を特定し、未 Resolve スレッド整理のみへ回す。
   - **実コードで反証できる誤検知（`CONTEST`）**：前段ガードの行番号、型制約、既存テスト ID など一次事実だけで不成立を示し、コード変更対象から外す。
   - **設計例外または費用対効果による見送り（`DECLINE`）**：`REVIEW.md` の意図的な設計例外や決定記録に合致する指摘、PR の主軸を外れる既存部品の全面改善や既知限界追従、または複雑性コストが効果を上回る主観的指摘としてコード変更対象から外す。
5. 仕様方針の選択、過去再発防止策の `retired` 化、`CONTEST` や `DECLINE` の棄却項目（反証根拠と返信案を添える）、および未 Resolve スレッド自動処理の可否は「要協議事項」としてユーザーへ提示する。
   - 原則として承認前に `CONTEST` と `DECLINE` のスレッドを独断で Resolve しない。
   - `/goal` 等で自動 Resolve を事前委任されている自律ループ中に限り、AI Bot 指摘かつ `REVIEW.md` の明記済み条項へ該当する場合のみ条項引用返信と自動 Resolve を許可する。
6. 各指摘の再現有無または反証根拠が揃った時点で Stage 1 の調査を打ち切り、結果と計画を先に提示する。
   - 確認対象は指摘が直接参照する関数、呼び出し元、既存テスト、存在する `REVIEW.md` や決定記録の該当節に限定し、無関係な周辺ファイルの連鎖精読を行わない。
   - 調査中に気付いた近接リスクや改善候補は「依頼範囲外の候補」として箇条書きで添え、実装セッションや `systems-pre-pr-audit` へ委ねる。

## Stage 2：複数セッションとワーカーの分別計画および並行協調

1. 作業を複数セッション（`/boost`、`/swarm`、`/plan` 等）やワーカーへ分けるときは、排他ファイル境界と事前公開 API インターフェースを計画書に明記する。
2. 有効な再発防止策を 1 件以上回収した場合は、`pr_guardrails.py extract --input pr.json --format brief` の出力を計画書、再開プロンプト、およびワーカーブリーフへ組み込む。
3. 同一ワーキングツリーで並行実行する後続プロンプトには、未コミット差分を完了とみなさず先行コミットまたは完了連絡を基準とすること、先行未確定の間は非依存タスクのみ進めることを明記する。
4. Swarm ワーカーのブリーフには作業内容に応じ、`windows-cli-pitfalls`、`verify-file-writes`、`test-conventions` の絶対パス（利用可能なもの）を渡す。
5. 他セッション完了後の統合検証では、前回検証時刻と変更ファイルの更新時刻または `git diff` を比較し、更新があればデルタを精査して全標準検証コマンドを再実行する。
6. 実装完了後かつ PR 更新前に、有効な再発防止策がある場合は `pr_ops.py invariant-check --base origin/main --strict-guardrails`（コミット済み差分のみ時は `--committed-only`）を実行し、新差分が過去制約を破っていないか一次検査する。

## Stage 3：コミット、push、スレッド返信と Resolve、事後検証

1. 返信ドラフトでは「既コミット分のみで完結」「push 後に `{{COMMIT_SHORT}}` を差し替える」「コード変更なしで一次事実により反証または見送り説明」の 3 区分を区別し、議論継続スレッドは計画 JSON で `"resolve": false` とする（書式は `references/reply-templates.md`）。
2. ユーザーから反映指示を受けたら、次の順序で実行する（`git push --force` と既定ブランチへの直接 push は行わない）。
   1. コミットメッセージ、返信計画 JSON、サマリコメント、PR 本文は `write_file` で `$env:TEMP` または `scratch/` 配下へ BOM なし UTF-8 で書き出す（全コマンドで秘密情報、BOM、`U+FFFD`、制御文字を検査）。
   2. コード変更時は `pr_ops.py commit-push --files <対象ファイル...> --message-file <msg.txt>` で明示ファイルのみコミットと `git push origin <branch>` を行い、新 SHA を確定する（テスト内の擬似トークンは `test-conventions` に従い実行時結合とする）。
   3. `pr_ops.py apply-triage --plan <plan.json> --commit-sha <head_sha>`（必要時に `--dry-run`、`--require-zero-unresolved`、`--guardrail-author <login>` を併用）で SHA 差し替え済み返信、`resolveReviewThread`、`pr_guardrails.py` 検証済みブロック付きサマリコメント投稿、GraphQL 再取得、strict 復元、`U+FFFD` 検証までを一括実行する。
   4. PR マージ後も恒久化すべき制約や反復誤検知対策がある場合は、リポジトリ内ファイルを勝手に編集せず完了報告で反映先案（`AGENTS.md`、`.agents/rules/`、`REVIEW.md` 等）のみ提案する。
3. 反映完了後は `apply-triage` の `verification` 全項目（`references/reply-templates.md` 参照）、必要時の PR 本文更新（`gh pr edit --body-file`）、および `git status -sb` クリーンと一時ファイル残存なしを確認して表で報告する。

## Stage 3 後：Devin Review 状態確認と再レビューループ

push 直後は GitHub GraphQL だけでは 0 件完了と解析中を区別できないため、`pr_ops.py status --check-devin`（自動起動待ち後も `not_found` または明示指示時のみ `--trigger-devin` を同一 `commit_sha` あたり最大 1 回）を実行し、Devin API の完了状態と未 Resolve 件数を突き合わせる。
`decision` フィールド（`completed`、`in_progress`、`stale_commit`、`triggered`、`already_running`、`not_found`、`fallback_github_only`、エラー系）の分岐詳細と実行例は `references/reply-templates.md` に従う。

再レビューループの迎合スパイラルを防ぐため、次の収束基準を守る。

- **ラウンド収束上限**：2 ラウンド目以降で機能不具合、データ破損、セキュリティ欠陥に当たらない軽微な表現調整や主観的スタイル提案は迎合修正せず `DECLINE` 候補とする（直前コミットの退行、テスト欠落、`REVIEW.md` 優先観点違反は除外して精査する）。
- **ピンポン指摘の停止**：前ラウンドの修正や確定済み決定記録と逆方向の実装を求める指摘は「要協議（ピンポン競合）」として自動ループを止め、ユーザーへ判断を仰ぐ。
- **主軸外の周辺課題切り出し**：PR の主軸を外れるため `DECLINE` とした有効な周辺改善や既知限界の抜本対策は現 PR で追いかけず、別管理のドキュメントまたは Issue への転記候補として提示する。

## 原則

- 指摘一覧を鵜呑みにせず、現行 HEAD のコード、テスト、`git log`、GraphQL スレッド、`REVIEW.md`、決定記録で実物と設計意図の両面から反証照合し、誤検知や過剰設計への迎合修正を行わない。
- 共有ワーキングツリー上の未コミット差分は完了証拠として扱わず、コード変更を伴う対応は push 後に確定ハッシュを差し替えて投稿し、GraphQL 再取得で事後検証する。
- PR 固有の再発防止メモをリポジトリ内ファイルへコミットせず、PR コメントのマーカーブロックとリポジトリ外の一時ファイルで受け渡す。
- トリアージと計画フェーズの責務は再現または反証の確認と方針決定にとどめ、一次照合後の周辺境界監査は実装フェーズへ分離する。
