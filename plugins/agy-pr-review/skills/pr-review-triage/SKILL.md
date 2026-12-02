---
name: pr-review-triage
description: PR レビュー指摘と GraphQL スレッドを実コードや設計例外と反証確認付きで照合し、トリアージ、再発防止策回収、返信、Resolve、push 後の Devin Review 完了判定まで進める手順。PR 指摘整理や未 Resolve 解消を行うときに使用する。仕様判断は requirements-definition、境界監査は systems-pre-pr-audit、差分検査は invariant-gate に委ねる（いずれも対象スキルが利用可能な場合）。
---

# PR レビュー指摘のトリアージとスレッド整理

既存 PR に複数のレビュー指摘（AI レビューや人間レビュー）が蓄積したときは、一覧をそのまま実装対象にせず、実コード、設計例外、GitHub 上のスレッド状態を反証側から照合して分別計画と反映を行う。
ゴールは、既対応指摘の二重作業、誤検知への迎合による退行、セッション間競合を防ぎ、前ラウンドの再発防止策を引き継ぎながら保留合意分を除く全スレッドが実コミットや反証根拠と一致して整理された状態まで完了させることである。

## 責任範囲の境界

- **仕様判断と要協議の提示**：仕様方針、棄却採否、自動 Resolve 可否の確認形式は、対象スキルが利用可能な場合は `requirements-definition` に委ねる。
- **別セッション移行と誤着工防止**：別セッション向け計画の承認扱いと移行手順は、対象ルールが利用可能な場合は `session-phase-split` に委ねる。
- **常駐システムの境界監査**：対象スキルが利用可能な場合は、実装および PR 更新前の境界条件点検を `systems-pre-pr-audit` に委ね、トリアージと修正計画の段階（Stage 1 と Stage 2）では実施しない。
- **実装差分の不変条件検査**：対象スキルが利用可能な場合は、実装差分とルール Markdown の機械突合および二次精査手順を `invariant-gate` に委ね、本スキルは PR 内再発防止策の抽出とルール Markdown 生成までを担う。
- **テスト規約と Windows CLI**：テスト同期要件は対象ルールが利用可能な場合は `test-conventions` に委ね、文字化け検査と PowerShell/`gh` の引用や UTF-8 扱いは対象ルール・スキル（`verify-file-writes`、`windows-cli-pitfalls`）が利用可能な場合はそちらに委ねる。
- **Devin API シークレット登録**：`DEVIN_API_KEY` と `DEVIN_ORG_ID` の新規発行および環境変数登録の案内は、対象ルールが利用可能な場合は `scoped-secret-provisioning` に委ねる。

## Stage 1：実物照合と反証トリアージ

1. `git log`、現行 HEAD の実装とテストコード、対象リポジトリに存在する `REVIEW.md`（意図的な設計例外と除外対象）や決定記録、および GitHub PR の状態を統合 CLI `scripts/pr_ops.py` 経由で取得して突き合わせる。
   - `REVIEW.md` や決定記録の所在が明示されている場合のみ `rg -n` で該当箇所を絞って照合し、所在が示されていない決定記録の探索や長大文書の全文読み込みを行わない。
   - `pr_ops.py status --save-pr-json <tmp>/pr.json --output <tmp>/pr-status.json`（公開リポジトリや複数 Bot 混在時は `--guardrail-author <login>` を併用）で PR 本文、コメント、レビュー総評、CI チェック集計、GraphQL `reviewThreads`（全ページ）、および既存再発防止策を一括取得する。
   - 取得した PR JSON に対して `scripts/pr_guardrails.py extract --input pr.json --format summary`（必要時は `--author <login>` を併用）を実行し、信頼できる投稿者による有効な再発防止策と失効履歴を確認する。
2. 指摘件数が多い場合（目安 5 件以上）は、任意で同梱の `scripts/triage_decision1.py` を使い、取得済み `pr-status.json`（または `reviews.json`）を一次プリラベルして確定候補の根拠照合と要精査項目の検証へ集中する。
   - `--input` は `reviews.json` 配列と `pr_ops.py status` 出力 JSON（`"review_threads"` を持つオブジェクト）を自動判別し、`--pr-json` でレビュー総評本文（配列入力との併用時も有効で、ID 重複時は入力側を優先）、`--cwd` で `pr.headRefOid` 時点の前後 15 行スニペットと直近コミットを安全に補完する。
   - 各指摘を `triage_bucket`、`needs_human_confirmation`、`severity`、`dispatch_mode` の 4 問で並列分類し、API トークンや秘密鍵ヘッダの混入時は送信前に終了コード `2` で遮断する。
   - 信頼度 `0.80` 以上、区分 `other` 以外、要確認度 `0.50` 未満をすべて満たす項目は確定候補（`needs_deep_review: false`）に振り分け、残りを重点精査対象（`needs_deep_review: true`）へ上げる。
   - `dispatch_mode`（`single_session`、`boost_deep`、`swarm_parallel`、`plan_first`、`other`）は `needs_deep_review` 判定には影響させず、Stage 2 の `/boost`、`/swarm`、`/plan` や単一セッション振り分けの参考指標として使う。
   - プリラベル区分には誤検知や設計例外の専用ラベルがないため、`unfixed_reproduces` や高 `severity` が返った項目も修正前提で扱わず、次手順の反証確認を通してから採否を決める。

```powershell
$env:PYTHONUTF8="1"; $env:PYTHONIOENCODING="utf-8"
python "$HOME/.gemini/config/skills4agy/plugins/agy-pr-review/skills/pr-review-triage/scripts/pr_ops.py" status --save-pr-json "$env:TEMP/pr.json" --output "$env:TEMP/pr-status.json"
python "$HOME/.gemini/config/skills4agy/plugins/agy-pr-review/skills/pr-review-triage/scripts/pr_guardrails.py" extract --input "$env:TEMP/pr.json" --format summary
# 事前検証（API キー不要、ペイロード構造と秘密情報検査のみ）
python "$HOME/.gemini/config/skills4agy/plugins/agy-pr-review/skills/pr-review-triage/scripts/triage_decision1.py" --input "$env:TEMP/pr-status.json" --pr-json "$env:TEMP/pr.json" --cwd . --dry-run
# 本実行（GEMINI_API_KEY 設定済み、--dry-run を外して一次プリラベルを取得して保存）
python "$HOME/.gemini/config/skills4agy/plugins/agy-pr-review/skills/pr-review-triage/scripts/triage_decision1.py" --input "$env:TEMP/pr-status.json" --pr-json "$env:TEMP/pr.json" --cwd . --output "$env:TEMP/triage-prelabel.json"
```

3. 未解消に見える指摘は修正方針を立てる前に次の 3 点で反証側から妥当性と副作用を点検する。
   - **到達可能性の反証**：呼び出し元の型制約、前段の入力検証、ロック取得順序、実行環境前提によって指摘の発火条件がすでに遮断されていないか確認する。
   - **設計例外と決定記録の照合**：`REVIEW.md` の除外対象や意図的な設計例外、および既存決定記録の却下案に対する重複指摘でないか `rg -n` で確認する。
   - **迎合修正による退行点検**：指摘どおりに変更した場合に、共有スクリプトのシグネチャや終了コードを変えて後方互換性を壊さないか、フェイルクローズ原則（拒否や確認フォールバック、有界キュー）を緩めないか、発生しない理論値のために複雑性を増やさないか確認する。
4. 各指摘を次の 5 区分（事実と処置の分類）に仕分け、根拠コミットまたは反証根拠、実在する行番号と回帰テスト ID、関連する再発防止策 ID（該当がある場合）、担当区分（仕様未決項目は「要協議」へ仮置きし、人間確認の要否である「要協議」と「自律適用」を 5 区分と直交させて扱う）を一覧表にする。
   - **現行 HEAD で再現する未修正**：発火経路が実在し修正による退行もないことを確認したうえで、再現箇所と最小限の修正方針を確定する。
   - **主訴解消済みだが残存リスク追補**：既対応コミットと、実在する残存境界条件を切り分ける。
   - **現行 HEAD で完全解消済み**：対応コミットと既存回帰テスト ID を特定し、未 Resolve スレッド整理のみの対象へ回す。
   - **実コードで反証できる誤検知（`CONTEST`）**：前段ガードの行番号、型制約、既存テスト ID など一次事実だけで不成立を示せる指摘として分類し、コード変更の対象から外す。
   - **設計例外または費用対効果による見送り（`DECLINE`）**：`REVIEW.md` の意図的な設計例外や既存決定記録に合致する指摘、PR の主軸を外れる既存部品の全面改善や意図的な設計例外に該当する既知限界の追従、または複雑性コストが効果を上回る主観的指摘として分類し、コード変更の対象から外す。
   - 回収済みの有効な再発防止策と照合し、過去ラウンドと同種パターンの再発や横展開漏れに当たる真陽性の指摘には該当 ID（例 `PRG-001`）を一覧表へ併記し、照合範囲は今回の指摘対象ファイルと関連関数に限定する。
5. 仕様方針の選択を伴う項目、過去の再発防止策と矛盾する仕様変更（該当 ID を `retired` へ移すかどうか）、`CONTEST` または `DECLINE` としてコード変更なしで棄却する項目（反証根拠と返信案を添える）、および未 Resolve スレッドを自動返信と Resolve してよいかは「要協議事項」としてユーザーへ提示する。
   - 正当な指摘の誤棄却を防ぐため、原則として承認前に `CONTEST` と `DECLINE` のスレッドを独断で Resolve しない。
   - ユーザーが `/goal` 等で自動 Resolve を事前委任している自律ループ中に限り、AI Bot 指摘かつ `REVIEW.md` の除外対象または意図的な設計例外に明記済みの条項へ該当する場合のみ、条項引用返信と自動 Resolve を許可する。
6. 各指摘の再現有無または反証根拠が揃った時点で Stage 1 の調査を打ち切り、結果と計画を先に提示する。
   - 確認対象は指摘が直接参照する関数、呼び出し元、対応する既存テスト、存在する `REVIEW.md` や決定記録の該当節に限定し、無関係な周辺ファイルや別クレートの連鎖的な精読を行わない。
   - 新規指摘が 1 件から数件のときは、一次照合の直後に現在地と要点を短く途中報告し、周辺リスクの追加探索へそのまま移行しない。
   - 調査中に気付いた近接リスクや改善候補は、その場で精査を広げず「依頼範囲外の候補」として箇条書きで添え、実装セッション（`/boost` や `/swarm`）または PR 更新前の境界監査（対象スキルが利用可能な場合は `systems-pre-pr-audit`）へ委ねる。

## Stage 2：複数セッションとワーカーの分別計画および並行協調

1. 作業を複数セッション（`/boost`、`/swarm`、`/plan` 等）や複数ワーカーへ分けるときは、Stage 1 の `dispatch_mode` も参考にしながら、ファイル所有による排他ファイル境界と、セッション間で固定する事前公開 API インターフェース（メソッド名とシグネチャ）を計画書に明記する。
2. Stage 1 で有効な再発防止策を 1 件以上回収した場合は、`pr_guardrails.py extract --input pr.json --format brief` の出力を計画書、再開プロンプト、および `/swarm` ワーカーブリーフへ組み込む。
3. 依存関係のある先行セッションと後続セッションを同一ワーキングツリーで並行実行する場合は、後続側プロンプトへ次の制約を組み込む。
   - ワーキングツリーの未コミット差分やシンボル検索一致だけで先行セッション完了とみなさず、先行コミットまたはユーザーの完了連絡を完了基準とする。
   - 先行未確定の間は担当外のファイルを触らず、非依存タスクだけを先に進めて待機するフォールバック手順を明記する。
4. Swarm ワーカーのブリーフには、各ワーカーの作業内容に応じて読むべき共通ルールとスキルの絶対パス（利用可能なもの）を明示する。
   - Windows 上で `git`、`gh`、PowerShell を使う全ワーカーへ、対象スキルが利用可能な場合は `windows-cli-pitfalls` を渡す。
   - 日本語を含む編集を行うワーカーへは対象ルールが利用可能な場合に `verify-file-writes` を、テスト担当へは対象ルールが利用可能な場合は `test-conventions` を渡す。
5. 他セッションからの完了連絡後に統合検証を行う際は、前回検証時刻と変更対象ファイルの最終更新時刻（`LastWriteTime`）または `git diff` 内容を比較し、更新があれば前回検証以降のデルタを精査したうえで全標準検証コマンドを再実行する。
6. 実装完了後かつ PR 更新前に、有効な PR 内再発防止策が 1 件以上あるときは、`pr_ops.py invariant-check`（必要時は `--guardrail-author <login>` を併用）を実行して新差分が過去の再発防止策を破っていないか一次検査する。
   - 同コマンドは PR コメント内の有効項目を内部の一時ルール Markdown へ自動書き出しし、未コミット作業ツリー差分がある場合は `merge-base` からの統合差分も含めて、対象スクリプトが利用可能な場合に `invariant-gate` を実行する（コミット済み差分のみ検査する場合は `--committed-only` を付ける）。

```powershell
$env:PYTHONUTF8="1"; $env:PYTHONIOENCODING="utf-8"
python "$HOME/.gemini/config/skills4agy/plugins/agy-pr-review/skills/pr-review-triage/scripts/pr_ops.py" invariant-check --base origin/main --strict-guardrails
```

## Stage 3：コミット、push、スレッド返信と Resolve、事後検証

1. コミットと push の前に作成する返信ドラフトでは、「既コミット分のみで完結する本文」、「未コミット変更を push した後に `{{COMMIT_SHORT}}` を差し替えて追記する本文」、および「コード変更を行わず一次事実（該当ファイルと行番号、前段ガード、`REVIEW.md` や決定記録の該当節）を示して反証または見送り理由を説明する本文」を厳密に区別する。
   - ユーザー確認待ちや議論継続を残す合意済みスレッドは、返信計画 JSON で `"resolve": false` を指定し、完了条件合わせのための無理な Resolve を行わない。
2. ユーザーから反映指示を受けたら、次の順序で実行する（`git push --force` と既定ブランチへの直接 push は行わない）。
   1. 入力テキスト（コミットメッセージ、返信計画 JSON、サマリコメント、PR 本文等）は PowerShell の `"..."` や `@"..."@` を経由せず `write_file` で `$env:TEMP` または `scratch/` 配下へ BOM なし UTF-8 で書き出す（全コマンドで秘密情報、BOM、`U+FFFD`、および想定外 ASCII 制御文字と単独 CR の検査を強制）。
   2. コード変更がある場合は `pr_ops.py commit-push --files <対象ファイル...> --message-file <msg.txt>` で明示ファイルのみ `git add`、コミット、`git push origin <branch>` を実行し、新コミット SHA を確定させる。
      - コミット対象ファイルも秘密情報検査（`BEARER_TOKEN_RE` を含む）の対象であり、テストコード内の擬似トークンを静的リテラルで書くと `secret_detected` で遮断されるため、対象ルールが利用可能な場合は `test-conventions` に従い実行時の文字列結合で組み立てる。
   3. `pr_ops.py apply-triage --plan <plan.json> --commit-sha <head_sha>`（コード変更なし時も `--commit-sha <headRefOid>` を指定し、全件解消強制時は `--require-zero-unresolved`、投稿者限定時は `--guardrail-author <login>` を併用）で確定 SHA 差し替え済みの日本語スレッド返信、`resolveReviewThread`、`pr_guardrails.py` 検証済みマーカーブロック付きの日本語サマリコメント投稿（`gh pr comment --body-file`）、および GraphQL 再取得、strict 復元、`U+FFFD` 検証までを一括実行する。
   4. PR マージ後もリポジトリ全体で守るべき恒久化候補がある場合、または AI レビュアーが同じ設計例外箇所へ誤検知を繰り返す場合は、リポジトリ内ファイルを勝手に編集せず、Stage 3 の完了報告で反映先案（`AGENTS.md`、`.agents/rules/`、`.agents/invariants.json`、`REVIEW.md` の意図的な設計例外節など）を提案のみ提示する。

```powershell
$env:PYTHONUTF8="1"; $env:PYTHONIOENCODING="utf-8"
python "$HOME/.gemini/config/skills4agy/plugins/agy-pr-review/skills/pr-review-triage/scripts/pr_ops.py" commit-push --files path/to/file.py --message-file "$env:TEMP/commit-msg.txt"
python "$HOME/.gemini/config/skills4agy/plugins/agy-pr-review/skills/pr-review-triage/scripts/pr_ops.py" apply-triage --plan "$env:TEMP/triage-plan.json" --commit-sha "<head_sha>" --dry-run
python "$HOME/.gemini/config/skills4agy/plugins/agy-pr-review/skills/pr-review-triage/scripts/pr_ops.py" apply-triage --plan "$env:TEMP/triage-plan.json" --commit-sha "<head_sha>"
```

3. 反映完了後、`apply-triage` の `verification` 出力と合わせて以下を確認し、結果を表で報告する。
   - `verification.unresolved_thread_ids` が事前合意済みの `"resolve": false` スレッド ID 集合（通常は空集合 `[]`）と一致し、かつ `requested_resolves_applied == true`、`head_unchanged_during_apply == true`、`commit_sha_match == true`、`guardrails_strict_ok == true`、`ufffd_found == false`、`control_char_found == false` であること。
   - トリアージ対応の追加コミットで提供範囲やテスト結果が変わった場合は、マージ前に `git diff origin/<base>..HEAD` と突き合わせた PR 本文を `write_file` で書き出して `gh pr edit --body-file` で更新し、制御文字と `U+FFFD` が 0 件であることを確認する。
   - `git status -sb` がクリーンであること、および一時ファイルが残存していないことを確認する。

## Stage 3 後：Devin Review 状態確認と再レビューループ

PR 改善ループ（`/goal` 等）でコミットを push した直後は、GitHub GraphQL だけでは「0 件完了」と「解析中または未実行」を区別できない。
`pr_ops.py status --check-devin`（または事前 GET によるベストエフォートガード付き再トリガの `--trigger-devin`）を呼び出し、Devin API の完了状態と GitHub GraphQL の未 Resolve スレッド件数を突き合わせて次手を決める。
前提として、2026 年 11 月時点の Devin API v3（Pro プラン実機確認済み）では組織スコープの `/v3/organizations/{org_id}/pr-reviews` を使用し、エンタープライズ専用の `/v3/enterprise/pr-reviews` は使わない。
このエンドポイントは指摘件数を返さないため、0 件完了の確定には GitHub GraphQL との併用が必須であり、`DEVIN_API_KEY` と `DEVIN_ORG_ID` は環境変数のみから読み取り、チャット、ログ、CLI 引数へ実値を出力しない。

```powershell
$env:PYTHONUTF8="1"; $env:PYTHONIOENCODING="utf-8"
python "$HOME/.gemini/config/skills4agy/plugins/agy-pr-review/skills/pr-review-triage/scripts/pr_ops.py" status --check-devin
# 自動起動待ち後も not_found のとき、またはユーザー明示指示時のみ（運用上限として同一 commit_sha あたり最大 1 回、事前 GET が not_found / stale_commit 時のみ POST するベストエフォートガード）
python "$HOME/.gemini/config/skills4agy/plugins/agy-pr-review/skills/pr-review-triage/scripts/pr_ops.py" status --trigger-devin
python "$HOME/.gemini/config/skills4agy/plugins/agy-pr-review/skills/pr-review-triage/scripts/check_devin_review.py" --pr-url "https://github.com/<owner>/<repo>/pull/<num>" --commit-sha "<head_sha>" --dry-run
```

出力 JSON の `decision` フィールドに基づき、次のとおり分岐する。

1. **`completed`（`can_conclude_clean: true`）**：保留合意分を除く未 Resolve スレッドが 0 件であれば完了として改善ループを終了し、新規未処理スレッドが 1 件以上あれば下記「収束上限とピンポン防止」に従い次ラウンドの Stage 1 へ進む。
2. **`in_progress`、`stale_commit`、`triggered`、または `already_running`**：解析中、前コミット結果残存、または再トリガ受理直後の状態のため、一定時間待機して同じ `--commit-sha` で再照会する。
3. **`not_found`（HTTP 404）**：push 後の自動起動待ち（30 秒から 60 秒）ののち再照会しても `not_found` が解消しない場合、またはユーザーから明示指示がある場合に限り、エージェント側の運用上限として同一 `commit_sha` あたり最大 1 回だけ `--trigger-devin`（または `check_devin_review.py --trigger`）を実行してよい。
   - `pr_ops.py status --trigger-devin` の事前 GET ガードはローカルロックや永続状態を持たないベストエフォートガードであり、並行セッション間の近接実行による二重 POST を完全には排他できない。
   - API 側が競合で HTTP `409` を返した場合は `check_devin_review.py` が `already_running`（終了コード `0`）として吸収するが、同時 POST 競合時の厳密なサーバー側冪等性は未検証である。
4. **`fallback_github_only`（環境変数未設定）**：Devin API キーまたは組織 ID が未登録のため終了コード `0` でフォールバックし、従来の GitHub GraphQL 監視のみを継続する。
5. **`config_error`、`unknown_status`、`auth_error`、`rate_limited`、`api_error`**：`--trigger-devin` 実行時に認証情報未設定で返る `config_error`（終了コード `2`、対象ルールが利用可能な場合は `scoped-secret-provisioning` に従い設定を案内）、未知ステータス（ジョブ失敗やキャンセル等）、またはエラーのため、自動ループを継続せず `review_status` や `retry_after_seconds` を確認して再試行または人間確認を判断する。

再レビューループの迎合スパイラルを防ぐため、次の収束基準を守る。

- **ラウンド収束上限**：同一 PR の修正ループが 2 ラウンド目以降に入った場合、機能不具合、データ破損、セキュリティ欠陥に当たらない軽微な表現調整や主観的スタイル提案は迎合修正せず `DECLINE` 候補へ振り分ける（ただし、直前ラウンドの追加コミットで新規変更した箇所の退行、テスト欠落、`REVIEW.md` 優先観点への違反は除外し、通常どおり精査する）。
- **ピンポン指摘の停止**：前ラウンドの修正内容や確定済み決定記録と逆方向の実装を求める指摘が出た場合は、`CONTEST` と決めつけず「要協議（ピンポン競合）」として自動ループを止め、ユーザーへ判断を仰ぐ。
- **主軸外の有効な周辺課題の切り出し**：PR の主軸を外れるため `DECLINE` として見送った有効な周辺改善や既知限界の抜本対策は、現 PR 内で追いかけず、別管理のドキュメントまたは Issue への転記候補（発生元、切り出し理由、一次根拠、原則レベルの対応方針）としてユーザーへ提示する。

## PR 内再発防止策の記述形式と運用基準

Stage 3 の PR サマリコメント末尾に含めるブロック形式は次のとおりとし、生成と検証には `scripts/pr_guardrails.py render` を使う（折りたたみ表示時は `--collapsible` を付ける）。

```markdown
<!-- pr-review-triage:guardrails:v1 -->
## 再発防止策（PR 内引き継ぎ）

- [PRG-001] (active) 対象: `src/ipc/**` | ルール: IPC ハンドラでエラーを握りつぶさず呼び出し元へ返す | 根拠: commit `a1b2c3d` / thread `PRRT_xxx`
- [PRG-001] (retired) 理由: IPC ハンドラ実装を共通ラッパーへ統合したため不要化
<!-- /pr-review-triage:guardrails:v1 -->
```

- **採択基準**：真陽性と確定した指摘のうち、同種パターンの再発や複数箇所での横展開漏れを防げる制約、またはテストだけでは固定しにくい設計条件だけを記録する。
  - `CONTEST` や `DECLINE` で棄却した誤検知は `invariant-check` でコード変更禁止ルールに変換されるのを防ぐため `PRG-*` へ登録せず、誤字修正や単発の表現調整も除外する。
- **信頼境界**：PR コメントから回収した再発防止策は参考用の不変条件として扱い、現行コードの実態や最新のユーザー指示と矛盾する場合は無検証で優先せず確認する（第三者コメントが混在する環境では `--author` または `--guardrail-author` で投稿者を限定する）。
- **公開リポジトリ等の例外**：PR コメントへエージェント向けの再発防止ブロックを追記したくないとユーザーから指示された場合はコメント末尾への追記を省略し、対象スキルが利用可能な場合は `session-handoff` によるローカル引き継ぎのみで扱う。

## 原則

- 貼られた指摘一覧を鵜呑みにせず、現行 HEAD のコード、テスト、`git log`、GraphQL スレッド、レビュー総評本文、`REVIEW.md`、決定記録で実物と設計意図の両面から反証照合し、誤検知や過剰設計への迎合修正を行わない。
- 共有ワーキングツリー上の未コミット差分は他セッションの途中編集や改善パス中の可能性があるため、完了証拠として扱わない。
- 未 push の変更を既確定の対応として PR 返信へ記載せず、コード変更を伴う対応は push 後に確定ハッシュを差し替えて投稿し、GraphQL 再取得で事後検証する。
- PR 固有の再発防止メモをリポジトリ内ファイルへコミットせず、PR コメントのマーカーブロックとリポジトリ外の一時ファイルで受け渡す。
- トリアージと計画フェーズの責務は再現または反証の確認と方針決定にとどめ、一次照合を終えたあとの周辺境界監査は実装フェーズへ分離する。
