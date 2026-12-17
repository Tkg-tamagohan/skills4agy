# agy-pr-review

PR レビュー指摘トリアージ、`pr-review-watcher` への自動登録フック、および Devin Review 状態確認をまとめたプラグインです。

## ライフサイクルフック（`hooks.json`）

`hooks.json` は `PostToolUse`（`matcher: "run_command"`）で `scripts/auto_register_pr_watcher.py` を起動し、PR 作成後の `pr-review-watcher` 登録を自動化します。

### 動作条件と環境変数

- **自動登録（既定で有効）**：`gh pr create` がエラーや非ゼロ終了コード、`IsBackground: true` なしで完了し、`~/.gemini/config/sidecars/pr-review-watcher/manage.py` が存在し、かつ UTF-8 BOM を許容して読み込んだ `~/.gemini/config/config.json` の `sidecars.pr-review-watcher.enabled` が `true` の場合に限り、`toolCall.args.Cwd`、`cwd`、`workspacePaths[0]`、および先行 `cd` や `Set-Location` を踏まえた作業ディレクトリ上で `gh pr view`（`--repo` または `-R` 指定時は `--head` または現在ブランチを位置引数へ補完）により `OPEN` PR を解決して `manage.py add` を実行します。
- **無効化フラグ**：環境変数 `SKILLS4AGY_PR_WATCHER_AUTO_REGISTER=off` を設定すると、フックは外部コマンドを起動せず即座に `{}` を返します。
- **`git push` での自動再開（既定で無効）**：無限ループ（修正、push、再レビュー、上限リセットの反復）を防ぐため、`git push` 時の自動 `resume --reset-rounds` は既定で無効とし、上限到達後や停止後に再開したい場合は `manage.py resume` を直接使うか、環境変数 `SKILLS4AGY_PR_WATCHER_AUTO_RESUME_ON_PUSH=on` を明示指定した場合のみ、登録済みかつ `stopped: true` な `OPEN` PR を再開します。
- **セッション分割時の挙動**：`manage.py resume` は既存の `conversation_id` を維持するため、別セッションへ分割した後に新スレッドへ通知を切り替えたい場合は `manage.py add --conversation-id <新UUID>` で上書き登録してください。
- **Fail-open とタイムアウト上限**：`hooks.json` の 15 秒上限内で終了するよう全体デッドライン（12.5 秒、および `manage.py` 書き込み前の最低残余 2.0 秒）を管理し、対象外コマンドや取得失敗時も含め常に標準出力へ `{}` を出力して終了コード `0` で抜けます（要約のみ標準エラーへ出力し、URL エンコード済み値や URL 埋め込み認証を含むトークン類をマスクします）。

## Sidecar（`watcher.py`）と `agentapi send-message` のキューイング注意点

`pr-review-watcher` の `watcher.py` は新着レビュー検知時に `agentapi send-message <conversation_id> <prompt>` を呼び出します。

- `automation` スキルのリファレンス（`verifying_delivery.md`）では `--reuse-conversation` 時に使われる `agentapi send-message --as-user` がメッセージをキューイングして即座に終了コード `0` を返す仕様が明記されています。
- 一方、`watcher.py` の現行実装は `--as-user` を付けない `agentapi send-message` を使用しており、送信前に `ConversationService/GetConversation` で対象スレッドの `runState`（`RUN_STATE_RUNNING` 等）を確認していません。
- `watcher.py` 側は既定クールダウン（`PR_WATCHER_COOLDOWN_SEC=120`）と最大ラウンド数（`PR_WATCHER_MAX_ROUNDS=3`）で連続送信を抑止していますが、修正ターンが 120 秒を超えて継続している間に追加レビューが到着した場合の割り込みやキューイング挙動は `--as-user` なしの `agentapi send-message` 実装に依存します。
- 実運用で実行中スレッドへの重複起動や競合が見られた場合は、`watcher.py` 側で `agentapi send-message --as-user` の採用または送信前の `runState` 確認を検討してください。
