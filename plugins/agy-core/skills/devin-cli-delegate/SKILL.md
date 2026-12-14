---
name: devin-cli-delegate
description: 親エージェント、Subagents、run_workflow、/swarm からラッパー CLI（run_devin_delegate.py）経由で Devin CLI の無料枠モデルへ調査や雛形生成を委任し統合する手順。同時 2 枠制御と秘密情報遮断を保ってクォータを温存するときに使用する。
---

# Devin CLI への軽量タスク委任

Antigravity から外部の Devin CLI へ読み取り専用の調査や雛形生成を委任するときは、同梱ラッパー `scripts/run_devin_delegate.py` を経由して実行する。
ラッパーが無料枠 3 モデル（`swe-2-medium`、`swe-2-high`、`swe-2-max`）完全一致、`--permission-mode auto` 固定、`--cloud` 禁止、`ACP_BACKEND` 除去、送信前秘密情報フェイルクローズ検査、9,000 文字上限、および同時 2 枠上限を機械強制する。

## 責任範囲の境界

- **監査や並列機能の基本手順**：2 段ファンアウト監査は対象スキルが利用可能な場合は `repo-drift-audit`、動的ワークフローは builtin の `run-workflow`、swarm 進行は builtin の `swarm` に委ねる。

## 手順

1. 初回のみ認証状態を確認し（`devin --version`、`devin auth status`、`devin models list`）、未認証ならユーザーへ手動ログインを案内する（`devin list` は非対話シェルで入力待ちになるため使わない）。
2. プロンプトを `<Artifact Directory Path>\scratch\` 配下へ UTF-8（BOM なし）で書き出す。
   - 背景は要約せず、ポインタ（`#seq`、`file:L-L`、`ADR-ID`）と未加工抜粋 5〜15 箇所を合計 9,000 文字以内に収め、機密値は `[REDACTED]` へ置換する。
   - 回答末尾にファイルを編集せず標準出力へ出し、主張ごとに `[file:L-L]`（または呼び出し元指定形式）で根拠を示すよう明記する。
3. ラッパー CLI で `--dry-run` 検証のうえ実行し、出力を Antigravity 側へ取り込んで編集と検証を行う。

```powershell
$env:PYTHONUTF8="1"
python "$HOME/.gemini/config/skills4agy/plugins/agy-core/skills/devin-cli-delegate/scripts/run_devin_delegate.py" `
  --prompt-file "<Artifact Directory Path>\scratch\prompt1.txt" `
  --model swe-2-max --max-workers 2 --cwd "<repo>" --output-dir "<Artifact Directory Path>\scratch\devin_out" --dry-run
```

- 信頼済みディレクトリ外で実行する場合のみ `--respect-workspace-trust-false` を補い、`--timeout`、`--max-prompt-chars`、`--format` で挙動を調整する。
- クラウド対話が必要な場合のみユーザーが手動で `devin --cloud` を起動する。

## 調査手段と呼び出し元の使い分け

| 手段 / 呼び出し元 | 適した場面 | 制約 |
| :--- | :--- | :--- |
| 親エージェント直接調査 | 数ファイルの小中規模確認 | キャッシュを再利用でき、起動コストがない |
| 組み込み `research` | 外部送信不可の独立調査や網羅読解 | ネットワーク遮断のため `devin` 実行不可 |
| 親 ＋ `run_devin_delegate.py` | 外部送信可の多ファイル調査や雛形生成（最推奨） | 同時 2 枠上限を自動強制、編集と検証は Antigravity 側 |
| `self` / `run_workflow` / `/swarm` | 隔離単発委任や多段編成 | 複数ワーカー併用時はロック等で合計同時 2 枠以内へ調停 |
