---
trigger: model_decision
description: 再利用可能なルールやスキル(SKILL.md)を新規作成する、保存する、ほかのセッションやワークスペースと共有したい、と判断したとき
---

# 再利用可能なルールとスキルは skills4agy の機能別 5 プラグインへ振り分けて集約する

再利用可能なルールやスキルを作成したとき、またはその保存や共有を求められたときは、`skills4agy` の機能別 5 プラグインへ振り分けて登録する。
特定リポジトリに閉じない共通のルールとスキルは、`skills4agy` を共有の管理場所とする。

## 手順

1. `~/.gemini/config/skills4agy/AGENTS.md` でディレクトリ分離構成を確認し、本番稼働先を直接編集せず PR 作業用クローンで作業する。
2. 追加先のプラグインを機能別に選ぶ。
   - `agy-core`：全セッション共通ルール、セッション管理、Devin CLI、Decisions API、プラグイン保守。
   - `agy-pr-review`：PR レビュー指摘トリアージ、GitHub スレッド整理、Devin Review 状態確認。
   - `agy-quality-gate`：PR 前監査、不変条件検査、ドリフト、テスト整理、CI、配布、`PreToolUse`・`PostToolUse`・`PreInvocation` 保護。
   - `agy-spec-writing`：要件定義、仕様レビュー、日本語技術文書、ユーザー作業手順書。
   - `agy-web-cloud`：UI 文言基準、Chrome 拡張、日本近傍リージョン。
3. スキル `plugin-authoring`（`plugins/agy-core/skills/plugin-authoring`）を呼び出し、作成、`check_plugin.py --version-base origin/main`、`sync_shared_runtime.py --check`、PR 作成を進める。
4. PR マージ後に本番稼働先（`~/.gemini/config/skills4agy`）で `git pull --ff-only origin main` を実行した次のターンから自動的に読み込まれることをユーザーへ伝える。

## 対象外

- 個人用の一度きりの使い捨てスキル
- リポジトリ固有の手順を書くルールやスキル（作業対象リポジトリ内の `.agents/skills/`、`.agents/rules/`、または `AGENTS.md` に置くべきもの）
