---
trigger: model_decision
description: invoke_subagent で起動した調査や作業用サブエージェント（browser を除く）の結果を受領し、追加の指示を送らず作業を完了するとき
---

# 使い切った非 browser サブエージェントは報告後に終了する

`research` や `self` などのサブエージェントは結果統合後も明示終了まで `idle` で残るため、再利用しない対象は報告前に終了する。

## 手順

1. 起動したサブエージェントから結果を受領して取り込み、追加の `send_message` 予定がなければ `manage_subagents` の `kill` または `kill_all` で終了してからユーザーへ報告する。

## 対象外

- `browser` サブエージェント、および後続ターンで `send_message` により継続作業を行う予定があるサブエージェント
