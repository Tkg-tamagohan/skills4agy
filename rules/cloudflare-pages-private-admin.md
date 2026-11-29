---
trigger: model_decision
description: Cloudflare Pages の公開アプリに非公開の管理ツールやステージングを併設するとき、または Pages サイトのアクセス制御方式を決めるとき
---

# 非公開ツールは別 Pages プロジェクトと Cloudflare Access で保護する

公開アプリと非公開ツールを同一の SPA（Blazor WASM 等）内でルート分離すると、クライアント側ルーティングで Cloudflare Access をすり抜けられる。
非公開にしたい対象は別の Pages プロジェクト（専用ドメイン）として切り出し、Cloudflare Access で丸ごと保護する。

## 手順

1. 保護対象を別 Pages プロジェクトとしてデプロイする。
2. Cloudflare プラグインの `cloudflare-one` スキルと MCP サーバーを使い、Self-hosted アプリケーションと再利用可能ポリシー（`/access/policies`）でそのドメインを保護する。
   - 保護対象にはプレビューデプロイ用の `*.<project>.pages.dev` ワイルドカードも含める。
   - Zero Trust 組織の初回作成（`one.dash.cloudflare.com`）と許可メールの OTP 受領確認はユーザーへ依頼し、API トークンは最小スコープで分ける（ルール `scoped-secret-provisioning`）。

## 対象外

- サーバーサイドで認証判定を持つアプリ（SSR、API）
  - すり抜けはクライアント側ルーティングに起因する。
- IP 制限などネットワークレベルの制御で足りる場合。
