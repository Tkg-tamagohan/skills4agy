---
trigger: model_decision
description: Cloudflare Pages の公開アプリに非公開の管理ツールやステージングを併設するとき、または Pages サイトのアクセス制御方式を決めるとき
---

# 非公開ツールは別 Pages プロジェクトと Cloudflare Access で保護する

公開アプリと非公開ツールを同一の SPA（Blazor WASM 等）内でルート分離すると、クライアント側ルーティングで Cloudflare Access をすり抜けられる。
非公開にしたい対象は別の Pages プロジェクト（専用ドメイン）として切り出し、Cloudflare Access で丸ごと保護する。

## 手順

1. 保護対象を別 Pages プロジェクトとしてデプロイする。
2. Cloudflare プラグイン（`antigravity-plugins-partners/plugin/cloudflare`）と MCP サーバーが利用可能か確認し、未導入なら先に導入（または `search_marketplace` で案内）したうえで、`cloudflare-one` スキルと MCP サーバーを使って Self-hosted アプリケーションと再利用可能ポリシー（`/access/policies`）でそのドメインを保護する。
   - 保護対象にはプレビューデプロイ用の `*.<project>.pages.dev` ワイルドカードも含める。
   - Zero Trust 組織の初回作成（`one.dash.cloudflare.com`）はユーザーへ依頼し、API トークンは最小スコープで分ける（対象ルールが利用可能な場合は `scoped-secret-provisioning` を参照）。
   - ログイン方式はメール OTP（One-time PIN）を基本とし、新しい組織では自動追加されないため IdP として API で作成する（2026-10 観測、別 IdP 指定時は手順 3 も該当方式に合わせる）。
3. 設定後、未認証アクセスが `<team>.cloudflareaccess.com` へ 302 されることと非許可メールでは OTP が届かず進めないことを実機で確認し、許可メールの OTP 受領ログイン確認をユーザーへ依頼する。

## 対象外

- サーバーサイドで認証判定を持つアプリ（SSR、API）
  - すり抜けはクライアント側ルーティングに起因する。
- IP 制限などネットワークレベルの制御で足りる場合。
