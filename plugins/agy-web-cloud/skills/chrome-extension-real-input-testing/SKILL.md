---
name: chrome-extension-real-input-testing
description: MV3 Chrome 拡張を実 UI（trusted イベント）で検証するときに使用する。reload 後の再注入、isolated world 制約、CDP や Playwright の修飾キー付きホイール送出、広告ブロッカー障害、DPI 座標変換を扱う。
---

# Chrome 拡張（MV3）の実 UI 検証手順

unpacked load した拡張を実スクロールや実クリック（trusted イベント）で検証する際、合成イベントでは再現できない環境差異への対処を定める。

## 責任範囲の境界

- 対象スキルが利用可能な場合は、拡張のビルドや Manifest V3 の基本設計は `chrome-extensions`、DevTools MCP の基本操作は `chrome-devtools`（および `browser` サブエージェント）に委ねる。
- 特定サイト固有のボットウォールや DOM 構造回避は、作業対象リポジトリの `.agents/skills/` に置く。

## 拡張 reload 後の対象タブリロード

- `chrome.runtime.reload()` や `chrome://extensions` のリロードボタンで拡張を更新しても、開いているタブの content script は再注入されない。
- 古い isolated world と注入済みオーバーレイ DOM だけが残ってイベントが効かなくなるため、検証前に必ず各タブをリロードする。
- `chrome.runtime.id` の取得失敗や注入要素と実動作の乖離が見られたら stale を疑う。

## main world と isolated world の境界

- DevTools Console や `evaluate_script` はページの main world で走り、content script は isolated world で走る。
- `classList` 等の DOM 属性変更は両 world で共有される一方、`Object.defineProperty` による JS プロパティ偽装（`paused`、`duration`、`currentTime` 等）は content script へ届かない。
- JS プロパティ依存のガード判定は実状態を作るか、CDP で isolated world コンテキストを直接指定して評価する。

## 修飾キー付きホイールの送出

- 合成イベントでは `shiftKey` や `ctrlKey` が伝播しないことがあるため、CDP `Input.dispatchMouseEvent`（`type: "mouseWheel"`, `modifiers: Shift=8 / Ctrl=2`）または Playwright（`keyboard.down("Shift")` 後に `mouse.wheel(0, -120)`、`keyboard.up("Shift")`）で実イベントを送出する。
- Ctrl+スクロール捕捉時はブラウザズームが起きないこと（`devicePixelRatio` 不変）を確認し、capture 相の `document.addEventListener('wheel', ..., true)` で `e.shiftKey` や `e.ctrlKey` を記録する。

## 広告ブロッカー障害と DPI 座標変換

- 広告ブロッカー常駐プロファイルで `chrome-extension://<id>/options/options.html` への直接遷移が `ERR_BLOCKED_BY_CLIENT` で遮断される場合は、`chrome://extensions` の詳細画面から「拡張機能のオプション」を経由する（実広告が必要な検証は別プロファイルで行う）。
- Windows ホストの DPI スケーリング（`window.devicePixelRatio`）と `getBoundingClientRect()` や `elementFromPoint()` の CSS ピクセル座標の倍率差を加味して変換し、ビューポート外をはみ出さないようにする。
