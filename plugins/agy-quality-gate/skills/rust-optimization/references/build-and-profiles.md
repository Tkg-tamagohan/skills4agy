# ビルド高速化とリリースプロファイル調整

ビルド時間のボトルネック診断、`Cargo.toml` のプロファイル設計、PGO、および複数ワークツリー運用時の注意点をまとめる。

## `cargo build --timings` によるビルド診断

ビルドが遅い原因を推測せず、`cargo build --timings` を実行して HTML レポートでクリティカルパスを確認する。

```bash
cargo build --release --timings
```

レポートでは次の 3 点を中心に確認する。

1. **長時間単体で走るクレート**：`proc-macro` の展開や大型クレートのコード生成が後続ビルドをせき止めていないか確認する。
2. **並列度の低下区間**：CPU コアが余っている時間帯の原因となっている依存エッジを特定する。
3. **不要なフィーチャー有効化**：`default-features = false` で不要なサブ機能を切り離せる依存がないか確認する。

## `Cargo.toml` の `[profile.release]` 調整

リリースプロファイルの最適化は実行性能とビルド時間のトレードオフを伴う。
設定変更の前後で実行性能とクリーンビルド時間の両方を計測する。

```toml
[profile.release]
opt-level = 3
lto = "thin"
codegen-units = 1
strip = "symbols"
```

| 設定項目 | 効果とトレードオフ |
| --- | --- |
| `opt-level` | `3` は実行速度優先、`"s"` や `"z"` はバイナリサイズ優先。サイズ削減が命令キャッシュ効率を改善する場合もある |
| `lto = "thin"` | クレート境界をまたぐインライン化を比較的短いビルド時間増加で得られるため、最初の候補とする |
| `lto = "fat"` | 最大限のクロスリンク最適化を狙うが、リンク時間とメモリ消費が大きく増える |
| `codegen-units = 1` | 最適化の視野を広げる一方、単一クレート内の並列コード生成を無効化してビルド時間が延びる |
| `strip = "symbols"` | 配布バイナリのサイズを削減する。本番プロファイルやバックトレースが必要なら `"none"` や別プロファイルへ分離する |

日常開発の検証ビルドへ重い設定を混ぜないため、配布専用の `[profile.dist]` を `inherits = "release"` で分離する運用も有効である。

## PGO（Profile-Guided Optimization）の適用概要

ホットパスの分岐予測やインライン化判断を実ワークロードへ合わせたい場合に PGO を検討する。
標準の Rustup 構成には `llvm-profdata` が含まれないため、事前に `rustup component add llvm-tools-preview` で追加し、計測ごとに空の専用ディレクトリ（例：`/tmp/pgo-run/raw`）を使って前回データや統合済みファイルの混入を防ぐ。
手順は 4 段階で構成する。

1. 空の収集ディレクトリを用意し、`RUSTFLAGS="-Cprofile-generate=/tmp/pgo-run/raw"` を付けて `--release` ビルドする。
2. 代表的なワークロードを実行し、収集ディレクトリ配下へ生プロファイル（`.profraw`）を出力する。
3. `rustc --print sysroot` 配下の `lib/rustlib/<ホストトリプル>/bin/llvm-profdata` を使い、統合結果を収集ディレクトリの外へ出力する（例：`$(rustc --print sysroot)/lib/rustlib/<ホストトリプル>/bin/llvm-profdata merge -o /tmp/pgo-run/merged.profdata /tmp/pgo-run/raw`）。
   - Rustup の `llvm-tools-preview` は PATH へ自動登録されないためフルパスで呼び出し、外部 LLVM の `llvm-profdata` を使う場合は使用中の Rust ツールチェーンとプロファイル形式の互換性を確認する。
4. `RUSTFLAGS="-Cprofile-use=/tmp/pgo-run/merged.profdata"` を付けて `--release` で再ビルドし、ベースラインと比較計測する。

## ワークスペース分割による再コンパイル範囲縮小

変更頻度の高いアプリ層と、安定しているドメイン層や重たい依存を持つアダプタ層を別クレートへ分割すると、インクリメンタルビルド時の再コンパイル範囲を小さく保てる。
ただし過度な細分化はリンク回数とインターフェース保守コストを増やすため、`cargo build --timings` で再ビルド時間が目立つ境界から段階的に切る。

## 複数ワークツリー並列時の `CARGO_TARGET_DIR` 管理

複数のワークツリーやエージェントで同時に `cargo` を走らせる場合、共通の `CARGO_TARGET_DIR` を共有するとロック待ちやキャッシュ競合が発生しやすい。
並列作業ではワークツリーごとに独立した `target` ディレクトリを使うか、専用の `CARGO_TARGET_DIR` を割り当て、作業完了後に `cargo clean` または不要ディレクトリの削除でディスク容量を回収する。
