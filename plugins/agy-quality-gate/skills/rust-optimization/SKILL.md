---
name: rust-optimization
description: Rust の計測駆動パフォーマンス最適化、アロケーション削減、clone や unwrap 除去、LTO や PGO や SIMD、cargo build --timings、clippy 厳格化、参照オラクル固定の 2 段階検証ループ手順。criterion や flamegraph で高速化するときに使用。配布は rust-release-distribution、常駐境界監査は systems-pre-pr-audit、不変条件突合は invariant-gate に委ねる。
---

# Rust パフォーマンス最適化と品質改善の手順

Rust プロジェクトで実行速度、メモリ効率、ビルド時間、コード品質を改善するときは、推測に頼らず `--release` ビルドの実測値を根拠に最小差分を繰り返す。
コンパイルが通るだけのコードに留めず、借用回避の `.clone()` や回復可能な失敗への `.unwrap()`、無秩序な依存追加を抑えて保守性と性能を両立する。
ホットパス関数を書き換える場合は、変更前の元実装を参照オラクルとして固定し、Gate 1（コスト選別）と Gate 2（同値性検証）の 2 段階ループで性能改善と振る舞い維持を両立する。

## 責任範囲の境界

- **リリース配布、署名検証、自己更新**：`rust-release-distribution` に委ねる。
- **常駐サービスと非同期境界の PR 前監査**：`systems-pre-pr-audit` に委ねる。
- **差分とルール文書の不変条件突合**：`invariant-gate` に委ねる。
- **新規クレート追加時のライセンス確認**：`library-license` に従う。
- **テスト設計と ID 管理**：`test-conventions` に従う。
- **週次脆弱性監査や CI 骨格**：`github-actions-ci` に委ねる。
- **日本語の技術文書推敲**：対象スキルが利用可能な場合は `japanese-tech-writing` に従う。

## 参照オラクル固定と 2 段階検証ループ

ホットパス関数の最適化では、変更前にベースライン（`--release` 実測値）と参照オラクルを固定し、単一の仮説に基づく最小差分を次の 4 段階で検証する。
デバッグビルドの計測値は最適化の根拠に使わず、失敗したテストの削除や条件緩和で通過させない。

### Phase 0: 契約とオラクルの固定

1. `rg` で対象関数の全呼び出し元を確認し、入力事前条件 $P(x)$ と観測射影 $\mathrm{Obs}(y)$ を明文化する。
2. 変更前の実装を `#[cfg(test)] mod opt_oracle` 内に `v1_ref` として無変更複製し、明示マーカー（`// opt-oracle:begin v1_ref` から `// opt-oracle:end v1_ref`）で囲む。
3. 補助 CLI で `v1_ref` の SHA-256 を記録し、あわせて変更前のリリースアセンブリ指標をベースライン保存する。
4. 最適化ループ中は `v1_ref` と既存テストのアサーションを書き換えない。

```powershell
$env:PYTHONUTF8="1"; $env:PYTHONIOENCODING="utf-8"
python "$HOME/.gemini/config/skills4agy/plugins/agy-quality-gate/skills/rust-optimization/scripts/check_opt_loop.py" pin-oracle --mode pin --file src/hotpath.rs --symbol v1_ref --format json
python "$HOME/.gemini/config/skills4agy/plugins/agy-quality-gate/skills/rust-optimization/scripts/check_opt_loop.py" gate1-asm --mode baseline --manifest-path Cargo.toml --symbol hot_fn --lib --format json
```

### Gate 1: 高速コスト選別

1. 最小差分を実装し、既存 Clippy 規約（RTK 利用可能時は `rtk cargo` 優先）を通過させる。
2. `check_opt_loop.py gate1-asm --mode compare` でベースラインとの差分（`Instructions`、分岐命令数、`Block RThroughput`）を取得する。
3. 主指標（既定は `Block RThroughput`、事前宣言で `--primary-metric` 変更可）が厳密に改善しない候補は Gate 2 に進まず即時棄却する。
4. `cargo-show-asm` または `llvm-mca` 未導入時は終了コード `0` で自動スキップし、同一条件の `cargo bench` 短縮実行で代替する。

```powershell
python "$HOME/.gemini/config/skills4agy/plugins/agy-quality-gate/skills/rust-optimization/scripts/check_opt_loop.py" gate1-asm --mode compare --manifest-path Cargo.toml --symbol hot_fn --lib --primary-metric rthroughput --format json
```

### Gate 2: Total Equivalence、非空性、停止性の検証

1. `check_opt_loop.py gate2-equiv` で次の 3 点を一括検証する。
   - `v1_ref` の SHA-256 が Phase 0 の記録値と一致すること（改ざん時は `cargo test` を実行せず終了コード `2` で遮断）。
   - 明示タイムアウト付きの差分 `proptest`（未導入リポジトリはシード固定乱数と境界値テーブルテスト）が停止し通過すること。
   - 全テストターゲット合算の `passed` 件数が 1 以上であること（0 件通過の空振りを拒否）。
2. `prop_assume!` は原則使わず、事前条件 $P(x)$ は入力生成器側で構成する（やむを得ない場合もテスト内で有効通過件数をアサートする）。
3. 初回ハーネス作成時は 1 箇所の意図的バグで失敗する変異検知を行い、ビット演算やセキュリティ判定等の純粋関数では利用可能環境での `cargo kani` 昇格を選択肢とする。

```powershell
python "$HOME/.gemini/config/skills4agy/plugins/agy-quality-gate/skills/rust-optimization/scripts/check_opt_loop.py" gate2-equiv --manifest-path Cargo.toml --test-filter opt_oracle --oracle-file src/hotpath.rs --oracle-symbol v1_ref --state-file <state_json> --timeout-sec 60 --format json
```

### 収束制御と恒久オラクル化

1. 1 関数あたりの試行は軟上限 2 ラウンド、硬上限 3 ラウンドとする。
2. 3 ラウンド目への継続は「Gate 1 で主指標が改善済み、かつ Gate 2 の失敗が軽微な境界バグ修正で解消見込みがある場合」に限定する。
3. 未収束時は元実装へ戻し、計測結果と棄却理由のみを報告する。
4. 採用確定時は `v1_ref` を `#[cfg(test)] mod opt_oracle` に残し、回帰オラクルとして維持する（適用対象外条件と撤去基準は `references/two-stage-verification.md` を参照）。

## 最適化の優先順位

局所的な `unsafe` や手動 SIMD へ進む前に、期待利得の高い上位レイヤーから順に検討する。

| 優先度 | レイヤー | 期待利得の目安 | 具体的なアプローチ |
| --- | --- | --- | --- |
| 1 | アルゴリズム選択 | 10x〜1000x | 計算量オーダー削減、重複計算の排除、早期終了、バッチ処理化 |
| 2 | データ構造選定 | 2x〜10x | `LinkedList` を避け `Vec` や `VecDeque` を採用し、小規模集合では `HashMap` より `Vec` 線形探索を検討 |
| 3 | アロケーション削減 | 2x〜5x | ホットパスの `.clone()` 除去、`Vec::with_capacity` や `String::with_capacity`、`&str` や `&[T]` 借用、`Cow`、`SmallVec`、`std::mem::take` |
| 4 | キャッシュ局所性 | 1.5x〜3x | `Box` 乱用による間接参照の削減、連続メモリ配置、シーケンシャルアクセス優先 |
| 5 | 並列化、SIMD、ビルド最適化 | 2x〜8x | CPU バウンドは `rayon` やスレッド、I/O バウンドは `async` を検討し、計測後に LTO、`codegen-units`、PGO、高速ハッシャーを適用 |

## 防ぐべきアンチパターン

- **借用チェッカー回避の `.clone()` 乱用**：読み取り専用の引数は `&String` ではなく `&str`、`&Vec<T>` ではなく `&[T]` を受け取る。
  - 共有が必要な場合は要件に応じて `Arc<T>` やライフタイム設計を見直す。
- **回復可能な失敗の `.unwrap()` と `.expect()`**：テストコード外では原則使わない。
  - `Result` と `?` 演算子で伝播し、ライブラリ層は `thiserror`、アプリ層は `anyhow` 等を使い、必要に応じて `map_err` で文脈を補う。
- **状態や識別子の文字列化とプリミティブ乱用**：`"processing".to_string()` のようなヒープ確保を避け、`enum`、Newtype、TypeState で不正な状態を型レベルで防ぐ。
- **ループ内の文字列連結と逐次確保**：`format!` や `+` の反復を避け、`String::with_capacity` や `write!` を使う。
- **依存クレートの無秩序な追加**：標準ライブラリや既存依存で代替できないか先に確認し、`cargo tree --duplicates` と `cargo audit` で重複と脆弱性を点検する。
  - 新規クレートを追加する場合は `library-license` に従ってライセンスを確認する。
- **`unsafe` ブロックの根拠欠落**：計測上ほかに手段がない場合のみ採用し、不変条件を説明する `// SAFETY:` コメントと Miri 等の検証計画を添える。

## 計測、ビルド診断、ログ節約コマンド

- **実行性能計測**：ベンチマークには `cargo bench`（Criterion 推奨）、CPU プロファイルには `cargo flamegraph` または `samply` を使い、必要に応じてアロケーション追跡を行う。
- **ビルド時間診断**：`cargo build --timings` で重い依存クレートやマクロ展開を特定する。
  - 複数ワークツリーで並列作業する場合は、`CARGO_TARGET_DIR` の競合とディスク消費に注意する。
- **ログ圧縮（RTK 利用可能時）**：`Get-Command rtk` または `command -v rtk` で `rtk`（`rtk-ai/rtk` によるビルドログ圧縮 CLI）の存在を確認できた環境では、長大なログによるコンテキスト圧迫を抑えるため `rtk cargo test` や `rtk cargo clippy` を使う。
  - 失敗箇所の全文を確認したいときは `rtk bypass` を使う。

## 段階的参照

詳細手順は必要に応じて該当ファイルだけをオンデマンドで読み込み、全件を一括読み込みしない。

| 参照ファイル | 読み込むタイミング |
| --- | --- |
| [references/memory-and-alloc.md](references/memory-and-alloc.md) | 借用設計、`SmallVec`、アリーナ、`Drop` 順、ゼロコピー設計を詰めるとき |
| [references/build-and-profiles.md](references/build-and-profiles.md) | `cargo build --timings`、LTO、PGO、`Cargo.toml` プロファイル、ワークスペース分割を見直すとき |
| [references/clippy-policy.md](references/clippy-policy.md) | `[lints]` や `#[expect]`、`// SAFETY:` の厳格化ルールをプロジェクトへ適用するとき |
| [references/two-stage-verification.md](references/two-stage-verification.md) | 参照オラクル実装例、適用対象外と撤去基準、`proptest` 生成器、`cargo kani`、アセンブリ計測の注意点を参照するとき |

## 検証手順と完了報告

変更を確定する前に、次の検証コマンドを順に実行して通過した証拠を残す。
`cargo test --doc` はライブラリターゲットを持つパッケージがある場合のみ実行し、バイナリ専用クレート等で対象がない場合は完了報告へ「対象なし」と記録する。

```bash
cargo check --all-targets --profile=test
cargo test --all-targets
cargo test --doc  # ライブラリターゲットがある場合のみ
CARGO_BUILD_WARNINGS=deny cargo clippy --all-targets --all-features
```

PowerShell では最終行を次の形式で実行する。

```powershell
$env:CARGO_BUILD_WARNINGS="deny"; cargo clippy --all-targets --all-features
```

Rust 1.97 未満のツールチェーンでは、最終行を `cargo clippy --all-targets --all-features -- -D warnings` に読み替える。

### 完了報告に含める 4 項目

1. **計測結果（Before / After）**：実行コマンド、ビルドプロファイル（`--release`）、入力条件、実測値と変化率（Gate 1 指標または代替ベンチ結果を含む）。
2. **変更サマリー**：適用した最適化レイヤー（優先度 1〜5）と最小差分の意図。
3. **検証結果**：`check`、`test`、`doc`（ライブラリターゲットがない場合は「対象なし」と明記）、`clippy`、および Gate 2 同値性検証の終了状態。
4. **未確認範囲とトレードオフ**：可読性、メモリ消費、ビルド時間への影響、`unsafe` や依存変更の有無、および未導入ツールによるスキップ範囲。

## 原則

- 最適化は `--release` の実測ベースラインと参照オラクル固定から始め、同一条件で改善を確認できない差分は残さない。
- 局所的なマイクロ最適化より先に、アルゴリズム、データ構造、アロケーション削減の順で手を入れる。
- コンパイル通過だけで満足せず、不要な `.clone()`、`.unwrap()`、過剰な依存追加、無根拠な `unsafe` を持ち込まない。
- 詳細リファレンスは作業対象の領域だけを読み込み、変更確定前に該当する Cargo 検証とオラクル非改ざん照合をすべて通す。
