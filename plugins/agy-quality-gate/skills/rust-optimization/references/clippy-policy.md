# Clippy と Lint 厳格化ポリシー

AI 生成コードで混入しやすい `.unwrap()`、根拠のない `unsafe`、放置された抑制属性を機械的に防ぐための `Cargo.toml` 設定と運用規約をまとめる。

## `Cargo.toml` の推奨 `[lints]` 設定

クレート単体では `[lints.rust]` と `[lints.clippy]` に記述し、ワークスペース構成ではルートに `[workspace.lints.*]` を置いて各メンバーで `lints.workspace = true` を継承する。

```toml
[lints.rust]
unsafe_code = "warn"

[lints.clippy]
unwrap_used = "deny"
expect_used = "deny"
undocumented_unsafe_blocks = "deny"
pedantic = { level = "warn", priority = -1 }
```

既存リポジトリへ初めて導入する場合は、最初から全警告を `deny` にすると修正範囲が広がりすぎる。
まず `unwrap_used`、`expect_used`、`undocumented_unsafe_blocks` を優先して有効化し、`pedantic` は `warn` で段階導入して、プロジェクト方針に合わない個別リントだけを理由付きで `allow` に落とす。

## `#[allow(...)]` より `#[expect(..., reason = "...")]` を優先する

局所的にリントを抑制する必要がある場合は、`#[allow(...)]` ではなく `#[expect(..., reason = "...")]` を使う（Rust 1.81 以降で利用可能）。
`#[expect]` は将来の修正で警告条件が解消されたときに未使用の抑制を警告してくれるため、死んだ抑制属性の放置を防げる。

```rust
#[expect(
    clippy::cast_possible_truncation,
    reason = "入力長は上位の検証で u32::MAX 以下に制限している"
)]
fn to_u32_len(len: usize) -> u32 {
    len as u32
}
```

## `// SAFETY:` コメントの必須記載項目

`unsafe` ブロックを書くときは、`undocumented_unsafe_blocks = "deny"` に従い、直前に `// SAFETY:` コメントを置く。
コメントには次の 2 点を明記する。

1. **不変条件**：対象操作が未定義動作を起こさない根拠（境界チェック済み、ポインタのアライメントと有効生存期間、排他アクセス保証など）。
2. **検証計画**：`cargo +nightly miri test` による Miri 検証の対象テスト名と実行方針。
   - FFI や OS API 呼び出しなど Miri が適用不能な場合は、適用できない理由と代替検証手段（サニタイザ、結合テスト、境界テスト）を明記する。

```rust
// SAFETY:
// - 不変条件: `idx < slice.len()` を直前の分岐で保証している。
// - 検証計画: `cargo +nightly miri test tests::unchecked_lookup` で境界と参照有効性を検証する。
let value = unsafe { slice.get_unchecked(idx) };
```

## テストコードでの限定適用

本番コードでは `unwrap_used = "deny"` と `expect_used = "deny"` を維持しつつ、テストコード内で入力フィクスチャの構築や検証を簡潔に書きたい場合は、テストモジュール単位に限定して緩和する。

```rust
#[cfg(test)]
#[cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
mod tests {
    use super::*;

    #[test]
    fn parses_sample_input() {
        let parsed = "42".parse::<u32>().unwrap();
        assert_eq!(parsed, 42);
    }
}
```

クレート全体へ `#![allow(clippy::unwrap_used)]` を書くと本番コードの安全網まで外れてしまうため、緩和範囲は `#[cfg(test)]` 配下の最小スコープに留める。
