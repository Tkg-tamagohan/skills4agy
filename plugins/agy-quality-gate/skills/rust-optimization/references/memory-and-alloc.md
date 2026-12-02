# メモリ配置とアロケーション削減の指針

ホットパスのヒープ確保と不要なコピーを抑えるための具体的な設計パターンをまとめる。
いずれの手法も、`--release` ビルドで計測して効果が確認できた箇所へ限定適用する。

## 借用を優先した引数設計

読み取り専用の関数引数では所有型への参照を避け、スライス型を受け取る。
呼び出し側が文字列リテラルや部分スライスをそのまま渡せるようになり、一時的な `String` や `Vec` の生成を防げる。

```rust
// 避ける例: 呼び出し側に String や Vec の所有を強いる
fn normalize_bad(input: &String, tags: &Vec<String>) -> usize {
    input.len() + tags.len()
}

// 推奨例: スライス参照で受け取る
fn normalize_good(input: &str, tags: &[String]) -> usize {
    input.len() + tags.len()
}
```

複数の所有者から読み取る必要がある場合は、安易に `.clone()` を増やさず、ドメイン要件に応じて `Arc<T>` やライフタイム設計を見直す。

## 事前容量確保とループ内確保の抑制

要素数や文字列長の上限を見積もれる場合は、`Vec::with_capacity` や `String::with_capacity` で再確保とコピーの連鎖を減らす。
ループ内で `format!` や `+` を繰り返す代わりに、事前確保した `String` へ `std::fmt::Write::write!` で追記する。

```rust
use std::fmt::Write as _;

fn join_ids(ids: &[u64]) -> String {
    let mut out = String::with_capacity(ids.len() * 8);
    for (idx, id) in ids.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(&mut out, "{id}");
    }
    out
}
```

## `Cow<'_, str>` による条件付き所有

入力の大半を変更せず返し、一部だけ加工が必要な経路では `std::borrow::Cow<'_, str>` を使う。
変更が不要なケースで `Cow::Borrowed` を返せばヒープ確保が発生せず、加工が必要なケースだけ `Cow::Owned` へ切り替えられる。

```rust
use std::borrow::Cow;

fn trim_prefix(path: &str) -> Cow<'_, str> {
    if let Some(stripped) = path.strip_prefix("./") {
        Cow::Borrowed(stripped)
    } else if path.contains('\\') {
        Cow::Owned(path.replace('\\', "/"))
    } else {
        Cow::Borrowed(path)
    }
}
```

## `SmallVec` とアリーナ割り当て

小要素数の配列が高頻度で生成されるホットパスでは、`SmallVec`（スタック上のインライン領域を使い、超過時だけヒープへ逃がす構造）やアリーナ割り当て（`bumpalo` 等）が有効な場合がある。
ただし `SmallVec` はスタックサイズを増やし、要素のムーブコストを上げる副作用がある。
新規クレートとして導入する前に、`library-license` に従ってライセンスを確認し、既存の `Vec::with_capacity` やバッファ再利用と比較計測したうえで採用を決める。

## `std::mem::take` による所有権取り出し

可変参照から所有権を取り出したい場面では、`.clone()` で複製する代わりに `std::mem::take`（または `std::mem::replace`）で既定値と入れ替える。
ヒープ領域ごと所有権を移せるため、要素のコピーが発生しない。

```rust
fn flush_buffer(buf: &mut Vec<String>) -> Vec<String> {
    std::mem::take(buf)
}
```

## ドロップ順とゼロコピー設計の注意点

- 大きな `Vec` や `HashMap` の解放コストがレイテンシに響く経路では、リクエスト応答後に別スレッドへ解放を逃がすか、バッファを `clear()` して再利用する。
- ゼロコピー設計で入力バッファへの参照を構造体へ持たせる場合は、ライフタイムが API 全体へ伝播して保守性を損ねないか確認する。
- アリーナを使う場合は、確保した領域がまとめて解放される寿命単位（リクエスト単位やフレーム単位）に収まることを前提とする。
