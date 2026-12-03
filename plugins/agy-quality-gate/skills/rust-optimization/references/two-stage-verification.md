# 参照オラクル固定と 2 段階検証ループのリファレンス

本リファレンスは、`SKILL.md` で定義する 2 段階検証ループ（Gate 1 のコスト選別と Gate 2 の同値性検証）の実装例、適用対象外条件、恒久オラクルの保守基準、およびプラットフォーム別の計測注意点をまとめる。

## 参照オラクルとマーカーの最小実装例

最適化前の実装は、テスト専用モジュール `#[cfg(test)] mod opt_oracle` 内に `v1_ref` として無変更で複製する。
補助 CLI の `check_opt_loop.py pin-oracle` は、明示マーカー `// opt-oracle:begin <symbol>` から `// opt-oracle:end <symbol>` までの 1 ブロックだけを正規化して SHA-256 を算出する。
マーカーの開始漏れ、閉鎖漏れ、同一ファイル内での重複はすべて終了コード `2` で拒否される。

```rust
pub fn count_ascii_digits(bytes: &[u8]) -> usize {
    // 最適化後の実装（v2）をここに置く
    bytes.iter().filter(|b| b.is_ascii_digit()).count()
}

#[cfg(test)]
mod opt_oracle {
    use super::count_ascii_digits;

    // opt-oracle:begin v1_ref
    fn v1_ref(bytes: &[u8]) -> usize {
        let mut count = 0usize;
        for &b in bytes {
            if (b'0'..=b'9').contains(&b) {
                count += 1;
            }
        }
        count
    }
    // opt-oracle:end v1_ref

    #[test]
    fn equiv_boundary_table() {
        let cases: &[&[u8]] = &[b"", b"0", b"9", b"/09:", b"abc123def456"];
        for &input in cases {
            assert_eq!(count_ascii_digits(input), v1_ref(input));
        }
    }
}
```

## 適用対象外条件と恒久オラクルの撤去基準

すべての関数に 2 段階検証ループを機械的に適用すると、偽陰性や過剰なテスト保守コストを生む。
次の条件に当てはまる関数は、参照オラクルによる差分検証の対象外とし、統合テストや実負荷ベンチマークで検証する。

- **非決定論的な処理**：現在時刻、OS 乱数、スレッド競合順序に依存し、同一入力に対して出力が一意に定まらない関数。
- **外部 I/O や副作用を持つ処理**：ファイルシステム、ネットワーク、データベース、標準入出力を直接操作する関数。
- **グローバル可変状態へ依存する処理**：`static` なキャッシュ、ロック、環境変数に依存して呼び出し順で結果が変わる関数。
- **シンボル解決が困難な関数**：重度のジェネリクス展開やプライベート関数で、リリースアセンブリの単一シンボルへ安定対応させられない関数（この場合は Gate 1 のみ `cargo bench` へ切り替え、Gate 2 の同値性検証は単相化したラッパー経由で適用する）。

### 恒久残置した `v1_ref` の更新と撤去ルール

最適化を採用した後は、`v1_ref` を `#[cfg(test)] mod opt_oracle` に残して回帰オラクルとして維持する。
ただし、無期限に放置せず次の基準で更新または撤去する。

- **公開契約を変更したとき**：仕様変更で入出力契約が変わった場合は、古い `v1_ref` を放置せず新仕様の参照実装へ更新するか撤去する。
- **テストビルド時間や保守負荷が基準を超えたとき**：型定義や内部構造の大幅な変更で `v1_ref` の追従コストが回帰防止の利益を上回る場合は、PR 本文へ理由と代替テスト（回帰テストや境界テスト）を明記したうえで撤去する。

## `proptest` での事前条件構成と空振り防止

`proptest` で入力事前条件 $P(x)$ を満たす入力を生成するときは、`prop_assume!` による事後棄却を避け、入力生成器（`Strategy`）側で事前条件を構成する。
`prop_assume!` を多用すると、大量のケースが棄却されて実質的な検証密度が下がり、テスト自体は通過したように見える空振りが起きやすい。

### NG 例: `prop_assume!` で事後棄却する

```rust
use proptest::prelude::*;

proptest! {
    #[test]
    fn equiv_ng(mut xs in prop::collection::vec(any::<u32>(), 0..64)) {
        // NG: ランダム配列の多くは未ソートのため棄却され、境界入力が不足する
        prop_assume!(xs.windows(2).all(|w| w[0] <= w[1]));
        assert_eq!(fast_binary_search(&xs, 42), v1_ref(&xs, 42));
    }
}
```

### OK 例: 入力生成器で事前条件 $P(x)$ を構成する

```rust
use proptest::prelude::*;

fn sorted_u32_vec() -> impl Strategy<Value = Vec<u32>> {
    prop::collection::vec(any::<u32>(), 0..64).prop_map(|mut v| {
        v.sort_unstable();
        v
    })
}

proptest! {
    #[test]
    fn equiv_ok(xs in sorted_u32_vec(), target in any::<u32>()) {
        assert_eq!(fast_binary_search(&xs, target), v1_ref(&xs, target));
    }
}
```

やむを得ず `prop_assume!` や条件分岐によるスキップを使う場合は、有効通過件数をカウンタで集計し、テスト末尾で最低実行件数をアサートして空振りを防ぐ。

```rust
#[test]
fn equiv_seeded_with_effective_count() {
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut effective = 0usize;
    for _ in 0..4096 {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        let x = (state >> 32) as u32;
        if x == 0 {
            continue;
        }
        assert_eq!(fast_div_round_up(x, 7), v1_ref(x, 7));
        effective += 1;
    }
    assert!(effective >= 4000, "effective test cases too low: {effective}");
}
```

初回ハーネス作成時は、最適化版へ 1 箇所だけ意図的なバグ（境界値のオフバイワン等）を混入させて失敗することを確認し、ハーネスの変異検知能力を裏取ってから元に戻す。

## `cargo kani` による有界モデル検査への昇格

ビット演算、パーサの境界判定、セキュリティに関わる検証ロジック等の純粋関数では、ランダムサンプリングの `proptest` に加えて `cargo kani` の `#[kani::proof]` 差分ハーネスで入力空間全体を網羅検査できる。
`kani` が導入された環境（主に Linux や WSL）では、`#[cfg(kani)]` で通常ビルドから分離した証明ハーネスを併設する。
Kani ハーネスから `opt_oracle::v1_ref` を共有参照する場合は、`opt_oracle` モジュールを `#[cfg(any(test, kani))]` とし、`v1_ref` に `pub(super)` を付けて可視性を揃える。

```rust
#[cfg(any(test, kani))]
mod opt_oracle {
    // opt-oracle:begin v1_ref
    pub(super) fn v1_ref(x: u64) -> u32 {
        x.count_ones()
    }
    // opt-oracle:end v1_ref
}

#[cfg(kani)]
mod kani_proofs {
    use super::{fast_popcount_u64, opt_oracle};

    #[kani::proof]
    fn prove_popcount_equivalence() {
        let x: u64 = kani::any();
        assert_eq!(fast_popcount_u64(x), opt_oracle::v1_ref(x));
    }
}
```

## Windows と Linux でのアセンブリ計測の注意点

Gate 1 の `check_opt_loop.py gate1-asm` は、`cargo-show-asm`（`cargo asm`）でリリースビルドのアセンブリを取得し、`llvm-mca` で静的スループットを推定する。
実行環境ごとの差異で誤判定しないよう、次の 4 点を守る。

- **インライン展開と LTO によるシンボル消失**：最適化ビルドでは対象関数が呼び出し元へインライン展開され、`cargo asm` でシンボルが見つからない場合がある。
  - 計測対象の関数または検証用ラッパーへ `#[inline(never)]` を付与して比較対象を安定させる。
- **ターゲット CPU の固定**：`llvm-mca` は `-mcpu` の既定値がホスト CPU に依存するため、比較の再現性を保つには `--mcpu x86-64-v3` や `--mcpu znver4` のように明示指定する。
  - `baseline` と `compare` の間で `rustc -V` または `--mcpu` が変わると、CLI は終了コード `2`（`env_mismatch`）で比較を拒否する。
- **Windows でのツール配置**：`llvm-mca` は LLVM インストーラ（`LLVM\bin`）または `rustup` の `llvm-tools` コンポーネント経由で導入する。
  - `PATH` に通っていない場合は自動スキップ（終了コード `0`）となるため、`cargo bench` の短縮実行へ切り替える。
- **静的指標の限界**：`llvm-mca` の `Block RThroughput` は単一基本ブロックのパイプライン推定値であり、L1/L2 キャッシュミス、分岐予測ミス、ヒープ確保の遅延は反映しない。
  - Gate 1 は明らかな悪化を高速に弾く一次選別として使い、最終採用は `cargo bench` の実測値で判断する。
