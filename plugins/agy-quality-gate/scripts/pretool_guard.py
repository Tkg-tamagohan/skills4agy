#!/usr/bin/env python3
"""PreToolUse ハイブリッド安全ガードレールの薄いエントリポイント。

本体ロジックを `pretool_guard_core.py` へ分離することで Python の `.pyc` バイトコード
キャッシュを有効化し、毎回の `__main__` 再コンパイル遅延を削減する。
モジュールとして import された場合は `pretool_guard_core` へ透過的にエイリアスし、
既存の呼び出し元および単体テスト（`mock.patch.object(pretool_guard, ...)` を含む）の
完全な後方互換性を維持する。
"""

from __future__ import annotations

import os
import sys

_SCRIPTS_DIR = os.path.dirname(os.path.realpath(__file__))
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

if __name__ == "__main__" and any(
    arg in ("--version", "--cli-schema", "--help", "-h") for arg in sys.argv[1:]
):
    # メタフラグはファイル書込ゼロ契約（ADR-CLI-01）のため .pyc 生成を抑止する
    sys.dont_write_bytecode = True

import pretool_guard_core as _core  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(_core.main())
else:
    sys.modules[__name__] = _core
