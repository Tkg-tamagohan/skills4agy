#!/usr/bin/env python3
"""sync_shared_runtime.py の単体テスト (SSR-01〜SSR-06)。

テストケースの ID 採番と報告は rule `test-conventions` に従う。
実行: `python plugins/agy-core/skills/plugin-authoring/scripts/test_sync_shared_runtime.py`
"""

from __future__ import annotations

import contextlib
import io
import shutil
import tempfile
import unittest
from pathlib import Path
from typing import List, Tuple

import sync_shared_runtime


def _create_shared_sources(
    root: Path, *, use_crlf: bool = False, newline: str | None = None
) -> None:
    if newline is None:
        newline = "\r\n" if use_crlf else "\n"
    for src_dir_rel, filenames, _ in sync_shared_runtime.SYNC_MANIFEST:
        src_dir = root / src_dir_rel
        src_dir.mkdir(parents=True, exist_ok=True)
        for idx, name in enumerate(filenames):
            content = (
                f"#!/usr/bin/env python3{newline}"
                f"# {name}{newline}"
                f"VALUE = {idx + 1}{newline}"
            )
            (src_dir / name).write_bytes(content.encode("utf-8"))


class TestSyncSharedRuntime(unittest.TestCase):
    """共有ランタイム同期機構の単体テスト (SSR-01〜SSR-06)。"""

    def make_temp_repo(
        self, *, use_crlf: bool = False, newline: str | None = None
    ) -> Path:
        root = Path(tempfile.mkdtemp(prefix="sync-shared-runtime-test-"))
        self.addCleanup(shutil.rmtree, root, True)
        _create_shared_sources(root, use_crlf=use_crlf, newline=newline)
        return root

    def run_cli(self, *args: str) -> Tuple[int, str]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = sync_shared_runtime.main(list(args))
        return rc, buf.getvalue()

    def test_ssr_01_write_copies_utf8_lf_and_check_passes(self) -> None:
        """SSR-01: --write で全同期先へ UTF-8・LF コピーされ --check が終了コード 0 で通る。"""
        root = self.make_temp_repo(use_crlf=True)
        rc_write, out_write = self.run_cli("--root", str(root), "--write")
        self.assertEqual(rc_write, 0, out_write)
        self.assertIn("[OK] synced 17 file(s)", out_write)

        for _, filenames, targets in sync_shared_runtime.SYNC_MANIFEST:
            for target_rel in targets:
                for filename in filenames:
                    dst = root / target_rel / filename
                    self.assertTrue(dst.is_file(), f"missing {dst}")
                    raw = dst.read_bytes()
                    self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"BOM found in {dst}")
                    self.assertNotIn(b"\r", raw, f"CRLF found in {dst}")

        rc_check, out_check = self.run_cli("--root", str(root), "--check")
        self.assertEqual(rc_check, 0, out_check)
        self.assertIn("[PASS] shared runtime sync verified (17 target file(s)).", out_check)

    def test_ssr_02_one_byte_modification_causes_check_failure_with_path_and_hash(self) -> None:
        """SSR-02: 同期済みファイルの 1 バイト改変を --check が検出し、パスと 12 桁ハッシュを出力する。"""
        root = self.make_temp_repo()
        rc_write, _ = self.run_cli("--root", str(root), "--write")
        self.assertEqual(rc_write, 0)

        target_rel = "plugins/agy-quality-gate/scripts/decision1/run_decisions.py"
        target_file = root / target_rel
        original = target_file.read_bytes()
        modified = original.replace(b"VALUE = 3", b"VALUE = 9")
        self.assertEqual(len(original), len(modified))
        target_file.write_bytes(modified)

        expected_hash = sync_shared_runtime.sha256_file(
            root / "shared/decision1_runtime/run_decisions.py"
        )[:12]
        actual_hash = sync_shared_runtime.sha256_file(target_file)[:12]

        rc_check, out_check = self.run_cli("--root", str(root), "--check")
        self.assertEqual(rc_check, 1, out_check)
        self.assertIn(target_rel, out_check)
        self.assertIn(actual_hash, out_check)
        self.assertIn(expected_hash, out_check)

    def test_ssr_03_extra_py_file_fails_check_and_write_cleans_it_preserving_pycache(self) -> None:
        """SSR-03: 同期先の余剰 .py で --check が失敗し、--write が __pycache__ を残しつつ削除する。"""
        root = self.make_temp_repo()
        rc_write, _ = self.run_cli("--root", str(root), "--write")
        self.assertEqual(rc_write, 0)

        target_dir = root / "plugins/agy-core/scripts/audit_runtime"
        extra_file = target_dir / "stale_helper.py"
        extra_file.write_text("# stale\n", encoding="utf-8")

        pycache_dir = target_dir / "__pycache__"
        pycache_dir.mkdir(exist_ok=True)
        pyc_file = pycache_dir / "argparse_flag_audit.cpython-312.pyc"
        pyc_file.write_bytes(b"pyc-dummy")

        rc_check, out_check = self.run_cli("--root", str(root), "--check")
        self.assertEqual(rc_check, 1, out_check)
        self.assertIn("plugins/agy-core/scripts/audit_runtime/stale_helper.py", out_check)

        rc_rewrite, out_rewrite = self.run_cli("--root", str(root), "--write")
        self.assertEqual(rc_rewrite, 0, out_rewrite)
        self.assertIn("removed: plugins/agy-core/scripts/audit_runtime/stale_helper.py", out_rewrite)
        self.assertFalse(extra_file.exists())
        self.assertTrue(pyc_file.is_file())

        rc_recheck, out_recheck = self.run_cli("--root", str(root), "--check")
        self.assertEqual(rc_recheck, 0, out_recheck)

    def test_ssr_04_missing_target_dir_or_file_causes_check_failure(self) -> None:
        """SSR-04: 同期先ディレクトリやファイルの欠落時に --check が終了コード 1 を返す。"""
        root = self.make_temp_repo()
        self.run_cli("--root", str(root), "--write")

        (root / "plugins/agy-web-cloud/scripts/decision1/decision_common.py").unlink()
        shutil.rmtree(root / "plugins/agy-spec-writing/scripts/decision1")

        rc_check, out_check = self.run_cli("--root", str(root), "--check")
        self.assertEqual(rc_check, 1, out_check)
        self.assertIn("plugins/agy-web-cloud/scripts/decision1/decision_common.py", out_check)
        self.assertIn("plugins/agy-spec-writing/scripts/decision1", out_check)

    def test_ssr_05_check_sync_api_returns_tuple(self) -> None:
        """SSR-05: check_sync(root) が (bool, list[str]) を返し、check_hygiene から直接呼べる。"""
        root = self.make_temp_repo()
        ok_before, msgs_before = sync_shared_runtime.check_sync(root)
        self.assertFalse(ok_before)
        self.assertGreater(len(msgs_before), 0)

        sync_shared_runtime.sync_write(root)
        ok_after, msgs_after = sync_shared_runtime.check_sync(root)
        self.assertTrue(ok_after)
        self.assertEqual(msgs_after, [])

    def test_ssr_06_lone_cr_source_passes_check_after_write(self) -> None:
        """SSR-06: 原本が単独 CR (\\r) 改行でも --write 後の同期先が LF 化され --check が終了コード 0 で通る。"""
        root = self.make_temp_repo(newline="\r")
        rc_write, out_write = self.run_cli("--root", str(root), "--write")
        self.assertEqual(rc_write, 0, out_write)

        for _, filenames, targets in sync_shared_runtime.SYNC_MANIFEST:
            for target_rel in targets:
                for filename in filenames:
                    dst = root / target_rel / filename
                    self.assertNotIn(b"\r", dst.read_bytes(), f"CR found in {dst}")

        rc_check, out_check = self.run_cli("--root", str(root), "--check")
        self.assertEqual(rc_check, 0, out_check)
        self.assertIn("[PASS] shared runtime sync verified (17 target file(s)).", out_check)


if __name__ == "__main__":
    unittest.main()
