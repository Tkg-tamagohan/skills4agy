#!/usr/bin/env python3
"""
test_check_file_writes.py - check_file_writes.py の仕様ベース単体テスト
"""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import check_file_writes as cfw  # noqa: E402


class TestCheckFileWrites(unittest.TestCase):
    def test_cfw_01_clean_utf8_japanese_file_passes(self) -> None:
        """CFW-01: 正常な日本語 UTF-8 ファイルは終了コード 0 で通過する。"""
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "doc.md"
            target.write_text("# 見出し\n正常な日本語の本文です。\n", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cfw.main([str(target)])
            self.assertEqual(rc, 0)
            self.assertIn("OK: 0 findings", buf.getvalue())

    def test_cfw_02_detects_replacement_char_with_line_numbers(self) -> None:
        """CFW-02: 置換文字 U+FFFD を正確な行番号で検出する。"""
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "broken.md"
            target.write_text("1行目\n2行目\ufffd文字化け\n3行目\n4行目\ufffd\n", encoding="utf-8")
            result = cfw.check_paths([target])
            self.assertEqual(result["status"], "fail")
            findings = result["findings"]
            self.assertEqual(len(findings), 2)
            self.assertEqual([f["line"] for f in findings], [2, 4])
            self.assertTrue(all(f["kind"] == "replacement_char" for f in findings))

    def test_cfw_03_detects_merge_conflict_markers(self) -> None:
        """CFW-03: 競合マーカー（<<<<<<< / ======= / >>>>>>>）を検出する。"""
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "conflict.md"
            marker_a = "<" * 7 + " HEAD"
            marker_b = "=" * 7
            marker_c = ">" * 7 + " feature"
            target.write_text(
                f"before\n{marker_a}\nleft\n{marker_b}\nright\n{marker_c}\nafter\n",
                encoding="utf-8",
            )
            result = cfw.check_paths([target])
            self.assertEqual(result["status"], "fail")
            findings = result["findings"]
            self.assertEqual([f["line"] for f in findings], [2, 4, 6])
            self.assertTrue(all(f["kind"] == "conflict_marker" for f in findings))

    def test_cfw_04_ignores_non_marker_equals_separators(self) -> None:
        """CFW-04: 文中の ======= や 8 文字以上の区切り線は誤検出しない。"""
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "sep.md"
            target.write_text(
                "heading\n========\ninline ======= text\n  =======\n",
                encoding="utf-8",
            )
            result = cfw.check_paths([target])
            self.assertEqual(result["status"], "pass")
            self.assertEqual(result["findings"], [])

    def test_cfw_05_directory_scan_skips_binary_and_dot_dirs(self) -> None:
        """CFW-05: ディレクトリ走査でバイナリと隠しディレクトリを除外しつつ有効ファイルを検査する。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ok.md").write_text("正常テキスト\n", encoding="utf-8")
            (root / "bad.md").write_text("破損\ufffd\n", encoding="utf-8")
            (root / "image.bin").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\xef\xbf\xbd")
            hidden = root / ".git"
            hidden.mkdir()
            (hidden / "ignored.txt").write_text("ignored\ufffd\n", encoding="utf-8")

            result = cfw.check_paths([root])
            self.assertEqual(result["status"], "fail")
            self.assertEqual(result["checked_files"], 2)
            self.assertEqual(result["skipped_binary_files"], 1)
            self.assertEqual(len(result["findings"]), 1)
            self.assertTrue(result["findings"][0]["path"].endswith("bad.md"))

    def test_cfw_06_no_conflict_check_flag(self) -> None:
        """CFW-06: --no-conflict-check 指定時は競合マーカーをスキップし U+FFFD のみ検出する。"""
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "doc.md"
            marker = "=" * 7
            target.write_text(f"{marker}\n正常行\n", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cfw.main(["--no-conflict-check", str(target)])
            self.assertEqual(rc, 0)

    def test_cfw_07_json_output_format(self) -> None:
        """CFW-07: --format json で構造化 JSON を返し終了コード 1 を返す。"""
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "bad.txt"
            target.write_text("abc\ufffddef\n", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cfw.main(["--format", "json", str(target)])
            self.assertEqual(rc, 1)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["status"], "fail")
            self.assertEqual(payload["checked_files"], 1)
            self.assertEqual(payload["findings"][0]["kind"], "replacement_char")

    def test_cfw_08_missing_path_returns_exit_code_2(self) -> None:
        """CFW-08: 存在しないパスを指定すると終了コード 2 を返す。"""
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "does_not_exist.md"
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                rc = cfw.main([str(missing)])
            self.assertEqual(rc, 2)
            self.assertIn("path not found", err_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
