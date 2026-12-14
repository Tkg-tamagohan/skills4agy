#!/usr/bin/env python3
# post-write-guard: allow-fixtures
"""test_post_write_guard.py - post_write_guard.py の仕様ベース単体テスト（PWG-01〜PWG-14）。"""

from __future__ import annotations

import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import post_write_guard as pwg  # noqa: E402

REPO_ROOT = SCRIPT_DIR.parents[2]
CFW_DIR = REPO_ROOT / "plugins" / "agy-core" / "scripts"
if str(CFW_DIR) not in sys.path:
    sys.path.insert(0, str(CFW_DIR))

import check_file_writes as cfw  # noqa: E402


def _make_hook_stdin(
    path: str | Path,
    *,
    tool_name: str = "write_file",
    cwd: str | Path | None = None,
    error: str | None = None,
    tool_call_error: str | None = None,
) -> str:
    tool_call: dict[str, object] = {
        "name": tool_name,
        "args": {"Path": str(path)},
    }
    if tool_call_error is not None:
        tool_call["error"] = tool_call_error
    payload: dict[str, object] = {
        "toolCall": tool_call,
        "cwd": str(cwd or Path(path).parent),
    }
    if error is not None:
        payload["error"] = error
    return json.dumps(payload, ensure_ascii=False)


class TestPostWriteGuard(unittest.TestCase):
    def _run_hook(
        self,
        stdin_text: str,
        *,
        argv: list[str] | None = None,
        env: dict[str, str] | None = None,
    ) -> tuple[int, str, str]:
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with redirect_stdout(out_buf), redirect_stderr(err_buf):
            rc = pwg.main(
                [] if argv is None else argv,
                env={} if env is None else env,
                stdin_text=stdin_text,
            )
        return rc, out_buf.getvalue(), err_buf.getvalue()

    def test_pwg_01_clean_utf8_japanese_file_returns_empty_json(self) -> None:
        """PWG-01: 正常 UTF-8 日本語ファイルの書込時に {} と終了コード 0 を返す。"""
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "doc.md"
            target.write_text("# タイトル\n正常な日本語テキストです。\n", encoding="utf-8")
            rc, out, err = self._run_hook(_make_hook_stdin(target))
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out), {})
            self.assertEqual(err, "")

    def test_pwg_02_replacement_char_returns_overwrite_result_without_line_content(
        self,
    ) -> None:
        """PWG-02: U+FFFD 混入時に overwriteResult を返し、行本文（ダミー秘密値含む）を露出しない。"""
        dummy_secret = "ghp_" + "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8"
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "secret_doc.md"
            target.write_text(
                f"1行目\nTOKEN={dummy_secret} \ufffd 破損\n3行目\n",
                encoding="utf-8",
            )
            rc, out, _ = self._run_hook(_make_hook_stdin(target, tool_name="edit_file"))
            self.assertEqual(rc, 0)
            data = json.loads(out)
            self.assertEqual(list(data.keys()), ["overwriteResult"])
            msg = data["overwriteResult"]
            self.assertIn("secret_doc.md:L2 [replacement_char]", msg)
            self.assertNotIn(dummy_secret, msg)
            self.assertNotIn("TOKEN=", msg)
            self.assertNotIn("破損", msg)

    def test_pwg_03_invalid_utf8_bytes_detected(self) -> None:
        """PWG-03: 不正 UTF-8 バイト列で invalid_utf8 を検知し overwriteResult を返す。"""
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "cp932.txt"
            target.write_bytes("日本語シフトJIS".encode("cp932"))
            rc, out, _ = self._run_hook(_make_hook_stdin(target))
            self.assertEqual(rc, 0)
            data = json.loads(out)
            self.assertIn("overwriteResult", data)
            self.assertIn("cp932.txt [invalid_utf8]", data["overwriteResult"])

    def test_pwg_04_three_part_conflict_markers_detected(self) -> None:
        """PWG-04: <<<<<<< / ======= / >>>>>>> の 3 種セットで conflict_marker を検知する。"""
        m_start = "<" * 7 + " HEAD"
        m_mid = "=" * 7
        m_end = ">" * 7 + " feature"
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "merge.md"
            target.write_text(
                f"before\n{m_start}\nleft\n{m_mid}\nright\n{m_end}\nafter\n",
                encoding="utf-8",
            )
            rc, out, _ = self._run_hook(_make_hook_stdin(target))
            self.assertEqual(rc, 0)
            data = json.loads(out)
            msg = data["overwriteResult"]
            self.assertIn("merge.md:L2 [conflict_marker]", msg)
            self.assertIn("merge.md:L4 [conflict_marker]", msg)
            self.assertIn("merge.md:L6 [conflict_marker]", msg)

    def test_pwg_05_markdown_setext_heading_underline_not_flagged(self) -> None:
        """PWG-05: Markdown の Setext 見出し下線（単独 =======）で誤検知せず {} を返す。"""
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "readme.md"
            target.write_text(
                "Heading\n" + "=" * 7 + "\n本文テキスト\n",
                encoding="utf-8",
            )
            rc, out, _ = self._run_hook(_make_hook_stdin(target))
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out), {})

    def test_pwg_06_non_empty_tool_error_skips_inspection(self) -> None:
        """PWG-06: toolCall.error（または top-level error）が非空のときは検査せず {} を返す。"""
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "broken.md"
            target.write_text("bad\ufffd\n", encoding="utf-8")
            rc1, out1, _ = self._run_hook(
                _make_hook_stdin(target, tool_call_error="permission denied")
            )
            self.assertEqual(rc1, 0)
            self.assertEqual(json.loads(out1), {})

            rc2, out2, _ = self._run_hook(
                _make_hook_stdin(target, error="write failed")
            )
            self.assertEqual(rc2, 0)
            self.assertEqual(json.loads(out2), {})

    def test_pwg_07_binary_files_skipped(self) -> None:
        """PWG-07: NUL バイトを含むバイナリおよび既知バイナリ拡張子は {} でスキップする。"""
        with tempfile.TemporaryDirectory() as tmp:
            nul_file = Path(tmp) / "data.dat"
            nul_file.write_bytes(b"hdr\x00\xff\xfe\xef\xbf\xbd")
            rc1, out1, _ = self._run_hook(_make_hook_stdin(nul_file))
            self.assertEqual(rc1, 0)
            self.assertEqual(json.loads(out1), {})

            png_file = Path(tmp) / "icon.png"
            png_file.write_bytes(b"\xff\xfeinvalid_utf8_without_nul")
            rc2, out2, _ = self._run_hook(_make_hook_stdin(png_file))
            self.assertEqual(rc2, 0)
            self.assertEqual(json.loads(out2), {})

    def test_pwg_08_oversized_file_skips_with_single_stderr_diag(self) -> None:
        """PWG-08: 上限超過ファイル（--max-bytes で境界値試験）は {} でスキップし stderr に診断を 1 行出す。"""
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "big.txt"
            target.write_text("a" * 60 + "\ufffd\n", encoding="utf-8")
            rc, out, err = self._run_hook(
                _make_hook_stdin(target),
                argv=["--max-bytes", "32"],
            )
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out), {})
            err_lines = [ln for ln in err.splitlines() if ln.strip()]
            self.assertEqual(len(err_lines), 1)
            self.assertIn("oversized", err_lines[0])

    def test_pwg_09_symlink_or_reparse_point_skipped(self) -> None:
        """PWG-09: シンボリックリンク（またはリパースポイント）は {} でスキップする。"""
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "real.md"
            target.write_text("bad\ufffd\n", encoding="utf-8")
            with mock.patch.object(
                pwg, "_has_reparse_in_path_from_anchor", return_value=True
            ):
                rc, out, err = self._run_hook(_make_hook_stdin(target))
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out), {})
            self.assertIn("symlink/reparse", err)

    def test_pwg_10_fixture_test_file_marker_behavior(self) -> None:
        """PWG-10: allow-fixtures 付き test_*.py はダミー競合マーカーと U+FFFD をスキップし、不正 UTF-8 は検知する。"""
        m_start = "<" * 7 + " HEAD"
        m_mid = "=" * 7
        m_end = ">" * 7 + " main"
        with tempfile.TemporaryDirectory() as tmp:
            fixture_py = Path(tmp) / "test_sample.py"
            fixture_py.write_text(
                f"# post-write-guard: allow-fixtures\n"
                f"s = '\ufffd'\n"
                f"{m_start}\n{m_mid}\n{m_end}\n",
                encoding="utf-8",
            )
            rc1, out1, _ = self._run_hook(_make_hook_stdin(fixture_py))
            self.assertEqual(rc1, 0)
            self.assertEqual(json.loads(out1), {})

            # マーカー付きでも不正 UTF-8 は検知する
            bad_utf8_py = Path(tmp) / "test_broken_utf8.py"
            bad_utf8_py.write_bytes(
                b"# post-write-guard: allow-fixtures\n" + "日本語".encode("cp932")
            )
            rc2, out2, _ = self._run_hook(_make_hook_stdin(bad_utf8_py))
            self.assertEqual(rc2, 0)
            self.assertIn("invalid_utf8", json.loads(out2)["overwriteResult"])

            # マーカーなしの test_*.py は通常通り検知する
            unmarked_py = Path(tmp) / "test_unmarked.py"
            unmarked_py.write_text("x = '\ufffd'\n", encoding="utf-8")
            rc3, out3, _ = self._run_hook(_make_hook_stdin(unmarked_py))
            self.assertEqual(rc3, 0)
            self.assertIn("replacement_char", json.loads(out3)["overwriteResult"])

    def test_pwg_11_mode_off_returns_empty_json(self) -> None:
        """PWG-11: SKILLS4AGY_POST_WRITE_GUARD_MODE=off で無条件 {} を返す。"""
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "bad.md"
            target.write_text("broken\ufffd\n", encoding="utf-8")
            rc, out, _ = self._run_hook(
                _make_hook_stdin(target),
                env={pwg.ENV_MODE: "off"},
            )
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out), {})

    def test_pwg_12_invalid_json_and_missing_path_fail_open(self) -> None:
        """PWG-12: 不正 JSON stdin や存在しないパスでクラッシュせずフェイルオープン {}（終了コード 0）を返す。"""
        rc1, out1, err1 = self._run_hook("{not valid json")
        self.assertEqual(rc1, 0)
        self.assertEqual(json.loads(out1), {})
        self.assertIn("invalid PostToolUse stdin JSON", err1)

        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "nonexistent.md"
            rc2, out2, _ = self._run_hook(_make_hook_stdin(missing))
            self.assertEqual(rc2, 0)
            self.assertEqual(json.loads(out2), {})

    def test_pwg_13_cli_schema_and_version_parity(self) -> None:
        """PWG-13: --cli-schema 出力が post_write_guard.cli-schema.json と完全一致し、--version が CLI_VERSION と一致する。"""
        schema_path = SCRIPT_DIR / "post_write_guard.cli-schema.json"
        expected = json.loads(schema_path.read_text(encoding="utf-8"))

        out_schema = io.StringIO()
        with redirect_stdout(out_schema):
            rc_schema = pwg.main(["--cli-schema"])
        self.assertEqual(rc_schema, 0)
        self.assertEqual(json.loads(out_schema.getvalue()), expected)

        out_ver = io.StringIO()
        with redirect_stdout(out_ver):
            rc_ver = pwg.main(["--version"])
        self.assertEqual(rc_ver, 0)
        self.assertEqual(out_ver.getvalue().strip(), f"{pwg.CLI_NAME} {pwg.CLI_VERSION}")

        # トップレベル import 制約（AST）とホットパス起動時の重いモジュール非読込を確認
        import ast

        tree = ast.parse((SCRIPT_DIR / "post_write_guard.py").read_text(encoding="utf-8"))
        top_imports: set[str] = set()
        for node in tree.body:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top_imports.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                top_imports.add(node.module.split(".")[0])
        self.assertEqual(
            top_imports,
            {"__future__", "errno", "json", "os", "stat", "sys", "typing"},
        )

        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "import sys; sys.path.insert(0, %r); "
                    "import post_write_guard; "
                    "print(','.join(m for m in ('argparse','pathlib','urllib','tempfile','run_decisions') if m in sys.modules))"
                )
                % str(SCRIPT_DIR),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(proc.stdout.strip(), "")

    def test_pwg_14_check_file_writes_synced_three_part_conflict_detection(self) -> None:
        """PWG-14: check_file_writes.py 側も 3 種セット競合検知（Setext 見出し非誤爆）へ同期している。"""
        m_start = "<" * 7 + " HEAD"
        m_mid = "=" * 7
        m_end = ">" * 7 + " main"
        with tempfile.TemporaryDirectory() as tmp:
            setext = Path(tmp) / "heading.md"
            setext.write_text("Section\n" + m_mid + "\ntext\n", encoding="utf-8")
            res_setext = cfw.check_paths([setext])
            self.assertEqual(res_setext["status"], "pass")
            self.assertEqual(res_setext["findings"], [])

            conflict = Path(tmp) / "conflict.md"
            conflict.write_text(
                f"{m_start}\na\n{m_mid}\nb\n{m_end}\n", encoding="utf-8"
            )
            res_conflict = cfw.check_paths([conflict])
            self.assertEqual(res_conflict["status"], "fail")
            self.assertEqual([f["line"] for f in res_conflict["findings"]], [1, 3, 5])

    def test_pwg_edge_relative_cwd_and_truncation_and_bom(self) -> None:
        """相対 cwd 解決、UTF-8 BOM 付き U+FFFD、および 11 件以上の件数打ち切りを検証する。"""
        with tempfile.TemporaryDirectory() as tmp:
            orig_cwd = os.getcwd()
            try:
                os.chdir(tmp)
                rel_bad = Path(tmp) / "rel_bad.md"
                rel_bad.write_bytes(b"\xef\xbb\xbf" + "\ufffd\n".encode("utf-8") * 12)
                rc, out, err = self._run_hook(
                    json.dumps(
                        {
                            "toolCall": {
                                "name": "write_file",
                                "args": {"Path": "rel_bad.md"},
                            },
                            "cwd": ".",
                        }
                    )
                )
            finally:
                os.chdir(orig_cwd)
            self.assertEqual(rc, 0, err)
            data = json.loads(out)
            self.assertIn("overwriteResult", data)
            msg = data["overwriteResult"]
            self.assertIn("rel_bad.md:L1 [replacement_char]", msg)
            self.assertIn("rel_bad.md:L10 [replacement_char]", msg)
            self.assertNotIn("rel_bad.md:L11", msg)
            self.assertIn("(他 2 件)", msg)

    def test_pwg_edge_utf16_text_files_detected_as_invalid_utf8(self) -> None:
        """UTF-16 LE/BE 書込テキストファイルがバイナリ誤認されず invalid_utf8 として検知される。"""
        with tempfile.TemporaryDirectory() as tmp:
            bom_md = Path(tmp) / "bom_utf16.md"
            bom_md.write_bytes("見出し\n".encode("utf-16"))
            rc1, out1, _ = self._run_hook(_make_hook_stdin(bom_md))
            self.assertEqual(rc1, 0)
            self.assertIn("bom_utf16.md [invalid_utf8]", json.loads(out1)["overwriteResult"])

            nobom_py = Path(tmp) / "nobom_utf16.py"
            nobom_py.write_bytes("x = 'hello'\n".encode("utf-16-le"))
            rc2, out2, _ = self._run_hook(_make_hook_stdin(nobom_py))
            self.assertEqual(rc2, 0)
            self.assertIn("nobom_utf16.py [invalid_utf8]", json.loads(out2)["overwriteResult"])

            bom_dat = Path(tmp) / "custom_utf16.dat"
            bom_dat.write_bytes("abc\n".encode("utf-16"))
            rc3, out3, _ = self._run_hook(_make_hook_stdin(bom_dat))
            self.assertEqual(rc3, 0)
            self.assertIn("custom_utf16.dat [invalid_utf8]", json.loads(out3)["overwriteResult"])


if __name__ == "__main__":
    unittest.main()
