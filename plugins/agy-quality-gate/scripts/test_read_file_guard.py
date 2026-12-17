#!/usr/bin/env python3
"""read_file_guard.py の単体テスト。"""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
SCRIPT_PATH = SCRIPT_DIR / "read_file_guard.py"
SCHEMA_PATH = SCRIPT_DIR / "read_file_guard.cli-schema.json"

if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import read_file_guard as rfg  # noqa: E402


def _make_lines(count: int, *, trailing_newline: bool = True) -> str:
    body = "\n".join(f"line_{i} = {i}" for i in range(1, count + 1))
    return body + ("\n" if trailing_newline and count > 0 else "")


def _run_hook(
    payload: dict[str, object],
    *,
    argv: list[str] | None = None,
    env: dict[str, str] | None = None,
) -> tuple[int, dict[str, object], str]:
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with redirect_stdout(out_buf), redirect_stderr(err_buf):
        rc = rfg.main(
            [] if argv is None else argv,
            env={} if env is None else env,
            stdin_text=json.dumps(payload, ensure_ascii=False),
        )
    stdout_text = out_buf.getvalue().strip()
    parsed = json.loads(stdout_text) if stdout_text else {}
    return rc, parsed, err_buf.getvalue()


def _read_payload(
    path: str | Path,
    *,
    start_line: int | None = None,
    end_line: int | None = None,
    byte_offset: int | None = None,
    tool_name: str = "read_file",
    cwd: str = "",
) -> dict[str, object]:
    args: dict[str, object] = {"Path": str(path)}
    if start_line is not None:
        args["StartLine"] = start_line
    if end_line is not None:
        args["EndLine"] = end_line
    if byte_offset is not None:
        args["ByteOffset"] = byte_offset
    payload: dict[str, object] = {
        "toolCall": {
            "name": tool_name,
            "args": args,
        }
    }
    if cwd:
        payload["cwd"] = cwd
    return payload


class TestReadFileGuard(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write_file(self, rel_path: str, content: str | bytes) -> Path:
        target = self.tmp_dir / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            target.write_bytes(content)
        else:
            target.write_text(content, encoding="utf-8", newline="\n")
        return target

    def test_RFG_01_code_exact_200_lines_blind_allowed(self) -> None:
        f_nl = self._write_file("exact200_nl.py", _make_lines(200, trailing_newline=True))
        f_nonl = self._write_file("exact200_nonl.py", _make_lines(200, trailing_newline=False))
        for path in (f_nl, f_nonl):
            rc, res, _ = _run_hook(_read_payload(path))
            self.assertEqual(rc, 0)
            self.assertEqual(res, {"decision": "allow"})

    def test_RFG_02_code_201_lines_blind_clamped_by_default_and_denied_when_configured(self) -> None:
        f_nl = self._write_file("over201.py", _make_lines(201, trailing_newline=True))
        f_nonl = self._write_file("over201_nonl.py", _make_lines(201, trailing_newline=False))
        for path in (f_nl, f_nonl):
            rc, res, _ = _run_hook(_read_payload(path))
            self.assertEqual(rc, 0)
            self.assertEqual(res.get("decision"), "allow")
            self.assertEqual(res.get("overwrite"), {"StartLine": 1, "EndLine": 200})
            reason = str(res.get("reason") or "")
            self.assertIn("blind_large_code_read", reason)
            self.assertIn("rg -n", reason)
            self.assertIn(path.name, reason)

            rc_d, res_d, _ = _run_hook(_read_payload(path), env={rfg.ENV_MODE: "deny"})
            self.assertEqual(rc_d, 0)
            self.assertEqual(res_d.get("decision"), "deny")

    def test_RFG_03_code_201_lines_blind_clamp_mode_overwrites(self) -> None:
        path = self._write_file("over201_clamp.py", _make_lines(201))
        rc, res, _ = _run_hook(
            _read_payload(path),
            env={rfg.ENV_MODE: "clamp"},
        )
        self.assertEqual(rc, 0)
        self.assertEqual(res.get("decision"), "allow")
        self.assertEqual(res.get("overwrite"), {"StartLine": 1, "EndLine": 200})
        self.assertIn("rg -n", str(res.get("reason") or ""))

    def test_RFG_04_code_500_lines_span_250_allowed(self) -> None:
        path = self._write_file("big500.py", _make_lines(500))
        rc, res, _ = _run_hook(_read_payload(path, start_line=1, end_line=250))
        self.assertEqual(rc, 0)
        self.assertEqual(res, {"decision": "allow"})

    def test_RFG_05_code_500_lines_span_251_clamped_denied_and_asked(self) -> None:
        path = self._write_file("big500_over.py", _make_lines(500))
        rc, res, _ = _run_hook(_read_payload(path, start_line=1, end_line=251))
        self.assertEqual(rc, 0)
        self.assertEqual(res.get("decision"), "allow")
        self.assertEqual(res.get("overwrite"), {"StartLine": 1, "EndLine": 250})
        self.assertIn("oversized_range_read", str(res.get("reason") or ""))

        rc_d, res_d, _ = _run_hook(
            _read_payload(path, start_line=1, end_line=251),
            env={rfg.ENV_MODE: "deny"},
        )
        self.assertEqual(rc_d, 0)
        self.assertEqual(res_d.get("decision"), "deny")
        self.assertIn("oversized_range_read", str(res_d.get("reason") or ""))

        rc_c, res_c, _ = _run_hook(
            _read_payload(path, start_line=1, end_line=251),
            env={rfg.ENV_MODE: "clamp"},
        )
        self.assertEqual(rc_c, 0)
        self.assertEqual(res_c.get("decision"), "allow")
        self.assertEqual(res_c.get("overwrite"), {"StartLine": 1, "EndLine": 250})

        rc_a, res_a, _ = _run_hook(
            _read_payload(path, start_line=1, end_line=251),
            env={rfg.ENV_MODE: "ask"},
        )
        self.assertEqual(rc_a, 0)
        self.assertEqual(res_a.get("decision"), "ask")

    def test_RFG_06_code_120_lines_end_line_500_effective_120_allowed(self) -> None:
        path = self._write_file("small120.py", _make_lines(120))
        rc, res, _ = _run_hook(_read_payload(path, start_line=1, end_line=500))
        self.assertEqual(rc, 0)
        self.assertEqual(res, {"decision": "allow"})

    def test_RFG_07_code_500_lines_start_only_200_effective_301_clamped_and_denied(self) -> None:
        path = self._write_file("start_only_over.py", _make_lines(500))
        rc, res, _ = _run_hook(_read_payload(path, start_line=200))
        self.assertEqual(rc, 0)
        self.assertEqual(res.get("decision"), "allow")
        self.assertEqual(res.get("overwrite"), {"StartLine": 200, "EndLine": 449})
        self.assertIn("oversized_range_read", str(res.get("reason") or ""))

        rc_d, res_d, _ = _run_hook(
            _read_payload(path, start_line=200),
            env={rfg.ENV_MODE: "deny"},
        )
        self.assertEqual(rc_d, 0)
        self.assertEqual(res_d.get("decision"), "deny")
        self.assertIn("oversized_range_read", str(res_d.get("reason") or ""))

        rc_c, res_c, _ = _run_hook(
            _read_payload(path, start_line=200),
            env={rfg.ENV_MODE: "clamp"},
        )
        self.assertEqual(rc_c, 0)
        self.assertEqual(res_c.get("decision"), "allow")
        self.assertEqual(res_c.get("overwrite"), {"StartLine": 200, "EndLine": 449})

    def test_RFG_08_code_500_lines_start_only_400_effective_101_allowed(self) -> None:
        path = self._write_file("start_only_ok.py", _make_lines(500))
        rc, res, _ = _run_hook(_read_payload(path, start_line=400))
        self.assertEqual(rc, 0)
        self.assertEqual(res, {"decision": "allow"})

    def test_RFG_09_exempt_docs_and_configs_300_lines_allowed(self) -> None:
        files = [
            self._write_file("guide.md", _make_lines(300)),
            self._write_file("config.json", _make_lines(300)),
            self._write_file("Cargo.toml", _make_lines(300)),
            self._write_file("SKILL.md", _make_lines(300)),
        ]
        for path in files:
            rc, res, _ = _run_hook(_read_payload(path))
            self.assertEqual(rc, 0, msg=str(path))
            self.assertEqual(res, {"decision": "allow"}, msg=str(path))

    def test_RFG_10_lock_and_generated_files_blind_clamped_and_denied(self) -> None:
        files = [
            self._write_file("Cargo.lock", _make_lines(300)),
            self._write_file("package-lock.json", _make_lines(300)),
            self._write_file("bundle.min.js", _make_lines(300)),
        ]
        for path in files:
            rc, res, _ = _run_hook(_read_payload(path))
            self.assertEqual(rc, 0, msg=str(path))
            self.assertEqual(res.get("decision"), "allow", msg=str(path))
            self.assertEqual(res.get("overwrite"), {"StartLine": 1, "EndLine": 200}, msg=str(path))
            self.assertIn("lock_blind_read", str(res.get("reason") or ""), msg=str(path))

            rc_d, res_d, _ = _run_hook(_read_payload(path), env={rfg.ENV_MODE: "deny"})
            self.assertEqual(rc_d, 0, msg=str(path))
            self.assertEqual(res_d.get("decision"), "deny", msg=str(path))

    def test_RFG_11_lock_file_with_small_range_allowed(self) -> None:
        path = self._write_file("Cargo.lock", _make_lines(300))
        rc, res, _ = _run_hook(_read_payload(path, start_line=1, end_line=50))
        self.assertEqual(rc, 0)
        self.assertEqual(res, {"decision": "allow"})

    def test_RFG_12_system_generated_paths_exempted(self) -> None:
        f_py = self._write_file("brain/abc/.system_generated/steps/1/dump.py", _make_lines(500))
        f_txt = self._write_file("brain/abc/.system_generated/steps/1/output.txt", _make_lines(500))
        for path in (f_py, f_txt):
            rc, res, _ = _run_hook(_read_payload(path))
            self.assertEqual(rc, 0)
            self.assertEqual(res, {"decision": "allow"})

    def test_RFG_13_byte_offset_continuation_allowed(self) -> None:
        path = self._write_file("long_file.py", _make_lines(500))
        rc, res, _ = _run_hook(_read_payload(path, byte_offset=46080))
        self.assertEqual(rc, 0)
        self.assertEqual(res, {"decision": "allow"})

    def test_RFG_14_media_pdf_and_nul_binary_allowed(self) -> None:
        f_png = self._write_file("image.png", _make_lines(300).encode("utf-8"))
        f_pdf = self._write_file("doc.pdf", _make_lines(300).encode("utf-8"))
        f_bin = self._write_file("blob.dat", b"HEADER\x00" + _make_lines(300).encode("utf-8"))
        for path in (f_png, f_pdf, f_bin):
            rc, res, _ = _run_hook(_read_payload(path))
            self.assertEqual(rc, 0, msg=str(path))
            self.assertEqual(res, {"decision": "allow"}, msg=str(path))

    def test_RFG_15_env_mode_off_disables_guard(self) -> None:
        path = self._write_file("huge.py", _make_lines(500))
        rc, res, _ = _run_hook(
            _read_payload(path),
            env={rfg.ENV_MODE: "off"},
        )
        self.assertEqual(rc, 0)
        self.assertEqual(res, {"decision": "allow"})

    def test_RFG_16_failsafe_nonexistent_invalid_json_and_other_tool(self) -> None:
        missing = self.tmp_dir / "does_not_exist.py"
        rc1, res1, _ = _run_hook(_read_payload(missing))
        self.assertEqual(rc1, 0)
        self.assertEqual(res1, {"decision": "allow"})

        rc2, res2, _ = _run_hook(_read_payload(self.tmp_dir))
        self.assertEqual(rc2, 0)
        self.assertEqual(res2, {"decision": "allow"})

        big_code = self._write_file("other_tool.py", _make_lines(500))
        rc3, res3, _ = _run_hook(_read_payload(big_code, tool_name="write_file"))
        self.assertEqual(rc3, 0)
        self.assertEqual(res3, {"decision": "allow"})

        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with redirect_stdout(out_buf), redirect_stderr(err_buf):
            rc4 = rfg.main([], env={}, stdin_text="{invalid json")
        self.assertEqual(rc4, 0)
        self.assertEqual(json.loads(out_buf.getvalue().strip()), {"decision": "allow"})
        self.assertIn("invalid PreToolUse stdin JSON", err_buf.getvalue())

    def test_RFG_17_live_cli_schema_matches_static_file(self) -> None:
        static_schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        plugin_meta = json.loads((SCRIPT_DIR.parent / "plugin.json").read_text(encoding="utf-8"))
        out_buf = io.StringIO()
        with redirect_stdout(out_buf):
            rc = rfg.main(["--cli-schema"], env={})
        self.assertEqual(rc, 0)
        live_schema = json.loads(out_buf.getvalue().strip())
        self.assertEqual(live_schema, static_schema)
        self.assertEqual(live_schema["version"], plugin_meta["version"])

        parser = rfg.build_arg_parser()
        parser_flags = sorted(
            {
                opt
                for action in parser._actions
                for opt in action.option_strings
                if opt.startswith("--")
            }
        )
        self.assertEqual(live_schema["root_flags"], parser_flags)

    def test_RFG_18_meta_flags_and_unknown_flag_exit_codes(self) -> None:
        out_v = io.StringIO()
        with redirect_stdout(out_v):
            rc_v = rfg.main(["--version"], env={})
        self.assertEqual(rc_v, 0)
        self.assertIn("read_file_guard", out_v.getvalue())

        out_h = io.StringIO()
        with redirect_stdout(out_h):
            rc_h = rfg.main(["--help"], env={})
        self.assertEqual(rc_h, 0)
        self.assertIn("--max-blind-lines", out_h.getvalue())

        err_u = io.StringIO()
        with redirect_stderr(err_u):
            rc_u = rfg.main(["--unknown-flag"], env={})
        self.assertEqual(rc_u, 2)

        err_r = io.StringIO()
        with redirect_stderr(err_r):
            rc_r = rfg.main(["--max-blind-lines", "0"], env={})
        self.assertEqual(rc_r, 2)

    def test_RFG_19_lightweight_fast_path_skips_heavy_imports(self) -> None:
        import ast

        tree = ast.parse(SCRIPT_PATH.read_text(encoding="utf-8"))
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

        probe = (
            "import sys; "
            f"sys.path.insert(0, {str(SCRIPT_DIR)!r}); "
            "import read_file_guard as m; "
            "heavy = [k for k in ('argparse', 'pathlib', 'urllib', 'tempfile', 'run_decisions') if k in sys.modules]; "
            "print(','.join(heavy))"
        )
        proc = subprocess.run(
            [sys.executable, "-B", "-c", probe],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertEqual(proc.stdout.strip(), "")

    def test_RFG_20_secret_redaction_and_offline_cli_flags(self) -> None:
        from urllib.parse import quote as url_quote

        fake_token = "ghp_" + ("Z" * 30)
        masked = rfg.redact_secrets(f"failed with token {fake_token}", env={})
        self.assertNotIn(fake_token, masked)
        self.assertIn("[REDACTED]", masked)

        env_secret = "Sec+Ret/Val=" + ("9" * 10)
        encoded_secret = url_quote(env_secret, safe="")
        masked_url = rfg.redact_secrets(
            f"url=https://example.invalid/?k={encoded_secret}&raw={env_secret}",
            env={"GEMINI_API_KEY": env_secret},
        )
        self.assertNotIn(env_secret, masked_url)
        self.assertNotIn(encoded_secret, masked_url)
        self.assertIn("[REDACTED]", masked_url)

        path = self._write_file("offline.py", _make_lines(220))
        out_buf = io.StringIO()
        with redirect_stdout(out_buf):
            rc = rfg.main(
                ["--dry-run", "--path", str(path), "--mode", "clamp", "--max-blind-lines", "150"],
                env={rfg.ENV_MODE: "off"},
            )
        self.assertEqual(rc, 0)
        res = json.loads(out_buf.getvalue().strip())
        self.assertEqual(res.get("decision"), "allow")
        self.assertEqual(res.get("overwrite"), {"StartLine": 1, "EndLine": 150})

    def test_RFG_21_clamp_end_line_only_uses_max_range_span(self) -> None:
        path = self._write_file("end_only.py", _make_lines(500))
        rc1, res1, _ = _run_hook(
            _read_payload(path, end_line=400),
            env={rfg.ENV_MODE: "clamp"},
        )
        self.assertEqual(rc1, 0)
        self.assertEqual(res1.get("decision"), "allow")
        self.assertEqual(res1.get("overwrite"), {"StartLine": 1, "EndLine": 250})

        rc2, res2, _ = _run_hook(
            _read_payload(path, end_line=250),
            argv=["--mode", "clamp", "--max-blind-lines", "300", "--max-range-span", "100"],
        )
        self.assertEqual(rc2, 0)
        self.assertEqual(res2.get("decision"), "allow")
        self.assertEqual(res2.get("overwrite"), {"StartLine": 1, "EndLine": 100})

    def test_RFG_22_reparse_dotdot_unnormalized_path_and_lstat_oserror_fail_closed(self) -> None:
        from unittest import mock

        target = self._write_file("target.py", _make_lines(300))
        symlink_dir = self.tmp_dir / "symdir"
        symlink_dir.mkdir()
        raw_dotdot = str(symlink_dir / ".." / "target.py")

        orig_is_reparse = rfg._is_reparse_or_symlink

        def fake_is_reparse(p: str | os.PathLike[str]) -> bool:
            if os.path.normcase(os.path.abspath(os.fspath(p))) == os.path.normcase(str(symlink_dir)):
                return True
            return orig_is_reparse(p)

        with mock.patch.object(rfg, "_is_reparse_or_symlink", side_effect=fake_is_reparse):
            self.assertTrue(rfg._has_reparse_in_path_from_anchor(raw_dotdot))
            rc, res, err = _run_hook(_read_payload(raw_dotdot))
            self.assertEqual(rc, 0)
            self.assertEqual(res, {"decision": "allow"})
            self.assertIn("refused to inspect symlink/reparse", err)

        with mock.patch.object(os, "lstat", side_effect=PermissionError("denied")):
            self.assertTrue(rfg._is_reparse_or_symlink(target))


if __name__ == "__main__":
    unittest.main()
