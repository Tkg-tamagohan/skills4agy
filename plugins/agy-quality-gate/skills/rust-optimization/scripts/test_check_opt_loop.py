"""check_opt_loop.py の単体テスト。"""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import check_opt_loop  # noqa: E402

SCHEMA_FILE = SCRIPT_DIR / "check_opt_loop.cli-schema.json"
PLUGIN_JSON = SCRIPT_DIR.parents[2] / "plugin.json"


SAMPLE_RUST_LF = """pub fn fast(x: u32) -> u32 { x + 1 }

#[cfg(test)]
mod opt_oracle {
    // opt-oracle:begin v1_ref
    fn v1_ref(x: u32) -> u32 {
        x.wrapping_add(1)
    }
    // opt-oracle:end v1_ref
}
"""

SAMPLE_ASM_X86 = """\t.text
hot_fn:
\ttest rdi, rdi
\tje .LBB0_2
\tcmp rdi, 10
\tja .LBB0_3
\tjmp .LBB0_4
.LBB0_2:
\tret
"""

SAMPLE_ASM_AARCH64 = """\t.text
hot_fn:
\tcbz x0, .LBB0_2
\tcmp x0, #10
\tb.hi .LBB0_3
\tb .LBB0_4
.LBB0_2:
\tret
"""

SAMPLE_MCA_BASELINE = """Iterations:        100
Instructions:      1200
Total Cycles:      400
Block RThroughput: 3.5
"""

SAMPLE_MCA_IMPROVED = """Iterations:        100
Instructions:      900
Total Cycles:      250
Block RThroughput: 2.0
"""

SAMPLE_MCA_REGRESSED = """Iterations:        100
Instructions:      1500
Total Cycles:      500
Block RThroughput: 4.0
"""


def _run_main(argv: list[str]) -> tuple[int, str, str]:
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    with mock.patch.object(sys, "stdout", stdout_buf), mock.patch.object(
        sys, "stderr", stderr_buf
    ):
        code = check_opt_loop.main(argv)
    return code, stdout_buf.getvalue(), stderr_buf.getvalue()


class CheckOptLoopCliMetaTest(unittest.TestCase):
    """(a) --cli-schema ライブ出力一致と --version 一致を検証する。"""

    def test_cli_schema_matches_static_file(self) -> None:
        code, stdout, stderr = _run_main(["--cli-schema"])
        self.assertEqual(code, 0, stderr)
        live_schema = json.loads(stdout)
        static_schema = json.loads(SCHEMA_FILE.read_text(encoding="utf-8"))
        self.assertEqual(live_schema, static_schema)

    def test_version_matches_plugin_json(self) -> None:
        code, stdout, stderr = _run_main(["--version"])
        self.assertEqual(code, 0, stderr)
        plugin_version = json.loads(PLUGIN_JSON.read_text(encoding="utf-8"))["version"]
        self.assertEqual(stdout.strip(), f"check_opt_loop {plugin_version}")
        static_schema = json.loads(SCHEMA_FILE.read_text(encoding="utf-8"))
        self.assertEqual(static_schema["version"], plugin_version)


class PinOracleTest(unittest.TestCase):
    """(b) pin-oracle の正常、改行正規化、改ざん検知、マーカー異常を検証する。"""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(os.path.realpath(self.tmp.name))

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_pin_and_verify_with_line_ending_normalization(self) -> None:
        src = self.root / "lib.rs"
        state = self.root / "state.json"
        src.write_bytes(SAMPLE_RUST_LF.encode("utf-8"))

        code, out, err = _run_main(
            [
                "pin-oracle",
                "--mode",
                "pin",
                "--file",
                str(src),
                "--symbol",
                "v1_ref",
                "--state-file",
                str(state),
            ]
        )
        self.assertEqual(code, 0, err)
        pinned = json.loads(out)
        self.assertEqual(pinned["status"], "pinned")
        self.assertTrue(state.is_file())

        # CRLF + 行末空白を追加しても正規化後 SHA-256 が一致すること
        crlf_variant = "\r\n".join(line + "   " for line in SAMPLE_RUST_LF.splitlines()) + "\r\n"
        src.write_bytes(crlf_variant.encode("utf-8"))

        code, out, err = _run_main(
            [
                "pin-oracle",
                "--mode",
                "verify",
                "--file",
                str(src),
                "--symbol",
                "v1_ref",
                "--state-file",
                str(state),
            ]
        )
        self.assertEqual(code, 0, err)
        verified = json.loads(out)
        self.assertEqual(verified["status"], "verified")
        self.assertEqual(verified["sha256"], pinned["sha256"])

    def test_verify_detects_tampering(self) -> None:
        src = self.root / "lib.rs"
        state = self.root / "state.json"
        src.write_text(SAMPLE_RUST_LF, encoding="utf-8")

        code, _, _ = _run_main(
            [
                "pin-oracle",
                "--mode",
                "pin",
                "--file",
                str(src),
                "--symbol",
                "v1_ref",
                "--state-file",
                str(state),
            ]
        )
        self.assertEqual(code, 0)

        src.write_text(
            SAMPLE_RUST_LF.replace("x.wrapping_add(1)", "x.wrapping_add(2)"),
            encoding="utf-8",
        )
        code, out, _ = _run_main(
            [
                "pin-oracle",
                "--mode",
                "verify",
                "--file",
                str(src),
                "--symbol",
                "v1_ref",
                "--state-file",
                str(state),
            ]
        )
        self.assertEqual(code, 2)
        result = json.loads(out)
        self.assertEqual(result["status"], "oracle_tampered")

    def test_default_state_file_isolated_across_same_dir_files(self) -> None:
        file_a = self.root / "a.rs"
        file_b = self.root / "b.rs"
        file_a.write_text(SAMPLE_RUST_LF, encoding="utf-8")
        file_b.write_text(
            SAMPLE_RUST_LF.replace("x.wrapping_add(1)", "x.wrapping_add(9)"),
            encoding="utf-8",
        )

        code_a, out_a, err_a = _run_main(
            ["pin-oracle", "--mode", "pin", "--file", str(file_a), "--symbol", "v1_ref"]
        )
        code_b, out_b, err_b = _run_main(
            ["pin-oracle", "--mode", "pin", "--file", str(file_b), "--symbol", "v1_ref"]
        )
        self.assertEqual(code_a, 0, err_a)
        self.assertEqual(code_b, 0, err_b)
        state_a = Path(json.loads(out_a)["state_file"])
        state_b = Path(json.loads(out_b)["state_file"])
        self.assertNotEqual(state_a, state_b)
        try:
            # 双方とも衝突せず verify できること
            code_va, _, err_va = _run_main(
                ["pin-oracle", "--mode", "verify", "--file", str(file_a), "--symbol", "v1_ref"]
            )
            code_vb, _, err_vb = _run_main(
                ["pin-oracle", "--mode", "verify", "--file", str(file_b), "--symbol", "v1_ref"]
            )
            self.assertEqual(code_va, 0, err_va)
            self.assertEqual(code_vb, 0, err_vb)

            # 別ファイルの state_file を誤指定した場合は終了コード 2 で拒否すること
            code_cross, _, err_cross = _run_main(
                [
                    "pin-oracle",
                    "--mode",
                    "verify",
                    "--file",
                    str(file_b),
                    "--symbol",
                    "v1_ref",
                    "--state-file",
                    str(state_a),
                ]
            )
            self.assertEqual(code_cross, 2)
            self.assertIn("oracle_state_mismatch", err_cross)
        finally:
            state_a.unlink(missing_ok=True)
            state_b.unlink(missing_ok=True)

    def test_marker_errors_return_exit_2(self) -> None:
        cases = {
            "missing": "fn v1_ref() {}\n",
            "unclosed": "// opt-oracle:begin v1_ref\nfn v1_ref() {}\n",
            "duplicate": (
                "// opt-oracle:begin v1_ref\nfn a() {}\n// opt-oracle:end v1_ref\n"
                "// opt-oracle:begin v1_ref\nfn b() {}\n// opt-oracle:end v1_ref\n"
            ),
        }
        for name, content in cases.items():
            with self.subTest(case=name):
                src = self.root / f"{name}.rs"
                src.write_text(content, encoding="utf-8")
                code, _, err = _run_main(
                    [
                        "pin-oracle",
                        "--mode",
                        "pin",
                        "--file",
                        str(src),
                        "--symbol",
                        "v1_ref",
                        "--state-file",
                        str(self.root / f"{name}.json"),
                    ]
                )
                self.assertEqual(code, 2)
                self.assertIn("marker_", err)


class Gate1AsmTest(unittest.TestCase):
    """(c) gate1-asm のメトリクス抽出、改善/棄却、環境不一致、未導入スキップを検証する。"""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(os.path.realpath(self.tmp.name))
        self.manifest = self.root / "Cargo.toml"
        self.manifest.write_text('[package]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8")
        self.state = self.root / "state.json"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_branch_counting_x86_and_aarch64(self) -> None:
        self.assertEqual(check_opt_loop.count_branch_instructions(SAMPLE_ASM_X86), 3)
        self.assertEqual(check_opt_loop.count_branch_instructions(SAMPLE_ASM_AARCH64), 3)
        commented_labels = "b.cold: # %bb.1\njmp_label: ; comment\nb.eq .L1\n"
        self.assertEqual(check_opt_loop.count_branch_instructions(commented_labels), 1)

    def test_compare_rejects_target_mismatch_and_ignores_bool_in_delta(self) -> None:
        def make_proc(stdout: str) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(args=[], returncode=0, stdout=stdout, stderr="")

        with mock.patch.object(check_opt_loop, "_check_gate1_tools", return_value=[]):
            with mock.patch.object(
                check_opt_loop, "_get_rustc_version", return_value="rustc 1.85.0"
            ), mock.patch.object(
                check_opt_loop,
                "_run_subprocess",
                side_effect=[make_proc(SAMPLE_ASM_X86), make_proc(SAMPLE_MCA_BASELINE)],
            ):
                code, _, err = _run_main(
                    [
                        "gate1-asm",
                        "--mode",
                        "baseline",
                        "--manifest-path",
                        str(self.manifest),
                        "--symbol",
                        "hot_fn",
                        "--lib",
                        "--state-file",
                        str(self.state),
                    ]
                )
            self.assertEqual(code, 0, err)

            # --lib を外すと env_mismatch (2) になること
            with mock.patch.object(
                check_opt_loop, "_get_rustc_version", return_value="rustc 1.85.0"
            ), mock.patch.object(
                check_opt_loop,
                "_run_subprocess",
                side_effect=[make_proc(SAMPLE_ASM_X86), make_proc(SAMPLE_MCA_IMPROVED)],
            ):
                code, out, err = _run_main(
                    [
                        "gate1-asm",
                        "--mode",
                        "compare",
                        "--manifest-path",
                        str(self.manifest),
                        "--symbol",
                        "hot_fn",
                        "--state-file",
                        str(self.state),
                    ]
                )
            self.assertEqual(code, 2, err)
            self.assertEqual(json.loads(out)["status"], "env_mismatch")

            # 非主指標に bool が混入しても delta で int 減算されないこと
            saved = json.loads(self.state.read_text(encoding="utf-8"))
            saved["gate1_baseline"]["metrics"]["branches"] = True
            self.state.write_text(json.dumps(saved), encoding="utf-8")

            with mock.patch.object(
                check_opt_loop, "_get_rustc_version", return_value="rustc 1.85.0"
            ), mock.patch.object(
                check_opt_loop,
                "_run_subprocess",
                side_effect=[make_proc(SAMPLE_ASM_X86), make_proc(SAMPLE_MCA_IMPROVED)],
            ):
                code, out, err = _run_main(
                    [
                        "gate1-asm",
                        "--mode",
                        "compare",
                        "--manifest-path",
                        str(self.manifest),
                        "--symbol",
                        "hot_fn",
                        "--lib",
                        "--state-file",
                        str(self.state),
                    ]
                )
            self.assertEqual(code, 0, err)
            data = json.loads(out)
            self.assertNotIn("branches", data["delta"])
            self.assertIn("rthroughput", data["delta"])

    def test_missing_tools_skips_with_exit_0(self) -> None:
        with mock.patch.object(
            check_opt_loop, "_check_gate1_tools", return_value=["cargo-show-asm", "llvm-mca"]
        ):
            code, out, err = _run_main(
                [
                    "gate1-asm",
                    "--mode",
                    "baseline",
                    "--manifest-path",
                    str(self.manifest),
                    "--symbol",
                    "hot_fn",
                    "--state-file",
                    str(self.state),
                ]
            )
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(data["status"], "skipped_missing_tools")
        self.assertIn("cargo bench", data["fallback_guidance"])

    def test_baseline_and_compare_improved_rejected_and_env_mismatch(self) -> None:
        def make_proc(stdout: str) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(args=[], returncode=0, stdout=stdout, stderr="")

        with mock.patch.object(check_opt_loop, "_check_gate1_tools", return_value=[]):
            # 1. baseline 記録
            with mock.patch.object(
                check_opt_loop, "_get_rustc_version", return_value="rustc 1.85.0"
            ), mock.patch.object(
                check_opt_loop,
                "_run_subprocess",
                side_effect=[make_proc(SAMPLE_ASM_X86), make_proc(SAMPLE_MCA_BASELINE)],
            ):
                code, out, err = _run_main(
                    [
                        "gate1-asm",
                        "--mode",
                        "baseline",
                        "--manifest-path",
                        str(self.manifest),
                        "--symbol",
                        "hot_fn",
                        "--mcpu",
                        "x86-64-v3",
                        "--state-file",
                        str(self.state),
                    ]
                )
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out)["status"], "baseline_recorded")

            # 2. compare 改善 (0)
            with mock.patch.object(
                check_opt_loop, "_get_rustc_version", return_value="rustc 1.85.0"
            ), mock.patch.object(
                check_opt_loop,
                "_run_subprocess",
                side_effect=[make_proc(SAMPLE_ASM_X86), make_proc(SAMPLE_MCA_IMPROVED)],
            ):
                code, out, err = _run_main(
                    [
                        "gate1-asm",
                        "--mode",
                        "compare",
                        "--manifest-path",
                        str(self.manifest),
                        "--symbol",
                        "hot_fn",
                        "--mcpu",
                        "x86-64-v3",
                        "--state-file",
                        str(self.state),
                    ]
                )
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out)["verdict"], "improved")

            # 3. compare 悪化/不変 棄却 (1)
            with mock.patch.object(
                check_opt_loop, "_get_rustc_version", return_value="rustc 1.85.0"
            ), mock.patch.object(
                check_opt_loop,
                "_run_subprocess",
                side_effect=[make_proc(SAMPLE_ASM_X86), make_proc(SAMPLE_MCA_REGRESSED)],
            ):
                code, out, err = _run_main(
                    [
                        "gate1-asm",
                        "--mode",
                        "compare",
                        "--manifest-path",
                        str(self.manifest),
                        "--symbol",
                        "hot_fn",
                        "--mcpu",
                        "x86-64-v3",
                        "--state-file",
                        str(self.state),
                    ]
                )
            self.assertEqual(code, 1, err)
            self.assertEqual(json.loads(out)["verdict"], "rejected")

            # 4. 環境不一致 (--mcpu 変化) -> exit 2
            with mock.patch.object(
                check_opt_loop, "_get_rustc_version", return_value="rustc 1.85.0"
            ), mock.patch.object(
                check_opt_loop,
                "_run_subprocess",
                side_effect=[make_proc(SAMPLE_ASM_X86), make_proc(SAMPLE_MCA_IMPROVED)],
            ):
                code, out, err = _run_main(
                    [
                        "gate1-asm",
                        "--mode",
                        "compare",
                        "--manifest-path",
                        str(self.manifest),
                        "--symbol",
                        "hot_fn",
                        "--mcpu",
                        "znver4",
                        "--state-file",
                        str(self.state),
                    ]
                )
            self.assertEqual(code, 2, err)
            self.assertEqual(json.loads(out)["status"], "env_mismatch")


class Gate2EquivTest(unittest.TestCase):
    """(d) gate2-equiv の複数ターゲット合算、空振り、タイムアウト、改ざん事前遮断を検証する。"""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(os.path.realpath(self.tmp.name))
        self.manifest = self.root / "Cargo.toml"
        self.manifest.write_text('[package]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8")
        self.oracle = self.root / "lib.rs"
        self.oracle.write_text(SAMPLE_RUST_LF, encoding="utf-8")
        self.expected_sha = check_opt_loop.extract_oracle_sha256(self.oracle, "v1_ref")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_multi_target_zero_and_nonzero_passed_succeeds(self) -> None:
        cargo_out = (
            "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
            "test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
            "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
        )
        with mock.patch.object(
            check_opt_loop,
            "_run_cargo_test_with_timeout",
            return_value=(0, cargo_out, False),
        ):
            code, out, err = _run_main(
                [
                    "gate2-equiv",
                    "--manifest-path",
                    str(self.manifest),
                    "--test-filter",
                    "opt_oracle",
                    "--oracle-file",
                    str(self.oracle),
                    "--oracle-symbol",
                    "v1_ref",
                    "--expected-sha256",
                    self.expected_sha,
                ]
            )
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(data["status"], "passed")
        self.assertEqual(data["total_passed"], 3)

    def test_vacuous_pass_returns_exit_1(self) -> None:
        cargo_out = (
            "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
            "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
        )
        with mock.patch.object(
            check_opt_loop,
            "_run_cargo_test_with_timeout",
            return_value=(0, cargo_out, False),
        ):
            code, out, err = _run_main(
                [
                    "gate2-equiv",
                    "--manifest-path",
                    str(self.manifest),
                    "--test-filter",
                    "opt_oracle",
                    "--oracle-file",
                    str(self.oracle),
                    "--oracle-symbol",
                    "v1_ref",
                    "--expected-sha256",
                    self.expected_sha,
                ]
            )
        self.assertEqual(code, 1, err)
        self.assertEqual(json.loads(out)["status"], "vacuous_pass")

    def test_timeout_returns_exit_1(self) -> None:
        with mock.patch.object(
            check_opt_loop,
            "_run_cargo_test_with_timeout",
            return_value=(-1, "", True),
        ):
            code, out, err = _run_main(
                [
                    "gate2-equiv",
                    "--manifest-path",
                    str(self.manifest),
                    "--test-filter",
                    "opt_oracle",
                    "--oracle-file",
                    str(self.oracle),
                    "--oracle-symbol",
                    "v1_ref",
                    "--expected-sha256",
                    self.expected_sha,
                    "--timeout-sec",
                    "5",
                ]
            )
        self.assertEqual(code, 1, err)
        self.assertEqual(json.loads(out)["status"], "timeout")

    def test_terminate_process_tree_falls_back_to_kill_on_taskkill_timeout(self) -> None:
        fake_proc = mock.MagicMock()
        fake_proc.pid = 4242
        with mock.patch.object(check_opt_loop.os, "name", "nt"), mock.patch.object(
            check_opt_loop.subprocess,
            "run",
            side_effect=subprocess.TimeoutExpired(cmd=["taskkill"], timeout=15),
        ):
            check_opt_loop._terminate_process_tree(fake_proc)
        fake_proc.kill.assert_called_once()

    def test_state_file_for_other_oracle_file_rejected_before_cargo_test(self) -> None:
        other = self.root / "other.rs"
        other.write_text(SAMPLE_RUST_LF, encoding="utf-8")
        state = self.root / "other_state.json"
        code, _, err = _run_main(
            [
                "pin-oracle",
                "--mode",
                "pin",
                "--file",
                str(other),
                "--symbol",
                "v1_ref",
                "--state-file",
                str(state),
            ]
        )
        self.assertEqual(code, 0, err)
        with mock.patch.object(
            check_opt_loop, "_run_cargo_test_with_timeout"
        ) as mock_run:
            code, _, err = _run_main(
                [
                    "gate2-equiv",
                    "--manifest-path",
                    str(self.manifest),
                    "--test-filter",
                    "opt_oracle",
                    "--oracle-file",
                    str(self.oracle),
                    "--oracle-symbol",
                    "v1_ref",
                    "--state-file",
                    str(state),
                ]
            )
        self.assertEqual(code, 2)
        self.assertIn("oracle_state_mismatch", err)
        mock_run.assert_not_called()

    def test_oracle_tampered_blocks_before_cargo_test(self) -> None:
        wrong_sha = "0" * 64
        with mock.patch.object(
            check_opt_loop, "_run_cargo_test_with_timeout"
        ) as mock_run:
            code, out, err = _run_main(
                [
                    "gate2-equiv",
                    "--manifest-path",
                    str(self.manifest),
                    "--test-filter",
                    "opt_oracle",
                    "--oracle-file",
                    str(self.oracle),
                    "--oracle-symbol",
                    "v1_ref",
                    "--expected-sha256",
                    wrong_sha,
                ]
            )
        self.assertEqual(code, 2, err)
        self.assertEqual(json.loads(out)["status"], "oracle_tampered")
        mock_run.assert_not_called()


class SecurityNegativeTest(unittest.TestCase):
    """(e) セキュリティ負例（不正引数、シンボリックリンク、PLUGIN_ROOT 拒否、環境変数非漏洩）。"""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(os.path.realpath(self.tmp.name))
        self.src = self.root / "lib.rs"
        self.src.write_text(SAMPLE_RUST_LF, encoding="utf-8")
        self.manifest = self.root / "Cargo.toml"
        self.manifest.write_text('[package]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_invalid_symbol_rejected(self) -> None:
        code, _, err = _run_main(
            [
                "pin-oracle",
                "--mode",
                "pin",
                "--file",
                str(self.src),
                "--symbol",
                "bad;rm -rf",
            ]
        )
        self.assertEqual(code, 2)
        self.assertIn("invalid_argument", err)

    def test_mcpu_leading_hyphen_rejected(self) -> None:
        code, _, err = _run_main(
            [
                "gate1-asm",
                "--mode",
                "baseline",
                "--manifest-path",
                str(self.manifest),
                "--symbol",
                "hot_fn",
                "--mcpu=-native",
            ]
        )
        self.assertEqual(code, 2)
        self.assertIn("invalid_argument", err)

    def test_reparse_point_or_symlink_rejected(self) -> None:
        # Windows 非管理者環境でも決定論的に検証できるよう _is_reparse_or_symlink をモックする
        with mock.patch.object(
            check_opt_loop, "_is_reparse_or_symlink", return_value=True
        ):
            code, _, err = _run_main(
                [
                    "pin-oracle",
                    "--mode",
                    "pin",
                    "--file",
                    str(self.src),
                    "--symbol",
                    "v1_ref",
                    "--state-file",
                    str(self.root / "state.json"),
                ]
            )
        self.assertEqual(code, 3)
        self.assertIn("safety_block", err)

    def test_plugin_root_write_rejected(self) -> None:
        forbidden_state = check_opt_loop.PLUGIN_ROOT / "forbidden_state.json"
        code, _, err = _run_main(
            [
                "pin-oracle",
                "--mode",
                "pin",
                "--file",
                str(self.src),
                "--symbol",
                "v1_ref",
                "--state-file",
                str(forbidden_state),
            ]
        )
        self.assertEqual(code, 3)
        self.assertIn("safety_block", err)
        self.assertFalse(forbidden_state.exists())

    def test_plugin_root_write_rejected_for_83_short_path(self) -> None:
        short_alias = str(Path("C:/Users/TEST~1/AGY-QU~1/state.json"))
        resolved_under_plugin = str(check_opt_loop.PLUGIN_ROOT / "state.json")
        orig_realpath = os.path.realpath

        def fake_realpath(path: str) -> str:
            if "AGY-QU~1" in str(path):
                return resolved_under_plugin
            return orig_realpath(path)

        with mock.patch.object(check_opt_loop.os.path, "realpath", side_effect=fake_realpath):
            code, _, err = _run_main(
                [
                    "pin-oracle",
                    "--mode",
                    "pin",
                    "--file",
                    str(self.src),
                    "--symbol",
                    "v1_ref",
                    "--state-file",
                    short_alias,
                ]
            )
        self.assertEqual(code, 3)
        self.assertIn("safety_block", err)

    def test_emit_error_masks_secret_tokens(self) -> None:
        secret_tok = "ghp_SUPERSECRETVALUE1234567890"
        bearer_tok = "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig"
        err_obj = check_opt_loop.CliError(
            2, "invalid_argument", f"failed with {secret_tok} and {bearer_tok}"
        )
        stderr_buf = io.StringIO()
        with mock.patch.object(sys, "stderr", stderr_buf):
            code = check_opt_loop._emit_error(err_obj, "json")
        self.assertEqual(code, 2)
        emitted = stderr_buf.getvalue()
        self.assertNotIn(secret_tok, emitted)
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", emitted)
        self.assertIn("[REDACTED]", emitted)

    def test_env_secret_not_leaked_in_output(self) -> None:
        secret_val = "ghp_SUPERSECRETVALUE1234567890"
        with mock.patch.dict(os.environ, {"TEST_SECRET_TOKEN": secret_val}):
            code, out, err = _run_main(
                [
                    "pin-oracle",
                    "--mode",
                    "pin",
                    "--file",
                    str(self.src),
                    "--symbol",
                    "v1_ref",
                    "--state-file",
                    str(self.root / "state.json"),
                ]
            )
        self.assertEqual(code, 0)
        self.assertNotIn(secret_val, out)
        self.assertNotIn(secret_val, err)


if __name__ == "__main__":
    unittest.main()
