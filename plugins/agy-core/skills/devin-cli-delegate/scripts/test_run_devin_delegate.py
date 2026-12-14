#!/usr/bin/env python3
"""test_run_devin_delegate.py - run_devin_delegate.py の単体テスト（RDD-01〜RDD-11）。"""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import run_devin_delegate as rdd  # noqa: E402


class TestRunDevinDelegate(unittest.TestCase):
    def _run_cli(
        self,
        argv: list[str],
        *,
        env: dict[str, str] | None = None,
        runner=None,
    ) -> tuple[int, str, str]:
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        kwargs: dict[str, object] = {"env": {} if env is None else env}
        if runner is not None:
            kwargs["runner"] = runner
        with redirect_stdout(out_buf), redirect_stderr(err_buf):
            rc = rdd.main(argv, **kwargs)
        return rc, out_buf.getvalue(), err_buf.getvalue()

    def test_rdd_01_default_model_permission_auto_acp_removed_shell_false(self) -> None:
        """RDD-01: 既定モデル swe-2-max、--permission-mode auto、ACP_BACKEND 除去、shell=False で起動される。"""
        captured: list[tuple[list[str], dict[str, object]]] = []

        def fake_runner(cmd, **kwargs):
            captured.append((list(cmd), dict(kwargs)))
            return subprocess.CompletedProcess(cmd, 0, stdout="ok output\n", stderr="")

        with tempfile.TemporaryDirectory() as tmp:
            prompt = Path(tmp) / "task.txt"
            prompt.write_text("調査してください。\n", encoding="utf-8")
            out_dir = Path(tmp) / "out"
            rc, out, err = self._run_cli(
                ["--prompt-file", str(prompt), "--cwd", tmp, "--output-dir", str(out_dir)],
                env={"ACP_BACKEND": "windsurf", "PATH": "dummy"},
                runner=fake_runner,
            )
            self.assertEqual(rc, 0, err)
            self.assertEqual(len(captured), 1)
            cmd, kw = captured[0]
            self.assertEqual(cmd[:6], ["devin", "--model", "swe-2-max", "--permission-mode", "auto", "-p"])
            self.assertEqual(cmd[6], "--prompt-file")
            self.assertNotIn("--cloud", cmd)
            self.assertIs(kw["shell"], False)
            self.assertNotIn("ACP_BACKEND", kw["env"])
            payload = json.loads(out)
            self.assertEqual(payload["status"], "ok")
            self.assertEqual(payload["results"][0]["exit_code"], 0)
            saved = out_dir / "task.out.txt"
            self.assertTrue(saved.is_file())
            self.assertEqual(saved.read_bytes(), b"ok output\n")

    def test_rdd_02_disallowed_models_rejected_with_exit_2(self) -> None:
        """RDD-02: 許可 3 モデル以外（swe-2-max-lightning、swe-2-flash-1、未知モデル）を終了コード 2 で拒否する。"""
        called = False

        def fake_runner(cmd, **kwargs):
            nonlocal called
            called = True
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with tempfile.TemporaryDirectory() as tmp:
            prompt = Path(tmp) / "task.txt"
            prompt.write_text("hello", encoding="utf-8")
            for bad_model in ("swe-2-max-lightning", "swe-2-flash-1", "gpt-5", "claude-opus"):
                rc, _, err = self._run_cli(
                    ["--prompt-file", str(prompt), "--model", bad_model, "--cwd", tmp],
                    runner=fake_runner,
                )
                self.assertEqual(rc, 2)
                self.assertIn("許可されていないモデル", err)
            self.assertFalse(called)

    def test_rdd_03_invalid_max_workers_rejected_with_exit_2(self) -> None:
        """RDD-03: --max-workers 3 および 0 を終了コード 2 で拒否する。"""
        with tempfile.TemporaryDirectory() as tmp:
            prompt = Path(tmp) / "task.txt"
            prompt.write_text("hello", encoding="utf-8")
            for bad_workers in ("3", "0", "-1"):
                rc, _, err = self._run_cli(
                    ["--prompt-file", str(prompt), "--max-workers", bad_workers, "--cwd", tmp],
                )
                self.assertEqual(rc, 2)
                self.assertIn("--max-workers", err)

    def test_rdd_04_secret_in_prompt_fails_closed_without_exposing_secret(self) -> None:
        """RDD-04: プロンプト内にダミー秘密値を含む場合、devin を一切起動せず終了コード 2 で遮断し秘密値を出力しない。"""
        called = False

        def fake_runner(cmd, **kwargs):
            nonlocal called
            called = True
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        dummy_pat = "ghp_" + "Z9Y8X7W6V5U4T3S2R1Q0P9O8N7M6L5K4J3I2"
        dummy_conn = "postgresql://admin:" + "SuperSecretPass99" + "@db.example.com/prod"

        with tempfile.TemporaryDirectory() as tmp:
            p1 = Path(tmp) / "p1.txt"
            p1.write_text(f"Token is {dummy_pat}\n", encoding="utf-8")
            rc1, out1, err1 = self._run_cli(
                ["--prompt-file", str(p1), "--cwd", tmp],
                runner=fake_runner,
            )
            self.assertEqual(rc1, 2)
            self.assertFalse(called)
            self.assertNotIn(dummy_pat, out1 + err1)
            self.assertIn("秘密情報を検出", err1)

            p2 = Path(tmp) / "p2.txt"
            p2.write_text(f"DSN={dummy_conn}\n", encoding="utf-8")
            rc2, out2, err2 = self._run_cli(
                ["--prompt-file", str(p2), "--cwd", tmp],
                runner=fake_runner,
            )
            self.assertEqual(rc2, 2)
            self.assertFalse(called)
            self.assertNotIn("SuperSecretPass99", out2 + err2)
            self.assertIn("接続文字列パスワード", err2)

    def test_rdd_05_prompt_exceeding_max_chars_rejected_with_exit_2(self) -> None:
        """RDD-05: プロンプト文字数が 9000 文字超過時に起動せず終了コード 2 で遮断する。"""
        called = False

        def fake_runner(cmd, **kwargs):
            nonlocal called
            called = True
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with tempfile.TemporaryDirectory() as tmp:
            prompt = Path(tmp) / "huge.txt"
            prompt.write_text("あ" * 9001, encoding="utf-8")
            rc, _, err = self._run_cli(
                ["--prompt-file", str(prompt), "--cwd", tmp],
                runner=fake_runner,
            )
            self.assertEqual(rc, 2)
            self.assertFalse(called)
            self.assertIn("9001 > 9000", err)

    def test_rdd_06_parallel_concurrency_capped_at_two(self) -> None:
        """RDD-06: 複数プロンプト（3 件以上）で同時実行数が 2 を超えないことをスレッド計測で確認する。"""
        lock = threading.Lock()
        active = 0
        peak = 0

        def fake_runner(cmd, **kwargs):
            nonlocal active, peak
            with lock:
                active += 1
                if active > peak:
                    peak = active
            time.sleep(0.05)
            with lock:
                active -= 1
            return subprocess.CompletedProcess(cmd, 0, stdout=f"done {cmd[-1]}", stderr="")

        with tempfile.TemporaryDirectory() as tmp:
            argv = ["--cwd", tmp, "--max-workers", "2"]
            prompts: list[Path] = []
            for idx in range(4):
                p = Path(tmp) / f"job_{idx}.txt"
                p.write_text(f"job {idx}", encoding="utf-8")
                prompts.append(p)
                argv.extend(["--prompt-file", str(p)])
            rc, out, err = self._run_cli(argv, runner=fake_runner)
            self.assertEqual(rc, 0, err)
            self.assertLessEqual(peak, 2)
            self.assertGreaterEqual(peak, 1)
            payload = json.loads(out)
            self.assertEqual(len(payload["results"]), 4)
            # 入力順が維持されていること
            for idx, res in enumerate(payload["results"]):
                self.assertTrue(res["prompt_file"].endswith(f"job_{idx}.txt"))

    def test_rdd_07_partial_failure_returns_all_results_and_exit_1(self) -> None:
        """RDD-07: 並列実行時の部分失敗（1 件成功、1 件非 0 終了）で全ジョブ結果を返しつつ終了コード 1 を返す。"""
        def fake_runner(cmd, **kwargs):
            pf = cmd[-1]
            if pf.endswith("fail.txt"):
                return subprocess.CompletedProcess(cmd, 3, stdout="", stderr="some error")
            return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

        with tempfile.TemporaryDirectory() as tmp:
            ok_p = Path(tmp) / "ok.txt"
            fail_p = Path(tmp) / "fail.txt"
            ok_p.write_text("ok prompt", encoding="utf-8")
            fail_p.write_text("fail prompt", encoding="utf-8")
            rc, out, _ = self._run_cli(
                ["--prompt-file", str(ok_p), "--prompt-file", str(fail_p), "--cwd", tmp],
                runner=fake_runner,
            )
            self.assertEqual(rc, 1)
            payload = json.loads(out)
            self.assertEqual(len(payload["results"]), 2)
            self.assertEqual(payload["results"][0]["exit_code"], 0)
            self.assertEqual(payload["results"][1]["exit_code"], 3)
            self.assertFalse(payload["results"][1]["timed_out"])

    def test_rdd_08_timeout_records_timed_out_true_and_returns_exit_1(self) -> None:
        """RDD-08: タイムアウト時に timed_out: true を記録し終了コード 1 を返す。"""
        def fake_runner(cmd, **kwargs):
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=kwargs["timeout"], output="partial", stderr="hung")

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "slow.txt"
            p.write_text("slow prompt", encoding="utf-8")
            rc, out, _ = self._run_cli(
                ["--prompt-file", str(p), "--cwd", tmp, "--timeout", "15"],
                runner=fake_runner,
            )
            self.assertEqual(rc, 1)
            payload = json.loads(out)
            res = payload["results"][0]
            self.assertTrue(res["timed_out"])
            self.assertEqual(res["stdout"], "partial")
            self.assertIn("hung", res["stderr_summary"])

    def test_rdd_09_dry_run_skips_subprocess_and_returns_exit_0(self) -> None:
        """RDD-09: --dry-run で外部プロセスを起動せず検証結果 JSON を終了コード 0 で返す。"""
        called = False

        def fake_runner(cmd, **kwargs):
            nonlocal called
            called = True
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "dry.txt"
            p.write_text("dry run prompt", encoding="utf-8")
            rc, out, err = self._run_cli(
                [
                    "--prompt-file",
                    str(p),
                    "--cwd",
                    tmp,
                    "--dry-run",
                    "--respect-workspace-trust-false",
                ],
                runner=fake_runner,
            )
            self.assertEqual(rc, 0, err)
            self.assertFalse(called)
            payload = json.loads(out)
            self.assertTrue(payload["dry_run"])
            cmd = payload["planned_jobs"][0]["command"]
            self.assertIn("--respect-workspace-trust", cmd)
            self.assertIn("false", cmd)
            self.assertNotIn("--cloud", cmd)

    def test_rdd_10_reparse_point_prompt_file_rejected_with_exit_2(self) -> None:
        """RDD-10: リパースポイントのプロンプトファイルを終了コード 2 で拒否する。"""
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "link.txt"
            p.write_text("hello", encoding="utf-8")
            orig = rdd._has_reparse_in_path

            def fake_reparse(path):
                if Path(path).name == "link.txt":
                    return True
                return orig(path)

            with mock.patch.object(rdd, "_has_reparse_in_path", side_effect=fake_reparse):
                rc, _, err = self._run_cli(["--prompt-file", str(p), "--cwd", tmp])
            self.assertEqual(rc, 2)
            self.assertIn("リパースポイント", err)

    def test_rdd_11_cli_schema_and_version_parity(self) -> None:
        """RDD-11: --cli-schema 出力が .cli-schema.json と完全一致する。"""
        schema_path = SCRIPT_DIR / "run_devin_delegate.cli-schema.json"
        expected = json.loads(schema_path.read_text(encoding="utf-8"))

        rc_s, out_s, _ = self._run_cli(["--cli-schema"])
        self.assertEqual(rc_s, 0)
        self.assertEqual(json.loads(out_s), expected)

        rc_v, out_v, _ = self._run_cli(["--version"])
        self.assertEqual(rc_v, 0)
        self.assertEqual(out_v.strip(), f"{rdd.CLI_NAME} {rdd.CLI_VERSION}")

    def test_rdd_edge_output_path_collision_and_second_prompt_secret_blocks_all(self) -> None:
        """重複 stem + 既存 _2 stem + 大文字小文字の衝突回避と、2 件目秘密時の全件未起動を検証する。"""
        with tempfile.TemporaryDirectory() as tmp:
            d1 = Path(tmp) / "a"
            d2 = Path(tmp) / "b"
            d3 = Path(tmp) / "c"
            d4 = Path(tmp) / "d"
            for d in (d1, d2, d3, d4):
                d.mkdir()
            p1 = d1 / "task.txt"
            p2 = d2 / "task.txt"
            p3 = d3 / "task_2.txt"
            p4 = d4 / "Task.txt"
            for p in (p1, p2, p3, p4):
                p.write_text("safe prompt\n", encoding="utf-8")
            out_dir = Path(tmp) / "out"

            rc, out, err = self._run_cli(
                [
                    "--prompt-file", str(p1),
                    "--prompt-file", str(p2),
                    "--prompt-file", str(p3),
                    "--prompt-file", str(p4),
                    "--cwd", tmp,
                    "--output-dir", str(out_dir),
                    "--dry-run",
                ]
            )
            self.assertEqual(rc, 0, err)
            payload = json.loads(out)
            names = [Path(job["output_path"]).name for job in payload["planned_jobs"]]
            self.assertEqual(len(set(n.lower() for n in names)), 4, f"collision in {names}")

            # 2 件目に秘密情報がある場合、1 件目も起動されないこと
            called = False

            def fake_runner(cmd, **kwargs):
                nonlocal called
                called = True
                return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

            p_secret = d1 / "second_secret.txt"
            p_secret.write_text(
                "KEY=ghp_" + "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8\n",
                encoding="utf-8",
            )
            rc_sec, _, err_sec = self._run_cli(
                [
                    "--prompt-file", str(p1),
                    "--prompt-file", str(p_secret),
                    "--cwd", tmp,
                ],
                runner=fake_runner,
            )
            self.assertEqual(rc_sec, 2)
            self.assertFalse(called)
            self.assertIn("秘密情報を検出", err_sec)

            # バイトサイズによる事前上限遮断（max_prompt_chars=10 に対し 41 bytes）
            p_big = d1 / "big.txt"
            p_big.write_bytes(b"a" * 41)
            rc_big, _, err_big = self._run_cli(
                ["--prompt-file", str(p_big), "--cwd", tmp, "--max-prompt-chars", "10"],
                runner=fake_runner,
            )
            self.assertEqual(rc_big, 2)
            self.assertFalse(called)
            self.assertIn("41 bytes", err_big)

    def test_rdd_edge_output_dir_mkdir_oserror_returns_exit_2(self) -> None:
        """RDD-EDGE-02: --output-dir 作成時の OSError を捕捉し stderr 要約 + 終了コード 2 を返す。"""
        with tempfile.TemporaryDirectory() as tmp:
            prompt_file = Path(tmp) / "prompt.txt"
            prompt_file.write_text("safe prompt\n", encoding="utf-8")
            called = False

            def fake_runner(cmd, **kwargs):
                nonlocal called
                called = True
                return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

            # ケース 1: 実ファイルシステム上で親パスが通常ファイルのため mkdir が OSError になる
            blocker = Path(tmp) / "existing_file"
            blocker.write_text("not a directory", encoding="utf-8")
            nested_out = blocker / "sub_out"
            rc_real, out_real, err_real = self._run_cli(
                [
                    "--prompt-file",
                    str(prompt_file),
                    "--cwd",
                    tmp,
                    "--output-dir",
                    str(nested_out),
                ],
                runner=fake_runner,
            )
            self.assertEqual(rc_real, 2)
            self.assertEqual(out_real, "")
            self.assertFalse(called)
            self.assertIn("ERROR:", err_real)
            self.assertIn("--output-dir", err_real)
            self.assertNotIn("Traceback", err_real)

            # ケース 2: 権限不足（PermissionError）を模擬した場合も終了コード 2 で未起動終了する
            perm_out = Path(tmp) / "perm_denied_dir"
            orig_mkdir = Path.mkdir

            def failing_mkdir(self_path, *args, **kwargs):
                if self_path == Path(os.path.abspath(str(perm_out))):
                    raise PermissionError("access denied for test")
                return orig_mkdir(self_path, *args, **kwargs)

            with mock.patch.object(Path, "mkdir", autospec=True, side_effect=failing_mkdir):
                rc_perm, out_perm, err_perm = self._run_cli(
                    [
                        "--prompt-file",
                        str(prompt_file),
                        "--cwd",
                        tmp,
                        "--output-dir",
                        str(perm_out),
                    ],
                    runner=fake_runner,
                )
            self.assertEqual(rc_perm, 2)
            self.assertEqual(out_perm, "")
            self.assertFalse(called)
            self.assertIn("ERROR:", err_perm)
            self.assertIn("--output-dir", err_perm)
            self.assertIn("access denied for test", err_perm)
            self.assertNotIn("Traceback", err_perm)

    def test_rdd_edge_output_dir_empty_nul_and_error_masking(self) -> None:
        """RDD-EDGE-03: --output-dir の空文字・空白・NUL バイトを拒否し、mkdir 失敗時の秘密値をマスクする。"""
        with tempfile.TemporaryDirectory() as tmp:
            prompt_file = Path(tmp) / "prompt.txt"
            prompt_file.write_text("safe prompt\n", encoding="utf-8")
            called = False

            def fake_runner(cmd, **kwargs):
                nonlocal called
                called = True
                return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

            # 空文字列・空白のみ・NUL バイトは通常実行・--dry-run ともに終了コード 2 で拒否
            invalid_cases = [
                ["--prompt-file", str(prompt_file), "--cwd", tmp, "--output-dir", ""],
                ["--prompt-file", str(prompt_file), "--cwd", tmp, "--output-dir", "   "],
                [
                    "--prompt-file",
                    str(prompt_file),
                    "--cwd",
                    tmp,
                    "--output-dir",
                    f"{tmp}/bad\x00dir",
                ],
                [
                    "--prompt-file",
                    str(prompt_file),
                    "--cwd",
                    tmp,
                    "--output-dir",
                    f"{tmp}/bad\x00dir",
                    "--dry-run",
                ],
            ]
            for argv in invalid_cases:
                rc, out, err = self._run_cli(argv, runner=fake_runner)
                self.assertEqual(rc, 2, msg=f"argv={argv}")
                self.assertEqual(out, "", msg=f"argv={argv}")
                self.assertFalse(called, msg=f"argv={argv}")
                self.assertIn("ERROR:", err, msg=f"argv={argv}")
                self.assertIn("--output-dir", err, msg=f"argv={argv}")
                self.assertNotIn("Traceback", err, msg=f"argv={argv}")

            # mkdir 失敗例外に環境変数シークレットが含まれても stderr 出力でマスクされる
            secret_val = "devin_secret_token_987654321"
            secret_out = Path(tmp) / "masked_dir"
            orig_mkdir = Path.mkdir

            def failing_mkdir_with_secret(self_path, *args, **kwargs):
                if self_path == Path(os.path.abspath(str(secret_out))):
                    raise PermissionError(f"denied with token {secret_val}")
                return orig_mkdir(self_path, *args, **kwargs)

            with mock.patch.object(
                Path, "mkdir", autospec=True, side_effect=failing_mkdir_with_secret
            ):
                rc_mask, out_mask, err_mask = self._run_cli(
                    [
                        "--prompt-file",
                        str(prompt_file),
                        "--cwd",
                        tmp,
                        "--output-dir",
                        str(secret_out),
                    ],
                    env={"DEVIN_API_KEY": secret_val},
                    runner=fake_runner,
                )
            self.assertEqual(rc_mask, 2)
            self.assertEqual(out_mask, "")
            self.assertFalse(called)
            self.assertNotIn(secret_val, err_mask)
            self.assertIn("[REDACTED]", err_mask)
            self.assertNotIn("Traceback", err_mask)

    def test_rdd_edge_url_encoded_secret_blocked_and_validation_stderr_masked_and_which_resolved(
        self,
    ) -> None:
        """RDD-EDGE-04: URL エンコード済み環境変数シークレット遮断、検証エラー出力マスク、shutil.which 解決を検証する。"""
        from urllib.parse import quote as url_quote

        called = False
        captured_cmds: list[list[str]] = []

        def fake_runner(cmd, **kwargs):
            nonlocal called
            called = True
            captured_cmds.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

        with tempfile.TemporaryDirectory() as tmp:
            env_secret = "tok/" + "abc+def=987654"
            encoded_secret = url_quote(env_secret, safe="")
            prompt_enc = Path(tmp) / "enc_prompt.txt"
            prompt_enc.write_text(
                f"https://example.com/?token={encoded_secret}\n", encoding="utf-8"
            )
            rc_enc, _, err_enc = self._run_cli(
                ["--prompt-file", str(prompt_enc), "--cwd", tmp],
                env={"DEVIN_API_KEY": env_secret},
                runner=fake_runner,
            )
            self.assertEqual(rc_enc, 2)
            self.assertFalse(called)
            self.assertNotIn(env_secret, err_enc)
            self.assertNotIn(encoded_secret, err_enc)

            # _validate_inputs の stderr 出力もマスクされる
            rc_val, _, err_val = self._run_cli(
                ["--prompt-file", f"missing_{encoded_secret}.txt", "--cwd", tmp],
                env={"DEVIN_API_KEY": env_secret},
                runner=fake_runner,
            )
            self.assertEqual(rc_val, 2)
            self.assertFalse(called)
            self.assertNotIn(env_secret, err_val)
            self.assertNotIn(encoded_secret, err_val)
            self.assertIn("[REDACTED]", err_val)

            # shutil.which がパスを返した場合は cmd[0] に反映される
            ok_prompt = Path(tmp) / "ok.txt"
            ok_prompt.write_text("safe task\n", encoding="utf-8")
            with mock.patch.object(
                rdd.shutil, "which", return_value=r"C:\mock\bin\devin.cmd"
            ):
                rc_which, _, err_which = self._run_cli(
                    ["--prompt-file", str(ok_prompt), "--cwd", tmp],
                    env={"PATH": r"C:\mock\bin"},
                    runner=fake_runner,
                )
            self.assertEqual(rc_which, 0, err_which)
            self.assertEqual(captured_cmds[0][0], r"C:\mock\bin\devin.cmd")


if __name__ == "__main__":
    unittest.main()
