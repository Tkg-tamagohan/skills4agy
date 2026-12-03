#!/usr/bin/env python3
"""preflight_systems_audit.py の単体テストおよびライブ CLI スキーマ突合テスト。"""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import preflight_systems_audit as psa  # noqa: E402

REPO_ROOT = SCRIPT_DIR.parents[4]
AUDIT_RUNTIME_DIR = REPO_ROOT / "shared" / "audit_runtime"
if str(AUDIT_RUNTIME_DIR) not in sys.path:
    sys.path.insert(0, str(AUDIT_RUNTIME_DIR))

import argparse_flag_audit  # noqa: E402


def _run_git(cwd: Path, *args: str) -> None:
    proc = subprocess.run(
        ["git", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr or proc.stdout}")


class TestPreflightSystemsAudit(unittest.TestCase):
    """systems-pre-pr-audit 静的プリフライト CLI の仕様ベーステスト。"""

    def _invoke_main(self, argv: list[str]) -> tuple[int, str, str]:
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            code = psa.main(argv)
        return code, out_buf.getvalue(), err_buf.getvalue()

    def test_psa_01_cli_schema_matches_static_file_and_audit_loader(self) -> None:
        """PSA-01: ライブ --cli-schema が静的 .cli-schema.json と完全一致し、監査ローダで読めること。"""
        schema_path = SCRIPT_DIR / "preflight_systems_audit.cli-schema.json"
        self.assertTrue(schema_path.is_file(), f"missing schema file: {schema_path}")

        static_text = schema_path.read_text(encoding="utf-8")
        static_data = json.loads(static_text)

        code, stdout, stderr = self._invoke_main(["--cli-schema"])
        self.assertEqual(code, 0, stderr)
        self.assertEqual(stderr, "")
        live_data = json.loads(stdout)
        self.assertEqual(live_data, static_data)
        self.assertEqual(stdout.strip(), static_text.strip())

        plugin_meta = json.loads(
            (SCRIPT_DIR.parents[2] / "plugin.json").read_text(encoding="utf-8")
        )
        self.assertEqual(live_data["version"], plugin_meta["version"])

        loaded = argparse_flag_audit.load_cli_schema_flag_spec(
            SCRIPT_DIR / "preflight_systems_audit.py"
        )
        self.assertIsNotNone(loaded)
        assert loaded is not None
        root_flags, subcommands = loaded
        self.assertEqual(root_flags, set(static_data["root_flags"]))
        self.assertEqual(subcommands, {})

    def test_psa_02_meta_flags_and_unknown_flag_errors(self) -> None:
        """PSA-02: --version / --help は 0、未知フラグと短縮フラグは 2 を返すこと。"""
        code, stdout, stderr = self._invoke_main(["--version"])
        self.assertEqual(code, 0)
        self.assertIn(psa.CLI_NAME, stdout)
        self.assertIn(psa.CLI_VERSION, stdout)
        self.assertEqual(stderr, "")

        code_help, out_help, _ = self._invoke_main(["--help"])
        self.assertEqual(code_help, 0)
        self.assertIn("--repo", out_help)
        self.assertIn("--base", out_help)
        self.assertIn("--cli-schema", out_help)

        code_unk, out_unk, err_unk = self._invoke_main(["--unknown-flag"])
        self.assertEqual(code_unk, 2)
        self.assertEqual(out_unk, "")
        self.assertIn("ERROR [UNKNOWN_ARGUMENT]:", err_unk)

        code_abbr, _, err_abbr = self._invoke_main(["--for", "json", "--format", "json"])
        self.assertEqual(code_abbr, 2)
        err_obj = json.loads(err_abbr)
        self.assertEqual(err_obj["status"], "error")
        self.assertEqual(err_obj["exit_code"], 2)
        self.assertEqual(err_obj["code"], "UNKNOWN_ARGUMENT")

    def test_psa_03_timeout_unset_detection_and_false_positive_suppression(self) -> None:
        """PSA-03: タイムアウト未設定候補を検出し、設定済み・コメント・文字列内は除外すること。"""
        py_src = "\n".join(
            [
                "import subprocess, urllib.request",
                "# subprocess.run(['ls'])  # コメントは除外",
                'DOC = "urllib.request.urlopen(url) は文字列内なので除外"',
                "subprocess.run(['echo', 'ok'], timeout=10)",
                "subprocess.run(",
                "    ['echo', 'multiline-ok'],",
                "    capture_output=True,",
                "    timeout=15,",
                ")",
                "subprocess.run(['echo', 'missing-timeout'])",
                "urllib.request.urlopen('https://example.com', timeout=5)",
                "urllib.request.urlopen('https://example.com', None, 5)",
                "urllib.request.urlopen('https://example.com')",
            ]
        )
        py_hits = [c for c in psa.scan_source_text("app.py", "python", py_src) if c.category == "timeout_unset"]
        self.assertEqual([(c.line, c.rule) for c in py_hits], [
            (10, "python_subprocess_no_timeout"),
            (13, "python_urlopen_no_timeout"),
        ])

        rs_src = "\n".join(
            [
                "// reqwest::Client::new() in comment",
                'const HINT: &str = "reqwest::Client::new()";',
                "let ok = reqwest::Client::builder().timeout(dur).build()?;",
                "let ng = reqwest::Client::new();",
            ]
        )
        rs_hits = [c for c in psa.scan_source_text("net.rs", "rust", rs_src) if c.category == "timeout_unset"]
        self.assertEqual([(c.line, c.rule) for c in rs_hits], [
            (4, "rust_reqwest_client_new"),
        ])

        js_src = "\n".join(
            [
                "// fetch('https://example.com')",
                "client.fetch('https://example.com');",
                "await fetch(url, { signal: AbortSignal.timeout(5000) });",
                "await fetch(url, {",
                "  method: 'GET',",
                "});",
            ]
        )
        js_hits = [c for c in psa.scan_source_text("api.ts", "js", js_src) if c.category == "timeout_unset"]
        self.assertEqual([(c.line, c.rule) for c in js_hits], [
            (4, "js_fetch_no_timeout"),
        ])

    def test_psa_04_unbounded_buffer_queue_detection(self) -> None:
        """PSA-04: 無制限バッファ・キュー候補を検出し、上限指定済みは除外すること。"""
        py_src = "\n".join(
            [
                "import collections, queue",
                "from collections import deque",
                "q_ok = queue.Queue(maxsize=100)",
                "q_pos_ok = queue.Queue(64)",
                "q_ng1 = queue.Queue()",
                "q_ng2 = queue.Queue(maxsize=0)",
                "d_ok = collections.deque(maxlen=50)",
                "d_pos_ok = deque([], 50)",
                "d_ng = collections.deque()",
            ]
        )
        py_hits = [
            c for c in psa.scan_source_text("buf.py", "python", py_src) if c.category == "unbounded_buffer_queue"
        ]
        self.assertEqual([(c.line, c.rule) for c in py_hits], [
            (5, "python_unbounded_queue"),
            (6, "python_unbounded_queue"),
            (9, "python_unbounded_deque"),
        ])

        rs_src = "\n".join(
            [
                "let (tx_ok, rx_ok) = tokio::sync::mpsc::channel(128);",
                "let (tx_ng, rx_ng) = mpsc::unbounded_channel();",
                "let mut items = Vec::new();",
                "items.push(1);",
                "loop {",
                "    items.push(next_event());",
                "}",
            ]
        )
        rs_hits = [
            c for c in psa.scan_source_text("worker.rs", "rust", rs_src) if c.category == "unbounded_buffer_queue"
        ]
        self.assertEqual([(c.line, c.rule) for c in rs_hits], [
            (2, "rust_unbounded_channel"),
            (6, "rust_vec_push_in_infinite_loop"),
        ])

    def test_psa_05_shutdown_order_signal_detection(self) -> None:
        """PSA-05: 停止順序とシグナル候補を検出し、ハンドル保持かつ停止シグナルありは除外すること。"""
        rs_safe = "\n".join(
            [
                "let token = CancellationToken::new();",
                "let handle = tokio::spawn(async move { run(token).await; });",
            ]
        )
        rs_safe_hits = [
            c for c in psa.scan_source_text("safe.rs", "rust", rs_safe) if c.category == "shutdown_order_signal"
        ]
        self.assertEqual(rs_safe_hits, [])

        rs_unsafe = "\n".join(
            [
                "tokio::spawn(async { background().await; });",
                "let _ = tokio::spawn(async { fire_and_forget().await; });",
            ]
        )
        rs_unsafe_hits = [
            c for c in psa.scan_source_text("unsafe.rs", "rust", rs_unsafe) if c.category == "shutdown_order_signal"
        ]
        self.assertEqual([(c.line, c.rule) for c in rs_unsafe_hits], [
            (1, "rust_tokio_spawn_detached"),
            (2, "rust_tokio_spawn_detached"),
            (1, "rust_missing_cancellation_token"),
        ])

        py_src = "\n".join(
            [
                "import threading",
                "t_ok = threading.Thread(target=work)",
                "t_ok.start()",
                "t_ng = threading.Thread(target=work, daemon=True)",
                "threading.Thread(target=work).start()",
                "t_ok.daemon = True",
            ]
        )
        py_hits = [
            c for c in psa.scan_source_text("svc.py", "python", py_src) if c.category == "shutdown_order_signal"
        ]
        self.assertEqual([(c.line, c.rule) for c in py_hits], [
            (4, "python_daemon_thread"),
            (5, "python_untracked_thread"),
            (6, "python_daemon_attr"),
        ])

    def test_psa_06_max_50_per_category_and_prod_priority(self) -> None:
        """PSA-06: カテゴリ別最大 50 件で切り詰められ、本番ファイルがテストファイルより優先されること。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # テスト側に 55 件、本番側に 5 件の timeout_unset を配置
            (root / "test_many.py").write_text(
                "\n".join(["import subprocess"] + ["subprocess.run(['echo'])"] * 55) + "\n",
                encoding="utf-8",
            )
            (root / "src_app.py").write_text(
                "\n".join(["import subprocess"] + ["subprocess.run(['echo'])"] * 5) + "\n",
                encoding="utf-8",
            )

            report = psa.run_preflight(root, None)
            cat_stats = report["summary"]["by_category"]["timeout_unset"]
            self.assertEqual(cat_stats["total"], 60)
            self.assertEqual(cat_stats["shown"], 50)
            self.assertEqual(cat_stats["truncated"], 10)

            shown = report["categories"]["timeout_unset"]
            self.assertEqual(len(shown), 50)
            self.assertEqual([item["path"] for item in shown[:5]], ["src_app.py"] * 5)

            md = psa.render_markdown(report)
            self.assertIn("ほか 10 件を省略しました", md)

    def test_psa_07_git_diff_base_scope(self) -> None:
        """PSA-07: --base 指定時は git diff --name-only <base>...HEAD の変更ファイルのみ対象になること。"""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _run_git(repo, "init")
            _run_git(repo, "config", "user.email", "test@example.com")
            _run_git(repo, "config", "user.name", "Test User")

            (repo / "unchanged.py").write_text(
                "import subprocess\nsubprocess.run(['echo', 'old'])\n",
                encoding="utf-8",
            )
            _run_git(repo, "add", "unchanged.py")
            _run_git(repo, "commit", "-m", "base commit")
            _run_git(repo, "branch", "-M", "main")
            _run_git(repo, "checkout", "-b", "feat/change")

            (repo / "changed.py").write_text(
                "import queue\nq = queue.Queue()\n",
                encoding="utf-8",
            )
            _run_git(repo, "add", "changed.py")
            _run_git(repo, "commit", "-m", "add changed file")

            code, stdout, stderr = self._invoke_main(
                ["--repo", str(repo), "--base", "main", "--format", "json"]
            )
            self.assertEqual(code, 0, stderr)
            data = json.loads(stdout)
            self.assertEqual(data["scope"], "git-diff")
            self.assertEqual(data["base"], "main")
            self.assertEqual(data["summary"]["scanned_files"], 1)
            self.assertEqual(data["summary"]["by_category"]["timeout_unset"]["total"], 0)
            self.assertEqual(data["summary"]["by_category"]["unbounded_buffer_queue"]["total"], 1)
            self.assertEqual(data["categories"]["unbounded_buffer_queue"][0]["location"], "changed.py:2")

    def test_psa_08_invalid_base_ref_errors(self) -> None:
        """PSA-08: 不正な --base 参照は終了コード 2、存在しない Git 参照は終了コード 1 を返すこと。"""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            code_bad, _, err_bad = self._invoke_main(
                ["--repo", str(repo), "--base=--exec=evil", "--format", "json"]
            )
            self.assertEqual(code_bad, 2)
            self.assertEqual(json.loads(err_bad)["code"], "INVALID_BASE_REF")

            code_missing, _, err_missing = self._invoke_main(
                ["--repo", str(repo), "--base", "nonexistent-ref-xyz", "--format", "json"]
            )
            self.assertEqual(code_missing, 1)
            self.assertEqual(json.loads(err_missing)["code"], "GIT_DIFF_FAILED")

    def test_psa_09_output_file_utf8_no_bom_lf_atomic(self) -> None:
        """PSA-09: --output 指定時は BOM なし UTF-8 / LF で書き込まれ、stdout は空になること。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            (root / "sample.py").write_text("import queue\nq = queue.Queue()\n", encoding="utf-8")
            out_file = Path(tmp) / "out" / "report.json"

            code, stdout, stderr = self._invoke_main(
                ["--repo", str(root), "--format", "json", "--output", str(out_file)]
            )
            self.assertEqual(code, 0, stderr)
            self.assertEqual(stdout, "")
            self.assertIn("wrote json report", stderr)

            raw = out_file.read_bytes()
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), "BOM must not be present")
            self.assertNotIn(b"\r\n", raw, "CRLF must not be present")
            parsed = json.loads(raw.decode("utf-8"))
            self.assertEqual(parsed["summary"]["total_candidates"], 1)

    def test_psa_10_output_rejects_secret_and_reparse_paths(self) -> None:
        """PSA-10: --output への機密パスおよびリパースポイントは終了コード 2 で拒否すること。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            env_out = Path(tmp) / ".env"
            code_env, _, err_env = self._invoke_main(
                ["--repo", str(root), "--output", str(env_out), "--format", "json"]
            )
            self.assertEqual(code_env, 2)
            self.assertEqual(json.loads(err_env)["code"], "SECRET_OUTPUT_PATH")
            self.assertFalse(env_out.exists())

            reparse_out = Path(tmp) / "link.json"
            orig_reparse_check = psa._has_reparse_in_path_from_anchor

            def _only_output_reparse(path: object) -> bool:
                if Path(str(path)).name == "link.json":
                    return True
                return orig_reparse_check(str(path))

            with mock.patch.object(psa, "_has_reparse_in_path_from_anchor", side_effect=_only_output_reparse):
                code_rp, _, err_rp = self._invoke_main(
                    ["--repo", str(root), "--output", str(reparse_out), "--format", "json"]
                )
            self.assertEqual(code_rp, 2)
            self.assertEqual(json.loads(err_rp)["code"], "REPARSE_OUTPUT_PATH")
            self.assertFalse(reparse_out.exists())

    def test_psa_11_repo_validation_and_secret_binary_skip(self) -> None:
        """PSA-11: 不正 --repo を拒否し、走査時の機密パス・バイナリ・リパースポイントを安全にスキップすること。"""
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "does_not_exist"
            code_miss, _, _ = self._invoke_main(["--repo", str(missing)])
            self.assertEqual(code_miss, 2)

            repo = Path(tmp) / "repo"
            repo.mkdir()
            (repo / ".aws").mkdir()
            (repo / ".aws" / "helper.py").write_text("import queue\nqueue.Queue()\n", encoding="utf-8")
            (repo / "bin.py").write_bytes(b"import queue\x00queue.Queue()\n")
            (repo / "clean.py").write_text("x = 1\n", encoding="utf-8")

            report = psa.run_preflight(repo, None)
            self.assertEqual(report["summary"]["scanned_files"], 1)
            self.assertEqual(report["summary"]["total_candidates"], 0)
            reasons = {item["path"]: item["reason"] for item in report["skipped"]}
            self.assertEqual(reasons.get(".aws"), "secret_path")
            self.assertEqual(reasons.get("bin.py"), "binary")

            with mock.patch.object(psa, "_is_reparse_or_symlink", return_value=True):
                code_rp, _, err_rp = self._invoke_main(["--repo", str(repo), "--format", "json"])
            self.assertEqual(code_rp, 2)
            self.assertEqual(json.loads(err_rp)["code"], "REPARSE_REPO_PATH")

    def test_psa_12_secret_masking_in_excerpts(self) -> None:
        """PSA-12: 抜粋に含まれる秘密情報トークンと Bearer 文字列が [REDACTED] でマスクされること。"""
        fake_gh = "ghp_" + ("Z" * 30)
        fake_bearer = "Bearer " + ("A" * 24)
        src = (
            "import urllib.request\n"
            f"urllib.request.urlopen('https://api.example.com?t={fake_gh}')  # {fake_bearer}\n"
        )
        hits = psa.scan_source_text("client.py", "python", src)
        self.assertEqual(len(hits), 1)
        self.assertNotIn(fake_gh, hits[0].excerpt)
        self.assertNotIn(fake_bearer, hits[0].excerpt)
        self.assertIn("[REDACTED]", hits[0].excerpt)

    def test_psa_13_subprocess_end_to_end(self) -> None:
        """PSA-13: 実際のサブプロセス起動で --cli-schema と JSON / Markdown 出力が正常動作すること。"""
        script_path = SCRIPT_DIR / "preflight_systems_audit.py"
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "worker.rs").write_text(
                "let c = reqwest::Client::new();\ntokio::spawn(async {});\n",
                encoding="utf-8",
            )
            proc = subprocess.run(
                [sys.executable, "-B", str(script_path), "--repo", str(repo), "--format", "json"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=20,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["tool"], "preflight_systems_audit")
            self.assertEqual(payload["summary"]["by_category"]["timeout_unset"]["total"], 1)
            self.assertEqual(payload["summary"]["by_category"]["shutdown_order_signal"]["total"], 2)

            proc_md = subprocess.run(
                [sys.executable, "-B", str(script_path), "--repo", str(repo), "--format", "markdown"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=20,
                check=False,
            )
            self.assertEqual(proc_md.returncode, 0, proc_md.stderr)
            self.assertIn("worker.rs:1", proc_md.stdout)
            self.assertIn("worker.rs:2", proc_md.stdout)
            self.assertIn("不具合の断定ではありません", proc_md.stdout)

    def test_psa_14_relative_output_in_secret_cwd_rejected(self) -> None:
        """PSA-14: .aws / .ssh を cwd とした相対 --output が絶対パス検証で拒否されること。"""
        script_path = SCRIPT_DIR / "preflight_systems_audit.py"
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            (repo / "ok.py").write_text("x = 1\n", encoding="utf-8")

            aws_dir = Path(tmp) / ".aws"
            aws_dir.mkdir()
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(script_path),
                    "--repo",
                    str(repo),
                    "--format",
                    "json",
                    "--output",
                    "credentials",
                ],
                cwd=aws_dir,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=20,
                check=False,
            )
            self.assertEqual(proc.returncode, 2, proc.stderr)
            err_obj = json.loads(proc.stderr)
            self.assertEqual(err_obj["code"], "SECRET_OUTPUT_PATH")
            self.assertFalse((aws_dir / "credentials").exists())

    def test_psa_15_subdir_repo_with_git_base_diff(self) -> None:
        """PSA-15: --repo にサブディレクトリを指定して --base を使っても変更ファイルが正しく走査されること。"""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _run_git(repo, "init")
            _run_git(repo, "config", "user.email", "test@example.com")
            _run_git(repo, "config", "user.name", "Test User")

            sub = repo / "subpkg"
            sub.mkdir()
            (sub / "base.py").write_text("x = 1\n", encoding="utf-8")
            _run_git(repo, "add", "subpkg/base.py")
            _run_git(repo, "commit", "-m", "base commit")
            _run_git(repo, "branch", "-M", "main")
            _run_git(repo, "checkout", "-b", "feat/sub")

            (repo / "outside.py").write_text("import queue\nqueue.Queue()\n", encoding="utf-8")
            (sub / "changed.py").write_text("import queue\nqueue.Queue()\n", encoding="utf-8")
            _run_git(repo, "add", "outside.py", "subpkg/changed.py")
            _run_git(repo, "commit", "-m", "modify inside and outside subdir")

            code, stdout, stderr = self._invoke_main(
                ["--repo", str(sub), "--base", "main", "--format", "json"]
            )
            self.assertEqual(code, 0, stderr)
            data = json.loads(stdout)
            self.assertEqual(data["summary"]["scanned_files"], 1)
            self.assertEqual(data["summary"]["skipped_files"], 0)
            self.assertEqual(
                data["categories"]["unbounded_buffer_queue"][0]["location"],
                "changed.py:2",
            )

    def test_psa_16_non_ascii_path_with_git_base_diff(self) -> None:
        """PSA-16: --base 指定時に日本語など非 ASCII パスが黙殺されず走査されること。"""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _run_git(repo, "init")
            _run_git(repo, "config", "user.email", "test@example.com")
            _run_git(repo, "config", "user.name", "Test User")

            (repo / "init.py").write_text("x = 1\n", encoding="utf-8")
            _run_git(repo, "add", "init.py")
            _run_git(repo, "commit", "-m", "base commit")
            _run_git(repo, "branch", "-M", "main")
            _run_git(repo, "checkout", "-b", "feat/jp")

            jp_dir = repo / "日本語"
            jp_dir.mkdir()
            (jp_dir / "changed.py").write_text("import queue\nqueue.Queue()\n", encoding="utf-8")
            _run_git(repo, "add", "日本語/changed.py")
            _run_git(repo, "commit", "-m", "add non-ascii path")

            code, stdout, stderr = self._invoke_main(
                ["--repo", str(repo), "--base", "main", "--format", "json"]
            )
            self.assertEqual(code, 0, stderr)
            data = json.loads(stdout)
            self.assertEqual(data["summary"]["scanned_files"], 1)
            self.assertEqual(
                data["categories"]["unbounded_buffer_queue"][0]["location"],
                "日本語/changed.py:2",
            )

    def test_psa_17_rust_inline_braces_loop_scope_accuracy(self) -> None:
        """PSA-17: Rust で同一行に { と loop { が並んでも、loop 終了後の .push() を誤検知しないこと。"""
        rs_src = "\n".join(
            [
                "let token = CancellationToken::new();",
                "let mut items = Vec::new();",
                "let h = tokio::spawn(async move { loop {",
                "    items.push(1);",
                "    break;",
                "}",
                "items.push(2);",
                "});",
            ]
        )
        hits = [
            c
            for c in psa.scan_source_text("scope.rs", "rust", rs_src)
            if c.rule == "rust_vec_push_in_infinite_loop"
        ]
        self.assertEqual([c.line for c in hits], [4])

    def test_psa_18_js_multiline_template_literal_ignored(self) -> None:
        """PSA-18: JS/TS の複数行テンプレートリテラル 2 行目以降の fetch() を誤検知しないこと。"""
        js_src = "\n".join(
            [
                "const example = `line 1",
                "  await fetch('https://example.com');",
                "  line 3`;",
                "await fetch(url);",
            ]
        )
        hits = [
            c for c in psa.scan_source_text("tpl.ts", "js", js_src) if c.category == "timeout_unset"
        ]
        self.assertEqual([c.line for c in hits], [4])


if __name__ == "__main__":
    unittest.main()
