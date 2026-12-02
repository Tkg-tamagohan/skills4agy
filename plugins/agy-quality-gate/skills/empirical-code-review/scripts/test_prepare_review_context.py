#!/usr/bin/env python3
"""prepare_review_context.py の単体テスト。"""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import prepare_review_context as prc  # noqa: E402


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr}")
    return proc


def _init_git_repo(repo_dir: Path) -> None:
    _git(repo_dir, "init", "-b", "main")
    _git(repo_dir, "config", "user.name", "Test Reviewer")
    _git(repo_dir, "config", "user.email", "reviewer@example.com")
    _git(repo_dir, "config", "core.autocrlf", "false")


class TestPrepareReviewContext(unittest.TestCase):
    """empirical-code-review プリフライト CLI の契約検証。"""

    def test_ecr_01_rename_separation_pure_and_modified(self) -> None:
        """ECR-01: -M により純粋リネーム (R100) と移動+実質変更 (R<100) を分離できる。"""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo)
            (repo / "pure_old.py").write_text(
                "\n".join(f"line_{i} = {i}" for i in range(10)) + "\n",
                encoding="utf-8",
            )
            (repo / "mod_old.py").write_text(
                "\n".join(f"value_{i} = {i}" for i in range(10)) + "\n",
                encoding="utf-8",
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "init")
            _git(repo, "checkout", "-b", "feat/rename")

            _git(repo, "mv", "pure_old.py", "pure_new.py")
            _git(repo, "mv", "mod_old.py", "mod_new.py")
            (repo / "mod_new.py").write_text(
                "\n".join(f"value_{i} = {i}" for i in range(10)) + "\nchanged = True\n",
                encoding="utf-8",
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "rename files")

            ctx = prc.build_review_context(repo_root=repo, mode="base", target="main")

            self.assertEqual(len(ctx.pure_renames), 1)
            self.assertEqual(ctx.pure_renames[0].old_path, "pure_old.py")
            self.assertEqual(ctx.pure_renames[0].new_path, "pure_new.py")
            self.assertEqual(ctx.pure_renames[0].similarity, 100)

            self.assertEqual(len(ctx.modified_renames), 1)
            self.assertEqual(ctx.modified_renames[0].old_path, "mod_old.py")
            self.assertEqual(ctx.modified_renames[0].new_path, "mod_new.py")
            self.assertLess(ctx.modified_renames[0].similarity, 100)

            self.assertNotIn("pure_new.py", ctx.substantive_files)
            self.assertIn("mod_new.py", ctx.substantive_files)

    def test_ecr_02_exclusions_and_manifest_tracking(self) -> None:
        """ECR-02: linguist-generated・ロックファイル・バイナリを除外しマニフェスト変更を記録する。"""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo)
            (repo / ".gitattributes").write_text(
                "dist/** linguist-generated=true\n",
                encoding="utf-8",
            )
            (repo / "package.json").write_text('{"name": "demo", "version": "1.0.0"}\n', encoding="utf-8")
            (repo / "package-lock.json").write_text('{"lockfileVersion": 3}\n', encoding="utf-8")
            (repo / "src").mkdir()
            (repo / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "init")
            _git(repo, "checkout", "-b", "feat/deps")

            (repo / "dist").mkdir()
            (repo / "dist" / "bundle.js").write_text("console.log('generated');\n", encoding="utf-8")
            (repo / "package.json").write_text('{"name": "demo", "version": "1.0.1"}\n', encoding="utf-8")
            (repo / "package-lock.json").write_text('{"lockfileVersion": 3, "updated": true}\n', encoding="utf-8")
            (repo / "logo.bin").write_bytes(b"\x00\x01\x02\x03\xff\xfe\x00")
            (repo / "src" / "app.py").write_text("x = 2\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "update deps and generated")

            ctx = prc.build_review_context(repo_root=repo, mode="base", target="main")

            self.assertIn("dist/bundle.js", ctx.excluded_generated)
            self.assertIn("package-lock.json", ctx.excluded_lockfiles)
            self.assertIn("logo.bin", ctx.excluded_binaries)
            self.assertIn("package.json", ctx.changed_manifests)

            self.assertIn("src/app.py", ctx.substantive_files)
            self.assertIn("package.json", ctx.substantive_files)
            self.assertNotIn("dist/bundle.js", ctx.substantive_files)
            self.assertNotIn("package-lock.json", ctx.substantive_files)
            self.assertNotIn("logo.bin", ctx.substantive_files)

    def test_ecr_03_governance_doc_discovery(self) -> None:
        """ECR-03: ルートおよび変更ファイル親ディレクトリの規約・セキュリティ文書を重複なく収集する。"""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo)
            (repo / "AGENTS.md").write_text("# agents\n", encoding="utf-8")
            (repo / "SECURITY_MODEL.md").write_text("# security\n", encoding="utf-8")
            (repo / ".agents" / "rules").mkdir(parents=True)
            (repo / ".agents" / "rules" / "custom.md").write_text("# rule\n", encoding="utf-8")
            (repo / "services" / "auth").mkdir(parents=True)
            (repo / "services" / "REVIEW.md").write_text("# review\n", encoding="utf-8")
            (repo / "services" / "security-checklist.md").write_text("# checklist\n", encoding="utf-8")
            (repo / "services" / "auth" / "handler.py").write_text("ok = True\n", encoding="utf-8")
            (repo / "unrelated").mkdir()
            (repo / "unrelated" / "REVIEW.md").write_text("# unrelated\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "init")
            _git(repo, "checkout", "-b", "feat/auth")

            (repo / "services" / "auth" / "handler.py").write_text("ok = False\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "update handler")

            ctx = prc.build_review_context(repo_root=repo, mode="base", target="main")

            self.assertIn("AGENTS.md", ctx.governance_docs)
            self.assertIn("SECURITY_MODEL.md", ctx.governance_docs)
            self.assertIn(".agents/rules/custom.md", ctx.governance_docs)
            self.assertIn("services/REVIEW.md", ctx.governance_docs)
            self.assertNotIn("services/security-checklist.md", ctx.governance_docs)
            self.assertNotIn("unrelated/REVIEW.md", ctx.governance_docs)
            self.assertEqual(len(ctx.governance_docs), len(set(ctx.governance_docs)))

    def test_ecr_04_secret_detection_masked_and_dangerous_api_hints(self) -> None:
        """ECR-04: 差分追加行のシークレットと機密パスを検出し、実値を出力へ一切含めない。"""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo)
            (repo / "app.py").write_text("def run():\n    return 1\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "init")
            _git(repo, "checkout", "-b", "feat/secret")

            fake_token = "ghp_" + ("Z" * 24)
            (repo / "app.py").write_text(
                "import subprocess\n"
                f'TOKEN = "{fake_token}"\n'
                "def run(cmd):\n"
                "    return subprocess.run(cmd, shell=True)\n",
                encoding="utf-8",
            )
            (repo / ".env").write_text("MODE=local\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "add secret and sink")

            ctx = prc.build_review_context(repo_root=repo, mode="base", target="main")
            serialized = json.dumps(prc.asdict(ctx), ensure_ascii=False)
            md = prc.render_markdown(ctx)

            # 実値が JSON にも Markdown にも含まれないこと
            self.assertNotIn(fake_token, serialized)
            self.assertNotIn(fake_token, md)

            finding_files = {f.file for f in ctx.secret_findings}
            self.assertIn("app.py", finding_files)
            self.assertIn(".env", finding_files)

            app_findings = [f for f in ctx.secret_findings if f.file == "app.py"]
            self.assertTrue(any(f.line == 2 for f in app_findings))

            self.assertTrue(
                any(h.file == "app.py" and h.line == 4 and "Command Injection" in h.category for h in ctx.dangerous_api_hints)
            )

    def test_ecr_05_working_tree_mode_includes_untracked(self) -> None:
        """ECR-05: --working-tree モードで未コミット変更と未追跡ファイルを収集・スキャンする。"""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo)
            (repo / "base.py").write_text("a = 1\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "init")

            (repo / "base.py").write_text("a = 2\n", encoding="utf-8")
            (repo / "new_untracked.py").write_text("eval('1 + 1')\n", encoding="utf-8")

            ctx = prc.build_review_context(repo_root=repo, mode="working-tree", target="HEAD")

            self.assertIn("base.py", ctx.substantive_files)
            self.assertIn("new_untracked.py", ctx.untracked_files)
            self.assertIn("new_untracked.py", ctx.substantive_files)
            self.assertTrue(any(h.file == "new_untracked.py" for h in ctx.dangerous_api_hints))

    def test_ecr_06_run_checks_and_dirty_tree_detection(self) -> None:
        """ECR-06: --run-checks の PASS 動作および実行後作業ツリー汚染検知を確認する。"""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo)
            (repo / "main.py").write_text("print('ok')\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "init")

            clean_ctx = prc.build_review_context(
                repo_root=repo,
                mode="working-tree",
                target="HEAD",
                run_checks=True,
                check_candidates_override=[("ReadOnly Check", [sys.executable, "-c", "print('ok')"])],
                which_fn=lambda _cmd: sys.executable,
            )
            self.assertTrue(clean_ctx.checks_executed)
            self.assertFalse(clean_ctx.working_tree_dirty_after_checks)
            self.assertEqual(clean_ctx.checks[0].status, "PASS")
            self.assertEqual(clean_ctx.warnings, [])

            dirty_ctx = prc.build_review_context(
                repo_root=repo,
                mode="working-tree",
                target="HEAD",
                run_checks=True,
                check_candidates_override=[
                    (
                        "SideEffect Check",
                        [sys.executable, "-c", "from pathlib import Path; Path('mutated.tmp').write_text('x')"],
                    )
                ],
                which_fn=lambda _cmd: sys.executable,
            )
            self.assertTrue(dirty_ctx.working_tree_dirty_after_checks)
            self.assertTrue(any("mutated.tmp" in item for item in dirty_ctx.working_tree_diff_after_checks))
            self.assertEqual(len(dirty_ctx.warnings), 1)

    def test_ecr_07_output_utf8_without_bom_and_markdown_format(self) -> None:
        """ECR-07: --output 指定時に BOM なし UTF-8・LF で書き出し、JSON/Markdown 両形式が成立する。"""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo)
            (repo / "note.txt").write_text("初期\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "init")
            (repo / "note.txt").write_text("更新済み\n", encoding="utf-8")

            json_out = Path(tmp) / "out" / "context.json"
            rc_json = prc.main(
                [
                    "--repo-root",
                    str(repo),
                    "--working-tree",
                    "--format",
                    "json",
                    "--output",
                    str(json_out),
                ]
            )
            self.assertEqual(rc_json, 0)
            raw_json = json_out.read_bytes()
            self.assertFalse(raw_json.startswith(b"\xef\xbb\xbf"))
            self.assertNotIn(b"\r\n", raw_json)
            parsed = json.loads(raw_json.decode("utf-8"))
            self.assertEqual(parsed["mode"], "working-tree")
            self.assertIn("note.txt", parsed["substantive_files"])

            md_out = Path(tmp) / "out" / "context.md"
            rc_md = prc.main(
                [
                    "--repo-root",
                    str(repo),
                    "--working-tree",
                    "--format",
                    "markdown",
                    "--output",
                    str(md_out),
                ]
            )
            self.assertEqual(rc_md, 0)
            raw_md = md_out.read_bytes()
            self.assertFalse(raw_md.startswith(b"\xef\xbb\xbf"))
            self.assertNotIn(b"\r\n", raw_md)
            md_text = raw_md.decode("utf-8")
            self.assertIn("# コードレビュー プリフライト結果", md_text)
            self.assertIn("| 検証項目 | コマンド | 結果 | 要点 |", md_text)

    def test_ecr_08_cli_argument_contract(self) -> None:
        """ECR-08: --help の正常応答、排他オプション拒否、無効 --timeout の終了コード 2 を確認する。"""
        proc_help = subprocess.run(
            [sys.executable, str(SCRIPT_DIR / "prepare_review_context.py"), "--help"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        self.assertEqual(proc_help.returncode, 0)
        self.assertIn("--working-tree", proc_help.stdout)
        self.assertIn("--run-checks", proc_help.stdout)

        rc_bad_timeout = prc.main(["--working-tree", "--timeout", "0"])
        self.assertEqual(rc_bad_timeout, 2)

        with self.assertRaises(SystemExit) as cm:
            prc.build_arg_parser().parse_args(["--base", "main", "--working-tree"])
        self.assertEqual(cm.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
