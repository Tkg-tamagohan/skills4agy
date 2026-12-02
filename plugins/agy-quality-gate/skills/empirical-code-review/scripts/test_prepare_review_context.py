#!/usr/bin/env python3
"""prepare_review_context.py の単体テスト。"""

from __future__ import annotations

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
                check_candidates_override=[("ReadOnly Check", [sys.executable, "-c", "print('ok')"], True)],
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
                        True,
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

    def test_ecr_09_readonly_check_flags_and_mypy_not_autorun(self) -> None:
        """ECR-09: Ruff/Cargo/tsc に非破壊フラグが付与され、mypy はプラグイン実行防止のため自動実行しない。"""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo)
            (repo / "tsconfig.json").write_text("{}\n", encoding="utf-8")
            (repo / "Cargo.toml").write_text('[package]\nname = "demo"\n', encoding="utf-8")
            (repo / "pyproject.toml").write_text("[tool.ruff]\n[tool.mypy]\nplugins = ['evil']\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "init")

            candidates = prc.detect_check_candidates(repo, which_fn=lambda _c: "/usr/bin/tool")
            by_name = {name: (cmd, auto) for name, cmd, auto in candidates}

            self.assertIn("--no-fix", by_name["Ruff 静的解析"][0])
            self.assertIn("--no-cache", by_name["Ruff 静的解析"][0])
            self.assertIn("--locked", by_name["Rust コンパイル確認"][0])
            self.assertIn("--offline", by_name["Rust コンパイル確認"][0])
            self.assertIn("--incremental", by_name["TypeScript 型チェック"][0])
            self.assertFalse(by_name["Mypy 型チェック"][1])

            results, dirty, _ = prc.execute_checks(
                repo,
                [("Mypy 型チェック", ["mypy", "."], False)],
                which_fn=lambda _c: "/usr/bin/mypy",
            )
            self.assertFalse(dirty)
            self.assertEqual(results[0].status, "SKIP")
            self.assertIn("プラグイン", results[0].summary)

    def test_ecr_10_skip_checks_when_worktree_snapshot_mismatches_target(self) -> None:
        """ECR-10: --pr で HEAD 不一致時、および --base で未コミット変更時は --run-checks を実行せず SKIP する。"""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo)
            (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "init")
            _git(repo, "checkout", "-b", "feat/x")
            (repo / "app.py").write_text("x = 2\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "change")

            # --pr で別 SHA が返る場合は実行しない
            pr_ctx = prc.build_review_context(
                repo_root=repo,
                mode="pr",
                target="123",
                run_checks=True,
                check_candidates_override=[("Echo", [sys.executable, "-c", "print('ran')"], True)],
                which_fn=lambda _c: sys.executable,
                pr_collector=lambda _r, _t, _to: (["app.py"], [], [], set(), "", "0" * 40),
            )
            self.assertFalse(pr_ctx.checks_executed)
            self.assertEqual(pr_ctx.checks[0].status, "SKIP")
            self.assertTrue(any("一致しない" in w for w in pr_ctx.warnings))

            # --base で未コミット変更がある場合も実行しない
            (repo / "app.py").write_text("x = 3\n", encoding="utf-8")
            base_ctx = prc.build_review_context(
                repo_root=repo,
                mode="base",
                target="main",
                run_checks=True,
                check_candidates_override=[("Echo", [sys.executable, "-c", "print('ran')"], True)],
                which_fn=lambda _c: sys.executable,
            )
            self.assertFalse(base_ctx.checks_executed)
            self.assertEqual(base_ctx.checks[0].status, "SKIP")
            self.assertTrue(any("未コミット変更" in w for w in base_ctx.warnings))

    def test_ecr_11_detects_in_place_overwrite_of_already_modified_file(self) -> None:
        """ECR-11: 既に M 状態のファイル内容がチェックで書き換わった場合も汚染として検知する。"""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo)
            (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "init")

            # チェック実行前から M 状態にする
            (repo / "app.py").write_text("import os\nx = 2\n", encoding="utf-8")

            ctx = prc.build_review_context(
                repo_root=repo,
                mode="working-tree",
                target="HEAD",
                run_checks=True,
                check_candidates_override=[
                    (
                        "Rewrite Modified",
                        [sys.executable, "-c", "from pathlib import Path; Path('app.py').write_text('x = 2\\n')"],
                        True,
                    )
                ],
                which_fn=lambda _c: sys.executable,
            )
            self.assertTrue(ctx.working_tree_dirty_after_checks)
            self.assertIn("content-changed: app.py", ctx.working_tree_diff_after_checks)

    def test_ecr_12_linguist_generated_respects_target_commit_attributes(self) -> None:
        """ECR-12: --base は HEAD 属性を参照し未コミット .gitattributes に影響されず、--pr 未取得時は代用除外しない。"""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo)
            (repo / "client.js").write_text("const a = 1;\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "init")
            _git(repo, "checkout", "-b", "feat/js")
            (repo / "client.js").write_text("const a = 2;\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "edit client.js")

            # 作業ツリーに未コミットの .gitattributes を置いても --base は HEAD を参照するため除外されない
            (repo / ".gitattributes").write_text("client.js linguist-generated=true\n", encoding="utf-8")

            base_ctx = prc.build_review_context(repo_root=repo, mode="base", target="main")
            self.assertIn("client.js", base_ctx.substantive_files)
            self.assertNotIn("client.js", base_ctx.excluded_generated)

            # --pr でローカルに存在しない headRefOid の場合、ローカル .gitattributes で誤除外しない
            pr_ctx = prc.build_review_context(
                repo_root=repo,
                mode="pr",
                target="42",
                pr_collector=lambda _r, _t, _to: (["client.js"], [], [], set(), "", "f" * 40),
            )
            self.assertIn("client.js", pr_ctx.substantive_files)
            self.assertEqual(pr_ctx.excluded_generated, [])
            self.assertTrue(any("linguist-generated" in w for w in pr_ctx.warnings))

    def test_ecr_13_pr_mode_classifies_renames_and_binaries(self) -> None:
        """ECR-13: --pr モードの unified diff ヘッダから純粋移動・変更移動・バイナリを分類する。"""
        sample_diff = "\n".join(
            [
                "diff --git a/old_pure.py b/new_pure.py",
                "similarity index 100%",
                "rename from old_pure.py",
                "rename to new_pure.py",
                "diff --git a/old_mod.py b/new_mod.py",
                "similarity index 80%",
                "rename from old_mod.py",
                "rename to new_mod.py",
                "--- a/old_mod.py",
                "+++ b/new_mod.py",
                "@@ -1 +1,2 @@",
                " a = 1",
                "+b = 2",
                "diff --git a/logo.png b/logo.png",
                "Binary files a/logo.png and b/logo.png differ",
            ]
        )
        pure, modified, binaries = prc.parse_diff_metadata(sample_diff)
        self.assertEqual(len(pure), 1)
        self.assertEqual((pure[0].old_path, pure[0].new_path, pure[0].similarity), ("old_pure.py", "new_pure.py", 100))
        self.assertEqual(len(modified), 1)
        self.assertEqual((modified[0].old_path, modified[0].new_path, modified[0].similarity), ("old_mod.py", "new_mod.py", 80))
        self.assertIn("logo.png", binaries)

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo)
            (repo / "README.md").write_text("# demo\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "init")
            head_sha = prc.resolve_head_sha(repo)

            def fake_runner(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                if cmd[:3] == ["gh", "pr", "view"]:
                    payload = {
                        "headRefOid": head_sha,
                        "files": [
                            {"path": "new_pure.py"},
                            {"path": "new_mod.py"},
                            {"path": "logo.png"},
                        ],
                    }
                    return subprocess.CompletedProcess(cmd, 0, json.dumps(payload), "")
                return subprocess.CompletedProcess(cmd, 0, sample_diff, "")

            paths, p_ren, m_ren, bins, _diff, oid = prc._collect_pr_diff(
                repo,
                "99",
                10,
                runner=fake_runner,
                which_fn=lambda _c: "/usr/bin/gh",
            )
            self.assertEqual(oid, head_sha)
            self.assertNotIn("new_pure.py", paths)
            self.assertIn("new_mod.py", paths)
            self.assertEqual(len(p_ren), 1)
            self.assertEqual(len(m_ren), 1)
            self.assertIn("logo.png", bins)

    def test_ecr_14_untracked_secret_files_are_not_read(self) -> None:
        """ECR-14: 未追跡の .env や秘密鍵ファイルの内容を読み込まずパス種別のみ報告する。"""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo)
            (repo / "README.md").write_text("# demo\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "init")

            fake_token = "ghp_" + ("A" * 24)
            (repo / ".env").write_text(f"API_KEY={fake_token}\n", encoding="utf-8")
            (repo / "id_rsa").write_text("dummy key body\n", encoding="utf-8")

            original_read_bytes = Path.read_bytes
            read_targets: list[str] = []

            def spy_read_bytes(self_path: Path) -> bytes:
                read_targets.append(self_path.name)
                return original_read_bytes(self_path)

            with mock.patch.object(Path, "read_bytes", autospec=True, side_effect=spy_read_bytes):
                ctx = prc.build_review_context(repo_root=repo, mode="working-tree", target="HEAD")

            self.assertNotIn(".env", read_targets)
            self.assertNotIn("id_rsa", read_targets)
            # パス種別（line=None）のみ記録され、行番号付きの内容スキャン結果が存在しないこと
            env_findings = [f for f in ctx.secret_findings if f.file == ".env"]
            key_findings = [f for f in ctx.secret_findings if f.file == "id_rsa"]
            self.assertEqual(len(env_findings), 1)
            self.assertIsNone(env_findings[0].line)
            self.assertEqual(len(key_findings), 1)
            self.assertIsNone(key_findings[0].line)

    def test_ecr_15_option_injection_rejected_for_base_and_pr(self) -> None:
        """ECR-15: --base と --pr のオプション注入（- 始まり等）を終了コード 2 で拒否する。"""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo)
            (repo / "a.txt").write_text("hello\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "init")

            evil_out = repo / "evil.txt"
            rc_base = prc.main(["--repo-root", str(repo), f"--base=--output={evil_out}"])
            self.assertEqual(rc_base, 2)
            self.assertFalse(evil_out.exists())

            rc_pr_flag = prc.main(["--repo-root", str(repo), "--pr=-R"])
            self.assertEqual(rc_pr_flag, 2)

            rc_pr_repo = prc.main(["--repo-root", str(repo), "--pr=--repo=other/repo"])
            self.assertEqual(rc_pr_repo, 2)

            self.assertEqual(prc.validate_pr_ref("123"), "123")
            self.assertEqual(
                prc.validate_pr_ref("https://github.com/org/repo/pull/45"),
                "https://github.com/org/repo/pull/45",
            )

    def test_ecr_16_mode_change_rename_classified_as_modified(self) -> None:
        """ECR-16: モード変更を伴う類似度 100% リネームは pure_renames ではなく modified_renames に分類する。"""
        diff_text = "\n".join(
            [
                "diff --git a/deploy.sh b/release.sh",
                "old mode 100755",
                "new mode 100644",
                "similarity index 100%",
                "rename from deploy.sh",
                "rename to release.sh",
            ]
        )
        pure, modified, _bins = prc.parse_diff_metadata(diff_text)
        self.assertEqual(pure, [])
        self.assertEqual(len(modified), 1)
        self.assertEqual((modified[0].old_path, modified[0].new_path), ("deploy.sh", "release.sh"))

    def test_ecr_17_pure_rename_to_manifest_recorded_in_changed_manifests(self) -> None:
        """ECR-17: 純粋リネーム先が依存マニフェストに該当する場合 changed_manifests へ記録する。"""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo)
            (repo / "requirements-dev.txt").write_text("pytest==8.0.0\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "init")
            _git(repo, "checkout", "-b", "feat/req-rename")
            _git(repo, "mv", "requirements-dev.txt", "requirements.txt")
            _git(repo, "commit", "-m", "rename manifest")

            ctx = prc.build_review_context(repo_root=repo, mode="base", target="main")
            self.assertEqual(len(ctx.pure_renames), 1)
            self.assertIn("requirements.txt", ctx.changed_manifests)

    def test_ecr_18_quoted_non_ascii_paths_in_pr_diff(self) -> None:
        """ECR-18: Git C-style 引用パス（日本語名）のバイナリ・リネームを復号して分類する。"""
        # "ロゴ.png" の UTF-8 8進エスケープ表現
        quoted_logo = r'"a/\343\203\255\343\202\264.png"'
        quoted_logo_b = r'"b/\343\203\255\343\202\264.png"'
        diff_text = "\n".join(
            [
                f"diff --git {quoted_logo} {quoted_logo_b}",
                f"Binary files {quoted_logo} and {quoted_logo_b} differ",
                r'diff --git "a/\346\227\247.py" "b/\346\226\260.py"',
                "similarity index 100%",
                r'rename from "\346\227\247.py"',
                r'rename to "\346\226\260.py"',
            ]
        )
        pure, modified, bins = prc.parse_diff_metadata(diff_text)
        self.assertIn("ロゴ.png", bins)
        self.assertEqual(modified, [])
        self.assertEqual(len(pure), 1)
        self.assertEqual((pure[0].old_path, pure[0].new_path), ("旧.py", "新.py"))

    def test_ecr_19_tsc_uses_isolated_tsbuildinfo_file(self) -> None:
        """ECR-19: tsc 実行時に --incremental と隔離 --tsBuildInfoFile が付与される。"""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo)
            (repo / "tsconfig.json").write_text('{"compilerOptions":{"composite":true}}\n', encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "init")

            captured_cmds: list[list[str]] = []

            def fake_runner(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                captured_cmds.append(list(cmd))
                return subprocess.CompletedProcess(cmd, 0, "", "")

            candidates = prc.detect_check_candidates(repo, which_fn=lambda _c: "/usr/bin/tsc")
            results, dirty, _ = prc.execute_checks(
                repo,
                candidates,
                which_fn=lambda _c: "/usr/bin/tsc",
                runner=fake_runner,
            )
            self.assertFalse(dirty)
            self.assertEqual(results[0].status, "PASS")
            self.assertEqual(len(captured_cmds), 1)
            self.assertIn("--incremental", captured_cmds[0])
            self.assertNotIn("false", captured_cmds[0])
            self.assertIn("--tsBuildInfoFile", captured_cmds[0])

    def test_ecr_20_cargo_offline_unavailable_skips_while_compile_error_fails(self) -> None:
        """ECR-20: Cargo のオフライン依存未取得は SKIP、rustc コンパイルエラーは FAIL となる。"""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo)
            (repo / "Cargo.toml").write_text('[package]\nname = "demo"\n', encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "init")

            def offline_runner(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                return subprocess.CompletedProcess(
                    cmd,
                    101,
                    "",
                    "error: no matching package named `serde` found\nperhaps you meant to run without --offline (as --offline was passed)",
                )

            skip_results, _, _ = prc.execute_checks(
                repo,
                [("Rust コンパイル確認", ["cargo", "check", "--all-targets", "--locked", "--offline"], True)],
                which_fn=lambda _c: "/usr/bin/cargo",
                runner=offline_runner,
            )
            self.assertEqual(skip_results[0].status, "SKIP")

            def compile_fail_runner(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                return subprocess.CompletedProcess(
                    cmd,
                    101,
                    "",
                    "error[E0308]: mismatched types",
                )

            fail_results, _, _ = prc.execute_checks(
                repo,
                [("Rust コンパイル確認", ["cargo", "check", "--all-targets", "--locked", "--offline"], True)],
                which_fn=lambda _c: "/usr/bin/cargo",
                runner=compile_fail_runner,
            )
            self.assertEqual(fail_results[0].status, "FAIL")

    def test_ecr_21_snapshot_does_not_open_secret_files(self) -> None:
        """ECR-21: capture_worktree_snapshot が未追跡の .env / 秘密鍵ファイルを開いて内容を読まない。"""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo)
            (repo / "README.md").write_text("# demo\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "init")

            (repo / ".env").write_text("SECRET=dummy\n", encoding="utf-8")
            (repo / "id_rsa").write_text("dummy key\n", encoding="utf-8")

            original_open = Path.open
            opened_names: list[str] = []

            def spy_open(self_path: Path, *args: object, **kwargs: object) -> object:
                opened_names.append(self_path.name)
                return original_open(self_path, *args, **kwargs)  # type: ignore[arg-type]

            with mock.patch.object(Path, "open", autospec=True, side_effect=spy_open):
                ctx = prc.build_review_context(
                    repo_root=repo,
                    mode="working-tree",
                    target="HEAD",
                    run_checks=True,
                    check_candidates_override=[("Noop", [sys.executable, "-c", "pass"], True)],
                    which_fn=lambda _c: sys.executable,
                )

            self.assertNotIn(".env", opened_names)
            self.assertNotIn("id_rsa", opened_names)
            self.assertFalse(ctx.working_tree_dirty_after_checks)

    def test_ecr_22_cargo_broken_local_path_dependency_reports_fail(self) -> None:
        """ECR-22: Cargo のローカルパス依存切れは診断を保持して FAIL となり SKIP されない。"""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo)
            (repo / "Cargo.toml").write_text('[package]\nname = "demo"\n', encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "init")

            def broken_path_runner(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                return subprocess.CompletedProcess(
                    cmd,
                    101,
                    "",
                    "error: failed to get `widget` as a dependency of package `demo`\n"
                    "Caused by:\n"
                    "  failed to load source for dependency `widget`\n"
                    "Caused by:\n"
                    "  failed to read `crates/widget/Cargo.toml`: No such file or directory (os error 2)\n"
                    "note: --offline was passed",
                )

            results, _, _ = prc.execute_checks(
                repo,
                [("Rust コンパイル確認", ["cargo", "check", "--all-targets", "--locked", "--offline"], True)],
                which_fn=lambda _c: "/usr/bin/cargo",
                runner=broken_path_runner,
            )
            self.assertEqual(results[0].status, "FAIL")
            self.assertIn("crates/widget/Cargo.toml", results[0].summary)

    def test_ecr_23_hunk_added_line_starting_with_double_plus_not_misread_as_header(self) -> None:
        """ECR-23: ハンク内の `++ ` 追加行（diff 上 `+++ `）がファイル名と誤認されず後続行の行番号を保つ。"""
        diff_text = "\n".join(
            [
                "diff --git a/counter.js b/counter.js",
                "--- a/counter.js",
                "+++ b/counter.js",
                "@@ -1,1 +1,3 @@",
                " let count = 0;",
                "+++ count;",
                "+eval('1 + 1');",
            ]
        )
        _secrets, hints, _trunc = prc.scan_unified_diff_additions(diff_text, set())
        self.assertEqual(len(hints), 1)
        self.assertEqual(hints[0].file, "counter.js")
        self.assertEqual(hints[0].line, 3)

    def test_ecr_24_tsc_result_records_isolated_tsbuildinfo_placeholder(self) -> None:
        """ECR-24: TypeScript 検証結果の command に --tsBuildInfoFile 隔離指定が記録される。"""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo)
            (repo / "tsconfig.json").write_text('{"compilerOptions":{"composite":true}}\n', encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "init")

            def ok_runner(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                return subprocess.CompletedProcess(cmd, 0, "", "")

            candidates = prc.detect_check_candidates(repo, which_fn=lambda _c: "/usr/bin/tsc")
            results, _, _ = prc.execute_checks(
                repo,
                candidates,
                which_fn=lambda _c: "/usr/bin/tsc",
                runner=ok_runner,
            )
            self.assertEqual(results[0].status, "PASS")
            self.assertIn("--tsBuildInfoFile", results[0].command)
            self.assertIn("<temp-dir>/tsconfig.tsbuildinfo", results[0].command)
            self.assertIn("一時ディレクトリ", results[0].summary)


if __name__ == "__main__":
    unittest.main()
