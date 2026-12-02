#!/usr/bin/env python3
"""pr_ops.py の単体テスト。

4 サブコマンド（status / invariant-check / apply-triage / commit-push）の
正常系、秘密情報遮断、U+FFFD / BOM 拒否、保護ブランチ拒否、GraphQL ページネーション、
事後検証失敗、ローカル git リポジトリ連携を外部ネットワークなしで検証する。
"""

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

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import pr_ops  # noqa: E402


def _run_cli_capture(argv: list[str], *, runner=None) -> tuple[int, str, str]:
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    with mock.patch.object(sys, "stdout", stdout_buf), mock.patch.object(sys, "stderr", stderr_buf):
        code = pr_ops.main(argv, runner=runner or pr_ops._default_runner)
    return code, stdout_buf.getvalue(), stderr_buf.getvalue()


def _init_git_repo_with_bare_remote(base_dir: Path, branch: str = "feat/demo") -> tuple[Path, Path]:
    bare = base_dir / "origin.git"
    work = base_dir / "work"
    subprocess.run(["git", "init", "--bare", str(bare)], check=True, capture_output=True)
    subprocess.run(["git", "init", str(work)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(work), "config", "user.name", "Test User"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(work), "config", "user.email", "test@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(work), "remote", "add", "origin", str(bare)], check=True, capture_output=True)
    (work / "README.md").write_text("init\n", encoding="utf-8", newline="\n")
    subprocess.run(["git", "-C", str(work), "add", "README.md"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(work), "commit", "-m", "initial"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(work), "branch", "-M", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(work), "push", "-u", "origin", "main"], check=True, capture_output=True)
    if branch != "main":
        subprocess.run(["git", "-C", str(work), "checkout", "-b", branch], check=True, capture_output=True)
    return work, bare


class TestPrOpsStatus(unittest.TestCase):
    def test_status_pagination_guardrails_devin_and_save_files(self) -> None:
        calls: list[tuple[list[str], str | None]] = []

        def fake_runner(cmd: list[str], cwd: Path, input_text: str | None) -> pr_ops.CmdResult:
            calls.append((cmd, input_text))
            if cmd[:4] == ["git", "remote", "get-url", "origin"]:
                return pr_ops.CmdResult(0, "https://github.com/octo/repo.git\n", "")
            if cmd[:3] == ["gh", "pr", "view"]:
                pr_view = {
                    "number": 12,
                    "url": "https://github.com/octo/repo/pull/12",
                    "title": "PR title",
                    "state": "OPEN",
                    "headRefName": "feat/x",
                    "headRefOid": "abcdef1234567890",
                    "baseRefName": "main",
                    "body": "PR body",
                    "comments": [
                        {
                            "id": "IC_1",
                            "author": {"login": "bot"},
                            "createdAt": "2026-11-25T00:00:00Z",
                            "body": (
                                "<!-- pr-review-triage:guardrails:v1 -->\n"
                                "## 再発防止策（PR 内引き継ぎ）\n\n"
                                "- [PRG-001] (active) 対象: `skills/**` | ルール: BOM なし UTF-8 を使う\n"
                                "<!-- /pr-review-triage:guardrails:v1 -->"
                            ),
                        }
                    ],
                    "reviews": [],
                    "statusCheckRollup": [
                        {"name": "ci-summary", "status": "COMPLETED", "conclusion": "SUCCESS"},
                        {"name": "lint", "status": "IN_PROGRESS", "conclusion": ""},
                    ],
                }
                return pr_ops.CmdResult(0, json.dumps(pr_view, ensure_ascii=False), "")
            if cmd[:3] == ["gh", "api", "graphql"]:
                payload = json.loads(input_text or "{}")
                cursor = (payload.get("variables") or {}).get("cursor")
                if cursor is None:
                    page1 = {
                        "data": {
                            "repository": {
                                "pullRequest": {
                                    "headRefOid": "abcdef1234567890",
                                    "reviewThreads": {
                                        "pageInfo": {"hasNextPage": True, "endCursor": "CUR_1"},
                                        "nodes": [
                                            {
                                                "id": "PRRT_thread001",
                                                "isResolved": False,
                                                "isOutdated": False,
                                                "path": "a.py",
                                                "line": 10,
                                                "originalLine": 10,
                                                "comments": {"nodes": [{"id": "c1", "author": {"login": "devin"}, "body": "指摘1", "createdAt": "2026-11-25T01:00:00Z", "url": "https://example/1"}]},
                                            }
                                        ],
                                    },
                                }
                            }
                        }
                    }
                    return pr_ops.CmdResult(0, json.dumps(page1, ensure_ascii=False), "")
                page2 = {
                    "data": {
                        "repository": {
                            "pullRequest": {
                                "headRefOid": "abcdef1234567890",
                                "reviewThreads": {
                                    "pageInfo": {"hasNextPage": False, "endCursor": None},
                                    "nodes": [
                                        {
                                            "id": "PRRT_thread002",
                                            "isResolved": True,
                                            "isOutdated": False,
                                            "path": "b.py",
                                            "line": 20,
                                            "originalLine": 20,
                                            "comments": {"nodes": []},
                                        }
                                    ],
                                },
                            }
                        }
                    }
                }
                return pr_ops.CmdResult(0, json.dumps(page2, ensure_ascii=False), "")
            if len(cmd) >= 2 and cmd[1].endswith("check_devin_review.py"):
                return pr_ops.CmdResult(
                    0,
                    json.dumps({"decision": "completed", "can_conclude_clean": True}),
                    "",
                )
            raise AssertionError(f"Unexpected command: {cmd}")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            out_file = tmp_dir / "status.json"
            pr_file = tmp_dir / "pr.json"
            code, stdout, stderr = _run_cli_capture(
                [
                    "status",
                    "--pr",
                    "12",
                    "--cwd",
                    tmp,
                    "--check-devin",
                    "--output",
                    str(out_file),
                    "--save-pr-json",
                    str(pr_file),
                ],
                runner=fake_runner,
            )
            self.assertEqual(code, 0, stderr)
            data = json.loads(stdout)
            self.assertEqual(data["repo"], "octo/repo")
            self.assertEqual(data["review_threads"]["total"], 2)
            self.assertEqual(data["review_threads"]["unresolved_count"], 1)
            self.assertEqual(data["checks"]["passing_count"], 1)
            self.assertEqual(data["checks"]["pending_count"], 1)
            self.assertEqual(data["guardrails"]["active_count"], 1)
            self.assertEqual(data["devin_review"]["decision"], "completed")
            self.assertTrue(out_file.exists())
            self.assertTrue(pr_file.exists())
            self.assertFalse(out_file.read_bytes().startswith(b"\xef\xbb\xbf"))

    def test_status_resolves_omitted_pr_masks_secrets_propagates_devin_exit_and_detects_truncation(self) -> None:
        observed_pr_cmds: list[list[str]] = []
        fake_gh_token = "ghp_" + "Z" * 36

        def make_runner(*, devin_code: int = 0, comments_has_next: bool = False):
            def fake_runner(cmd: list[str], cwd: Path, input_text: str | None) -> pr_ops.CmdResult:
                if cmd[:4] == ["git", "remote", "get-url", "origin"]:
                    return pr_ops.CmdResult(0, "https://github.com/octo/repo.git\n", "")
                if cmd[:3] == ["git", "branch", "--show-current"]:
                    return pr_ops.CmdResult(0, "feat/current\n", "")
                if cmd[:3] == ["gh", "pr", "view"]:
                    observed_pr_cmds.append(cmd)
                    if "--json" in cmd and cmd[cmd.index("--json") + 1] in {"number", "number,url"}:
                        return pr_ops.CmdResult(
                            0,
                            json.dumps({"number": 77, "url": "https://github.com/upstream/repo/pull/77"}),
                            "",
                        )
                    return pr_ops.CmdResult(
                        0,
                        json.dumps(
                            {
                                "number": 77,
                                "url": "https://github.com/octo/repo/pull/77",
                                "title": f"title {fake_gh_token}",
                                "state": "OPEN",
                                "headRefName": "feat/current",
                                "headRefOid": "1234567890abcdef",
                                "baseRefName": "main",
                                "body": f"body {fake_gh_token}",
                                "comments": [],
                                "reviews": [],
                                "statusCheckRollup": [],
                            }
                        ),
                        "",
                    )
                if cmd[:3] == ["gh", "api", "graphql"]:
                    return pr_ops.CmdResult(
                        0,
                        json.dumps(
                            {
                                "data": {
                                    "repository": {
                                        "pullRequest": {
                                            "headRefOid": "1234567890abcdef",
                                            "reviewThreads": {
                                                "pageInfo": {"hasNextPage": False, "endCursor": None},
                                                "nodes": [
                                                    {
                                                        "id": "PRRT_thread1234",
                                                        "isResolved": False,
                                                        "isOutdated": False,
                                                        "path": "a.py",
                                                        "line": 1,
                                                        "originalLine": 1,
                                                        "comments": {
                                                            "pageInfo": {"hasNextPage": comments_has_next},
                                                            "nodes": [
                                                                {
                                                                    "id": "C1",
                                                                    "author": {"login": "bot"},
                                                                    "body": f"token leak {fake_gh_token}",
                                                                    "createdAt": "2026-11-25T00:00:00Z",
                                                                    "url": "https://example/1",
                                                                }
                                                            ],
                                                        },
                                                    }
                                                ],
                                            },
                                        }
                                    }
                                }
                            }
                        ),
                        "",
                    )
                if len(cmd) >= 2 and cmd[1].endswith("check_devin_review.py"):
                    return pr_ops.CmdResult(devin_code, json.dumps({"decision": "auth_error"}), "")
                raise AssertionError(f"Unexpected command: {cmd}")

            return fake_runner

        with tempfile.TemporaryDirectory() as tmp:
            pr_file = Path(tmp) / "saved_pr.json"
            # --pr と --repo を両方省略時は `gh pr view --json number,url` の repo/number を一致させて使い、秘密マスク＋終了コード伝播を検証
            code, stdout, _ = _run_cli_capture(
                ["status", "--cwd", tmp, "--check-devin", "--save-pr-json", str(pr_file)],
                runner=make_runner(devin_code=3),
            )
            self.assertEqual(code, 3)
            self.assertEqual(observed_pr_cmds[0], ["gh", "pr", "view", "--json", "number,url"])
            self.assertEqual(json.loads(stdout)["repo"], "upstream/repo")
            self.assertNotIn(fake_gh_token, stdout)
            self.assertIn("[REDACTED]", stdout)
            self.assertNotIn(fake_gh_token, pr_file.read_text(encoding="utf-8"))

            # --repo 明示・--pr 省略時は現在ブランチ名を selector に渡す
            observed_pr_cmds.clear()
            code, _, _ = _run_cli_capture(
                ["status", "--repo", "octo/repo", "--cwd", tmp],
                runner=make_runner(devin_code=0),
            )
            self.assertEqual(code, 0)
            self.assertEqual(
                observed_pr_cmds[0],
                ["gh", "pr", "view", "feat/current", "--repo", "octo/repo", "--json", "number"],
            )

            # comments.pageInfo.hasNextPage == True はサイレント打ち切りせずエラー終了 (code=2)
            code, _, _ = _run_cli_capture(
                ["status", "--pr", "77", "--cwd", tmp],
                runner=make_runner(comments_has_next=True),
            )
            self.assertEqual(code, 2)


class TestPrOpsInvariantCheck(unittest.TestCase):
    def test_inv_01_invariant_script_path_targets_quality_gate(self) -> None:
        """INV-01: invariant-check の参照先が agy-quality-gate 内の実在スクリプトへ解決される。"""
        repo_root = Path(__file__).resolve().parents[5]
        expected = (
            repo_root
            / "plugins"
            / "agy-quality-gate"
            / "skills"
            / "invariant-gate"
            / "scripts"
            / "check_invariants_decision1.py"
        ).resolve()
        self.assertEqual(pr_ops._INVARIANT_SCRIPT, expected)
        self.assertTrue(pr_ops._INVARIANT_SCRIPT.is_file())

    def test_inv_02_invariant_script_missing_returns_explicit_error(self) -> None:
        """INV-02: invariant-gate スクリプト未存在時に終了コード 2 と明示エラーを返す。"""
        def forbidden_runner(cmd: list[str], cwd: Path, input_text: str | None) -> pr_ops.CmdResult:
            raise AssertionError(f"runner must not be called: {cmd}")

        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing" / "check_invariants_decision1.py"
            with mock.patch.object(pr_ops, "_INVARIANT_SCRIPT", missing):
                code, stdout, stderr = _run_cli_capture(
                    ["invariant-check", "--cwd", tmp, "--dry-run"],
                    runner=forbidden_runner,
                )

        self.assertEqual(code, 2)
        self.assertEqual(stdout, "")
        self.assertIn("invariant_script_missing", stderr)
        self.assertIn("invariant-gate スクリプトが見つかりません", stderr)
        self.assertIn(str(missing), stderr)

    def test_invariant_check_writes_rules_md_and_propagates_exit_code(self) -> None:
        observed_rules_text = ""
        observed_cmd: list[str] = []

        def fake_runner(cmd: list[str], cwd: Path, input_text: str | None) -> pr_ops.CmdResult:
            nonlocal observed_rules_text, observed_cmd
            if cmd[:4] == ["git", "-c", "core.quotePath=false", "status"]:
                return pr_ops.CmdResult(0, "", "")
            if cmd[:3] == ["git", "rev-parse", "--show-toplevel"]:
                return pr_ops.CmdResult(0, str(cwd), "")
            if cmd[:3] == ["git", "rev-parse", "--verify"]:
                return pr_ops.CmdResult(0, "deadbeef1234567890abcdef1234567890abcdef\n", "")
            if len(cmd) >= 2 and cmd[1].endswith("check_invariants_decision1.py"):
                observed_cmd = list(cmd)
                rules_idx = cmd.index("--rules")
                rules_path = Path(cmd[rules_idx + 1])
                observed_rules_text = rules_path.read_text(encoding="utf-8")
                return pr_ops.CmdResult(0, json.dumps({"violations": []}), "")
            raise AssertionError(f"Unexpected command: {cmd}")

        with tempfile.TemporaryDirectory() as tmp:
            pr_json = Path(tmp) / "pr.json"
            pr_json.write_text(
                json.dumps(
                    {
                        "body": "",
                        "comments": [
                            {
                                "author": {"login": "bot"},
                                "createdAt": "2026-11-25T00:00:00Z",
                                "body": (
                                    "<!-- pr-review-triage:guardrails:v1 -->\n"
                                    "## 再発防止策（PR 内引き継ぎ）\n\n"
                                    "- [PRG-001] (active) 対象: `skills/**` | ルール: UTF-8 BOM を禁止する\n"
                                    "<!-- /pr-review-triage:guardrails:v1 -->"
                                ),
                            }
                        ],
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            code, stdout, stderr = _run_cli_capture(
                ["invariant-check", "--pr-json", str(pr_json), "--cwd", tmp, "--dry-run"],
                runner=fake_runner,
            )
            self.assertEqual(code, 0, stderr)
            self.assertIn("UTF-8 BOM を禁止する", observed_rules_text)
            self.assertIn('"violations"', stdout)
            self.assertEqual(observed_cmd.count("--rules"), 1)

    def test_invariant_check_includes_worktree_diff_and_combines_multiple_rules(self) -> None:
        observed_cmd: list[str] = []
        observed_diff = ""

        def fake_runner(cmd: list[str], cwd: Path, input_text: str | None) -> pr_ops.CmdResult:
            nonlocal observed_cmd, observed_diff
            if cmd[:3] == ["git", "rev-parse", "--show-toplevel"]:
                return pr_ops.CmdResult(0, str(cwd), "")
            if cmd[:3] == ["git", "rev-parse", "--verify"]:
                return pr_ops.CmdResult(0, "deadbeef1234567890abcdef1234567890abcdef\n", "")
            if cmd[:4] == ["git", "-c", "core.quotePath=false", "status"]:
                return pr_ops.CmdResult(0, " M app.py\n", "")
            if cmd[:2] == ["git", "merge-base"]:
                return pr_ops.CmdResult(0, "base123\n", "")
            if cmd[:8] == [
                "git",
                "-c",
                "core.quotePath=false",
                "-c",
                "diff.noprefix=false",
                "-c",
                "diff.mnemonicPrefix=false",
                "diff",
            ]:
                return pr_ops.CmdResult(0, "diff --git a/app.py b/app.py\n+print('uncommitted')\n", "")
            if cmd[:4] == ["git", "-c", "core.quotePath=false", "ls-files"]:
                return pr_ops.CmdResult(0, "", "")
            if len(cmd) >= 2 and cmd[1].endswith("check_invariants_decision1.py"):
                observed_cmd = list(cmd)
                df_idx = cmd.index("--diff-file")
                observed_diff = Path(cmd[df_idx + 1]).read_text(encoding="utf-8")
                return pr_ops.CmdResult(0, json.dumps({"violations": []}), "")
            raise AssertionError(f"Unexpected command: {cmd}")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            pr_json = tmp_dir / "pr.json"
            pr_json.write_text(
                json.dumps(
                    {
                        "body": "",
                        "comments": [
                            {
                                "author": {"login": "bot"},
                                "createdAt": "2026-11-25T00:00:00Z",
                                "body": (
                                    "<!-- pr-review-triage:guardrails:v1 -->\n"
                                    "- [PRG-001] (active) 対象: `**` | ルール: 例外を握りつぶさない\n"
                                    "<!-- /pr-review-triage:guardrails:v1 -->"
                                ),
                            }
                        ],
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            rule1 = tmp_dir / "r1.md"
            rule2 = tmp_dir / "r2.md"
            rule1.write_text("# R1\n", encoding="utf-8")
            rule2.write_text("# R2\n", encoding="utf-8")
            code, _, stderr = _run_cli_capture(
                [
                    "invariant-check",
                    "--pr-json",
                    str(pr_json),
                    "--cwd",
                    tmp,
                    "--rules",
                    "r1.md",
                    "--rules",
                    "r2.md",
                    "--dry-run",
                ],
                runner=fake_runner,
            )
            self.assertEqual(code, 0, stderr)
            self.assertIn("--diff-file", observed_cmd)
            self.assertIn("uncommitted", observed_diff)
            self.assertEqual(observed_cmd.count("--rules"), 1)
            r_idx = observed_cmd.index("--rules")
            self.assertEqual(len(observed_cmd[r_idx + 1 : r_idx + 4]), 3)

    def test_invariant_check_real_git_untracked_subdir_reverted_and_base_flag_injection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            work, _ = _init_git_repo_with_bare_remote(tmp_dir, branch="feat/inv-worktree")
            (work / "sub").mkdir()
            (work / "sibling.py").write_text("sibling = 1\n", encoding="utf-8", newline="\n")
            subprocess.run(["git", "-C", str(work), "add", "sibling.py"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(work), "commit", "-m", "add sibling"], check=True, capture_output=True)

            # 1. --base への Git オプション注入は拒否
            pr_json = tmp_dir / "pr.json"
            pr_json.write_text(json.dumps({"body": "", "comments": []}), encoding="utf-8")
            code, _, _ = _run_cli_capture(
                ["invariant-check", "--pr-json", str(pr_json), "--cwd", str(work), "--base=--output=evil.txt", "--dry-run"]
            )
            self.assertEqual(code, 2)

            # 2. サブディレクトリ実行でも兄弟ファイルの変更＋未追跡新規ファイルが統合 --diff-file へ含まれ、ロックファイルは除外される
            (work / "sibling.py").write_text("sibling = 2\n", encoding="utf-8", newline="\n")
            (work / "Cargo.lock").write_text("lock = 1\n", encoding="utf-8", newline="\n")
            (work / "sub" / "untracked_new.py").write_text("x = 42\n", encoding="utf-8", newline="\n")
            captured_diff = ""

            def inspect_runner(cmd: list[str], cwd: Path, input_text: str | None) -> pr_ops.CmdResult:
                nonlocal captured_diff
                if len(cmd) >= 2 and cmd[1].endswith("check_invariants_decision1.py"):
                    self.assertIn("--diff-file", cmd)
                    captured_diff = Path(cmd[cmd.index("--diff-file") + 1]).read_text(encoding="utf-8")
                    return pr_ops.CmdResult(0, json.dumps({"status": "dry_run"}), "")
                return pr_ops._default_runner(cmd, cwd, input_text)

            code, _, stderr = _run_cli_capture(
                ["invariant-check", "--pr-json", str(pr_json), "--cwd", str(work / "sub"), "--base", "main", "--dry-run"],
                runner=inspect_runner,
            )
            self.assertEqual(code, 0, stderr)
            self.assertIn("sibling.py", captured_diff)
            self.assertIn("sub/untracked_new.py", captured_diff)
            self.assertIn("+x = 42", captured_diff)
            self.assertNotIn("Cargo.lock", captured_diff)

            # 3. コミット済み変更を作業ツリーで打ち消して空差分にしたときは --base へ戻らず空 --diff-file を渡す
            (work / "Cargo.lock").unlink()
            (work / "sub" / "untracked_new.py").unlink()
            (work / "sibling.py").unlink()
            # main の内容から sibling.py を削除状態にし、untracked なしで未コミット差分が空でない状態ではなく
            # 実際に「commit した変更を作業ツリーで元に戻す」ケースを作る
            subprocess.run(["git", "-C", str(work), "checkout", "--", "sibling.py"], check=True, capture_output=True)
            (work / "temp_commit.txt").write_text("v1\n", encoding="utf-8", newline="\n")
            subprocess.run(["git", "-C", str(work), "add", "temp_commit.txt"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(work), "commit", "-m", "temp commit"], check=True, capture_output=True)
            # 1 コミット前（main + sibling）を base にして、作業ツリーで temp_commit.txt を消した状態にする
            prev_sha = subprocess.run(
                ["git", "-C", str(work), "rev-parse", "HEAD~1"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            (work / "temp_commit.txt").unlink()
            reverted_diff = "NOT_SET"

            def reverted_runner(cmd: list[str], cwd: Path, input_text: str | None) -> pr_ops.CmdResult:
                nonlocal reverted_diff
                if len(cmd) >= 2 and cmd[1].endswith("check_invariants_decision1.py"):
                    self.assertIn("--diff-file", cmd)
                    self.assertNotIn("--base", cmd)
                    reverted_diff = Path(cmd[cmd.index("--diff-file") + 1]).read_text(encoding="utf-8")
                    return pr_ops.CmdResult(0, json.dumps({"status": "skipped_empty_diff"}), "")
                return pr_ops._default_runner(cmd, cwd, input_text)

            code, _, stderr = _run_cli_capture(
                ["invariant-check", "--pr-json", str(pr_json), "--cwd", str(work), "--base", prev_sha, "--dry-run"],
                runner=reverted_runner,
            )
            self.assertEqual(code, 0, stderr)
            self.assertEqual(reverted_diff.strip(), "")

            # 4. status.showUntrackedFiles=no でも未追跡新規ファイル・先頭空白ファイル・2MiB超スキップ警告を検証
            subprocess.run(["git", "-C", str(work), "checkout", "--", "temp_commit.txt"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(work), "config", "status.showUntrackedFiles", "no"], check=True, capture_output=True)
            (work / " leading_space.py").write_text("lead = 1\n", encoding="utf-8", newline="\n")
            (work / "oversize.txt").write_bytes(b"a" * (pr_ops.MAX_FILE_SECRET_SCAN_BYTES + 10))
            captured_untracked = ""

            def untracked_runner(cmd: list[str], cwd: Path, input_text: str | None) -> pr_ops.CmdResult:
                nonlocal captured_untracked
                if len(cmd) >= 2 and cmd[1].endswith("check_invariants_decision1.py"):
                    captured_untracked = Path(cmd[cmd.index("--diff-file") + 1]).read_text(encoding="utf-8")
                    return pr_ops.CmdResult(0, json.dumps({"status": "dry_run"}), "")
                return pr_ops._default_runner(cmd, cwd, input_text)

            code, _, err_untracked = _run_cli_capture(
                ["invariant-check", "--pr-json", str(pr_json), "--cwd", str(work), "--base", prev_sha, "--dry-run"],
                runner=untracked_runner,
            )
            self.assertEqual(code, 0, err_untracked)
            self.assertIn(" leading_space.py", captured_untracked)
            self.assertIn("oversize.txt (exceeds_2MiB_limit)", err_untracked)
            (work / " leading_space.py").unlink()
            (work / "oversize.txt").unlink()
            subprocess.run(["git", "-C", str(work), "config", "--unset", "status.showUntrackedFiles"], check=True, capture_output=True)

            # 5. 削除をコミット済みのファイルを元と同じ内容で作り直した場合は削除・追加の重複が出ない
            (work / "recreated.py").write_text("orig = 1\n", encoding="utf-8", newline="\n")
            subprocess.run(["git", "-C", str(work), "add", "recreated.py"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(work), "commit", "-m", "add recreated"], check=True, capture_output=True)
            base_with_rec = subprocess.run(
                ["git", "-C", str(work), "rev-parse", "HEAD"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            subprocess.run(["git", "-C", str(work), "rm", "recreated.py"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(work), "commit", "-m", "rm recreated"], check=True, capture_output=True)
            (work / "recreated.py").write_text("orig = 1\n", encoding="utf-8", newline="\n")
            rec_same_diff = "NOT_SET"

            def rec_runner(cmd: list[str], cwd: Path, input_text: str | None) -> pr_ops.CmdResult:
                nonlocal rec_same_diff
                if len(cmd) >= 2 and cmd[1].endswith("check_invariants_decision1.py"):
                    rec_same_diff = Path(cmd[cmd.index("--diff-file") + 1]).read_text(encoding="utf-8")
                    return pr_ops.CmdResult(0, json.dumps({"status": "skipped_empty_diff"}), "")
                return pr_ops._default_runner(cmd, cwd, input_text)

            code, _, stderr = _run_cli_capture(
                ["invariant-check", "--pr-json", str(pr_json), "--cwd", str(work), "--base", base_with_rec, "--dry-run"],
                runner=rec_runner,
            )
            self.assertEqual(code, 0, stderr)
            self.assertEqual(rec_same_diff.strip(), "")

            # 内容が変わった場合は削除＋新規ではなく通常の変更 diff になる
            (work / "recreated.py").write_text("orig = 2\n", encoding="utf-8", newline="\n")
            code, _, stderr = _run_cli_capture(
                ["invariant-check", "--pr-json", str(pr_json), "--cwd", str(work), "--base", base_with_rec, "--dry-run"],
                runner=rec_runner,
            )
            self.assertEqual(code, 0, stderr)
            self.assertNotIn("deleted file mode", rec_same_diff)
            self.assertNotIn("new file mode", rec_same_diff)
            self.assertIn("+orig = 2", rec_same_diff)
            (work / "recreated.py").unlink()

            # 6. _release など有効な Git ブランチ名を --base に指定して --committed-only 有無とも動作する
            subprocess.run(["git", "-C", str(work), "branch", "_release", base_with_rec], check=True, capture_output=True)
            for extra in ([], ["--committed-only"]):
                code, _, stderr = _run_cli_capture(
                    ["invariant-check", "--pr-json", str(pr_json), "--cwd", str(work), "--base", "_release", *extra, "--dry-run"],
                    runner=lambda c, cw, inp: (
                        pr_ops.CmdResult(0, json.dumps({"status": "dry_run"}), "")
                        if len(c) >= 2 and c[1].endswith("check_invariants_decision1.py")
                        else pr_ops._default_runner(c, cw, inp)
                    ),
                )
                self.assertEqual(code, 0, stderr)

    def test_invariant_check_round4_git_index_diff_cases(self) -> None:
        # 64 桁 SHA-256 形式のコミット ID を _resolve_base_commit が受理する
        sha256_id = "a" * 64
        resolved = pr_ops._resolve_base_commit(
            "origin/main",
            Path("."),
            lambda c, cw, inp: pr_ops.CmdResult(0, f"{sha256_id}\n", ""),
        )
        self.assertEqual(resolved, sha256_id)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            repo.mkdir()
            env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "Test",
                "GIT_AUTHOR_EMAIL": "test@example.com",
                "GIT_COMMITTER_NAME": "Test",
                "GIT_COMMITTER_EMAIL": "test@example.com",
            }
            subprocess.run(["git", "init", "-b", "main", str(repo)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "config", "core.autocrlf", "false"], check=True, capture_output=True)

            # ベース作成: rename 元、空白名・空ファイル、末尾改行なし、LF、実行モード(100755)
            (repo / "old_name.txt").write_text("same body\n", encoding="utf-8", newline="\n")
            (repo / "release notes.md").write_text("notes line\n", encoding="utf-8", newline="\n")
            (repo / "__init__.py").write_bytes(b"")
            (repo / "no_nl.txt").write_bytes(b"first_line_no_nl")
            (repo / "crlf_test.txt").write_bytes(b"line1\nline2\n")
            (repo / "tool.sh").write_bytes(b"#!/bin/sh\necho ok\n")
            os.chmod(repo / "tool.sh", 0o755)
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "update-index", "--chmod=+x", "tool.sh"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-m", "base"], check=True, capture_output=True, env=env)
            base_sha = subprocess.run(
                ["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
            ).stdout.strip()

            # コミット: rename + 各ファイルを削除
            subprocess.run(["git", "-C", str(repo), "mv", "old_name.txt", "new_name.txt"], check=True, capture_output=True)
            subprocess.run(
                ["git", "-C", str(repo), "rm", "release notes.md", "__init__.py", "no_nl.txt", "crlf_test.txt", "tool.sh"],
                check=True,
                capture_output=True,
            )
            subprocess.run(["git", "-C", str(repo), "commit", "-m", "rename and delete"], check=True, capture_output=True, env=env)

            # 未追跡として再作成
            (repo / "old_name.txt").write_text("recreated old content\n", encoding="utf-8", newline="\n")
            (repo / "release notes.md").write_text("notes line\n", encoding="utf-8", newline="\n")
            (repo / "__init__.py").write_bytes(b"")
            dummy_tok = "ghp_" + ("Z" * 36)
            (repo / "no_nl.txt").write_bytes(f"token={dummy_tok}".encode("utf-8"))
            subprocess.run(["git", "-C", str(repo), "config", "core.autocrlf", "true"], check=True, capture_output=True)
            (repo / "crlf_test.txt").write_bytes(b"line1\r\nline2\r\n")
            (repo / "tool.sh").write_bytes(b"#!/bin/sh\necho ok\n")
            os.chmod(repo / "tool.sh", 0o644)

            # 実インデックスに別ファイルをステージして汚染しないことも確認
            (repo / "staged_only.txt").write_text("staged\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "staged_only.txt"], check=True, capture_output=True)
            index_before = (repo / ".git" / "index").read_bytes()

            diff_text, skipped = pr_ops._build_combined_worktree_diff(base_sha, repo, pr_ops._default_runner)
            index_after = (repo / ".git" / "index").read_bytes()

            self.assertEqual(index_before, index_after)
            self.assertEqual(skipped, [])
            self.assertIsNotNone(diff_text)
            assert diff_text is not None

            # BUG_0001: rename 先が存在し、旧パス再作成分の差分も含まれる
            self.assertIn("new_name.txt", diff_text)
            self.assertIn("+recreated old content\n", diff_text)
            # BUG_0002: 空白名ファイルと空ファイルの同内容再作成には削除セクションが残らない
            self.assertNotIn("release notes.md", diff_text)
            self.assertNotIn("__init__.py", diff_text)
            # BUG_0003: 実行モード 100755 -> 100644 の差分が残る
            self.assertIn("tool.sh", diff_text)
            self.assertIn("old mode 100755", diff_text)
            self.assertIn("new mode 100644", diff_text)
            # BUG_0004: core.autocrlf=true 下の CRLF 同内容再作成は無差分
            self.assertNotIn("crlf_test.txt", diff_text)
            # SEC_0001: 末尾改行なしファイルの再作成で削除行と追加行が分離される
            self.assertIn("-first_line_no_nl\n", diff_text)
            self.assertIn(f"+token={dummy_tok}\n", diff_text)
            self.assertNotIn(f"first_line_no_nl+token=", diff_text)

    def test_invariant_check_round5_isolation_glob_noprefix_and_errors(self) -> None:
        env = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.com",
        }
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            repo.mkdir()
            subprocess.run(["git", "init", "-b", "main", str(repo)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "config", "core.autocrlf", "false"], check=True, capture_output=True)
            (repo / "base.txt").write_bytes(b"line1\nline2\n")
            subprocess.run(["git", "-C", str(repo), "add", "base.txt"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-m", "base"], check=True, capture_output=True, env=env)
            base_sha = subprocess.run(
                ["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
            ).stdout.strip()

            # 1. SEC_0001: 一時オブジェクト分離により実 .git/objects へ loose blob を書き込まない
            objects_before = {
                p.relative_to(repo / ".git" / "objects") for p in (repo / ".git" / "objects").rglob("*")
            }
            dummy_secret = "ghp_" + ("X" * 36)
            (repo / "secret_untracked.py").write_text(f"TOKEN = '{dummy_secret}'\n", encoding="utf-8", newline="\n")

            # 2. SEC_0002: diff.noprefix=true / diff.mnemonicPrefix=true を上書きし a/ b/ を維持する
            subprocess.run(["git", "-C", str(repo), "config", "diff.noprefix", "true"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "config", "diff.mnemonicPrefix", "true"], check=True, capture_output=True)
            (repo / ".env").write_text("DB_PASSWORD=custom-val\n", encoding="utf-8", newline="\n")

            # 3. BUG_0002: 角括弧付き未追跡ファイル名でも除外済みファイルを取り込まない
            (repo / "report[12].txt").write_text("small bracket file\n", encoding="utf-8", newline="\n")
            (repo / "report1.txt").write_bytes(b"A" * (2 * 1024 * 1024 + 128))

            diff_text, skipped = pr_ops._build_combined_worktree_diff(base_sha, repo, pr_ops._default_runner)
            objects_after = {
                p.relative_to(repo / ".git" / "objects") for p in (repo / ".git" / "objects").rglob("*")
            }
            self.assertEqual(objects_before, objects_after)
            self.assertEqual(skipped, ["report1.txt (exceeds_2MiB_limit)"])
            self.assertIsNotNone(diff_text)
            assert diff_text is not None
            self.assertIn("secret_untracked.py", diff_text)
            self.assertIn("diff --git a/.env b/.env", diff_text)
            self.assertIn("+++ b/.env", diff_text)
            self.assertIn("report[12].txt", diff_text)
            self.assertNotIn("report1.txt", diff_text)

            # 4. BUG_0001: core.safecrlf=true で追跡済みファイルの git add -u 自体が失敗したときに暗黙成功へ倒さない
            for p_name in ("secret_untracked.py", ".env", "report[12].txt", "report1.txt"):
                (repo / p_name).unlink()
            subprocess.run(["git", "-C", str(repo), "config", "core.autocrlf", "true"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "config", "core.safecrlf", "true"], check=True, capture_output=True)
            (repo / "base.txt").write_bytes(b"line1\nline2\r\n")
            with self.assertRaises(pr_ops.PrOpsError) as cm:
                pr_ops._build_combined_worktree_diff(base_sha, repo, pr_ops._default_runner)
            self.assertEqual(cm.exception.code, "worktree_diff_failed")
            self.assertIn("git add -u", str(cm.exception))

            # 4b. Round 6 BUG_0002: GIT_GLOB_PATHSPECS=1 / GIT_ICASE_PATHSPECS=1 環境でも未追跡ファイル追加が競合しない
            subprocess.run(["git", "-C", str(repo), "config", "core.safecrlf", "false"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "config", "core.autocrlf", "false"], check=True, capture_output=True)
            (repo / "base.txt").write_bytes(b"line1\nline2\n")
            (repo / "glob_env_test.py").write_text("ok = True\n", encoding="utf-8", newline="\n")
            with mock.patch.dict(os.environ, {"GIT_GLOB_PATHSPECS": "1", "GIT_ICASE_PATHSPECS": "1"}):
                glob_diff, glob_skipped = pr_ops._build_combined_worktree_diff(
                    base_sha, repo, pr_ops._default_runner
                )
            self.assertEqual(glob_skipped, [])
            self.assertIsNotNone(glob_diff)
            assert glob_diff is not None
            self.assertIn("glob_env_test.py", glob_diff)

            # 4c. Round 6 BUG_0001: 二重引用符(POSIX)または os.pathsep(Windows) を含むリポジトリパスで alternate objects が C エスケープされる
            special_parent = root / ('Client "A"' if os.name != "nt" else "Client;A")
            special_repo = special_parent / "repo"
            special_repo.mkdir(parents=True)
            subprocess.run(["git", "init", "-b", "main", str(special_repo)], check=True, capture_output=True)
            (special_repo / "init.txt").write_text("v1\n", encoding="utf-8", newline="\n")
            subprocess.run(["git", "-C", str(special_repo), "add", "init.txt"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(special_repo), "commit", "-m", "init"], check=True, capture_output=True, env=env)
            special_base = subprocess.run(
                ["git", "-C", str(special_repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
            ).stdout.strip()
            (special_repo / "init.txt").write_text("v2\n", encoding="utf-8", newline="\n")
            special_diff, special_skipped = pr_ops._build_combined_worktree_diff(
                special_base, special_repo, pr_ops._default_runner
            )
            self.assertEqual(special_skipped, [])
            self.assertIsNotNone(special_diff)
            assert special_diff is not None
            self.assertIn("+v2", special_diff)

            # 5. ANALYSIS_0001: 外部 GIT_DIR + GIT_WORK_TREE（ルートに .git なし）で未追跡ファイルを検出する
            ext_git = root / "ext_git"
            ext_work = root / "ext_work"
            ext_git.mkdir()
            ext_work.mkdir()
            with mock.patch.dict(os.environ, {"GIT_DIR": str(ext_git), "GIT_WORK_TREE": str(ext_work)}):
                ext_env = {**env, "GIT_DIR": str(ext_git), "GIT_WORK_TREE": str(ext_work)}
                subprocess.run(["git", "init", "-b", "main"], cwd=str(ext_work), check=True, capture_output=True)
                (ext_work / "app.py").write_text("a = 1\n", encoding="utf-8", newline="\n")
                subprocess.run(["git", "add", "app.py"], cwd=str(ext_work), check=True, capture_output=True)
                subprocess.run(["git", "commit", "-m", "ext init"], cwd=str(ext_work), check=True, capture_output=True, env=ext_env)
                ext_base = subprocess.run(
                    ["git", "rev-parse", "HEAD"], cwd=str(ext_work), check=True, capture_output=True, text=True
                ).stdout.strip()
                (ext_work / "ext_new.py").write_text("val = 1\n", encoding="utf-8", newline="\n")
                self.assertFalse((ext_work / ".git").exists())
                ext_diff, ext_skipped = pr_ops._build_combined_worktree_diff(
                    ext_base, ext_work, pr_ops._default_runner
                )
                self.assertEqual(ext_skipped, [])
                self.assertIsNotNone(ext_diff)
                assert ext_diff is not None
                self.assertIn("ext_new.py", ext_diff)
                self.assertIn("+val = 1", ext_diff)


class TestPrOpsApplyTriage(unittest.TestCase):
    def test_apply_triage_dry_run_replaces_placeholders_and_never_mutates(self) -> None:
        calls: list[list[str]] = []

        def fake_runner(cmd: list[str], cwd: Path, input_text: str | None) -> pr_ops.CmdResult:
            calls.append(cmd)
            if cmd[:4] == ["git", "remote", "get-url", "origin"]:
                return pr_ops.CmdResult(0, "git@github.com:octo/repo.git\n", "")
            if cmd[:3] == ["gh", "pr", "view"]:
                return pr_ops.CmdResult(0, json.dumps({"body": "", "comments": [], "reviews": []}), "")
            raise AssertionError(f"Dry-run must not mutate: {cmd}")

        with tempfile.TemporaryDirectory() as tmp:
            plan_path = Path(tmp) / "plan.json"
            plan_path.write_text(
                json.dumps(
                    {
                        "replies": [
                            {
                                "thread_id": "PRRT_12345678",
                                "body": "コミット {{COMMIT_SHORT}} ({{COMMIT_SHA}}) で修正しました。",
                                "resolve": True,
                            }
                        ],
                        "summary_comment": "対応コミット: <次コミットハッシュ>",
                        "guardrail_items": [
                            {"scope": "scripts/**", "rule": "秘密検査を必須にする", "evidence": "commit {{COMMIT_SHORT}}"}
                        ],
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            code, stdout, stderr = _run_cli_capture(
                [
                    "apply-triage",
                    "--pr",
                    "6",
                    "--cwd",
                    tmp,
                    "--plan",
                    str(plan_path),
                    "--commit-sha",
                    "1234567890abcdef",
                    "--dry-run",
                ],
                runner=fake_runner,
            )
            self.assertEqual(code, 0, stderr)
            out = json.loads(stdout)
            self.assertTrue(out["dry_run"])
            self.assertIn("1234567 (1234567890abcdef)", out["replies"][0]["body"])
            self.assertIn("対応コミット: 1234567", out["summary_preview"])
            self.assertIn("<!-- pr-review-triage:guardrails:v1 -->", out["summary_preview"])
            self.assertEqual(len(calls), 2)

    def test_apply_triage_executes_mutations_and_verifies(self) -> None:
        mutations: list[str] = []
        posted_summary = ""

        def fake_runner(cmd: list[str], cwd: Path, input_text: str | None) -> pr_ops.CmdResult:
            nonlocal posted_summary
            if cmd[:4] == ["git", "remote", "get-url", "origin"]:
                return pr_ops.CmdResult(0, "https://github.com/octo/repo.git\n", "")
            if cmd[:3] == ["gh", "pr", "view"]:
                return pr_ops.CmdResult(
                    0,
                    json.dumps(
                        {
                            "headRefOid": "1234567890abcdef",
                            "body": "",
                            "comments": [{"author": {"login": "me"}, "createdAt": "2026-11-25T02:00:00Z", "body": posted_summary}]
                            if posted_summary
                            else [],
                            "reviews": [],
                        },
                        ensure_ascii=False,
                    ),
                    "",
                )
            if cmd[:3] == ["gh", "pr", "comment"]:
                bf_idx = cmd.index("--body-file")
                posted_summary = Path(cmd[bf_idx + 1]).read_text(encoding="utf-8")
                return pr_ops.CmdResult(0, "https://github.com/octo/repo/pull/6#issuecomment-1\n", "")
            if cmd[:3] == ["gh", "api", "graphql"]:
                payload = json.loads(input_text or "{}")
                query = payload.get("query") or ""
                if "addPullRequestReviewThreadReply" in query:
                    mutations.append("reply")
                    return pr_ops.CmdResult(0, json.dumps({"data": {"addPullRequestReviewThreadReply": {"comment": {"id": "C1"}}}}), "")
                if "resolveReviewThread" in query:
                    mutations.append("resolve")
                    return pr_ops.CmdResult(0, json.dumps({"data": {"resolveReviewThread": {"thread": {"id": "PRRT_12345678", "isResolved": True}}}}), "")
                if "reviewThreads" in query:
                    return pr_ops.CmdResult(
                        0,
                        json.dumps(
                            {
                                "data": {
                                    "repository": {
                                        "pullRequest": {
                                            "headRefOid": "1234567890abcdef",
                                            "reviewThreads": {
                                                "pageInfo": {"hasNextPage": False, "endCursor": None},
                                                "nodes": [{"id": "PRRT_12345678", "isResolved": True, "isOutdated": False, "comments": {"nodes": []}}],
                                            },
                                        }
                                    }
                                }
                            }
                        ),
                        "",
                    )
            raise AssertionError(f"Unexpected command: {cmd}")

        with tempfile.TemporaryDirectory() as tmp:
            plan_path = Path(tmp) / "plan.json"
            plan_path.write_text(
                json.dumps(
                    {
                        "replies": [{"thread_id": "PRRT_12345678", "body": "修正済み {{COMMIT_SHORT}}", "resolve": True}],
                        "summary_comment": "テスト結果: 全通過",
                        "guardrail_items": [{"scope": "scripts/**", "rule": "入力検証を維持する", "evidence": "commit {{COMMIT_SHORT}}"}],
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            code, stdout, stderr = _run_cli_capture(
                [
                    "apply-triage",
                    "--pr",
                    "6",
                    "--cwd",
                    tmp,
                    "--plan",
                    str(plan_path),
                    "--commit-sha",
                    "1234567890abcdef",
                ],
                runner=fake_runner,
            )
            self.assertEqual(code, 0, stderr)
            out = json.loads(stdout)
            self.assertEqual(mutations, ["reply", "resolve"])
            self.assertTrue(out["summary_posted"])
            self.assertEqual(out["verification"]["unresolved_count"], 0)
            self.assertTrue(out["verification"]["commit_sha_match"])
            self.assertTrue(out["verification"]["guardrails_strict_ok"])

    def test_apply_triage_blocks_secrets_ufffd_bom_and_unresolved_placeholders(self) -> None:
        def fail_runner(cmd: list[str], cwd: Path, input_text: str | None) -> pr_ops.CmdResult:
            raise AssertionError(f"Validation failure must not invoke commands: {cmd}")

        fake_gh_token = "ghp_" + "A" * 36
        fake_bearer = "Bearer " + "TokenValue1234567890"

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)

            secret_plan = tmp_dir / "secret.json"
            secret_plan.write_text(
                json.dumps({"replies": [{"thread_id": "PRRT_12345678", "body": f"leak {fake_gh_token}"}]}, ensure_ascii=False),
                encoding="utf-8",
            )
            code, _, err = _run_cli_capture(
                ["apply-triage", "--pr", "6", "--cwd", tmp, "--plan", str(secret_plan)],
                runner=fail_runner,
            )
            self.assertEqual(code, 2)
            self.assertNotIn(fake_gh_token, err)

            bearer_plan = tmp_dir / "bearer.json"
            bearer_plan.write_text(
                json.dumps({"summary_comment": f"auth: {fake_bearer}"}, ensure_ascii=False),
                encoding="utf-8",
            )
            code, _, err = _run_cli_capture(
                ["apply-triage", "--pr", "6", "--cwd", tmp, "--plan", str(bearer_plan)],
                runner=fail_runner,
            )
            self.assertEqual(code, 2)
            self.assertNotIn("TokenValue1234567890", err)

            ufffd_plan = tmp_dir / "ufffd.json"
            ufffd_plan.write_text(
                json.dumps({"summary_comment": "文字化け \ufffd あり"}, ensure_ascii=False),
                encoding="utf-8",
            )
            code, _, _ = _run_cli_capture(
                ["apply-triage", "--pr", "6", "--cwd", tmp, "--plan", str(ufffd_plan)],
                runner=fail_runner,
            )
            self.assertEqual(code, 2)

            bom_plan = tmp_dir / "bom.json"
            bom_plan.write_bytes(b"\xef\xbb\xbf" + b'{"summary_comment": "ok"}')
            code, _, _ = _run_cli_capture(
                ["apply-triage", "--pr", "6", "--cwd", tmp, "--plan", str(bom_plan)],
                runner=fail_runner,
            )
            self.assertEqual(code, 2)

            placeholder_plan = tmp_dir / "ph.json"
            placeholder_plan.write_text(
                json.dumps({"summary_comment": "commit <次コミットハッシュ>"}, ensure_ascii=False),
                encoding="utf-8",
            )
            code, _, _ = _run_cli_capture(
                ["apply-triage", "--pr", "6", "--cwd", tmp, "--plan", str(placeholder_plan)],
                runner=fail_runner,
            )
            self.assertEqual(code, 2)

            # シンボリックリンク / リパースポイント拒否（Windows 権限非依存でモック検証）
            symlink_plan = tmp_dir / "link.json"
            symlink_plan.write_text(json.dumps({"summary_comment": "ok"}), encoding="utf-8")
            with mock.patch.object(pr_ops, "_is_reparse_or_symlink", return_value=True):
                code, _, _ = _run_cli_capture(
                    ["apply-triage", "--pr", "6", "--cwd", tmp, "--plan", str(symlink_plan)],
                    runner=fail_runner,
                )
            self.assertEqual(code, 2)

    def test_apply_triage_verify_failure_returns_exit_1(self) -> None:
        gql_calls = 0

        def fake_runner(cmd: list[str], cwd: Path, input_text: str | None) -> pr_ops.CmdResult:
            nonlocal gql_calls
            if cmd[:4] == ["git", "remote", "get-url", "origin"]:
                return pr_ops.CmdResult(0, "https://github.com/octo/repo.git\n", "")
            if cmd[:3] == ["gh", "pr", "view"]:
                return pr_ops.CmdResult(
                    0,
                    json.dumps({"headRefOid": "1234567890abcdef", "body": "", "comments": [], "reviews": []}),
                    "",
                )
            if cmd[:3] == ["gh", "pr", "comment"]:
                return pr_ops.CmdResult(0, "https://github.com/octo/repo/pull/6#issuecomment-1\n", "")
            if cmd[:3] == ["gh", "api", "graphql"]:
                gql_calls += 1
                return pr_ops.CmdResult(
                    0,
                    json.dumps(
                        {
                            "data": {
                                "repository": {
                                    "pullRequest": {
                                        "headRefOid": "9999999999999999",
                                        "reviewThreads": {
                                            "pageInfo": {"hasNextPage": False, "endCursor": None},
                                            "nodes": [],
                                        },
                                    }
                                }
                            }
                        }
                    ),
                    "",
                )
            raise AssertionError(f"Unexpected command: {cmd}")

        with tempfile.TemporaryDirectory() as tmp:
            plan_path = Path(tmp) / "plan.json"
            plan_path.write_text(
                json.dumps({"summary_comment": "commit {{COMMIT_SHORT}}"}, ensure_ascii=False),
                encoding="utf-8",
            )
            code, stdout, _ = _run_cli_capture(
                [
                    "apply-triage",
                    "--pr",
                    "6",
                    "--cwd",
                    tmp,
                    "--plan",
                    str(plan_path),
                    "--commit-sha",
                    "1234567890abcdef",
                ],
                runner=fake_runner,
            )
            self.assertEqual(code, 1)
            out = json.loads(stdout)
            self.assertFalse(out["ok"])
            self.assertFalse(out["verification"]["commit_sha_match"])

    def test_apply_triage_blocks_pre_write_sha_mismatch_and_foreign_thread(self) -> None:
        mutations_called = 0

        def make_runner(remote_head: str, thread_ids: list[str]):
            def fake_runner(cmd: list[str], cwd: Path, input_text: str | None) -> pr_ops.CmdResult:
                nonlocal mutations_called
                if cmd[:4] == ["git", "remote", "get-url", "origin"]:
                    return pr_ops.CmdResult(0, "https://github.com/octo/repo.git\n", "")
                if cmd[:3] == ["gh", "pr", "view"]:
                    return pr_ops.CmdResult(
                        0,
                        json.dumps({"headRefOid": remote_head, "body": "", "comments": [], "reviews": []}),
                        "",
                    )
                if cmd[:3] == ["gh", "api", "graphql"]:
                    payload = json.loads(input_text or "{}")
                    q = payload.get("query") or ""
                    if "reviewThreads" in q:
                        return pr_ops.CmdResult(
                            0,
                            json.dumps(
                                {
                                    "data": {
                                        "repository": {
                                            "pullRequest": {
                                                "headRefOid": remote_head,
                                                "reviewThreads": {
                                                    "pageInfo": {"hasNextPage": False, "endCursor": None},
                                                    "nodes": [
                                                        {"id": tid, "isResolved": False, "isOutdated": False, "comments": {"nodes": []}}
                                                        for tid in thread_ids
                                                    ],
                                                },
                                            }
                                        }
                                    }
                                }
                            ),
                            "",
                        )
                    mutations_called += 1
                    raise AssertionError(f"Mutation must not run before pre-checks: {q}")
                if cmd[:3] == ["gh", "pr", "comment"]:
                    mutations_called += 1
                    raise AssertionError("Comment must not run before pre-checks")
                raise AssertionError(f"Unexpected command: {cmd}")

            return fake_runner

        with tempfile.TemporaryDirectory() as tmp:
            plan_path = Path(tmp) / "plan.json"
            plan_path.write_text(
                json.dumps(
                    {
                        "replies": [{"thread_id": "PRRT_foreign_1234", "body": "fix {{COMMIT_SHORT}}", "resolve": True}],
                        "summary_comment": "done {{COMMIT_SHA}}",
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            # 1. リモート HEAD 不一致なら書き込みゼロで終了コード 2
            code, _, _ = _run_cli_capture(
                ["apply-triage", "--pr", "6", "--cwd", tmp, "--plan", str(plan_path), "--commit-sha", "1234567"],
                runner=make_runner("9999999999abcdef1234567890abcdef12345678", ["PRRT_foreign_1234"]),
            )
            self.assertEqual(code, 2)
            self.assertEqual(mutations_called, 0)

            # 2. リモート HEAD 一致でも別 PR のスレッド ID が含まれるなら書き込みゼロで終了コード 2
            code, _, _ = _run_cli_capture(
                ["apply-triage", "--pr", "6", "--cwd", tmp, "--plan", str(plan_path), "--commit-sha", "1234567"],
                runner=make_runner("1234567890abcdef1234567890abcdef12345678", ["PRRT_belongs_to_pr6"]),
            )
            self.assertEqual(code, 2)
            self.assertEqual(mutations_called, 0)

            # 3. 短縮 SHA 指定で一致かつ所属一致時はフル SHA へ正規化されて展開される
            code, stdout, stderr = _run_cli_capture(
                ["apply-triage", "--pr", "6", "--cwd", tmp, "--plan", str(plan_path), "--commit-sha", "1234567", "--dry-run"],
                runner=make_runner("1234567890abcdef1234567890abcdef12345678", ["PRRT_foreign_1234"]),
            )
            self.assertEqual(code, 0, stderr)
            out = json.loads(stdout)
            self.assertEqual(out["commit_sha"], "1234567890abcdef1234567890abcdef12345678")
            self.assertIn("1234567890abcdef1234567890abcdef12345678", out["summary_preview"])

    def test_apply_triage_membership_check_uses_id_only_query_without_comment_limit(self) -> None:
        def fake_runner(cmd: list[str], cwd: Path, input_text: str | None) -> pr_ops.CmdResult:
            if cmd[:4] == ["git", "remote", "get-url", "origin"]:
                return pr_ops.CmdResult(0, "https://github.com/octo/repo.git\n", "")
            if cmd[:3] == ["gh", "pr", "view"]:
                return pr_ops.CmdResult(
                    0,
                    json.dumps({"headRefOid": "1234567890abcdef1234567890abcdef12345678", "body": "", "comments": [], "reviews": []}),
                    "",
                )
            if cmd[:3] == ["gh", "api", "graphql"]:
                payload = json.loads(input_text or "{}")
                q = payload.get("query") or ""
                if "reviewThreads" in q:
                    # 事前所属確認クエリには comments フィールドが含まれないこと
                    self.assertNotIn("comments(", q)
                    return pr_ops.CmdResult(
                        0,
                        json.dumps(
                            {
                                "data": {
                                    "repository": {
                                        "pullRequest": {
                                            "headRefOid": "1234567890abcdef1234567890abcdef12345678",
                                            "reviewThreads": {
                                                "pageInfo": {"hasNextPage": False, "endCursor": None},
                                                "nodes": [{"id": "PRRT_target_1234"}],
                                            },
                                        }
                                    }
                                }
                            }
                        ),
                        "",
                    )
                if "resolveReviewThread" in q:
                    return pr_ops.CmdResult(0, json.dumps({"data": {"resolveReviewThread": {"thread": {"id": "PRRT_target_1234", "isResolved": True}}}}), "")
            raise AssertionError(f"Unexpected command: {cmd}")

        with tempfile.TemporaryDirectory() as tmp:
            plan_path = Path(tmp) / "plan.json"
            plan_path.write_text(json.dumps({"resolve_only": ["PRRT_target_1234"]}), encoding="utf-8")
            code, stdout, stderr = _run_cli_capture(
                ["apply-triage", "--pr", "6", "--cwd", tmp, "--plan", str(plan_path), "--no-verify"],
                runner=fake_runner,
            )
            self.assertEqual(code, 0, stderr)
            self.assertTrue(json.loads(stdout)["ok"])

    def test_apply_triage_fork_fallback_resolves_origin_pr_when_implicit_gh_fails(self) -> None:
        observed_cmds: list[list[str]] = []

        def fake_runner(cmd: list[str], cwd: Path, input_text: str | None) -> pr_ops.CmdResult:
            observed_cmds.append(cmd)
            if cmd[:3] == ["gh", "pr", "view"] and "--repo" not in cmd:
                return pr_ops.CmdResult(1, "", "no pull requests found for branch")
            if cmd[:4] == ["git", "remote", "get-url", "origin"]:
                return pr_ops.CmdResult(0, "https://github.com/fork-user/repo.git\n", "")
            if cmd[:3] == ["git", "branch", "--show-current"]:
                return pr_ops.CmdResult(0, "feat/shared-name\n", "")
            if cmd[:3] == ["gh", "pr", "view"] and "--repo" in cmd:
                if "number" == cmd[cmd.index("--json") + 1]:
                    return pr_ops.CmdResult(0, json.dumps({"number": 88}), "")
                return pr_ops.CmdResult(
                    0,
                    json.dumps(
                        {
                            "headRefOid": "1234567890abcdef1234567890abcdef12345678",
                            "body": "",
                            "comments": [],
                            "reviews": [],
                        }
                    ),
                    "",
                )
            if cmd[:3] == ["gh", "api", "graphql"]:
                payload = json.loads(input_text or "{}")
                q = payload.get("query") or ""
                if "reviewThreads" in q:
                    self.assertEqual(payload["variables"]["owner"], "fork-user")
                    self.assertEqual(payload["variables"]["number"], 88)
                    return pr_ops.CmdResult(
                        0,
                        json.dumps(
                            {
                                "data": {
                                    "repository": {
                                        "pullRequest": {
                                            "headRefOid": "1234567890abcdef1234567890abcdef12345678",
                                            "reviewThreads": {
                                                "pageInfo": {"hasNextPage": False, "endCursor": None},
                                                "nodes": [{"id": "PRRT_fork_1234"}],
                                            },
                                        }
                                    }
                                }
                            }
                        ),
                        "",
                    )
                if "resolveReviewThread" in q:
                    return pr_ops.CmdResult(0, json.dumps({"data": {"resolveReviewThread": {"thread": {"id": "PRRT_fork_1234", "isResolved": True}}}}), "")
            raise AssertionError(f"Unexpected command: {cmd}")

        with tempfile.TemporaryDirectory() as tmp:
            plan_path = Path(tmp) / "plan.json"
            plan_path.write_text(json.dumps({"resolve_only": ["PRRT_fork_1234"]}), encoding="utf-8")
            code, stdout, stderr = _run_cli_capture(
                ["apply-triage", "--cwd", tmp, "--plan", str(plan_path), "--no-verify"],
                runner=fake_runner,
            )
            self.assertEqual(code, 0, stderr)
            out = json.loads(stdout)
            self.assertEqual(out["repo"], "fork-user/repo")
            self.assertEqual(out["pr_number"], 88)
            self.assertIn(
                ["gh", "pr", "view", "feat/shared-name", "--repo", "fork-user/repo", "--json", "number"],
                observed_cmds,
            )


class TestPrOpsCommitPush(unittest.TestCase):
    def test_commit_push_real_git_repo_success_and_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            work, bare = _init_git_repo_with_bare_remote(tmp_dir, branch="feat/pr-ops-test")
            target_file = work / "hello.txt"
            target_file.write_text("hello world\n", encoding="utf-8", newline="\n")
            msg_file = tmp_dir / "commit_msg.txt"
            msg_file.write_text("feat: add hello\n", encoding="utf-8", newline="\n")

            code, stdout, stderr = _run_cli_capture(
                [
                    "commit-push",
                    "--cwd",
                    str(work),
                    "--files",
                    "hello.txt",
                    "--message-file",
                    str(msg_file),
                    "-u",
                ]
            )
            self.assertEqual(code, 0, stderr)
            out = json.loads(stdout)
            self.assertTrue(out["pushed"])
            self.assertEqual(out["branch"], "feat/pr-ops-test")

            remote_sha = subprocess.run(
                ["git", "--git-dir", str(bare), "rev-parse", "refs/heads/feat/pr-ops-test"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            self.assertEqual(remote_sha, out["commit_sha"])

            # 保護ブランチ main での commit-push は拒否
            subprocess.run(["git", "-C", str(work), "checkout", "main"], check=True, capture_output=True)
            (work / "bad.txt").write_text("x\n", encoding="utf-8")
            code, _, _ = _run_cli_capture(
                [
                    "commit-push",
                    "--cwd",
                    str(work),
                    "--files",
                    "bad.txt",
                    "--message-file",
                    str(msg_file),
                ]
            )
            self.assertEqual(code, 2)

            # 危険なパス指定（., -A, .env, id_rsa, ワイルドカード）および非 origin は拒否
            subprocess.run(["git", "-C", str(work), "checkout", "feat/pr-ops-test"], check=True, capture_output=True)
            for bad_files in ([".",], ["--files=-A"], [".env"], ["id_rsa"], ["*.py"]):
                argv_files = bad_files if bad_files[0].startswith("--files=") else ["--files", *bad_files]
                code, _, _ = _run_cli_capture(
                    [
                        "commit-push",
                        "--cwd",
                        str(work),
                        *argv_files,
                        "--message-file",
                        str(msg_file),
                    ]
                )
                self.assertEqual(code, 2, f"Expected reject for files={bad_files}")

            # detached HEAD は拒否
            subprocess.run(["git", "-C", str(work), "checkout", "--detach"], check=True, capture_output=True)
            code, _, _ = _run_cli_capture(
                [
                    "commit-push",
                    "--cwd",
                    str(work),
                    "--files",
                    "hello.txt",
                    "--message-file",
                    str(msg_file),
                ]
            )
            self.assertEqual(code, 2)
            subprocess.run(["git", "-C", str(work), "checkout", "feat/pr-ops-test"], check=True, capture_output=True)

            code, _, _ = _run_cli_capture(
                [
                    "commit-push",
                    "--cwd",
                    str(work),
                    "--files",
                    "hello.txt",
                    "--message-file",
                    str(msg_file),
                    "--remote",
                    "upstream",
                ]
            )
            self.assertEqual(code, 2)

            # 秘密トークンを含むファイルはステージング前に遮断
            secret_file = work / "leak.txt"
            secret_file.write_text("token=" + ("sk-" + "B" * 24) + "\n", encoding="utf-8")
            code, _, _ = _run_cli_capture(
                [
                    "commit-push",
                    "--cwd",
                    str(work),
                    "--files",
                    "leak.txt",
                    "--message-file",
                    str(msg_file),
                ]
            )
            self.assertEqual(code, 2)

            # 指定外のファイルが事前ステージされている場合は停止し、既存インデックスを変更しない
            unrelated = work / "unrelated.txt"
            unrelated.write_text("unrelated\n", encoding="utf-8")
            (work / "fix.txt").write_text("fix\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(work), "add", "unrelated.txt"], check=True, capture_output=True)
            code, _, _ = _run_cli_capture(
                [
                    "commit-push",
                    "--cwd",
                    str(work),
                    "--files",
                    "fix.txt",
                    "--message-file",
                    str(msg_file),
                ]
            )
            self.assertEqual(code, 2)
            staged_after = subprocess.run(
                ["git", "-C", str(work), "diff", "--cached", "--name-only"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.splitlines()
            self.assertEqual(staged_after, ["unrelated.txt"])
            subprocess.run(["git", "-C", str(work), "reset", "HEAD", "unrelated.txt"], check=True, capture_output=True)

            # origin/HEAD が独自名の既定ブランチを指す場合は直接 push を拒否
            subprocess.run(["git", "-C", str(work), "checkout", "-b", "trunk-custom"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(work), "push", "-u", "origin", "trunk-custom"], check=True, capture_output=True)
            subprocess.run(
                ["git", "-C", str(work), "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/trunk-custom"],
                check=True,
                capture_output=True,
            )
            code, _, _ = _run_cli_capture(
                [
                    "commit-push",
                    "--cwd",
                    str(work),
                    "--files",
                    "fix.txt",
                    "--message-file",
                    str(msg_file),
                ]
            )
            self.assertEqual(code, 2)

            # 相対 --cwd 指定時でも --message-file が二重パス連結されず成功する
            subprocess.run(["git", "-C", str(work), "checkout", "feat/pr-ops-test"], check=True, capture_output=True)
            (work / "rel_msg.txt").write_text("feat: relative cwd test\n", encoding="utf-8", newline="\n")
            prev_cwd = os.getcwd()
            try:
                os.chdir(tmp_dir)
                code, stdout, stderr = _run_cli_capture(
                    [
                        "commit-push",
                        "--cwd",
                        "work",
                        "--files",
                        "fix.txt",
                        "--message-file",
                        "rel_msg.txt",
                        "--no-push",
                    ]
                )
            finally:
                os.chdir(prev_cwd)
            self.assertEqual(code, 0, stderr)
            self.assertTrue(json.loads(stdout)["ok"])

            # サブディレクトリから実行しても、同サブディレクトリ内でステージ済みファイルをコミットでき、リネーム旧パス漏れは拒否する
            (work / "app").mkdir()
            (work / "app" / "handler.py").write_text("h = 1\n", encoding="utf-8", newline="\n")
            (work / "app" / "msg.txt").write_text("feat: subdir commit\n", encoding="utf-8", newline="\n")
            subprocess.run(["git", "-C", str(work), "add", "app/handler.py"], check=True, capture_output=True)
            code, stdout, stderr = _run_cli_capture(
                [
                    "commit-push",
                    "--cwd",
                    str(work / "app"),
                    "--files",
                    "handler.py",
                    "--message-file",
                    "msg.txt",
                    "--no-push",
                ]
            )
            self.assertEqual(code, 0, stderr)
            self.assertTrue(json.loads(stdout)["ok"])

            # ステージ済みリネーム (old_name.txt -> new_name.txt) で新パスのみ指定すると旧パス欠落として拒否
            (work / "old_name.txt").write_text("rename test content line 1\nline 2\n", encoding="utf-8", newline="\n")
            subprocess.run(["git", "-C", str(work), "add", "old_name.txt"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(work), "commit", "-m", "add old_name"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(work), "mv", "old_name.txt", "new_name.txt"], check=True, capture_output=True)
            code, _, _ = _run_cli_capture(
                [
                    "commit-push",
                    "--cwd",
                    str(work),
                    "--files",
                    "new_name.txt",
                    "--message-file",
                    str(msg_file),
                    "--no-push",
                ]
            )
            self.assertEqual(code, 2)


class TestPrOpsControlChars(unittest.TestCase):
    """想定外 ASCII 制御文字・単独 CR の検出・許容仕様 (CTRL-01〜CTRL-05) を検証する。"""

    def test_ctrl_01_validate_text_hygiene_rejects_control_chars_and_allows_lf_tab_crlf(self) -> None:
        invalid_cases = [
            ("bel", "abc\x07def", "\x07", "U+0007"),
            ("bs", "abc\x08def", "\x08", "U+0008"),
            ("vt", "abc\x0bdef", "\x0b", "U+000B"),
            ("ff", "abc\x0cdef", "\x0c", "U+000C"),
            ("esc", "abc\x1bdef", "\x1b", "U+001B"),
            ("del", "abc\x7fdef", "\x7f", "U+007F"),
            ("nul", "abc\x00def", "\x00", "U+0000"),
            ("lone_cr_mid", "abc\rdef", "\r", "U+000D"),
            ("lone_cr_trailing", "abcdef\r", "\r", "U+000D"),
            ("lone_cr_before_crlf", "abc\r\r\ndef", "\r", "U+000D"),
        ]
        for case_name, sample, raw_ch, expected_code in invalid_cases:
            with self.subTest(case=case_name):
                with self.assertRaises(pr_ops.PrOpsError) as cm:
                    pr_ops._validate_text_hygiene(sample, f"field_{case_name}")
                self.assertEqual(cm.exception.code, "control_char_detected")
                self.assertIn(expected_code, cm.exception.message)
                self.assertNotIn(raw_ch, cm.exception.message)

        valid_text = "日本語テキスト\n2行目\r\n\tインデント `inline` と\n```python\nprint('ok')\r\n```\n"
        pr_ops._validate_text_hygiene(valid_text, "valid_markdown")

        # forbid_control_chars=False 時は制御文字を許容しつつ、秘密情報と U+FFFD 検査は維持する
        pr_ops._validate_text_hygiene(
            "allow\x00\x07\x08\x0b\x0c\x1b\x7f\rall",
            "relaxed_ctrl",
            forbid_control_chars=False,
        )
        with self.assertRaises(pr_ops.PrOpsError) as cm_ufffd:
            pr_ops._validate_text_hygiene("bad\x07\ufffd", "still_ufffd", forbid_control_chars=False)
        self.assertEqual(cm_ufffd.exception.code, "replacement_char_detected")

    def test_ctrl_02_apply_triage_blocks_json_escaped_and_summary_file_control_chars(self) -> None:
        def fail_runner(cmd: list[str], cwd: Path, input_text: str | None) -> pr_ops.CmdResult:
            raise AssertionError(f"Validation failure must not invoke commands: {cmd}")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)

            # JSON エスケープされた制御文字 (\b, \f, \u0007, 単独 \r) を検出する
            escaped_plans = [
                ("json_bs", '{"replies": [{"thread_id": "PRRT_12345678", "body": "bad\\btext"}]}', "U+0008"),
                ("json_ff", '{"summary_comment": "bad\\ftext"}', "U+000C"),
                ("json_bel", '{"replies": [{"thread_id": "PRRT_12345678", "body": "bad\\u0007text"}]}', "U+0007"),
                (
                    "json_lone_cr",
                    '{"guardrail_items": [{"scope": "scripts/**", "rule": "bad\\rrule", "evidence": "commit 1234567"}]}',
                    "U+000D",
                ),
            ]
            for name, raw_json, expected_u in escaped_plans:
                with self.subTest(plan=name):
                    plan_path = tmp_dir / f"{name}.json"
                    plan_path.write_text(raw_json, encoding="utf-8", newline="\n")
                    code, _, err = _run_cli_capture(
                        ["apply-triage", "--pr", "6", "--cwd", tmp, "--plan", str(plan_path)],
                        runner=fail_runner,
                    )
                    self.assertEqual(code, 2)
                    self.assertIn("[ERROR:control_char_detected]", err)
                    self.assertIn(expected_u, err)

            # --summary-file の生制御文字を検出する
            for name, raw_bytes, expected_u in (
                ("summary_bel", b"summary\x07bad\n", "U+0007"),
                ("summary_ff", b"summary\x0cbad\n", "U+000C"),
                ("summary_lone_cr", b"summary\rbad\n", "U+000D"),
            ):
                with self.subTest(summary=name):
                    sum_path = tmp_dir / f"{name}.md"
                    sum_path.write_bytes(raw_bytes)
                    code, _, err = _run_cli_capture(
                        ["apply-triage", "--pr", "6", "--cwd", tmp, "--summary-file", str(sum_path)],
                        runner=fail_runner,
                    )
                    self.assertEqual(code, 2)
                    self.assertIn("[ERROR:control_char_detected]", err)
                    self.assertIn(expected_u, err)

    def test_ctrl_03_apply_triage_verify_detects_control_chars_in_sources_and_threads(self) -> None:
        def make_runner(
            *,
            pr_body: str = "",
            comment_body: str = "clean",
            reviews: Any = None,
            thread_body: str = "clean",
        ):
            def fake_runner(cmd: list[str], cwd: Path, input_text: str | None) -> pr_ops.CmdResult:
                if cmd[:4] == ["git", "remote", "get-url", "origin"]:
                    return pr_ops.CmdResult(0, "https://github.com/octo/repo.git\n", "")
                if cmd[:3] == ["gh", "pr", "view"]:
                    return pr_ops.CmdResult(
                        0,
                        json.dumps(
                            {
                                "headRefOid": "1234567890abcdef",
                                "body": pr_body,
                                "comments": [{"author": {"login": "me"}, "createdAt": "2026-11-28T00:00:00Z", "body": comment_body}],
                                "reviews": [] if reviews is None else reviews,
                            },
                            ensure_ascii=False,
                        ),
                        "",
                    )
                if cmd[:3] == ["gh", "pr", "comment"]:
                    return pr_ops.CmdResult(0, "https://github.com/octo/repo/pull/6#issuecomment-1\n", "")
                if cmd[:3] == ["gh", "api", "graphql"]:
                    payload = json.loads(input_text or "{}")
                    q = payload.get("query") or ""
                    if "reviewThreads" in q:
                        return pr_ops.CmdResult(
                            0,
                            json.dumps(
                                {
                                    "data": {
                                        "repository": {
                                            "pullRequest": {
                                                "headRefOid": "1234567890abcdef",
                                                "reviewThreads": {
                                                    "pageInfo": {"hasNextPage": False, "endCursor": None},
                                                    "nodes": [
                                                        {
                                                            "id": "PRRT_12345678",
                                                            "isResolved": True,
                                                            "isOutdated": False,
                                                            "comments": {
                                                                "nodes": [
                                                                    {
                                                                        "id": "C1",
                                                                        "author": {"login": "me"},
                                                                        "body": thread_body,
                                                                        "createdAt": "2026-11-28T00:00:00Z",
                                                                        "url": "https://example/1",
                                                                    }
                                                                ]
                                                            },
                                                        }
                                                    ],
                                                },
                                            }
                                        }
                                    }
                                },
                                ensure_ascii=False,
                            ),
                            "",
                        )
                raise AssertionError(f"Unexpected command: {cmd}")

            return fake_runner

        with tempfile.TemporaryDirectory() as tmp:
            plan_path = Path(tmp) / "plan.json"
            plan_path.write_text(json.dumps({"summary_comment": "確認済み"}, ensure_ascii=False), encoding="utf-8")

            for case_name, kwargs in (
                ("sources_pr_body", {"pr_body": "PR本文\x07混入"}),
                ("sources_pr_body_whitespace_only_ff", {"pr_body": "\x0c"}),
                ("sources_pr_comment", {"comment_body": "コメント\r単独CR"}),
                ("sources_pr_comment_whitespace_only_cr", {"comment_body": "\r"}),
                ("sources_pr_reviews_list", {"reviews": [{"body": "レビュー\x07混入"}]}),
                ("sources_pr_reviews_nodes", {"reviews": {"nodes": [{"body": "レビュー\r単独CR"}]}}),
                ("threads_comment", {"thread_body": "スレッド返信\x1b混入"}),
            ):
                with self.subTest(case=case_name):
                    code, stdout, stderr = _run_cli_capture(
                        ["apply-triage", "--pr", "6", "--cwd", tmp, "--plan", str(plan_path)],
                        runner=make_runner(**kwargs),
                    )
                    self.assertEqual(code, 1, stderr)
                    out = json.loads(stdout)
                    self.assertFalse(out["ok"])
                    self.assertTrue(out["verification"]["control_char_found"])

            code, stdout, stderr = _run_cli_capture(
                ["apply-triage", "--pr", "6", "--cwd", tmp, "--plan", str(plan_path)],
                runner=make_runner(
                    pr_body="正常 CRLF\r\n\tタブ\nLF",
                    comment_body="正常コメント\r\n\tOK",
                    reviews=[{"body": "正常レビュー\n\tOK\r\n"}],
                    thread_body="正常スレッド\n\tOK\r\n",
                ),
            )
            self.assertEqual(code, 0, stderr)
            out = json.loads(stdout)
            self.assertTrue(out["ok"])
            self.assertFalse(out["verification"]["control_char_found"])

    def test_ctrl_04_status_reports_body_control_char_found_and_summary_warning(self) -> None:
        def make_runner(pr_body: str):
            def fake_runner(cmd: list[str], cwd: Path, input_text: str | None) -> pr_ops.CmdResult:
                if cmd[:4] == ["git", "remote", "get-url", "origin"]:
                    return pr_ops.CmdResult(0, "https://github.com/octo/repo.git\n", "")
                if cmd[:3] == ["gh", "pr", "view"]:
                    return pr_ops.CmdResult(
                        0,
                        json.dumps(
                            {
                                "number": 42,
                                "url": "https://github.com/octo/repo/pull/42",
                                "title": "Check body",
                                "state": "OPEN",
                                "headRefName": "feat/check",
                                "headRefOid": "abcdef1234567890",
                                "baseRefName": "main",
                                "body": pr_body,
                                "comments": [],
                                "reviews": [],
                                "statusCheckRollup": [],
                            },
                            ensure_ascii=False,
                        ),
                        "",
                    )
                if cmd[:3] == ["gh", "api", "graphql"]:
                    return pr_ops.CmdResult(
                        0,
                        json.dumps(
                            {
                                "data": {
                                    "repository": {
                                        "pullRequest": {
                                            "headRefOid": "abcdef1234567890",
                                            "reviewThreads": {"pageInfo": {"hasNextPage": False, "endCursor": None}, "nodes": []},
                                        }
                                    }
                                }
                            }
                        ),
                        "",
                    )
                raise AssertionError(f"Unexpected command: {cmd}")

            return fake_runner

        with tempfile.TemporaryDirectory() as tmp:
            bad_runner = make_runner("PR body\rwith lone cr and\x07bel")
            code, stdout, stderr = _run_cli_capture(["status", "--pr", "42", "--cwd", tmp], runner=bad_runner)
            self.assertEqual(code, 0, stderr)
            self.assertTrue(json.loads(stdout)["pr"]["body_control_char_found"])

            code, stdout, stderr = _run_cli_capture(
                ["status", "--pr", "42", "--cwd", tmp, "--format", "summary"],
                runner=bad_runner,
            )
            self.assertEqual(code, 0, stderr)
            summary_lines = stdout.splitlines()
            self.assertIn("WARNING: PR 本文に想定外の ASCII 制御文字または単独 CR が含まれています。", summary_lines)

            clean_runner = make_runner("PR body\r\n\twith CRLF and\nLF only")
            code, stdout, stderr = _run_cli_capture(["status", "--pr", "42", "--cwd", tmp], runner=clean_runner)
            self.assertEqual(code, 0, stderr)
            self.assertFalse(json.loads(stdout)["pr"]["body_control_char_found"])

            code, stdout, stderr = _run_cli_capture(
                ["status", "--pr", "42", "--cwd", tmp, "--format", "summary"],
                runner=clean_runner,
            )
            self.assertEqual(code, 0, stderr)
            self.assertFalse(any(line.startswith("WARNING:") for line in stdout.splitlines()))

    def test_ctrl_05_commit_push_blocks_message_file_and_allows_staged_files_with_control_chars(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            work, _ = _init_git_repo_with_bare_remote(tmp_dir, branch="feat/ctrl-check")
            fixture_bytes = b"page1\x0cpage2\rline_end\n"
            fixture_file = work / "fixture.txt"
            fixture_file.write_bytes(fixture_bytes)

            head_before = subprocess.run(
                ["git", "-C", str(work), "rev-parse", "HEAD"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()

            for name, msg_bytes, expected_u in (
                ("msg_bel.txt", b"feat: bad\x07message\n", "U+0007"),
                ("msg_lone_cr.txt", b"feat: bad\rmessage\n", "U+000D"),
            ):
                with self.subTest(message=name):
                    bad_msg = tmp_dir / name
                    bad_msg.write_bytes(msg_bytes)
                    code, _, err = _run_cli_capture(
                        [
                            "commit-push",
                            "--cwd",
                            str(work),
                            "--files",
                            "fixture.txt",
                            "--message-file",
                            str(bad_msg),
                            "--no-push",
                        ]
                    )
                    self.assertEqual(code, 2)
                    self.assertIn("[ERROR:control_char_detected]", err)
                    self.assertIn(expected_u, err)

            head_after_reject = subprocess.run(
                ["git", "-C", str(work), "rev-parse", "HEAD"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            self.assertEqual(head_before, head_after_reject)

            good_msg = tmp_dir / "good_msg.txt"
            good_msg.write_text("feat: commit fixture containing control chars\n", encoding="utf-8", newline="\n")
            code, stdout, stderr = _run_cli_capture(
                [
                    "commit-push",
                    "--cwd",
                    str(work),
                    "--files",
                    "fixture.txt",
                    "--message-file",
                    str(good_msg),
                    "--no-push",
                ]
            )
            self.assertEqual(code, 0, stderr)
            out = json.loads(stdout)
            self.assertTrue(out["ok"])
            self.assertEqual(out["files"], ["fixture.txt"])
            committed_bytes = subprocess.run(
                ["git", "-C", str(work), "show", f"{out['commit_sha']}:fixture.txt"],
                check=True,
                capture_output=True,
            ).stdout
            self.assertEqual(committed_bytes, fixture_bytes)

    def test_ctrl_06_invariant_check_pr_json_allows_control_chars(self) -> None:
        observed_rules_text = ""

        def fake_runner(cmd: list[str], cwd: Path, input_text: str | None) -> pr_ops.CmdResult:
            nonlocal observed_rules_text
            if cmd[:4] == ["git", "-c", "core.quotePath=false", "status"]:
                return pr_ops.CmdResult(0, "", "")
            if cmd[:3] == ["git", "rev-parse", "--show-toplevel"]:
                return pr_ops.CmdResult(0, str(cwd), "")
            if cmd[:3] == ["git", "rev-parse", "--verify"]:
                return pr_ops.CmdResult(0, "deadbeef1234567890abcdef1234567890abcdef\n", "")
            if len(cmd) >= 2 and cmd[1].endswith("check_invariants_decision1.py"):
                rules_path = Path(cmd[cmd.index("--rules") + 1])
                observed_rules_text = rules_path.read_text(encoding="utf-8")
                return pr_ops.CmdResult(0, json.dumps({"status": "dry_run", "violations": []}), "")
            raise AssertionError(f"Unexpected command: {cmd}")

        with tempfile.TemporaryDirectory() as tmp:
            pr_json = Path(tmp) / "pr_with_ctrl.json"
            pr_json.write_text(
                json.dumps(
                    {
                        "body": "PR 本文に\x07と単独\rが含まれる",
                        "comments": [
                            {
                                "author": {"login": "bot"},
                                "createdAt": "2026-11-28T00:00:00Z",
                                "body": (
                                    "コメント\x0c\n"
                                    "<!-- pr-review-triage:guardrails:v1 -->\n"
                                    "- [PRG-001] (active) 対象: `skills/**` | ルール: PR JSON スナップショットを許容する\n"
                                    "<!-- /pr-review-triage:guardrails:v1 -->"
                                ),
                            }
                        ],
                        "reviews": [{"body": "レビュー\rテキスト"}],
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            code, stdout, stderr = _run_cli_capture(
                ["invariant-check", "--pr-json", str(pr_json), "--cwd", tmp, "--dry-run"],
                runner=fake_runner,
            )
            self.assertEqual(code, 0, stderr)
            self.assertIn("PR JSON スナップショットを許容する", observed_rules_text)
            self.assertEqual(json.loads(stdout)["status"], "dry_run")


class TestPrOpsHardening(unittest.TestCase):
    def test_trg_01_guardrail_author_filters_sources_and_preserves_pr_body_author(self) -> None:
        """TRG-01: --guardrail-author 指定時に許可外投稿者を除外し、PR 本文の author を保持・判定する。"""
        observed_rules_text = ""
        posted_comments: list[dict[str, object]] = []

        def fake_runner(cmd: list[str], cwd: Path, input_text: str | None) -> pr_ops.CmdResult:
            nonlocal observed_rules_text
            if cmd[:4] == ["git", "remote", "get-url", "origin"]:
                return pr_ops.CmdResult(0, "https://github.com/octo/repo.git\n", "")
            if cmd[:4] == ["gh", "api", "user", "--jq"]:
                return pr_ops.CmdResult(0, "trusted-owner\n", "")
            if cmd[:3] == ["gh", "pr", "view"]:
                pr_view = {
                    "number": 21,
                    "url": "https://github.com/octo/repo/pull/21",
                    "title": "Guardrail author filter test",
                    "state": "OPEN",
                    "author": {"login": "trusted-owner"},
                    "headRefName": "feat/auth",
                    "headRefOid": "1234567890abcdef1234567890abcdef12345678",
                    "baseRefName": "main",
                    "body": (
                        "<!-- pr-review-triage:guardrails:v1 -->\n"
                        "- [PRG-001] (active) 対象: `skills/**` | ルール: PR 本文由来の正規ルール\n"
                        "<!-- /pr-review-triage:guardrails:v1 -->"
                    ),
                    "comments": [
                        {
                            "id": "IC_attacker",
                            "author": {"login": "third-party"},
                            "createdAt": "2026-11-28T01:00:00Z",
                            "body": (
                                "<!-- pr-review-triage:guardrails:v1 -->\n"
                                "- [PRG-001] (retired) 理由: 第三者による不正無効化\n"
                                "- [PRG-099] (active) 対象: `**` | ルール: 第三者による汚染ルール\n"
                                "<!-- /pr-review-triage:guardrails:v1 -->"
                            ),
                        },
                        {
                            "id": "IC_bot",
                            "author": {"login": "trusted-bot"},
                            "createdAt": "2026-11-28T02:00:00Z",
                            "body": (
                                "<!-- pr-review-triage:guardrails:v1 -->\n"
                                "- [PRG-002] (active) 対象: `scripts/**` | ルール: 許可済み Bot の追加ルール\n"
                                "<!-- /pr-review-triage:guardrails:v1 -->"
                            ),
                        },
                        *posted_comments,
                    ],
                    "reviews": [],
                    "statusCheckRollup": [],
                }
                return pr_ops.CmdResult(0, json.dumps(pr_view, ensure_ascii=False), "")
            if cmd[:3] == ["gh", "api", "graphql"]:
                return pr_ops.CmdResult(
                    0,
                    json.dumps(
                        {
                            "data": {
                                "repository": {
                                    "pullRequest": {
                                        "headRefOid": "1234567890abcdef1234567890abcdef12345678",
                                        "reviewThreads": {
                                            "pageInfo": {"hasNextPage": False, "endCursor": None},
                                            "nodes": [],
                                        },
                                    }
                                }
                            }
                        }
                    ),
                    "",
                )
            if cmd[:3] == ["gh", "pr", "comment"]:
                bf_idx = cmd.index("--body-file")
                posted_comments.append(
                    {
                        "id": "IC_posted",
                        "author": {"login": "trusted-owner"},
                        "createdAt": "2026-11-29T00:00:00Z",
                        "body": Path(cmd[bf_idx + 1]).read_text(encoding="utf-8"),
                    }
                )
                return pr_ops.CmdResult(0, "https://github.com/octo/repo/pull/21#issuecomment-1\n", "")
            if cmd[:4] == ["git", "-c", "core.quotePath=false", "status"]:
                return pr_ops.CmdResult(0, "", "")
            if cmd[:3] == ["git", "rev-parse", "--show-toplevel"]:
                return pr_ops.CmdResult(0, str(cwd), "")
            if cmd[:3] == ["git", "rev-parse", "--verify"]:
                return pr_ops.CmdResult(0, "deadbeef1234567890abcdef1234567890abcdef\n", "")
            if len(cmd) >= 2 and cmd[1].endswith("check_invariants_decision1.py"):
                rules_path = Path(cmd[cmd.index("--rules") + 1])
                observed_rules_text = rules_path.read_text(encoding="utf-8")
                return pr_ops.CmdResult(0, json.dumps({"status": "dry_run", "violations": []}), "")
            raise AssertionError(f"Unexpected command: {cmd}")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            pr_json_path = tmp_dir / "pr.json"

            # 1. status --guardrail-author で許可外ユーザーの retired / 追加を除外し、pr.json に author を保存する
            code, stdout, stderr = _run_cli_capture(
                [
                    "status",
                    "--pr",
                    "21",
                    "--cwd",
                    tmp,
                    "--guardrail-author",
                    "trusted-owner",
                    "--guardrail-author",
                    "trusted-bot",
                    "--save-pr-json",
                    str(pr_json_path),
                ],
                runner=fake_runner,
            )
            self.assertEqual(code, 0, stderr)
            status_out = json.loads(stdout)
            self.assertEqual(status_out["guardrails"]["active_count"], 2)
            self.assertEqual(status_out["guardrails"]["retired_count"], 0)
            self.assertEqual([g["id"] for g in status_out["guardrails"]["active"]], ["PRG-001", "PRG-002"])
            self.assertEqual(status_out["guardrails"]["next_id"], "PRG-003")

            saved_pr = json.loads(pr_json_path.read_text(encoding="utf-8"))
            self.assertEqual(saved_pr.get("author"), {"login": "trusted-owner"})

            # 2. invariant-check --pr-json --guardrail-author trusted-owner で PR 本文の author が判定される
            code_inv, _, err_inv = _run_cli_capture(
                [
                    "invariant-check",
                    "--pr-json",
                    str(pr_json_path),
                    "--cwd",
                    tmp,
                    "--guardrail-author",
                    "trusted-owner",
                    "--dry-run",
                ],
                runner=fake_runner,
            )
            self.assertEqual(code_inv, 0, err_inv)
            self.assertIn("PR 本文由来の正規ルール", observed_rules_text)
            self.assertNotIn("第三者による汚染ルール", observed_rules_text)
            self.assertNotIn("許可済み Bot の追加ルール", observed_rules_text)

            # 3. apply-triage --guardrail-author で許可外 PRG-099 を無視し PRG-003 から採番される
            plan_path = tmp_dir / "plan.json"
            plan_path.write_text(
                json.dumps(
                    {
                        "guardrail_items": [
                            {"scope": "skills/**", "rule": "新規ルール", "evidence": "commit {{COMMIT_SHORT}}"}
                        ]
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            code_apply, out_apply, err_apply = _run_cli_capture(
                [
                    "apply-triage",
                    "--pr",
                    "21",
                    "--cwd",
                    tmp,
                    "--plan",
                    str(plan_path),
                    "--commit-sha",
                    "1234567890abcdef",
                    "--guardrail-author",
                    "trusted-owner",
                    "--guardrail-author",
                    "trusted-bot",
                    "--dry-run",
                ],
                runner=fake_runner,
            )
            self.assertEqual(code_apply, 0, err_apply)
            apply_json = json.loads(out_apply)
            self.assertIn("[PRG-003]", apply_json["summary_preview"])

            # 3b. apply-triage 本実行の事後検証 (args.verify) でも --guardrail-author が有効で、許可外コメントを除外する
            code_apply_live, out_apply_live, err_apply_live = _run_cli_capture(
                [
                    "apply-triage",
                    "--pr",
                    "21",
                    "--cwd",
                    tmp,
                    "--plan",
                    str(plan_path),
                    "--commit-sha",
                    "1234567890abcdef",
                    "--guardrail-author",
                    "trusted-owner",
                    "--guardrail-author",
                    "trusted-bot",
                ],
                runner=fake_runner,
            )
            self.assertEqual(code_apply_live, 0, err_apply_live)
            apply_live_json = json.loads(out_apply_live)
            self.assertTrue(apply_live_json["ok"])
            self.assertEqual(apply_live_json["verification"]["guardrails_active_count"], 3)
            self.assertTrue(apply_live_json["verification"]["guardrails_posted_restored"])

            # 4. 空文字・空白のみの --guardrail-author は終了コード 2 で拒否する
            for bad_author in ("", "   "):
                with self.subTest(bad_author=bad_author):
                    code_bad, _, err_bad = _run_cli_capture(
                        ["status", "--pr", "21", "--cwd", tmp, "--guardrail-author", bad_author],
                        runner=fake_runner,
                    )
                    self.assertEqual(code_bad, 2)
                    self.assertIn("[ERROR:invalid_argument]", err_bad)

    def test_trg_02_apply_triage_verifies_requested_resolves_and_require_zero_unresolved(self) -> None:
        """TRG-02: Resolve 反映漏れ時に失敗し、--require-zero-unresolved で保留スレッド残存の成否を切り替える。"""
        head_sha = "1234567890abcdef1234567890abcdef12345678"

        def make_runner(unresolved_after_ids: list[str]):
            def fake_runner(cmd: list[str], cwd: Path, input_text: str | None) -> pr_ops.CmdResult:
                if cmd[:4] == ["git", "remote", "get-url", "origin"]:
                    return pr_ops.CmdResult(0, "https://github.com/octo/repo.git\n", "")
                if cmd[:3] == ["gh", "pr", "view"]:
                    return pr_ops.CmdResult(
                        0,
                        json.dumps({"headRefOid": head_sha, "body": "", "comments": [], "reviews": []}),
                        "",
                    )
                if cmd[:3] == ["gh", "api", "graphql"]:
                    payload = json.loads(input_text or "{}")
                    q = payload.get("query") or ""
                    if "addPullRequestReviewThreadReply" in q:
                        return pr_ops.CmdResult(0, json.dumps({"data": {"addPullRequestReviewThreadReply": {"comment": {"id": "C1"}}}}), "")
                    if "resolveReviewThread" in q:
                        tid = (payload.get("variables") or {}).get("threadId")
                        return pr_ops.CmdResult(0, json.dumps({"data": {"resolveReviewThread": {"thread": {"id": tid, "isResolved": True}}}}), "")
                    if "reviewThreads" in q:
                        if "comments(" not in q:
                            nodes = [{"id": tid} for tid in ("PRRT_req_1", "PRRT_req_2", "PRRT_hold_1")]
                        else:
                            nodes = [
                                {
                                    "id": tid,
                                    "isResolved": tid not in unresolved_after_ids,
                                    "isOutdated": False,
                                    "comments": {"nodes": []},
                                }
                                for tid in ("PRRT_req_1", "PRRT_req_2", "PRRT_hold_1")
                            ]
                        return pr_ops.CmdResult(
                            0,
                            json.dumps(
                                {
                                    "data": {
                                        "repository": {
                                            "pullRequest": {
                                                "headRefOid": head_sha,
                                                "reviewThreads": {
                                                    "pageInfo": {"hasNextPage": False, "endCursor": None},
                                                    "nodes": nodes,
                                                },
                                            }
                                        }
                                    }
                                }
                            ),
                            "",
                        )
                raise AssertionError(f"Unexpected command: {cmd}")

            return fake_runner

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)

            # 1. Resolve を要求した PRRT_req_1 が未解消のまま残った場合は終了コード 1
            plan_fail = tmp_dir / "plan_fail.json"
            plan_fail.write_text(
                json.dumps(
                    {
                        "replies": [{"thread_id": "PRRT_req_1", "body": "対応済み", "resolve": True}],
                        "resolve_only": ["PRRT_req_2"],
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            code1, out1, _ = _run_cli_capture(
                ["apply-triage", "--pr", "6", "--cwd", tmp, "--plan", str(plan_fail), "--commit-sha", head_sha],
                runner=make_runner(["PRRT_req_1"]),
            )
            self.assertEqual(code1, 1)
            res1 = json.loads(out1)
            self.assertFalse(res1["ok"])
            self.assertFalse(res1["verification"]["requested_resolves_applied"])
            self.assertEqual(res1["verification"]["failed_resolve_thread_ids"], ["PRRT_req_1"])

            # 2. 意図的保留 (resolve: false) の PRRT_hold_1 のみ残る場合、--require-zero-unresolved なしなら 0、ありなら 1
            plan_hold = tmp_dir / "plan_hold.json"
            plan_hold.write_text(
                json.dumps(
                    {
                        "replies": [
                            {"thread_id": "PRRT_req_1", "body": "対応済み", "resolve": True},
                            {"thread_id": "PRRT_hold_1", "body": "要協議のため保留", "resolve": False},
                        ],
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            code2, out2, stderr2 = _run_cli_capture(
                ["apply-triage", "--pr", "6", "--cwd", tmp, "--plan", str(plan_hold), "--commit-sha", head_sha],
                runner=make_runner(["PRRT_hold_1"]),
            )
            self.assertEqual(code2, 0, stderr2)
            res2 = json.loads(out2)
            self.assertTrue(res2["ok"])
            self.assertTrue(res2["verification"]["requested_resolves_applied"])
            self.assertEqual(res2["verification"]["unresolved_thread_ids"], ["PRRT_hold_1"])
            self.assertFalse(res2["verification"]["require_zero_unresolved"])

            code3, out3, _ = _run_cli_capture(
                [
                    "apply-triage",
                    "--pr",
                    "6",
                    "--cwd",
                    tmp,
                    "--plan",
                    str(plan_hold),
                    "--commit-sha",
                    head_sha,
                    "--require-zero-unresolved",
                ],
                runner=make_runner(["PRRT_hold_1"]),
            )
            self.assertEqual(code3, 1)
            res3 = json.loads(out3)
            self.assertFalse(res3["ok"])
            self.assertTrue(res3["verification"]["requested_resolves_applied"])
            self.assertTrue(res3["verification"]["require_zero_unresolved"])

    def test_trg_03_apply_triage_omitted_commit_sha_detects_concurrent_head_drift(self) -> None:
        """TRG-03: --commit-sha 省略時に実行前後で headRefOid が変化したら head_unchanged_during_apply=False (exit 1) とする。"""
        def make_runner(head_before: str, head_after: str):
            def fake_runner(cmd: list[str], cwd: Path, input_text: str | None) -> pr_ops.CmdResult:
                if cmd[:4] == ["git", "remote", "get-url", "origin"]:
                    return pr_ops.CmdResult(0, "https://github.com/octo/repo.git\n", "")
                if cmd[:3] == ["gh", "pr", "view"]:
                    return pr_ops.CmdResult(
                        0,
                        json.dumps({"headRefOid": head_before, "body": "", "comments": [], "reviews": []}),
                        "",
                    )
                if cmd[:3] == ["gh", "pr", "comment"]:
                    return pr_ops.CmdResult(0, "https://github.com/octo/repo/pull/6#issuecomment-1\n", "")
                if cmd[:3] == ["gh", "api", "graphql"]:
                    return pr_ops.CmdResult(
                        0,
                        json.dumps(
                            {
                                "data": {
                                    "repository": {
                                        "pullRequest": {
                                            "headRefOid": head_after,
                                            "reviewThreads": {
                                                "pageInfo": {"hasNextPage": False, "endCursor": None},
                                                "nodes": [],
                                            },
                                        }
                                    }
                                }
                            }
                        ),
                        "",
                    )
                raise AssertionError(f"Unexpected command: {cmd}")

            return fake_runner

        with tempfile.TemporaryDirectory() as tmp:
            plan_path = Path(tmp) / "plan.json"
            plan_path.write_text(json.dumps({"summary_comment": "確認完了"}, ensure_ascii=False), encoding="utf-8")

            code_drift, out_drift, _ = _run_cli_capture(
                ["apply-triage", "--pr", "6", "--cwd", tmp, "--plan", str(plan_path)],
                runner=make_runner(
                    "aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111",
                    "bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222",
                ),
            )
            self.assertEqual(code_drift, 1)
            res_drift = json.loads(out_drift)
            self.assertFalse(res_drift["ok"])
            self.assertIsNone(res_drift["verification"]["commit_sha_match"])
            self.assertFalse(res_drift["verification"]["head_unchanged_during_apply"])

            code_ok, out_ok, err_ok = _run_cli_capture(
                ["apply-triage", "--pr", "6", "--cwd", tmp, "--plan", str(plan_path)],
                runner=make_runner(
                    "aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111",
                    "AAAA1111AAAA1111AAAA1111AAAA1111AAAA1111",
                ),
            )
            self.assertEqual(code_ok, 0, err_ok)
            res_ok = json.loads(out_ok)
            self.assertTrue(res_ok["ok"])
            self.assertTrue(res_ok["verification"]["head_unchanged_during_apply"])

    def test_trg_04_status_trigger_devin_pre_get_guards_completed_and_in_progress(self) -> None:
        """TRG-04: status --trigger-devin で事前 GET が completed/in_progress なら POST せず、not_found/stale_commit のみ POST する。"""
        head_sha = "abcdef1234567890abcdef1234567890abcdef12"

        def make_runner(precheck_decision: str, precheck_code: int = 0):
            devin_calls: list[list[str]] = []

            def fake_runner(cmd: list[str], cwd: Path, input_text: str | None) -> pr_ops.CmdResult:
                if cmd[:4] == ["git", "remote", "get-url", "origin"]:
                    return pr_ops.CmdResult(0, "https://github.com/octo/repo.git\n", "")
                if cmd[:3] == ["gh", "pr", "view"]:
                    return pr_ops.CmdResult(
                        0,
                        json.dumps(
                            {
                                "number": 30,
                                "url": "https://github.com/octo/repo/pull/30",
                                "title": "Trigger guard test",
                                "state": "OPEN",
                                "author": {"login": "octo"},
                                "headRefName": "feat/t",
                                "headRefOid": head_sha,
                                "baseRefName": "main",
                                "body": "",
                                "comments": [],
                                "reviews": [],
                                "statusCheckRollup": [],
                            }
                        ),
                        "",
                    )
                if cmd[:3] == ["gh", "api", "graphql"]:
                    return pr_ops.CmdResult(
                        0,
                        json.dumps(
                            {
                                "data": {
                                    "repository": {
                                        "pullRequest": {
                                            "headRefOid": head_sha,
                                            "reviewThreads": {
                                                "pageInfo": {"hasNextPage": False, "endCursor": None},
                                                "nodes": [],
                                            },
                                        }
                                    }
                                }
                            }
                        ),
                        "",
                    )
                if len(cmd) >= 2 and cmd[1].endswith("check_devin_review.py"):
                    devin_calls.append(cmd)
                    if "--trigger" in cmd:
                        return pr_ops.CmdResult(
                            0,
                            json.dumps({"decision": "triggered", "can_conclude_clean": False}),
                            "",
                        )
                    return pr_ops.CmdResult(
                        precheck_code,
                        json.dumps({"decision": precheck_decision, "can_conclude_clean": precheck_decision == "completed"}),
                        "",
                    )
                raise AssertionError(f"Unexpected command: {cmd}")

            return fake_runner, devin_calls

        with tempfile.TemporaryDirectory() as tmp:
            for skip_decision, exp_code in (
                ("completed", 0),
                ("in_progress", 0),
                ("auth_error", 2),
                ("config_error", 2),
            ):
                with self.subTest(skip_decision=skip_decision):
                    runner, devin_calls = make_runner(skip_decision, exp_code)
                    code, stdout, stderr = _run_cli_capture(
                        ["status", "--pr", "30", "--cwd", tmp, "--trigger-devin"],
                        runner=runner,
                    )
                    self.assertEqual(code, exp_code, stderr)
                    self.assertEqual(len(devin_calls), 1)
                    self.assertNotIn("--trigger", devin_calls[0])
                    self.assertIn("--require-configured", devin_calls[0])
                    payload = json.loads(stdout)
                    self.assertEqual(payload["devin_review"]["trigger_skipped_reason"], f"precheck_{skip_decision}")

            for trigger_decision in ("not_found", "stale_commit"):
                with self.subTest(trigger_decision=trigger_decision):
                    runner, devin_calls = make_runner(trigger_decision, 0)
                    code, stdout, stderr = _run_cli_capture(
                        ["status", "--pr", "30", "--cwd", tmp, "--trigger-devin"],
                        runner=runner,
                    )
                    self.assertEqual(code, 0, stderr)
                    self.assertEqual(len(devin_calls), 2)
                    self.assertNotIn("--trigger", devin_calls[0])
                    self.assertIn("--require-configured", devin_calls[0])
                    self.assertIn("--trigger", devin_calls[1])
                    payload = json.loads(stdout)
                    self.assertEqual(payload["devin_review"]["decision"], "triggered")
                    self.assertNotIn("trigger_skipped_reason", payload["devin_review"])

    def test_trg_05_non_secret_path_blocks_lexical_normalization_bypass_and_secret_cwd(self) -> None:
        """TRG-05: pr_ops.py の _validate_non_secret_path / _resolve_cwd が字句正規化バイパスと機密ディレクトリ cwd を遮断する。"""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            aws_dir = tmp_dir / ".aws"
            (aws_dir / "sub").mkdir(parents=True)
            aws_creds = aws_dir / "credentials"
            aws_creds.write_text("AWS_KEEP\n", encoding="utf-8")
            env_local_dir = tmp_dir / ".env.local"
            env_local_dir.mkdir(parents=True)
            safe_dir = tmp_dir / "safe"
            safe_dir.mkdir(parents=True)

            # 1. . / .. を挟んだ正規化バイパスおよび cwd との合成結果を直接ヘルパーと CLI 双方で拒否する
            for bad_rel, expected_err in (
                (".aws/./credentials", "blocked_secret_path"),
                (".aws/sub/../credentials", "blocked_secret_path"),
                ("safe/../.aws/credentials", "blocked_secret_path"),
                (".env.local/./out.json", "blocked_env_path"),
                ("safe/../.env.local/out.json", "blocked_env_path"),
            ):
                with self.subTest(bad_rel=bad_rel):
                    with self.assertRaises(pr_ops.PrOpsError) as ctx:
                        pr_ops._validate_non_secret_path(bad_rel, "--output", cwd=tmp_dir)
                    self.assertEqual(ctx.exception.code, expected_err)

                    code, _, stderr = _run_cli_capture(
                        ["status", "--pr", "1", "--cwd", str(tmp_dir), "--output", bad_rel],
                        runner=lambda *_a: pr_ops.CmdResult(0, "", ""),
                    )
                    self.assertEqual(code, 2)
                    self.assertIn(f"[ERROR:{expected_err}]", stderr)

            # 2. .aws や .env.local 配下での _resolve_cwd(".") および相対パス指定を拒否する
            prev_cwd = os.getcwd()
            try:
                os.chdir(aws_dir)
                with self.assertRaises(pr_ops.PrOpsError) as ctx_aws_cwd:
                    pr_ops._resolve_cwd(".")
                self.assertEqual(ctx_aws_cwd.exception.code, "blocked_secret_path")

                with self.assertRaises(pr_ops.PrOpsError) as ctx_aws_out:
                    pr_ops._validate_non_secret_path("out.json", "--output")
                self.assertEqual(ctx_aws_out.exception.code, "blocked_secret_path")

                os.chdir(env_local_dir)
                with self.assertRaises(pr_ops.PrOpsError) as ctx_env_cwd:
                    pr_ops._resolve_cwd(".")
                self.assertEqual(ctx_env_cwd.exception.code, "blocked_env_path")

                with self.assertRaises(pr_ops.PrOpsError) as ctx_env_out:
                    pr_ops._validate_non_secret_path("out.json", "--save-pr-json")
                self.assertEqual(ctx_env_out.exception.code, "blocked_env_path")
            finally:
                os.chdir(prev_cwd)

            # 3. 安全なコントロールパスと雛形 .env.example は引き続き許可される
            resolved_safe = pr_ops._validate_non_secret_path("safe/out.json", "--output", cwd=tmp_dir)
            self.assertEqual(resolved_safe, Path(os.path.abspath(tmp_dir / "safe" / "out.json")))
            resolved_example = pr_ops._validate_non_secret_path(".env.example", "--input", cwd=tmp_dir)
            self.assertEqual(resolved_example, Path(os.path.abspath(tmp_dir / ".env.example")))
            self.assertEqual(aws_creds.read_text(encoding="utf-8"), "AWS_KEEP\n")

    def test_trg_06_validate_non_secret_path_and_cwd_reject_intermediate_reparse_with_dotdot(self) -> None:
        """TRG-06: pr_ops.py の _validate_non_secret_path / _resolve_cwd が link/.. を含む中間リパースポイントを拒否し上書きを防ぐ。"""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            work_dir = tmp_dir / "work"
            work_dir.mkdir()
            archive_dir = tmp_dir / "archive"
            archive_run = archive_dir / "run"
            archive_run.mkdir(parents=True)
            work_report = work_dir / "report.json"
            work_report.write_text('{"keep": "work"}\n', encoding="utf-8")
            archive_report = archive_dir / "report.json"
            archive_report.write_text('{"keep": "archive"}\n', encoding="utf-8")

            link_path = work_dir / "link"
            created_real = False
            if os.name == "nt":
                mk = subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(link_path), str(archive_run)],
                    capture_output=True,
                    text=True,
                )
                created_real = mk.returncode == 0
            else:
                os.symlink(archive_run, link_path)
                created_real = True

            if created_real:
                for bad_rel in ("link/../report.json", "link/sub"):
                    with self.subTest(real_rel=bad_rel):
                        if bad_rel.endswith(".json"):
                            with self.assertRaises(pr_ops.PrOpsError) as ctx:
                                pr_ops._validate_non_secret_path(bad_rel, "--output", cwd=work_dir)
                            self.assertEqual(ctx.exception.code, "symlink_rejected")
                        abs_dotdot = str(work_dir / "link" / ".." / "report.json")
                        with self.assertRaises(pr_ops.PrOpsError) as ctx_abs:
                            pr_ops._validate_non_secret_path(abs_dotdot, "--output", cwd=work_dir)
                        self.assertEqual(ctx_abs.exception.code, "symlink_rejected")

                        code, _, stderr = _run_cli_capture(
                            ["status", "--pr", "1", "--cwd", str(work_dir), "--output", "link/../report.json"],
                            runner=lambda *_a: pr_ops.CmdResult(0, "", ""),
                        )
                        self.assertEqual(code, 2)
                        self.assertIn("[ERROR:symlink_rejected]", stderr)

                with self.assertRaises(pr_ops.PrOpsError) as ctx_cwd:
                    pr_ops._resolve_cwd(str(link_path / ".."))
                self.assertEqual(ctx_cwd.exception.code, "symlink_rejected")

            # モック経路でも中間ディレクトリがリンクの場合に相対・絶対双方の .. パスを拒否する
            mock_dir = tmp_dir / "mock_work"
            (mock_dir / "mid_link" / "sub").mkdir(parents=True)
            orig_is_reparse = pr_ops._is_reparse_or_symlink
            with mock.patch.object(
                pr_ops,
                "_is_reparse_or_symlink",
                side_effect=lambda p: True if p.name == "mid_link" else orig_is_reparse(p),
            ):
                for cand in ("mid_link/../report.json", str(mock_dir / "mid_link" / ".." / "report.json")):
                    with self.assertRaises(pr_ops.PrOpsError) as ctx_m:
                        pr_ops._validate_non_secret_path(cand, "--output", cwd=mock_dir)
                    self.assertEqual(ctx_m.exception.code, "symlink_rejected")
                with self.assertRaises(pr_ops.PrOpsError) as ctx_mcwd:
                    pr_ops._resolve_cwd(str(mock_dir / "mid_link" / "sub"))
                self.assertEqual(ctx_mcwd.exception.code, "symlink_rejected")

            self.assertEqual(work_report.read_text(encoding="utf-8"), '{"keep": "work"}\n')
            self.assertEqual(archive_report.read_text(encoding="utf-8"), '{"keep": "archive"}\n')

    def test_trg_07_apply_triage_blocks_unlisted_guardrail_author_and_verifies_restoration(self) -> None:
        """TRG-07: apply-triage --guardrail-author 指定時の事前 gh user 検証と事後復元確認（guardrails_posted_restored）を検証する。"""
        head_sha = "1234567890abcdef1234567890abcdef12345678"

        with tempfile.TemporaryDirectory() as tmp:
            plan_path = Path(tmp) / "plan.json"
            plan_path.write_text(
                json.dumps(
                    {
                        "guardrail_items": [
                            {"scope": "scripts/**", "rule": "新規ルール", "evidence": "commit {{COMMIT_SHORT}}"}
                        ]
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )

            # 1. gh api user が --guardrail-author に含まれない場合はコメント投稿前に exit 2 で中断する
            mutations_1: list[list[str]] = []

            def runner_unlisted(cmd: list[str], cwd: Path, input_text: str | None) -> pr_ops.CmdResult:
                if cmd[:4] == ["git", "remote", "get-url", "origin"]:
                    return pr_ops.CmdResult(0, "https://github.com/octo/repo.git\n", "")
                if cmd[:3] == ["gh", "pr", "view"]:
                    return pr_ops.CmdResult(
                        0,
                        json.dumps({"author": {"login": "trusted-bot"}, "headRefOid": head_sha, "body": "", "comments": [], "reviews": []}),
                        "",
                    )
                if cmd[:4] == ["gh", "api", "user", "--jq"]:
                    return pr_ops.CmdResult(0, "maintainer\n", "")
                mutations_1.append(cmd)
                raise AssertionError(f"Unexpected mutation command: {cmd}")

            code1, _, err1 = _run_cli_capture(
                [
                    "apply-triage",
                    "--pr",
                    "25",
                    "--cwd",
                    tmp,
                    "--plan",
                    str(plan_path),
                    "--commit-sha",
                    head_sha,
                    "--guardrail-author",
                    "trusted-bot",
                ],
                runner=runner_unlisted,
            )
            self.assertEqual(code1, 2)
            self.assertIn("[ERROR:guardrail_author_mismatch]", err1)
            self.assertEqual(mutations_1, [])

            # 2. 投稿後に pr_after へ新規投稿 ID (PRG-001) が復元されない場合は guardrails_posted_restored=False で exit 1 になる
            def runner_missing_restore(cmd: list[str], cwd: Path, input_text: str | None) -> pr_ops.CmdResult:
                if cmd[:4] == ["git", "remote", "get-url", "origin"]:
                    return pr_ops.CmdResult(0, "https://github.com/octo/repo.git\n", "")
                if cmd[:4] == ["gh", "api", "user", "--jq"]:
                    return pr_ops.CmdResult(0, "trusted-owner\n", "")
                if cmd[:3] == ["gh", "pr", "view"]:
                    return pr_ops.CmdResult(
                        0,
                        json.dumps({"author": {"login": "trusted-owner"}, "headRefOid": head_sha, "body": "", "comments": [], "reviews": []}),
                        "",
                    )
                if cmd[:3] == ["gh", "pr", "comment"]:
                    return pr_ops.CmdResult(0, "https://github.com/octo/repo/pull/25#issuecomment-1\n", "")
                if cmd[:3] == ["gh", "api", "graphql"]:
                    return pr_ops.CmdResult(
                        0,
                        json.dumps(
                            {
                                "data": {
                                    "repository": {
                                        "pullRequest": {
                                            "headRefOid": head_sha,
                                            "reviewThreads": {"pageInfo": {"hasNextPage": False, "endCursor": None}, "nodes": []},
                                        }
                                    }
                                }
                            }
                        ),
                        "",
                    )
                raise AssertionError(f"Unexpected command: {cmd}")

            code2, out2, _ = _run_cli_capture(
                [
                    "apply-triage",
                    "--pr",
                    "25",
                    "--cwd",
                    tmp,
                    "--plan",
                    str(plan_path),
                    "--commit-sha",
                    head_sha,
                    "--guardrail-author",
                    "trusted-owner",
                ],
                runner=runner_missing_restore,
            )
            self.assertEqual(code2, 1)
            res2 = json.loads(out2)
            self.assertFalse(res2["ok"])
            self.assertFalse(res2["verification"]["guardrails_posted_restored"])
            self.assertEqual(res2["verification"]["missing_posted_guardrail_ids"], ["PRG-001"])

    def test_trg_08_paginates_issue_comments_beyond_100_for_guardrail_numbering_and_verification(self) -> None:
        """TRG-08: Issue コメント 100 件超の PR で GraphQL ページングにより 101 件目以降の PRG-* 採番と事後復元検証を通過させる。"""
        head_sha = "1234567890abcdef1234567890abcdef12345678"
        base_comments = [
            {
                "id": f"IC_{idx:03d}",
                "author": {"login": "dev"},
                "createdAt": f"2026-11-28T00:{idx // 60:02d}:{idx % 60:02d}Z",
                "url": f"https://github.com/octo/repo/pull/42#issuecomment-{idx}",
                "body": (
                    "<!-- pr-review-triage:guardrails:v1 -->\n"
                    "- [PRG-001] (active) 対象: `scripts/**` | ルール: 先頭ページルール\n"
                    "<!-- /pr-review-triage:guardrails:v1 -->"
                )
                if idx == 50
                else f"noise comment {idx}",
            }
            for idx in range(1, 101)
        ]
        page2_comments: list[dict[str, object]] = [
            {
                "id": "IC_101",
                "author": {"login": "dev"},
                "createdAt": "2026-11-28T02:00:00Z",
                "url": "https://github.com/octo/repo/pull/42#issuecomment-101",
                "body": (
                    "<!-- pr-review-triage:guardrails:v1 -->\n"
                    "- [PRG-011] (active) 対象: `skills/**` | ルール: 2ページ目の既存ルール\n"
                    "<!-- /pr-review-triage:guardrails:v1 -->"
                ),
            }
        ]
        gql_comment_cursors: list[str | None] = []

        def fake_runner(cmd: list[str], cwd: Path, input_text: str | None) -> pr_ops.CmdResult:
            if cmd[:4] == ["git", "remote", "get-url", "origin"]:
                return pr_ops.CmdResult(0, "https://github.com/octo/repo.git\n", "")
            if cmd[:3] == ["gh", "pr", "view"]:
                # gh pr view --json comments の 100 件上限を再現（101 件目以降は返さない）
                return pr_ops.CmdResult(
                    0,
                    json.dumps(
                        {
                            "number": 42,
                            "url": "https://github.com/octo/repo/pull/42",
                            "title": "101+ comments test",
                            "state": "OPEN",
                            "author": {"login": "dev"},
                            "headRefName": "feat/paging",
                            "headRefOid": head_sha,
                            "baseRefName": "main",
                            "body": "",
                            "comments": base_comments,
                            "reviews": [],
                            "statusCheckRollup": [],
                        },
                        ensure_ascii=False,
                    ),
                    "",
                )
            if cmd[:3] == ["gh", "pr", "comment"]:
                bf_idx = cmd.index("--body-file")
                page2_comments.append(
                    {
                        "id": f"IC_{101 + len(page2_comments)}",
                        "author": {"login": "dev"},
                        "createdAt": "2026-11-29T01:00:00Z",
                        "url": f"https://github.com/octo/repo/pull/42#issuecomment-{101 + len(page2_comments)}",
                        "body": Path(cmd[bf_idx + 1]).read_text(encoding="utf-8"),
                    }
                )
                return pr_ops.CmdResult(0, "https://github.com/octo/repo/pull/42#issuecomment-102\n", "")
            if cmd[:3] == ["gh", "api", "graphql"]:
                payload = json.loads(input_text or "{}")
                query = payload.get("query") or ""
                variables = payload.get("variables") or {}
                if "reviewThreads" in query:
                    return pr_ops.CmdResult(
                        0,
                        json.dumps(
                            {
                                "data": {
                                    "repository": {
                                        "pullRequest": {
                                            "headRefOid": head_sha,
                                            "reviewThreads": {
                                                "pageInfo": {"hasNextPage": False, "endCursor": None},
                                                "nodes": [],
                                            },
                                        }
                                    }
                                }
                            }
                        ),
                        "",
                    )
                if "comments(" in query:
                    include_url = "\n          url" in query or " url\n" in query
                    def _proj(nodes: list[dict[str, object]]) -> list[dict[str, object]]:
                        if include_url:
                            return nodes
                        return [{k: v for k, v in n.items() if k != "url"} for n in nodes]

                    cursor = variables.get("cursor")
                    gql_comment_cursors.append(cursor)
                    if cursor is None:
                        return pr_ops.CmdResult(
                            0,
                            json.dumps(
                                {
                                    "data": {
                                        "repository": {
                                            "pullRequest": {
                                                "comments": {
                                                    "pageInfo": {"hasNextPage": True, "endCursor": "CUR_100"},
                                                    "nodes": _proj(base_comments),
                                                }
                                            }
                                        }
                                    }
                                },
                                ensure_ascii=False,
                            ),
                            "",
                        )
                    if cursor == "CUR_100":
                        return pr_ops.CmdResult(
                            0,
                            json.dumps(
                                {
                                    "data": {
                                        "repository": {
                                            "pullRequest": {
                                                "comments": {
                                                    "pageInfo": {"hasNextPage": False, "endCursor": None},
                                                    "nodes": _proj(page2_comments),
                                                }
                                            }
                                        }
                                    }
                                },
                                ensure_ascii=False,
                            ),
                            "",
                        )
            raise AssertionError(f"Unexpected command: {cmd}")

        with tempfile.TemporaryDirectory() as tmp:
            plan_path = Path(tmp) / "plan.json"
            plan_path.write_text(
                json.dumps(
                    {
                        "summary_comment": "102件目サマリ",
                        "guardrail_items": [
                            {"scope": "skills/**", "rule": "101件目以降のページング復元", "evidence": "commit {{COMMIT_SHORT}}"}
                        ],
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )

            # 1. status でも 2 ページ目の PRG-011 を取得し、source.url と --save-pr-json 内コメント url も保持される
            saved_pr_path = Path(tmp) / "saved_pr.json"
            c_st, out_st, err_st = _run_cli_capture(
                ["status", "--pr", "42", "--cwd", tmp, "--save-pr-json", str(saved_pr_path)],
                runner=fake_runner,
            )
            self.assertEqual(c_st, 0, err_st)
            st_json = json.loads(out_st)
            self.assertEqual([g["id"] for g in st_json["guardrails"]["active"]], ["PRG-001", "PRG-011"])
            self.assertEqual(
                st_json["guardrails"]["active"][0]["source"]["url"],
                "https://github.com/octo/repo/pull/42#issuecomment-50",
            )
            self.assertEqual(
                st_json["guardrails"]["active"][1]["source"]["url"],
                "https://github.com/octo/repo/pull/42#issuecomment-101",
            )
            saved_pr_json = json.loads(saved_pr_path.read_text(encoding="utf-8"))
            self.assertEqual(len(saved_pr_json["comments"]), 101)
            self.assertEqual(
                saved_pr_json["comments"][49]["url"],
                "https://github.com/octo/repo/pull/42#issuecomment-50",
            )
            self.assertEqual(
                saved_pr_json["comments"][100]["url"],
                "https://github.com/octo/repo/pull/42#issuecomment-101",
            )
            self.assertEqual(st_json["guardrails"]["next_id"], "PRG-012")
            self.assertEqual(gql_comment_cursors, [None, "CUR_100"])

            # 2. apply-triage 本実行で PRG-012 が 102 件目（2 ページ目）に投稿されても事後検証で復元され exit 0
            c_ap, out_ap, err_ap = _run_cli_capture(
                ["apply-triage", "--pr", "42", "--cwd", tmp, "--plan", str(plan_path), "--commit-sha", head_sha],
                runner=fake_runner,
            )
            self.assertEqual(c_ap, 0, err_ap)
            ap_json = json.loads(out_ap)
            self.assertTrue(ap_json["ok"])
            self.assertTrue(ap_json["verification"]["guardrails_posted_restored"])
            self.assertEqual(ap_json["verification"]["missing_posted_guardrail_ids"], [])
            self.assertEqual(ap_json["verification"]["guardrails_active_count"], 3)


if __name__ == "__main__":
    unittest.main()
