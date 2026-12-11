#!/usr/bin/env python3
"""
test_audit_workflows.py - audit_workflows.py の仕様ベース単体テスト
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

import audit_workflows as aw  # noqa: E402

GOOD_WORKFLOW = """name: CI
on:
  pull_request:
  merge_group:
  push:
    branches: [main]
  workflow_dispatch:

permissions:
  contents: read

concurrency:
  group: ci-${{ github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}

jobs:
  changes:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: git diff --no-renames --name-only "$BASE" "$HEAD"

  test:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    needs: [changes]
    steps:
      - run: echo ok

  ci-summary:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    needs: [changes, test]
    if: always()
    steps:
      - run: echo summary
"""


class TestAuditWorkflows(unittest.TestCase):
    def test_gha_01_compliant_workflow_passes(self) -> None:
        """GHA-01: 規約準拠のワークフローは違反 0 件で終了コード 0 を返す。"""
        with tempfile.TemporaryDirectory() as tmp:
            wf = Path(tmp) / ".github" / "workflows" / "ci.yml"
            wf.parent.mkdir(parents=True)
            wf.write_text(GOOD_WORKFLOW, encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = aw.main(["--repo", tmp, "--require-merge-group"])
            self.assertEqual(rc, 0)
            self.assertIn("errors=0, warns=0", buf.getvalue())

    def test_gha_02_detects_paths_ignore_under_on(self) -> None:
        """GHA-02: on: 配下の paths-ignore を GHA-PATHS-IGNORE として検出する。"""
        bad = GOOD_WORKFLOW.replace(
            "  pull_request:\n",
            "  pull_request:\n    paths-ignore:\n      - 'docs/**'\n",
        )
        findings = aw.audit_workflow_text("ci.yml", bad)
        rules = [f.rule for f in findings]
        self.assertIn("GHA-PATHS-IGNORE", rules)

    def test_gha_03_detects_git_diff_without_no_renames(self) -> None:
        """GHA-03: --no-renames のない git diff --name-only を検出する。"""
        bad = GOOD_WORKFLOW.replace(
            'git diff --no-renames --name-only "$BASE" "$HEAD"',
            'git diff --name-only "$BASE" "$HEAD"',
        )
        findings = aw.audit_workflow_text("ci.yml", bad)
        rules = [f.rule for f in findings]
        self.assertIn("GHA-GIT-DIFF-RENAMES", rules)

    def test_gha_04_detects_missing_or_write_top_permissions(self) -> None:
        """GHA-04: トップレベル permissions 未設定および write 権限を検出する。"""
        no_perm = GOOD_WORKFLOW.replace("permissions:\n  contents: read\n", "")
        self.assertIn(
            "GHA-TOP-PERMISSIONS",
            [f.rule for f in aw.audit_workflow_text("ci.yml", no_perm)],
        )
        write_perm = GOOD_WORKFLOW.replace("contents: read", "contents: write")
        self.assertIn(
            "GHA-TOP-PERMISSIONS",
            [f.rule for f in aw.audit_workflow_text("ci.yml", write_perm)],
        )

    def test_gha_05_detects_unconditional_cancel_in_progress(self) -> None:
        """GHA-05: push/merge_group を含むワークフローでの無条件 cancel-in-progress: true を検出する。"""
        bad = GOOD_WORKFLOW.replace(
            "cancel-in-progress: ${{ github.event_name == 'pull_request' }}",
            "cancel-in-progress: true",
        )
        findings = aw.audit_workflow_text("ci.yml", bad)
        self.assertIn("GHA-CONCURRENCY-CANCEL", [f.rule for f in findings])

    def test_gha_06_detects_missing_timeout_and_aggregate_if_always(self) -> None:
        """GHA-06: timeout-minutes 欠落および集約ジョブの if: always() 欠落を検出する。"""
        bad = GOOD_WORKFLOW.replace("    timeout-minutes: 15\n", "").replace(
            "    if: always()\n", ""
        )
        findings = aw.audit_workflow_text("ci.yml", bad)
        rules = [f.rule for f in findings]
        self.assertIn("GHA-JOB-TIMEOUT", rules)
        self.assertIn("GHA-AGGREGATE-ALWAYS", rules)

    def test_gha_07_merge_group_warn_by_default_and_error_with_flag(self) -> None:
        """GHA-07: merge_group 欠落は既定 warn、--require-merge-group 指定時は error になる。"""
        no_mg = GOOD_WORKFLOW.replace("  merge_group:\n", "")
        warn_findings = aw.audit_workflow_text("ci.yml", no_mg, require_merge_group=False)
        mg_warn = [f for f in warn_findings if f.rule == "GHA-MERGE-GROUP"]
        self.assertEqual(len(mg_warn), 1)
        self.assertEqual(mg_warn[0].severity, "warn")

        err_findings = aw.audit_workflow_text("ci.yml", no_mg, require_merge_group=True)
        mg_err = [f for f in err_findings if f.rule == "GHA-MERGE-GROUP"]
        self.assertEqual(len(mg_err), 1)
        self.assertEqual(mg_err[0].severity, "error")

    def test_gha_08_json_and_markdown_output_and_missing_workflow(self) -> None:
        """GHA-08: JSON/Markdown 出力形式と存在しないワークフロー指定時の終了コード 2 を検証する。"""
        with tempfile.TemporaryDirectory() as tmp:
            wf = Path(tmp) / "bad.yml"
            wf.write_text(
                GOOD_WORKFLOW.replace("permissions:\n  contents: read\n", ""),
                encoding="utf-8",
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = aw.main(["--workflow", str(wf), "--format", "json"])
            self.assertEqual(rc, 1)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["status"], "fail")
            self.assertGreaterEqual(payload["error_count"], 1)

            md_buf = io.StringIO()
            with redirect_stdout(md_buf):
                rc_md = aw.main(["--workflow", str(wf), "--format", "markdown"])
            self.assertEqual(rc_md, 1)
            self.assertIn("| file | line | severity | rule | message |", md_buf.getvalue())

            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                rc_missing = aw.main(["--workflow", str(Path(tmp) / "nope.yml")])
            self.assertEqual(rc_missing, 2)

    def test_gha_09_real_repo_workflows_pass(self) -> None:
        """GHA-09: 実リポジトリ（skills4agy）のワークフロー定義が error 0 件で通過する。"""
        repo_root = Path(__file__).resolve().parents[5]
        wf_dir = repo_root / ".github" / "workflows"
        if not wf_dir.is_dir():
            self.skipTest("no .github/workflows in repo")
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = aw.main(["--repo", str(repo_root), "--format", "json"])
        payload = json.loads(buf.getvalue())
        self.assertEqual(rc, 0, msg=f"unexpected workflow errors: {payload}")
        self.assertGreaterEqual(payload["workflows_checked"], 1)

    def test_gha_10_valid_yaml_variants_still_detect_violations(self) -> None:
        """GHA-10: クォート付き \"on\":、シーケンス on:、4 スペースインデント、クォート付き write 権限で違反を検出する。"""
        yaml_quoted_and_4space = """name: CI
"on":
    - push
    - pull_request

permissions:
    contents: "write"

concurrency:
    group: ci
    cancel-in-progress: true

jobs:
    build:
        runs-on: ubuntu-latest
        steps:
            - run: echo hi
    ci-summary:
        runs-on: ubuntu-latest
        needs: [build]
        steps:
            - run: echo done
"""
        findings = aw.audit_workflow_text(
            "ci.yml", yaml_quoted_and_4space, require_merge_group=True
        )
        rules = {f.rule for f in findings}
        self.assertIn("GHA-MERGE-GROUP", rules)
        self.assertIn("GHA-TOP-PERMISSIONS", rules)
        self.assertIn("GHA-CONCURRENCY-CANCEL", rules)
        self.assertIn("GHA-JOB-TIMEOUT", rules)
        self.assertIn("GHA-AGGREGATE-ALWAYS", rules)

        # クォート付き "on": 配下の paths-ignore も検出すること
        yaml_quoted_paths = """name: CI
'on':
  pull_request:
    paths-ignore:
      - 'docs/**'
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo ok
"""
        self.assertIn(
            "GHA-PATHS-IGNORE",
            {f.rule for f in aw.audit_workflow_text("ci.yml", yaml_quoted_paths)},
        )

    def test_gha_11_compliant_multiline_if_shell_hash_and_line_continuation_no_false_positive(self) -> None:
        """GHA-11: 複数行 if:、シェル変数展開 #、行継続 \\ を含む規約準拠ワークフローで偽陽性が出ず、欠落時は検出する。"""
        compliant = """name: CI
on:
  pull_request:
  merge_group:
  push:
    branches: [main]

permissions:
  contents: read

concurrency:
  group: ci-${{ github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}

jobs:
  changes:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: git diff --name-only ${REF#refs/heads/} --no-renames
      - run: |
          git diff --name-only \\
            --no-renames "$BASE" "$HEAD"
  ci-summary:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    needs: [changes]
    if: >-
      always() &&
      !cancelled()
    steps:
      - run: echo ok
"""
        findings = aw.audit_workflow_text("ci.yml", compliant, require_merge_group=True)
        self.assertEqual(findings, [])

        # 行継続で git diff \ の次行に --name-only があり --no-renames が欠落していれば検出する
        missing_no_renames = compliant.replace(
            'git diff --name-only \\\n            --no-renames "$BASE" "$HEAD"',
            'git diff \\\n            --name-only "$BASE" "$HEAD"',
        )
        bad_findings = aw.audit_workflow_text("ci.yml", missing_no_renames)
        self.assertIn("GHA-GIT-DIFF-RENAMES", [f.rule for f in bad_findings])

    def test_gha_12_invalid_utf8_workflow_returns_exit_code_2(self) -> None:
        """GHA-12: 不正な UTF-8 バイト列を含むワークフローは終了コード 2 で失敗する。"""
        with tempfile.TemporaryDirectory() as tmp:
            wf = Path(tmp) / "broken.yml"
            wf.write_bytes(b"name: \xff\xfe\n")
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                rc = aw.main(["--workflow", str(wf)])
            self.assertEqual(rc, 2)
            self.assertIn("failed to read workflow", err_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
