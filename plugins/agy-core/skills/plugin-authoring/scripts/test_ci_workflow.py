#!/usr/bin/env python3
"""ci.yml 構成検査および detect_ci_changes.py の単体テスト (CIW-01〜CIW-15)

テストケースの ID 採番と報告は rule `test-conventions` に従う。
ID は CIW-<連番>。

実行: `python plugins/agy-core/skills/plugin-authoring/scripts/test_ci_workflow.py`
"""

from __future__ import annotations

import importlib.util
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[5]
CI_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "ci.yml"
DETECT_SCRIPT_PATH = REPO_ROOT / ".github" / "scripts" / "detect_ci_changes.py"


def _load_detect_module():
    spec = importlib.util.spec_from_file_location("detect_ci_changes", DETECT_SCRIPT_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module from {DETECT_SCRIPT_PATH}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


detect_ci_changes = _load_detect_module()


def _strip_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return line[:idx]
    return line


def _extract_top_level_block(text: str, key: str) -> List[str]:
    """トップレベル YAML キー配下のインデント行を抽出する。"""
    lines = text.splitlines()
    target = f"{key}:"
    collected: List[str] = []
    in_block = False
    for line in lines:
        stripped = line.strip()
        if not in_block:
            if line.startswith(target) and not line.startswith(" "):
                in_block = True
            continue
        if stripped and not stripped.startswith("#") and not line.startswith(" "):
            break
        collected.append(line)
    return collected


def _extract_jobs(text: str) -> Dict[str, List[str]]:
    """jobs: 配下の各ジョブ名と本文行を抽出する。"""
    jobs_block = _extract_top_level_block(text, "jobs")
    jobs: Dict[str, List[str]] = {}
    current_job: Optional[str] = None
    job_header_re = re.compile(r"^  ([A-Za-z0-9_-]+):\s*$")
    for line in jobs_block:
        match = job_header_re.match(_strip_comment(line).rstrip())
        if match:
            current_job = match.group(1)
            jobs[current_job] = []
        elif current_job is not None:
            jobs[current_job].append(line)
    return jobs


def _parse_inline_list(value: str) -> List[str]:
    inner = value.strip()
    if inner.startswith("[") and inner.endswith("]"):
        inner = inner[1:-1]
    return [item.strip().strip("'\"") for item in inner.split(",") if item.strip()]


class TestCiWorkflowConfig(unittest.TestCase):
    """ci.yml の静的構成検査テスト (CIW-01〜CIW-03, CIW-13)"""

    @classmethod
    def setUpClass(cls) -> None:
        cls.ci_text = CI_WORKFLOW_PATH.read_text(encoding="utf-8")
        cls.jobs = _extract_jobs(cls.ci_text)

    def test_CIW_01_triggers_and_no_paths_ignore(self) -> None:
        """CIW-01: on: に必須トリガーが揃い、paths-ignore が使われていない。"""
        on_block = _extract_top_level_block(self.ci_text, "on")
        trigger_re = re.compile(r"^  ([A-Za-z0-9_-]+):")
        triggers = {
            m.group(1)
            for line in on_block
            for m in [trigger_re.match(_strip_comment(line))]
            if m
        }
        self.assertEqual(
            {"pull_request", "merge_group", "push", "workflow_dispatch"},
            triggers,
        )
        non_comment_text = "\n".join(
            _strip_comment(line) for line in self.ci_text.splitlines()
        )
        self.assertNotIn("paths-ignore", non_comment_text)

    def test_CIW_02_permissions_concurrency_and_timeouts(self) -> None:
        """CIW-02: 最小権限・cancel-in-progress 条件・全ジョブ timeout-minutes を満たす。"""
        perm_block = _extract_top_level_block(self.ci_text, "permissions")
        perm_entries = [
            _strip_comment(line).strip()
            for line in perm_block
            if _strip_comment(line).strip()
        ]
        self.assertEqual(["contents: read"], perm_entries)

        conc_block = _extract_top_level_block(self.ci_text, "concurrency")
        conc_entries = [
            _strip_comment(line).strip()
            for line in conc_block
            if _strip_comment(line).strip()
        ]
        self.assertIn(
            "cancel-in-progress: ${{ github.event_name == 'pull_request' }}",
            conc_entries,
        )

        self.assertTrue(self.jobs, "jobs が空です")
        timeout_re = re.compile(r"^    timeout-minutes:\s*(\d+)\s*$")
        for job_name, body in self.jobs.items():
            matched = [
                int(m.group(1))
                for line in body
                for m in [timeout_re.match(_strip_comment(line))]
                if m
            ]
            self.assertEqual(
                1,
                len(matched),
                f"ジョブ {job_name} に timeout-minutes が 1 つ必要です",
            )
            self.assertGreater(matched[0], 0)

    def test_CIW_03_job_dependencies_and_summary(self) -> None:
        """CIW-03: unit-tests の条件依存と ci-summary の全先行ジョブ集約を検証する。"""
        self.assertIn("unit-tests", self.jobs)
        self.assertIn("ci-summary", self.jobs)

        unit_body = [_strip_comment(line).rstrip() for line in self.jobs["unit-tests"]]
        self.assertIn("    needs: [changes]", unit_body)
        self.assertIn(
            "    if: needs.changes.outputs.run_unit_tests == 'true'",
            unit_body,
        )
        unit_text = "\n".join(unit_body)
        self.assertIn('--plugin "$TEST_PLUGINS" --attestation', unit_text)
        self.assertIn("run_all_tests.py --attestation", unit_text)

        summary_body = [_strip_comment(line).rstrip() for line in self.jobs["ci-summary"]]
        self.assertIn("    if: always()", summary_body)
        needs_lines = [
            line.split(":", 1)[1]
            for line in summary_body
            if line.startswith("    needs:")
        ]
        self.assertEqual(1, len(needs_lines))
        summary_needs = set(_parse_inline_list(needs_lines[0]))
        expected_preceding = set(self.jobs.keys()) - {"ci-summary"}
        self.assertEqual(expected_preceding, summary_needs)

    def test_CIW_13_checkout_fetch_depth_zero(self) -> None:
        """CIW-13: 差分・版数比較を行う changes と check-plugin が fetch-depth: 0 を指定する。"""
        for job_name in ("changes", "check-plugin"):
            with self.subTest(job=job_name):
                self.assertIn(job_name, self.jobs)
                body = [_strip_comment(line).rstrip() for line in self.jobs[job_name]]
                in_checkout_step = False
                in_checkout_with = False
                found_fetch_depth_zero = False
                for line in body:
                    stripped = line.strip()
                    if not stripped:
                        continue
                    if re.match(r"^      -\s+", line):
                        in_checkout_step = "uses: actions/checkout@" in stripped
                        in_checkout_with = False
                        continue
                    if in_checkout_step and stripped == "with:":
                        in_checkout_with = True
                        continue
                    if in_checkout_with and re.match(r"^fetch-depth:\s*0$", stripped):
                        found_fetch_depth_zero = True
                        break
                self.assertTrue(
                    found_fetch_depth_zero,
                    f"ジョブ {job_name} の actions/checkout に fetch-depth: 0 が必要です",
                )


class TestDetectCiChanges(unittest.TestCase):
    """detect_ci_changes.py の変更分類ロジック単体テスト (CIW-04〜CIW-12, CIW-14〜CIW-15)"""

    BASE_SHA = "1" * 40
    HEAD_SHA = "2" * 40

    @classmethod
    def setUpClass(cls) -> None:
        cls.fixture_root = Path(tempfile.mkdtemp(prefix="ciw-standard-fixture-"))
        cls.addClassCleanup(shutil.rmtree, cls.fixture_root, True)
        for plugin in detect_ci_changes.ALL_PLUGINS:
            scripts_dir = cls.fixture_root / "plugins" / plugin / "scripts"
            scripts_dir.mkdir(parents=True, exist_ok=True)
            (cls.fixture_root / "plugins" / plugin / "plugin.json").write_text(
                f'{{"name": "{plugin}", "version": "0.1.0"}}\n',
                encoding="utf-8",
            )
            (scripts_dir / "test_dummy.py").write_text(
                "import unittest\n",
                encoding="utf-8",
            )

    def _classify(
        self,
        raw_paths: Optional[List[str]],
        *,
        event_name: str = "pull_request",
        base_sha: str = BASE_SHA,
        head_sha: str = HEAD_SHA,
        repo_root: Optional[Path] = None,
        diff_failed: bool = False,
        version_loader=None,
    ) -> Dict[str, str]:
        return detect_ci_changes.classify_changes(
            event_name=event_name,
            base_sha=base_sha,
            head_sha=head_sha,
            raw_paths=raw_paths,
            repo_root=self.fixture_root if repo_root is None else repo_root,
            diff_failed=diff_failed,
            version_loader=version_loader,
        )

    def test_CIW_04_non_pr_events_always_run_full_tests(self) -> None:
        """CIW-04: push, merge_group, workflow_dispatch は常に全件テストかつ版数空。"""
        for event_name in ("push", "merge_group", "workflow_dispatch"):
            with self.subTest(event_name=event_name):
                res = self._classify(
                    ["README.md"],
                    event_name=event_name,
                    base_sha="",
                    head_sha="",
                )
                self.assertEqual(
                    {
                        "changed_plugins": "",
                        "base_sha": "",
                        "test_plugins": "",
                        "run_unit_tests": "true",
                    },
                    res,
                )

    def test_CIW_05_single_plugin_without_reverse_deps(self) -> None:
        """CIW-05: 逆依存なしプラグイン単体変更時は当該プラグインのみ対象。"""
        res = self._classify(["plugins/agy-web-cloud/rules/region-near-japan.md"])
        self.assertEqual(
            {
                "changed_plugins": "agy-web-cloud",
                "base_sha": self.BASE_SHA,
                "test_plugins": "agy-web-cloud",
                "run_unit_tests": "true",
            },
            res,
        )

    def test_CIW_06_reverse_dependency_expansion_isolated_from_changed_plugins(self) -> None:
        """CIW-06: 逆依存は test_plugins のみに展開され changed_plugins へ混入しない。"""
        cases: List[Tuple[str, str, str]] = [
            (
                "plugins/agy-spec-writing/rules/writing-style.md",
                "agy-spec-writing",
                "agy-core,agy-quality-gate,agy-spec-writing",
            ),
            (
                "plugins/agy-pr-review/rules/pr-review.md",
                "agy-pr-review",
                "agy-pr-review,agy-quality-gate",
            ),
            (
                "plugins/agy-quality-gate/rules/pre-pr-verification.md",
                "agy-quality-gate",
                "agy-pr-review,agy-quality-gate",
            ),
            (
                "plugins/agy-core/rules/AGENTS.md",
                "agy-core",
                "agy-core,agy-quality-gate",
            ),
        ]
        for path, expected_changed, expected_tests in cases:
            with self.subTest(path=path):
                res = self._classify([path])
                self.assertEqual(expected_changed, res["changed_plugins"])
                self.assertEqual(expected_tests, res["test_plugins"])
                self.assertEqual("true", res["run_unit_tests"])

    def test_CIW_07_full_test_fallback_boundaries(self) -> None:
        """CIW-07: shared/, .github/, plugin-authoring/scripts/ は全件実行へ倒す。"""
        cases: List[Tuple[str, str]] = [
            (
                "shared/decision1_runtime/core.py",
                ",".join(sorted(detect_ci_changes.ALL_PLUGINS)),
            ),
            (
                "shared/audit_runtime/audit.py",
                ",".join(sorted(detect_ci_changes.AUDIT_PLUGINS)),
            ),
            (".github/workflows/ci.yml", ""),
            (".github/scripts/detect_ci_changes.py", ""),
            (
                "plugins/agy-core/skills/plugin-authoring/scripts/run_all_tests.py",
                "agy-core",
            ),
        ]
        for path, expected_changed in cases:
            with self.subTest(path=path):
                res = self._classify([path])
                self.assertEqual(expected_changed, res["changed_plugins"])
                self.assertEqual("", res["test_plugins"])
                self.assertEqual("true", res["run_unit_tests"])

    def test_CIW_08_root_doc_only_skips_unit_tests(self) -> None:
        """CIW-08: ルート文書ホワイトリストのみ変更時は unit-tests をスキップする。"""
        res = self._classify(["README.md", "REVIEW.md"])
        self.assertEqual(
            {
                "changed_plugins": "",
                "base_sha": self.BASE_SHA,
                "test_plugins": "",
                "run_unit_tests": "false",
            },
            res,
        )

    def test_CIW_09_unknown_root_file_fails_closed(self) -> None:
        """CIW-09: ホワイトリスト外の未知ルートファイル変更は全件実行へ倒す。"""
        res = self._classify(["scripts/new_tool.py"])
        self.assertEqual(
            {
                "changed_plugins": "",
                "base_sha": self.BASE_SHA,
                "test_plugins": "",
                "run_unit_tests": "true",
            },
            res,
        )

    def test_CIW_10_error_and_missing_diff_fallbacks(self) -> None:
        """CIW-10: SHA 欠落・オールゼロ・git diff 失敗・変更空は全て安全側全件フォールバック。"""
        all_plugins_csv = ",".join(sorted(detect_ci_changes.ALL_PLUGINS))
        cases = [
            ("missing_base", ["README.md"], "", self.HEAD_SHA, False),
            ("missing_head", ["README.md"], self.BASE_SHA, "", False),
            ("zero_base", ["README.md"], "0" * 40, self.HEAD_SHA, False),
            ("diff_failed", ["README.md"], self.BASE_SHA, self.HEAD_SHA, True),
            ("empty_paths", [], self.BASE_SHA, self.HEAD_SHA, False),
        ]
        for label, paths, base, head, failed in cases:
            with self.subTest(case=label):
                res = self._classify(
                    paths,
                    base_sha=base,
                    head_sha=head,
                    diff_failed=failed,
                )
                self.assertEqual(all_plugins_csv, res["changed_plugins"])
                self.assertEqual(base, res["base_sha"])
                self.assertEqual("", res["test_plugins"])
                self.assertEqual("true", res["run_unit_tests"])

    def test_CIW_11_plugin_json_metadata_only_vs_version_change(self) -> None:
        """CIW-11: plugin.json のメタデータ変更と版数変更で changed_plugins と test_plugins が適切に分かれる。"""
        same_version_loader = lambda rev, manifest: (True, "0.9.0")
        res_meta = self._classify(
            ["plugins/agy-core/plugin.json"],
            version_loader=same_version_loader,
        )
        self.assertEqual("", res_meta["changed_plugins"])
        self.assertEqual("agy-core,agy-quality-gate", res_meta["test_plugins"])
        self.assertEqual("true", res_meta["run_unit_tests"])

        bumped_version_loader = lambda rev, manifest: (
            (True, "0.9.0") if rev == self.BASE_SHA else (True, "0.9.1")
        )
        res_ver = self._classify(
            ["plugins/agy-core/plugin.json"],
            version_loader=bumped_version_loader,
        )
        self.assertEqual("agy-core", res_ver["changed_plugins"])
        self.assertEqual("agy-core,agy-quality-gate", res_ver["test_plugins"])
        self.assertEqual("true", res_ver["run_unit_tests"])

    def test_CIW_12_zero_test_plugin_and_deleted_plugin_safety(self) -> None:
        """CIW-12: テスト 0 本プラグインのみ変更時は空振りせず run_unit_tests=false となる。"""
        tmp = Path(tempfile.mkdtemp(prefix="ciw-zero-test-fixture-"))
        self.addCleanup(shutil.rmtree, tmp, True)

        # テストを持たない仮プラグイン
        (tmp / "plugins" / "agy-empty" / "rules").mkdir(parents=True)
        (tmp / "plugins" / "agy-empty" / "plugin.json").write_text(
            '{"name": "agy-empty", "version": "0.1.0"}\n', encoding="utf-8"
        )
        # テストを持つ別プラグイン
        (tmp / "plugins" / "agy-sample" / "scripts").mkdir(parents=True)
        (tmp / "plugins" / "agy-sample" / "plugin.json").write_text(
            '{"name": "agy-sample", "version": "0.1.0"}\n', encoding="utf-8"
        )
        (tmp / "plugins" / "agy-sample" / "scripts" / "test_dummy.py").write_text(
            "import unittest\n", encoding="utf-8"
        )

        res_empty = self._classify(
            ["plugins/agy-empty/rules/sample.md"],
            repo_root=tmp,
        )
        self.assertEqual(
            {
                "changed_plugins": "agy-empty",
                "base_sha": self.BASE_SHA,
                "test_plugins": "",
                "run_unit_tests": "false",
            },
            res_empty,
        )

        # 削除済み（未実在）プラグインへの変更は安全側で全件実行へ倒す
        res_deleted = self._classify(
            ["plugins/agy-removed/rules/old.md"],
            repo_root=tmp,
        )
        self.assertEqual("", res_deleted["changed_plugins"])
        self.assertEqual("", res_deleted["test_plugins"])
        self.assertEqual("true", res_deleted["run_unit_tests"])

    def test_CIW_14_invalid_sha_and_output_injection_rejection(self) -> None:
        """CIW-14: 不正 SHA の安全フォールバック・空正規化と GITHUB_OUTPUT 改行拒否を検証する。"""
        all_plugins_csv = ",".join(sorted(detect_ci_changes.ALL_PLUGINS))
        for bad_base in ("--upload-pack=evil", "not-a-sha", "g" * 40, self.BASE_SHA + "\ninjected=1"):
            with self.subTest(bad_base=bad_base):
                res = self._classify(["README.md"], base_sha=bad_base, head_sha=self.HEAD_SHA)
                self.assertEqual(
                    {
                        "changed_plugins": all_plugins_csv,
                        "base_sha": "",
                        "test_plugins": "",
                        "run_unit_tests": "true",
                    },
                    res,
                )

        res_bad_head = self._classify(["README.md"], base_sha=self.BASE_SHA, head_sha="--no-index")
        self.assertEqual(
            {
                "changed_plugins": all_plugins_csv,
                "base_sha": self.BASE_SHA,
                "test_plugins": "",
                "run_unit_tests": "true",
            },
            res_bad_head,
        )

        # load_plugin_version は HEAD または 40 桁 hex 以外を git 実行前に拒否する
        with mock.patch.object(detect_ci_changes.subprocess, "run") as mock_run:
            for bad_rev in ("--help", "main", "abc123", "HEAD\n"):
                with self.subTest(bad_rev=bad_rev):
                    self.assertEqual(
                        (False, None),
                        detect_ci_changes.load_plugin_version(
                            bad_rev, "plugins/agy-core/plugin.json", repo_root=self.fixture_root
                        ),
                    )
            mock_run.assert_not_called()

        # write_github_outputs はキー・値の \r / \n を拒否しファイルへ書き込まない
        tmp = Path(tempfile.mkdtemp(prefix="ciw-output-injection-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        out_path = tmp / "github_output.txt"
        base_outputs = {
            "changed_plugins": "agy-core",
            "base_sha": self.BASE_SHA,
            "test_plugins": "agy-core",
            "run_unit_tests": "true",
        }
        bad_payloads = [
            {**base_outputs, "changed_plugins": "agy-core\nrun_unit_tests=false"},
            {**base_outputs, "base_sha": self.BASE_SHA + "\r"},
            {**base_outputs, "bad\nkey": "value"},
            {**base_outputs, "bad\rkey": "value"},
        ]
        for payload in bad_payloads:
            with self.subTest(payload=payload):
                with self.assertRaises(ValueError):
                    detect_ci_changes.write_github_outputs(out_path, payload)
                self.assertFalse(out_path.exists())

    def test_CIW_15_main_and_load_plugin_version_git_e2e(self) -> None:
        """CIW-15: 一時 Git リポジトリ上で main / load_plugin_version / write_github_outputs を E2E 検証する。"""
        tmp = Path(tempfile.mkdtemp(prefix="ciw-git-e2e-"))
        self.addCleanup(shutil.rmtree, tmp, True)

        def run_git(*args: str) -> str:
            proc = subprocess.run(
                ["git", "-C", str(tmp), *args],
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=True,
            )
            return proc.stdout.strip()

        run_git("init")
        run_git("config", "user.name", "CI Test")
        run_git("config", "user.email", "ci-test@example.invalid")
        run_git("config", "commit.gpgsign", "false")

        for plugin in detect_ci_changes.ALL_PLUGINS:
            scripts_dir = tmp / "plugins" / plugin / "scripts"
            scripts_dir.mkdir(parents=True, exist_ok=True)
            (tmp / "plugins" / plugin / "plugin.json").write_text(
                f'{{"name": "{plugin}", "version": "0.1.0", "description": "base"}}\n',
                encoding="utf-8",
            )
            (scripts_dir / "test_dummy.py").write_text(
                "import unittest\n",
                encoding="utf-8",
            )
        run_git("add", ".")
        run_git("commit", "-m", "base")
        base_sha = run_git("rev-parse", "HEAD")

        # plugin.json の版数バンプコミット
        (tmp / "plugins" / "agy-core" / "plugin.json").write_text(
            '{"name": "agy-core", "version": "0.2.0", "description": "bumped"}\n',
            encoding="utf-8",
        )
        run_git("add", "plugins/agy-core/plugin.json")
        run_git("commit", "-m", "bump agy-core")
        head_sha = run_git("rev-parse", "HEAD")

        self.assertEqual(
            (True, "0.1.0"),
            detect_ci_changes.load_plugin_version(
                base_sha, "plugins/agy-core/plugin.json", repo_root=tmp
            ),
        )
        self.assertEqual(
            (True, "0.2.0"),
            detect_ci_changes.load_plugin_version(
                "HEAD", "plugins/agy-core/plugin.json", repo_root=tmp
            ),
        )

        # 正常系 main() E2E
        out_ok = tmp / "out_ok.txt"
        rc = detect_ci_changes.main(
            env={
                "EVENT_NAME": "pull_request",
                "BASE_SHA": base_sha,
                "HEAD_SHA": head_sha,
                "GITHUB_OUTPUT": str(out_ok),
            },
            repo_root=tmp,
        )
        self.assertEqual(0, rc)
        self.assertEqual(
            [
                "changed_plugins=agy-core",
                f"base_sha={base_sha}",
                "test_plugins=agy-core,agy-quality-gate",
                "run_unit_tests=true",
            ],
            out_ok.read_text(encoding="utf-8").splitlines(),
        )

        # 不正 SHA 時は git diff を呼ばず安全側フォールバックかつ base_sha 空正規化
        out_bad = tmp / "out_bad.txt"
        with mock.patch.object(detect_ci_changes.subprocess, "run") as mock_run:
            rc_bad = detect_ci_changes.main(
                env={
                    "EVENT_NAME": "pull_request",
                    "BASE_SHA": "--no-index",
                    "HEAD_SHA": head_sha,
                    "GITHUB_OUTPUT": str(out_bad),
                },
                repo_root=tmp,
            )
            mock_run.assert_not_called()
        self.assertEqual(0, rc_bad)
        self.assertEqual(
            [
                f"changed_plugins={','.join(sorted(detect_ci_changes.ALL_PLUGINS))}",
                "base_sha=",
                "test_plugins=",
                "run_unit_tests=true",
            ],
            out_bad.read_text(encoding="utf-8").splitlines(),
        )


if __name__ == "__main__":
    unittest.main()
