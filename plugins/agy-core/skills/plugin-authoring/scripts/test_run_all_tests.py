#!/usr/bin/env python3
"""run_all_tests.py の単体テスト (RAT-01〜RAT-14)

テストケースの ID 採番と報告は rule `test-conventions` に従う。
ID は RAT-<連番>。

実行: `python plugins/agy-core/skills/plugin-authoring/scripts/test_run_all_tests.py`
"""

from __future__ import annotations

import contextlib
import io
import json
import platform
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import List, Tuple
from unittest import mock

import run_all_tests


class TestRunAllTests(unittest.TestCase):
    """マルチプラグイン横断テストランナーの単体テスト (RAT-01〜RAT-14)"""

    def make_temp_repo(self) -> Path:
        root = Path(tempfile.mkdtemp(prefix="run-all-tests-fixture-"))
        (root / "plugins" / "agy-core" / "skills").mkdir(parents=True)
        self.addCleanup(shutil.rmtree, root, True)
        return root

    def write_skill_file(
        self, root: Path, skill: str, rel: str, content: str, *, plugin: str = "agy-core"
    ) -> Path:
        target = root / "plugins" / plugin / "skills" / skill / "scripts" / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        return target

    def run_cli(self, argv: List[str]) -> Tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = run_all_tests.main(argv)
        return code, out.getvalue(), err.getvalue()

    def init_git_repo(self, root: Path) -> str:
        """一時ディレクトリを git リポジトリ化し、初回コミットの短縮 SHA を返す。"""
        subprocess.run(
            ["git", "-C", str(root), "init"],
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        subprocess.run(
            ["git", "-C", str(root), "add", "."],
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        subprocess.run(
            [
                "git",
                "-C",
                str(root),
                "-c",
                "user.name=Test User",
                "-c",
                "user.email=test@example.com",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-m",
                "initial commit",
            ],
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        rev = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--short", "HEAD"],
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        return rev.stdout.strip()

    def test_RAT_01_discovers_all_skills_and_aggregates_counts(self) -> None:
        """RAT-01: 複数スキル配下の test_*.py を兄弟インポート付きで実行し件数を集計する。"""
        root = self.make_temp_repo()
        self.write_skill_file(
            root,
            "alpha-skill",
            "helper.py",
            "def greet() -> str:\n    return 'hello'\n",
        )
        self.write_skill_file(
            root,
            "alpha-skill",
            "test_alpha.py",
            (
                "import unittest\n"
                "import helper\n"
                "class AlphaTests(unittest.TestCase):\n"
                "    def test_one(self):\n"
                "        self.assertEqual('hello', helper.greet())\n"
                "    def test_two(self):\n"
                "        self.assertTrue(True)\n"
            ),
        )
        self.write_skill_file(
            root,
            "beta-skill",
            "test_beta.py",
            (
                "import unittest\n"
                "class BetaTests(unittest.TestCase):\n"
                "    def test_only(self):\n"
                "        self.assertEqual(2, 1 + 1)\n"
            ),
            plugin="agy-quality-gate",
        )

        code, out, err = self.run_cli(["--root", str(root)])
        self.assertEqual(0, code, f"stdout={out}\nstderr={err}")
        self.assertIn("alpha-skill", out)
        self.assertIn("beta-skill", out)
        self.assertIn("2 ファイル / 3 件 (PASS 2, FAIL 0)", out)

    def test_RAT_02_fails_when_zero_tests_run_or_empty_skills(self) -> None:
        """RAT-02: 0 件実行のテストファイルおよびテスト 0 本ツリーを終了コード 1 で失敗させる。"""
        root_zero = self.make_temp_repo()
        self.write_skill_file(root_zero, "empty-tests", "test_empty.py", "import unittest\n")
        code, out, _ = self.run_cli(["--root", str(root_zero)])
        self.assertEqual(1, code, out)
        self.assertIn("FAIL", out)
        self.assertIn("0 件", out)

        root_none = self.make_temp_repo()
        (root_none / "plugins" / "agy-core" / "skills" / "no-tests-skill").mkdir(parents=True)
        code_none, out_none, _ = self.run_cli(["--root", str(root_none)])
        self.assertEqual(1, code_none, out_none)
        self.assertIn("0 件", out_none)

    def test_RAT_03_reports_failure_and_continues_remaining_files(self) -> None:
        """RAT-03: 1 ファイルが失敗しても残りのファイルを継続実行し終了コード 1 を返す。"""
        root = self.make_temp_repo()
        self.write_skill_file(
            root,
            "a-fail",
            "test_fail.py",
            (
                "import unittest\n"
                "class FailTests(unittest.TestCase):\n"
                "    def test_boom(self):\n"
                "        self.fail('intentional failure')\n"
            ),
        )
        self.write_skill_file(
            root,
            "b-pass",
            "test_pass.py",
            (
                "import unittest\n"
                "class PassTests(unittest.TestCase):\n"
                "    def test_ok(self):\n"
                "        self.assertTrue(True)\n"
            ),
        )

        code, out, _ = self.run_cli(["--root", str(root)])
        self.assertEqual(1, code, out)
        self.assertIn("a-fail", out)
        self.assertIn("b-pass", out)
        self.assertIn("PASS 1, FAIL 1", out)
        self.assertIn("intentional failure", out)

    def test_RAT_04_skill_filter_and_unknown_skill_validation(self) -> None:
        """RAT-04: --skill / --skills による絞り込みと存在しないスキル指定時の終了コード 2 を確認する。"""
        root = self.make_temp_repo()
        for skill in ("alpha-skill", "beta-skill", "gamma-skill"):
            self.write_skill_file(
                root,
                skill,
                f"test_{skill.replace('-', '_')}.py",
                (
                    "import unittest\n"
                    "class T(unittest.TestCase):\n"
                    "    def test_ok(self):\n"
                    "        self.assertTrue(True)\n"
                ),
            )

        code, out, err = self.run_cli(
            ["--root", str(root), "--skill", "alpha-skill,gamma-skill"]
        )
        self.assertEqual(0, code, f"stdout={out}\nstderr={err}")
        self.assertIn("alpha-skill", out)
        self.assertIn("gamma-skill", out)
        self.assertNotIn("beta-skill", out)

        code2, out2, err2 = self.run_cli(["--root", str(root), "--skills", "beta-skill"])
        self.assertEqual(0, code2, f"stdout={out2}\nstderr={err2}")
        self.assertIn("beta-skill", out2)
        self.assertNotIn("alpha-skill", out2)

        bad_code, _, bad_err = self.run_cli(["--root", str(root), "--skill", "missing-skill"])
        self.assertEqual(2, bad_code)
        self.assertIn("missing-skill", bad_err)

    def test_RAT_05_isolates_cwd_when_test_writes_to_dot(self) -> None:
        """RAT-05: dir='.' へ一時ファイルを作るテストを実行しても対象リポジトリにファイルが残らない。"""
        root = self.make_temp_repo()
        self.write_skill_file(
            root,
            "dot-writer",
            "test_dot_write.py",
            (
                "import unittest\n"
                "from pathlib import Path\n"
                "class DotWriterTests(unittest.TestCase):\n"
                "    def test_write_dot(self):\n"
                "        Path('leaked_artifact.txt').write_text('temp', encoding='utf-8')\n"
                "        self.assertTrue(Path('leaked_artifact.txt').is_file())\n"
            ),
        )

        caller_cwd = Path.cwd()
        self.assertFalse((caller_cwd / "leaked_artifact.txt").exists())

        code, out, err = self.run_cli(["--root", str(root)])
        self.assertEqual(0, code, f"stdout={out}\nstderr={err}")
        self.assertFalse((root / "leaked_artifact.txt").exists())
        self.assertFalse(
            (root / "plugins" / "agy-core" / "skills" / "dot-writer" / "scripts" / "leaked_artifact.txt").exists()
        )
        self.assertFalse((caller_cwd / "leaked_artifact.txt").exists())

    def test_RAT_06_json_output_and_utf8_summary(self) -> None:
        """RAT-06: --format json の構造化出力とマルチバイト文字の UTF-8 出力を確認する。"""
        root = self.make_temp_repo()
        self.write_skill_file(
            root,
            "utf8-skill",
            "test_utf8.py",
            (
                "import unittest\n"
                "class Utf8Tests(unittest.TestCase):\n"
                "    def test_日本語ケース(self):\n"
                "        print('日本語ログ出力')\n"
                "        self.assertTrue(True)\n"
            ),
        )

        code, out, err = self.run_cli(["--root", str(root), "--format", "json", "-v"])
        self.assertEqual(0, code, f"stdout={out}\nstderr={err}")
        payload = json.loads(out)
        self.assertTrue(payload["ok"])
        self.assertEqual(1, payload["total_files"])
        self.assertEqual(1, payload["total_tests"])
        self.assertEqual(1, payload["passed_files"])
        self.assertEqual(0, payload["failed_files"])
        self.assertEqual("utf8-skill", payload["results"][0]["skill"])
        self.assertEqual("agy-core", payload["results"][0]["plugin"])
        self.assertIn("日本語ログ出力", payload["results"][0]["output"])

    def test_RAT_07_discovers_plugin_scripts_and_shared_and_filters_by_plugin(self) -> None:
        """RAT-07: plugins/*/scripts と shared/** を発見し --plugin で絞り込める。"""
        root = self.make_temp_repo()
        self.write_skill_file(
            root,
            "core-skill",
            "test_core.py",
            "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self): self.assertTrue(True)\n",
            plugin="agy-core",
        )
        guard_test = root / "plugins" / "agy-quality-gate" / "scripts" / "test_guard.py"
        guard_test.parent.mkdir(parents=True, exist_ok=True)
        guard_test.write_text(
            "import unittest\nclass G(unittest.TestCase):\n    def test_ok(self): self.assertTrue(True)\n",
            encoding="utf-8",
        )
        shared_test = root / "shared" / "decision1_runtime" / "test_shared.py"
        shared_test.parent.mkdir(parents=True, exist_ok=True)
        shared_test.write_text(
            "import unittest\nclass S(unittest.TestCase):\n    def test_ok(self): self.assertTrue(True)\n",
            encoding="utf-8",
        )

        code_all, out_all, err_all = self.run_cli(["--root", str(root)])
        self.assertEqual(0, code_all, f"stdout={out_all}\nstderr={err_all}")
        self.assertIn("3 ファイル / 3 件 (PASS 3, FAIL 0)", out_all)
        self.assertIn("plugins/agy-quality-gate/scripts/test_guard.py", out_all)
        self.assertIn("shared/decision1_runtime/test_shared.py", out_all)

        code_qg, out_qg, err_qg = self.run_cli(
            ["--root", str(root), "--plugin", "agy-quality-gate"]
        )
        self.assertEqual(0, code_qg, f"stdout={out_qg}\nstderr={err_qg}")
        self.assertIn("1 ファイル / 1 件", out_qg)
        self.assertIn("test_guard.py", out_qg)
        self.assertNotIn("test_core.py", out_qg)
        self.assertNotIn("test_shared.py", out_qg)

        bad_code, _, bad_err = self.run_cli(["--root", str(root), "--plugin", "no-such-plugin"])
        self.assertEqual(2, bad_code)
        self.assertIn("no-such-plugin", bad_err)

    def test_RAT_08_attestation_table_in_clean_git_repo(self) -> None:
        """RAT-08: clean な git リポジトリで --attestation 実行時に表の末尾へ証跡を付加する。"""
        root = self.make_temp_repo()
        self.write_skill_file(
            root,
            "alpha-skill",
            "test_alpha.py",
            (
                "import unittest\n"
                "class AlphaTests(unittest.TestCase):\n"
                "    def test_one(self):\n"
                "        self.assertTrue(True)\n"
            ),
        )
        expected_sha = self.init_git_repo(root)

        code, out, err = self.run_cli(["--root", str(root), "--attestation"])
        self.assertEqual(0, code, f"stdout={out}\nstderr={err}")
        self.assertIn("| スキル | テストファイル | 件数 | 時間(s) | 結果 |", out)
        self.assertIn("### 検証証跡（Attestation）", out)
        self.assertGreater(
            out.index("### 検証証跡（Attestation）"),
            out.index("合計:"),
        )
        self.assertIn(f"| コミット SHA | `{expected_sha}` |", out)
        self.assertNotIn("(dirty)", out)
        self.assertIn("| 検証スコープ | `full` |", out)
        self.assertIn(platform.system(), out)
        self.assertIn("`PASS` (exit code `0`) / 1 ファイル (PASS 1, FAIL 0) / 1 件", out)
        self.assertNotIn(str(root), out)

    def test_RAT_09_format_attestation_partial_and_dirty(self) -> None:
        """RAT-09: 未コミット変更ありで --plugin と --format attestation を実行すると証跡のみ出力する。"""
        root = self.make_temp_repo()
        self.write_skill_file(
            root,
            "core-skill",
            "test_core.py",
            "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self): self.assertTrue(True)\n",
            plugin="agy-core",
        )
        self.write_skill_file(
            root,
            "gate-skill",
            "test_gate.py",
            "import unittest\nclass G(unittest.TestCase):\n    def test_ok(self): self.assertTrue(True)\n",
            plugin="agy-quality-gate",
        )
        expected_sha = self.init_git_repo(root)
        (root / "dirty_marker.txt").write_text("uncommitted change\n", encoding="utf-8")

        code, out, err = self.run_cli(
            ["--root", str(root), "--plugin", "agy-core", "--format", "attestation"]
        )
        self.assertEqual(0, code, f"stdout={out}\nstderr={err}")
        self.assertIn("### 検証証跡（Attestation）", out)
        self.assertEqual(1, out.count("### 検証証跡（Attestation）"))
        self.assertIn(f"| コミット SHA | `{expected_sha}` (dirty) |", out)
        self.assertIn("| 検証スコープ | `partial` (plugins: `agy-core`) |", out)
        self.assertIn("--plugin agy-core --format attestation", out)
        self.assertIn(
            "未指定プラグインおよび shared/ テスト（統合検証または CI で全件実行）",
            out,
        )
        self.assertNotIn("| スキル | テストファイル |", out)

        # --format attestation と --attestation の併用でも二重出力しない
        code2, out2, err2 = self.run_cli(
            [
                "--root",
                str(root),
                "--plugin",
                "agy-core",
                "--format",
                "attestation",
                "--attestation",
            ]
        )
        self.assertEqual(0, code2, f"stdout={out2}\nstderr={err2}")
        self.assertEqual(1, out2.count("### 検証証跡（Attestation）"))

    def test_RAT_10_json_attestation_and_custom_unverified_scope(self) -> None:
        """RAT-10: --format json --attestation と --unverified-scope の構造化出力を検証する。"""
        root = self.make_temp_repo()
        self.write_skill_file(
            root,
            "json-skill",
            "test_json.py",
            "import unittest\nclass J(unittest.TestCase):\n    def test_ok(self): self.assertTrue(True)\n",
        )
        expected_sha = self.init_git_repo(root)
        custom_scope = "Linux ランナーおよび CI 集約検証"

        code, out, err = self.run_cli(
            [
                "--root",
                str(root),
                "--format",
                "json",
                "--attestation",
                "--unverified-scope",
                custom_scope,
            ]
        )
        self.assertEqual(0, code, f"stdout={out}\nstderr={err}")
        payload = json.loads(out)
        for legacy_key in (
            "root",
            "total_files",
            "total_tests",
            "passed_files",
            "failed_files",
            "ok",
            "results",
        ):
            self.assertIn(legacy_key, payload)
        self.assertIn("attestation", payload)
        att = payload["attestation"]
        self.assertEqual(expected_sha, att["commit_sha"])
        self.assertIs(False, att["dirty"])
        self.assertIsInstance(att["os"], str)
        self.assertIsInstance(att["python_version"], str)
        self.assertIsInstance(att["command"], str)
        self.assertEqual("full", att["scope_mode"])
        self.assertEqual([], att["plugins"])
        self.assertEqual([], att["skills"])
        self.assertEqual(1, att["total_files"])
        self.assertEqual(1, att["passed_files"])
        self.assertEqual(0, att["failed_files"])
        self.assertEqual(1, att["total_tests"])
        self.assertEqual("PASS", att["status"])
        self.assertEqual(0, att["exit_code"])
        self.assertEqual(custom_scope, att["unverified_scope"])

        # --attestation 未指定の --format json は従来どおり attestation キーを含まない
        code_plain, out_plain, err_plain = self.run_cli(
            ["--root", str(root), "--format", "json"]
        )
        self.assertEqual(0, code_plain, f"stdout={out_plain}\nstderr={err_plain}")
        self.assertNotIn("attestation", json.loads(out_plain))

    def test_RAT_11_non_git_directory_and_missing_git_fallback(self) -> None:
        """RAT-11: 非 git ディレクトリおよび git 不在時に unknown へ安全フォールバックする。"""
        root = self.make_temp_repo()
        self.write_skill_file(
            root,
            "nogit-skill",
            "test_nogit.py",
            "import unittest\nclass N(unittest.TestCase):\n    def test_ok(self): self.assertTrue(True)\n",
        )

        code, out, err = self.run_cli(["--root", str(root), "--attestation"])
        self.assertEqual(0, code, f"stdout={out}\nstderr={err}")
        self.assertIn("| コミット SHA | `unknown` |", out)
        self.assertNotIn("(dirty)", out)

        with mock.patch("run_all_tests.subprocess.run", side_effect=FileNotFoundError):
            ctx = run_all_tests.collect_git_context(root)
        self.assertEqual(
            {"commit_sha": "unknown", "dirty": None, "is_git_repo": False},
            ctx,
        )

    def test_RAT_12_attestation_on_failure_zero_tests_and_discovery_error(self) -> None:
        """RAT-12: テスト失敗時と 0 件時に FAIL 証跡を出力しつつ終了コード 1 を維持する。"""
        root_fail = self.make_temp_repo()
        self.write_skill_file(
            root_fail,
            "fail-skill",
            "test_fail.py",
            (
                "import unittest\n"
                "class FailTests(unittest.TestCase):\n"
                "    def test_boom(self):\n"
                "        self.fail('boom')\n"
            ),
        )
        code_fail, out_fail, _ = self.run_cli(
            ["--root", str(root_fail), "--format", "attestation"]
        )
        self.assertEqual(1, code_fail, out_fail)
        self.assertIn("### 検証証跡（Attestation）", out_fail)
        self.assertIn("`FAIL` (exit code `1`) / 1 ファイル (PASS 0, FAIL 1) / 1 件", out_fail)

        root_empty = self.make_temp_repo()
        (root_empty / "plugins" / "agy-core" / "skills" / "empty-skill").mkdir(parents=True)
        code_empty, out_empty, _ = self.run_cli(
            ["--root", str(root_empty), "--format", "attestation"]
        )
        self.assertEqual(1, code_empty, out_empty)
        self.assertIn("### 検証証跡（Attestation）", out_empty)
        self.assertIn("`FAIL` (exit code `1`) / 0 ファイル (PASS 0, FAIL 0) / 0 件", out_empty)

        code_err, _, stderr_err = self.run_cli(
            ["--root", str(root_fail), "--plugin", "unknown-plugin", "--attestation"]
        )
        self.assertEqual(2, code_err)
        self.assertIn("unknown-plugin", stderr_err)

    def test_RAT_13_attestation_unverified_scope_for_skill_filters(self) -> None:
        """RAT-13: --skill 指定時および --plugin + --skill 併用時の未検証範囲自動文言を検証する。"""
        root = self.make_temp_repo()
        self.write_skill_file(
            root,
            "alpha-skill",
            "test_alpha.py",
            "import unittest\nclass A(unittest.TestCase):\n    def test_ok(self): self.assertTrue(True)\n",
            plugin="agy-core",
        )
        self.write_skill_file(
            root,
            "beta-skill",
            "test_beta.py",
            "import unittest\nclass B(unittest.TestCase):\n    def test_ok(self): self.assertTrue(True)\n",
            plugin="agy-core",
        )
        self.init_git_repo(root)

        # --skill のみ指定時: 未指定スキル・plugins/*/scripts/・shared/ を明示し、未指定プラグインは含めない
        code_skill, out_skill, err_skill = self.run_cli(
            ["--root", str(root), "--skill", "alpha-skill", "--format", "json", "--attestation"]
        )
        self.assertEqual(0, code_skill, f"stdout={out_skill}\nstderr={err_skill}")
        att_skill = json.loads(out_skill)["attestation"]
        self.assertEqual("partial", att_skill["scope_mode"])
        self.assertIn("未指定スキル", att_skill["unverified_scope"])
        self.assertIn("plugins/*/scripts/", att_skill["unverified_scope"])
        self.assertIn("shared/", att_skill["unverified_scope"])
        self.assertNotIn("未指定プラグイン", att_skill["unverified_scope"])

        # --plugin と --skill の併用時: 未指定プラグインも併せて明示する
        code_both, out_both, err_both = self.run_cli(
            [
                "--root",
                str(root),
                "--plugin",
                "agy-core",
                "--skill",
                "alpha-skill",
                "--format",
                "attestation",
            ]
        )
        self.assertEqual(0, code_both, f"stdout={out_both}\nstderr={err_both}")
        self.assertIn(
            "| 検証スコープ | `partial` (plugins: `agy-core`; skills: `alpha-skill`) |",
            out_both,
        )
        self.assertIn(
            "未指定プラグイン・未指定スキル・plugins/*/scripts/ 直下テストおよび shared/ テスト（統合検証または CI で全件実行）",
            out_both,
        )

    def test_RAT_14_attestation_markdown_escapes_backticks_dollar_and_cr(self) -> None:
        """RAT-14: 証跡 Markdown 生成でバッククォート・$・CR/CRLF・パイプを安全に整形する。"""
        root = self.make_temp_repo()
        self.write_skill_file(
            root,
            "escape-skill",
            "test_escape.py",
            "import unittest\nclass E(unittest.TestCase):\n    def test_ok(self): self.assertTrue(True)\n",
        )
        self.init_git_repo(root)

        tricky_scope = "check `id` and ``$HOME`` and $(whoami)\r\nnext\rline | tail"
        code, out, err = self.run_cli(
            [
                "--root",
                str(root),
                "--format",
                "attestation",
                "--unverified-scope",
                tricky_scope,
            ]
        )
        self.assertEqual(0, code, f"stdout={out}\nstderr={err}")
        self.assertNotIn("\r", out)

        lines = out.splitlines()
        cmd_line = next(line for line in lines if line.startswith("| 実行コマンド | "))
        unverified_line = next(line for line in lines if line.startswith("| 未検証範囲 | "))

        # シェル展開を防ぐためシングルクォートで囲まれ、二重引用符の JSON 形式ではないこと
        self.assertIn("--unverified-scope 'check `id` and ``$HOME`` and $(whoami) next line \\| tail'", cmd_line)
        self.assertNotIn('--unverified-scope "', cmd_line)
        # 最長 2 連バッククォートを含むため、3 連バッククォートフェンスで囲まれること
        self.assertIn("| 実行コマンド | ```python ", cmd_line)
        self.assertTrue(cmd_line.endswith("``` |"), cmd_line)

        # 未検証範囲セルで CR/CRLF が空白化され、パイプがエスケープされること
        self.assertEqual(
            "| 未検証範囲 | check `id` and ``$HOME`` and $(whoami) next line \\| tail |",
            unverified_line,
        )

        # CommonMark 動的バッククォートフェンスの境界ケース
        self.assertEqual("`plain`", run_all_tests._format_markdown_code_span("plain"))
        self.assertEqual("``a`b``", run_all_tests._format_markdown_code_span("a`b"))
        self.assertEqual("`` `edge` ``", run_all_tests._format_markdown_code_span("`edge`"))
        self.assertEqual("``` a ``b`` ```", run_all_tests._format_markdown_code_span("a ``b``"))


if __name__ == "__main__":
    unittest.main()
