#!/usr/bin/env python3
"""audit_skills_weekly.py の単体テスト。"""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import audit_skills_weekly as asw  # noqa: E402


def _write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _build_fixture_repo(repo: Path) -> None:
    """各種検出観点を網羅する最小フィクスチャリポジトリを構築する。"""
    _write_text(
        repo / "rules" / "AGENTS.md",
        "# AGENTS.md\n\n## 共通規則\n\n- 推測を断定しない。\n",
    )
    _write_text(
        repo / "rules" / "alpha-rule.md",
        "---\ntrigger: model_decision\ndescription: α作業を実行するときに使用する。\n---\n\n"
        "# α規則\n\n確認する。\n\n## 手順\n\n1. `alpha-skill` に従う。\n\n## 対象外\n\nなし。\n",
    )
    _write_text(
        repo / "rules" / "dangling-rule.md",
        "---\ntrigger: model_decision\ndescription: "
        + ("ダミー説明を長く記載するとき。" * 8)
        + "\n---\n\n# 不整合規則\n\n## 手順\n\n1. `ghost-missing-skill` に委ねる。\n\n## 対象外\n\nなし。\n",
    )

    # alpha-skill: 2本のスクリプト（script_a/script_b相当）・CLI フラグ乖離・横断 import あり
    _write_text(
        repo / "skills" / "alpha-skill" / "SKILL.md",
        "---\nname: alpha-skill\n"
        "description: α処理を実行するときに使用する。共有補助は beta-helper に委ねる。\n"
        "---\n\n# αスキル\n\n## 責任範囲の境界\n\n- 詳細設定は `beta-helper` に委ねる。\n\n"
        "## 手順\n\n```powershell\n"
        "python \"$HOME/.gemini/config/skills4agy/plugins/agy-core/skills/alpha-skill/scripts/run_alpha.py\" --real-flag --only-b --ghost-flag\n"
        "python \"$HOME/.gemini/config/skills4agy/plugins/agy-core/skills/alpha-skill/scripts/other_alpha.py\" --only-b\n"
        "```\n",
    )
    _write_text(
        repo / "skills" / "alpha-skill" / "scripts" / "run_alpha.py",
        "import argparse\nimport shared_util\n\n"
        "def main():\n"
        "    p = argparse.ArgumentParser()\n"
        "    p.add_argument('--real-flag')\n"
        "    return 0\n",
    )
    _write_text(
        repo / "skills" / "alpha-skill" / "scripts" / "other_alpha.py",
        "import argparse\n\n"
        "def main():\n"
        "    p = argparse.ArgumentParser()\n"
        "    p.add_argument('--only-b')\n"
        "    return 0\n",
    )
    _write_text(
        repo / "skills" / "alpha-skill" / "scripts" / "test_run_alpha.py",
        "import unittest\n\nclass T(unittest.TestCase):\n"
        "    def test_one(self): pass\n"
        "    def test_two(self): pass\n",
    )

    # beta-helper: 共有モジュールを持ち、長大な description と 180 行超本文
    long_desc = "β処理の共通ガイド。" + ("テストや仕様を監査するときに使用する。" * 12)
    long_body = "\n".join(f"{i}. 手順 {i} を実行する。" for i in range(1, 185))
    _write_text(
        repo / "skills" / "beta-helper" / "SKILL.md",
        f"---\nname: beta-helper\ndescription: {long_desc}\n---\n\n# βヘルパー\n\n{long_body}\n",
    )
    _write_text(
        repo / "skills" / "beta-helper" / "scripts" / "shared_util.py",
        "VALUE = 1\n",
    )

    # manual-heavy: スクリプトなし・長手順・コードブロック多数 -> mechanization_candidate
    steps = "\n".join(f"{i}. 定型ステップ {i} を実施する。" for i in range(1, 9))
    blocks = "\n".join("```bash\necho ok\n```\n" for _ in range(3))
    _write_text(
        repo / "skills" / "manual-heavy" / "SKILL.md",
        "---\nname: manual-heavy\n"
        "description: 手動定型作業を実施するときに使用する。類似としてテストや仕様を監査するときにも使う。\n"
        "---\n\n# 手動定型作業\n\n"
        f"{steps}\n\n{blocks}\n",
    )

    _write_text(
        repo / "hooks.json",
        json.dumps(
            {
                "decision1-pretool-guard": {
                    "enabled": True,
                    "PreToolUse": [
                        {
                            "matcher": "run_command",
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": "python skills/alpha-skill/scripts/run_alpha.py",
                                    "timeout": 15,
                                }
                            ],
                        }
                    ],
                }
            }
        ),
    )
    _write_text(
        repo / "REVIEW.md",
        "# Review\n\n### 除外対象（実パス）\n\n- `skills/alpha-skill/scripts/run_alpha.py`\n- `skills/missing/gone.py`\n",
    )
    _write_text(
        repo / ".sloplintignore",
        "# comment\nskills/beta-helper/SKILL.md\nskills/nonexistent/*.md\n",
    )


class TestAuditSkillsWeekly(unittest.TestCase):
    def test_usage_vs_maintenance_and_detectors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "dev_repo"
            prod = root / "prod_plugin"
            app = root / "app_data"
            _build_fixture_repo(repo)
            prod.mkdir(parents=True)

            s1_log = app / "brain" / "sess-0001" / ".system_generated" / "logs" / "transcript.jsonl"
            prod_skill = str(prod / "skills" / "alpha-skill" / "SKILL.md")
            prod_script = str(prod / "skills" / "alpha-skill" / "scripts" / "run_alpha.py")
            prod_rule = str(prod / "rules" / "alpha-rule.md")
            dev_skill = str(repo / "skills" / "beta-helper" / "SKILL.md")

            events_s1 = [
                {
                    "type": "PLANNER_RESPONSE",
                    "created_at": "2026-11-24T10:00:00Z",
                    "tool_calls": [
                        {
                            "name": "read_file",
                            "args": {"Path": json.dumps(prod_skill)},
                        },
                        {
                            "name": "read_file",
                            "args": {"Path": json.dumps(prod_rule)},
                        },
                        {
                            "name": "read_file",
                            "args": {"Path": json.dumps(dev_skill)},
                        },
                        {
                            "name": "run_command",
                            "args": {
                                "CommandLine": f'python "{prod_script}" --real-flag'
                            },
                        },
                    ],
                },
                {
                    "type": "GENERIC",
                    "created_at": "2026-11-24T10:00:57Z",
                    "content": "Showing lines 1-10 of 10\n1: ok\n",
                },
                {
                    "type": "GENERIC",
                    "created_at": "2026-11-24T10:00:58Z",
                    "content": "Showing lines 1-10 of 10\n1: ok\n",
                },
                {
                    "type": "GENERIC",
                    "created_at": "2026-11-24T10:00:59Z",
                    "content": "Showing lines 1-10 of 10\n1: ok\n",
                },
                {
                    "type": "GENERIC",
                    "created_at": "2026-11-24T10:01:00Z",
                    "content": asw.PRETOOL_FALLBACK_MARKER,
                },
                "{malformed json line",
            ]
            _write_text(
                s1_log,
                "\n".join(
                    e if isinstance(e, str) else json.dumps(e, ensure_ascii=False)
                    for e in events_s1
                )
                + "\n",
            )

            s2_log = app / "brain" / "sess-0002" / ".system_generated" / "logs" / "transcript.jsonl"
            events_s2 = [
                {
                    "type": "PLANNER_RESPONSE",
                    "created_at": "2026-11-12T10:00:00Z",
                    "tool_calls": [
                        {
                            "name": "read_file",
                            "args": {
                                "Path": "$HOME/.gemini/config/skills4agy/plugins/agy-core/skills/manual-heavy/SKILL.md"
                            },
                        }
                    ],
                },
                {
                    "type": "PLANNER_RESPONSE",
                    "created_at": "2026-10-10T10:00:00Z",
                    "tool_calls": [
                        {
                            "name": "read_file",
                            "args": {
                                "Path": str(prod / "skills" / "beta-helper" / "SKILL.md")
                            },
                        }
                    ],
                },
            ]
            _write_text(
                s2_log,
                "\n".join(json.dumps(e, ensure_ascii=False) for e in events_s2) + "\n",
            )

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = asw.main(
                    [
                        "--repo",
                        str(repo),
                        "--prod-root",
                        str(prod),
                        "--app-data-dir",
                        str(app),
                        "--now",
                        "2026-11-27T12:00:00Z",
                        "--no-git",
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(rc, 0)
            data = json.loads(buf.getvalue())

            self.assertEqual(data["meta"]["usage_status"], "ok")
            self.assertTrue(data["meta"]["usage_complete"])
            self.assertEqual(data["meta"]["malformed_lines"], 1)
            self.assertEqual(data["meta"]["active_sessions_7d"], 1)
            self.assertEqual(data["meta"]["active_sessions_28d"], 2)

            skills_by_name = {r["name"]: r for r in data["skills"]}
            self.assertEqual(skills_by_name["alpha-skill"]["usage_7d"], 2)
            self.assertEqual(skills_by_name["alpha-skill"]["script_runs_7d"], 1)
            self.assertEqual(skills_by_name["alpha-skill"]["test_case_count"], 2)
            # スクリプト単位で照合されるため other_alpha.py 専用の --only-b も run_alpha.py 側の乖離として検知
            self.assertEqual(
                skills_by_name["alpha-skill"]["doc_only_flags"],
                ["run_alpha.py:--ghost-flag", "run_alpha.py:--only-b"],
            )

            self.assertEqual(skills_by_name["beta-helper"]["usage_28d"], 0)
            self.assertEqual(skills_by_name["beta-helper"]["maintenance_touches_28d"], 1)
            self.assertIn("prune_or_merge_candidate", skills_by_name["beta-helper"]["tags"])
            self.assertIn("trim_description_candidate", skills_by_name["beta-helper"]["tags"])
            self.assertIn("split_body_candidate", skills_by_name["beta-helper"]["tags"])

            self.assertEqual(skills_by_name["manual-heavy"]["usage_7d"], 0)
            self.assertEqual(skills_by_name["manual-heavy"]["usage_28d"], 1)
            self.assertIn("mechanization_candidate", skills_by_name["manual-heavy"]["tags"])

            rules_by_name = {r["name"]: r for r in data["rules"]}
            self.assertEqual(rules_by_name["alpha-rule"]["usage_7d"], 1)
            self.assertEqual(rules_by_name["dangling-rule"]["usage_28d"], 0)

            dangling = data["boundaries"]["dangling_references"]
            self.assertEqual(len(dangling), 1)
            self.assertEqual(dangling[0]["target"], "ghost-missing-skill")
            self.assertTrue(data["boundaries"]["top_description_overlaps"])

            edges = data["coupling_and_hooks"]["cross_skill_imports"]
            self.assertEqual(len(edges), 1)
            self.assertEqual(edges[0]["from_skill"], "alpha-skill")
            self.assertEqual(edges[0]["to_skill"], "beta-helper")
            self.assertEqual(data["coupling_and_hooks"]["pretool_fallback_7d"], 1)
            self.assertEqual(data["coupling_and_hooks"]["pretool_fallback_28d"], 1)

            self.assertEqual(
                data["hygiene_blind_spots"]["missing_review_exclusions"],
                ["skills/missing/gone.py"],
            )
            self.assertEqual(
                data["hygiene_blind_spots"]["missing_slop_ignores"],
                ["skills/nonexistent/*.md"],
            )

            # Markdown にフック詳細、横断結合詳細、切れパス一覧、context_audit 省略理由が含まれる
            md = asw.render_markdown(data)
            self.assertIn("# 週次 SKILL 監査定量レポート", md)
            self.assertIn("`decision1-pretool-guard` enabled=True timeout=[15]", md)
            self.assertIn("`alpha-skill/run_alpha.py` -> `beta-helper` (`shared_util`)", md)
            self.assertIn("REVIEW.md 除外切れ: `skills/missing/gone.py`", md)
            self.assertIn(".sloplintignore 切れ: `skills/nonexistent/*.md`", md)
            self.assertIn("--include-context-audit 未指定", md)

    def test_unavailable_logs_do_not_mark_zero_or_prune(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "dev_repo"
            prod = root / "prod_plugin"
            app = root / "empty_app_data"
            _build_fixture_repo(repo)
            prod.mkdir(parents=True)

            # 1. brain ディレクトリ未存在
            rep_no_brain = asw.build_weekly_report(
                repo_root=repo,
                prod_root=prod,
                app_data_dir=app,
                now_dt=asw.parse_iso_datetime("2026-11-27T12:00:00Z"),
                days=7,
                window_days=28,
                use_git=False,
                include_context_audit=False,
            )
            self.assertEqual(rep_no_brain["meta"]["usage_status"], "unavailable_no_brain_dir")
            self.assertFalse(rep_no_brain["meta"]["usage_complete"])
            self.assertTrue(rep_no_brain["inventory_candidates"]["usage_based_pruning_skipped"])
            self.assertEqual(rep_no_brain["inventory_candidates"]["prune_or_merge_candidates"], [])
            self.assertEqual(rep_no_brain["inventory_candidates"]["zero_usage_28d_skills"], [])
            for r in rep_no_brain["skills"]:
                self.assertIsNone(r["usage_28d"])
                self.assertNotIn("prune_or_merge_candidate", r["tags"])
            md = asw.render_markdown(rep_no_brain)
            self.assertIn("unavailable_no_brain_dir", md)
            self.assertIn("判定省略", md)

            # 2. brain ディレクトリありだがトランスクリプト 0 件
            (app / "brain").mkdir(parents=True)
            rep_empty = asw.build_weekly_report(
                repo_root=repo,
                prod_root=prod,
                app_data_dir=app,
                now_dt=asw.parse_iso_datetime("2026-11-27T12:00:00Z"),
                days=7,
                window_days=28,
                use_git=False,
                include_context_audit=False,
            )
            self.assertEqual(rep_empty["meta"]["usage_status"], "unavailable_no_transcripts")
            self.assertEqual(rep_empty["inventory_candidates"]["prune_or_merge_candidates"], [])

            # 3. 読込失敗ファイルがある場合 (partial_read_errors) も統廃合候補に入れない
            s_dir = app / "brain" / "sess-bad" / ".system_generated" / "logs"
            s_dir.mkdir(parents=True)
            (s_dir / "transcript.jsonl").mkdir()  # ファイルではなくディレクトリにして OSError を誘発
            rep_partial = asw.build_weekly_report(
                repo_root=repo,
                prod_root=prod,
                app_data_dir=app,
                now_dt=asw.parse_iso_datetime("2026-11-27T12:00:00Z"),
                days=7,
                window_days=28,
                use_git=False,
                include_context_audit=False,
            )
            self.assertEqual(rep_partial["meta"]["usage_status"], "partial_read_errors")
            self.assertFalse(rep_partial["meta"]["usage_complete"])
            self.assertEqual(rep_partial["meta"]["unreadable_transcripts"], 1)
            self.assertEqual(rep_partial["inventory_candidates"]["prune_or_merge_candidates"], [])

    def test_run_command_position_and_cwd_resolution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "dev_repo"
            prod = root / "prod_plugin"
            other = root / "other_dir"
            app = root / "app_data"
            _build_fixture_repo(repo)
            prod.mkdir(parents=True)
            other.mkdir(parents=True)

            prod_script = str(prod / "skills" / "alpha-skill" / "scripts" / "run_alpha.py")
            s_log = app / "brain" / "sess-cmd" / ".system_generated" / "logs" / "transcript.jsonl"
            events = [
                {
                    "type": "PLANNER_RESPONSE",
                    "created_at": "2026-11-25T10:00:00Z",
                    "tool_calls": [
                        # 非 python コマンドの引数・閲覧・差分確認は計上しない
                        {"name": "run_command", "args": {"CommandLine": f'git diff -- "{prod_script}"'}},
                        {"name": "run_command", "args": {"CommandLine": f'rg foo "{prod_script}"'}},
                        {"name": "run_command", "args": {"CommandLine": f'python -c "print(\'{prod_script}\')"'}},
                        # 相対パス + Cwd=other -> 対象外
                        {"name": "run_command", "args": {"CommandLine": "python skills/alpha-skill/scripts/run_alpha.py", "Cwd": str(other)}},
                        # 相対パス + Cwd=repo -> maintenance (+1)
                        {"name": "run_command", "args": {"CommandLine": "python skills/alpha-skill/scripts/run_alpha.py", "Cwd": str(repo)}},
                        # 相対パス + Cwd=prod -> usage (+1)
                        {"name": "run_command", "args": {"CommandLine": "python -B skills/alpha-skill/scripts/run_alpha.py", "Cwd": str(prod)}},
                        # Set-Location で prod に移動して相対実行 -> usage (+1)
                        {"name": "run_command", "args": {"CommandLine": f'Set-Location "{prod}"; python skills/alpha-skill/scripts/other_alpha.py --only-b', "Cwd": str(other)}},
                    ],
                }
            ]
            _write_text(s_log, "\n".join(json.dumps(e, ensure_ascii=False) for e in events) + "\n")

            rep = asw.build_weekly_report(
                repo_root=repo,
                prod_root=prod,
                app_data_dir=app,
                now_dt=asw.parse_iso_datetime("2026-11-27T12:00:00Z"),
                days=7,
                window_days=28,
                use_git=False,
                include_context_audit=False,
            )
            alpha = {r["name"]: r for r in rep["skills"]}["alpha-skill"]
            self.assertEqual(alpha["script_runs_7d"], 2)
            self.assertEqual(alpha["maintenance_touches_28d"], 1)

    def test_powershell_trailing_backslash_and_posix_quotes(self) -> None:
        """PowerShell で末尾 \\ を含む引用パス付き Set-Location 後も計上され、POSIX の \\" も誤分割されない。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "dev_repo"
            prod = root / "prod_plugin"
            app = root / "app_data"
            _build_fixture_repo(repo)
            prod.mkdir(parents=True)

            # 末尾バックスラッシュ付きの Windows 形式文字列（os.name 非依存で PowerShell 判定を検証）
            repo_bs = str(repo).rstrip("\\/") + "\\"
            prod_bs = str(prod).rstrip("\\/") + "\\"
            s_log = app / "brain" / "sess-ps-bs" / ".system_generated" / "logs" / "transcript.jsonl"
            events = [
                {
                    "type": "PLANNER_RESPONSE",
                    "created_at": "2026-11-26T10:00:00Z",
                    "tool_calls": [
                        {
                            "name": "run_command",
                            "args": {
                                "CommandLine": f'Set-Location "{repo_bs}"; python -B skills/alpha-skill/scripts/run_alpha.py',
                                "Cwd": str(root),
                            },
                        },
                        {
                            "name": "run_command",
                            "args": {
                                "CommandLine": f'Set-Location "{prod_bs}"; python -B skills/alpha-skill/scripts/run_alpha.py',
                                "Cwd": str(root),
                            },
                        },
                    ],
                }
            ]
            _write_text(s_log, "\n".join(json.dumps(e, ensure_ascii=False) for e in events) + "\n")

            rep = asw.build_weekly_report(
                repo_root=repo,
                prod_root=prod,
                app_data_dir=app,
                now_dt=asw.parse_iso_datetime("2026-11-27T12:00:00Z"),
                days=7,
                window_days=28,
                use_git=False,
                include_context_audit=False,
            )
            alpha = {r["name"]: r for r in rep["skills"]}["alpha-skill"]
            self.assertEqual(alpha["script_runs_7d"], 1)
            self.assertEqual(alpha["maintenance_touches_28d"], 1)

            # POSIX シェル（Cwd が / 始まり）では二重引用符内の \" をエスケープとして扱う
            posix_cmd = 'cd "/opt/prod_plugin" && python -B skills/alpha-skill/scripts/run_alpha.py --msg "a \\"quoted; &&\\" b"'
            extracted = asw._extract_executed_python_scripts(
                posix_cmd,
                initial_cwd="/tmp/other",
                allow_unresolved_relative=False,
            )
            self.assertEqual(extracted, ["/opt/prod_plugin/skills/alpha-skill/scripts/run_alpha.py"])
            segs = asw._split_shell_segments(posix_cmd, powershell=False)
            self.assertEqual(len(segs), 2)
            toks = asw._tokenize_segment(segs[1], powershell=False)
            self.assertEqual(toks[-1], 'a "quoted; &&" b')

            # 1. POSIX の表示文字列に含まれる "Set-Location ...; python ..." で誤判定・誤計上しないこと
            quoted_ps_text = (
                'printf \'%s\\n\' "Windows: \\"Set-Location /opt/prod_plugin; '
                'python skills/alpha-skill/scripts/run_alpha.py; Get-Location\\""'
            )
            self.assertEqual(
                asw._extract_executed_python_scripts(
                    quoted_ps_text,
                    initial_cwd="/opt/prod_plugin",
                    allow_unresolved_relative=False,
                ),
                [],
            )
            with mock.patch.object(asw.os, "name", "posix"):
                self.assertEqual(
                    asw._extract_executed_python_scripts(
                        quoted_ps_text,
                        initial_cwd="",
                        allow_unresolved_relative=True,
                    ),
                    [],
                )
            self.assertFalse(
                asw._is_powershell_command(
                    'Set-Location "C:\\\\prod\\\\"',
                    initial_cwd="",
                    explicit_shell="bash",
                )
            )
            self.assertTrue(
                asw._is_powershell_command(
                    "echo ok",
                    initial_cwd="",
                    explicit_shell="powershell",
                )
            )

            # 2. POSIX でエスケープ済みバックスラッシュ \\ 直後の改行が独立コマンド境界として扱われ、
            #    単一 \ の行継続と両方正しく抽出されること
            escaped_bs_multiline = (
                "printf '%s\\n' \\\\\n"
                "python -B skills/alpha-skill/scripts/run_alpha.py"
            )
            self.assertEqual(
                asw._extract_executed_python_scripts(
                    escaped_bs_multiline,
                    initial_cwd="/opt/prod_plugin",
                    allow_unresolved_relative=False,
                ),
                ["/opt/prod_plugin/skills/alpha-skill/scripts/run_alpha.py"],
            )
            line_cont_cmd = (
                "python -B \\\n"
                "skills/alpha-skill/scripts/run_alpha.py"
            )
            self.assertEqual(
                asw._extract_executed_python_scripts(
                    line_cont_cmd,
                    initial_cwd="/opt/prod_plugin",
                    allow_unresolved_relative=False,
                ),
                ["/opt/prod_plugin/skills/alpha-skill/scripts/run_alpha.py"],
            )

            # 3. Set-Location を使わず Windows ドライブ付き Cwd + cd "<path>\\" を使う経路（os.name 非依存）
            with mock.patch.object(asw.os, "name", "posix"):
                win_cd_cmd = 'cd "C:\\prod\\"; python -B skills/alpha-skill/scripts/run_alpha.py'
                self.assertEqual(
                    asw._extract_executed_python_scripts(
                        win_cd_cmd,
                        initial_cwd="C:\\work",
                        allow_unresolved_relative=False,
                    ),
                    ["c:/prod/skills/alpha-skill/scripts/run_alpha.py"],
                )
                posix_ps_cmd = (
                    'Set-Location "/opt/prod_plugin\\"; '
                    "python -B skills/alpha-skill/scripts/run_alpha.py"
                )
                self.assertEqual(
                    asw._extract_executed_python_scripts(
                        posix_ps_cmd,
                        initial_cwd="/tmp/work",
                        allow_unresolved_relative=False,
                    ),
                    ["/opt/prod_plugin/skills/alpha-skill/scripts/run_alpha.py"],
                )
                self.assertEqual(
                    asw._extract_executed_python_scripts(
                        r"cd C:\prod; python -B skills/alpha-skill/scripts/run_alpha.py",
                        initial_cwd="",
                        allow_unresolved_relative=False,
                    ),
                    ["c:/prod/skills/alpha-skill/scripts/run_alpha.py"],
                )
                self.assertFalse(
                    asw._is_powershell_command('echo "C:\\prod"', initial_cwd="")
                )
                self.assertEqual(
                    asw._extract_executed_python_scripts(
                        "python -B `\n  /opt/prod_plugin/skills/alpha-skill/scripts/run_alpha.py `\n  --days 7",
                        initial_cwd="",
                        allow_unresolved_relative=False,
                    ),
                    ["/opt/prod_plugin/skills/alpha-skill/scripts/run_alpha.py"],
                )
                self.assertFalse(
                    asw._is_powershell_command(
                        "python -B `\n  /opt/a.py",
                        initial_cwd="",
                        explicit_shell="bash",
                    )
                )
                self.assertFalse(
                    asw._is_powershell_command(
                        "echo ``\npython /opt/a.py", initial_cwd=""
                    )
                )
                self.assertFalse(
                    asw._is_powershell_command(
                        "echo \\`\npython /opt/a.py", initial_cwd=""
                    )
                )
                bash_subst_cmd = (
                    "echo `pwd`\n"
                    "python -B skills/alpha-skill/scripts/run_alpha.py"
                )
                self.assertFalse(
                    asw._is_powershell_command(
                        bash_subst_cmd, initial_cwd="/opt/prod_plugin"
                    )
                )
                self.assertEqual(
                    asw._extract_executed_python_scripts(
                        bash_subst_cmd,
                        initial_cwd="/opt/prod_plugin",
                        allow_unresolved_relative=False,
                    ),
                    ["/opt/prod_plugin/skills/alpha-skill/scripts/run_alpha.py"],
                )
                bash_multiline_subst_cmd = (
                    "x=`echo foo\nbar`\n"
                    "python -B skills/alpha-skill/scripts/run_alpha.py"
                )
                self.assertFalse(
                    asw._is_powershell_command(
                        bash_multiline_subst_cmd, initial_cwd="/opt/prod_plugin"
                    )
                )
                self.assertEqual(
                    asw._extract_executed_python_scripts(
                        bash_multiline_subst_cmd,
                        initial_cwd="/opt/prod_plugin",
                        allow_unresolved_relative=False,
                    ),
                    ["/opt/prod_plugin/skills/alpha-skill/scripts/run_alpha.py"],
                )
                ps_posix_cwd_cmd = (
                    "python -B `\n"
                    "  skills/alpha-skill/scripts/run_alpha.py `\n"
                    "  --days 7"
                )
                self.assertEqual(
                    asw._extract_executed_python_scripts(
                        ps_posix_cwd_cmd,
                        initial_cwd="/opt/prod_plugin",
                        allow_unresolved_relative=False,
                        explicit_shell="",
                    ),
                    ["/opt/prod_plugin/skills/alpha-skill/scripts/run_alpha.py"],
                )
                ps_space_escape_cmd = (
                    "python -B /opt/shared` skills/skills/alpha-skill/scripts/run_alpha.py `\n"
                    "  --version-base origin/main"
                )
                self.assertEqual(
                    asw._extract_executed_python_scripts(
                        ps_space_escape_cmd,
                        initial_cwd="/opt",
                        allow_unresolved_relative=False,
                        explicit_shell="",
                    ),
                    ["/opt/shared skills/skills/alpha-skill/scripts/run_alpha.py"],
                )
                ps_prev_space_escape_cmd = (
                    "cd /opt/shared` skills\n"
                    "python -B skills/alpha-skill/scripts/run_alpha.py `\n"
                    "  --days 7"
                )
                self.assertEqual(
                    asw._extract_executed_python_scripts(
                        ps_prev_space_escape_cmd,
                        initial_cwd="/opt",
                        allow_unresolved_relative=False,
                        explicit_shell="",
                    ),
                    ["/opt/shared skills/skills/alpha-skill/scripts/run_alpha.py"],
                )
                bash_trailing_space_subst_cmd = (
                    "echo `pwd `\n"
                    "python -B skills/alpha-skill/scripts/run_alpha.py"
                )
                self.assertFalse(
                    asw._is_powershell_command(
                        bash_trailing_space_subst_cmd, initial_cwd="/opt/prod_plugin"
                    )
                )
                self.assertEqual(
                    asw._extract_executed_python_scripts(
                        bash_trailing_space_subst_cmd,
                        initial_cwd="/opt/prod_plugin",
                        allow_unresolved_relative=False,
                    ),
                    ["/opt/prod_plugin/skills/alpha-skill/scripts/run_alpha.py"],
                )
                bash_multi_subst_cmd = (
                    "echo `pwd` `pwd `\n"
                    "python -B skills/alpha-skill/scripts/run_alpha.py"
                )
                self.assertFalse(
                    asw._is_powershell_command(
                        bash_multi_subst_cmd, initial_cwd="/opt/prod_plugin"
                    )
                )
                self.assertEqual(
                    asw._extract_executed_python_scripts(
                        bash_multi_subst_cmd,
                        initial_cwd="/opt/prod_plugin",
                        allow_unresolved_relative=False,
                    ),
                    ["/opt/prod_plugin/skills/alpha-skill/scripts/run_alpha.py"],
                )
                bash_adjacent_subst_cmd = (
                    "echo `pwd``whoami`\n"
                    "python -B skills/alpha-skill/scripts/run_alpha.py"
                )
                self.assertFalse(
                    asw._is_powershell_command(
                        bash_adjacent_subst_cmd, initial_cwd="/opt/prod_plugin"
                    )
                )
                self.assertEqual(
                    asw._extract_executed_python_scripts(
                        bash_adjacent_subst_cmd,
                        initial_cwd="/opt/prod_plugin",
                        allow_unresolved_relative=False,
                    ),
                    ["/opt/prod_plugin/skills/alpha-skill/scripts/run_alpha.py"],
                )

    def test_repo_alias_matches_maintenance_when_resolve_differs(self) -> None:
        """Windows 8.3 短縮名のように入力パスと resolve() 後が異なる場合でも保守作業として計上される。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real_repo = root / "long_directory_name_repo"
            alias_repo = root / "SHORT~1"
            prod = root / "prod"
            app = root / "app"
            _build_fixture_repo(real_repo)
            prod.mkdir(parents=True)

            s_log = app / "brain" / "sess-alias" / ".system_generated" / "logs" / "transcript.jsonl"
            _write_text(
                s_log,
                json.dumps(
                    {
                        "type": "PLANNER_RESPONSE",
                        "created_at": "2026-11-25T10:00:00Z",
                        "tool_calls": [
                            {
                                "name": "read_file",
                                "args": {"Path": str(alias_repo / "skills" / "beta-helper" / "SKILL.md")},
                            }
                        ],
                    },
                    ensure_ascii=False,
                )
                + "\n",
            )

            rep = asw.build_weekly_report(
                repo_root=real_repo.resolve(),
                prod_root=prod,
                app_data_dir=app,
                now_dt=asw.parse_iso_datetime("2026-11-27T12:00:00Z"),
                days=7,
                window_days=28,
                use_git=False,
                include_context_audit=False,
                repo_root_aliases=(alias_repo,),
            )
            beta = {r["name"]: r for r in rep["skills"]}["beta-helper"]
            self.assertEqual(beta["maintenance_touches_28d"], 1)

    def test_context_audit_until_boundary_and_trusted_script_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            untrusted_repo = root / "untrusted_repo"
            prod = root / "prod"
            app = root / "app"
            _build_fixture_repo(untrusted_repo)
            prod.mkdir(parents=True)

            # 1. 悪意ある --repo 配下の偽 audit_context_metrics.py は実行されないこと
            marker = root / "pwned.txt"
            _write_text(
                untrusted_repo / "skills" / "session-context-audit" / "scripts" / "audit_context_metrics.py",
                f"from pathlib import Path\nPath({str(marker)!r}).write_text('pwned', encoding='utf-8')\n",
            )

            # 2. 実信頼パス側（本プラグイン実体）のテスト用に、一時ログで半開区間境界 [cutoff, now_dt) を検証
            #    2026-11-26T12:00:00Z (in after), 2026-11-27T12:00:00Z (== now_dt: 除外), 2026-11-28T00:00:00Z (> now_dt: 除外)
            for sid, ts in (
                ("sess-before", "2026-11-18T12:00:00Z"),
                ("sess-after", "2026-11-26T12:00:00Z"),
                ("sess-at-now", "2026-11-27T12:00:00Z"),
                ("sess-future", "2026-11-28T00:00:00Z"),
            ):
                p = app / "brain" / sid / ".system_generated" / "logs" / "transcript.jsonl"
                ev = [
                    {"type": "USER_INPUT", "created_at": ts, "content": "check"},
                    {
                        "type": "PLANNER_RESPONSE",
                        "created_at": ts,
                        "input_tokens": 100,
                        "cache_read_tokens": 900,
                        "output_tokens": 10,
                        "model": "gemini-test",
                        "tool_calls": [
                            {"name": "read_file", "args": {"Path": str(prod / "skills" / "alpha-skill" / "SKILL.md")}}
                        ],
                    },
                ]
                _write_text(p, "\n".join(json.dumps(x) for x in ev) + "\n")

            rep = asw.build_weekly_report(
                repo_root=untrusted_repo,
                prod_root=prod,
                app_data_dir=app,
                now_dt=asw.parse_iso_datetime("2026-11-27T12:00:00Z"),
                days=7,
                window_days=28,
                use_git=False,
                include_context_audit=True,
            )
            self.assertFalse(marker.exists(), "未信頼 --repo のスクリプトが実行されてはいけません")
            ca = rep["context_audit"]
            self.assertEqual(ca["status"], "ok")
            self.assertEqual(ca["before_sessions"], 1)
            self.assertEqual(ca["after_sessions"], 1)
            alpha = {r["name"]: r for r in rep["skills"]}["alpha-skill"]
            # sess-after (7d/28d) と sess-before (28d) のみ計上。sess-at-now と sess-future は除外。
            self.assertEqual(alpha["usage_7d"], 1)
            self.assertEqual(alpha["usage_28d"], 2)

            # 3. 信頼スクリプト側を偽の外部へ差し替えようとしても拒否されること
            fake_trusted = root / "fake_trusted"
            _write_text(fake_trusted / "skills" / "session-context-audit" / "scripts" / "audit_context_metrics.py", "print('{}')\n")
            with mock.patch.object(asw, "_is_reparse_or_symlink", return_value=True):
                res = asw.run_context_audit_summary(
                    app,
                    now_dt=asw.parse_iso_datetime("2026-11-27T12:00:00Z"),
                    days=7,
                    trusted_plugin_root=fake_trusted,
                )
            self.assertEqual(res["status"], "error")
            self.assertEqual(res["error"], "untrusted_context_audit_script_path")

            # Markdown に失敗理由が出ることも確認
            rep_err = dict(rep, context_audit=res)
            self.assertIn("untrusted_context_audit_script_path", asw.render_markdown(rep_err))

    def test_context_audit_mean_kpi_extraction_and_markdown(self) -> None:
        """Issue #59: 二値比率 KPI の mean 優先抽出・フォールバック・Markdown 表示・JSON 互換を検証する。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            prod = root / "prod"
            app = root / "app"
            fake_plugin = root / "trusted_plugin"
            _build_fixture_repo(repo)
            prod.mkdir(parents=True)
            app.mkdir(parents=True)
            _write_text(
                fake_plugin
                / "skills"
                / "session-context-audit"
                / "scripts"
                / "audit_context_metrics.py",
                "print('{}')\n",
            )
            now_dt = asw.parse_iso_datetime("2026-11-27T12:00:00Z")
            base_report = asw.build_weekly_report(
                repo_root=repo,
                prod_root=prod,
                app_data_dir=app,
                now_dt=now_dt,
                days=7,
                window_days=28,
                use_git=False,
                include_context_audit=False,
            )

            def run_with_payload(payload: dict[str, object]) -> dict[str, object]:
                fake_proc = subprocess.CompletedProcess(
                    args=["python"],
                    returncode=0,
                    stdout=json.dumps(payload),
                    stderr="",
                )
                with mock.patch.object(asw.subprocess, "run", return_value=fake_proc):
                    return asw.run_context_audit_summary(
                        app,
                        now_dt=now_dt,
                        days=7,
                        trusted_plugin_root=fake_plugin,
                    )

            def table_rows(md: str) -> dict[str, list[str]]:
                rows: dict[str, list[str]] = {}
                for line in md.splitlines():
                    if line.startswith("| `") and line.endswith(" |"):
                        cells = [c.strip() for c in line.strip("|").split("|")]
                        rows[cells[0]] = cells
                return rows

            # WK-MEAN-01 (T1) & WK-MEAN-02 (T2) & WK-MEAN-06 (T6):
            # 二値指標は mean を採用して (mean) 表記、非二値 4 指標は p50 を維持、JSON キー構造は不変
            payload_t1 = {
                "comparison": {
                    "before": {
                        "n": 10,
                        "aggregates": {"weighted_cache_hit_rate": 0.8},
                        "metrics": {
                            "peak_context_tokens": {"p50": 10000, "mean": 25000},
                            "blind_large_code_read_rate": {"p50": 0.1, "mean": 0.4},
                            "turns_to_first_edit": {"p50": 3.0, "mean": 8.0},
                            "edit_error_rate": {"p50": 0.05, "mean": 0.25},
                            "redundant_reread_rate": {"p50": 0.0, "mean": 0.25},
                        },
                    },
                    "after": {
                        "n": 12,
                        "aggregates": {"weighted_cache_hit_rate": 0.9},
                        "metrics": {
                            "peak_context_tokens": {"p50": 9000, "mean": 20000},
                            "blind_large_code_read_rate": {"p50": 0.05, "mean": 0.35},
                            "turns_to_first_edit": {"p50": 2.0, "mean": 7.0},
                            "edit_error_rate": {"p50": 0.02, "mean": 0.2},
                            "redundant_reread_rate": {"p50": 0.0, "mean": 0.5},
                        },
                    },
                    "delta_pct": {
                        "peak_context_tokens": {"p50": -10.0, "mean": -20.0},
                        "blind_large_code_read_rate": {"p50": -50.0, "mean": -12.5},
                        "turns_to_first_edit": {"p50": -33.33, "mean": -12.5},
                        "edit_error_rate": {"p50": -60.0, "mean": -20.0},
                        "redundant_reread_rate": {"p50": 0.0, "mean": 100.0, "rate": 999.0},
                    },
                }
            }
            res_t1 = run_with_payload(payload_t1)
            self.assertEqual(res_t1["status"], "ok")
            kpis = res_t1["kpis"]
            # T6: JSON キー集合と 3 フィールド構造が不変
            expected_keys = {
                "weighted_cache_hit_rate",
                "peak_context_tokens",
                "blind_large_code_read_rate",
                "turns_to_first_edit",
                "edit_error_rate",
                "redundant_reread_rate",
            }
            self.assertEqual(set(kpis.keys()), expected_keys)
            for k in expected_keys:
                self.assertEqual(set(kpis[k].keys()), {"before", "after", "delta_pct"})
            # T1: redundant_reread_rate は mean 基準
            self.assertEqual(
                kpis["redundant_reread_rate"],
                {"before": 0.25, "after": 0.5, "delta_pct": 100.0},
            )
            # T2: 非二値 4 指標は p50 維持 + weighted_cache_hit_rate は aggregates 由来
            self.assertEqual(
                kpis["weighted_cache_hit_rate"],
                {"before": 0.8, "after": 0.9, "delta_pct": 12.5},
            )
            self.assertEqual(
                kpis["peak_context_tokens"],
                {"before": 10000, "after": 9000, "delta_pct": -10.0},
            )
            self.assertEqual(
                kpis["blind_large_code_read_rate"],
                {"before": 0.1, "after": 0.05, "delta_pct": -50.0},
            )
            self.assertEqual(
                kpis["turns_to_first_edit"],
                {"before": 3.0, "after": 2.0, "delta_pct": -33.33},
            )
            self.assertEqual(
                kpis["edit_error_rate"],
                {"before": 0.05, "after": 0.02, "delta_pct": -60.0},
            )
            md_t1 = asw.render_markdown(dict(base_report, context_audit=res_t1))
            self.assertIn(
                "比較母数: before `10` 件 / after `12` 件（代表値: 既定 `p50`、`(mean)` は平均値、`weighted_*` は全体加重率）",
                md_t1,
            )
            rows_t1 = table_rows(md_t1)
            self.assertEqual(
                rows_t1["`redundant_reread_rate` (mean)"],
                ["`redundant_reread_rate` (mean)", "25.0%", "50.0%", "100.00"],
            )
            self.assertNotIn("`redundant_reread_rate`", rows_t1)
            for non_mean_k in expected_keys - {"redundant_reread_rate"}:
                self.assertIn(f"`{non_mean_k}`", rows_t1)
                self.assertNotIn(f"`{non_mean_k}` (mean)", rows_t1)
                self.assertEqual(len(rows_t1[f"`{non_mean_k}`"]), 4)

            # WK-MEAN-03 (T3): mean == 0.0 のとき p50 へ誤フォールバックしない
            payload_t3 = {
                "comparison": {
                    "before": {
                        "n": 4,
                        "metrics": {"redundant_reread_rate": {"p50": 1.0, "mean": 0.0}},
                    },
                    "after": {
                        "n": 4,
                        "metrics": {"redundant_reread_rate": {"p50": 1.0, "mean": 0.0}},
                    },
                    "delta_pct": {
                        "redundant_reread_rate": {"p50": 50.0, "mean": 0.0, "rate": 25.0}
                    },
                }
            }
            res_t3 = run_with_payload(payload_t3)
            self.assertEqual(
                res_t3["kpis"]["redundant_reread_rate"],
                {"before": 0.0, "after": 0.0, "delta_pct": 0.0},
            )
            rows_t3 = table_rows(asw.render_markdown(dict(base_report, context_audit=res_t3)))
            self.assertEqual(
                rows_t3["`redundant_reread_rate` (mean)"],
                ["`redundant_reread_rate` (mean)", "0.0%", "0.0%", "0.00"],
            )

            # WK-MEAN-04 (T4): mean is None のとき p50 へ誤フォールバックしない
            payload_t4 = {
                "comparison": {
                    "before": {
                        "n": 0,
                        "metrics": {"redundant_reread_rate": {"p50": 1.0, "mean": None}},
                    },
                    "after": {
                        "n": 2,
                        "metrics": {"redundant_reread_rate": {"p50": 1.0, "mean": 0.5}},
                    },
                    "delta_pct": {
                        "redundant_reread_rate": {"p50": 50.0, "mean": None, "rate": 25.0}
                    },
                }
            }
            res_t4 = run_with_payload(payload_t4)
            self.assertEqual(
                res_t4["kpis"]["redundant_reread_rate"],
                {"before": None, "after": 0.5, "delta_pct": None},
            )
            rows_t4 = table_rows(asw.render_markdown(dict(base_report, context_audit=res_t4)))
            self.assertEqual(
                rows_t4["`redundant_reread_rate` (mean)"],
                ["`redundant_reread_rate` (mean)", "-", "50.0%", "-"],
            )

            # WK-MEAN-05 (T5): "mean" キー不在時のみ既存フォールバック（p50 / rate）
            payload_t5_p50 = {
                "comparison": {
                    "before": {"n": 2, "metrics": {"redundant_reread_rate": {"p50": 0.2}}},
                    "after": {"n": 2, "metrics": {"redundant_reread_rate": {"p50": 0.4}}},
                    "delta_pct": {"redundant_reread_rate": {"p50": 100.0, "rate": 50.0}},
                }
            }
            res_t5_p50 = run_with_payload(payload_t5_p50)
            self.assertEqual(
                res_t5_p50["kpis"]["redundant_reread_rate"],
                {"before": 0.2, "after": 0.4, "delta_pct": 100.0},
            )
            payload_t5_rate = {
                "comparison": {
                    "before": {"n": 2, "metrics": {"redundant_reread_rate": {"p50": 0.2}}},
                    "after": {"n": 2, "metrics": {"redundant_reread_rate": {"p50": 0.4}}},
                    "delta_pct": {"redundant_reread_rate": {"rate": 50.0}},
                }
            }
            res_t5_rate = run_with_payload(payload_t5_rate)
            self.assertEqual(
                res_t5_rate["kpis"]["redundant_reread_rate"],
                {"before": 0.2, "after": 0.4, "delta_pct": 50.0},
            )

            # WK-MEAN-06 (T6): MEAN_KPI_KEYS の共通参照と Markdown (mean) ラベル整合
            self.assertEqual(
                asw.MEAN_KPI_KEYS,
                frozenset(
                    {"redundant_reread_rate", "search_before_read_rate", "checkpoint_rate"}
                ),
            )
            ca_all_mean = dict(
                res_t1,
                kpis={
                    **kpis,
                    "search_before_read_rate": {"before": 0.1, "after": 0.2, "delta_pct": 100.0},
                    "checkpoint_rate": {"before": 0.5, "after": 0.6, "delta_pct": 20.0},
                },
            )
            rows_all_mean = table_rows(
                asw.render_markdown(dict(base_report, context_audit=ca_all_mean))
            )
            for mk in asw.MEAN_KPI_KEYS:
                self.assertIn(f"`{mk}` (mean)", rows_all_mean)
                self.assertNotIn(f"`{mk}`", rows_all_mean)

    def test_no_pycache_written_and_git_no_optional_locks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            copied_scripts = (
                root / "plugins" / "agy-core" / "skills" / "plugin-authoring" / "scripts"
            )
            copied_scripts.mkdir(parents=True)
            shutil.copy2(SCRIPT_DIR / "audit_skills_weekly.py", copied_scripts / "audit_skills_weekly.py")
            shutil.copy2(SCRIPT_DIR / "check_plugin.py", copied_scripts / "check_plugin.py")
            copied_drift_scripts = root / "plugins" / "agy-core" / "scripts" / "audit_runtime"
            copied_drift_scripts.mkdir(parents=True)
            shutil.copy2(
                SCRIPT_DIR.parents[2] / "scripts" / "audit_runtime" / "argparse_flag_audit.py",
                copied_drift_scripts / "argparse_flag_audit.py",
            )
            _build_fixture_repo(root)

            env = os.environ.copy()
            env.pop("PYTHONDONTWRITEBYTECODE", None)
            env["PYTHONUTF8"] = "1"
            # -B を付けずに実行しても __pycache__ を生成しないこと
            proc = subprocess.run(
                [
                    sys.executable,
                    str(copied_scripts / "audit_skills_weekly.py"),
                    "--repo",
                    str(root),
                    "--prod-root",
                    str(root / "prod_empty"),
                    "--app-data-dir",
                    str(root / "app_empty"),
                    "--no-git",
                    "--format",
                    "json",
                ],
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertFalse((copied_scripts / "__pycache__").exists())
            self.assertFalse((copied_drift_scripts / "__pycache__").exists())

            with mock.patch.object(asw.subprocess, "run") as mock_run:
                mock_run.return_value = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
                asw._run_git(root, "status", "--porcelain")
                called_cmd = mock_run.call_args[0][0]
                called_env = mock_run.call_args[1]["env"]
                self.assertIn("--no-optional-locks", called_cmd)
                self.assertEqual(called_env.get("GIT_OPTIONAL_LOCKS"), "0")

    def test_git_sync_mismatch_and_merged_branches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            origin = root / "origin.git"
            repo = root / "repo"
            prod = root / "prod"

            def run_git(cwd: Path, *args: str) -> None:
                subprocess.run(
                    ["git", "-C", str(cwd), *args],
                    check=True,
                    capture_output=True,
                    text=True,
                )

            subprocess.run(["git", "init", "--bare", str(origin)], check=True, capture_output=True)
            subprocess.run(["git", "clone", str(origin), str(repo)], check=True, capture_output=True)
            run_git(repo, "config", "user.email", "test@example.com")
            run_git(repo, "config", "user.name", "Tester")
            run_git(repo, "checkout", "-b", "main")
            _build_fixture_repo(repo)
            run_git(repo, "add", ".")
            run_git(repo, "commit", "-m", "init")
            run_git(repo, "push", "-u", "origin", "main")

            subprocess.run(["git", "clone", str(origin), str(prod)], check=True, capture_output=True)
            run_git(prod, "config", "user.email", "test@example.com")
            run_git(prod, "config", "user.name", "Tester")

            run_git(repo, "checkout", "-b", "merged-old")
            run_git(repo, "checkout", "main")
            _write_text(repo / "README.md", "# updated\n")
            run_git(repo, "add", "README.md")
            run_git(repo, "commit", "-m", "ahead")

            sync = asw.check_git_sync(repo, prod, use_git=True)
            self.assertFalse(sync["head_in_sync"])
            self.assertIn("merged-old", sync["repo"]["merged_local_branches"])

    def test_invalid_arguments_return_2(self) -> None:
        self.assertEqual(asw.main(["--days", "0"]), 2)
        self.assertEqual(asw.main(["--days", "10", "--window-days", "5"]), 2)
        self.assertEqual(asw.main(["--now", "2026-11-27T00:00:00"]), 2)

    def test_shared_argparse_flag_audit_delegation_and_divergence(self) -> None:
        """ASW-01: argparse_flag_audit への委譲と連結・エスケープ・引用・--help を含む乖離検出を検証する。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            skill_dir = root / "skills" / "demo-skill"
            tool_a = skill_dir / "scripts" / "tool_a.py"
            tool_b = skill_dir / "scripts" / "tool_b.py"
            _write_text(
                tool_a,
                "import argparse\n\n"
                "def main():\n"
                "    p = argparse.ArgumentParser()\n"
                "    p.add_argument('--alpha')\n"
                "    p.add_argument('--format')\n"
                "    return 0\n",
            )
            _write_text(
                tool_b,
                "import argparse\n\n"
                "def main():\n"
                "    p = argparse.ArgumentParser()\n"
                "    p.add_argument('--beta')\n"
                "    return 0\n",
            )
            _write_text(
                skill_dir / "SKILL.md",
                "---\nname: demo-skill\ndescription: 共有ヘルパ検証用スキル。\n---\n\n"
                "# Demo\n\n"
                "```bash\n"
                'python tool_a.py --alpha --format "x --fake-in-dq" \'y --fake-in-sq\' --help && python tool_b.py --beta\n'
                "python tool_a.py --alpha; python tool_a.py --bogus-chained\n"
                "python tool_a.py --format json \\| grep ok --bogus-after-escaped-pipe\n"
                "```\n\n"
                "補足: `python tool_b.py --help` と `python tool_b.py --bogus-inline` を参照。\n",
            )
            _write_text(
                skill_dir / "references" / "extra.md",
                "詳細: `python tool_a.py --bogus-ref`\n",
            )

            with (
                mock.patch.object(
                    asw.argparse_flag_audit,
                    "extract_argparse_flags",
                    wraps=asw.argparse_flag_audit.extract_argparse_flags,
                ) as spy_extract_ast,
                mock.patch.object(
                    asw.argparse_flag_audit,
                    "strip_quoted_arg_values",
                    wraps=asw.argparse_flag_audit.strip_quoted_arg_values,
                ) as spy_strip,
                mock.patch.object(
                    asw.argparse_flag_audit,
                    "extract_doc_flags_by_script",
                    wraps=asw.argparse_flag_audit.extract_doc_flags_by_script,
                ) as spy_extract_doc,
            ):
                stripped = asw._strip_quoted_arg_values('python tool_a.py --msg "a --inside" \'b --sq\' --outer')
                self.assertEqual(stripped, "python tool_a.py --msg \"\" '' --outer")
                self.assertEqual(spy_strip.call_count, 1)

                skills, _, _ = asw.collect_inventory(
                    root,
                    now_dt=asw.parse_iso_datetime("2026-11-27T12:00:00Z"),
                    use_git=False,
                )
                self.assertEqual(spy_extract_ast.call_count, 2)
                self.assertEqual(spy_extract_doc.call_count, 1)
                passed_md_paths, passed_names = spy_extract_doc.call_args[0]
                self.assertEqual(
                    passed_md_paths,
                    sorted(skill_dir.rglob("*.md")),
                )
                self.assertEqual(passed_names, {"tool_a.py", "tool_b.py"})

            self.assertEqual(len(skills), 1)
            demo = skills[0]
            self.assertEqual(demo.implemented_flags, ["--alpha", "--beta", "--format"])
            self.assertEqual(
                demo.doc_only_flags,
                [
                    "tool_a.py:--bogus-after-escaped-pipe",
                    "tool_a.py:--bogus-chained",
                    "tool_a.py:--bogus-ref",
                    "tool_b.py:--bogus-inline",
                ],
            )

    def test_multi_plugin_monorepo_inventory_hooks_and_usage_origin(self) -> None:
        """複数プラグイン構成でのインベントリ収集、hooks.json、および新旧パス分類を検証する。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            prod = root / "skills4agy_prod"
            app = root / "app"
            prod.mkdir(parents=True)

            core = repo / "plugins" / "agy-core"
            _write_text(
                core / "plugin.json",
                json.dumps({"name": "agy-core", "version": "0.8.0", "description": "core"}),
            )
            _write_text(core / "rules" / "AGENTS.md", "# AGENTS.md\n\n## 共通\n\n- 規約\n")
            _write_text(
                core / "rules" / "core-rule.md",
                "---\ntrigger: model_decision\ndescription: コア規則\n---\n\n# コア\n\n## 手順\n\n1. 実施\n\n## 対象外\n\n- なし\n",
            )
            _write_text(
                core / "skills" / "core-skill" / "SKILL.md",
                "---\nname: core-skill\ndescription: コアスキル\n---\n\n# コア\n",
            )

            qg = repo / "plugins" / "agy-quality-gate"
            _write_text(
                qg / "plugin.json",
                json.dumps({"name": "agy-quality-gate", "version": "0.8.0", "description": "qg"}),
            )
            _write_text(
                qg / "skills" / "gate-skill" / "SKILL.md",
                "---\nname: gate-skill\ndescription: ゲートスキル\n---\n\n# ゲート\n",
            )
            _write_text(
                qg / "hooks.json",
                json.dumps(
                    {
                        "decision1-pretool-guard": {
                            "enabled": True,
                            "PreToolUse": [
                                {
                                    "matcher": "run_command",
                                    "hooks": [
                                        {
                                            "type": "command",
                                            "command": "python scripts/pretool_guard.py",
                                            "timeout": 15,
                                        }
                                    ],
                                }
                            ],
                        }
                    }
                ),
            )

            # _classify_path_origin: 新本番・旧本番互換・相対パスの分類
            self.assertEqual(
                asw._classify_path_origin(
                    "$home/.gemini/config/skills4agy/plugins/agy-core/skills/core-skill/SKILL.md".lower(),
                    prod_roots=(),
                    repo_roots=(),
                    same_root=False,
                ),
                "usage",
            )
            self.assertEqual(
                asw._classify_path_origin(
                    "/users/u/.gemini/config/plugins/shared-skills/skills/core-skill/SKILL.md",
                    prod_roots=(),
                    repo_roots=(),
                    same_root=False,
                ),
                "usage",
            )
            self.assertEqual(
                asw._classify_path_origin(
                    "plugins/agy-core/skills/core-skill/SKILL.md",
                    prod_roots=(),
                    repo_roots=(),
                    same_root=False,
                ),
                "maintenance",
            )
            self.assertEqual(
                asw._classify_path_origin(
                    "plugins/agy-core/skills/core-skill/SKILL.md",
                    prod_roots=(),
                    repo_roots=(),
                    same_root=True,
                ),
                "usage",
            )

            s_log = app / "brain" / "sess-multi" / ".system_generated" / "logs" / "transcript.jsonl"
            _write_text(
                s_log,
                "\n".join(
                    [
                        json.dumps(
                            {
                                "type": "PLANNER_RESPONSE",
                                "created_at": "2026-11-26T10:00:00Z",
                                "tool_calls": [
                                    {
                                        "name": "read_file",
                                        "args": {
                                            "Path": "$HOME/.gemini/config/skills4agy/plugins/agy-core/skills/core-skill/SKILL.md"
                                        },
                                    },
                                    {
                                        "name": "read_file",
                                        "args": {
                                            "Path": "C:/Users/u/.gemini/config/plugins/shared-skills/skills/gate-skill/SKILL.md"
                                        },
                                    },
                                ],
                            }
                        )
                    ]
                )
                + "\n",
            )

            rep = asw.build_weekly_report(
                repo_root=repo,
                prod_root=prod,
                app_data_dir=app,
                now_dt=asw.parse_iso_datetime("2026-11-27T12:00:00Z"),
                days=7,
                window_days=28,
                use_git=False,
                include_context_audit=False,
            )
            self.assertEqual(rep["budget"]["skill_count"], 2)
            self.assertEqual(rep["budget"]["rule_count"], 1)
            self.assertEqual(rep["budget"]["agents_md"]["path"], "plugins/agy-core/rules/AGENTS.md")
            self.assertTrue(rep["coupling_and_hooks"]["hooks_exists"])
            self.assertEqual(
                rep["coupling_and_hooks"]["hooks"][0]["commands"],
                ["python scripts/pretool_guard.py"],
            )
            by_name = {r["name"]: r for r in rep["skills"]}
            self.assertEqual(by_name["core-skill"]["usage_7d"], 1)
            self.assertEqual(by_name["gate-skill"]["usage_7d"], 1)

    def test_multi_plugin_decision1_cli_usage_and_maintenance(self) -> None:
        """新 agy-core/scripts/decision1/run_decisions.py と旧パス双方を gemini-decisions-api の利用・保守で集計する。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            prod = root / "prod"
            app = root / "app"
            core = repo / "plugins" / "agy-core"
            _write_text(
                core / "plugin.json",
                json.dumps({"name": "agy-core", "version": "0.8.0", "description": "core"}),
            )
            _write_text(
                core / "skills" / "gemini-decisions-api" / "SKILL.md",
                "---\nname: gemini-decisions-api\ndescription: 判定スキル\n---\n\n# 判定\n",
            )
            _write_text(core / "scripts" / "decision1" / "run_decisions.py", "print('ok')\n")
            _write_text(prod / "agy-core" / "scripts" / "decision1" / "run_decisions.py", "print('ok')\n")

            spec_p = repo / "plugins" / "agy-spec-writing"
            _write_text(
                spec_p / "plugin.json",
                json.dumps({"name": "agy-spec-writing", "version": "0.8.0", "description": "spec"}),
            )
            _write_text(
                spec_p / "skills" / "spec-cold-review" / "SKILL.md",
                "---\nname: spec-cold-review\ndescription: 仕様レビュー\n---\n\n# 仕様レビュー\n",
            )
            _write_text(spec_p / "scripts" / "decision1" / "run_decisions.py", "print('ok')\n")
            _write_text(prod / "agy-spec-writing" / "scripts" / "decision1" / "run_decisions.py", "print('ok')\n")

            web_p = repo / "plugins" / "agy-web-cloud"
            _write_text(
                web_p / "plugin.json",
                json.dumps({"name": "agy-web-cloud", "version": "0.8.0", "description": "web"}),
            )
            _write_text(
                web_p / "skills" / "concise-ui-copy" / "SKILL.md",
                "---\nname: concise-ui-copy\ndescription: UI 文言\n---\n\n# UI 文言\n",
            )
            _write_text(web_p / "scripts" / "decision1" / "run_decisions.py", "print('ok')\n")
            _write_text(prod / "agy-web-cloud" / "scripts" / "decision1" / "run_decisions.py", "print('ok')\n")

            s_log = app / "brain" / "sess-dec" / ".system_generated" / "logs" / "transcript.jsonl"
            _write_text(
                s_log,
                "\n".join(
                    [
                        json.dumps(
                            {
                                "type": "PLANNER_RESPONSE",
                                "created_at": "2026-11-26T10:00:00Z",
                                "tool_calls": [
                                    {
                                        "name": "run_command",
                                        "args": {
                                            "CommandLine": (
                                                f'python "{prod / "agy-core" / "scripts" / "decision1" / "run_decisions.py"}" --dry-run'
                                            ),
                                            "Cwd": str(repo),
                                        },
                                    },
                                    {
                                        "name": "run_command",
                                        "args": {
                                            "CommandLine": "python plugins/agy-core/scripts/decision1/run_decisions.py --dry-run",
                                            "Cwd": str(repo),
                                        },
                                    },
                                    {
                                        "name": "run_command",
                                        "args": {
                                            "CommandLine": (
                                                f'python "{prod / "agy-spec-writing" / "scripts" / "decision1" / "run_decisions.py"}" --dry-run'
                                            ),
                                            "Cwd": str(repo),
                                        },
                                    },
                                    {
                                        "name": "run_command",
                                        "args": {
                                            "CommandLine": (
                                                f'python "{prod / "agy-web-cloud" / "scripts" / "decision1" / "run_decisions.py"}" --dry-run'
                                            ),
                                            "Cwd": str(repo),
                                        },
                                    },
                                ],
                            }
                        ),
                        json.dumps(
                            {
                                "type": "PLANNER_RESPONSE",
                                "created_at": "2026-11-26T11:00:00Z",
                                "tool_calls": [
                                    {
                                        "name": "run_command",
                                        "args": {
                                            "CommandLine": (
                                                'python "$HOME/.gemini/config/plugins/shared-skills/skills/gemini-decisions-api/scripts/run_decisions.py" --dry-run'
                                            ),
                                            "Cwd": str(repo),
                                        },
                                    },
                                ],
                            }
                        ),
                    ]
                )
                + "\n",
            )

            rep = asw.build_weekly_report(
                repo_root=repo,
                prod_root=prod,
                app_data_dir=app,
                now_dt=asw.parse_iso_datetime("2026-11-27T12:00:00Z"),
                days=7,
                window_days=28,
                use_git=False,
                include_context_audit=False,
            )
            by_name = {r["name"]: r for r in rep["skills"]}
            gda = by_name["gemini-decisions-api"]
            self.assertEqual(gda["script_runs_7d"], 2)
            self.assertEqual(gda["usage_7d"], 2)
            self.assertEqual(gda["maintenance_touches_28d"], 1)
            self.assertEqual(by_name["spec-cold-review"]["script_runs_7d"], 1)
            self.assertEqual(by_name["concise-ui-copy"]["script_runs_7d"], 1)

    def test_ASW_02_flat_hook_events_parsing(self) -> None:
        """ASW-02: analyze_coupling_and_hooks が PreInvocation 等のフラットイベント配列を解析できることを検証する。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p_dir = root / "plugins" / "agy-quality-gate"
            _write_text(
                p_dir / "plugin.json",
                json.dumps({"name": "agy-quality-gate", "version": "0.1.0"}),
            )
            _write_text(
                p_dir / "hooks.json",
                json.dumps(
                    {
                        "teamwork-iteration-guard": {
                            "enabled": True,
                            "PreInvocation": [
                                {
                                    "type": "command",
                                    "command": "python scripts/teamwork_iteration_guard.py",
                                    "timeout": 5,
                                }
                            ],
                        },
                        "lifecycle-multi": {
                            "enabled": False,
                            "SessionStart": [
                                {"type": "command", "command": "python scripts/start.py", "timeout": 3}
                            ],
                            "Stop": [
                                {"type": "command", "command": "python scripts/stop.py", "timeout": 4}
                            ],
                        },
                    }
                ),
            )
            res = asw.analyze_coupling_and_hooks(
                root,
                [],
                pretool_fallback_7d=0,
                pretool_fallback_28d=0,
            )
            by_name = {h["name"]: h for h in res["hooks"]}
            tw = by_name["teamwork-iteration-guard"]
            self.assertEqual(tw["events"], ["PreInvocation"])
            self.assertEqual(tw["commands"], ["python scripts/teamwork_iteration_guard.py"])
            self.assertEqual(tw["timeouts"], [5])
            lm = by_name["lifecycle-multi"]
            self.assertEqual(lm["events"], ["SessionStart", "Stop"])
            self.assertEqual(lm["commands"], ["python scripts/start.py", "python scripts/stop.py"])
            self.assertEqual(lm["timeouts"], [3, 4])

    def test_ASW_03_dangling_references_false_positive_suppression(self) -> None:
        """ASW-03: プラグイン名・コード変数・外部モデル固有名を誤検知せず、真のリンク切れのみ検出することを検証する。"""
        skill = asw.SkillInventory(
            name="demo-skill",
            desc_chars=50,
            body_lines=10,
            description="委譲は `agy-core` と `swe-2-max` と `cloudflare-one` を参照し、変数 `line_idx` と `ghost-removed-skill` へ委ねる。",
            boundary_text="詳細は `removed-legacy-skill` に委ねる。`line_idx` を参照。",
        )
        res = asw.analyze_boundaries_and_conflicts(
            [skill],
            [],
            plugin_names={"agy-core", "agy-quality-gate"},
        )
        targets = {d["target"] for d in res["dangling_references"]}
        self.assertEqual(targets, {"ghost-removed-skill", "removed-legacy-skill"})

    def test_ASW_04_pretool_fallback_top_commands_and_secret_masking(self) -> None:
        """ASW-04: pretool_fallback_top_commands の正規化・順位集計・秘密マスクを検証する。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            prod = root / "prod"
            app = root / "app"
            _build_fixture_repo(repo)
            _build_fixture_repo(prod)

            fake_tok = "ghp_" + ("Z" * 24)
            tx_path = app / "brain" / "sess-fb-1" / ".system_generated" / "logs" / "transcript.jsonl"
            _write_text(
                tx_path,
                "\n".join(
                    [
                        json.dumps(
                            {
                                "type": "PLANNER_RESPONSE",
                                "created_at": "2026-11-26T10:00:00Z",
                                "tool_calls": [
                                    {"name": "run_command", "args": {"CommandLine": "git -C repo status -sb"}},
                                    {"name": "run_command", "args": {"CommandLine": f"$env:TOKEN='{fake_tok}'; python -B scripts/check_plugin.py --all"}},
                                    {"name": "run_command", "args": {"CommandLine": "git status"}},
                                    {"name": "run_command", "args": {"CommandLine": "cargo test --workspace"}},
                                ],
                            }
                        ),
                        json.dumps(
                            {
                                "type": "GENERIC",
                                "created_at": "2026-11-26T10:00:01Z",
                                "content": f"hook: {asw.PRETOOL_FALLBACK_MARKER}",
                            }
                        ),
                        json.dumps(
                            {
                                "type": "GENERIC",
                                "created_at": "2026-11-26T10:00:02Z",
                                "content": f"hook: {asw.PRETOOL_FALLBACK_MARKER}",
                            }
                        ),
                        json.dumps(
                            {
                                "type": "GENERIC",
                                "created_at": "2026-11-26T10:00:03Z",
                                "content": f"hook: {asw.PRETOOL_FALLBACK_MARKER}",
                            }
                        ),
                        json.dumps(
                            {
                                "type": "GENERIC",
                                "created_at": "2026-11-10T10:00:04Z",
                                "content": f"hook: {asw.PRETOOL_FALLBACK_MARKER}",
                            }
                        ),
                    ]
                )
                + "\n",
            )

            rep = asw.build_weekly_report(
                repo_root=repo,
                prod_root=prod,
                app_data_dir=app,
                now_dt=asw.parse_iso_datetime("2026-11-27T12:00:00Z"),
                days=7,
                window_days=28,
                use_git=False,
                include_context_audit=False,
            )
            ch = rep["coupling_and_hooks"]
            self.assertEqual(ch["pretool_fallback_28d"], 4)
            self.assertEqual(ch["pretool_fallback_7d"], 3)
            top_cmds = ch["pretool_fallback_top_commands"]
            self.assertEqual(
                top_cmds,
                [
                    {"command": "git status", "count_28d": 2, "count_7d": 2},
                    {"command": "cargo test", "count_28d": 1, "count_7d": 0},
                    {"command": "python check_plugin.py", "count_28d": 1, "count_7d": 1},
                ],
            )
            serialized = json.dumps(rep, ensure_ascii=False)
            self.assertNotIn(fake_tok, serialized)

    def test_ASW_05_pretool_fallback_ignores_source_reads_and_grep_diff(self) -> None:
        """ASW-05: read_file のソース表示・rg/git diff 出力のマーカーを誤検知せず、直前 run_command へ誤紐付けしないことを検証する。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            prod = root / "prod"
            app = root / "app"
            _build_fixture_repo(repo)
            _build_fixture_repo(prod)

            tx_path = app / "brain" / "sess-fp-1" / ".system_generated" / "logs" / "transcript.jsonl"
            _write_text(
                tx_path,
                "\n".join(
                    [
                        json.dumps(
                            {
                                "type": "PLANNER_RESPONSE",
                                "created_at": "2026-11-26T10:00:00Z",
                                "tool_calls": [
                                    {"name": "run_command", "args": {"CommandLine": "Get-ChildItem -Name"}},
                                    {"name": "read_file", "args": {"Path": "plugins/agy-quality-gate/scripts/pretool_guard_core.py"}},
                                    {"name": "run_command", "args": {"CommandLine": "rg -n FALLBACK_REASON plugins/"}},
                                    {"name": "run_command", "args": {"CommandLine": "git diff"}},
                                    {"name": "run_command", "args": {"CommandLine": "cat docs/spec.md"}},
                                ],
                            }
                        ),
                        json.dumps(
                            {
                                "type": "GENERIC",
                                "created_at": "2026-11-26T10:00:01Z",
                                "content": "Command exited with code 0.\nREADME.md\n",
                            }
                        ),
                        json.dumps(
                            {
                                "type": "GENERIC",
                                "created_at": "2026-11-26T10:00:02Z",
                                "content": (
                                    "Showing lines 1-40 of 200\n"
                                    f'29: FALLBACK_REASON = "{asw.PRETOOL_FALLBACK_MARKER}"\n'
                                ),
                            }
                        ),
                        json.dumps(
                            {
                                "type": "GENERIC",
                                "created_at": "2026-11-26T10:00:03Z",
                                "content": (
                                    "Command exited with code 0.\n\nCommand output:\n"
                                    f'72:FALLBACK_REASON = "{asw.PRETOOL_FALLBACK_MARKER}"\n'
                                ),
                            }
                        ),
                        json.dumps(
                            {
                                "type": "GENERIC",
                                "created_at": "2026-11-26T10:00:04Z",
                                "content": (
                                    "Command exited with code 0.\n\nCommand output:\n"
                                    f'+FALLBACK_REASON = "{asw.PRETOOL_FALLBACK_MARKER}"\n'
                                ),
                            }
                        ),
                        json.dumps(
                            {
                                "type": "GENERIC",
                                "created_at": "2026-11-26T10:00:05Z",
                                "content": (
                                    '仕様: `{"decision": "ask", "reason": "'
                                    + asw.PRETOOL_FALLBACK_MARKER
                                    + '"}`'
                                ),
                            }
                        ),
                        # ペアなしの GENERIC で本物のフォールバック（生 JSON 形式）が来た場合は <unattributed> として計上
                        json.dumps(
                            {
                                "type": "GENERIC",
                                "created_at": "2026-11-26T10:00:06Z",
                                "content": json.dumps(
                                    {
                                        "decision": "ask",
                                        "reason": asw.PRETOOL_FALLBACK_MARKER,
                                    }
                                ),
                            }
                        ),
                    ]
                )
                + "\n",
            )

            rep = asw.build_weekly_report(
                repo_root=repo,
                prod_root=prod,
                app_data_dir=app,
                now_dt=asw.parse_iso_datetime("2026-11-27T12:00:00Z"),
                days=7,
                window_days=28,
                use_git=False,
                include_context_audit=False,
            )
            ch = rep["coupling_and_hooks"]
            self.assertEqual(ch["pretool_fallback_7d"], 1)
            self.assertEqual(ch["pretool_fallback_28d"], 1)
            self.assertEqual(
                ch["pretool_fallback_top_commands"],
                [{"command": "<unattributed>", "count_28d": 1, "count_7d": 1}],
            )

    def test_wsa_17_shared_decision1_runner_counted_as_skill_script(self) -> None:
        """WSA-17: プラグイン直下の scripts/decision1/run_decisions.py を紐づくスキルのスクリプトとして計上する。"""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            plugin_dir = repo / "plugins" / "agy-core"
            runner = plugin_dir / "scripts" / "decision1" / "run_decisions.py"
            runner.parent.mkdir(parents=True, exist_ok=True)
            runner.write_text(
                "import argparse\np = argparse.ArgumentParser()\np.add_argument('--dry-run')\n",
                encoding="utf-8",
            )
            # 紐づくスキル（gemini-decisions-api）と無関係スキル（other-skill）を作成
            mapped_skill = plugin_dir / "skills" / "gemini-decisions-api"
            mapped_skill.mkdir(parents=True, exist_ok=True)
            (mapped_skill / "SKILL.md").write_text(
                "---\nname: gemini-decisions-api\ndescription: Decisions API。\n---\n"
                + ("説明行\n" * 105)
                + "```powershell\npython run_decisions.py --dry-run\n```\n" * 3,
                encoding="utf-8",
            )
            other_skill = plugin_dir / "skills" / "other-skill"
            other_skill.mkdir(parents=True, exist_ok=True)
            (other_skill / "SKILL.md").write_text(
                "---\nname: other-skill\ndescription: その他。\n---\n"
                + ("説明行\n" * 105)
                + "```powershell\necho hi\n```\n" * 3,
                encoding="utf-8",
            )

            now_dt = asw.parse_iso_datetime("2026-12-11T09:00:00Z")
            mapped_inv = asw._collect_single_skill(
                mapped_skill,
                repo_root=repo,
                git_rel_path="plugins/agy-core/skills/gemini-decisions-api",
                now_dt=now_dt,
                use_git=False,
            )
            other_inv = asw._collect_single_skill(
                other_skill,
                repo_root=repo,
                git_rel_path="plugins/agy-core/skills/other-skill",
                now_dt=now_dt,
                use_git=False,
            )
            self.assertIsNotNone(mapped_inv)
            self.assertIsNotNone(other_inv)
            assert mapped_inv is not None and other_inv is not None
            self.assertEqual([p.name for p in mapped_inv.non_test_scripts], ["run_decisions.py"])
            self.assertEqual(other_inv.non_test_scripts, [])

            mapped_tags = asw._assign_skill_tags(
                mapped_inv,
                asw.UsageCounter(),
                usage_complete=True,
                usage_unavailable=False,
            )
            other_tags = asw._assign_skill_tags(
                other_inv,
                asw.UsageCounter(),
                usage_complete=True,
                usage_unavailable=False,
            )
            self.assertNotIn("mechanization_candidate", mapped_tags)
            self.assertIn("mechanization_candidate", other_tags)

            # 他スキルが共有 run_decisions を import しても横断結合として誤検出されないこと
            consumer = plugin_dir / "skills" / "consumer-skill"
            (consumer / "scripts").mkdir(parents=True, exist_ok=True)
            (consumer / "SKILL.md").write_text(
                "---\nname: consumer-skill\ndescription: 利用側。\n---\n本文\n",
                encoding="utf-8",
            )
            (consumer / "scripts" / "use_d1.py").write_text(
                "import run_decisions\n", encoding="utf-8"
            )
            consumer_inv = asw._collect_single_skill(
                consumer,
                repo_root=repo,
                git_rel_path="plugins/agy-core/skills/consumer-skill",
                now_dt=now_dt,
                use_git=False,
            )
            assert consumer_inv is not None
            coupling = asw.analyze_coupling_and_hooks(
                repo,
                [mapped_inv, other_inv, consumer_inv],
                pretool_fallback_7d=0,
                pretool_fallback_28d=0,
            )
            self.assertEqual(coupling["cross_skill_imports"], [])

    def test_asw_bp_01_boilerplate_ratio_boundaries(self) -> None:
        """ASW-BP-01: ボイラープレート比率 >= 0.20 かつ >= 400 文字でタグ付与、未満境界は非付与。"""
        now_dt = asw.parse_iso_datetime("2026-12-14T00:00:00Z")
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            skills_root = repo / "plugins" / "agy-core" / "skills"

            # 1) 超過（boilerplate >= 400 かつ ratio >= 0.20）-> タグ付与
            over_dir = skills_root / "over-skill"
            over_dir.mkdir(parents=True)
            (over_dir / "SKILL.md").write_text(
                "---\nname: over-skill\ndescription: 超過テスト。\n---\n"
                "# 見出し\n\n" + ("本文です。" * 40) + "\n\n"
                "## 責任範囲の境界\n\n" + ("境界の説明です。" * 35) + "\n\n"
                "## 原則\n\n" + ("原則の繰り返しです。" * 25) + "\n",
                encoding="utf-8",
            )
            inv_over = asw._collect_single_skill(
                over_dir,
                repo_root=repo,
                git_rel_path="plugins/agy-core/skills/over-skill",
                now_dt=now_dt,
                use_git=False,
            )
            assert inv_over is not None
            self.assertGreaterEqual(inv_over.boilerplate_chars, 400)
            self.assertGreaterEqual(inv_over.boilerplate_ratio, 0.20)
            tags_over = asw._assign_skill_tags(
                inv_over, asw.UsageCounter(), usage_complete=True, usage_unavailable=False
            )
            self.assertIn("high_boilerplate_ratio", tags_over)

            # 2) ratio >= 0.20 だが boilerplate_chars < 400 -> 非付与
            short_dir = skills_root / "short-skill"
            short_dir.mkdir(parents=True)
            (short_dir / "SKILL.md").write_text(
                "---\nname: short-skill\ndescription: 短文テスト。\n---\n"
                "# 見出し\n短い本文。\n\n## 責任範囲の境界\n" + ("あ" * 100) + "\n",
                encoding="utf-8",
            )
            inv_short = asw._collect_single_skill(
                short_dir,
                repo_root=repo,
                git_rel_path="plugins/agy-core/skills/short-skill",
                now_dt=now_dt,
                use_git=False,
            )
            assert inv_short is not None
            self.assertLess(inv_short.boilerplate_chars, 400)
            tags_short = asw._assign_skill_tags(
                inv_short, asw.UsageCounter(), usage_complete=True, usage_unavailable=False
            )
            self.assertNotIn("high_boilerplate_ratio", tags_short)

            # 3) boilerplate_chars >= 400 だが ratio < 0.20 -> 非付与
            long_dir = skills_root / "long-skill"
            long_dir.mkdir(parents=True)
            (long_dir / "SKILL.md").write_text(
                "---\nname: long-skill\ndescription: 長文テスト。\n---\n"
                "# 見出し\n\n" + ("本体の手順。" * 500) + "\n\n"
                "## 責任範囲の境界\n\n" + ("境界の説明。" * 75) + "\n",
                encoding="utf-8",
            )
            inv_long = asw._collect_single_skill(
                long_dir,
                repo_root=repo,
                git_rel_path="plugins/agy-core/skills/long-skill",
                now_dt=now_dt,
                use_git=False,
            )
            assert inv_long is not None
            self.assertGreaterEqual(inv_long.boilerplate_chars, 400)
            self.assertLess(inv_long.boilerplate_ratio, 0.20)
            tags_long = asw._assign_skill_tags(
                inv_long, asw.UsageCounter(), usage_complete=True, usage_unavailable=False
            )
            self.assertNotIn("high_boilerplate_ratio", tags_long)

    def test_asw_bp_02_orthogonal_delegation_and_adjacent_exceptions(self) -> None:
        """ASW-BP-02: 直交リスト検出と session-handoff 系の隣接例外を検証する。"""
        now_dt = asw.parse_iso_datetime("2026-12-14T00:00:00Z")
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            skills_root = repo / "plugins" / "agy-core" / "skills"

            bad_dir = skills_root / "sample-skill"
            bad_dir.mkdir(parents=True)
            (bad_dir / "SKILL.md").write_text(
                "---\nname: sample-skill\ndescription: テスト。\n---\n"
                "# 見出し\n\n## 責任範囲の境界\n"
                "- Windows 罠は `windows-cli-pitfalls` に委ねる。\n"
                "- 文体は `japanese-tech-writing` に委ねる。\n",
                encoding="utf-8",
            )
            inv_bad = asw._collect_single_skill(
                bad_dir,
                repo_root=repo,
                git_rel_path="plugins/agy-core/skills/sample-skill",
                now_dt=now_dt,
                use_git=False,
            )
            assert inv_bad is not None
            self.assertEqual(
                inv_bad.orthogonal_delegation_hits,
                ["japanese-tech-writing", "windows-cli-pitfalls"],
            )
            tags_bad = asw._assign_skill_tags(
                inv_bad, asw.UsageCounter(), usage_complete=True, usage_unavailable=False
            )
            self.assertIn("orthogonal_delegation_boilerplate", tags_bad)

            # 隣接例外: session-handoff ⇄ session-phase-split および session-context-audit ⇄ session-handoff
            sh_dir = skills_root / "session-handoff"
            sh_dir.mkdir(parents=True)
            (sh_dir / "SKILL.md").write_text(
                "---\nname: session-handoff\ndescription: 引き継ぎ。\n---\n"
                "# 見出し\n\n## 責任範囲の境界\n"
                "- 移行判断は `session-phase-split` に委ねる。\n",
                encoding="utf-8",
            )
            sca_dir = skills_root / "session-context-audit"
            sca_dir.mkdir(parents=True)
            (sca_dir / "SKILL.md").write_text(
                "---\nname: session-context-audit\ndescription: 監査。\n---\n"
                "# 見出し\n\n## 責任範囲の境界\n"
                "- 引き継ぎは `session-handoff` に委ねる。\n",
                encoding="utf-8",
            )
            for sdir, rel in (
                (sh_dir, "plugins/agy-core/skills/session-handoff"),
                (sca_dir, "plugins/agy-core/skills/session-context-audit"),
            ):
                inv_ok = asw._collect_single_skill(
                    sdir, repo_root=repo, git_rel_path=rel, now_dt=now_dt, use_git=False
                )
                assert inv_ok is not None
                self.assertEqual(inv_ok.orthogonal_delegation_hits, [])
                tags_ok = asw._assign_skill_tags(
                    inv_ok, asw.UsageCounter(), usage_complete=True, usage_unavailable=False
                )
                self.assertNotIn("orthogonal_delegation_boilerplate", tags_ok)

    def test_asw_bp_03_and_04_hook_rule_overlap_enabled_vs_disabled(self) -> None:
        """ASW-BP-03/04: enabled: true フック重複ヒント検出と enabled: false フック非検出を検証する。"""
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            core = repo / "plugins" / "agy-core"
            qg = repo / "plugins" / "agy-quality-gate"
            (core / "rules").mkdir(parents=True)
            (qg / "scripts").mkdir(parents=True)
            (core / "plugin.json").write_text(
                json.dumps({"name": "agy-core", "version": "0.1.0", "description": "core"}),
                encoding="utf-8",
            )
            (qg / "plugin.json").write_text(
                json.dumps({"name": "agy-quality-gate", "version": "0.1.0", "description": "qg"}),
                encoding="utf-8",
            )
            (core / "rules" / "AGENTS.md").write_text(
                "# AGENTS\n\n- 200 行超の全文読込は禁止。\n- git reset --hard は事前確認。\n- U+FFFD を検査する。\n",
                encoding="utf-8",
            )
            (qg / "hooks.json").write_text(
                json.dumps(
                    {
                        "read-file-guard": {
                            "enabled": True,
                            "PreToolUse": [
                                {
                                    "matcher": "read_file",
                                    "hooks": [{"type": "command", "command": "python scripts/read_file_guard.py", "timeout": 5}],
                                }
                            ],
                        },
                        "post-write-guard": {
                            "enabled": False,
                            "PostToolUse": [
                                {
                                    "matcher": "write_file|edit_file",
                                    "hooks": [{"type": "command", "command": "python scripts/post_write_guard.py", "timeout": 5}],
                                }
                            ],
                        },
                    }
                ),
                encoding="utf-8",
            )
            res = asw.analyze_coupling_and_hooks(
                repo, [], pretool_fallback_7d=0, pretool_fallback_28d=0
            )
            hints = res["hook_rule_overlap_hints"]
            # ASW-BP-03: enabled: true の read_file_guard.py は検出
            self.assertEqual(len(hints), 1)
            self.assertEqual(hints[0]["script"], "read_file_guard.py")
            self.assertEqual(hints[0]["line"], 3)
            self.assertEqual(hints[0]["keyword"], "200 行")
            # ASW-BP-04: enabled: false の post_write_guard.py は非検出
            self.assertFalse(any(h["script"] == "post_write_guard.py" for h in hints))

    def test_asw_bp_05_and_06_markdown_report_and_exit_code_zero(self) -> None:
        """ASW-BP-05/06: Markdown レポート出力（## フック重複点検ヒント）と警告時の終了コード 0 維持を検証する。"""
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            core = repo / "plugins" / "agy-core"
            qg = repo / "plugins" / "agy-quality-gate"
            (core / "rules").mkdir(parents=True)
            (core / "skills" / "demo-skill").mkdir(parents=True)
            qg.mkdir(parents=True)
            (core / "plugin.json").write_text(
                json.dumps({"name": "agy-core", "version": "0.1.0", "description": "core"}),
                encoding="utf-8",
            )
            (qg / "plugin.json").write_text(
                json.dumps({"name": "agy-quality-gate", "version": "0.1.0", "description": "qg"}),
                encoding="utf-8",
            )
            (core / "rules" / "AGENTS.md").write_text(
                "# AGENTS\n- 競合マーカーを目視確認する。\n", encoding="utf-8"
            )
            (core / "skills" / "demo-skill" / "SKILL.md").write_text(
                "---\nname: demo-skill\ndescription: デモ。\n---\n"
                "# デモ\n\n## 責任範囲の境界\n"
                "- `windows-cli-pitfalls` に委ねる。\n" + ("定型説明。" * 90) + "\n",
                encoding="utf-8",
            )
            (qg / "hooks.json").write_text(
                json.dumps(
                    {
                        "post-write-guard": {
                            "enabled": True,
                            "PostToolUse": [
                                {
                                    "matcher": "write_file|edit_file",
                                    "hooks": [{"type": "command", "command": "python scripts/post_write_guard.py", "timeout": 5}],
                                }
                            ],
                        }
                    }
                ),
                encoding="utf-8",
            )
            out_buf = io.StringIO()
            with redirect_stdout(out_buf):
                rc = asw.main(
                    [
                        "--repo",
                        str(repo),
                        "--prod-root",
                        str(repo),
                        "--app-data-dir",
                        str(repo / "no_app_data"),
                        "--no-git",
                        "--format",
                        "markdown",
                    ]
                )
            self.assertEqual(rc, 0)
            md = out_buf.getvalue()
            self.assertIn("## フック重複点検ヒント", md)
            self.assertIn("post_write_guard.py", md)
            self.assertIn("high_boilerplate_ratio", md)
            self.assertIn("orthogonal_delegation_boilerplate", md)
            self.assertIn("定型文字/比", md)
            self.assertIn("**高ボイラープレート比率候補 (`high_boilerplate_ratio`)**: `demo-skill`", md)
            self.assertIn(
                "**直交委譲定型重複候補 (`orthogonal_delegation_boilerplate`)**: `demo-skill`",
                md,
            )

    def _setup_hook_overlap_repo(
        self,
        repo: Path,
        rules: dict[str, str],
        *,
        enabled: bool = True,
    ) -> None:
        core = repo / "plugins" / "agy-core"
        qg = repo / "plugins" / "agy-quality-gate"
        (core / "rules").mkdir(parents=True, exist_ok=True)
        (qg / "scripts").mkdir(parents=True, exist_ok=True)
        (core / "plugin.json").write_text(
            json.dumps({"name": "agy-core", "version": "0.1.0", "description": "core"}),
            encoding="utf-8",
        )
        (qg / "plugin.json").write_text(
            json.dumps({"name": "agy-quality-gate", "version": "0.1.0", "description": "qg"}),
            encoding="utf-8",
        )
        for rel_name, content in rules.items():
            (core / "rules" / rel_name).write_text(content, encoding="utf-8")
        (qg / "hooks.json").write_text(
            json.dumps(
                {
                    "read-file-guard": {
                        "enabled": enabled,
                        "PreToolUse": [
                            {
                                "matcher": "read_file",
                                "hooks": [
                                    {
                                        "type": "command",
                                        "command": "python scripts/read_file_guard.py",
                                        "timeout": 5,
                                    }
                                ],
                            }
                        ],
                    }
                }
            ),
            encoding="utf-8",
        )

    def test_asw_exc_01_known_overlap_exception_separated(self) -> None:
        """ASW-EXC-01 (T1): 既知許容例が hints から除外され reason 付きで allowed へ分離されることを検証する。"""
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            self._setup_hook_overlap_repo(
                repo,
                {"scope-and-iteration-guard.md": "# 規約\n- 200 行超の盲目読込を抑止する。\n"},
            )
            res = asw.analyze_coupling_and_hooks(
                repo, [], pretool_fallback_7d=0, pretool_fallback_28d=0
            )
            self.assertEqual(res["hook_rule_overlap_hints"], [])
            allowed = res["hook_rule_overlap_allowed"]
            self.assertEqual(len(allowed), 1)
            self.assertEqual(allowed[0]["hook"], "read-file-guard")
            self.assertEqual(allowed[0]["script"], "read_file_guard.py")
            self.assertEqual(
                allowed[0]["file"], "plugins/agy-core/rules/scope-and-iteration-guard.md"
            )
            self.assertEqual(allowed[0]["line"], 2)
            self.assertEqual(allowed[0]["keyword"], "200 行")
            self.assertIsInstance(allowed[0].get("reason"), str)
            self.assertTrue(allowed[0]["reason"].strip())

    def test_asw_exc_02_same_file_other_keyword_not_exempt(self) -> None:
        """ASW-EXC-02 (T2): 同一ファイルでも別キーワード（ロックファイル）は免除されないことを検証する。"""
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            self._setup_hook_overlap_repo(
                repo,
                {
                    "scope-and-iteration-guard.md": (
                        "# 規約\n- 200 行超の盲目読込を抑止する。\n- ロックファイルを直接読まない。\n"
                    )
                },
            )
            res = asw.analyze_coupling_and_hooks(
                repo, [], pretool_fallback_7d=0, pretool_fallback_28d=0
            )
            hints = res["hook_rule_overlap_hints"]
            allowed = res["hook_rule_overlap_allowed"]
            self.assertEqual(len(allowed), 1)
            self.assertEqual(allowed[0]["keyword"], "200 行")
            self.assertEqual(allowed[0]["line"], 2)
            self.assertEqual(len(hints), 1)
            self.assertEqual(hints[0]["script"], "read_file_guard.py")
            self.assertEqual(
                hints[0]["file"], "plugins/agy-core/rules/scope-and-iteration-guard.md"
            )
            self.assertEqual(hints[0]["line"], 3)
            self.assertEqual(hints[0]["keyword"], "ロックファイル")
            self.assertNotIn("reason", hints[0])

    def test_asw_exc_03_other_file_same_keyword_not_exempt(self) -> None:
        """ASW-EXC-03 (T3): 別ファイルの同キーワード（200 行）は免除されないことを検証する。"""
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            self._setup_hook_overlap_repo(
                repo,
                {
                    "scope-and-iteration-guard.md": "# 規約\n- 200 行超の盲目読込を抑止する。\n",
                    "AGENTS.md": "# AGENTS\n- 200 行超の全文読込は禁止。\n",
                },
            )
            res = asw.analyze_coupling_and_hooks(
                repo, [], pretool_fallback_7d=0, pretool_fallback_28d=0
            )
            hints = res["hook_rule_overlap_hints"]
            allowed = res["hook_rule_overlap_allowed"]
            self.assertEqual(len(allowed), 1)
            self.assertEqual(
                allowed[0]["file"], "plugins/agy-core/rules/scope-and-iteration-guard.md"
            )
            self.assertEqual(len(hints), 1)
            self.assertEqual(hints[0]["file"], "plugins/agy-core/rules/AGENTS.md")
            self.assertEqual(hints[0]["line"], 2)
            self.assertEqual(hints[0]["keyword"], "200 行")
            self.assertNotIn("reason", hints[0])

    def test_asw_exc_04_disabled_hook_not_counted(self) -> None:
        """ASW-EXC-04 (T4): enabled: false のフックでは hints も allowed も計上されないことを検証する。"""
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            self._setup_hook_overlap_repo(
                repo,
                {"scope-and-iteration-guard.md": "# 規約\n- 200 行超の盲目読込を抑止する。\n"},
                enabled=False,
            )
            res = asw.analyze_coupling_and_hooks(
                repo, [], pretool_fallback_7d=0, pretool_fallback_28d=0
            )
            self.assertEqual(res["hook_rule_overlap_hints"], [])
            self.assertEqual(res["hook_rule_overlap_allowed"], [])

    def test_asw_exc_05_markdown_allowed_section_branching(self) -> None:
        """ASW-EXC-05 (T5): Markdown レポートで許容例あり時の理由付き描画と空時の非出力を検証する。"""
        def _run_md(repo_dir: Path) -> tuple[int, str]:
            out_buf = io.StringIO()
            with redirect_stdout(out_buf):
                rc = asw.main(
                    [
                        "--repo",
                        str(repo_dir),
                        "--prod-root",
                        str(repo_dir),
                        "--app-data-dir",
                        str(repo_dir / "no_app_data"),
                        "--no-git",
                        "--format",
                        "markdown",
                    ]
                )
            return rc, out_buf.getvalue()

        with tempfile.TemporaryDirectory() as td:
            repo_a = Path(td) / "with_allowed"
            self._setup_hook_overlap_repo(
                repo_a,
                {"scope-and-iteration-guard.md": "# 規約\n- 200 行超の盲目読込を抑止する。\n"},
            )
            rc_a, md_a = _run_md(repo_a)
            self.assertEqual(rc_a, 0)
            sec_a = md_a.split("## フック重複点検ヒント", 1)[1].split("\n## ", 1)[0]
            sub_parts = sec_a.split("### 既知の許容例（フック重複除外）")
            self.assertEqual(len(sub_parts), 2)
            self.assertEqual(sub_parts[0].strip(), "- なし")
            expected_reason = asw.HOOK_RULE_OVERLAP_EXCEPTIONS[
                (
                    "read_file_guard.py",
                    "plugins/agy-core/rules/scope-and-iteration-guard.md",
                    "200 行",
                )
            ]
            allowed_lines = [ln for ln in sub_parts[1].splitlines() if ln.startswith("- ")]
            self.assertEqual(len(allowed_lines), 1)
            self.assertIn(
                "`read_file_guard.py` (`read-file-guard`) ⇄ `plugins/agy-core/rules/scope-and-iteration-guard.md:L2`",
                allowed_lines[0],
            )
            self.assertIn("`200 行`", allowed_lines[0])
            self.assertIn(expected_reason, allowed_lines[0])

            repo_b = Path(td) / "no_allowed"
            self._setup_hook_overlap_repo(
                repo_b,
                {"AGENTS.md": "# AGENTS\n- 200 行超の全文読込は禁止。\n"},
            )
            rc_b, md_b = _run_md(repo_b)
            self.assertEqual(rc_b, 0)
            sec_b = md_b.split("## フック重複点検ヒント", 1)[1].split("\n## ", 1)[0]
            self.assertNotIn("### 既知の許容例（フック重複除外）", sec_b)
            hint_lines_b = [ln for ln in sec_b.splitlines() if ln.startswith("- ")]
            self.assertEqual(len(hint_lines_b), 1)
            self.assertIn("plugins/agy-core/rules/AGENTS.md:L2", hint_lines_b[0])

            repo_c = Path(td) / "both_empty"
            self._setup_hook_overlap_repo(
                repo_c,
                {"scope-and-iteration-guard.md": "# 規約\n- 通常の記述のみ。\n"},
            )
            rc_c, md_c = _run_md(repo_c)
            self.assertEqual(rc_c, 0)
            sec_c = md_c.split("## フック重複点検ヒント", 1)[1].split("\n## ", 1)[0]
            self.assertEqual(sec_c.strip(), "- なし")
            self.assertNotIn("### 既知の許容例（フック重複除外）", sec_c)

    def test_asw_exc_06_detect_overlap_hints_compat_wrapper(self) -> None:
        """ASW-EXC-06 (T6): _detect_hook_rule_overlap_hints が未確認リストのみを返す後方互換を検証する。"""
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            self._setup_hook_overlap_repo(
                repo,
                {
                    "scope-and-iteration-guard.md": (
                        "# 規約\n- 200 行超の盲目読込を抑止する。\n- ロックファイルを直接読まない。\n"
                    )
                },
            )
            hooks_summary = [
                {
                    "name": "read-file-guard",
                    "enabled": True,
                    "commands": ["python scripts/read_file_guard.py"],
                }
            ]
            res = asw._detect_hook_rule_overlap_hints(repo, hooks_summary)
            self.assertIsInstance(res, list)
            self.assertEqual(len(res), 1)
            self.assertEqual(
                res[0],
                {
                    "hook": "read-file-guard",
                    "script": "read_file_guard.py",
                    "file": "plugins/agy-core/rules/scope-and-iteration-guard.md",
                    "line": 3,
                    "keyword": "ロックファイル",
                },
            )

    def test_asw_bp_07_aux_guides_stale_identifier_and_obsolete_convention(self) -> None:
        """ASW-BP-07: 補助ガイドと register-to-skills4agy.md の旧規約・未登録識別子を検出する。"""
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            pa_dir = repo / "plugins" / "agy-core" / "skills" / "plugin-authoring"
            rules_dir = repo / "plugins" / "agy-core" / "rules"
            pa_dir.mkdir(parents=True)
            rules_dir.mkdir(parents=True)
            (repo / "plugins" / "agy-core" / "plugin.json").write_text(
                json.dumps({"name": "agy-core", "version": "0.1.0", "description": "core"}),
                encoding="utf-8",
            )
            (pa_dir / "SKILL.md").write_text(
                "---\nname: plugin-authoring\ndescription: 保守。\n---\n# 見出し\n",
                encoding="utf-8",
            )
            (pa_dir / "guidelines.md").write_text(
                "# 指針\n必要なら `## 原則` を置く。\n旧ルール `verify-file-writes` を参照する。\n"
                "直交スキルへの委譲文を本文に書く。\n",
                encoding="utf-8",
            )
            (pa_dir / "skill-template.md").write_text(
                "# テンプレ\n\n## 原則\n\n- 箇条\n",
                encoding="utf-8",
            )
            (rules_dir / "register-to-skills4agy.md").write_text(
                "---\ntrigger: model_decision\ndescription: 登録。\n---\n"
                "- `external-agent-devin` を含む。\n",
                encoding="utf-8",
            )
            blind = asw.check_doc_hygiene_blind_spots(repo)
            stale = blind["aux_guide_stale_refs"]
            details = {(item["file"], item["kind"], item["detail"]) for item in stale}
            self.assertIn(
                (
                    "plugins/agy-core/skills/plugin-authoring/guidelines.md",
                    "unregistered_identifier",
                    "verify-file-writes",
                ),
                details,
            )
            self.assertIn(
                (
                    "plugins/agy-core/skills/plugin-authoring/guidelines.md",
                    "obsolete_convention",
                    "既定見出し ## 原則",
                ),
                details,
            )
            self.assertIn(
                (
                    "plugins/agy-core/skills/plugin-authoring/guidelines.md",
                    "obsolete_convention",
                    "直交委譲の本文記載推奨",
                ),
                details,
            )
            self.assertIn(
                (
                    "plugins/agy-core/skills/plugin-authoring/skill-template.md",
                    "obsolete_convention",
                    "既定見出し ## 原則",
                ),
                details,
            )
            self.assertIn(
                (
                    "plugins/agy-core/rules/register-to-skills4agy.md",
                    "unregistered_identifier",
                    "external-agent-devin",
                ),
                details,
            )

    def test_asw_bp_08_plugin_json_stale_identifier_residue(self) -> None:
        """ASW-BP-08: plugin.json（description / suggestedPrompts）の未登録識別子残留を検出する。"""
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            p_dir = repo / "plugins" / "agy-core"
            (p_dir / "skills" / "plugin-authoring").mkdir(parents=True)
            (p_dir / "skills" / "plugin-authoring" / "SKILL.md").write_text(
                "---\nname: plugin-authoring\ndescription: 保守。\n---\n# 見出し\n",
                encoding="utf-8",
            )
            (p_dir / "plugin.json").write_text(
                json.dumps(
                    {
                        "name": "agy-core",
                        "version": "0.1.0",
                        "description": "廃止済みの verify-file-writes と plugin-authoring を含む説明",
                        "suggestedPrompts": [
                            "廃止された codebase-contract-extract を実行してください"
                        ],
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            blind = asw.check_doc_hygiene_blind_spots(repo)
            pj_stale = blind["plugin_json_stale_refs"]
            found = {(item["field"], item["identifier"]) for item in pj_stale}
            self.assertEqual(
                found,
                {
                    ("description", "verify-file-writes"),
                    ("suggestedPrompts[0]", "codebase-contract-extract"),
                },
            )

    def test_asw_bp_edge_fenced_headings_ignored_in_boilerplate_metrics(self) -> None:
        """フェンスコードブロック内の ## 原則 見出しをボイラープレートとして誤加算しない。"""
        doc = (
            "---\n"
            "name: sample-skill\n"
            "description: テスト用スキル。\n"
            "---\n\n"
            "# 見出し\n\n"
            "## 手順\n\n"
            "```markdown\n"
            "## 原則\n\n"
            + ("あ" * 500)
            + "\n```\n\n"
            "通常本文テキスト。\n"
        )
        _, bp_chars, bp_ratio = asw._compute_boilerplate_metrics(doc)
        self.assertEqual(bp_chars, 0)
        self.assertEqual(bp_ratio, 0.0)

    def test_asw_known_model_includes_gemini_decision_2(self) -> None:
        """ASW-D2: KNOWN_TOOL_OR_MODEL_NAMES に gemini-decision-2 が含まれ、未知モデル誤検知にならない。"""
        self.assertIn("gemini-decision-2", asw.KNOWN_TOOL_OR_MODEL_NAMES)
        self.assertIn("gemini-decision-1", asw.KNOWN_TOOL_OR_MODEL_NAMES)
        skill = asw.SkillInventory(
            name="demo-decision-skill",
            desc_chars=60,
            body_lines=10,
            description="`gemini-decision-2` と `gemini-decision-1` を参照し、処理を行う。",
            boundary_text="モデルは `gemini-decision-2` に従う。互換用に `gemini-decision-1` を参照。",
        )
        res = asw.analyze_boundaries_and_conflicts([skill], [])
        targets = {d["target"] for d in res["dangling_references"]}
        self.assertNotIn("gemini-decision-2", targets)
        self.assertNotIn("gemini-decision-1", targets)

    def test_ASW_context_audit_mid_zero_cache_and_new_model_shift(self) -> None:
        """ASW-CA-01〜05: mid_zero_cache_new_input_share と新規モデル占有率注記の抽出・表示・結合・欠損時フェイルセーフを検証する。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            prod = root / "prod"
            app = root / "app"
            fake_plugin = root / "trusted_plugin"
            _build_fixture_repo(repo)
            prod.mkdir(parents=True)
            app.mkdir(parents=True)
            _write_text(
                fake_plugin
                / "skills"
                / "session-context-audit"
                / "scripts"
                / "audit_context_metrics.py",
                "print('{}')\n",
            )
            now_dt = asw.parse_iso_datetime("2026-12-25T09:00:00Z")
            base_report = asw.build_weekly_report(
                repo_root=repo,
                prod_root=prod,
                app_data_dir=app,
                now_dt=now_dt,
                days=7,
                window_days=28,
                use_git=False,
                include_context_audit=False,
            )

            def run_with_payload(payload: dict[str, object]) -> dict[str, object]:
                fake_proc = subprocess.CompletedProcess(
                    args=["python"],
                    returncode=0,
                    stdout=json.dumps(payload),
                    stderr="",
                )
                with mock.patch.object(asw.subprocess, "run", return_value=fake_proc):
                    return asw.run_context_audit_summary(
                        app,
                        now_dt=now_dt,
                        days=7,
                        trusted_plugin_root=fake_plugin,
                    )

            # ASW-CA-01: 途中キャッシュ失効比率（int 0 の 0.0% 整形含む）と before=0 新規モデル占有率注記
            payload_shift = {
                "comparison": {
                    "before": {
                        "n": 3,
                        "aggregates": {
                            "weighted_cache_hit_rate": 0.92,
                            "mid_zero_cache_new_input_share": 0,
                        },
                        "metrics": {},
                    },
                    "after": {
                        "n": 10,
                        "aggregates": {
                            "weighted_cache_hit_rate": 0.89,
                            "mid_zero_cache_new_input_share": 0.6502,
                        },
                        "metrics": {},
                    },
                    "delta_pct": {},
                    "by_model": {
                        "model-old": {"before": {"n": 3}, "after": {"n": 2}},
                        "model-new-a": {"before": {"n": 0}, "after": {"n": 5}},
                        "model-new-b": {"before": {"n": 0}, "after": {"n": 3}},
                        "model-retired": {"before": {"n": 1}, "after": {"n": 0}},
                    },
                }
            }
            res_shift = run_with_payload(payload_shift)
            self.assertEqual(
                set(res_shift["kpis"].keys()),
                {
                    "weighted_cache_hit_rate",
                    "peak_context_tokens",
                    "blind_large_code_read_rate",
                    "turns_to_first_edit",
                    "edit_error_rate",
                    "redundant_reread_rate",
                },
            )
            self.assertEqual(
                res_shift["mid_zero_cache_new_input_share"],
                {"before": 0.0, "after": 0.6502},
            )
            self.assertEqual(res_shift["after_new_model_session_share"], 0.8)
            md_shift = asw.render_markdown(dict(base_report, context_audit=res_shift))
            shift_lines = md_shift.splitlines()
            self.assertIn(
                "- **途中キャッシュ失効由来新規入力比率 (`mid_zero_cache_new_input_share`)**: before `0.0%` → after `65.0%`",
                shift_lines,
            )
            self.assertIn(
                "- **注記（モデル構成比シフト）**: after セッションのうち before=0 の新規モデル群が `80.0%` を占有（キャッシュ率等はモデル構成差の交絡に注意）",
                shift_lines,
            )
            self.assertFalse(
                any(
                    line.startswith("| `mid_zero_cache_new_input_share`")
                    for line in shift_lines
                )
            )

            # ASW-CA-02: 新規モデル占有率 0.0% の場合は注記行を出さない
            payload_no_shift = {
                "comparison": {
                    "before": {
                        "n": 4,
                        "aggregates": {
                            "weighted_cache_hit_rate": 0.9,
                            "mid_zero_cache_new_input_share": 0.25,
                        },
                        "metrics": {},
                    },
                    "after": {
                        "n": 4,
                        "aggregates": {
                            "weighted_cache_hit_rate": 0.91,
                            "mid_zero_cache_new_input_share": 0.2,
                        },
                        "metrics": {},
                    },
                    "delta_pct": {},
                    "by_model": {
                        "model-old": {"before": {"n": 4}, "after": {"n": 4}},
                    },
                }
            }
            res_no_shift = run_with_payload(payload_no_shift)
            self.assertEqual(res_no_shift["after_new_model_session_share"], 0.0)
            md_no_shift = asw.render_markdown(dict(base_report, context_audit=res_no_shift))
            self.assertIn(
                "- **途中キャッシュ失効由来新規入力比率 (`mid_zero_cache_new_input_share`)**: before `25.0%` → after `20.0%`",
                md_no_shift,
            )
            self.assertNotIn("注記（モデル構成比シフト）", md_no_shift)

            # ASW-CA-03: 欠損・旧形式（mid_zero_cache_new_input_share なし、by_model なし）時はフェイルセーフ
            payload_legacy = {
                "comparison": {
                    "before": {"n": 2, "aggregates": {}, "metrics": {}},
                    "after": {"n": 2, "aggregates": {}, "metrics": {}},
                    "delta_pct": {},
                }
            }
            res_legacy = run_with_payload(payload_legacy)
            self.assertEqual(
                res_legacy["mid_zero_cache_new_input_share"],
                {"before": None, "after": None},
            )
            self.assertIsNone(res_legacy["after_new_model_session_share"])
            md_legacy = asw.render_markdown(dict(base_report, context_audit=res_legacy))
            self.assertIn(
                "- **途中キャッシュ失効由来新規入力比率 (`mid_zero_cache_new_input_share`)**: before `-` → after `-`",
                md_legacy,
            )
            self.assertNotIn("注記（モデル構成比シフト）", md_legacy)

            # ASW-CA-04: after_sessions=0 と不正型（bool / 非 dict）は安全に無視または None
            payload_guard = {
                "comparison": {
                    "before": {
                        "n": 1,
                        "aggregates": {"mid_zero_cache_new_input_share": True},
                        "metrics": {},
                    },
                    "after": {
                        "n": 0,
                        "aggregates": {"mid_zero_cache_new_input_share": "bad"},
                        "metrics": {},
                    },
                    "delta_pct": {},
                    "by_model": {"m-x": {"before": {"n": False}, "after": {"n": 2}}},
                }
            }
            res_guard = run_with_payload(payload_guard)
            self.assertEqual(
                res_guard["mid_zero_cache_new_input_share"],
                {"before": None, "after": None},
            )
            self.assertIsNone(res_guard["after_new_model_session_share"])

            # ASW-CA-04b: after_sessions > 0 でも bool や非 dict 要素を誤計上しない
            payload_bad_group = {
                "comparison": {
                    "before": {"n": 1, "aggregates": {}, "metrics": {}},
                    "after": {"n": 2, "aggregates": {}, "metrics": {}},
                    "delta_pct": {},
                    "by_model": {
                        "m-bool": {"before": {"n": False}, "after": {"n": 1}},
                        "m-bad": "invalid",
                        "m-real-new": {"before": {"n": 0}, "after": {"n": 1}},
                    },
                }
            }
            res_bad_group = run_with_payload(payload_bad_group)
            self.assertEqual(res_bad_group["after_new_model_session_share"], 0.5)

            # ASW-CA-04c: 巨大整数（OverflowError）と NaN / Infinity は None へ退避し allow_nan=False 出力が通る
            huge_int_literal = "1" + ("0" * 400)
            raw_nonfinite_json = (
                '{"comparison": {'
                f'"before": {{"n": 1, "aggregates": {{"mid_zero_cache_new_input_share": {huge_int_literal}}}, "metrics": {{}}}},'
                '"after": {"n": 1, "aggregates": {"mid_zero_cache_new_input_share": NaN}, "metrics": {}},'
                '"delta_pct": {},'
                '"by_model": {"model-old": {"before": {"n": 1}, "after": {"n": 1}}}'
                "}}"
            )
            fake_nonfinite_proc = subprocess.CompletedProcess(
                args=["python"],
                returncode=0,
                stdout=raw_nonfinite_json,
                stderr="",
            )
            with mock.patch.object(asw.subprocess, "run", return_value=fake_nonfinite_proc):
                res_nonfinite = asw.run_context_audit_summary(
                    app,
                    now_dt=now_dt,
                    days=7,
                    trusted_plugin_root=fake_plugin,
                )
            self.assertEqual(
                res_nonfinite["mid_zero_cache_new_input_share"],
                {"before": None, "after": None},
            )
            json.dumps(res_nonfinite, allow_nan=False)
            md_nonfinite = asw.render_markdown(dict(base_report, context_audit=res_nonfinite))
            self.assertIn(
                "- **途中キャッシュ失効由来新規入力比率 (`mid_zero_cache_new_input_share`)**: before `-` → after `-`",
                md_nonfinite,
            )
            # render_markdown 単体へ非有限・巨大整数が渡った場合も安全に - 化・注記非表示とする
            ca_direct_bad = dict(
                res_nonfinite,
                mid_zero_cache_new_input_share={"before": float("inf"), "after": 10**400},
                after_new_model_session_share=float("nan"),
            )
            md_direct_bad = asw.render_markdown(dict(base_report, context_audit=ca_direct_bad))
            self.assertIn(
                "- **途中キャッシュ失効由来新規入力比率 (`mid_zero_cache_new_input_share`)**: before `-` → after `-`",
                md_direct_bad,
            )
            self.assertNotIn("nan%", md_direct_bad.lower())
            self.assertNotIn("inf%", md_direct_bad.lower())
            self.assertNotIn("注記（モデル構成比シフト）", md_direct_bad)

            # ASW-CA-06: by_model の "unknown" / 空文字 / 非文字列キーは新規モデル占有率から除外する
            payload_unknown_only = {
                "comparison": {
                    "before": {"n": 2, "aggregates": {}, "metrics": {}},
                    "after": {"n": 3, "aggregates": {}, "metrics": {}},
                    "delta_pct": {},
                    "by_model": {
                        "model-old": {"before": {"n": 2}, "after": {"n": 2}},
                        "unknown": {"before": {"n": 0}, "after": {"n": 1}},
                    },
                }
            }
            res_unknown_only = run_with_payload(payload_unknown_only)
            self.assertEqual(res_unknown_only["after_new_model_session_share"], 0.0)
            md_unknown_only = asw.render_markdown(
                dict(base_report, context_audit=res_unknown_only)
            )
            self.assertNotIn("注記（モデル構成比シフト）", md_unknown_only)

            payload_unknown_mixed = {
                "comparison": {
                    "before": {"n": 1, "aggregates": {}, "metrics": {}},
                    "after": {"n": 5, "aggregates": {}, "metrics": {}},
                    "delta_pct": {},
                    "by_model": {
                        "unknown": {"before": {"n": 0}, "after": {"n": 1}},
                        "UNKNOWN": {"before": {"n": 0}, "after": {"n": 1}},
                        "   ": {"before": {"n": 0}, "after": {"n": 1}},
                        "model-new": {"before": {"n": 0}, "after": {"n": 2}},
                    },
                }
            }
            res_unknown_mixed = run_with_payload(payload_unknown_mixed)
            self.assertEqual(res_unknown_mixed["after_new_model_session_share"], 0.4)

            # ASW-CA-05: 実 audit_context_metrics.py 呼び出しによる結合検証
            real_plugin_root = Path(__file__).resolve().parents[3]
            real_app = root / "real_app"
            for cid, ts, model_name, steps in (
                (
                    "before-s1",
                    "2026-12-10T10:00:00Z",
                    "model-old",
                    [
                        {
                            "step_index": 0,
                            "type": "USER_INPUT",
                            "created_at": "2026-12-10T10:00:00Z",
                            "content": "before task",
                        },
                        {
                            "step_index": 1,
                            "type": "PLANNER_RESPONSE",
                            "created_at": "2026-12-10T10:00:05Z",
                            "model": "model-old",
                            "input_tokens": 100,
                            "cache_read_tokens": 0,
                            "output_tokens": 10,
                            "content": "step 1",
                        },
                        {
                            "step_index": 2,
                            "type": "PLANNER_RESPONSE",
                            "created_at": "2026-12-10T10:00:10Z",
                            "model": "model-old",
                            "input_tokens": 100,
                            "cache_read_tokens": 900,
                            "output_tokens": 10,
                            "content": "done",
                        },
                    ],
                ),
                (
                    "after-s1",
                    "2026-12-22T10:00:00Z",
                    "model-new",
                    [
                        {
                            "step_index": 0,
                            "type": "USER_INPUT",
                            "created_at": "2026-12-22T10:00:00Z",
                            "content": "after task",
                        },
                        {
                            "step_index": 1,
                            "type": "PLANNER_RESPONSE",
                            "created_at": "2026-12-22T10:00:05Z",
                            "model": "model-new",
                            "input_tokens": 100,
                            "cache_read_tokens": 0,
                            "output_tokens": 10,
                            "content": "step 1",
                        },
                        {
                            "step_index": 2,
                            "type": "PLANNER_RESPONSE",
                            "created_at": "2026-12-22T10:02:05Z",
                            "model": "model-new",
                            "input_tokens": 300,
                            "cache_read_tokens": 0,
                            "output_tokens": 10,
                            "content": "done",
                        },
                    ],
                ),
            ):
                log_path = (
                    real_app
                    / "brain"
                    / cid
                    / ".system_generated"
                    / "logs"
                    / "transcript.jsonl"
                )
                log_path.parent.mkdir(parents=True, exist_ok=True)
                log_path.write_text(
                    "\n".join(json.dumps(s, ensure_ascii=False) for s in steps) + "\n",
                    encoding="utf-8",
                )
            res_real = asw.run_context_audit_summary(
                real_app,
                now_dt=now_dt,
                days=7,
                trusted_plugin_root=real_plugin_root,
            )
            self.assertEqual(res_real["status"], "ok")
            self.assertEqual(res_real["before_sessions"], 1)
            self.assertEqual(res_real["after_sessions"], 1)
            self.assertEqual(
                res_real["mid_zero_cache_new_input_share"],
                {"before": 0.0, "after": 0.75},
            )
            self.assertEqual(res_real["after_new_model_session_share"], 1.0)
            md_real = asw.render_markdown(dict(base_report, context_audit=res_real))
            self.assertIn(
                "- **途中キャッシュ失効由来新規入力比率 (`mid_zero_cache_new_input_share`)**: before `0.0%` → after `75.0%`",
                md_real,
            )
            self.assertIn(
                "- **注記（モデル構成比シフト）**: after セッションのうち before=0 の新規モデル群が `100.0%` を占有（キャッシュ率等はモデル構成差の交絡に注意）",
                md_real,
            )


if __name__ == "__main__":
    unittest.main()
