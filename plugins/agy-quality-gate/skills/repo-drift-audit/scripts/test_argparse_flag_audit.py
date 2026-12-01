#!/usr/bin/env python3
"""argparse_flag_audit.py のオフライン単体テスト（AFA-01〜AFA-06）。"""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

_AUDIT_RUNTIME_DIR = Path(__file__).resolve().parents[3] / "scripts" / "audit_runtime"
if str(_AUDIT_RUNTIME_DIR) not in sys.path:
    sys.path.insert(0, str(_AUDIT_RUNTIME_DIR))

import argparse_flag_audit as afa  # noqa: E402


class ArgparseFlagAuditTests(unittest.TestCase):
    def test_AFA_01_extract_argparse_flags_ast_and_safety(self) -> None:
        """AFA-01: AST からロングフラグを抽出し、短縮フラグ・構文エラー・リパースポイントを安全に除外する。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            valid_py = root / "tool.py"
            valid_py.write_text(
                "import argparse\n\n"
                "def build() -> argparse.ArgumentParser:\n"
                "    p = argparse.ArgumentParser()\n"
                "    p.add_argument('-v', '--verbose', action='store_true')\n"
                "    p.add_argument('--output-dir', default='.')\n"
                "    p.add_argument('--')\n"
                "    grp = p.add_argument_group('extra')\n"
                "    grp.add_argument('--dry-run', action='store_true')\n"
                "    return p\n",
                encoding="utf-8",
            )
            self.assertEqual(
                afa.extract_argparse_flags(valid_py),
                {"--verbose", "--output-dir", "--dry-run"},
            )

            bad_py = root / "broken.py"
            bad_py.write_text("def oops(:\n", encoding="utf-8")
            self.assertEqual(afa.extract_argparse_flags(bad_py), set())
            self.assertEqual(afa.extract_argparse_flags(root / "missing.py"), set())

            with mock.patch.object(afa, "_is_reparse_or_symlink", return_value=True):
                self.assertEqual(afa.extract_argparse_flags(valid_py), set())

    def test_AFA_02_strip_quoted_arg_values(self) -> None:
        """AFA-02: クォート内の疑似フラグを除去しつつ外側のコマンドフラグを残す。"""
        line = 'python run.py --command "git push --force" --filter \'--inner-only\' --dry-run'
        stripped = afa.strip_quoted_arg_values(line)
        self.assertIn("--command", stripped)
        self.assertIn("--filter", stripped)
        self.assertIn("--dry-run", stripped)
        self.assertNotIn("--force", stripped)
        self.assertNotIn("--inner-only", stripped)

    def test_AFA_03_extract_doc_flags_fences_continuations_and_backticks(self) -> None:
        """AFA-03: フェンスコードブロック（複数行継続含む）とインラインバッククォートの両方から抽出する。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            md = root / "SKILL.md"
            md.write_text(
                "# Demo\n\n"
                "Run `alpha.py --inline-flag` directly.\n\n"
                "```powershell\n"
                "python scripts/alpha.py `\n"
                "  --pwsh-cont `\n"
                "  --second-flag\n"
                "# comment resets active script\n"
                "  --after-comment\n"
                "```\n\n"
                "~~~bash\n"
                "python3 scripts/beta.py \\\n"
                "  --bash-cont\n"
                "~~~\n",
                encoding="utf-8",
            )
            extracted = afa.extract_doc_flags_by_script([md], {"alpha.py", "beta.py"})
            self.assertEqual(
                extracted["alpha.py"],
                {"--inline-flag", "--pwsh-cont", "--second-flag"},
            )
            self.assertNotIn("--after-comment", extracted["alpha.py"])
            self.assertEqual(extracted["beta.py"], {"--bash-cont"})

    def test_AFA_04_mixed_script_lines_and_similar_names_not_misattributed(self) -> None:
        """AFA-04: 同一セグメントに複数スクリプトが混在する場合や接尾辞一致するスクリプト名で誤帰属しない。"""
        lines = [
            "```bash",
            "python run.py sub_run.py --ambiguous",
            "  --dangling-after-mixed",
            "python sub_run.py --sub-flag",
            "```",
            "Mixed inline `run.py sub_run.py --b` should be ignored.",
            "Single inline `run.py --single-run` should be kept.",
        ]
        extracted = afa.extract_doc_flags_from_lines(lines, {"run.py", "sub_run.py"})
        self.assertEqual(extracted.get("run.py"), {"--single-run"})
        self.assertEqual(extracted.get("sub_run.py"), {"--sub-flag"})

    def test_AFA_05_find_doc_only_flags_excludes_help_and_sorts(self) -> None:
        """AFA-05: find_doc_only_flags が --help を許容し、不在フラグのみ昇順 script.py:--flag で返す。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            s1 = root / "alpha.py"
            s2 = root / "beta.py"
            s1.write_text(
                "import argparse\np = argparse.ArgumentParser()\np.add_argument('--repo')\n",
                encoding="utf-8",
            )
            s2.write_text(
                "import argparse\np = argparse.ArgumentParser()\np.add_argument('--format')\n",
                encoding="utf-8",
            )
            md1 = root / "SKILL.md"
            md1.write_text(
                "Use `beta.py --format --help --ghost-b`.\n"
                "```bash\npython alpha.py --repo . --help --ghost-a\n```\n",
                encoding="utf-8",
            )
            md2 = root / "guide.md"
            md2.write_text("Also `alpha.py --alpha-extra`.\n", encoding="utf-8")

            doc_only = afa.find_doc_only_flags([md1, md2], [s1, s2])
            self.assertEqual(
                doc_only,
                ["alpha.py:--alpha-extra", "alpha.py:--ghost-a", "beta.py:--ghost-b"],
            )

            in_mem = afa.find_doc_only_flags_in_text(md1.read_text(encoding="utf-8"), [s1, s2])
            self.assertEqual(in_mem, ["alpha.py:--ghost-a", "beta.py:--ghost-b"])

    def test_AFA_06_quoted_inner_flags_excluded_from_doc_only_flags(self) -> None:
        """AFA-06: 引数クォート内のフラグ文字列が不在フラグとして誤検知されない。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sp = root / "runner.py"
            sp.write_text(
                "import argparse\np = argparse.ArgumentParser()\np.add_argument('--cmd')\n",
                encoding="utf-8",
            )
            md = root / "README.md"
            md.write_text(
                "```bash\n"
                'python runner.py --cmd "git commit --amend --no-verify"\n'
                "```\n",
                encoding="utf-8",
            )
            self.assertEqual(afa.find_doc_only_flags([md], [sp]), [])

    def test_AFA_07_subcommand_scoped_flags_and_shared_helper(self) -> None:
        """AFA-07: 別サブコマンド専用フラグの誤用を検知し、共有ヘルパや parents 継承フラグは許容する。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cli = root / "cli.py"
            cli.write_text(
                "import argparse\n\n"
                "def _add_shared(p: argparse.ArgumentParser) -> None:\n"
                "    p.add_argument('--dry-run', action='store_true')\n\n"
                "def build() -> argparse.ArgumentParser:\n"
                "    base = argparse.ArgumentParser(add_help=False)\n"
                "    base.add_argument('--base-opt')\n"
                "    parser = argparse.ArgumentParser()\n"
                "    parser.add_argument('--global-opt')\n"
                "    subs = parser.add_subparsers(dest='cmd')\n"
                "    d = subs.add_parser('docs', parents=[base])\n"
                "    d.add_argument('--repo')\n"
                "    _add_shared(d)\n"
                "    b = subs.add_parser('backlog')\n"
                "    b.add_argument('--backlog')\n"
                "    _add_shared(b)\n"
                "    return parser\n",
                encoding="utf-8",
            )
            md_bad = root / "bad.md"
            md_bad.write_text(
                "```bash\n"
                "python cli.py docs --repo . --base-opt x --dry-run --backlog BACKLOG.md\n"
                "```\n",
                encoding="utf-8",
            )
            self.assertEqual(afa.find_doc_only_flags([md_bad], [cli]), ["cli.py:--backlog"])

            md_ok = root / "ok.md"
            md_ok.write_text(
                "Run `cli.py backlog --backlog BACKLOG.md --dry-run --global-opt 1`.\n"
                "Run `cli.py --dry-run` (without subcommand).\n",
                encoding="utf-8",
            )
            self.assertEqual(afa.find_doc_only_flags([md_ok], [cli]), [])

            # backlog は base を継承していないため --base-opt を誤用すると検知される
            self.assertEqual(
                afa.find_doc_only_flags_in_text("`cli.py backlog --base-opt 1`", [cli]),
                ["cli.py:--base-opt"],
            )

    def test_AFA_08_subcommand_preserved_across_line_continuations(self) -> None:
        """AFA-08: 複数行継続（\\ や `）でサブコマンド文脈を引き継ぎ、次行の不正フラグを検知する。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cli = root / "tool.py"
            cli.write_text(
                "import argparse\n"
                "p = argparse.ArgumentParser()\n"
                "subs = p.add_subparsers(dest='cmd')\n"
                "s1 = subs.add_parser('scan')\n"
                "s1.add_argument('--repo')\n"
                "s2 = subs.add_parser('plan')\n"
                "s2.add_argument('--stdin', action='store_true')\n",
                encoding="utf-8",
            )
            doc_text = (
                "```bash\n"
                "python tool.py scan \\\n"
                "  --repo . \\\n"
                "  --stdin\n"
                "```\n"
            )
            self.assertEqual(afa.find_doc_only_flags_in_text(doc_text, [cli]), ["tool.py:--stdin"])

    def test_AFA_09_chained_commands_preserve_per_segment_subcommands(self) -> None:
        """AFA-09: && や ; で連結されたコマンドで各セグメントのサブコマンド固有フラグを正しく許容する。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cli = root / "preflight_drift.py"
            cli.write_text(
                "import argparse\n"
                "p = argparse.ArgumentParser()\n"
                "subs = p.add_subparsers(dest='cmd')\n"
                "s = subs.add_parser('scan')\n"
                "s.add_argument('--repo')\n"
                "pt = subs.add_parser('plan-tracks')\n"
                "pt.add_argument('--plans-json')\n",
                encoding="utf-8",
            )
            doc_ok = (
                "```bash\n"
                "python preflight_drift.py scan --repo . && python preflight_drift.py plan-tracks --plans-json plans.json\n"
                "```\n"
                "Inline: `preflight_drift.py scan --repo . && preflight_drift.py plan-tracks --plans-json plans.json`\n"
            )
            self.assertEqual(afa.find_doc_only_flags_in_text(doc_ok, [cli]), [])

            doc_bad = (
                "```bash\n"
                "python preflight_drift.py scan --plans-json bad.json && python preflight_drift.py plan-tracks --repo .\n"
                "```\n"
            )
            self.assertEqual(
                afa.find_doc_only_flags_in_text(doc_bad, [cli]),
                ["preflight_drift.py:--plans-json", "preflight_drift.py:--repo"],
            )

    def test_AFA_10_class_method_and_nested_func_safe_fallback(self) -> None:
        """AFA-10: ClassDef やネスト関数内の add_argument は安全フォールバックで保持し --bogus を検知する。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cli = root / "cls_cli.py"
            cli.write_text(
                "import argparse\n\n"
                "class Cli:\n"
                "    @classmethod\n"
                "    def build(cls) -> argparse.ArgumentParser:\n"
                "        parser = argparse.ArgumentParser()\n"
                "        parser.add_argument('--output-dir')\n"
                "        def add_nested(p: argparse.ArgumentParser) -> None:\n"
                "            p.add_argument('--nested-opt')\n"
                "        add_nested(parser)\n"
                "        return parser\n",
                encoding="utf-8",
            )
            self.assertEqual(
                afa.extract_argparse_flags(cli),
                {"--nested-opt", "--output-dir"},
            )
            root_flags, sub_flags = afa.extract_argparse_flag_spec(cli)
            self.assertEqual(sub_flags, {})
            self.assertEqual(root_flags, {"--nested-opt", "--output-dir"})
            self.assertEqual(
                afa.find_doc_only_flags_in_text(
                    "`cls_cli.py --output-dir out --nested-opt 1 --bogus`", [cli]
                ),
                ["cls_cli.py:--bogus"],
            )

    def test_AFA_11_repeated_parent_factory_calls_inherit_for_all_subcommands(self) -> None:
        """AFA-11: 複数サブコマンドが同じ親パーサー生成関数 parents=[common()] を呼んでも全サブコマンドへ継承される。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cli = root / "multi_parent.py"
            cli.write_text(
                "import argparse\n\n"
                "def common() -> argparse.ArgumentParser:\n"
                "    p = argparse.ArgumentParser(add_help=False)\n"
                "    p.add_argument('--common-flag')\n"
                "    return p\n\n"
                "def build() -> argparse.ArgumentParser:\n"
                "    root_p = argparse.ArgumentParser()\n"
                "    subs = root_p.add_subparsers(dest='cmd')\n"
                "    a = subs.add_parser('alpha', parents=[common()])\n"
                "    a.add_argument('--alpha-only')\n"
                "    b = subs.add_parser('beta', parents=[common()])\n"
                "    b.add_argument('--beta-only')\n"
                "    return root_p\n",
                encoding="utf-8",
            )
            doc_ok = (
                "`multi_parent.py alpha --common-flag 1 --alpha-only 2`\n"
                "`multi_parent.py beta --common-flag 1 --beta-only 2`\n"
            )
            self.assertEqual(afa.find_doc_only_flags_in_text(doc_ok, [cli]), [])

    def test_AFA_12_module_func_isolated_from_unrelated_class_method_collision(self) -> None:
        """AFA-12: 同名クラスメソッド Other.configure() があってもモジュール関数 configure(alpha) を誤帰属させない。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cli = root / "scoped.py"
            cli.write_text(
                "import argparse\n\n"
                "class Other:\n"
                "    def configure(self) -> None:\n"
                "        pass\n\n"
                "def configure(p: argparse.ArgumentParser) -> None:\n"
                "    p.add_argument('--alpha-only')\n\n"
                "def build() -> argparse.ArgumentParser:\n"
                "    root_p = argparse.ArgumentParser()\n"
                "    subs = root_p.add_subparsers(dest='cmd')\n"
                "    alpha = subs.add_parser('alpha')\n"
                "    configure(alpha)\n"
                "    beta = subs.add_parser('beta')\n"
                "    beta.add_argument('--beta-only')\n"
                "    return root_p\n",
                encoding="utf-8",
            )
            self.assertEqual(
                afa.find_doc_only_flags_in_text("`scoped.py alpha --alpha-only`", [cli]),
                [],
            )
            self.assertEqual(
                afa.find_doc_only_flags_in_text("`scoped.py beta --alpha-only`", [cli]),
                ["scoped.py:--alpha-only"],
            )

    def test_AFA_13_nested_closure_safe_fallback_avoids_false_positives(self) -> None:
        """AFA-13: ネスト関数のクロージャ参照を含む動的構文は安全フォールバックで誤検出せず --bogus を検知する。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cli = root / "closure_cli.py"
            cli.write_text(
                "import argparse\n\n"
                "def build() -> argparse.ArgumentParser:\n"
                "    root_p = argparse.ArgumentParser()\n"
                "    subs = root_p.add_subparsers(dest='cmd')\n"
                "    alpha = subs.add_parser('alpha')\n"
                "    beta = subs.add_parser('beta')\n"
                "    beta.add_argument('--beta-only')\n"
                "    def configure() -> None:\n"
                "        alpha.add_argument('--alpha-only')\n"
                "    configure()\n"
                "    return root_p\n",
                encoding="utf-8",
            )
            root_flags, sub_flags = afa.extract_argparse_flag_spec(cli)
            self.assertEqual(sub_flags, {})
            self.assertEqual(root_flags, {"--alpha-only", "--beta-only"})
            self.assertEqual(
                afa.find_doc_only_flags_in_text(
                    "`closure_cli.py alpha --alpha-only --bogus`", [cli]
                ),
                ["closure_cli.py:--bogus"],
            )

    def test_AFA_14_escaped_pipe_and_semicolon_do_not_split_flags(self) -> None:
        """AFA-14: バックスラッシュエスケープされた \\| や \\; で分割せず後続の不在フラグを検出する。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cli = root / "tool.py"
            cli.write_text(
                "import argparse\n"
                "p = argparse.ArgumentParser()\n"
                "p.add_argument('--pattern')\n",
                encoding="utf-8",
            )
            doc_text = (
                "```bash\n"
                "python tool.py --pattern foo\\|bar --typo\n"
                "```\n"
                "Inline: `tool.py --pattern foo\\;bar --typo-inline`\n"
            )
            self.assertEqual(
                afa.find_doc_only_flags_in_text(doc_text, [cli]),
                ["tool.py:--typo", "tool.py:--typo-inline"],
            )

    def test_AFA_15_conditional_branch_function_and_method_defs_safe_fallback(self) -> None:
        """AFA-15: if/else 条件分岐内の同名関数・メソッドは安全フォールバックにより両分岐フラグを保持する。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cli = root / "branch_cli.py"
            cli.write_text(
                "import argparse\n"
                "COND = True\n\n"
                "if COND:\n"
                "    def configure(p: argparse.ArgumentParser) -> None:\n"
                "        p.add_argument('--branch-a')\n"
                "else:\n"
                "    def configure(p: argparse.ArgumentParser) -> None:\n"
                "        p.add_argument('--branch-b')\n\n"
                "class Helper:\n"
                "    if COND:\n"
                "        def add(self, p: argparse.ArgumentParser) -> None:\n"
                "            p.add_argument('--cls-a')\n"
                "    else:\n"
                "        def add(self, p: argparse.ArgumentParser) -> None:\n"
                "            p.add_argument('--cls-b')\n\n"
                "def build() -> argparse.ArgumentParser:\n"
                "    p = argparse.ArgumentParser()\n"
                "    configure(p)\n"
                "    Helper().add(p)\n"
                "    return p\n",
                encoding="utf-8",
            )
            self.assertEqual(
                afa.extract_argparse_flags(cli),
                {"--branch-a", "--branch-b", "--cls-a", "--cls-b"},
            )
            root_flags, sub_flags = afa.extract_argparse_flag_spec(cli)
            self.assertEqual(sub_flags, {})
            self.assertEqual(root_flags, {"--branch-a", "--branch-b", "--cls-a", "--cls-b"})
            self.assertEqual(
                afa.find_doc_only_flags_in_text(
                    "`branch_cli.py --branch-a --branch-b --cls-a --cls-b --bogus`", [cli]
                ),
                ["branch_cli.py:--bogus"],
            )

    def test_AFA_16_external_parser_method_triggers_safe_fallback(self) -> None:
        """AFA-16: クラスメソッドと外部パーサー引数が混在する場合は安全フォールバックで誤検出を防ぎ --bogus を検知する。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cli = root / "ext_cli.py"
            cli.write_text(
                "import argparse\n\n"
                "class App:\n"
                "    def configure_ext(self, p: argparse.ArgumentParser) -> None:\n"
                "        p.add_argument('--ext-flag')\n\n"
                "def configure_sub(p: argparse.ArgumentParser) -> None:\n"
                "    p.add_argument('--alpha-only')\n\n"
                "def build(external_p: argparse.ArgumentParser) -> argparse.ArgumentParser:\n"
                "    App().configure_ext(external_p)\n"
                "    root_p = argparse.ArgumentParser()\n"
                "    subs = root_p.add_subparsers(dest='cmd')\n"
                "    alpha = subs.add_parser('alpha')\n"
                "    configure_sub(alpha)\n"
                "    beta = subs.add_parser('beta')\n"
                "    beta.add_argument('--beta-only')\n"
                "    return root_p\n",
                encoding="utf-8",
            )
            self.assertIn("--ext-flag", afa.extract_argparse_flags(cli))
            root_flags, sub_flags = afa.extract_argparse_flag_spec(cli)
            self.assertEqual(sub_flags, {})
            self.assertEqual(root_flags, {"--alpha-only", "--beta-only", "--ext-flag"})
            self.assertEqual(
                afa.find_doc_only_flags_in_text(
                    "`ext_cli.py alpha --ext-flag --alpha-only --bogus`", [cli]
                ),
                ["ext_cli.py:--bogus"],
            )

    def test_AFA_17_raise_system_exit_main_and_sweep_param_isolation(self) -> None:
        """AFA-17: configure(p) が main() より前に定義され raise SystemExit(main()) で起動しても alpha 専用フラグが beta へ漏れない。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cli = root / "entry_cli.py"
            cli.write_text(
                "import argparse\n\n"
                "def configure(p: argparse.ArgumentParser) -> None:\n"
                "    p.add_argument('--alpha-only')\n\n"
                "def main() -> int:\n"
                "    root_p = argparse.ArgumentParser()\n"
                "    subs = root_p.add_subparsers(dest='cmd')\n"
                "    alpha = subs.add_parser('alpha')\n"
                "    configure(alpha)\n"
                "    beta = subs.add_parser('beta')\n"
                "    beta.add_argument('--beta-only')\n"
                "    return 0\n\n"
                "if __name__ == '__main__':\n"
                "    raise SystemExit(main())\n",
                encoding="utf-8",
            )
            self.assertEqual(
                afa.find_doc_only_flags_in_text("`entry_cli.py alpha --alpha-only`", [cli]),
                [],
            )
            self.assertEqual(
                afa.find_doc_only_flags_in_text("`entry_cli.py beta --alpha-only`", [cli]),
                ["entry_cli.py:--alpha-only"],
            )

    def test_AFA_18_conditional_parent_factory_safe_fallback(self) -> None:
        """AFA-18: 条件分岐を含む parents=[make_parent()] は安全フォールバックし、有効フラグを誤検出せず --bogus を検知する。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cli = root / "cond_parent.py"
            cli.write_text(
                "import argparse\n"
                "FLAG = True\n\n"
                "def make_parent() -> argparse.ArgumentParser:\n"
                "    if FLAG:\n"
                "        p1 = argparse.ArgumentParser(add_help=False)\n"
                "        p1.add_argument('--parent-a')\n"
                "        return p1\n"
                "    else:\n"
                "        p2 = argparse.ArgumentParser(add_help=False)\n"
                "        p2.add_argument('--parent-b')\n"
                "        return p2\n\n"
                "def build() -> argparse.ArgumentParser:\n"
                "    root_p = argparse.ArgumentParser()\n"
                "    subs = root_p.add_subparsers(dest='cmd')\n"
                "    alpha = subs.add_parser('alpha', parents=[make_parent()])\n"
                "    alpha.add_argument('--alpha-only')\n"
                "    beta = subs.add_parser('beta')\n"
                "    beta.add_argument('--beta-only')\n"
                "    return root_p\n",
                encoding="utf-8",
            )
            root_flags, sub_flags = afa.extract_argparse_flag_spec(cli)
            self.assertEqual(sub_flags, {})
            self.assertEqual(
                root_flags,
                {"--alpha-only", "--beta-only", "--parent-a", "--parent-b"},
            )
            self.assertEqual(
                afa.find_doc_only_flags_in_text(
                    "`cond_parent.py alpha --parent-a --parent-b --alpha-only --bogus`", [cli]
                ),
                ["cond_parent.py:--bogus"],
            )

    def test_AFA_19_shadowing_and_redefinition_safe_fallback_valid_python(self) -> None:
        """AFA-19: 実実行可能なシャドウイングと同名関数再定義が安全フォールバックで誤検出せず --bogus を検知する。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cli = root / "shadow_cli.py"
            cli.write_text(
                "import argparse\n\n"
                "def redef(p: argparse.ArgumentParser) -> None:\n"
                "    p.add_argument('--old-opt')\n\n"
                "def redef(p: argparse.ArgumentParser) -> None:\n"
                "    p.add_argument('--live-new')\n\n"
                "def configure(p: argparse.ArgumentParser) -> None:\n"
                "    p.add_argument('--outer-only')\n\n"
                "def configure_beta(subs: argparse._SubParsersAction) -> None:\n"
                "    beta = subs.add_parser('beta')\n"
                "    configure(beta)\n"
                "    redef(beta)\n\n"
                "def build() -> argparse.ArgumentParser:\n"
                "    root_p = argparse.ArgumentParser()\n"
                "    subs = root_p.add_subparsers(dest='cmd')\n"
                "    configure_beta(subs)\n"
                "    alpha = subs.add_parser('alpha')\n"
                "    def configure(p: argparse.ArgumentParser) -> None:\n"
                "        p.add_argument('--inner-only')\n"
                "    configure(alpha)\n"
                "    return root_p\n",
                encoding="utf-8",
            )
            compile(cli.read_text(encoding="utf-8"), str(cli), "exec")
            root_flags, sub_flags = afa.extract_argparse_flag_spec(cli)
            self.assertEqual(sub_flags, {})
            self.assertEqual(
                root_flags,
                {"--inner-only", "--live-new", "--old-opt", "--outer-only"},
            )
            self.assertEqual(
                afa.find_doc_only_flags_in_text(
                    "`shadow_cli.py alpha --inner-only` "
                    "`shadow_cli.py beta --outer-only --live-new --bogus`",
                    [cli],
                ),
                ["shadow_cli.py:--bogus"],
            )

    def test_AFA_20_cli_schema_priority_for_thin_shim_and_subcommands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shim = root / "native_shim.py"
            # AST に argparse 定義を持たない薄いシムでも隣接 .cli-schema.json を優先読込する
            shim.write_text("import sys\nraise SystemExit(0)\n", encoding="utf-8")
            schema = root / "native_shim.cli-schema.json"
            schema.write_text(
                '{\n'
                '  "schema_version": 1,\n'
                '  "name": "native_shim",\n'
                '  "version": "0.8.2",\n'
                '  "kind": "cli",\n'
                '  "root_flags": ["--help", "--version", "--cli-schema", "--format"],\n'
                '  "subcommands": {\n'
                '    "scan": ["--repo", "--strict"],\n'
                '    "report": ["--out"]\n'
                '  }\n'
                '}\n',
                encoding="utf-8",
            )
            root_flags, sub_flags = afa.extract_argparse_flag_spec(shim)
            self.assertEqual(
                root_flags, {"--help", "--version", "--cli-schema", "--format"}
            )
            self.assertEqual(
                sub_flags,
                {"scan": {"--repo", "--strict"}, "report": {"--out"}},
            )
            self.assertEqual(
                afa.extract_argparse_flags(shim),
                {"--help", "--version", "--cli-schema", "--format", "--repo", "--strict", "--out"},
            )
            self.assertEqual(
                afa.find_doc_only_flags_in_text(
                    "`native_shim.py scan --repo . --format json --out foo.json` "
                    "`native_shim.py report --out bar.json --version`",
                    [shim],
                ),
                ["native_shim.py:--out"],
            )

    def test_AFA_21_cli_schema_invalid_or_reparse_falls_back_to_ast(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cli = root / "fallback_cli.py"
            cli.write_text(
                "import argparse\n"
                "p = argparse.ArgumentParser()\n"
                "p.add_argument('--from-ast')\n",
                encoding="utf-8",
            )
            schema = root / "fallback_cli.cli-schema.json"

            # 不正 JSON / バージョン不一致 / name 不一致は AST へ安全フォールバック
            bad_schemas = [
                "{broken",
                '{"schema_version": 2, "name": "fallback_cli", "root_flags": ["--from-schema"], "subcommands": {}}',
                '{"schema_version": 1, "name": "other_cli", "root_flags": ["--from-schema"], "subcommands": {}}',
                '{"schema_version": 1, "name": "fallback_cli", "root_flags": ["bad-flag"], "subcommands": {}}',
            ]
            for raw in bad_schemas:
                schema.write_text(raw, encoding="utf-8")
                self.assertIsNone(afa.load_cli_schema_flag_spec(cli))
                self.assertEqual(afa.extract_argparse_flags(cli), {"--from-ast"})
                rflags, smap = afa.extract_argparse_flag_spec(cli)
                self.assertEqual(rflags, {"--from-ast"})
                self.assertEqual(smap, {})

            # 正常スキーマであってもスキーマファイルがリパース扱いなら無視して AST へフォールバック
            schema.write_text(
                '{"schema_version": 1, "name": "fallback_cli", "root_flags": ["--from-schema"], "subcommands": {}}',
                encoding="utf-8",
            )
            orig_reparse = afa._is_reparse_or_symlink

            def fake_reparse(path: Path) -> bool:
                if path == schema:
                    return True
                return orig_reparse(path)

            with mock.patch.object(afa, "_is_reparse_or_symlink", side_effect=fake_reparse):
                self.assertIsNone(afa.load_cli_schema_flag_spec(cli))
                self.assertEqual(afa.extract_argparse_flags(cli), {"--from-ast"})

    def test_AFA_22_real_teamwork_iteration_guard_schema_loads(self) -> None:
        guard_py = Path(__file__).resolve().parents[3] / "scripts" / "teamwork_iteration_guard.py"
        spec = afa.load_cli_schema_flag_spec(guard_py)
        self.assertIsNotNone(spec)
        assert spec is not None
        root_flags, sub_map = spec
        self.assertIn("--soft-max-rounds", root_flags)
        self.assertIn("--hard-max-rounds", root_flags)
        self.assertIn("--max-invocations", root_flags)
        self.assertIn("--cli-schema", root_flags)
        self.assertEqual(sub_map, {})

    def test_AFA_23_allowed_schema_paths_blocks_untracked_schema(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tool = root / "tool.py"
            tool.write_text(
                "import argparse\n"
                "p = argparse.ArgumentParser()\n"
                "p.add_argument('--live-flag')\n",
                encoding="utf-8",
            )
            stale_schema = root / "tool.cli-schema.json"
            stale_schema.write_text(
                '{"schema_version": 1, "name": "tool", "root_flags": ["--old-mode", "--live-flag"], "subcommands": {}}',
                encoding="utf-8",
            )

            # allowed_schema_paths=[]（未追跡扱い）ではスキーマを無視して AST へフォールバックし --old-mode を検出
            self.assertEqual(
                afa.find_doc_only_flags_in_text(
                    "`tool.py --old-mode --live-flag`",
                    [tool],
                    allowed_schema_paths=[],
                ),
                ["tool.py:--old-mode"],
            )
            # 追跡対象へ含めた場合はスキーマを優先して許容
            self.assertEqual(
                afa.find_doc_only_flags_in_text(
                    "`tool.py --old-mode --live-flag`",
                    [tool],
                    allowed_schema_paths=[stale_schema],
                ),
                [],
            )


if __name__ == "__main__":
    unittest.main()
