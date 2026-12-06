#!/usr/bin/env python3
"""
run_all_tests.py - skills4agy マルチプラグイン横断の単体テスト実行ランナー

plugins/ および shared/ 配下に __init__.py を置かない構成のまま、
以下の 3 系統の test_*.py を昇順で探索し、ファイルごとに独立した一時作業ディレクトリ上で
`python -B -m unittest discover -s <dir> -t <dir> -p <file>` を順次実行する。
- plugins/*/skills/*/scripts/test_*.py
- plugins/*/scripts/test_*.py
- shared/**/test_*.py

主な機能:
- 兄弟インポート前提のテストを壊さずに全プラグイン・共有ランタイムを自動発見・実行する
- 一時ファイル (dir=".") を作成するテストが作業ツリーを汚さないよう隔離する
- `Ran 0 tests` またはテスト 0 件を終了コード 1 で失敗扱いとし、空振りを防ぐ

実行:
  python plugins/agy-core/skills/plugin-authoring/scripts/run_all_tests.py
  python plugins/agy-core/skills/plugin-authoring/scripts/run_all_tests.py --plugin agy-core -v
  python plugins/agy-core/skills/plugin-authoring/scripts/run_all_tests.py --skill plugin-authoring -v
  python plugins/agy-core/skills/plugin-authoring/scripts/run_all_tests.py --format json
  python plugins/agy-core/skills/plugin-authoring/scripts/run_all_tests.py --attestation
標準ライブラリのみで動作する。
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shlex
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parents[5]
RAN_TESTS_RE = re.compile(r"^Ran (\d+) tests? in ", re.MULTILINE)


class DiscoveryError(Exception):
    """テスト探索または引数指定のエラーを表す。"""


@dataclass(frozen=True)
class TestFileResult:
    """1 本のテストファイルの実行結果を表す。"""

    skill: str
    rel_path: str
    ran_tests: int
    passed: bool
    returncode: int
    duration_sec: float
    failure_reason: Optional[str] = None
    output: str = ""
    plugin: str = ""


def configure_utf8_stdio() -> None:
    """標準出力・標準エラーを UTF-8 (errors='replace') に再設定する。"""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError):
                pass


def _parse_csv_filter(raw_items: Optional[Sequence[str]]) -> Optional[List[str]]:
    if not raw_items:
        return None
    selected: List[str] = []
    seen = set()
    for item in raw_items:
        for part in item.split(","):
            name = part.strip()
            if name and name not in seen:
                seen.add(name)
                selected.append(name)
    return selected or None


def _collect_test_files_under(base_dir: Path) -> List[Path]:
    found: List[Path] = []
    if not base_dir.is_dir():
        return found
    for path in base_dir.rglob("test_*.py"):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(base_dir).parts
        if any(part.startswith(".") or part == "__pycache__" for part in rel_parts):
            continue
        found.append(path)
    return sorted(found)


def _discover_legacy_single_plugin(
    root: Path, parsed_skills: Optional[List[str]]
) -> List[Tuple[str, Path]]:
    skills_dir = root / "skills"
    available_skills = {
        d.name: d
        for d in sorted(skills_dir.iterdir(), key=lambda p: p.name)
        if d.is_dir() and not d.name.startswith(".") and d.name != "__pycache__"
    }
    if parsed_skills is not None:
        unknown = [name for name in parsed_skills if name not in available_skills]
        if unknown:
            raise DiscoveryError(f"存在しないスキルが指定されました: {', '.join(unknown)}")
        target_skills = [(name, available_skills[name]) for name in sorted(parsed_skills)]
    else:
        target_skills = list(available_skills.items())

    discovered: List[Tuple[str, Path]] = []
    for skill_name, skill_dir in target_skills:
        for path in _collect_test_files_under(skill_dir):
            discovered.append((skill_name, path))
    discovered.sort(key=lambda item: item[1].relative_to(root).as_posix())
    return discovered


def discover_test_files(
    root: Path,
    skills_filter: Optional[Sequence[str]] = None,
    plugins_filter: Optional[Sequence[str]] = None,
) -> List[Tuple[str, Path]]:
    """plugins/*/skills/*/scripts、plugins/*/scripts、shared/** 配下の test_*.py を昇順収集する。"""
    parsed_skills = _parse_csv_filter(skills_filter)
    parsed_plugins = _parse_csv_filter(plugins_filter)

    plugins_dir = root / "plugins"
    if not plugins_dir.is_dir():
        if parsed_plugins is not None:
            raise DiscoveryError(f"plugins ディレクトリが見つかりません: {plugins_dir}")
        if (root / "skills").is_dir():
            return _discover_legacy_single_plugin(root, parsed_skills)
        raise DiscoveryError(f"plugins ディレクトリが見つかりません: {plugins_dir}")

    available_plugins: Dict[str, Path] = {
        d.name: d
        for d in sorted(plugins_dir.iterdir(), key=lambda p: p.name)
        if d.is_dir() and not d.name.startswith(".") and d.name != "__pycache__"
    }

    if parsed_plugins is not None:
        unknown_plugins = [name for name in parsed_plugins if name not in available_plugins]
        if unknown_plugins:
            raise DiscoveryError(
                f"存在しないプラグインが指定されました: {', '.join(unknown_plugins)}"
            )
        target_plugins = [
            (name, available_plugins[name]) for name in sorted(parsed_plugins)
        ]
    else:
        target_plugins = list(available_plugins.items())

    available_skills: Dict[str, List[Path]] = {}
    for _, p_dir in target_plugins:
        skills_dir = p_dir / "skills"
        if not skills_dir.is_dir():
            continue
        for s_dir in sorted(skills_dir.iterdir(), key=lambda p: p.name):
            if s_dir.is_dir() and not s_dir.name.startswith(".") and s_dir.name != "__pycache__":
                available_skills.setdefault(s_dir.name, []).append(s_dir)

    if parsed_skills is not None:
        unknown_skills = [name for name in parsed_skills if name not in available_skills]
        if unknown_skills:
            raise DiscoveryError(
                f"存在しないスキルが指定されました: {', '.join(unknown_skills)}"
            )
        selected_skill_names = set(parsed_skills)
    else:
        selected_skill_names = None

    discovered: List[Tuple[str, Path]] = []
    for plugin_name, p_dir in target_plugins:
        # 1. plugins/<plugin>/skills/<skill>/scripts/test_*.py
        skills_dir = p_dir / "skills"
        if skills_dir.is_dir():
            for s_dir in sorted(skills_dir.iterdir(), key=lambda p: p.name):
                if not s_dir.is_dir() or s_dir.name.startswith(".") or s_dir.name == "__pycache__":
                    continue
                if selected_skill_names is not None and s_dir.name not in selected_skill_names:
                    continue
                scripts_dir = s_dir / "scripts"
                for path in _collect_test_files_under(scripts_dir):
                    discovered.append((s_dir.name, path))

        # 2. plugins/<plugin>/scripts/test_*.py (スキル絞り込み未指定時)
        if selected_skill_names is None:
            plugin_scripts_dir = p_dir / "scripts"
            if plugin_scripts_dir.is_dir():
                for path in sorted(plugin_scripts_dir.glob("test_*.py")):
                    if path.is_file():
                        discovered.append((f"{plugin_name}/scripts", path))

    # 3. shared/**/test_*.py (--plugin および --skill 未指定時)
    if parsed_plugins is None and selected_skill_names is None:
        shared_dir = root / "shared"
        for path in _collect_test_files_under(shared_dir):
            rel_parent = path.parent.relative_to(root).as_posix()
            discovered.append((rel_parent, path))

    discovered.sort(key=lambda item: item[1].relative_to(root).as_posix())
    return discovered


def _infer_plugin_label(rel_path: str) -> str:
    parts = rel_path.split("/")
    if len(parts) >= 2 and parts[0] == "plugins":
        return parts[1]
    if parts and parts[0] == "shared":
        return "shared"
    return ""


def run_test_file(
    skill: str, test_file: Path, root: Path, *, verbose: bool = False
) -> TestFileResult:
    """1 本のテストファイルを一時作業ディレクトリ上で独立実行する。"""
    rel_path = test_file.relative_to(root).as_posix()
    cmd = [
        sys.executable,
        "-B",
        "-m",
        "unittest",
        "discover",
        "-s",
        str(test_file.parent),
        "-t",
        str(test_file.parent),
        "-p",
        test_file.name,
    ]
    if verbose:
        cmd.append("-v")

    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONDONTWRITEBYTECODE"] = "1"

    start = time.monotonic()
    with tempfile.TemporaryDirectory(
        prefix="skills4agy-test-", ignore_cleanup_errors=True
    ) as tmpdir:
        proc = subprocess.run(
            cmd,
            cwd=tmpdir,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    duration_sec = time.monotonic() - start

    output = "\n".join(part for part in (proc.stdout, proc.stderr) if part).strip()
    matches = RAN_TESTS_RE.findall(output)
    ran_tests = int(matches[-1]) if matches else 0

    failure_reason: Optional[str] = None
    if proc.returncode != 0:
        passed = False
        failure_reason = f"exit code {proc.returncode}"
    elif not matches:
        passed = False
        failure_reason = "unittest 実行件数 ('Ran N tests') を取得できませんでした"
    elif ran_tests == 0:
        passed = False
        failure_reason = "0 件のテストしか実行されませんでした"
    else:
        passed = True

    return TestFileResult(
        skill=skill,
        rel_path=rel_path,
        ran_tests=ran_tests,
        passed=passed,
        returncode=proc.returncode,
        duration_sec=round(duration_sec, 3),
        failure_reason=failure_reason,
        output=output,
        plugin=_infer_plugin_label(rel_path),
    )


def format_table_report(results: Sequence[TestFileResult], *, verbose: bool = False) -> str:
    """実行結果を test-conventions 準拠の Markdown 表形式で整形する。"""
    if not results:
        return "0 件のテストファイルしか見つかりませんでした (合計 0 件)。"

    lines = [
        "| スキル | テストファイル | 件数 | 時間(s) | 結果 |",
        "| --- | --- | ---: | ---: | --- |",
    ]
    for res in results:
        status = "PASS" if res.passed else f"FAIL ({res.failure_reason})"
        lines.append(
            f"| `{res.skill}` | `{res.rel_path}` | {res.ran_tests} | {res.duration_sec:.2f} | {status} |"
        )

    total_tests = sum(r.ran_tests for r in results)
    passed_files = sum(1 for r in results if r.passed)
    failed_files = len(results) - passed_files
    lines.append("")
    lines.append(
        f"合計: {len(results)} ファイル / {total_tests} 件 (PASS {passed_files}, FAIL {failed_files})"
    )

    detail_sections: List[str] = []
    for res in results:
        if not res.passed or verbose:
            label = "PASS" if res.passed else f"FAIL: {res.failure_reason}"
            body = res.output or "(出力なし)"
            detail_sections.append(f"\n=== {res.rel_path} [{label}] ===\n{body}")

    return "\n".join(lines) + "".join(detail_sections)


def format_json_report(
    root: Path,
    results: Sequence[TestFileResult],
    *,
    attestation: Optional[Dict[str, Any]] = None,
) -> str:
    """実行結果を JSON 形式で整形する。"""
    total_tests = sum(r.ran_tests for r in results)
    passed_files = sum(1 for r in results if r.passed)
    failed_files = len(results) - passed_files
    ok = bool(results) and total_tests > 0 and failed_files == 0
    payload: Dict[str, Any] = {
        "root": root.as_posix(),
        "total_files": len(results),
        "total_tests": total_tests,
        "passed_files": passed_files,
        "failed_files": failed_files,
        "ok": ok,
        "results": [asdict(r) for r in results],
    }
    if attestation is not None:
        payload["attestation"] = attestation
    return json.dumps(payload, indent=2, ensure_ascii=False)


def collect_git_context(root: Path) -> Dict[str, Any]:
    """対象ディレクトリの Git 短縮 SHA と dirty 状態を取得する。"""
    try:
        rev_proc = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except OSError:
        return {"commit_sha": "unknown", "dirty": None, "is_git_repo": False}

    commit_sha = rev_proc.stdout.strip()
    if rev_proc.returncode != 0 or not commit_sha:
        return {"commit_sha": "unknown", "dirty": None, "is_git_repo": False}

    try:
        status_proc = subprocess.run(
            ["git", "-C", str(root), "status", "--porcelain"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except OSError:
        return {"commit_sha": commit_sha, "dirty": None, "is_git_repo": True}

    dirty: Optional[bool] = (
        bool(status_proc.stdout.strip()) if status_proc.returncode == 0 else None
    )
    return {"commit_sha": commit_sha, "dirty": dirty, "is_git_repo": True}


def format_canonical_command(
    plugins: Optional[Sequence[str]],
    skills: Optional[Sequence[str]],
    fmt: str,
    attestation: bool,
    verbose: bool,
    unverified_scope: Optional[str],
) -> str:
    """ローカル固有パスを含まない正規化済みの再現コマンド文字列を組み立てる。"""
    parts = [
        "python",
        "plugins/agy-core/skills/plugin-authoring/scripts/run_all_tests.py",
    ]
    if plugins:
        parts.extend(["--plugin", ",".join(plugins)])
    if skills:
        parts.extend(["--skill", ",".join(skills)])
    if fmt != "table":
        parts.extend(["--format", fmt])
    if attestation and fmt != "attestation":
        parts.append("--attestation")
    if verbose:
        parts.append("-v")
    if unverified_scope is not None and unverified_scope.strip():
        parts.extend(
            ["--unverified-scope", shlex.quote(unverified_scope.strip())]
        )
    return " ".join(parts)


def build_attestation_payload(
    root: Path,
    results: Sequence[TestFileResult],
    *,
    parsed_plugins: Optional[List[str]],
    parsed_skills: Optional[List[str]],
    exit_code: int,
    command: str,
    unverified_scope: Optional[str],
) -> Dict[str, Any]:
    """検証証跡（Attestation）の構造化データを構築する。"""
    git_ctx = collect_git_context(root)
    total_files = len(results)
    passed_files = sum(1 for r in results if r.passed)
    failed_files = total_files - passed_files
    total_tests = sum(r.ran_tests for r in results)
    scope_mode = "partial" if (parsed_plugins or parsed_skills) else "full"
    status = "PASS" if exit_code == 0 else "FAIL"

    if unverified_scope is not None and unverified_scope.strip():
        resolved_unverified_scope = unverified_scope.strip()
    elif scope_mode == "partial":
        if parsed_skills and parsed_plugins:
            resolved_unverified_scope = (
                "未指定プラグイン・未指定スキル・plugins/*/scripts/ 直下テストおよび shared/ テスト（統合検証または CI で全件実行）"
            )
        elif parsed_skills:
            resolved_unverified_scope = (
                "未指定スキル・plugins/*/scripts/ 直下テストおよび shared/ テスト（統合検証または CI で全件実行）"
            )
        else:
            resolved_unverified_scope = (
                "未指定プラグインおよび shared/ テスト（統合検証または CI で全件実行）"
            )
    else:
        resolved_unverified_scope = (
            "他 OS ランナーおよび CI 集約検証（ローカル単一環境のみ実行）"
        )

    os_label = f"{platform.system()} {platform.release()}".strip()
    return {
        "commit_sha": git_ctx["commit_sha"],
        "dirty": git_ctx["dirty"],
        "os": os_label,
        "python_version": platform.python_version(),
        "command": command,
        "scope_mode": scope_mode,
        "plugins": list(parsed_plugins) if parsed_plugins else [],
        "skills": list(parsed_skills) if parsed_skills else [],
        "total_files": total_files,
        "passed_files": passed_files,
        "failed_files": failed_files,
        "total_tests": total_tests,
        "status": status,
        "exit_code": exit_code,
        "unverified_scope": resolved_unverified_scope,
    }


def _sanitize_markdown_table_cell(value: str) -> str:
    """Markdown テーブルセル内で表構造を壊す改行とパイプ文字を正規化する。"""
    return (
        value.replace("\r\n", " ")
        .replace("\r", " ")
        .replace("\n", " ")
        .replace("|", "\\|")
    )


def _format_markdown_code_span(value: str) -> str:
    """CommonMark 準拠の動的バッククォートフェンスでインラインコードスパンを整形する。"""
    runs = re.findall(r"`+", value)
    max_run = max((len(run) for run in runs), default=0)
    fence = "`" * (max_run + 1)
    needs_padding = (
        value.startswith("`")
        or value.endswith("`")
        or (
            len(value) >= 2
            and value.startswith(" ")
            and value.endswith(" ")
            and value.strip(" ") != ""
        )
    )
    if needs_padding:
        return f"{fence} {value} {fence}"
    return f"{fence}{value}{fence}"


def format_attestation_markdown(attestation: Dict[str, Any]) -> str:
    """検証証跡（Attestation）を定型 Markdown 表として整形する。"""
    sha = _format_markdown_code_span(_sanitize_markdown_table_cell(str(attestation["commit_sha"])))
    sha_display = f"{sha} (dirty)" if attestation.get("dirty") is True else sha

    scope_mode = str(attestation["scope_mode"])
    plugins = attestation.get("plugins") or []
    skills = attestation.get("skills") or []
    if scope_mode == "partial":
        scope_details: List[str] = []
        if plugins:
            plugins_code = _format_markdown_code_span(
                _sanitize_markdown_table_cell(", ".join(plugins))
            )
            scope_details.append(f"plugins: {plugins_code}")
        if skills:
            skills_code = _format_markdown_code_span(
                _sanitize_markdown_table_cell(", ".join(skills))
            )
            scope_details.append(f"skills: {skills_code}")
        if scope_details:
            scope_display = f"`partial` ({'; '.join(scope_details)})"
        else:
            scope_display = "`partial`"
    else:
        scope_display = _format_markdown_code_span(_sanitize_markdown_table_cell(scope_mode))

    os_code = _format_markdown_code_span(_sanitize_markdown_table_cell(str(attestation["os"])))
    py_code = _format_markdown_code_span(
        _sanitize_markdown_table_cell(str(attestation["python_version"]))
    )
    env_display = f"{os_code} / Python {py_code}"
    result_display = (
        f"`{attestation['status']}` (exit code `{attestation['exit_code']}`) / "
        f"{attestation['total_files']} ファイル "
        f"(PASS {attestation['passed_files']}, FAIL {attestation['failed_files']}) / "
        f"{attestation['total_tests']} 件"
    )
    command_display = _format_markdown_code_span(
        _sanitize_markdown_table_cell(str(attestation["command"]))
    )
    unverified_display = _sanitize_markdown_table_cell(str(attestation["unverified_scope"]))

    lines = [
        "### 検証証跡（Attestation）",
        "",
        "| 項目 | 値 |",
        "| --- | --- |",
        f"| コミット SHA | {sha_display} |",
        f"| 実行コマンド | {command_display} |",
        f"| 検証スコープ | {scope_display} |",
        f"| 実行環境 | {env_display} |",
        f"| テスト結果 | {result_display} |",
        f"| 未検証範囲 | {unverified_display} |",
    ]
    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="skills4agy 全プラグイン横断の単体テストランナー"
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=REPO_ROOT,
        help="モノレポルートディレクトリ (既定: スクリプト位置から自動解決)",
    )
    parser.add_argument(
        "--plugin",
        action="append",
        dest="plugins",
        help="対象プラグイン名 (複数回指定またはカンマ区切り可)",
    )
    parser.add_argument(
        "--skill",
        "--skills",
        action="append",
        dest="skills",
        help="対象スキル名 (複数回指定またはカンマ区切り可)",
    )
    parser.add_argument(
        "--format",
        choices=("table", "json", "attestation"),
        default="table",
        help="出力形式 (既定: table)",
    )
    parser.add_argument(
        "--attestation",
        action="store_true",
        help="検証証跡（Attestation）ブロックを出力に含める",
    )
    parser.add_argument(
        "--unverified-scope",
        default=None,
        help="CI や統合検証へ委ねる未検証範囲の明示指定 (未指定時は自動生成)",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="各テストファイルの詳細出力も表示する",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    configure_utf8_stdio()
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    root = args.root.resolve()

    try:
        test_files = discover_test_files(root, args.skills, args.plugins)
    except DiscoveryError as e:
        print(f"エラー: {e}", file=sys.stderr)
        return 2

    results = [
        run_test_file(skill, path, root, verbose=args.verbose)
        for skill, path in test_files
    ]

    total_tests = sum(r.ran_tests for r in results)
    if not results or total_tests == 0 or any(not r.passed for r in results):
        exit_code = 1
    else:
        exit_code = 0

    include_attestation = args.attestation or args.format == "attestation"
    attestation: Optional[Dict[str, Any]] = None
    if include_attestation:
        parsed_plugins = _parse_csv_filter(args.plugins)
        parsed_skills = _parse_csv_filter(args.skills)
        command = format_canonical_command(
            parsed_plugins,
            parsed_skills,
            args.format,
            args.attestation,
            args.verbose,
            args.unverified_scope,
        )
        attestation = build_attestation_payload(
            root,
            results,
            parsed_plugins=parsed_plugins,
            parsed_skills=parsed_skills,
            exit_code=exit_code,
            command=command,
            unverified_scope=args.unverified_scope,
        )

    if args.format == "json":
        print(format_json_report(root, results, attestation=attestation))
    elif args.format == "attestation":
        assert attestation is not None
        print(format_attestation_markdown(attestation))
    else:
        report = format_table_report(results, verbose=args.verbose)
        if attestation is not None:
            print(f"{report}\n\n{format_attestation_markdown(attestation)}")
        else:
            print(report)

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
