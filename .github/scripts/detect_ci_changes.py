#!/usr/bin/env python3
"""
detect_ci_changes.py - GitHub Actions CI の変更範囲判定スクリプト

pull_request イベントの差分パスから以下 4 つの出力を算出し、GITHUB_OUTPUT へ書き出す。
- changed_plugins: 版数バンプ検査対象（カンマ区切り昇順）
- base_sha: 比較ベース SHA（非 PR は空）
- test_plugins: run_all_tests.py --plugin へ渡す対象（全件実行またはスキップ時は空）
- run_unit_tests: "true" または "false"

標準ライブラリのみで動作する。
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Callable, Dict, Mapping, Optional, Sequence, Set, Tuple

ALL_PLUGINS: Tuple[str, ...] = (
    "agy-core",
    "agy-pr-review",
    "agy-quality-gate",
    "agy-spec-writing",
    "agy-web-cloud",
)
AUDIT_PLUGINS: Tuple[str, ...] = ("agy-core", "agy-quality-gate")

# プラグイン変更時にあわせてテストを実行すべき逆依存プラグイン
REVERSE_TEST_DEPS: Dict[str, Tuple[str, ...]] = {
    "agy-core": ("agy-quality-gate",),
    "agy-pr-review": ("agy-quality-gate",),
    "agy-quality-gate": ("agy-pr-review",),
    "agy-spec-writing": ("agy-core", "agy-quality-gate"),
    "agy-web-cloud": (),
}

# これらのみの変更であれば unit-tests をスキップしてよいルート文書ホワイトリスト
DOC_ONLY_ROOT_FILES = frozenset(
    {
        "README.md",
        "AGENTS.md",
        "REVIEW.md",
        ".gitignore",
        "LICENSE",
        "LICENSE.md",
    }
)

# 変更時に全テスト実行（--plugin なし）へ倒すパス接頭辞
FULL_TEST_PREFIXES: Tuple[str, ...] = (
    "shared/",
    ".github/",
    "plugins/agy-core/skills/plugin-authoring/scripts/",
)

ZERO_SHA = "0" * 40
HEX_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
OUTPUT_KEYS: Tuple[str, ...] = (
    "changed_plugins",
    "base_sha",
    "test_plugins",
    "run_unit_tests",
)

VersionLoader = Callable[[str, str], Tuple[bool, Optional[str]]]


def configure_utf8_stdio() -> None:
    """標準出力・標準エラーを UTF-8 (errors='replace') に再設定する。"""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError):
                pass


def is_valid_sha(value: str) -> bool:
    """40 桁 16 進 SHA かどうかを判定する。"""
    return bool(HEX_SHA_RE.fullmatch(value))


def reject_non_json_constant(value: str) -> None:
    raise ValueError(f"Invalid JSON constant: {value}")


def load_plugin_version(
    rev: str, manifest_path: str, *, repo_root: Optional[Path] = None
) -> Tuple[bool, Optional[str]]:
    """指定 git リビジョン上の plugin.json から version 文字列を読み込む。"""
    if rev != "HEAD" and not is_valid_sha(rev):
        return False, None
    cmd = ["git"]
    if repo_root is not None:
        cmd.extend(["-C", str(repo_root)])
    cmd.extend(["-c", "core.quotePath=false", "show", f"{rev}:{manifest_path}"])
    res = subprocess.run(cmd, capture_output=True, check=False)
    if res.returncode != 0:
        return False, None
    try:
        data = json.loads(
            res.stdout.decode("utf-8"),
            parse_constant=reject_non_json_constant,
        )
    except (UnicodeDecodeError, ValueError):
        return False, None
    if not isinstance(data, dict):
        return False, None
    ver = data.get("version")
    if not isinstance(ver, str):
        return False, None
    return True, ver


def _has_test_files_under(base_dir: Path) -> bool:
    if not base_dir.is_dir():
        return False
    for path in base_dir.rglob("test_*.py"):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(base_dir).parts
        if any(part.startswith(".") or part == "__pycache__" for part in rel_parts):
            continue
        return True
    return False


def plugin_has_tests(repo_root: Path, plugin: str) -> bool:
    """run_all_tests.py と同じ探索規則でプラグイン配下に test_*.py が 1 本以上あるか判定する。"""
    plugin_dir = repo_root / "plugins" / plugin
    if not plugin_dir.is_dir():
        return False

    skills_dir = plugin_dir / "skills"
    if skills_dir.is_dir():
        for s_dir in skills_dir.iterdir():
            if not s_dir.is_dir() or s_dir.name.startswith(".") or s_dir.name == "__pycache__":
                continue
            if _has_test_files_under(s_dir / "scripts"):
                return True

    plugin_scripts_dir = plugin_dir / "scripts"
    if plugin_scripts_dir.is_dir():
        for path in plugin_scripts_dir.glob("test_*.py"):
            if path.is_file():
                return True

    return False


def list_existing_plugins(repo_root: Path) -> Set[str]:
    """plugins/<name>/plugin.json を持つ実在プラグイン集合を返す。"""
    plugins_dir = repo_root / "plugins"
    if not plugins_dir.is_dir():
        return set()
    return {
        d.name
        for d in plugins_dir.iterdir()
        if d.is_dir()
        and not d.name.startswith(".")
        and d.name != "__pycache__"
        and (d / "plugin.json").is_file()
    }


def classify_changes(
    *,
    event_name: str,
    base_sha: str,
    head_sha: str,
    raw_paths: Optional[Sequence[str]],
    repo_root: Path,
    diff_failed: bool = False,
    version_loader: Optional[VersionLoader] = None,
) -> Dict[str, str]:
    """変更ファイル一覧から CI 出力辞書を算出する純粋関数。"""
    base = base_sha.strip()
    head = head_sha.strip()

    # 1. 非 pull_request イベント（push, merge_group, workflow_dispatch 等）は常に全件フルテスト
    if event_name != "pull_request":
        return {
            "changed_plugins": "",
            "base_sha": "",
            "test_plugins": "",
            "run_unit_tests": "true",
        }

    # 2. pull_request で SHA 不正または差分取得不能な場合は安全側フォールバック
    base_valid = is_valid_sha(base)
    head_valid = is_valid_sha(head)
    if (
        not base_valid
        or not head_valid
        or base == ZERO_SHA
        or diff_failed
        or not raw_paths
    ):
        return {
            "changed_plugins": ",".join(sorted(ALL_PLUGINS)),
            "base_sha": base if base_valid else "",
            "test_plugins": "",
            "run_unit_tests": "true",
        }

    loader: VersionLoader = (
        version_loader
        if version_loader is not None
        else (lambda rev, manifest: load_plugin_version(rev, manifest, repo_root=repo_root))
    )

    changed: Set[str] = set()
    plugin_json_paths: Dict[str, str] = {}
    test_candidates: Set[str] = set()
    force_full_tests = False

    for raw in raw_paths:
        path = raw.replace("\\", "/")
        parts = path.split("/")

        # changed_plugins 判定（版数バンプ検査対象）
        if path.startswith("shared/decision1_runtime/"):
            changed.update(ALL_PLUGINS)
        elif path.startswith("shared/audit_runtime/"):
            changed.update(AUDIT_PLUGINS)
        elif len(parts) >= 3 and parts[0] == "plugins":
            plugin = parts[1]
            sub = parts[2]
            if sub in ("rules", "skills", "scripts"):
                changed.add(plugin)
            elif len(parts) == 3 and sub in ("hooks.json", "README.md", "AGENTS.md"):
                changed.add(plugin)
            elif len(parts) == 3 and sub == "plugin.json":
                plugin_json_paths[plugin] = path

        # test_plugins / force_full_tests 判定（ユニットテスト実行対象）
        if path.startswith(FULL_TEST_PREFIXES):
            force_full_tests = True
        elif path == ".sloplintignore":
            test_candidates.add("agy-core")
        elif len(parts) >= 3 and parts[0] == "plugins":
            plugin = parts[1]
            test_candidates.add(plugin)
            test_candidates.update(REVERSE_TEST_DEPS.get(plugin, ()))
        elif path in DOC_ONLY_ROOT_FILES:
            pass
        else:
            force_full_tests = True

    for plugin, manifest_path in plugin_json_paths.items():
        if plugin in changed:
            continue
        base_ok, base_ver = loader(base, manifest_path)
        merged_ok, merged_ver = loader("HEAD", manifest_path)
        if not base_ok or not merged_ok or base_ver != merged_ver:
            changed.add(plugin)

    all_existing_plugins = list_existing_plugins(repo_root)
    existing_changed = [p for p in sorted(changed) if p in all_existing_plugins]

    if force_full_tests:
        run_unit_tests = "true"
        test_plugins = ""
    elif not test_candidates:
        run_unit_tests = "false"
        test_plugins = ""
    elif any(p not in all_existing_plugins for p in test_candidates):
        # プラグイン削除 PR 等で未実在プラグインが含まれる場合は安全側で全件実行へ倒す
        run_unit_tests = "true"
        test_plugins = ""
    else:
        runnable = {p for p in test_candidates if plugin_has_tests(repo_root, p)}
        if not runnable:
            run_unit_tests = "false"
            test_plugins = ""
        elif runnable == all_existing_plugins:
            run_unit_tests = "true"
            test_plugins = ""
        else:
            run_unit_tests = "true"
            test_plugins = ",".join(sorted(runnable))

    return {
        "changed_plugins": ",".join(existing_changed),
        "base_sha": base,
        "test_plugins": test_plugins,
        "run_unit_tests": run_unit_tests,
    }


def write_github_outputs(output_path: Path, outputs: Mapping[str, str]) -> None:
    """GITHUB_OUTPUT へ 4 つの出力を追記する。"""
    for key, value in outputs.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise ValueError(f"Output key/value must be str: {key!r}")
        if "\r" in key or "\n" in key or "\r" in value or "\n" in value:
            raise ValueError(
                f"Newline characters are not allowed in GITHUB_OUTPUT: {key!r}"
            )
    lines = [f"{key}={outputs[key]}\n" for key in OUTPUT_KEYS]
    with output_path.open("a", encoding="utf-8", newline="\n") as f:
        f.writelines(lines)


def main(
    env: Optional[Mapping[str, str]] = None,
    *,
    repo_root: Optional[Path] = None,
) -> int:
    configure_utf8_stdio()
    active_env = os.environ if env is None else env
    root = (Path.cwd() if repo_root is None else repo_root).resolve()

    event_name = active_env.get("EVENT_NAME", "")
    base_sha = active_env.get("BASE_SHA", "").strip()
    head_sha = active_env.get("HEAD_SHA", "").strip()
    output_path_str = active_env.get("GITHUB_OUTPUT", "").strip()

    raw_paths: Optional[list[str]] = None
    diff_failed = False

    base_valid = is_valid_sha(base_sha)
    head_valid = is_valid_sha(head_sha)
    if event_name == "pull_request" and base_valid and head_valid and base_sha != ZERO_SHA:
        proc = subprocess.run(
            [
                "git",
                "-C",
                str(root),
                "-c",
                "core.quotePath=false",
                "diff",
                "--no-renames",
                "-z",
                "--name-only",
                f"{base_sha}...{head_sha}",
            ],
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0:
            print(f"git diff failed (rc={proc.returncode}); defaulting to full validation")
            diff_failed = True
        else:
            raw_paths = [
                p.decode("utf-8", errors="replace")
                for p in proc.stdout.split(b"\x00")
                if p
            ]
            if not raw_paths:
                print("changed file list is empty; defaulting to full validation")
    elif event_name == "pull_request" and (
        (base_sha and not base_valid) or (head_sha and not head_valid)
    ):
        print("invalid SHA format; defaulting to full validation")

    outputs = classify_changes(
        event_name=event_name,
        base_sha=base_sha,
        head_sha=head_sha,
        raw_paths=raw_paths,
        repo_root=root,
        diff_failed=diff_failed,
    )

    if raw_paths is not None:
        print("Changed files:", raw_paths)
    print("Outputs:", outputs)

    if output_path_str:
        write_github_outputs(Path(output_path_str), outputs)
    return 0


if __name__ == "__main__":
    sys.exit(main())
