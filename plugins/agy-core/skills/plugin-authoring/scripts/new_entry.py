#!/usr/bin/env python3
"""
new_entry.py - skills4agy マルチプラグインのルールとスキルの生成・記帳スクリプト

plugin-authoring の手順のうち、判断を要しない機械的な工程を担う。
置き場所の判断、description と本文の執筆、既存内容との重複の解釈は
モデルの仕事であり対象外である。構造の検査は check_plugin.py が担う。

できること:
- scaffold: `rule <name> --plugin <p>` / `skill <name> --plugin <p>` で命名規約と重複を検査し、
  テンプレートの複写、README 収録一覧への `--summary` の行の挿入、
  plugins/<p>/plugin.json の version バンプまでを行う
- bump: git 管理下なら指定した base ref との差分から、非 git 環境なら
  指定した `--level` (既定 patch) で plugins/<p>/plugin.json の version を上げる

実行:
  `python plugins/agy-core/skills/plugin-authoring/scripts/new_entry.py rule <name> --plugin <plugin> --summary "..."`
  `python plugins/agy-core/skills/plugin-authoring/scripts/new_entry.py skill <name> --plugin <plugin> --summary "..."`
  `python plugins/agy-core/skills/plugin-authoring/scripts/new_entry.py bump --plugin <plugin> [--base origin/main] [--level {patch,minor}]`
標準ライブラリのみで動作する。命名や行数の規約は check_plugin.py と共有する。
"""

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from check_plugin import (  # noqa: E402
    NAME_PATTERN,
    PLUGIN_JSON_PATH,
    PLUGINS_DIR,
    README_PATH,
    README_SECTION_HEADINGS,
    discover_plugins,
    find_plugin_readme_table,
    find_plugin_section_range,
    has_structural_changes,
    run_git,
    semver_tuple as try_semver_tuple,
    version_at_ref as try_version_at_ref,
)

DEFAULT_REPO_ROOT = Path(__file__).resolve().parents[5]
TEMPLATES_DIR = Path(__file__).resolve().parents[1]
PLUGIN_NAMES = ("agy-core", "agy-pr-review", "agy-quality-gate", "agy-spec-writing", "agy-web-cloud")
BUMP_ORDER = ("patch", "minor")


class EntryError(Exception):
    """入力やリポジトリ状態の不整合を表す"""


def git(root: Path, *args: str) -> str:
    return run_git(root, *args)


def is_git_repo(root: Path) -> bool:
    """root が Git 作業ツリー内にあるかを返す"""
    try:
        return run_git(root, "rev-parse", "--is-inside-work-tree").strip() == "true"
    except (subprocess.CalledProcessError, FileNotFoundError):
        return False


def plugin_dir_path(root: Path, plugin: str) -> Path:
    return root / PLUGINS_DIR / plugin


def plugin_manifest_path(root: Path, plugin: str) -> Path:
    return plugin_dir_path(root, plugin) / PLUGIN_JSON_PATH


# --- plugin.json の version ---

def read_version(root: Path, plugin: str) -> str:
    path = plugin_manifest_path(root, plugin)
    rel = f"{PLUGINS_DIR.as_posix()}/{plugin}/{PLUGIN_JSON_PATH.as_posix()}"
    if not path.is_file():
        raise EntryError(f"{rel} がありません")
    try:
        return json.loads(path.read_text(encoding="utf-8"))["version"]
    except (json.JSONDecodeError, KeyError) as e:
        raise EntryError(f"{rel} の version を読めません({e})")


def write_version(root: Path, plugin: str, version: str) -> None:
    path = plugin_manifest_path(root, plugin)
    data = json.loads(path.read_text(encoding="utf-8"))
    data["version"] = version
    path.write_text(
        json.dumps(data, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def version_at_ref(root: Path, ref: str, plugin: str) -> Optional[str]:
    """git ref 上の plugins/<plugin>/plugin.json の version。無ければ旧ルートへフォールバック。"""
    version, _ = try_version_at_ref(root, ref, plugin_name=plugin)
    if version is not None:
        return version
    legacy_version, _ = try_version_at_ref(root, ref, plugin_name=None)
    return legacy_version


def semver_tuple(version: str) -> Tuple[int, int, int]:
    parsed = try_semver_tuple(version)
    if parsed is None:
        raise EntryError(f"version が SemVer ではありません({version})")
    return parsed


def bumped(version: str, level: str) -> str:
    x, y, z = semver_tuple(version)
    if level == "minor":
        return f"{x}.{y + 1}.0"
    return f"{x}.{y}.{z + 1}"


def required_level(root: Path, base_ref: str, plugin: str) -> Optional[str]:
    """base との差分から必要なバンプ種別を返す。差分を取得できなければ None"""
    structural, _ = has_structural_changes(root, base_ref, plugin_name=plugin)
    if structural is None:
        return None
    return "minor" if structural else "patch"


def plan_version(
    root: Path,
    plugin: str,
    base_ref: str,
    min_level: str = "patch",
    *,
    strict_base: bool = True,
) -> Tuple[Optional[str], Optional[str]]:
    """差分から必要なバンプを計画し、(新 version または据え置きの None, 警告文) を返す。

    非 Git ディレクトリ(ローカル直接編集)では現在の version を min_level で
    1 段上げる。Git 管理下で base_ref を解決できないとき、strict_base では
    EntryError、そうでなければ警告を返して version を変更しない。
    plugin.json の version が SemVer でなければ常に EntryError。
    """
    current = read_version(root, plugin)
    semver_tuple(current)

    if not is_git_repo(root):
        return (bumped(current, min_level), None)

    level = required_level(root, base_ref, plugin)
    if level is None:
        if strict_base:
            raise EntryError(
                f"{base_ref} との差分を取得できません"
                "(--base に基準となる ref を指定してください)"
            )
        level = min_level
    if BUMP_ORDER.index(min_level) > BUMP_ORDER.index(level):
        level = min_level

    base_v = version_at_ref(root, base_ref, plugin)
    if base_v is None:
        if strict_base:
            raise EntryError(
                f"{base_ref} の plugins/{plugin}/plugin.json を解決できません"
                "(--base に基準となる ref を指定してください)"
            )
        return (
            None,
            f"{base_ref} を解決できないため version は変更しません。"
            f"PR を出す前に `new_entry.py bump --plugin {plugin} --base <ref>` を実行してください",
        )
    target = bumped(base_v, level)
    if semver_tuple(current) >= semver_tuple(target):
        return (None, None)
    return (target, None)


def sync_version(
    root: Path, plugin: str, base_ref: str, min_level: str = "patch"
) -> Tuple[str, Optional[str]]:
    """version を差分が要求する水準に合わせ、(報告文, 警告文) を返す。"""
    target, warn = plan_version(root, plugin, base_ref, min_level, strict_base=True)
    current = read_version(root, plugin)
    rel = f"plugins/{plugin}/plugin.json"
    if target is None:
        return (f"{rel}: version {current} のまま(必要水準を満たす)", warn)
    write_version(root, plugin, target)
    return (f"{rel}: version {current} -> {target}", warn)


# --- README 収録一覧 ---

def find_readme_table(
    root: Path, plugin: str, kind: str
) -> Tuple[List[str], List[Tuple[int, str]], Optional[int], bool]:
    """README の `### <plugin>` -> `#### ルール|スキル` の表を解析する。"""
    path = root / README_PATH
    if not path.is_file():
        raise EntryError(f"{README_PATH} がありません")
    readme_text = path.read_text(encoding="utf-8")
    lines = readme_text.splitlines()
    if find_plugin_section_range(lines, plugin) is None:
        raise EntryError(f"{README_PATH}: 「### {plugin}」節が見つかりません")
    lines, entries, last_table_idx, found_heading = find_plugin_readme_table(
        readme_text, plugin, kind
    )
    if last_table_idx is None and not (kind == "rule" and not found_heading):
        heading = README_SECTION_HEADINGS[kind]
        raise EntryError(
            f"{README_PATH}: 「### {plugin}」配下の「{heading}」の収録一覧の表が見つかりません"
        )
    return lines, entries, last_table_idx, found_heading


def readme_has_name(root: Path, plugin: str, kind: str, name: str) -> bool:
    _, entries, _, _ = find_readme_table(root, plugin, kind)
    return any(n == name for _, n in entries)


def insert_readme_row(root: Path, plugin: str, kind: str, name: str, summary: str) -> str:
    """収録一覧の表に `| `name` | summary |` をアルファベット順で挿入する"""
    lines, entries, last_table_idx, found_heading = find_readme_table(root, plugin, kind)
    if any(n == name for _, n in entries):
        raise EntryError(f"{README_PATH}: `{name}` の行が収録一覧に既にあります")

    if last_table_idx is None and kind == "rule" and not found_heading:
        sec_range = find_plugin_section_range(lines, plugin)
        assert sec_range is not None
        s_start, s_end = sec_range
        insert_at = s_end
        for idx in range(s_start, s_end):
            if lines[idx].strip() == README_SECTION_HEADINGS["skill"]:
                insert_at = idx
                break
        new_block = [
            README_SECTION_HEADINGS["rule"],
            "",
            "| ルール | 読み込まれる状況 |",
            "| --- | --- |",
            f"| `{name}` | {summary} |",
            "",
        ]
        lines[insert_at:insert_at] = new_block
        (root / README_PATH).write_text("\n".join(lines) + "\n", encoding="utf-8")
        return f"{README_PATH}: 「### {plugin}」->「{README_SECTION_HEADINGS[kind]}」の表に `{name}` の行を追加"

    assert last_table_idx is not None
    pos = last_table_idx + 1
    for idx, existing in entries:
        if name < existing:
            pos = idx
            break
    lines.insert(pos, f"| `{name}` | {summary} |")
    (root / README_PATH).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return f"{README_PATH}: 「### {plugin}」->「{README_SECTION_HEADINGS[kind]}」の表に `{name}` の行を追加"


# --- scaffold ---

def validate_new_name(root: Path, plugin: str, name: str) -> None:
    if not NAME_PATTERN.match(name):
        raise EntryError(f"`{name}` は小文字英数字と `-` だけを使う名前にしてください")
    plugin_dirs = discover_plugins(root)
    target_plugin_dir = plugin_dir_path(root, plugin)
    if target_plugin_dir not in plugin_dirs:
        plugin_dirs.append(target_plugin_dir)
    for p_dir in plugin_dirs:
        if (p_dir / "rules" / f"{name}.md").exists() or (p_dir / "skills" / name).exists():
            raise EntryError(f"`{name}` は既に存在します ({p_dir.name})")


def validate_summary(summary: str) -> None:
    if not summary or not summary.strip():
        raise EntryError("--summary が空です")
    if "|" in summary or "\n" in summary:
        raise EntryError("--summary に使えない文字(`|` または改行)があります")


def scaffold(
    root: Path, plugin: str, kind: str, name: str, summary: str, base_ref: str
) -> List[str]:
    """テンプレート複写、README 行挿入、version バンプを行い、報告文を返す"""
    # 検査と version の計画を書き込みより先に済ませ、失敗時に中途半端な
    # 状態を残さない。base を解決できないときは version を据え置いて警告する。
    validate_new_name(root, plugin, name)
    validate_summary(summary)
    if readme_has_name(root, plugin, kind, name):
        raise EntryError(f"{README_PATH}: `{name}` の行が収録一覧に既にあります")

    template = TEMPLATES_DIR / f"{kind}-template.md"
    if not template.is_file():
        raise EntryError(f"テンプレート {TEMPLATES_DIR / (kind + '-template.md')} がありません")
    text = template.read_text(encoding="utf-8")
    target_version, warn = plan_version(root, plugin, base_ref, "patch", strict_base=False)

    plugin_dir = plugin_dir_path(root, plugin)
    readme_path = root / README_PATH
    readme_backup = readme_path.read_text(encoding="utf-8")
    created: List[Path] = []
    messages: List[str] = []
    try:
        if kind == "rule":
            rules_dir = plugin_dir / "rules"
            rules_dir.mkdir(parents=True, exist_ok=True)
            dest = rules_dir / f"{name}.md"
            dest.write_text(text, encoding="utf-8")
            created.append(dest)
            messages.append(f"作成: plugins/{plugin}/rules/{name}.md")
        else:
            skills_dir = plugin_dir / "skills"
            skills_dir.mkdir(parents=True, exist_ok=True)
            skill_dir = skills_dir / name
            skill_dir.mkdir()
            created.append(skill_dir)
            text = re.sub(r"(?m)^name:.*$", f"name: {name}", text, count=1)
            (skill_dir / "SKILL.md").write_text(text, encoding="utf-8")
            messages.append(f"作成: plugins/{plugin}/skills/{name}/SKILL.md")

        messages.append(insert_readme_row(root, plugin, kind, name, summary))
        if target_version is not None:
            old_version = read_version(root, plugin)
            write_version(root, plugin, target_version)
            messages.append(f"plugins/{plugin}/plugin.json: version {old_version} -> {target_version}")
        else:
            messages.append(f"plugins/{plugin}/plugin.json: version {read_version(root, plugin)} のまま")
    except Exception:
        # 途中失敗で残ると再実行が重複扱いになるため、作成分と README を戻す
        readme_path.write_text(readme_backup, encoding="utf-8")
        for path in reversed(created):
            if path.is_dir():
                shutil.rmtree(path, ignore_errors=True)
            else:
                path.unlink(missing_ok=True)
        raise
    if warn:
        messages.append(f"[WARN] {warn}")
    messages.append(
        "次に: 生成したファイルの description と本文を埋め、"
        "check_plugin.py で構造を確認してください"
    )
    return messages


def main(argv: Optional[Sequence[str]] = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(
        description="skills4agy マルチプラグインのルールとスキルの生成・記帳"
    )
    parser.add_argument(
        "--root",
        default=str(DEFAULT_REPO_ROOT),
        help="モノレポのルート(既定はスクリプトの位置から推定)",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    for kind in ("rule", "skill"):
        sp = sub.add_parser(kind, help=f"{kind} のファイルと記帳を生成")
        sp.add_argument("name", help="小文字英数字と `-` の名前")
        sp.add_argument(
            "--plugin",
            required=True,
            choices=PLUGIN_NAMES,
            help="追加先のプラグイン名",
        )
        sp.add_argument(
            "--summary",
            required=True,
            help="README 収録一覧に載せる一文",
        )
        sp.add_argument(
            "--base",
            default="origin/main",
            help="version バンプの基準となる git ref(既定: origin/main)",
        )
    bp = sub.add_parser("bump", help="差分から version を規約どおりの水準に補正")
    bp.add_argument(
        "--plugin",
        required=True,
        choices=PLUGIN_NAMES,
        help="対象のプラグイン名",
    )
    bp.add_argument(
        "--base",
        default="origin/main",
        help="比較基準となる git ref(既定: origin/main)",
    )
    bp.add_argument(
        "--level",
        choices=BUMP_ORDER,
        default="patch",
        help="最低バンプ水準(非 Git 環境では指定水準でバンプ、既定: patch)",
    )
    args = parser.parse_args(argv)

    root = Path(args.root)
    try:
        if args.command == "bump":
            msg, warn = sync_version(root, args.plugin, args.base, args.level)
            print(msg)
            if warn:
                print(f"[WARN] {warn}", file=sys.stderr)
        else:
            for message in scaffold(
                root, args.plugin, args.command, args.name, args.summary, args.base
            ):
                print(message)
    except EntryError as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
