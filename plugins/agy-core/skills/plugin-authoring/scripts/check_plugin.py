#!/usr/bin/env python3
"""
check_plugin.py - skills4agy マルチプラグインの構造検査スクリプト

plugins/agy-core/skills/plugin-authoring/guidelines.md のチェックリストのうち、
機械化できる項目を検査する。description が読むべき状況を特定しているか等の判断が
要る項目は対象外であり、引き続き目視で確認する。

検査項目:
- plugins/<plugin>/rules/*.md (AGENTS.md / GEMINI.md を除く): 命名、
  frontmatter(trigger, description)、# 見出し、## 手順、## 対象外、30 行以内
- plugins/<plugin>/skills/<name>/SKILL.md: 命名、frontmatter の name と
  ディレクトリ名の一致、単一行 description、# 見出し、200 行以内、
  全プラグイン合算スキル description 合計 5,000 文字以内
- plugins/<plugin>/skills/<name>/**/*.md (plugin-authoring を除く):
  コードブロック内の相対パス禁止
- plugins/agy-core/rules/AGENTS.md (存在時): ## 節の本文が 5 行以内
- README.md: ## 収録内容 配下の ### <plugin> ごとに #### ルール と #### スキル
  が実ファイルと双方向で一致している
- docs/*.md (docs/ 実在時): チェックリストを持つ計画書に `状態:` 行がある、
  「進行中」なのに全項目チェック済みの矛盾がない
- plugins/<plugin>/plugin.json: name(ディレクトリ名と一致), version, description を
  必須とし、公式仕様の 10 キーのみ許容して型、URL、logo 相対パスを検査する
- plugins/<plugin>/hooks.json (存在する場合): 公式スキーマのイベント名・未知キー・
  ハンドラ型、および command 内のプラグイン内相対スクリプト実在を検査する
- --version-base <ref>: 指定した git ref と version を比較し、単調増加および
  構造変更時のマイナー以上バンプを検査する(初回分割フォールバック対応)

実行: `python plugins/agy-core/skills/plugin-authoring/scripts/check_plugin.py`
違反があれば非ゼロで終了する。標準ライブラリのみで動作する。
"""

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath
from typing import Dict, List, Optional, Sequence, Set, Tuple

REPO_ROOT = Path(__file__).resolve().parents[5]
PLUGINS_DIR = Path("plugins")
NAME_PATTERN = re.compile(r"^[a-z0-9-]+$")
SEMVER_PATTERN = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
RULE_LINE_LIMIT = 30
SKILL_LINE_LIMIT = 200
SKILL_DESCRIPTION_TOTAL_LIMIT = 5000
SKILL_CODEBLOCK_RELPATH_PATTERN = re.compile(
    r"(?:^|[\s\"'(=])(?:\./)?((?:plugins/[a-z0-9-]+/)?skills/[a-z0-9-]+/(?:scripts|presets)/[^\s\"'`)]*)"
)
AGENTS_SECTION_LINE_LIMIT = 5
# version の意味づけ対象となるプラグイン中身のパス。これらの移動・改名・削除は
# guidelines.md の規約上マイナーバンプを要求する
VERSIONED_CONTENT_PATHS = ("rules", "skills", "scripts", "AGENTS.md", "README.md", "hooks.json")
PLUGIN_JSON_PATH = Path("plugin.json")
PLUGIN_JSON_LABEL = PLUGIN_JSON_PATH.as_posix()
HOOKS_JSON_PATH = Path("hooks.json")
HOOKS_JSON_LABEL = HOOKS_JSON_PATH.as_posix()
HOOKS_GROUPED_EVENTS = frozenset({"PreToolUse", "PostToolUse"})
HOOKS_FLAT_EVENTS = frozenset({"SessionStart", "PreInvocation", "PostInvocation", "Stop"})
HOOKS_SPEC_ALLOWED_KEYS = frozenset({"enabled"}) | HOOKS_GROUPED_EVENTS | HOOKS_FLAT_EVENTS
HOOKS_GROUP_ALLOWED_KEYS = frozenset({"matcher", "hooks"})
HOOKS_HANDLER_ALLOWED_KEYS = frozenset({"type", "command", "timeout"})
HOOKS_ALLOWED_HANDLER_TYPES = frozenset({"command"})
HOOK_SCRIPT_RUNNERS = frozenset(
    {"python", "python3", "py", "node", "bash", "sh", "zsh", "pwsh", "powershell"}
)
HOOK_RUNNER_INLINE_FLAGS = frozenset(
    {"-c", "-m", "-e", "--eval", "-p", "--print", "-command", "-encodedcommand", "-enc"}
)
HOOK_RUNNER_VALUE_FLAGS = frozenset(
    {"-executionpolicy", "-ep", "-w", "-x", "-r", "--require", "--loader", "--import"}
)
HOOK_SCRIPT_EXTENSIONS = (".py", ".sh", ".js", ".mjs", ".cjs", ".ts", ".ps1", ".cmd", ".bat")
HOOK_SHELL_SEPARATORS = frozenset({";", "&&", "||", "|", "&"})
AGENTS_MD_PATH = Path("rules") / "AGENTS.md"
IGNORED_RULE_STEMS = frozenset({"AGENTS", "GEMINI"})
README_PATH = Path("README.md")
README_HEADINGS = {"rule": "### ルール", "skill": "### スキル"}
README_SECTION_HEADINGS = {"rule": "#### ルール", "skill": "#### スキル"}
PLUGIN_JSON_ALLOWED_KEYS = frozenset(
    {
        "name",
        "description",
        "logo",
        "suggestedPrompts",
        "displayName",
        "version",
        "author",
        "homepage",
        "repository",
        "disabled",
    }
)
PLUGIN_JSON_REQUIRED_STRING_FIELDS = ("name", "version", "description")
PLUGIN_JSON_AUTHOR_ALLOWED_KEYS = frozenset({"name", "url"})
PLUGIN_JSON_REPOSITORY_ALLOWED_KEYS = frozenset({"type", "url"})
PLUGIN_JSON_LOGO_EXTENSIONS = (".png", ".svg", ".jpg", ".jpeg", ".webp")
HTTPS_URL_PATTERN = re.compile(r"^https://[^/\s]+(?:/\S*)?$")


def discover_plugins(repo_root: Path) -> List[Path]:
    """repo_root / 'plugins' 直下の plugin.json を持つサブディレクトリを名前昇順で返す。"""
    plugins_dir = repo_root / PLUGINS_DIR
    if not plugins_dir.is_dir():
        return []
    return sorted(
        (
            p
            for p in plugins_dir.iterdir()
            if p.is_dir() and (p / PLUGIN_JSON_PATH).is_file()
        ),
        key=lambda p: p.name,
    )


def _is_monorepo_root(root: Path) -> bool:
    """root が plugins/ 配下にマルチプラグイン構成を持つかを返す。"""
    return (root / PLUGINS_DIR).is_dir() and not (root / PLUGIN_JSON_PATH).is_file()


def run_git(root: Path, *args: str) -> str:
    """指定ディレクトリで git サブコマンドを実行し、標準出力を UTF-8 で返す。"""
    return subprocess.run(
        ["git", *args],
        cwd=root,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    ).stdout


def semver_tuple(version: str) -> Optional[Tuple[int, int, int]]:
    """X.Y.Z 形式の SemVer を整数タプルに変換する。不一致時は None を返す。"""
    if not isinstance(version, str):
        return None
    m = SEMVER_PATTERN.fullmatch(version)
    if not m:
        return None
    return tuple(int(g) for g in m.groups())


def ref_exists(root: Path, ref: str) -> bool:
    """指定した git ref が存在するかを確認する。"""
    try:
        run_git(root, "rev-parse", "--verify", f"{ref}^{{commit}}")
        return True
    except subprocess.CalledProcessError:
        return False


def version_at_ref(
    root: Path, ref: str, *, plugin_name: Optional[str] = None
) -> Tuple[Optional[str], Optional[str]]:
    """git ref 上の plugin.json の version と失敗時のエラーメッセージを返す。"""
    rel_manifest = (
        f"{PLUGINS_DIR.as_posix()}/{plugin_name}/{PLUGIN_JSON_PATH.as_posix()}"
        if plugin_name
        else PLUGIN_JSON_PATH.as_posix()
    )
    try:
        # Windows では str(Path) がバックスラッシュを返し git が
        # 「ref:path」のパス部を解決できないため posix に固定する
        text = run_git(root, "show", f"{ref}:{rel_manifest}")
    except subprocess.CalledProcessError as e:
        return None, f"{ref} の {rel_manifest} を取得できません({e.stderr.strip()})"
    try:
        version = json.loads(text)["version"]
    except (json.JSONDecodeError, KeyError, TypeError) as e:
        return None, f"{rel_manifest} の version を比較できません({e})"
    return version, None


def has_structural_changes(
    root: Path, base_ref: str, *, plugin_name: Optional[str] = None
) -> Tuple[Optional[bool], Optional[str]]:
    """base_ref との差分に削除・改名(D/R)が含まれるかと失敗時のエラー詳細を返す。

    base...HEAD はコミット済みの差分、HEAD は未コミット分(ローカル実行の網羅用)を見る。
    """
    if plugin_name:
        target_paths = tuple(
            f"{PLUGINS_DIR.as_posix()}/{plugin_name}/{p}" for p in VERSIONED_CONTENT_PATHS
        )
    else:
        target_paths = VERSIONED_CONTENT_PATHS

    diff_out = ""
    for diff_args in (
        ("diff", "--name-status", f"{base_ref}...HEAD", "--", *target_paths),
        ("diff", "--name-status", "HEAD", "--", *target_paths),
    ):
        try:
            diff_out += run_git(root, *diff_args)
        except subprocess.CalledProcessError as e:
            return None, e.stderr.strip()
    has_structural = any(
        line.split("\t", 1)[0].startswith(("D", "R"))
        for line in diff_out.splitlines()
        if line.strip()
    )
    return has_structural, None


def parse_frontmatter(text: str) -> Optional[dict]:
    """先頭の --- ブロックを簡易パースする。無ければ None"""
    lines = text.split("\n")
    if not lines or lines[0].strip() != "---":
        return None
    fm = {}
    for line in lines[1:]:
        if line.strip() == "---":
            return fm
        m = re.match(r"^([A-Za-z_]+):\s*(.*)$", line)
        if m:
            fm[m.group(1)] = m.group(2).strip()
    return None


def _find_multiline_frontmatter_keys(text: str) -> Set[str]:
    """先頭 frontmatter 内で複数行に継続しているキー名集合を返す。"""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return set()
    multiline_keys: Set[str] = set()
    current_key: Optional[str] = None
    for line in lines[1:]:
        if line.strip() == "---":
            return multiline_keys
        m = re.match(r"^([A-Za-z_]+):\s*(.*)$", line)
        if m:
            current_key = m.group(1)
        elif line.strip() and not line.lstrip().startswith("#") and current_key is not None:
            multiline_keys.add(current_key)
    return set()


def _partition_markdown_lines(lines: List[str]) -> Tuple[List[str], List[Tuple[int, str]]]:
    """frontmatter 以降の本文行リストと、コードブロック内 (1 始まり行番号, 行) リストを返す。"""
    start = 0
    if lines and lines[0].strip() == "---":
        for idx, line in enumerate(lines[1:], start=1):
            if line.strip() == "---":
                start = idx + 1
                break
    body: List[str] = []
    codeblock: List[Tuple[int, str]] = []
    fence_char: Optional[str] = None
    fence_len = 0
    for lineno, line in enumerate(lines[start:], start=start + 1):
        stripped = line.lstrip()
        m = re.match(r"^(`{3,}|~{3,})", stripped)
        if m:
            tok = m.group(1)
            if fence_char is None:
                fence_char = tok[0]
                fence_len = len(tok)
                continue
            if tok[0] == fence_char and len(tok) >= fence_len and stripped[len(tok) :].strip() == "":
                fence_char = None
                fence_len = 0
                continue
        if fence_char is None:
            body.append(line)
        else:
            codeblock.append((lineno, line))
    return body, codeblock


def _iter_markdown_body_lines(lines: List[str]) -> List[str]:
    """frontmatter とフェンス付きコードブロックを除いた本文行を返す。"""
    body, _ = _partition_markdown_lines(lines)
    return body


def _iter_fenced_codeblock_lines(lines: List[str]) -> List[Tuple[int, str]]:
    """frontmatter 以降のフェンス付きコードブロック内の (1 始まり行番号, 行文字列) を返す。"""
    _, codeblock = _partition_markdown_lines(lines)
    return codeblock


def _check_plugin_rules(plugin_root: Path, display_root: Path) -> List[str]:
    errors = []
    rules_dir = plugin_root / "rules"
    if not rules_dir.is_dir():
        return errors
    for path in sorted(rules_dir.glob("*.md")):
        if path.stem in IGNORED_RULE_STEMS:
            continue
        rel = path.relative_to(display_root).as_posix()
        if not NAME_PATTERN.match(path.stem):
            errors.append(f"{rel}: ファイル名が小文字英数字とハイフンのみではありません")
        # 末尾改行が空行として数えられて実際の行数を超過させないよう splitlines で数える
        text = path.read_text(encoding="utf-8")
        lines = text.splitlines()
        fm = parse_frontmatter(text)
        if fm is None:
            errors.append(f"{rel}: frontmatter がありません")
        else:
            if not fm.get("trigger"):
                errors.append(f"{rel}: frontmatter に trigger がありません")
            if not fm.get("description"):
                errors.append(f"{rel}: frontmatter に description がありません")
        if len(lines) > RULE_LINE_LIMIT:
            errors.append(f"{rel}: {len(lines)} 行は上限 {RULE_LINE_LIMIT} 行を超えています")
        body_lines = _iter_markdown_body_lines(lines)
        if not any(l.startswith("# ") for l in body_lines):
            errors.append(f"{rel}: 命令形の見出し(# ...)がありません")
        if not any(re.match(r"^##[ \t]+手順(?:\s|$)", l) for l in body_lines):
            errors.append(f"{rel}: 「## 手順」節がありません")
        if not any(re.match(r"^##[ \t]+対象外(?:\s|$)", l) for l in body_lines):
            errors.append(f"{rel}: 「## 対象外」節がありません")
    return errors


def check_rules(root: Path = REPO_ROOT, *, display_root: Optional[Path] = None) -> List[str]:
    if _is_monorepo_root(root) and not (root / "rules").is_dir():
        errors: List[str] = []
        droot = display_root or root
        for plugin_dir in discover_plugins(root):
            errors.extend(_check_plugin_rules(plugin_dir, droot))
        return errors
    return _check_plugin_rules(root, display_root or root)


def _check_plugin_skills(
    plugin_root: Path, display_root: Path
) -> Tuple[List[str], int, int]:
    errors: List[str] = []
    skills_dir = plugin_root / "skills"
    if not skills_dir.is_dir():
        return errors, 0, 0
    total_desc_chars = 0
    skill_count = 0
    for skill_dir in sorted(p for p in skills_dir.iterdir() if p.is_dir()):
        skill_count += 1
        skill_md = skill_dir / "SKILL.md"
        rel = skill_dir.relative_to(display_root).as_posix()
        if not NAME_PATTERN.match(skill_dir.name):
            errors.append(f"{rel}: ディレクトリ名が小文字英数字とハイフンのみではありません")
        if not skill_md.is_file():
            errors.append(f"{rel}: SKILL.md がありません")
            continue
        text = skill_md.read_text(encoding="utf-8")
        lines = text.splitlines()
        fm = parse_frontmatter(text)
        multiline_keys = _find_multiline_frontmatter_keys(text)
        if fm is None:
            errors.append(f"{rel}/SKILL.md: frontmatter がありません")
        else:
            if fm.get("name") != skill_dir.name:
                errors.append(
                    f"{rel}/SKILL.md: frontmatter の name({fm.get('name')})が"
                    f"ディレクトリ名({skill_dir.name})と一致しません"
                )
            desc = fm.get("description")
            if desc and desc.startswith((">", "|")):
                errors.append(
                    f"{rel}/SKILL.md: description に複数行ブロックスカラー({desc[0]})は"
                    "使用できません(単一行 YAML で記述してください)"
                )
            elif "description" in multiline_keys:
                errors.append(
                    f"{rel}/SKILL.md: description が複数行に折り返されています"
                    "(単一行 YAML で記述してください)"
                )
            elif not desc:
                errors.append(f"{rel}/SKILL.md: frontmatter に description がありません")
            else:
                total_desc_chars += len(desc)
        if len(lines) > SKILL_LINE_LIMIT:
            errors.append(
                f"{rel}/SKILL.md: {len(lines)} 行は上限 {SKILL_LINE_LIMIT} 行を超えています"
            )
        body_lines = _iter_markdown_body_lines(lines)
        if not any(l.startswith("# ") for l in body_lines):
            errors.append(f"{rel}/SKILL.md: 名詞句の見出し(# ...)がありません")
        if skill_dir.name != "plugin-authoring":
            for md_path in sorted(skill_dir.rglob("*.md")):
                md_lines = md_path.read_text(encoding="utf-8").splitlines()
                md_rel = md_path.relative_to(display_root).as_posix()
                for lineno, cb_line in _iter_fenced_codeblock_lines(md_lines):
                    m = SKILL_CODEBLOCK_RELPATH_PATTERN.search(cb_line)
                    if m:
                        errors.append(
                            f"{md_rel}:{lineno}: コードブロック内でプラグイン相対パス "
                            f"'{m.group(1)}' は使用できません"
                            '("$HOME/.gemini/config/skills4agy/plugins/<plugin>/..." 形式を使用してください)'
                        )
    return errors, total_desc_chars, skill_count


def check_skills(
    root: Path = REPO_ROOT, *, display_root: Optional[Path] = None
) -> List[str]:
    if _is_monorepo_root(root) and not (root / "skills").is_dir():
        errors: List[str] = []
        total_desc_chars = 0
        droot = display_root or root
        for plugin_dir in discover_plugins(root):
            p_errors, p_chars, _ = _check_plugin_skills(plugin_dir, droot)
            errors.extend(p_errors)
            total_desc_chars += p_chars
        if total_desc_chars > SKILL_DESCRIPTION_TOTAL_LIMIT:
            errors.append(
                f"plugins/*/skills/*/SKILL.md: 全スキル description の合計文字数 {total_desc_chars} は"
                f"上限 {SKILL_DESCRIPTION_TOTAL_LIMIT} 文字を超えています"
            )
        return errors

    errors, total_desc_chars, _ = _check_plugin_skills(root, display_root or root)
    if total_desc_chars > SKILL_DESCRIPTION_TOTAL_LIMIT:
        errors.append(
            f"skills/*/SKILL.md: 全スキル description の合計文字数 {total_desc_chars} は"
            f"上限 {SKILL_DESCRIPTION_TOTAL_LIMIT} 文字を超えています"
        )
    return errors


def check_agents(root: Path = REPO_ROOT, *, display_root: Optional[Path] = None) -> List[str]:
    errors = []
    droot = display_root or root
    if _is_monorepo_root(root) and not (root / AGENTS_MD_PATH).is_file():
        path = root / PLUGINS_DIR / "agy-core" / AGENTS_MD_PATH
        if not path.is_file():
            return []
    else:
        path = root / AGENTS_MD_PATH
        if not path.is_file():
            legacy_path = root / "AGENTS.md"
            if legacy_path.is_file():
                path = legacy_path
            else:
                return []
    label = path.relative_to(droot).as_posix()
    lines = path.read_text(encoding="utf-8").splitlines()
    section = None
    body_lines = 0
    for line in lines + ["## END"]:
        if line.startswith("## "):
            if section is not None and body_lines > AGENTS_SECTION_LINE_LIMIT:
                errors.append(
                    f"{label}: 節「{section}」の本文 {body_lines} 行は"
                    f"上限 {AGENTS_SECTION_LINE_LIMIT} 行を超えています"
                )
            section = line[3:].strip()
            body_lines = 0
        elif section is not None and line.strip():
            body_lines += 1
    return errors


def find_readme_table(
    readme: str, heading: str
) -> Tuple[List[str], List[Tuple[int, str]], Optional[int]]:
    """README の指定節(### 見出し)にある収録一覧の表を解析する。

    (全行リスト, [(行番号, バッククォート囲み名), ...], 表の最終行番号または None)
    を返す。収録一覧の表だけを対象にすることで、構成例や本文中の言及が
    一覧掲載済みと誤認されるのを防ぐ。
    """
    lines = readme.splitlines()
    in_section = False
    entries: List[Tuple[int, str]] = []
    last_table_idx: Optional[int] = None
    for i, line in enumerate(lines):
        # 見出しは階層を問わず節を切り替える。#### などの下位節にある表を
        # 収録一覧と取り違えないようにする
        if re.match(r"^#+\s", line):
            if in_section and last_table_idx is not None:
                break
            in_section = line.strip().startswith(heading)
            continue
        if in_section and line.strip().startswith("|"):
            last_table_idx = i
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if cells:
                m = re.fullmatch(r"`([^`]+)`", cells[0])
                if m:
                    entries.append((i, m.group(1)))
    return lines, entries, last_table_idx


def _find_catalog_range(lines: List[str]) -> Optional[Tuple[int, int]]:
    """README の `## 収録内容` 節の範囲 (開始行, 終了排他行) を返す。"""
    start: Optional[int] = None
    for i, line in enumerate(lines):
        if re.match(r"^##[ \t]+", line):
            if start is not None:
                return start, i
            if line.strip() == "## 収録内容":
                start = i + 1
    if start is not None:
        return start, len(lines)
    return None


def find_plugin_section_range(lines: List[str], plugin_name: str) -> Optional[Tuple[int, int]]:
    """`## 収録内容` 配下にある `### <plugin_name>` 節の範囲 (開始行, 終了排他行) を返す。"""
    catalog_range = _find_catalog_range(lines)
    if catalog_range is None:
        return None
    c_start, c_end = catalog_range
    p_start: Optional[int] = None
    for i in range(c_start, c_end):
        line = lines[i]
        if re.match(r"^###[ \t]+", line):
            if p_start is not None:
                return p_start, i
            if line.strip() == f"### {plugin_name}":
                p_start = i + 1
    if p_start is not None:
        return p_start, c_end
    return None


def list_readme_plugin_sections(readme: str) -> List[str]:
    """README の `## 収録内容` 配下にある `### <plugin>` 見出し名一覧を返す。"""
    lines = readme.splitlines()
    catalog_range = _find_catalog_range(lines)
    if catalog_range is None:
        return []
    c_start, c_end = catalog_range
    names: List[str] = []
    for i in range(c_start, c_end):
        m = re.match(r"^###[ \t]+(.+?)\s*$", lines[i])
        if m:
            names.append(m.group(1))
    return names


def find_plugin_readme_table(
    readme: str, plugin_name: str, kind: str
) -> Tuple[List[str], List[Tuple[int, str]], Optional[int], bool]:
    """`## 収録内容` -> `### <plugin_name>` -> `#### ルール|スキル` の表を解析する。

    (全行リスト, [(行番号, バッククォート囲み名), ...], 表の最終行番号または None, 見出し存在フラグ)
    を返す。
    """
    lines = readme.splitlines()
    sec_range = find_plugin_section_range(lines, plugin_name)
    if sec_range is None:
        return lines, [], None, False
    heading = README_SECTION_HEADINGS[kind]
    s_start, s_end = sec_range
    in_section = False
    found_heading = False
    entries: List[Tuple[int, str]] = []
    last_table_idx: Optional[int] = None
    for i in range(s_start, s_end):
        line = lines[i]
        if re.match(r"^#+\s", line):
            if in_section:
                break
            if line.strip() == heading:
                in_section = True
                found_heading = True
            continue
        if in_section and line.strip().startswith("|"):
            last_table_idx = i
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if cells:
                m = re.fullmatch(r"`([^`]+)`", cells[0])
                if m:
                    entries.append((i, m.group(1)))
    return lines, entries, last_table_idx, found_heading


def readme_table_names(readme: str, heading: str) -> set:
    """README の指定節にある表の第1列のバッククォート囲み名の集合を返す。"""
    _, entries, _ = find_readme_table(readme, heading)
    return {name for _, name in entries}


def check_readme(
    root: Path = REPO_ROOT, *, plugins: Optional[Sequence[Path]] = None
) -> List[str]:
    """README.md の収録一覧と実ファイルの双方向同期を検査する。"""
    errors: List[str] = []
    path = root / README_PATH
    if not path.is_file():
        return ["README.md がありません"]
    readme = path.read_text(encoding="utf-8")

    if _is_monorepo_root(root) or plugins is not None:
        target_plugins = list(plugins) if plugins is not None else discover_plugins(root)
        lines = readme.splitlines()
        if _find_catalog_range(lines) is None:
            return ["README.md: `## 収録内容` 節がありません"]
        if plugins is None:
            actual_names = {p.name for p in target_plugins}
            for listed_plugin in list_readme_plugin_sections(readme):
                if listed_plugin not in actual_names:
                    errors.append(
                        f"README.md: 収録一覧のプラグイン `### {listed_plugin}` に対応する "
                        "plugins/<plugin>/plugin.json がありません"
                    )
        for plugin_dir in target_plugins:
            pname = plugin_dir.name
            if find_plugin_section_range(lines, pname) is None:
                errors.append(f"README.md: `## 収録内容` に `### {pname}` 節がありません")
                continue

            rules_dir = plugin_dir / "rules"
            actual_rules = (
                {
                    f.stem
                    for f in rules_dir.glob("*.md")
                    if f.stem not in IGNORED_RULE_STEMS
                }
                if rules_dir.is_dir()
                else set()
            )
            _, rule_entries, _, found_rule_heading = find_plugin_readme_table(
                readme, pname, "rule"
            )
            listed_rules = {name for _, name in rule_entries}
            if actual_rules or found_rule_heading:
                for name in sorted(actual_rules - listed_rules):
                    errors.append(
                        f"README.md ({pname}): ルール `{name}` が収録一覧の表にありません"
                    )
                for name in sorted(listed_rules - actual_rules):
                    errors.append(
                        f"README.md ({pname}): 収録一覧のルール `{name}` に対応するファイルが "
                        f"plugins/{pname}/rules/ にありません"
                    )

            skills_dir = plugin_dir / "skills"
            actual_skills = (
                {d.name for d in skills_dir.iterdir() if d.is_dir()}
                if skills_dir.is_dir()
                else set()
            )
            _, skill_entries, _, _ = find_plugin_readme_table(readme, pname, "skill")
            listed_skills = {name for _, name in skill_entries}
            for name in sorted(actual_skills - listed_skills):
                errors.append(
                    f"README.md ({pname}): スキル `{name}` が収録一覧の表にありません"
                )
            for name in sorted(listed_skills - actual_skills):
                errors.append(
                    f"README.md ({pname}): 収録一覧のスキル `{name}` に対応するディレクトリが "
                    f"plugins/{pname}/skills/ にありません"
                )
        return errors

    rules_dir = root / "rules"
    actual_rules = (
        {
            f.stem
            for f in rules_dir.glob("*.md")
            if f.stem not in IGNORED_RULE_STEMS
        }
        if rules_dir.is_dir()
        else set()
    )
    listed_rules = readme_table_names(readme, README_HEADINGS["rule"])
    for name in sorted(actual_rules - listed_rules):
        errors.append(f"README.md: ルール `{name}` が収録一覧の表にありません")
    for name in sorted(listed_rules - actual_rules):
        errors.append(
            f"README.md: 収録一覧のルール `{name}` に対応するファイルが rules/ にありません"
        )

    skills_dir = root / "skills"
    actual_skills = (
        {d.name for d in skills_dir.iterdir() if d.is_dir()}
        if skills_dir.is_dir()
        else set()
    )
    listed_skills = readme_table_names(readme, README_HEADINGS["skill"])
    for name in sorted(actual_skills - listed_skills):
        errors.append(f"README.md: スキル `{name}` が収録一覧の表にありません")
    for name in sorted(listed_skills - actual_skills):
        errors.append(
            f"README.md: 収録一覧のスキル `{name}` に対応するディレクトリが skills/ にありません"
        )
    return errors


DOC_STATUS_PATTERN = re.compile(r"^状態[:：]\s*(進行中|完了|中断)")
DOC_CHECKED_PATTERN = re.compile(r"^\s*[-*]\s+\[[xX]\]")
DOC_UNCHECKED_PATTERN = re.compile(r"^\s*[-*]\s+\[ \]")


def check_docs(root: Path = REPO_ROOT) -> List[str]:
    """docs/ の計画書(チェックリストを持つ Markdown)の状態行を検査する。

    計画書の完了後も陳腐化した現況記述が残る事例があったため、状態行の有無と
    「進行中だが全項目チェック済み」の矛盾を機械検出する。
    """
    errors = []
    docs_dir = root / "docs"
    if not docs_dir.is_dir():
        return errors
    for path in sorted(docs_dir.glob("*.md")):
        rel = path.relative_to(root).as_posix()
        lines = path.read_text(encoding="utf-8").splitlines()
        has_checklist = any(
            DOC_CHECKED_PATTERN.match(l) or DOC_UNCHECKED_PATTERN.match(l)
            for l in lines
        )
        if not has_checklist:
            continue
        status = next(
            (m for l in lines if (m := DOC_STATUS_PATTERN.match(l))), None
        )
        if status is None:
            errors.append(
                f"{rel}: チェックリストを持つ計画書に"
                "`状態:` 行(進行中/完了/中断)がありません"
            )
            continue
        if status.group(1) == "進行中" and not any(
            DOC_UNCHECKED_PATTERN.match(l) for l in lines
        ):
            errors.append(
                f"{rel}: 全項目がチェック済みですが `状態: 進行中` のままです。"
                "完了か中断へ更新してください"
            )
    return errors


def _is_non_empty_string(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_https_url(value: object) -> bool:
    return isinstance(value, str) and bool(HTTPS_URL_PATTERN.match(value))


def _check_plugin_logo(
    logo: object, root: Optional[Path], errors: List[str], *, label: str = PLUGIN_JSON_LABEL
) -> None:
    if not _is_non_empty_string(logo):
        errors.append(f"{label}: logo は空でない文字列である必要があります")
        return
    assert isinstance(logo, str)
    if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", logo) or logo.startswith("//"):
        errors.append(
            f"{label}: logo に URL は指定できません"
            "(プラグインディレクトリからの相対パスを指定してください)"
        )
        return
    if "\\" in logo:
        errors.append(
            f"{label}: logo にバックスラッシュ '\\' は使えません"
            "(POSIX 相対パス '/' を使用してください)"
        )
        return
    if logo.startswith("/") or re.match(r"^[A-Za-z]:", logo):
        errors.append(
            f"{label}: logo に絶対パスは指定できません"
            "(プラグインディレクトリからの相対パスを指定してください)"
        )
        return
    if ".." in PurePosixPath(logo).parts:
        errors.append(f"{label}: logo がプラグインディレクトリ外を参照しています")
        return
    if not logo.endswith(PLUGIN_JSON_LOGO_EXTENSIONS):
        errors.append(
            f"{label}: logo の拡張子は "
            ".png, .svg, .jpg, .jpeg, .webp のいずれかである必要があります"
        )
        return
    if root is not None:
        root_resolved = root.resolve()
        target = (root / logo).resolve()
        try:
            target.relative_to(root_resolved)
        except ValueError:
            errors.append(f"{label}: logo がプラグインディレクトリ外を参照しています")
            return
        if not target.is_file():
            errors.append(f"{label}: logo のファイルが見つかりません: {logo}")


def validate_plugin_json(
    data: object, root: Optional[Path] = None, *, label: Optional[str] = None
) -> List[str]:
    """plugin.json の必須項目と公式仕様 10 フィールドの型と制約を検査する。"""
    lbl = label or PLUGIN_JSON_LABEL
    errors: List[str] = []
    if not isinstance(data, dict):
        return [f"{lbl}: JSON のトップレベルがオブジェクトではありません"]

    for key in sorted(set(data.keys()) - PLUGIN_JSON_ALLOWED_KEYS):
        errors.append(f"{lbl}: 公式仕様外のトップレベルキー {key!r} があります")

    for key in PLUGIN_JSON_REQUIRED_STRING_FIELDS:
        if key not in data:
            errors.append(f"{lbl}: {key} がありません")
            continue
        value = data[key]
        if not isinstance(value, str):
            errors.append(f"{lbl}: {key} は文字列である必要があります")
        elif not value.strip():
            errors.append(f"{lbl}: {key} がありません")

    name = data.get("name")
    if isinstance(name, str) and name.strip():
        if not NAME_PATTERN.match(name):
            errors.append(
                f"{lbl}: name は小文字英数字とハイフンのみである必要があります"
            )
        elif root is not None and name != root.name:
            errors.append(
                f"{lbl}: name({name}) がディレクトリ名({root.name})と一致しません"
            )

    version = data.get("version")
    if isinstance(version, str) and version.strip() and semver_tuple(version) is None:
        errors.append(
            f"{lbl}: version が SemVer(X.Y.Z) ではありません({version})"
        )

    if "displayName" in data and not _is_non_empty_string(data["displayName"]):
        errors.append(f"{lbl}: displayName は空でない文字列である必要があります")

    if "logo" in data:
        _check_plugin_logo(data["logo"], root, errors, label=lbl)

    if "homepage" in data and not _is_https_url(data["homepage"]):
        errors.append(
            f"{lbl}: homepage は https:// で始まる URL である必要があります"
        )

    if "repository" in data:
        repo = data["repository"]
        if isinstance(repo, str):
            if not _is_https_url(repo):
                errors.append(
                    f"{lbl}: repository は https:// で始まる URL である必要があります"
                )
        elif isinstance(repo, dict):
            for key in sorted(set(repo.keys()) - PLUGIN_JSON_REPOSITORY_ALLOWED_KEYS):
                errors.append(
                    f"{lbl}: repository に公式仕様外のキー {key!r} があります"
                )
            if not _is_https_url(repo.get("url")):
                errors.append(
                    f"{lbl}: repository.url は https:// で始まる URL である必要があります"
                )
            if "type" in repo and not _is_non_empty_string(repo["type"]):
                errors.append(
                    f"{lbl}: repository.type は空でない文字列である必要があります"
                )
        else:
            errors.append(
                f"{lbl}: repository は https:// URL または url を持つオブジェクトである必要があります"
            )

    if "author" in data:
        author = data["author"]
        if isinstance(author, str):
            if not author.strip():
                errors.append(
                    f"{lbl}: author は空でない文字列またはオブジェクトである必要があります"
                )
        elif isinstance(author, dict):
            for key in sorted(set(author.keys()) - PLUGIN_JSON_AUTHOR_ALLOWED_KEYS):
                errors.append(
                    f"{lbl}: author に公式仕様外のキー {key!r} があります"
                )
            if not _is_non_empty_string(author.get("name")):
                errors.append(
                    f"{lbl}: author.name は空でない文字列である必要があります"
                )
            if "url" in author and not _is_https_url(author["url"]):
                errors.append(
                    f"{lbl}: author.url は https:// で始まる URL である必要があります"
                )
        else:
            errors.append(
                f"{lbl}: author は空でない文字列またはオブジェクトである必要があります"
            )

    if "suggestedPrompts" in data:
        prompts = data["suggestedPrompts"]
        if not isinstance(prompts, list) or not all(
            _is_non_empty_string(prompt) for prompt in prompts
        ):
            errors.append(
                f"{lbl}: suggestedPrompts は空でない文字列の配列である必要があります"
            )
        elif len(prompts) > 3:
            errors.append(
                f"{lbl}: suggestedPrompts は最大 3 件までです"
            )

    if "disabled" in data and not isinstance(data["disabled"], bool):
        errors.append(f"{lbl}: disabled は真偽値である必要があります")

    return errors


def check_plugin_json(
    root: Path = REPO_ROOT, *, display_root: Optional[Path] = None
) -> List[str]:
    if _is_monorepo_root(root) and not (root / PLUGIN_JSON_PATH).is_file():
        errors: List[str] = []
        droot = display_root or root
        for plugin_dir in discover_plugins(root):
            errors.extend(check_plugin_json(plugin_dir, display_root=droot))
        return errors

    path = root / PLUGIN_JSON_PATH
    lbl = (
        path.relative_to(display_root).as_posix()
        if display_root is not None
        else PLUGIN_JSON_LABEL
    )
    if not path.is_file():
        return [f"{lbl} がありません"]
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        return [f"{lbl}: JSON として解釈できません({e})"]
    return validate_plugin_json(data, root=root, label=lbl)


def _tokenize_hook_command(command: str) -> Optional[List[str]]:
    """コマンド文字列をバックスラッシュを保持したままトークン分割する。

    未閉鎖クォートがある場合は None を返す。
    """
    tokens: List[str] = []
    buf: List[str] = []
    in_token = False
    quote: Optional[str] = None
    i = 0
    n = len(command)

    while i < n:
        ch = command[i]
        if quote is not None:
            if quote == "'" and ch == "'":
                quote = None
                i += 1
                continue
            if quote == '"':
                if ch == "\\" and i + 1 < n and command[i + 1] == '"':
                    buf.append('"')
                    i += 2
                    continue
                if ch == '"':
                    quote = None
                    i += 1
                    continue
            buf.append(ch)
            i += 1
            continue

        if ch.isspace():
            if in_token:
                tokens.append("".join(buf))
                buf = []
                in_token = False
            i += 1
            continue

        if ch in ("'", '"'):
            quote = ch
            in_token = True
            i += 1
            continue

        two = command[i : i + 2]
        if two in ("&&", "||"):
            if in_token:
                tokens.append("".join(buf))
                buf = []
                in_token = False
            tokens.append(two)
            i += 2
            continue

        if ch in (";", "|", "&"):
            if in_token:
                tokens.append("".join(buf))
                buf = []
                in_token = False
            tokens.append(ch)
            i += 1
            continue

        buf.append(ch)
        in_token = True
        i += 1

    if quote is not None:
        return None
    if in_token:
        tokens.append("".join(buf))
    return tokens


def _has_unexpanded_plugin_root(token: str) -> bool:
    return (
        token.startswith("$PLUGIN_ROOT")
        or token.startswith("${PLUGIN_ROOT}")
        or token.startswith("%PLUGIN_ROOT%")
    )


def _is_direct_script_token(token: str) -> bool:
    if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", token):
        return False
    if token.startswith(("./", "../", ".\\", "..\\")):
        return True
    if _has_unexpanded_plugin_root(token):
        return True
    if "/" in token and not token.startswith("/"):
        return True
    if "\\" in token and not re.match(r"^(?:[A-Za-z]:\\|\\\\)", token):
        return True
    return token.lower().endswith(HOOK_SCRIPT_EXTENSIONS)


def _extract_hook_script_paths(command: str) -> Tuple[List[str], List[str]]:
    """hook command からスクリプトパス候補と構文エラーを抽出する。"""
    tokens = _tokenize_hook_command(command)
    if tokens is None:
        return [], ["command の引用符が閉じられていません"]

    segments: List[List[str]] = []
    current: List[str] = []
    for tok in tokens:
        if tok in HOOK_SHELL_SEPARATORS:
            if current:
                segments.append(current)
                current = []
        else:
            current.append(tok)
    if current:
        segments.append(current)

    candidates: List[str] = []
    errors: List[str] = []

    for seg in segments:
        idx = 0
        while idx < len(seg) and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", seg[idx]):
            idx += 1
        if idx >= len(seg):
            continue

        cmd_tok = seg[idx]
        cmd_name = Path(cmd_tok.replace("\\", "/")).name.lower()
        if cmd_name.endswith(".exe"):
            cmd_name = cmd_name[:-4]

        candidate: Optional[str] = None
        if cmd_name in HOOK_SCRIPT_RUNNERS:
            j = idx + 1
            while j < len(seg):
                arg = seg[j]
                arg_lower = arg.lower()
                if arg_lower in HOOK_RUNNER_INLINE_FLAGS:
                    break
                if arg_lower == "-file":
                    if j + 1 < len(seg):
                        candidate = seg[j + 1]
                    break
                if arg_lower in HOOK_RUNNER_VALUE_FLAGS:
                    j += 2
                    continue
                if cmd_name in {"python", "python3", "py"} and (
                    arg_lower.startswith("-c") or arg_lower.startswith("-m")
                ):
                    break
                if (
                    cmd_name in {"python", "python3", "py", "bash", "sh", "zsh"}
                    and arg.startswith("-")
                    and not arg.startswith("--")
                    and len(arg) > 2
                    and any(ch in arg[1:].lower() for ch in ("c", "m", "e"))
                ):
                    break
                if arg == "--":
                    if j + 1 < len(seg):
                        candidate = seg[j + 1]
                    break
                if arg.startswith("-"):
                    j += 1
                    continue
                candidate = arg
                break
        elif _is_direct_script_token(cmd_tok):
            candidate = cmd_tok

        if candidate is None:
            continue
        if _has_unexpanded_plugin_root(candidate):
            errors.append(
                f"command で $PLUGIN_ROOT/%PLUGIN_ROOT% は変数置換されないため、"
                f"プラグインルートからの相対パスを指定してください ({candidate!r})"
            )
        else:
            candidates.append(candidate)

    return candidates, errors


def _check_hook_command_scripts(
    command: str, label: str, root: Path, errors: List[str]
) -> None:
    candidates, parse_errors = _extract_hook_script_paths(command)
    for err in parse_errors:
        errors.append(f"{label}: {err}")

    root_resolved = root.resolve()
    for candidate in candidates:
        if "\\" in candidate:
            errors.append(
                f"{label}: スクリプトパス {candidate!r} にバックスラッシュ '\\' は使えません"
                "(POSIX 相対パス '/' を使用してください)"
            )
            continue
        if candidate.startswith("/") or re.match(r"^[A-Za-z]:", candidate):
            errors.append(
                f"{label}: スクリプトパス {candidate!r} はプラグインルートからの相対パスである必要があります"
            )
            continue
        target = (root / candidate).resolve()
        try:
            target.relative_to(root_resolved)
        except ValueError:
            errors.append(
                f"{label}: スクリプトパス {candidate!r} がプラグインディレクトリ外を参照しています"
            )
            continue
        if not target.is_file():
            errors.append(f"{label}: 参照スクリプトが見つかりません: {candidate}")


def _validate_hook_handler(
    handler: object, label: str, root: Optional[Path], errors: List[str]
) -> None:
    if not isinstance(handler, dict):
        errors.append(f"{label} はオブジェクトである必要があります")
        return
    for key in sorted(set(handler.keys()) - HOOKS_HANDLER_ALLOWED_KEYS):
        errors.append(f"{label} に未知のキー {key!r} があります")

    if "type" in handler:
        handler_type = handler["type"]
        if not isinstance(handler_type, str) or handler_type not in HOOKS_ALLOWED_HANDLER_TYPES:
            errors.append(f"{label}.type は 'command' のみ指定できます")

    has_valid_command = False
    if "command" not in handler or not _is_non_empty_string(handler["command"]):
        errors.append(f"{label}.command は空でない文字列である必要があります")
    else:
        has_valid_command = True

    if "timeout" in handler:
        timeout = handler["timeout"]
        if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout <= 0:
            errors.append(f"{label}.timeout は正の整数である必要があります")

    if has_valid_command and root is not None:
        _check_hook_command_scripts(handler["command"], label, root, errors)


def validate_hooks_json(data: object, root: Optional[Path] = None) -> List[str]:
    """hooks.json の公式仕様スキーマと参照スクリプト実在を検査する。"""
    errors: List[str] = []
    if not isinstance(data, dict):
        return [f"{HOOKS_JSON_LABEL}: JSON のトップレベルがオブジェクトではありません"]

    for hook_name, spec in data.items():
        if not _is_non_empty_string(hook_name):
            errors.append(f"{HOOKS_JSON_LABEL}: フック名は空でない文字列である必要があります")
            continue
        hook_label = f"{HOOKS_JSON_LABEL}.{hook_name}"
        if not isinstance(spec, dict):
            errors.append(f"{hook_label} はオブジェクトである必要があります")
            continue

        for key in sorted(set(spec.keys()) - HOOKS_SPEC_ALLOWED_KEYS):
            errors.append(f"{hook_label} に未知のキー {key!r} があります")

        if "enabled" in spec and not isinstance(spec["enabled"], bool):
            errors.append(f"{hook_label}.enabled は真偽値である必要があります")

        for event in sorted(HOOKS_GROUPED_EVENTS):
            if event not in spec:
                continue
            groups = spec[event]
            event_label = f"{hook_label}.{event}"
            if not isinstance(groups, list):
                errors.append(f"{event_label} は配列である必要があります")
                continue
            for g_idx, group in enumerate(groups):
                group_label = f"{event_label}[{g_idx}]"
                if not isinstance(group, dict):
                    errors.append(f"{group_label} はオブジェクトである必要があります")
                    continue
                for key in sorted(set(group.keys()) - HOOKS_GROUP_ALLOWED_KEYS):
                    errors.append(f"{group_label} に未知のキー {key!r} があります")
                if "matcher" not in group or not isinstance(group["matcher"], str):
                    errors.append(f"{group_label}.matcher は文字列である必要があります")
                if "hooks" not in group or not isinstance(group["hooks"], list):
                    errors.append(f"{group_label}.hooks は配列である必要があります")
                    continue
                for h_idx, handler in enumerate(group["hooks"]):
                    _validate_hook_handler(
                        handler, f"{group_label}.hooks[{h_idx}]", root, errors
                    )

        for event in sorted(HOOKS_FLAT_EVENTS):
            if event not in spec:
                continue
            handlers = spec[event]
            event_label = f"{hook_label}.{event}"
            if not isinstance(handlers, list):
                errors.append(f"{event_label} は配列である必要があります")
                continue
            for h_idx, handler in enumerate(handlers):
                _validate_hook_handler(
                    handler, f"{event_label}[{h_idx}]", root, errors
                )

    return errors


def check_hooks_json(
    root: Path = REPO_ROOT, *, display_root: Optional[Path] = None
) -> List[str]:
    """hooks.json の存在時検査(未配置は許容)を行う。"""
    if _is_monorepo_root(root) and not (root / HOOKS_JSON_PATH).exists():
        errors: List[str] = []
        droot = display_root or root
        for plugin_dir in discover_plugins(root):
            errors.extend(check_hooks_json(plugin_dir, display_root=droot))
        return errors

    path = root / HOOKS_JSON_PATH
    lbl = (
        path.relative_to(display_root).as_posix()
        if display_root is not None
        else HOOKS_JSON_LABEL
    )
    if not path.exists():
        return []
    if not path.is_file():
        return [f"{lbl} がファイルではありません"]
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        return [f"{lbl}: JSON として解釈できません({e})"]
    errs = validate_hooks_json(data, root=root)
    if lbl != HOOKS_JSON_LABEL:
        return [
            err.replace(HOOKS_JSON_LABEL, lbl, 1) if err.startswith(HOOKS_JSON_LABEL) else f"{lbl}: {err}"
            for err in errs
        ]
    return errs


def _check_single_version_bump(
    base_ref: str,
    root: Path,
    *,
    plugin_name: Optional[str] = None,
    allow_new_plugin: bool = False,
) -> List[str]:
    manifest_rel = (
        f"{PLUGINS_DIR.as_posix()}/{plugin_name}/{PLUGIN_JSON_PATH.as_posix()}"
        if plugin_name
        else PLUGIN_JSON_LABEL
    )
    path = root / manifest_rel
    try:
        current = json.loads(path.read_text(encoding="utf-8"))["version"]
    except (json.JSONDecodeError, KeyError, FileNotFoundError, TypeError) as e:
        return [f"{manifest_rel} の version を比較できません({e})"]

    current_t = semver_tuple(current)

    if plugin_name is not None and not ref_exists(root, base_ref):
        return [f"{base_ref} の {manifest_rel} を取得できません(不正な ref です)"]

    base, base_err = version_at_ref(root, base_ref, plugin_name=plugin_name)
    is_initial_split_fallback = False
    if base_err is not None and plugin_name is not None:
        root_base, root_err = version_at_ref(root, base_ref, plugin_name=None)
        if root_err is None and root_base is not None:
            base = root_base
            base_err = None
            is_initial_split_fallback = True
        elif allow_new_plugin:
            if current_t is None:
                return [
                    f"{manifest_rel} の version が SemVer ではありません({current})。"
                    "X.Y.Z 形式にしてください"
                ]
            return []
        else:
            return [
                f"{base_ref} の {manifest_rel} を取得できません"
                "(新規プラグインの場合は --allow-new-plugin を指定してください)"
            ]

    if base_err is not None:
        return [base_err]

    assert base is not None
    base_t = semver_tuple(base)
    if base_t is None or current_t is None:
        return [
            f"{manifest_rel} の version が SemVer ではありません({base} -> {current})。"
            "X.Y.Z 形式にしてください"
        ]
    if current_t == base_t:
        return [
            f"{manifest_rel} の version が {base_ref} から変わっていません({base})。"
            "追加・修正はパッチ、移動・改名・削除を含む変更はマイナーを上げてください"
        ]
    if current_t < base_t:
        return [
            f"{manifest_rel} の version が {base_ref} より下がっています({base} -> {current})。"
            "version は単調増加させてください"
        ]

    if is_initial_split_fallback:
        if current_t[:2] <= base_t[:2]:
            return [
                f"{manifest_rel} の version が規約に合いません({base} -> {current})。"
                "初回分割を含む変更はマイナー以上を上げてください"
            ]
        return []

    # プラグイン中身の移動・改名・削除(D/R)があればマイナー以上のバンプを要求する。
    has_structural, diff_err = has_structural_changes(root, base_ref, plugin_name=plugin_name)
    if diff_err is not None:
        return [f"差分を取得できません({diff_err})"]
    if has_structural and current_t[:2] <= base_t[:2]:
        return [
            f"{manifest_rel} の version が規約に合いません({base} -> {current})。"
            "移動・改名・削除を含む変更はマイナー以上を上げてください"
        ]
    return []


def check_version_bump(
    base_ref: str,
    root: Path = REPO_ROOT,
    *,
    plugin_name: Optional[str] = None,
    changed_plugins: Optional[Sequence[str]] = None,
    allow_new_plugin: bool = False,
) -> List[str]:
    """base ref と version を比較し、規約通りのバンプかを検査する

    guidelines.md の規約: 追加と修正はパッチ、既存ファイルの移動・改名・削除を
    含む変更はマイナーを上げる。等しくないことだけの確認では降格や非 SemVer の
    任意文字列を通してしまうため、SemVer の単調増加と変更種別の整合を検査する。
    """
    if plugin_name is not None:
        return _check_single_version_bump(
            base_ref, root, plugin_name=plugin_name, allow_new_plugin=allow_new_plugin
        )
    if _is_monorepo_root(root) and not (root / PLUGIN_JSON_PATH).is_file():
        plugins = discover_plugins(root)
        if not plugins:
            return ["plugins/*/plugin.json がありません"]
        if changed_plugins is not None:
            known = {p.name for p in plugins}
            unknown = [name for name in changed_plugins if name not in known]
            if unknown:
                return [f"未知のプラグインが指定されました: {', '.join(unknown)}"]
            targets = [name for name in changed_plugins]
        else:
            targets = [p.name for p in plugins]
        errors: List[str] = []
        for name in targets:
            errors.extend(
                _check_single_version_bump(
                    base_ref, root, plugin_name=name, allow_new_plugin=allow_new_plugin
                )
            )
        return errors
    return _check_single_version_bump(base_ref, root)


def _parse_csv_list(raw: Optional[str]) -> Optional[List[str]]:
    if raw is None:
        return None
    items: List[str] = []
    seen: Set[str] = set()
    for part in raw.split(","):
        name = part.strip()
        if name and name not in seen:
            seen.add(name)
            items.append(name)
    return items


def main(argv: Optional[Sequence[str]] = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(description="skills4agy プラグインの構造検査")
    parser.add_argument(
        "--root",
        type=Path,
        default=REPO_ROOT,
        help="モノレポまたはプラグインのルートディレクトリ(既定: リポジトリルート)",
    )
    parser.add_argument(
        "--plugin",
        action="append",
        dest="plugins",
        metavar="NAME",
        help="検査対象のプラグイン名(複数回指定可、未指定時は全プラグイン)",
    )
    parser.add_argument(
        "--version-base",
        metavar="REF",
        help="指定した git ref の plugin.json と version を比較し、変更がなければエラーにする",
    )
    parser.add_argument(
        "--changed-plugins",
        metavar="CSV",
        help="version バンプ検査対象のプラグイン名(カンマ区切り、--version-base と併用)",
    )
    parser.add_argument(
        "--allow-new-plugin",
        action="store_true",
        help="base_ref に plugins/<name>/plugin.json が存在しない新規プラグインを許容する",
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()

    if not _is_monorepo_root(root) and (root / PLUGIN_JSON_PATH).is_file():
        checks: List[Tuple[str, List[str]]] = [
            ("rules/*.md", check_rules(root)),
            ("skills/*/SKILL.md", check_skills(root)),
            ("rules/AGENTS.md", check_agents(root)),
            ("README.md", check_readme(root)),
        ]
        if (root / "docs").is_dir():
            checks.append(("docs/*.md", check_docs(root)))
        checks.extend(
            [
                ("plugin.json", check_plugin_json(root)),
                ("hooks.json", check_hooks_json(root)),
            ]
        )
        if args.version_base:
            checks.append(("version bump", check_version_bump(args.version_base, root)))
    else:
        all_plugins = discover_plugins(root)
        if not all_plugins:
            print("[FAIL] plugins/*/plugin.json が見つかりません")
            return 1

        plugin_map = {p.name: p for p in all_plugins}
        if args.plugins:
            requested: List[str] = []
            for item in args.plugins:
                for part in item.split(","):
                    name = part.strip()
                    if name and name not in requested:
                        requested.append(name)
            unknown = [name for name in requested if name not in plugin_map]
            if unknown:
                print(f"[FAIL] 未知のプラグインが指定されました: {', '.join(unknown)}")
                return 1
            selected_plugins = [plugin_map[name] for name in requested]
        else:
            selected_plugins = list(all_plugins)

        checks = []
        breakdown: List[str] = []
        total_desc_chars = 0
        total_skill_count = 0
        selected_set = {p.name for p in selected_plugins}

        for p_dir in all_plugins:
            p_skill_errors, p_chars, p_count = _check_plugin_skills(p_dir, root)
            total_desc_chars += p_chars
            total_skill_count += p_count
            breakdown.append(f"{p_dir.name}={p_chars} ({p_count})")
            if p_dir.name not in selected_set:
                continue

            checks.append((f"{p_dir.name}/rules/*.md", _check_plugin_rules(p_dir, root)))
            checks.append((f"{p_dir.name}/skills/*/SKILL.md", p_skill_errors))
            if (p_dir / AGENTS_MD_PATH).is_file():
                checks.append((f"{p_dir.name}/rules/AGENTS.md", check_agents(p_dir, display_root=root)))
            checks.append((f"{p_dir.name}/plugin.json", check_plugin_json(p_dir, display_root=root)))
            if (p_dir / HOOKS_JSON_PATH).exists():
                checks.append((f"{p_dir.name}/hooks.json", check_hooks_json(p_dir, display_root=root)))

        desc_limit_errors: List[str] = []
        if total_desc_chars > SKILL_DESCRIPTION_TOTAL_LIMIT:
            desc_limit_errors.append(
                f"plugins/*/skills/*/SKILL.md: 全スキル description の合計文字数 {total_desc_chars} は"
                f"上限 {SKILL_DESCRIPTION_TOTAL_LIMIT} 文字を超えています"
            )
        checks.append(
            (
                f"total skill description chars ({total_desc_chars}/{SKILL_DESCRIPTION_TOTAL_LIMIT}; {', '.join(breakdown)})",
                desc_limit_errors,
            )
        )
        checks.append(
            (
                "README.md",
                check_readme(root, plugins=selected_plugins if args.plugins else None),
            )
        )
        if (root / "docs").is_dir():
            checks.append(("docs/*.md", check_docs(root)))

        if args.version_base:
            changed = _parse_csv_list(args.changed_plugins)
            if changed is not None:
                unknown_changed = [name for name in changed if name not in plugin_map]
                if unknown_changed:
                    checks.append(
                        (
                            "version bump",
                            [f"未知のプラグインが --changed-plugins に指定されました: {', '.join(unknown_changed)}"],
                        )
                    )
                else:
                    bump_targets = [
                        name for name in changed if not args.plugins or name in selected_set
                    ]
                    if bump_targets:
                        checks.append(
                            (
                                f"version bump ({', '.join(bump_targets)})",
                                check_version_bump(
                                    args.version_base,
                                    root,
                                    changed_plugins=bump_targets,
                                    allow_new_plugin=args.allow_new_plugin,
                                ),
                            )
                        )
            else:
                bump_targets = [p.name for p in selected_plugins]
                checks.append(
                    (
                        f"version bump ({', '.join(bump_targets)})",
                        check_version_bump(
                            args.version_base,
                            root,
                            changed_plugins=bump_targets,
                            allow_new_plugin=args.allow_new_plugin,
                        ),
                    )
                )

    total = 0
    for label, errors in checks:
        if errors:
            total += len(errors)
            for e in errors:
                print(f"[FAIL] {e}")
        else:
            print(f"[PASS] {label}")
    if total:
        print(f"\n{total} 件の違反があります")
        return 1
    print("\nすべての構造検査を通過しました")
    return 0


if __name__ == "__main__":
    sys.exit(main())
