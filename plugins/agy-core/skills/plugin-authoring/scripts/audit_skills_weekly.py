#!/usr/bin/env python3
"""
audit_skills_weekly.py - skills4agy 週次 SKILL 監査の決定論的計測 CLI

CI（check_plugin.py / check_hygiene.py / run_all_tests.py）では検知しにくい
実利用実績、コンテキスト収支、機械化・統合・廃止候補、トリガー競合と委譲整合、
文書⇔スクリプト乖離、共有結合・テスト資産・PreToolUse フック状態、
開発/本番同期、および CI 死角の文書衛生をオフライン・読み取り専用で計測する。

標準ライブラリのみを使用し、ファイル書き込み引数を持たず標準出力のみに出力する。
"""

from __future__ import annotations

import sys

# 本番プラグイン配下の check_plugin 等を読み込む際に __pycache__ を生成しないよう無効化する
sys.dont_write_bytecode = True

import argparse  # noqa: E402
import ast  # noqa: E402
from collections import Counter, defaultdict  # noqa: E402
from dataclasses import dataclass, field  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402
import glob  # noqa: E402
import json  # noqa: E402
import math  # noqa: E402
import os  # noqa: E402
from pathlib import Path  # noqa: E402
import posixpath  # noqa: E402
import re  # noqa: E402
import shlex  # noqa: E402
import stat  # noqa: E402
import subprocess  # noqa: E402
from typing import Any, Iterable, Optional, Sequence  # noqa: E402

SCRIPT_DIR = Path(__file__).resolve().parent
AUDIT_RUNTIME_DIR = (
    Path(__file__).resolve().parents[3] / "scripts" / "audit_runtime"
)
for _import_dir in (SCRIPT_DIR, AUDIT_RUNTIME_DIR):
    if str(_import_dir) not in sys.path:
        sys.path.insert(0, str(_import_dir))

import argparse_flag_audit  # noqa: E402
from check_plugin import (  # noqa: E402
    AGENTS_MD_PATH,
    AGENTS_SECTION_LINE_LIMIT,
    HOOKS_JSON_PATH,
    IGNORED_RULE_STEMS,
    RULE_LINE_LIMIT,
    SKILL_DESCRIPTION_TOTAL_LIMIT,
    SKILL_LINE_LIMIT,
    discover_plugins,
    parse_frontmatter,
)

DEFAULT_PLUGIN_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_REPO_ROOT = Path(__file__).resolve().parents[5]
DEFAULT_PROD_ROOT = Path.home() / ".gemini" / "config" / "skills4agy"
DEFAULT_APP_DATA_DIR = Path.home() / ".gemini" / "antigravity"

DESCRIPTION_SOFT_LIMIT = 220
SKILL_BODY_SOFT_LIMIT = 180
RULE_COUNT_REVIEW_THRESHOLD = 12
PRETOOL_FALLBACK_MARKER = "Decision 1 guard unavailable; fallback to standard confirmation."
MEAN_KPI_KEYS: frozenset[str] = frozenset(
    {
        "redundant_reread_rate",
        "search_before_read_rate",
        "checkpoint_rate",
    }
)

BUILTIN_SKILL_NAMES: frozenset[str] = frozenset(
    {
        "a11y-debugging",
        "agy-customizations",
        "android-cli",
        "android-device-hub",
        "antigravity-guide",
        "automation",
        "chrome-devtools",
        "chrome-extensions",
        "compose-preview",
        "conversations",
        "cookie-debugging",
        "debug-optimize-lcp",
        "gemini-api-cli",
        "gemini-api-dev",
        "gemini-live-api-dev",
        "gemini-omni-flash-api",
        "generative_ui",
        "google-antigravity-sdk",
        "mcp-app-development",
        "memory-leak-debugging",
        "migrate-agent-settings",
        "migrate-workflows",
        "modern-web-guidance",
        "plugin",
        "retrieving-developer-knowledge",
        "run-workflow",
        "swarm_monitor",
        "swarm_pane",
        "troubleshooting",
        "ui-plugin-navigation",
    }
)

KNOWN_TOOL_OR_MODEL_NAMES: frozenset[str] = frozenset(
    {
        "ask_question",
        "cloudflare-one",
        "edit_file",
        "gemini-2-5-flash",
        "gemini-4-neon",
        "gemini-decision-1",
        "gemini-decision-2",
        "invoke_subagent",
        "manage_subagents",
        "read_file",
        "run_command",
        "run_workflow",
        "send_message",
        "swe-1-5",
        "swe-2-max",
        "write_file",
    }
)

MATCHER_HOOK_EVENTS: tuple[str, ...] = ("PreToolUse", "PostToolUse")
FLAT_HOOK_EVENTS: tuple[str, ...] = (
    "SessionStart",
    "PreInvocation",
    "PostInvocation",
    "Stop",
)
FALLBACK_SUBCOMMAND_EXES: frozenset[str] = frozenset(
    {
        "cargo",
        "docker",
        "gh",
        "git",
        "kubectl",
        "npm",
        "npx",
        "pip",
        "pnpm",
        "uv",
        "wrangler",
        "yarn",
    }
)
FALLBACK_CMD_SPLIT_RE = re.compile(r"\s*(?:&&|\|\||;|\|)\s*")
FALLBACK_SECRET_RE = re.compile(
    r"(?i)(?:ghp_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}|AIza[0-9A-Za-z\-_]{20,}"
    r"|sk-[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}"
    r"|Bearer\s+[A-Za-z0-9._\-+/=]{8,})"
)
FALLBACK_KV_SECRET_RE = re.compile(
    r"(?i)(\b(?:api[_-]?key|token|secret|password)\s*[:=]\s*)(?:['\"][^'\"]*['\"]|[^\s'\";&|]+)"
)
FALLBACK_SOURCE_LINE_RE = re.compile(
    r"(?:^\s*\d+[:\-]\s*|^[+-]|FALLBACK_REASON\s*=|PRETOOL_FALLBACK_MARKER\s*=|`[^`]*Decision 1 guard unavailable)",
    re.IGNORECASE,
)

REF_CONTEXT_HINTS: tuple[str, ...] = (
    "委ねる",
    "委ね",
    "従う",
    "参照",
    "準拠",
    "スキル",
    "ルール",
    "併用",
    "に任せる",
)

STOPWORDS_ASCII: frozenset[str] = frozenset(
    {
        "api",
        "cli",
        "md",
        "py",
        "json",
        "yaml",
        "skill",
        "rule",
        "skills",
        "rules",
        "true",
        "false",
    }
)

SKILL_PATH_RE = re.compile(
    r"(?:^|/)skills/([a-z0-9-]+)/([^\"'\s`<>|;&]+)", re.IGNORECASE
)
RULE_PATH_RE = re.compile(
    r"(?:^|/)rules/([a-z0-9-]+)\.md(?:$|[\"'`\s])", re.IGNORECASE
)
SKILL_SCRIPT_TAIL_RE = re.compile(
    r"(?:^|/)skills/([a-z0-9-]+)/scripts/([a-z0-9_]+\.py)$",
    re.IGNORECASE,
)
PLUGIN_DECISION1_SKILL_MAP: dict[str, str] = {
    "agy-core": "gemini-decisions-api",
    "agy-spec-writing": "spec-cold-review",
    "agy-web-cloud": "concise-ui-copy",
}
PLUGIN_DECISION1_SCRIPT_RE = re.compile(
    r"(?:^|/)(agy-core|agy-spec-writing|agy-web-cloud)/scripts/decision1/(run_decisions\.py)$",
    re.IGNORECASE,
)
PYTHON_EXECUTABLES: frozenset[str] = frozenset(
    {"python", "python.exe", "python3", "python3.exe", "py", "py.exe"}
)
PYTHON_VALUE_FLAGS: frozenset[str] = frozenset({"-W", "-X", "-Q"})
PYTHON_NON_SCRIPT_FLAGS: frozenset[str] = frozenset({"-c", "-m", "-"})
CD_COMMANDS: frozenset[str] = frozenset(
    {"cd", "set-location", "sl", "chdir", "pushd", "push-location"}
)
POSIX_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
PS_ENV_ASSIGN_RE = re.compile(r"^\$env:[A-Za-z_][A-Za-z0-9_]*=.*$", re.IGNORECASE)
WINDOWS_ABS_RE = re.compile(r"^[a-z]:(?:/|$)")
BACKTICK_IDENT_RE = re.compile(r"`([a-z][a-z0-9_-]{2,})`")
LONG_FLAG_RE = re.compile(r"(?<![A-Za-z0-9_-])(--[a-z][a-z0-9-]{1,})")
VERSION_STAMP_RE = re.compile(r"\b(20\d{2}-\d{2})(?:\s*版)?\b")
NUMBERED_STEP_RE = re.compile(r"^\s*\d+\.\s+\S+")
FENCE_RE = re.compile(r"^\s*(?:```|~~~)")
JAPANESE_CHUNK_RE = re.compile(r"[\u3040-\u309f\u30a0-\u30ff\u4e00-\u9fff]{2,}")
ASCII_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_-]{1,}")
BACKTICK_PATH_RE = re.compile(r"`([^`\n]+)`")
BACKTICK_KEBAB_IDENT_RE = re.compile(r"`([a-z][a-z0-9]+(?:-[a-z0-9]+)+)`")
PLAIN_KEBAB_IDENT_RE = re.compile(
    r"(?<![A-Za-z0-9_/-])([a-z][a-z0-9]+(?:-[a-z0-9]+)+)(?![A-Za-z0-9_/-])"
)

BOILERPLATE_RATIO_THRESHOLD = 0.20
BOILERPLATE_MIN_CHARS = 400
BOILERPLATE_HEADING_PREFIXES: tuple[str, ...] = (
    "## 責任範囲の境界",
    "## 原則",
    "## 基本原則",
    "## 監査設計の基本姿勢",
    "## まとめ",
)
ORTHOGONAL_DELEGATION_TARGETS: frozenset[str] = frozenset(
    {
        "windows-cli-pitfalls",
        "japanese-tech-writing",
        "subagent-cleanup",
        "verify-file-writes",
        "scoped-secret-provisioning",
        "library-license",
        "external-agent-devin",
        "session-phase-split",
        "session-handoff",
    }
)
ORTHOGONAL_ADJACENT_EXCEPTIONS: dict[str, frozenset[str]] = {
    "session-handoff": frozenset(
        {"session-phase-split", "session-context-audit", "session-log-search"}
    ),
    "session-context-audit": frozenset(
        {"session-handoff", "session-log-search", "session-phase-split"}
    ),
    "session-log-search": frozenset(
        {"session-handoff", "session-context-audit", "session-phase-split"}
    ),
}
HOOK_RULE_OVERLAP_KEYWORDS: dict[str, tuple[str, ...]] = {
    "read_file_guard.py": ("200 行", "ロックファイル"),
    "pretool_guard.py": ("git reset --hard", "force push"),
    "post_write_guard.py": ("U+FFFD", "競合マーカー"),
    "subagent_cleanup_guard.py": ("manage_subagents",),
}
HOOK_RULE_OVERLAP_EXCEPTIONS: dict[tuple[str, str, str], str] = {
    (
        "read_file_guard.py",
        "plugins/agy-core/rules/scope-and-iteration-guard.md",
        "200 行",
    ): "/swarm ワーカー（typeName=worker）で PreToolUse フック未発火かつ agy-core 単体利用時の補償のため維持（Issue #61）",
}
AUX_GUIDE_RELATIVE_PATHS: tuple[str, ...] = (
    "plugins/agy-core/skills/plugin-authoring/guidelines.md",
    "plugins/agy-core/skills/plugin-authoring/weekly-audit-guide.md",
    "plugins/agy-core/skills/plugin-authoring/skill-template.md",
    "plugins/agy-core/skills/plugin-authoring/rule-template.md",
    "plugins/agy-core/rules/register-to-skills4agy.md",
)
BUILTIN_ALLOWED_KEBAB_IDENTS: frozenset[str] = frozenset(
    {"agy-customizations", "run-workflow"}
)
OBSOLETE_GUIDE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("既定見出し ## 原則", re.compile(r"(?m)^##\s+原則\s*$|必要なら\s*`##\s*原則`")),
    ("直交委譲の本文記載推奨", re.compile(r"直交スキルへの委譲文を本文")),
)


class AuditError(Exception):
    """CLI 引数または入力構造のエラーを表す。"""


@dataclass
class SkillInventory:
    name: str
    desc_chars: int
    body_lines: int
    description: str
    boundary_text: str
    non_test_scripts: list[Path] = field(default_factory=list)
    test_files: list[Path] = field(default_factory=list)
    test_count: int = 0
    numbered_steps: int = 0
    code_blocks: int = 0
    version_stamps: list[str] = field(default_factory=list)
    staleness_days: Optional[int] = None
    last_commit_iso: Optional[str] = None
    doc_only_flags: list[str] = field(default_factory=list)
    implemented_flags: list[str] = field(default_factory=list)
    body_chars: int = 0
    boilerplate_chars: int = 0
    boilerplate_ratio: float = 0.0
    orthogonal_delegation_hits: list[str] = field(default_factory=list)


@dataclass
class RuleInventory:
    name: str
    desc_chars: int
    body_lines: int
    description: str
    body_text: str
    staleness_days: Optional[int] = None
    last_commit_iso: Optional[str] = None


@dataclass
class UsageCounter:
    skill_md_reads_7d: int = 0
    skill_md_reads_28d: int = 0
    aux_reads_7d: int = 0
    aux_reads_28d: int = 0
    script_runs_7d: int = 0
    script_runs_28d: int = 0
    rule_reads_7d: int = 0
    rule_reads_28d: int = 0
    sessions_7d: set[str] = field(default_factory=set)
    sessions_28d: set[str] = field(default_factory=set)
    maintenance_touches_28d: int = 0
    last_used_dt: Optional[datetime] = None

    @property
    def total_usage_7d(self) -> int:
        return (
            self.skill_md_reads_7d
            + self.aux_reads_7d
            + self.script_runs_7d
            + self.rule_reads_7d
        )

    @property
    def total_usage_28d(self) -> int:
        return (
            self.skill_md_reads_28d
            + self.aux_reads_28d
            + self.script_runs_28d
            + self.rule_reads_28d
        )


def configure_utf8_stdio() -> None:
    """標準出力・標準エラーを UTF-8 (errors='replace') に設定する。"""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError):
                pass


def parse_iso_datetime(value: str) -> datetime:
    """タイムゾーン付き ISO 8601 文字列を UTC datetime へ変換する。"""
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        raise ValueError(f"タイムゾーン指定が必要です: {value}")
    return dt.astimezone(timezone.utc)


def try_parse_datetime(value: Any) -> Optional[datetime]:
    """ログ中のタイムスタンプ文字列を安全に UTC datetime へ変換する。"""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def decode_tool_arg(value: Any) -> Any:
    """JSON 二重エンコード文字列を安全にデコードする。"""
    if not isinstance(value, str):
        return value
    stripped = value.strip()
    if not stripped:
        return value
    if (stripped[0] == '"' and stripped[-1] == '"') or stripped[0] in ("{", "["):
        try:
            return json.loads(stripped)
        except json.JSONDecodeError:
            return value
    return value


def normalize_posix_lower(raw_path: Any) -> str:
    """比較用にパス文字列を POSIX 小文字表現へ正規化する。"""
    decoded = decode_tool_arg(raw_path)
    text = str(decoded or "").strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ('"', "'"):
        text = text[1:-1]
    text = text.replace("\\", "/").lower()
    text = re.sub(r"/+", "/", text)
    if text.startswith("./"):
        text = text[2:]
    return text


def _path_roots(*paths: Path) -> tuple[str, ...]:
    """パス群の元文字列表現・abspath・realpath のすべてを重複なしタプルで返す（8.3 短縮名対応）。"""
    candidates: list[str] = []
    for path in paths:
        for raw in (str(path), os.path.abspath(path)):
            norm = normalize_posix_lower(raw).rstrip("/")
            if norm and norm not in candidates:
                candidates.append(norm)
        try:
            real_norm = normalize_posix_lower(os.path.realpath(path)).rstrip("/")
            if real_norm and real_norm not in candidates:
                candidates.append(real_norm)
        except OSError:
            pass
    return tuple(candidates)


def _classify_path_origin(
    norm_path: str,
    *,
    prod_roots: tuple[str, ...],
    repo_roots: tuple[str, ...],
    same_root: bool,
) -> str:
    """パス参照が本番実利用(usage)、開発保守(maintenance)、対象外(other)かを判定する。"""
    if not norm_path:
        return "other"
    for pr in prod_roots:
        if norm_path.startswith(pr + "/") or norm_path == pr:
            return "usage"
    if (
        "/.gemini/config/skills4agy/plugins/" in norm_path
        or norm_path.startswith("$home/.gemini/config/skills4agy/plugins/")
        or "/.gemini/config/plugins/shared-skills/" in norm_path
        or norm_path.startswith("$home/.gemini/config/plugins/shared-skills/")
    ):
        return "usage"
    is_rel_plugin_asset = norm_path.startswith(("skills/", "rules/")) or (
        norm_path.startswith("plugins/")
        and (
            "/skills/" in norm_path
            or "/rules/" in norm_path
            or "/scripts/" in norm_path
        )
    )
    if not same_root:
        for rr in repo_roots:
            if norm_path.startswith(rr + "/") or norm_path == rr:
                return "maintenance"
        if is_rel_plugin_asset:
            return "maintenance"
    elif is_rel_plugin_asset:
        return "usage"
    return "other"


def _extract_unquoted_text(cmd_str: str) -> str:
    """シェル種別推定のため、引用符内部を空白へ置換したクォート外テキストを抽出する。"""
    out: list[str] = []
    quote: Optional[str] = None
    i = 0
    n = len(cmd_str)
    while i < n:
        ch = cmd_str[i]
        if quote is not None:
            if quote == '"' and ch == "\\" and i + 1 < n and cmd_str[i + 1] in ('"', "\\", "$", "`"):
                i += 2
                continue
            if quote == '"' and ch == "`" and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            out.append("\\")
            out.append(" ")
            i += 2
            continue
        if ch in ('"', "'"):
            quote = ch
            out.append(" ")
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _has_powershell_line_continuation(unquoted: str) -> bool:
    """クォート外テキストに POSIX コマンド置換でない PowerShell バッククォート行継続があるか判定する。"""
    in_backtick_subst = False
    for raw_line in unquoted.splitlines(keepends=True):
        if not raw_line.endswith("\n"):
            continue
        line = raw_line.rstrip("\r\n")
        i = 0
        n = len(line)
        while i < n:
            if line[i] == "`":
                if in_backtick_subst:
                    in_backtick_subst = False
                    i += 1
                    continue
                if i + 1 < n and line[i + 1] == "`":
                    i += 2
                    continue
                if i == n - 1:
                    if i >= 1 and line[i - 1] in (" ", "\t") and line[:i].strip():
                        return True
                    in_backtick_subst = True
                    i += 1
                    continue
                if i > 0 and not line[i - 1].isspace() and line[i + 1] in (" ", "\t"):
                    i += 2
                    continue
                in_backtick_subst = True
            i += 1
    return False


def _is_powershell_command(
    cmd_str: str, initial_cwd: str = "", explicit_shell: str = ""
) -> bool:
    """明示シェル・クォート外構文・作業ディレクトリから PowerShell か POSIX シェルかを判定する。"""
    if explicit_shell:
        low = explicit_shell.strip().lower()
        if any(tok in low for tok in ("powershell", "pwsh")):
            return True
        if any(tok in low for tok in ("bash", "zsh", "fish", "dash", "sh")):
            return False
    unquoted = _extract_unquoted_text(cmd_str)
    if re.search(
        r"(?i)(?:^|[;&|\r\n])\s*(?:Set-Location|Push-Location|\$env:[A-Za-z_][A-Za-z0-9_]*\s*=)",
        unquoted,
    ):
        return True
    if re.search(r"(?:^|[\s;&|])[A-Za-z]:\\", unquoted):
        return True
    if _has_powershell_line_continuation(unquoted):
        return True
    if initial_cwd:
        if re.match(r"^(?:[A-Za-z]:[\\/]|\\\\)", initial_cwd):
            return True
        if initial_cwd.startswith("/"):
            return False
    return os.name == "nt"


def _split_shell_segments(cmd_str: str, *, powershell: bool) -> list[str]:
    """クォート外の区切り文字で単純コマンド列へ分割し、状態追跡で行継続を処理する。"""
    segments: list[str] = []
    buf: list[str] = []
    quote: Optional[str] = None
    unparseable = False
    i = 0
    n = len(cmd_str)
    while i < n:
        ch = cmd_str[i]
        if quote is not None:
            if powershell:
                if quote == '"':
                    if ch == "`":
                        if i + 1 < n and cmd_str[i + 1] == "\n":
                            i += 2
                            continue
                        if i + 2 < n and cmd_str[i + 1] == "\r" and cmd_str[i + 2] == "\n":
                            i += 3
                            continue
                        if i + 1 < n:
                            buf.append(ch)
                            buf.append(cmd_str[i + 1])
                            i += 2
                            continue
                    if ch == '"' and i + 1 < n and cmd_str[i + 1] == '"':
                        buf.append('""')
                        i += 2
                        continue
                    if ch == '"':
                        quote = None
                elif quote == "'":
                    if ch == "'" and i + 1 < n and cmd_str[i + 1] == "'":
                        buf.append("''")
                        i += 2
                        continue
                    if ch == "'":
                        quote = None
            else:
                if quote == '"' and ch == "\\":
                    if i + 1 < n and cmd_str[i + 1] == "\n":
                        i += 2
                        continue
                    if i + 2 < n and cmd_str[i + 1] == "\r" and cmd_str[i + 2] == "\n":
                        i += 3
                        continue
                    if i + 1 < n and cmd_str[i + 1] in ('"', "\\", "$", "`"):
                        buf.append(ch)
                        buf.append(cmd_str[i + 1])
                        i += 2
                        continue
                if ch == quote:
                    quote = None
            buf.append(ch)
            i += 1
            continue

        if ch in ('"', "'"):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if powershell and ch == "`":
            if i + 1 < n and cmd_str[i + 1] == "\n":
                i += 2
                continue
            if i + 2 < n and cmd_str[i + 1] == "\r" and cmd_str[i + 2] == "\n":
                i += 3
                continue
            if i + 1 < n:
                buf.append(ch)
                buf.append(cmd_str[i + 1])
                i += 2
                continue
        if not powershell and ch == "\\":
            if i + 1 < n and cmd_str[i + 1] == "\n":
                i += 2
                continue
            if i + 2 < n and cmd_str[i + 1] == "\r" and cmd_str[i + 2] == "\n":
                i += 3
                continue
            if i + 1 < n:
                buf.append(ch)
                buf.append(cmd_str[i + 1])
                i += 2
                continue
        if (not powershell and ch == "`") or (
            ch == "$" and i + 1 < n and cmd_str[i + 1] in ("(", "{")
        ):
            unparseable = True
        if ch in (";", "|", "\r", "\n") or (ch == "&" and i + 1 < n and cmd_str[i + 1] == "&"):
            seg = "".join(buf).strip()
            if seg and not unparseable:
                segments.append(seg)
            buf = []
            unparseable = False
            if (ch == "&" and i + 1 < n and cmd_str[i + 1] == "&") or (
                ch == "|" and i + 1 < n and cmd_str[i + 1] == "|"
            ):
                i += 2
            else:
                i += 1
            continue
        buf.append(ch)
        i += 1

    if quote is not None:
        return segments
    tail = "".join(buf).strip()
    if tail and not unparseable:
        segments.append(tail)
    return segments


def _tokenize_segment(seg: str, *, powershell: bool) -> Optional[list[str]]:
    """単一コマンドセグメントをシェル種別に応じた引用符規則でトークン化する。"""
    tokens: list[str] = []
    buf: list[str] = []
    quote: Optional[str] = None
    has_token = False
    i = 0
    n = len(seg)
    while i < n:
        ch = seg[i]
        if quote is not None:
            if powershell:
                if quote == '"':
                    if ch == "`" and i + 1 < n:
                        buf.append(seg[i + 1])
                        i += 2
                        continue
                    if ch == '"' and i + 1 < n and seg[i + 1] == '"':
                        buf.append('"')
                        i += 2
                        continue
                    if ch == '"':
                        quote = None
                    else:
                        buf.append(ch)
                elif quote == "'":
                    if ch == "'" and i + 1 < n and seg[i + 1] == "'":
                        buf.append("'")
                        i += 2
                        continue
                    if ch == "'":
                        quote = None
                    else:
                        buf.append(ch)
            else:
                if quote == '"' and ch == "\\" and i + 1 < n and seg[i + 1] in ('"', "\\", "$", "`"):
                    buf.append(seg[i + 1])
                    i += 2
                    continue
                if ch == quote:
                    quote = None
                else:
                    buf.append(ch)
            i += 1
            continue

        if ch in ('"', "'"):
            quote = ch
            has_token = True
            i += 1
            continue
        if powershell and ch == "`" and i + 1 < n:
            buf.append(seg[i + 1])
            has_token = True
            i += 2
            continue
        if not powershell and ch == "\\" and i + 1 < n:
            buf.append(seg[i + 1])
            has_token = True
            i += 2
            continue
        if ch.isspace():
            if has_token:
                tokens.append("".join(buf))
                buf = []
                has_token = False
            i += 1
            continue
        buf.append(ch)
        has_token = True
        i += 1

    if quote is not None:
        return None
    if has_token:
        tokens.append("".join(buf))
    return tokens


def _is_abs_path_norm(norm_path: str) -> bool:
    return bool(
        norm_path.startswith("/")
        or WINDOWS_ABS_RE.match(norm_path)
        or norm_path.startswith("$home/")
    )


def _resolve_with_cwd(path_norm: str, current_cwd: str) -> Optional[str]:
    if not path_norm:
        return None
    if _is_abs_path_norm(path_norm):
        return path_norm
    if not current_cwd:
        return None
    base = current_cwd.rstrip("/")
    joined = posixpath.normpath(f"{base}/{path_norm}")
    # Windows ドライブレター "c:/..." の normpath はそのまま維持される
    return joined


def _extract_executed_python_scripts(
    cmd_str: str,
    *,
    initial_cwd: str,
    allow_unresolved_relative: bool,
    explicit_shell: str = "",
) -> list[str]:
    """run_command 文字列から python 系実行コマンドのスクリプト引数パスだけを抽出する。"""
    current_cwd = normalize_posix_lower(initial_cwd).rstrip("/") if initial_cwd else ""
    is_ps = _is_powershell_command(cmd_str, initial_cwd, explicit_shell=explicit_shell)
    results: list[str] = []
    for seg in _split_shell_segments(cmd_str, powershell=is_ps):
        tokens = _tokenize_segment(seg, powershell=is_ps)
        if not tokens:
            continue

        idx = 0
        # 先頭の環境変数代入（VAR=val / $env:VAR=val / $env:VAR = val）をスキップ
        while idx < len(tokens):
            tok = tokens[idx]
            if (
                tok.lower().startswith("$env:")
                and "=" not in tok
                and idx + 2 < len(tokens)
                and tokens[idx + 1] == "="
            ):
                idx += 3
                continue
            if POSIX_ENV_ASSIGN_RE.match(tok) or PS_ENV_ASSIGN_RE.match(tok):
                idx += 1
                continue
            break

        if idx < len(tokens) and tokens[idx] == "&":
            idx += 1
        if idx >= len(tokens):
            continue

        cmd_norm = normalize_posix_lower(tokens[idx])
        cmd_base = cmd_norm.rsplit("/", 1)[-1]

        if cmd_base in CD_COMMANDS:
            target: Optional[str] = None
            j = idx + 1
            while j < len(tokens):
                t = tokens[j]
                if t.lower() in ("-path", "-literalpath") and j + 1 < len(tokens):
                    target = tokens[j + 1]
                    break
                if not t.startswith("-"):
                    target = t
                    break
                j += 1
            if target:
                t_norm = normalize_posix_lower(target).rstrip("/")
                resolved = _resolve_with_cwd(t_norm, current_cwd)
                if resolved:
                    current_cwd = resolved
            continue

        if cmd_base not in PYTHON_EXECUTABLES:
            continue

        # Python のオプションを読み飛ばし、最初のスクリプト引数だけを取得する
        script_tok: Optional[str] = None
        j = idx + 1
        while j < len(tokens):
            arg = tokens[j]
            if arg == "--":
                if j + 1 < len(tokens):
                    script_tok = tokens[j + 1]
                break
            if arg in PYTHON_NON_SCRIPT_FLAGS:
                break
            if arg in PYTHON_VALUE_FLAGS:
                j += 2
                continue
            if arg.startswith("-"):
                j += 1
                continue
            script_tok = arg
            break

        if not script_tok:
            continue
        s_norm = normalize_posix_lower(script_tok)
        if not s_norm.endswith(".py"):
            continue
        resolved = _resolve_with_cwd(s_norm, current_cwd)
        if resolved is not None:
            results.append(resolved)
        elif allow_unresolved_relative:
            results.append(s_norm)

    return results


def _run_git(
    repo_dir: Path, *args: str, timeout: float = 10.0
) -> Optional[subprocess.CompletedProcess[str]]:
    if not repo_dir.exists():
        return None
    env = os.environ.copy()
    env["GIT_OPTIONAL_LOCKS"] = "0"
    try:
        return subprocess.run(
            [
                "git",
                "--no-optional-locks",
                "-C",
                str(repo_dir),
                "-c",
                "core.quotePath=false",
                *args,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=env,
            check=False,
            shell=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None


def _git_last_commit_info(
    repo_dir: Path, rel_paths: Sequence[str], now_dt: datetime
) -> tuple[Optional[int], Optional[str]]:
    if not rel_paths:
        return None, None
    proc = _run_git(repo_dir, "log", "-1", "--format=%cI", "--", *rel_paths)
    if proc is None or proc.returncode != 0:
        return None, None
    stamp = proc.stdout.strip()
    if not stamp:
        return None, None
    dt = try_parse_datetime(stamp)
    if dt is None:
        return None, stamp
    days = max(0, int((now_dt - dt).total_seconds() // 86400))
    return days, dt.isoformat()


def _strip_frontmatter(text: str) -> str:
    """先頭の YAML frontmatter（--- ... ---）を除いた本文文字列を返す。"""
    lines = text.splitlines(keepends=True)
    if not lines or lines[0].strip() != "---":
        return text
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            return "".join(lines[idx + 1 :])
    return text


def _compute_boilerplate_metrics(text: str) -> tuple[int, int, float]:
    """SKILL.md の (body_chars, boilerplate_chars, boilerplate_ratio) を算出する。"""
    body = _strip_frontmatter(text)
    body_chars = len(body)
    lines = body.splitlines()
    boilerplate_lines: list[str] = []
    in_boilerplate = False
    in_fence = False
    for line in lines:
        if FENCE_RE.match(line):
            in_fence = not in_fence
            if in_boilerplate:
                boilerplate_lines.append(line)
            continue
        if not in_fence and line.startswith("## "):
            in_boilerplate = any(
                line.strip() == prefix or line.startswith(prefix + " ")
                for prefix in BOILERPLATE_HEADING_PREFIXES
            )
        if in_boilerplate:
            boilerplate_lines.append(line)
    boilerplate_chars = len("\n".join(boilerplate_lines))
    ratio = round(boilerplate_chars / max(body_chars, 1), 4)
    return body_chars, boilerplate_chars, ratio


def _detect_orthogonal_delegation_hits(skill_name: str, boundary_text: str) -> list[str]:
    """## 責任範囲の境界 内の直交委譲ターゲット（隣接例外除く）を抽出する。"""
    if not boundary_text:
        return []
    exempt = ORTHOGONAL_ADJACENT_EXCEPTIONS.get(skill_name, frozenset()) | {skill_name}
    hits: set[str] = set()
    for ident in PLAIN_KEBAB_IDENT_RE.findall(boundary_text):
        if ident in ORTHOGONAL_DELEGATION_TARGETS and ident not in exempt:
            hits.add(ident)
    return sorted(hits)


def _extract_section(text: str, heading_prefix: str) -> str:
    lines = text.splitlines()
    captured: list[str] = []
    in_section = False
    for line in lines:
        if line.startswith(heading_prefix):
            in_section = True
            continue
        if in_section and (line.startswith("## ") or line.startswith("### ")):
            # 同じレベル以上の見出しで打ち切る（## の場合は ## のみ、### の場合は ## / ###）
            if heading_prefix.startswith("### ") or line.startswith("## "):
                break
        if in_section:
            captured.append(line)
    return "\n".join(captured)


def _count_structure_metrics(text: str) -> tuple[int, int]:
    """Markdown 本文の番号付きステップ数とフェンスコードブロック数を返す。"""
    steps = 0
    blocks = 0
    in_fence = False
    for line in text.splitlines():
        if FENCE_RE.match(line):
            if not in_fence:
                blocks += 1
            in_fence = not in_fence
            continue
        if not in_fence and NUMBERED_STEP_RE.match(line):
            steps += 1
    return steps, blocks


def _extract_argparse_flags(py_path: Path) -> set[str]:
    """Python スクリプトの AST から add_argument で定義された --flag を抽出する。"""
    return argparse_flag_audit.extract_argparse_flags(py_path)


def _strip_quoted_arg_values(text: str) -> str:
    """フラグ値（例: --command "git push --force"）内部の誤検出を防ぐためクォート内を除去する。"""
    return argparse_flag_audit.strip_quoted_arg_values(text)


def _extract_doc_flags_by_script(
    skill_dir: Path, script_names: set[str]
) -> dict[str, set[str]]:
    """スキル文書内のスクリプト呼び出し行に紐づく --flag 記載をスクリプト単位で抽出する。"""
    return argparse_flag_audit.extract_doc_flags_by_script(
        sorted(skill_dir.rglob("*.md")), script_names
    )


def _count_ast_tests(test_path: Path) -> int:
    """テストファイル内の def test_* メソッド・関数数を AST で数える。"""
    try:
        source = test_path.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(source, filename=str(test_path))
    except (OSError, SyntaxError):
        return 0
    count = 0
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.name.startswith("test_"):
                count += 1
    return count


def _extract_imports(py_path: Path) -> set[str]:
    """Python スクリプトのトップレベル import モジュール名集合を返す。"""
    try:
        source = py_path.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(source, filename=str(py_path))
    except (OSError, SyntaxError):
        return set()
    mods: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                mods.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            mods.add(node.module.split(".", 1)[0])
    return mods


def _collect_single_skill(
    skill_dir: Path,
    *,
    repo_root: Path,
    git_rel_path: str,
    now_dt: datetime,
    use_git: bool,
) -> Optional[SkillInventory]:
    skill_md = skill_dir / "SKILL.md"
    if not skill_md.is_file():
        return None
    text = skill_md.read_text(encoding="utf-8", errors="replace")
    fm = parse_frontmatter(text) or {}
    desc = str(fm.get("description") or "")
    body_lines = len(text.splitlines())
    boundary_text = _extract_section(text, "## 責任範囲の境界")
    body_chars, boilerplate_chars, boilerplate_ratio = _compute_boilerplate_metrics(text)
    orthogonal_hits = _detect_orthogonal_delegation_hits(skill_dir.name, boundary_text)
    steps, blocks = _count_structure_metrics(text)
    stamps = sorted(set(VERSION_STAMP_RE.findall(text)))

    scripts_dir = skill_dir / "scripts"
    non_tests: list[Path] = []
    tests: list[Path] = []
    if scripts_dir.is_dir():
        for py in sorted(scripts_dir.glob("*.py")):
            if py.name.startswith("test_"):
                tests.append(py)
            else:
                non_tests.append(py)

    # プラグイン直下の共有 Decision 1 CLI（scripts/decision1/run_decisions.py）を
    # 紐づくスキルの実装スクリプトとして計上する
    if skill_dir.parent.name == "skills":
        plugin_dir = skill_dir.parent.parent
        if PLUGIN_DECISION1_SKILL_MAP.get(plugin_dir.name) == skill_dir.name:
            shared_runner = plugin_dir / "scripts" / "decision1" / "run_decisions.py"
            if shared_runner.is_file() and shared_runner not in non_tests:
                non_tests.append(shared_runner)

    test_count = sum(_count_ast_tests(tp) for tp in tests)
    impl_flags_by_script: dict[str, set[str]] = {}
    all_impl_flags: set[str] = set()
    for sp in non_tests:
        sflags = _extract_argparse_flags(sp)
        impl_flags_by_script[sp.name] = sflags
        all_impl_flags.update(sflags)
    doc_flags_by_script = _extract_doc_flags_by_script(
        skill_dir, {sp.name for sp in non_tests}
    )
    doc_only_list: list[str] = []
    for sname, dflags in sorted(doc_flags_by_script.items()):
        # argparse の既定ヘルプフラグは文書記載を許容する
        allowed = impl_flags_by_script.get(sname, set()) | {"--help"}
        for fl in sorted(dflags):
            if fl not in allowed:
                doc_only_list.append(f"{sname}:{fl}")
    doc_only = doc_only_list
    impl_flags = all_impl_flags

    staleness_days: Optional[int] = None
    last_commit_iso: Optional[str] = None
    if use_git:
        staleness_days, last_commit_iso = _git_last_commit_info(
            repo_root, [git_rel_path], now_dt
        )

    return SkillInventory(
        name=skill_dir.name,
        desc_chars=len(desc),
        body_lines=body_lines,
        description=desc,
        boundary_text=boundary_text,
        non_test_scripts=non_tests,
        test_files=tests,
        test_count=test_count,
        numbered_steps=steps,
        code_blocks=blocks,
        version_stamps=stamps,
        staleness_days=staleness_days,
        last_commit_iso=last_commit_iso,
        doc_only_flags=doc_only,
        implemented_flags=sorted(impl_flags),
        body_chars=body_chars,
        boilerplate_chars=boilerplate_chars,
        boilerplate_ratio=boilerplate_ratio,
        orthogonal_delegation_hits=orthogonal_hits,
    )


def _collect_single_rule(
    rule_path: Path,
    *,
    repo_root: Path,
    git_rel_path: str,
    now_dt: datetime,
    use_git: bool,
) -> Optional[RuleInventory]:
    if rule_path.stem in IGNORED_RULE_STEMS:
        return None
    text = rule_path.read_text(encoding="utf-8", errors="replace")
    fm = parse_frontmatter(text) or {}
    desc = str(fm.get("description") or "")
    staleness_days: Optional[int] = None
    last_commit_iso: Optional[str] = None
    if use_git:
        staleness_days, last_commit_iso = _git_last_commit_info(
            repo_root, [git_rel_path], now_dt
        )
    return RuleInventory(
        name=rule_path.stem,
        desc_chars=len(desc),
        body_lines=len(text.splitlines()),
        description=desc,
        body_text=text,
        staleness_days=staleness_days,
        last_commit_iso=last_commit_iso,
    )


def _iter_plugin_roots_for_inventory(repo_root: Path) -> list[Path]:
    plugins = discover_plugins(repo_root)
    if plugins:
        return plugins
    plugins_dir = repo_root / "plugins"
    if plugins_dir.is_dir():
        return sorted(
            (p for p in plugins_dir.iterdir() if p.is_dir() and not p.name.startswith(".")),
            key=lambda p: p.name,
        )
    return []


def collect_inventory(
    repo_root: Path, *, now_dt: datetime, use_git: bool
) -> tuple[list[SkillInventory], list[RuleInventory], dict[str, Any]]:
    """リポジトリのスキル、条件ルール、AGENTS.md 構造を収集する。"""
    skills: list[SkillInventory] = []
    rules: list[RuleInventory] = []

    plugin_roots = _iter_plugin_roots_for_inventory(repo_root)
    if plugin_roots:
        for plugin_dir in plugin_roots:
            skills_dir = plugin_dir / "skills"
            if skills_dir.is_dir():
                for skill_dir in sorted(p for p in skills_dir.iterdir() if p.is_dir()):
                    item = _collect_single_skill(
                        skill_dir,
                        repo_root=repo_root,
                        git_rel_path=f"plugins/{plugin_dir.name}/skills/{skill_dir.name}",
                        now_dt=now_dt,
                        use_git=use_git,
                    )
                    if item is not None:
                        skills.append(item)
            rules_dir = plugin_dir / "rules"
            if rules_dir.is_dir():
                for rule_path in sorted(rules_dir.glob("*.md")):
                    r_item = _collect_single_rule(
                        rule_path,
                        repo_root=repo_root,
                        git_rel_path=f"plugins/{plugin_dir.name}/rules/{rule_path.name}",
                        now_dt=now_dt,
                        use_git=use_git,
                    )
                    if r_item is not None:
                        rules.append(r_item)
        skills.sort(key=lambda s: s.name)
        rules.sort(key=lambda r: r.name)
    else:
        skills_dir = repo_root / "skills"
        if skills_dir.is_dir():
            for skill_dir in sorted(p for p in skills_dir.iterdir() if p.is_dir()):
                item = _collect_single_skill(
                    skill_dir,
                    repo_root=repo_root,
                    git_rel_path=f"skills/{skill_dir.name}",
                    now_dt=now_dt,
                    use_git=use_git,
                )
                if item is not None:
                    skills.append(item)

        rules_dir = repo_root / "rules"
        if rules_dir.is_dir():
            for rule_path in sorted(rules_dir.glob("*.md")):
                r_item = _collect_single_rule(
                    rule_path,
                    repo_root=repo_root,
                    git_rel_path=f"rules/{rule_path.name}",
                    now_dt=now_dt,
                    use_git=use_git,
                )
                if r_item is not None:
                    rules.append(r_item)

    agents_info = _inspect_agents_md(repo_root)
    return skills, rules, agents_info


def _inspect_agents_md(repo_root: Path) -> dict[str, Any]:
    candidates = [
        repo_root / "plugins" / "agy-core" / AGENTS_MD_PATH,
        repo_root / AGENTS_MD_PATH,
        repo_root / "AGENTS.md",
    ]
    path = next((cand for cand in candidates if cand.is_file()), None)
    if path is None:
        return {"exists": False, "path": None, "chars": 0, "lines": 0, "oversized_sections": []}
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    section: Optional[str] = None
    body_lines = 0
    oversized: list[dict[str, Any]] = []
    for line in lines + ["## END"]:
        if line.startswith("## "):
            if section is not None and body_lines > AGENTS_SECTION_LINE_LIMIT:
                oversized.append({"section": section, "lines": body_lines})
            section = line[3:].strip()
            body_lines = 0
        elif section is not None and line.strip():
            body_lines += 1
    return {
        "exists": True,
        "path": path.relative_to(repo_root).as_posix(),
        "chars": len(text),
        "lines": len(lines),
        "oversized_sections": oversized,
    }


def _strip_quotes(token: str) -> str:
    if len(token) >= 2 and token[0] == token[-1] and token[0] in ("'", '"'):
        return token[1:-1]
    return token


def _is_pretool_fallback_event(content: str) -> bool:
    """content がソースコード表示・diff・grep・仕様引用ではなく実フックフォールバック通知かを判定する。"""
    if PRETOOL_FALLBACK_MARKER not in content or "test_pretool_guard" in content:
        return False
    if content.lstrip().startswith("Showing lines "):
        return False
    for line in content.splitlines():
        if PRETOOL_FALLBACK_MARKER not in line:
            continue
        if FALLBACK_SOURCE_LINE_RE.search(line):
            continue
        return True
    return False


def _normalize_fallback_command(cmd_str: str) -> str:
    """フォールバック発生時の直前 run_command を秘密マスク済み先頭コマンド形式へ正規化する。"""
    if not cmd_str or not cmd_str.strip():
        return "<unknown>"
    masked = FALLBACK_SECRET_RE.sub("<REDACTED>", cmd_str)
    masked = FALLBACK_KV_SECRET_RE.sub(r"\1<REDACTED>", masked)
    for seg in FALLBACK_CMD_SPLIT_RE.split(masked):
        seg = seg.strip()
        if not seg:
            continue
        try:
            tokens = shlex.split(seg, posix=False)
        except ValueError:
            tokens = seg.split()
        idx = 0
        while idx < len(tokens):
            tok = _strip_quotes(tokens[idx]).strip()
            if not tok or POSIX_ENV_ASSIGN_RE.match(tok) or PS_ENV_ASSIGN_RE.match(tok):
                idx += 1
                continue
            break
        if idx >= len(tokens):
            continue

        raw_exe = _strip_quotes(tokens[idx]).strip()
        if raw_exe in ("&", ".") and idx + 1 < len(tokens):
            idx += 1
            raw_exe = _strip_quotes(tokens[idx]).strip()
        exe_base = raw_exe.replace("\\", "/").rsplit("/", 1)[-1].lower()
        for ext in (".exe", ".cmd", ".bat", ".ps1"):
            if exe_base.endswith(ext):
                exe_base = exe_base[: -len(ext)]
                break
        if not exe_base:
            continue
        if exe_base in CD_COMMANDS:
            continue

        rest = [_strip_quotes(t).strip() for t in tokens[idx + 1 :]]
        if exe_base in ("python", "python3", "py"):
            j = 0
            while j < len(rest):
                t = rest[j]
                if not t:
                    j += 1
                    continue
                if t in PYTHON_VALUE_FLAGS:
                    j += 2
                    continue
                if t == "-m" and j + 1 < len(rest):
                    mod_name = rest[j + 1]
                    if re.fullmatch(r"[A-Za-z0-9_.-]{1,40}", mod_name):
                        return f"python -m {mod_name}"
                    return "python -m"
                if t == "-c":
                    return "python -c"
                if t.startswith("-"):
                    j += 1
                    continue
                if t.lower().endswith(".py"):
                    script_name = t.replace("\\", "/").rsplit("/", 1)[-1]
                    return f"python {script_name[:48]}"
                break
            return "python"

        if exe_base in FALLBACK_SUBCOMMAND_EXES:
            j = 0
            while j < len(rest):
                t = rest[j]
                if not t:
                    j += 1
                    continue
                if exe_base == "git" and t in ("-C", "-c", "--git-dir", "--work-tree"):
                    j += 2
                    continue
                if t.startswith("-"):
                    j += 1
                    continue
                if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,31}", t):
                    return f"{exe_base} {t.lower()}"
                break
            return exe_base

        return exe_base[:48]

    return "<unknown>"


def scan_transcripts(
    *,
    app_data_dir: Path,
    prod_root: Path,
    repo_root: Path,
    repo_root_aliases: Sequence[Path] = (),
    prod_root_aliases: Sequence[Path] = (),
    now_dt: datetime,
    days: int,
    window_days: int,
) -> dict[str, Any]:
    """ローカルの transcript.jsonl を走査して利用実績とフックフォールバックを集計する。"""
    brain_dir = app_data_dir / "brain"
    prod_roots = _path_roots(prod_root, *prod_root_aliases)
    repo_roots = _path_roots(repo_root, *repo_root_aliases)
    same_root = bool(set(prod_roots) & set(repo_roots))

    cutoff_short = now_dt - timedelta(days=days)
    cutoff_window = now_dt - timedelta(days=window_days)

    skill_usage: dict[str, UsageCounter] = defaultdict(UsageCounter)
    rule_usage: dict[str, UsageCounter] = defaultdict(UsageCounter)
    total_transcripts = 0
    unreadable_transcripts = 0
    recent_sessions_7d: set[str] = set()
    recent_sessions_28d: set[str] = set()
    malformed_lines = 0
    hook_fallback_7d = 0
    hook_fallback_28d = 0
    fallback_cmd_counts_7d: Counter[str] = Counter()
    fallback_cmd_counts_28d: Counter[str] = Counter()

    if not brain_dir.is_dir():
        return {
            "brain_dir_exists": False,
            "usage_status": "unavailable_no_brain_dir",
            "usage_complete": False,
            "total_transcripts": 0,
            "unreadable_transcripts": 0,
            "active_sessions_7d": 0,
            "active_sessions_28d": 0,
            "malformed_lines": 0,
            "skill_usage": skill_usage,
            "rule_usage": rule_usage,
            "pretool_fallback_7d": 0,
            "pretool_fallback_28d": 0,
            "pretool_fallback_top_commands": [],
        }

    transcripts = sorted(brain_dir.glob("*/.system_generated/logs/transcript.jsonl"))
    if not transcripts:
        return {
            "brain_dir_exists": True,
            "usage_status": "unavailable_no_transcripts",
            "usage_complete": False,
            "total_transcripts": 0,
            "unreadable_transcripts": 0,
            "active_sessions_7d": 0,
            "active_sessions_28d": 0,
            "malformed_lines": 0,
            "skill_usage": skill_usage,
            "rule_usage": rule_usage,
            "pretool_fallback_7d": 0,
            "pretool_fallback_28d": 0,
            "pretool_fallback_top_commands": [],
        }

    for tp in transcripts:
        total_transcripts += 1
        session_id = tp.parents[2].name
        try:
            fallback_dt = datetime.fromtimestamp(tp.stat().st_mtime, tz=timezone.utc)
        except OSError:
            fallback_dt = now_dt

        try:
            fh = tp.open("r", encoding="utf-8", errors="replace")
        except OSError:
            unreadable_transcripts += 1
            continue

        with fh:
            pending_tool_calls: list[tuple[str, str]] = []
            pending_tc_idx = 0
            last_run_command = ""
            for raw_line in fh:
                stripped = raw_line.strip()
                if not stripped:
                    continue
                try:
                    obj = json.loads(stripped)
                except json.JSONDecodeError:
                    malformed_lines += 1
                    continue
                if not isinstance(obj, dict):
                    malformed_lines += 1
                    continue

                step_dt = try_parse_datetime(obj.get("created_at")) or fallback_dt
                # audit_context_metrics.py の --until と同じ半開区間 [cutoff, now_dt) に揃える
                if step_dt >= now_dt:
                    continue
                in_28d = step_dt >= cutoff_window
                in_7d = step_dt >= cutoff_short
                if in_28d:
                    recent_sessions_28d.add(session_id)
                if in_7d:
                    recent_sessions_7d.add(session_id)

                step_type = obj.get("type")
                if step_type in ("GENERIC", "SYSTEM_MESSAGE"):
                    allow_fallback_check = True
                    matched_cmd = ""
                    if step_type == "GENERIC":
                        if pending_tc_idx < len(pending_tool_calls):
                            matched_name, matched_val = pending_tool_calls[pending_tc_idx]
                            pending_tc_idx += 1
                            if matched_name == "run_command":
                                matched_cmd = matched_val
                            else:
                                # read_file 等 run_command 以外のツール結果はフックフォールバック対象外
                                allow_fallback_check = False
                        else:
                            matched_cmd = ""
                    else:
                        # SYSTEM_MESSAGE は直前ターンの run_command のみ帰属（非該当時は <unattributed>）
                        matched_cmd = last_run_command
                        last_run_command = ""

                    content = obj.get("content")
                    if (
                        allow_fallback_check
                        and isinstance(content, str)
                        and _is_pretool_fallback_event(content)
                    ):
                        norm_fb_cmd = (
                            _normalize_fallback_command(matched_cmd)
                            if matched_cmd.strip()
                            else "<unattributed>"
                        )
                        if in_28d:
                            hook_fallback_28d += 1
                            fallback_cmd_counts_28d[norm_fb_cmd] += 1
                        if in_7d:
                            hook_fallback_7d += 1
                            fallback_cmd_counts_7d[norm_fb_cmd] += 1

                if step_type != "PLANNER_RESPONSE":
                    continue

                tcs = obj.get("tool_calls")
                if not isinstance(tcs, list):
                    continue

                pending_tool_calls = []
                pending_tc_idx = 0
                last_run_command = ""
                for tc in tcs:
                    if not isinstance(tc, dict):
                        continue
                    tool_name = str(tc.get("name") or "")
                    args = tc.get("args")
                    if args is None:
                        args = tc.get("arguments")
                    args = decode_tool_arg(args)
                    if not isinstance(args, dict):
                        pending_tool_calls.append((tool_name, ""))
                        continue

                    if tool_name == "run_command":
                        raw_cmd_preview = args.get("CommandLine") or args.get("command") or ""
                        cmd_preview = str(decode_tool_arg(raw_cmd_preview) or "")
                        pending_tool_calls.append((tool_name, cmd_preview))
                        if cmd_preview:
                            last_run_command = cmd_preview
                    else:
                        pending_tool_calls.append((tool_name, ""))

                    if tool_name in ("read_file", "view_file"):
                        raw_p = (
                            args.get("Path")
                            or args.get("AbsolutePath")
                            or args.get("path")
                        )
                        norm_p = normalize_posix_lower(raw_p)
                        origin = _classify_path_origin(
                            norm_p,
                            prod_roots=prod_roots,
                            repo_roots=repo_roots,
                            same_root=same_root,
                        )
                        if origin == "other":
                            continue

                        ms = SKILL_PATH_RE.search(norm_p)
                        if ms:
                            sname = ms.group(1)
                            tail = ms.group(2)
                            counter = skill_usage[sname]
                            if origin == "maintenance":
                                if in_28d:
                                    counter.maintenance_touches_28d += 1
                            else:
                                _record_skill_read(
                                    counter,
                                    tail=tail,
                                    session_id=session_id,
                                    step_dt=step_dt,
                                    in_7d=in_7d,
                                    in_28d=in_28d,
                                )
                            continue

                        mr = RULE_PATH_RE.search(norm_p)
                        if mr:
                            rname = mr.group(1)
                            if rname.upper() in IGNORED_RULE_STEMS:
                                continue
                            counter = rule_usage[rname]
                            if origin == "maintenance":
                                if in_28d:
                                    counter.maintenance_touches_28d += 1
                            else:
                                _record_rule_read(
                                    counter,
                                    session_id=session_id,
                                    step_dt=step_dt,
                                    in_7d=in_7d,
                                    in_28d=in_28d,
                                )

                    elif tool_name == "run_command":
                        raw_cmd = args.get("CommandLine") or args.get("command") or ""
                        cmd_str = str(decode_tool_arg(raw_cmd) or "")
                        if not cmd_str:
                            continue
                        raw_cwd = args.get("Cwd") or args.get("cwd") or ""
                        initial_cwd = str(decode_tool_arg(raw_cwd) or "")
                        raw_shell = args.get("Shell") or args.get("shell") or ""
                        explicit_shell = str(decode_tool_arg(raw_shell) or "")
                        executed_paths = _extract_executed_python_scripts(
                            cmd_str,
                            initial_cwd=initial_cwd,
                            allow_unresolved_relative=same_root,
                            explicit_shell=explicit_shell,
                        )
                        seen_in_call: set[tuple[str, str, str]] = set()
                        for full_tok in executed_paths:
                            m = SKILL_SCRIPT_TAIL_RE.search(full_tok)
                            if m:
                                sname, script_name = m.group(1), m.group(2)
                            else:
                                dm = PLUGIN_DECISION1_SCRIPT_RE.search(full_tok)
                                if not dm:
                                    continue
                                sname = PLUGIN_DECISION1_SKILL_MAP[dm.group(1).lower()]
                                script_name = dm.group(2)
                            origin = _classify_path_origin(
                                full_tok,
                                prod_roots=prod_roots,
                                repo_roots=repo_roots,
                                same_root=same_root,
                            )
                            if origin == "other":
                                continue
                            if script_name.startswith("test_"):
                                if in_28d:
                                    skill_usage[sname].maintenance_touches_28d += 1
                                continue
                            key = (origin, sname, script_name)
                            if key in seen_in_call:
                                continue
                            seen_in_call.add(key)
                            counter = skill_usage[sname]
                            if origin == "maintenance":
                                if in_28d:
                                    counter.maintenance_touches_28d += 1
                            else:
                                _record_script_run(
                                    counter,
                                    session_id=session_id,
                                    step_dt=step_dt,
                                    in_7d=in_7d,
                                    in_28d=in_28d,
                                )

    top_fallback_commands = [
        {
            "command": cmd,
            "count_28d": cnt,
            "count_7d": fallback_cmd_counts_7d.get(cmd, 0),
        }
        for cmd, cnt in sorted(
            fallback_cmd_counts_28d.items(), key=lambda kv: (-kv[1], kv[0])
        )[:10]
    ]

    usage_status = "partial_read_errors" if unreadable_transcripts > 0 else "ok"
    return {
        "brain_dir_exists": True,
        "usage_status": usage_status,
        "usage_complete": usage_status == "ok",
        "total_transcripts": total_transcripts,
        "unreadable_transcripts": unreadable_transcripts,
        "active_sessions_7d": len(recent_sessions_7d),
        "active_sessions_28d": len(recent_sessions_28d),
        "malformed_lines": malformed_lines,
        "skill_usage": skill_usage,
        "rule_usage": rule_usage,
        "pretool_fallback_7d": hook_fallback_7d,
        "pretool_fallback_28d": hook_fallback_28d,
        "pretool_fallback_top_commands": top_fallback_commands,
    }


def _record_skill_read(
    counter: UsageCounter,
    *,
    tail: str,
    session_id: str,
    step_dt: datetime,
    in_7d: bool,
    in_28d: bool,
) -> None:
    is_skill_md = tail == "skill.md"
    if in_28d:
        if is_skill_md:
            counter.skill_md_reads_28d += 1
        else:
            counter.aux_reads_28d += 1
        counter.sessions_28d.add(session_id)
    if in_7d:
        if is_skill_md:
            counter.skill_md_reads_7d += 1
        else:
            counter.aux_reads_7d += 1
        counter.sessions_7d.add(session_id)
    if counter.last_used_dt is None or step_dt > counter.last_used_dt:
        counter.last_used_dt = step_dt


def _record_rule_read(
    counter: UsageCounter,
    *,
    session_id: str,
    step_dt: datetime,
    in_7d: bool,
    in_28d: bool,
) -> None:
    if in_28d:
        counter.rule_reads_28d += 1
        counter.sessions_28d.add(session_id)
    if in_7d:
        counter.rule_reads_7d += 1
        counter.sessions_7d.add(session_id)
    if counter.last_used_dt is None or step_dt > counter.last_used_dt:
        counter.last_used_dt = step_dt


def _record_script_run(
    counter: UsageCounter,
    *,
    session_id: str,
    step_dt: datetime,
    in_7d: bool,
    in_28d: bool,
) -> None:
    if in_28d:
        counter.script_runs_28d += 1
        counter.sessions_28d.add(session_id)
    if in_7d:
        counter.script_runs_7d += 1
        counter.sessions_7d.add(session_id)
    if counter.last_used_dt is None or step_dt > counter.last_used_dt:
        counter.last_used_dt = step_dt


def _tokenize_description(text: str) -> set[str]:
    tokens: set[str] = set()
    lower = text.lower()
    for chunk in JAPANESE_CHUNK_RE.findall(lower):
        for i in range(len(chunk) - 1):
            tokens.add(chunk[i : i + 2])
    for tok in ASCII_TOKEN_RE.findall(lower):
        if tok not in STOPWORDS_ASCII:
            tokens.add(tok)
    return tokens


def analyze_boundaries_and_conflicts(
    skills: Sequence[SkillInventory],
    rules: Sequence[RuleInventory],
    *,
    plugin_names: Iterable[str] | None = None,
) -> dict[str, Any]:
    """委譲リンク切れと description 語彙重複ペアを検出する。"""
    known_names = (
        {s.name for s in skills}
        | {r.name for r in rules}
        | set(plugin_names or ())
        | BUILTIN_SKILL_NAMES
        | KNOWN_TOOL_OR_MODEL_NAMES
    )
    dangling: list[dict[str, str]] = []

    def scan_text(source_label: str, text: str) -> None:
        if not text:
            return
        for line in text.splitlines():
            if not any(hint in line for hint in REF_CONTEXT_HINTS):
                continue
            for m in BACKTICK_IDENT_RE.finditer(line):
                cand = m.group(1)
                if "-" not in cand and "_" not in cand:
                    continue
                if "_" in cand and "-" not in cand:
                    # snake_case 識別子（line_idx 等のコード変数参照）をリンク切れ候補から除外
                    continue
                if cand.endswith((".py", ".md", ".json", ".yml", ".yaml", ".txt")):
                    continue
                if cand.startswith(("test_", "pretool_", "check_", "run_")):
                    continue
                # 文脈ヒント語が同一行にある、または近傍にある場合に限り未知スキル名候補として検出
                ctx_slice = line[max(0, m.start() - 20) : min(len(line), m.end() + 25)]
                if any(hint in ctx_slice for hint in REF_CONTEXT_HINTS):
                    if cand not in known_names:
                        dangling.append({"source": source_label, "target": cand})

    for s in skills:
        scan_text(f"skill:{s.name}:description", s.description)
        scan_text(f"skill:{s.name}:boundary", s.boundary_text)
    for r in rules:
        scan_text(f"rule:{r.name}:description", r.description)
        scan_text(f"rule:{r.name}:body", r.body_text)

    # 重複削除
    seen_dangling: set[tuple[str, str]] = set()
    unique_dangling: list[dict[str, str]] = []
    for item in dangling:
        key = (item["source"], item["target"])
        if key not in seen_dangling:
            seen_dangling.add(key)
            unique_dangling.append(item)

    # description 語彙 Jaccard 類似度（スキル同士＋ルール同士＋クロス）
    entries: list[tuple[str, set[str]]] = []
    for s in skills:
        entries.append((f"skill:{s.name}", _tokenize_description(s.description)))
    for r in rules:
        entries.append((f"rule:{r.name}", _tokenize_description(r.description)))

    overlaps: list[dict[str, Any]] = []
    for i in range(len(entries)):
        name_a, tok_a = entries[i]
        if not tok_a:
            continue
        for j in range(i + 1, len(entries)):
            name_b, tok_b = entries[j]
            if not tok_b:
                continue
            union = tok_a | tok_b
            if not union:
                continue
            jaccard = len(tok_a & tok_b) / len(union)
            if jaccard >= 0.12:
                overlaps.append(
                    {
                        "pair": [name_a, name_b],
                        "jaccard": round(jaccard, 3),
                    }
                )
    overlaps.sort(key=lambda x: (-x["jaccard"], x["pair"][0], x["pair"][1]))
    return {
        "dangling_references": unique_dangling,
        "top_description_overlaps": overlaps[:8],
    }


def analyze_coupling_and_hooks(
    repo_root: Path,
    skills: Sequence[SkillInventory],
    *,
    pretool_fallback_7d: int,
    pretool_fallback_28d: int,
    pretool_fallback_top_commands: Sequence[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """スキル間の非テストスクリプト import 結合と hooks.json 設定を解析する。"""
    module_owners: dict[str, list[str]] = defaultdict(list)
    for s in skills:
        for sp in s.non_test_scripts:
            # プラグイン直下の共有 Decision 1 ランタイムはスキル固有モジュールとして登録しない
            if sp.parent.name == "decision1":
                continue
            module_owners[sp.stem].append(s.name)

    cross_edges: list[dict[str, str]] = []
    for s in skills:
        for sp in s.non_test_scripts:
            if sp.parent.name == "decision1":
                continue
            imported = _extract_imports(sp)
            for mod in sorted(imported):
                owners = [o for o in module_owners.get(mod, []) if o != s.name]
                for target_skill in owners:
                    cross_edges.append(
                        {
                            "from_skill": s.name,
                            "from_script": sp.name,
                            "to_skill": target_skill,
                            "module": mod,
                        }
                    )

    plugin_roots = _iter_plugin_roots_for_inventory(repo_root)
    if plugin_roots:
        hooks_paths = [p / HOOKS_JSON_PATH for p in plugin_roots if (p / HOOKS_JSON_PATH).is_file()]
    else:
        legacy_hooks = repo_root / HOOKS_JSON_PATH
        hooks_paths = [legacy_hooks] if legacy_hooks.is_file() else []

    hooks_summary: list[dict[str, Any]] = []
    hooks_error: Optional[str] = None
    for hooks_path in hooks_paths:
        try:
            raw = json.loads(hooks_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                for hook_name, hook_cfg in sorted(raw.items()):
                    if not isinstance(hook_cfg, dict):
                        continue
                    enabled = bool(hook_cfg.get("enabled", True))
                    timeouts: list[int] = []
                    commands: list[str] = []
                    events: list[str] = []
                    for ev in MATCHER_HOOK_EVENTS:
                        groups = hook_cfg.get(ev)
                        if isinstance(groups, list) and groups:
                            events.append(ev)
                            for grp in groups:
                                if not isinstance(grp, dict):
                                    continue
                                for h in grp.get("hooks") or []:
                                    if isinstance(h, dict):
                                        if isinstance(h.get("command"), str):
                                            commands.append(h["command"])
                                        t = h.get("timeout")
                                        if isinstance(t, int) and not isinstance(t, bool):
                                            timeouts.append(t)
                    for ev in FLAT_HOOK_EVENTS:
                        handlers = hook_cfg.get(ev)
                        if isinstance(handlers, list) and handlers:
                            events.append(ev)
                            for h in handlers:
                                if isinstance(h, dict):
                                    if isinstance(h.get("command"), str):
                                        commands.append(h["command"])
                                    t = h.get("timeout")
                                    if isinstance(t, int) and not isinstance(t, bool):
                                        timeouts.append(t)
                    hooks_summary.append(
                        {
                            "name": hook_name,
                            "enabled": enabled,
                            "events": events,
                            "timeouts": timeouts,
                            "commands": commands,
                        }
                    )
        except (OSError, json.JSONDecodeError) as exc:
            hooks_error = str(exc)

    hook_rule_overlap_hints, hook_rule_overlap_allowed = _classify_hook_rule_overlaps(
        repo_root, hooks_summary
    )

    return {
        "cross_skill_imports": cross_edges,
        "hooks_exists": bool(hooks_paths),
        "hooks": hooks_summary,
        "hooks_error": hooks_error,
        "hook_rule_overlap_hints": hook_rule_overlap_hints,
        "hook_rule_overlap_allowed": hook_rule_overlap_allowed,
        "pretool_fallback_7d": pretool_fallback_7d,
        "pretool_fallback_28d": pretool_fallback_28d,
        "pretool_fallback_top_commands": list(pretool_fallback_top_commands or ()),
    }


def _extract_hook_script_names(commands: Sequence[str]) -> list[str]:
    names: list[str] = []
    for cmd in commands:
        for m in re.finditer(r"([A-Za-z0-9_.-]+\.py)\b", cmd):
            bn = m.group(1).rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
            if bn not in names:
                names.append(bn)
    return names


def _classify_hook_rule_overlaps(
    repo_root: Path, hooks_summary: Sequence[dict[str, Any]]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """enabled: true のフックと AGENTS.md / rules/*.md の二重記載候補を未確認と既知許容例へ分離する。"""
    active_scripts: list[tuple[str, str]] = []
    for h in hooks_summary:
        if not h.get("enabled", False):
            continue
        hname = str(h.get("name") or "")
        for sname in _extract_hook_script_names(h.get("commands") or ()):
            if sname in HOOK_RULE_OVERLAP_KEYWORDS:
                active_scripts.append((hname, sname))
    if not active_scripts:
        return [], []

    rule_files: list[Path] = []
    plugin_roots = _iter_plugin_roots_for_inventory(repo_root)
    if plugin_roots:
        for pr in plugin_roots:
            rules_dir = pr / "rules"
            if rules_dir.is_dir():
                rule_files.extend(sorted(rules_dir.glob("*.md")))
    else:
        rules_dir = repo_root / "rules"
        if rules_dir.is_dir():
            rule_files.extend(sorted(rules_dir.glob("*.md")))
        agents_md = repo_root / "AGENTS.md"
        if agents_md.is_file():
            rule_files.append(agents_md)

    hints: list[dict[str, Any]] = []
    allowed: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int, str]] = set()
    for rf in rule_files:
        try:
            rel = rf.relative_to(repo_root).as_posix()
            lines = rf.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for hook_name, script_name in active_scripts:
            keywords = HOOK_RULE_OVERLAP_KEYWORDS[script_name]
            for line_no, line in enumerate(lines, start=1):
                low_line = line.lower()
                for kw in keywords:
                    if kw.lower() in low_line:
                        key = (script_name, rel, line_no, kw)
                        if key not in seen:
                            seen.add(key)
                            entry: dict[str, Any] = {
                                "hook": hook_name,
                                "script": script_name,
                                "file": rel,
                                "line": line_no,
                                "keyword": kw,
                            }
                            exc_reason = HOOK_RULE_OVERLAP_EXCEPTIONS.get(
                                (script_name, rel, kw)
                            )
                            if exc_reason is not None:
                                entry["reason"] = exc_reason
                                allowed.append(entry)
                            else:
                                hints.append(entry)
    return hints, allowed


def _detect_hook_rule_overlap_hints(
    repo_root: Path, hooks_summary: Sequence[dict[str, Any]]
) -> list[dict[str, Any]]:
    """enabled: true のフックと AGENTS.md / rules/*.md の未確認二重記載候補のみを返す（後方互換ラッパー）。"""
    hints, _ = _classify_hook_rule_overlaps(repo_root, hooks_summary)
    return hints


def _discover_registered_entry_names(
    repo_root: Path,
) -> tuple[set[str], set[str], set[str]]:
    """リポジトリ内の登録済み (skill 名, rule 名, plugin 名) 集合を返す。"""
    skills: set[str] = set()
    rules: set[str] = set()
    plugins: set[str] = set()
    plugin_roots = _iter_plugin_roots_for_inventory(repo_root)
    if plugin_roots:
        for pr in plugin_roots:
            plugins.add(pr.name)
            s_dir = pr / "skills"
            if s_dir.is_dir():
                for sd in s_dir.iterdir():
                    if sd.is_dir() and (sd / "SKILL.md").is_file():
                        skills.add(sd.name)
            r_dir = pr / "rules"
            if r_dir.is_dir():
                for rf in r_dir.glob("*.md"):
                    if rf.stem not in IGNORED_RULE_STEMS:
                        rules.add(rf.stem)
    else:
        s_dir = repo_root / "skills"
        if s_dir.is_dir():
            for sd in s_dir.iterdir():
                if sd.is_dir() and (sd / "SKILL.md").is_file():
                    skills.add(sd.name)
        r_dir = repo_root / "rules"
        if r_dir.is_dir():
            for rf in r_dir.glob("*.md"):
                if rf.stem not in IGNORED_RULE_STEMS:
                    rules.add(rf.stem)
    return skills, rules, plugins


def check_doc_hygiene_blind_spots(
    repo_root: Path,
    *,
    known_skills: Optional[set[str]] = None,
    known_rules: Optional[set[str]] = None,
    known_plugins: Optional[set[str]] = None,
) -> dict[str, Any]:
    """REVIEW.md 除外対象、.sloplintignore、補助ガイド、および plugin.json の残留識別子・旧規約を検査する。"""
    missing_review_exclusions: list[str] = []
    review_path = repo_root / "REVIEW.md"
    if review_path.is_file():
        text = review_path.read_text(encoding="utf-8", errors="replace")
        sec = _extract_section(text, "### 除外対象")
        for m in BACKTICK_PATH_RE.finditer(sec):
            pat = m.group(1).strip()
            if "/" not in pat:
                continue
            if any(ch in pat for ch in "*?[]"):
                matches = [
                    Path(p)
                    for p in glob.glob(str(repo_root / pat), recursive=True)
                ]
                if not matches:
                    missing_review_exclusions.append(pat)
            else:
                if not (repo_root / pat).exists():
                    missing_review_exclusions.append(pat)

    missing_slop_ignores: list[str] = []
    slopignore_path = repo_root / ".sloplintignore"
    if slopignore_path.is_file():
        for raw_line in slopignore_path.read_text(
            encoding="utf-8", errors="replace"
        ).splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or line.startswith("!"):
                continue
            pat = line.lstrip("/")
            if any(ch in pat for ch in "*?[]"):
                matches = glob.glob(str(repo_root / pat), recursive=True)
                if not matches:
                    missing_slop_ignores.append(line)
            else:
                if not (repo_root / pat).exists():
                    missing_slop_ignores.append(line)

    if known_skills is None or known_rules is None or known_plugins is None:
        d_skills, d_rules, d_plugins = _discover_registered_entry_names(repo_root)
        valid_entries = (
            (d_skills if known_skills is None else known_skills)
            | (d_rules if known_rules is None else known_rules)
            | (d_plugins if known_plugins is None else known_plugins)
            | BUILTIN_ALLOWED_KEBAB_IDENTS
        )
    else:
        valid_entries = known_skills | known_rules | known_plugins | BUILTIN_ALLOWED_KEBAB_IDENTS

    aux_guide_stale_refs: list[dict[str, Any]] = []
    for rel_path in AUX_GUIDE_RELATIVE_PATHS:
        guide_path = repo_root / rel_path
        if not guide_path.is_file():
            continue
        try:
            g_text = guide_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        in_fence = False
        for line_no, line in enumerate(g_text.splitlines(), start=1):
            if FENCE_RE.match(line):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            for m in BACKTICK_KEBAB_IDENT_RE.finditer(line):
                ident = m.group(1)
                if ident not in valid_entries:
                    aux_guide_stale_refs.append(
                        {
                            "file": rel_path,
                            "line": line_no,
                            "kind": "unregistered_identifier",
                            "detail": ident,
                        }
                    )
            for label, pat in OBSOLETE_GUIDE_PATTERNS:
                if pat.search(line):
                    aux_guide_stale_refs.append(
                        {
                            "file": rel_path,
                            "line": line_no,
                            "kind": "obsolete_convention",
                            "detail": label,
                        }
                    )

    plugin_json_stale_refs: list[dict[str, Any]] = []
    for pr in _iter_plugin_roots_for_inventory(repo_root):
        pj = pr / "plugin.json"
        if not pj.is_file():
            continue
        try:
            data = json.loads(pj.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(data, dict):
            continue
        rel_pj = pj.relative_to(repo_root).as_posix()
        fields_to_check: list[tuple[str, str]] = []
        if isinstance(data.get("description"), str):
            fields_to_check.append(("description", data["description"]))
        prompts = data.get("suggestedPrompts")
        if isinstance(prompts, list):
            for idx, item in enumerate(prompts):
                if isinstance(item, str):
                    fields_to_check.append((f"suggestedPrompts[{idx}]", item))
        for field_name, field_val in fields_to_check:
            for ident in sorted(set(PLAIN_KEBAB_IDENT_RE.findall(field_val))):
                if ident not in valid_entries:
                    plugin_json_stale_refs.append(
                        {
                            "file": rel_pj,
                            "field": field_name,
                            "identifier": ident,
                        }
                    )

    return {
        "missing_review_exclusions": missing_review_exclusions,
        "missing_slop_ignores": missing_slop_ignores,
        "aux_guide_stale_refs": aux_guide_stale_refs,
        "plugin_json_stale_refs": plugin_json_stale_refs,
    }


def _inspect_git_clone(clone_dir: Path, *, include_merged: bool) -> dict[str, Any]:
    if not clone_dir.exists():
        return {"exists": False, "path": str(clone_dir)}
    head_proc = _run_git(clone_dir, "rev-parse", "--short", "HEAD")
    if head_proc is None or head_proc.returncode != 0:
        return {"exists": True, "is_git": False, "path": str(clone_dir)}
    branch_proc = _run_git(clone_dir, "rev-parse", "--abbrev-ref", "HEAD")
    status_proc = _run_git(clone_dir, "status", "--porcelain")
    dirty_lines = [
        ln for ln in (status_proc.stdout.splitlines() if status_proc else []) if ln.strip()
    ]

    ahead_main: Optional[int] = None
    behind_main: Optional[int] = None
    ab_proc = _run_git(clone_dir, "rev-list", "--left-right", "--count", "origin/main...HEAD")
    if ab_proc is not None and ab_proc.returncode == 0:
        parts = ab_proc.stdout.strip().split()
        if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
            behind_main = int(parts[0])
            ahead_main = int(parts[1])

    merged_branches: list[str] = []
    if include_merged:
        mb_proc = _run_git(clone_dir, "branch", "--merged", "origin/main")
        if mb_proc is not None and mb_proc.returncode == 0:
            for raw in mb_proc.stdout.splitlines():
                name = raw.lstrip("* ").strip()
                if not name or name == "main" or name.startswith("("):
                    continue
                merged_branches.append(name)

    return {
        "exists": True,
        "is_git": True,
        "path": str(clone_dir),
        "head_sha": head_proc.stdout.strip(),
        "branch": branch_proc.stdout.strip() if branch_proc else None,
        "dirty_count": len(dirty_lines),
        "behind_origin_main": behind_main,
        "ahead_origin_main": ahead_main,
        "merged_local_branches": merged_branches,
    }


def check_git_sync(
    repo_root: Path, prod_root: Path, *, use_git: bool
) -> dict[str, Any]:
    if not use_git:
        return {"skipped": True}
    repo_info = _inspect_git_clone(repo_root, include_merged=True)
    prod_info = _inspect_git_clone(prod_root, include_merged=False)
    in_sync: Optional[bool] = None
    if (
        repo_info.get("is_git")
        and prod_info.get("is_git")
        and repo_info.get("head_sha")
        and prod_info.get("head_sha")
    ):
        in_sync = repo_info["head_sha"] == prod_info["head_sha"]
    return {
        "skipped": False,
        "repo": repo_info,
        "prod": prod_info,
        "head_in_sync": in_sync,
    }


def _is_reparse_or_symlink(path: Path) -> bool:
    if os.path.islink(path):
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return True
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(attrs & reparse_flag)


def _is_safe_trusted_script_path(root: Path, target: Path) -> bool:
    """root から target までにリンクやリパースポイントがなく、実体が root 配下か検証する。"""
    try:
        real_root = Path(os.path.realpath(root))
        real_target = Path(os.path.realpath(target))
    except OSError:
        return False
    if not real_target.is_relative_to(real_root):
        return False
    try:
        rel = target.relative_to(root)
    except ValueError:
        return False
    cur = root
    if not os.path.lexists(cur) or _is_reparse_or_symlink(cur):
        return False
    for part in rel.parts:
        cur = cur / part
        if not os.path.lexists(cur) or _is_reparse_or_symlink(cur):
            return False
    return target.is_file()


def _coerce_finite_float(val: Any) -> Optional[float]:
    """bool・OverflowError・非有限 float を除外して有限 float（不能時は None）を返す。"""
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    try:
        f = float(val)
    except OverflowError:
        return None
    if not math.isfinite(f):
        return None
    return f


def run_context_audit_summary(
    app_data_dir: Path,
    *,
    now_dt: datetime,
    days: int,
    trusted_plugin_root: Optional[Path] = None,
) -> dict[str, Any]:
    """信頼済みプラグイン配下の session-context-audit CLI のみをオフライン実行し、週次 KPI を抽出する。"""
    plugin_root = trusted_plugin_root or DEFAULT_PLUGIN_ROOT
    script_path = (
        plugin_root
        / "skills"
        / "session-context-audit"
        / "scripts"
        / "audit_context_metrics.py"
    )
    if not os.path.lexists(script_path):
        return {"status": "missing_script", "error": f"script not found: {script_path}"}
    if not _is_safe_trusted_script_path(plugin_root, script_path):
        return {
            "status": "error",
            "error": "untrusted_context_audit_script_path",
        }
    cutoff_iso = (now_dt - timedelta(days=days)).isoformat()
    until_iso = now_dt.isoformat()
    cmd = [
        sys.executable,
        "-B",
        str(script_path),
        "--app-data-dir",
        str(app_data_dir),
        "--cutoff",
        cutoff_iso,
        "--until",
        until_iso,
        "--scope",
        "parent",
        "--no-full-lookup",
        "--format",
        "json",
    ]
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60.0,
            env=env,
            check=False,
            shell=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"status": "error", "error": str(exc)}

    if proc.returncode != 0:
        return {
            "status": "error",
            "returncode": proc.returncode,
            "error": (proc.stderr or proc.stdout)[:200],
        }
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return {"status": "error", "error": f"JSON parse error: {exc}"}

    comp = data.get("comparison", {})
    before_obj = comp.get("before", {})
    after_obj = comp.get("after", {})
    before_m = before_obj.get("metrics", {})
    after_m = after_obj.get("metrics", {})
    before_agg = before_obj.get("aggregates", {})
    after_agg = after_obj.get("aggregates", {})
    delta = comp.get("delta_pct", {})

    def pick_p50_or_rate(metrics: dict[str, Any], key: str) -> Any:
        val = metrics.get(key)
        if isinstance(val, dict):
            if key in MEAN_KPI_KEYS and "mean" in val:
                return val.get("mean")
            return val.get("p50")
        return val

    def pick_delta(key: str) -> Any:
        val = delta.get(key)
        if isinstance(val, dict):
            if key in MEAN_KPI_KEYS and "mean" in val:
                return val.get("mean")
            return val.get("p50") if "p50" in val else val.get("rate")
        return val

    tracked_keys = (
        "peak_context_tokens",
        "blind_large_code_read_rate",
        "turns_to_first_edit",
        "edit_error_rate",
        "redundant_reread_rate",
    )
    kpis: dict[str, Any] = {}
    b_wchr = before_agg.get("weighted_cache_hit_rate")
    a_wchr = after_agg.get("weighted_cache_hit_rate")
    d_wchr = (
        round(((a_wchr - b_wchr) / b_wchr) * 100.0, 2)
        if isinstance(b_wchr, (int, float))
        and not isinstance(b_wchr, bool)
        and isinstance(a_wchr, (int, float))
        and not isinstance(a_wchr, bool)
        and b_wchr != 0
        else None
    )
    kpis["weighted_cache_hit_rate"] = {
        "before": b_wchr,
        "after": a_wchr,
        "delta_pct": d_wchr,
    }
    for k in tracked_keys:
        kpis[k] = {
            "before": pick_p50_or_rate(before_m, k),
            "after": pick_p50_or_rate(after_m, k),
            "delta_pct": pick_delta(k),
        }

    before_sessions = before_obj.get("n", 0)
    after_sessions = after_obj.get("n", 0)
    b_mid_zero_share = (
        _coerce_finite_float(before_agg.get("mid_zero_cache_new_input_share"))
        if isinstance(before_agg, dict)
        else None
    )
    a_mid_zero_share = (
        _coerce_finite_float(after_agg.get("mid_zero_cache_new_input_share"))
        if isinstance(after_agg, dict)
        else None
    )

    by_model = comp.get("by_model")
    after_new_model_session_share: Optional[float] = None
    if (
        isinstance(by_model, dict)
        and by_model
        and isinstance(after_sessions, int)
        and not isinstance(after_sessions, bool)
        and after_sessions > 0
    ):
        new_model_after_n = 0
        for model_name, grp in by_model.items():
            if (
                not isinstance(model_name, str)
                or not model_name.strip()
                or model_name.strip().lower() == "unknown"
            ):
                continue
            if not isinstance(grp, dict):
                continue
            grp_b = grp.get("before") if isinstance(grp.get("before"), dict) else {}
            grp_a = grp.get("after") if isinstance(grp.get("after"), dict) else {}
            b_n = grp_b.get("n")
            a_n = grp_a.get("n")
            if (
                isinstance(b_n, int)
                and not isinstance(b_n, bool)
                and isinstance(a_n, int)
                and not isinstance(a_n, bool)
                and b_n == 0
                and a_n > 0
            ):
                new_model_after_n += a_n
        after_new_model_session_share = round(new_model_after_n / after_sessions, 4)

    return {
        "status": "ok",
        "cutoff": cutoff_iso,
        "until": until_iso,
        "before_sessions": before_sessions,
        "after_sessions": after_sessions,
        "kpis": kpis,
        "mid_zero_cache_new_input_share": {
            "before": b_mid_zero_share,
            "after": a_mid_zero_share,
        },
        "after_new_model_session_share": after_new_model_session_share,
    }


def _assign_skill_tags(
    skill: SkillInventory,
    usage: UsageCounter,
    *,
    usage_complete: bool,
    usage_unavailable: bool,
) -> list[str]:
    tags: list[str] = []
    if usage_complete and usage.total_usage_28d == 0 and (
        skill.desc_chars >= 180
        or (skill.staleness_days is not None and skill.staleness_days >= 14)
    ):
        tags.append("prune_or_merge_candidate")
    if skill.desc_chars > DESCRIPTION_SOFT_LIMIT:
        tags.append("trim_description_candidate")
    if skill.body_lines >= SKILL_BODY_SOFT_LIMIT:
        tags.append("split_body_candidate")
    has_usage_or_blocks = (
        (not usage_unavailable and usage.total_usage_28d > 0) or skill.code_blocks >= 3
    )
    if (
        not skill.non_test_scripts
        and (skill.body_lines >= 100 or skill.numbered_steps >= 6)
        and has_usage_or_blocks
    ):
        tags.append("mechanization_candidate")
    if skill.doc_only_flags:
        tags.append("flag_drift_candidate")
    if (
        skill.boilerplate_ratio >= BOILERPLATE_RATIO_THRESHOLD
        and skill.boilerplate_chars >= BOILERPLATE_MIN_CHARS
    ):
        tags.append("high_boilerplate_ratio")
    if skill.orthogonal_delegation_hits:
        tags.append("orthogonal_delegation_boilerplate")
    return tags


def _assign_rule_tags(
    rule: RuleInventory,
    usage: UsageCounter,
    *,
    usage_complete: bool,
) -> list[str]:
    tags: list[str] = []
    if usage_complete and usage.total_usage_28d == 0 and (
        rule.desc_chars >= 80
        or (rule.staleness_days is not None and rule.staleness_days >= 14)
    ):
        tags.append("prune_or_merge_candidate")
    if rule.body_lines >= (RULE_LINE_LIMIT - 5):
        tags.append("near_rule_line_limit")
    return tags


def build_weekly_report(
    *,
    repo_root: Path,
    prod_root: Path,
    app_data_dir: Path,
    now_dt: datetime,
    days: int,
    window_days: int,
    use_git: bool,
    include_context_audit: bool,
    repo_root_aliases: Sequence[Path] = (),
    prod_root_aliases: Sequence[Path] = (),
) -> dict[str, Any]:
    """全 6 主眼の週次監査レポートデータ構造を組み立てる。"""
    skills, rules, agents_info = collect_inventory(
        repo_root, now_dt=now_dt, use_git=use_git
    )
    tx_data = scan_transcripts(
        app_data_dir=app_data_dir,
        prod_root=prod_root,
        repo_root=repo_root,
        repo_root_aliases=repo_root_aliases,
        prod_root_aliases=prod_root_aliases,
        now_dt=now_dt,
        days=days,
        window_days=window_days,
    )
    usage_status: str = tx_data["usage_status"]
    usage_complete: bool = tx_data["usage_complete"]
    usage_unavailable: bool = usage_status.startswith("unavailable_")
    skill_usage_map: dict[str, UsageCounter] = tx_data["skill_usage"]
    rule_usage_map: dict[str, UsageCounter] = tx_data["rule_usage"]

    skill_rows: list[dict[str, Any]] = []
    total_skill_desc_chars = 0
    for s in skills:
        total_skill_desc_chars += s.desc_chars
        u = skill_usage_map.get(s.name, UsageCounter())
        tags = _assign_skill_tags(
            s,
            u,
            usage_complete=usage_complete,
            usage_unavailable=usage_unavailable,
        )
        skill_rows.append(
            {
                "name": s.name,
                "usage_7d": None if usage_unavailable else u.total_usage_7d,
                "usage_28d": None if usage_unavailable else u.total_usage_28d,
                "skill_md_reads_7d": None if usage_unavailable else u.skill_md_reads_7d,
                "skill_md_reads_28d": None if usage_unavailable else u.skill_md_reads_28d,
                "aux_reads_7d": None if usage_unavailable else u.aux_reads_7d,
                "aux_reads_28d": None if usage_unavailable else u.aux_reads_28d,
                "script_runs_7d": None if usage_unavailable else u.script_runs_7d,
                "script_runs_28d": None if usage_unavailable else u.script_runs_28d,
                "sessions_7d": None if usage_unavailable else len(u.sessions_7d),
                "sessions_28d": None if usage_unavailable else len(u.sessions_28d),
                "maintenance_touches_28d": None if usage_unavailable else u.maintenance_touches_28d,
                "last_used_at": None if usage_unavailable else (u.last_used_dt.isoformat() if u.last_used_dt else None),
                "desc_chars": s.desc_chars,
                "body_lines": s.body_lines,
                "has_scripts": bool(s.non_test_scripts),
                "script_count": len(s.non_test_scripts),
                "test_file_count": len(s.test_files),
                "test_case_count": s.test_count,
                "numbered_steps": s.numbered_steps,
                "code_blocks": s.code_blocks,
                "version_stamps": s.version_stamps,
                "staleness_days": s.staleness_days,
                "doc_only_flags": s.doc_only_flags,
                "body_chars": s.body_chars,
                "boilerplate_chars": s.boilerplate_chars,
                "boilerplate_ratio": s.boilerplate_ratio,
                "orthogonal_delegation_hits": s.orthogonal_delegation_hits,
                "tags": tags,
            }
        )

    rule_rows: list[dict[str, Any]] = []
    total_rule_desc_chars = 0
    for r in rules:
        total_rule_desc_chars += r.desc_chars
        u = rule_usage_map.get(r.name, UsageCounter())
        tags = _assign_rule_tags(r, u, usage_complete=usage_complete)
        rule_rows.append(
            {
                "name": r.name,
                "usage_7d": None if usage_unavailable else u.rule_reads_7d,
                "usage_28d": None if usage_unavailable else u.rule_reads_28d,
                "sessions_7d": None if usage_unavailable else len(u.sessions_7d),
                "sessions_28d": None if usage_unavailable else len(u.sessions_28d),
                "maintenance_touches_28d": None if usage_unavailable else u.maintenance_touches_28d,
                "last_used_at": None if usage_unavailable else (u.last_used_dt.isoformat() if u.last_used_dt else None),
                "desc_chars": r.desc_chars,
                "body_lines": r.body_lines,
                "staleness_days": r.staleness_days,
                "tags": tags,
            }
        )

    skill_rows.sort(
        key=lambda r: (
            -(r["usage_28d"] if r["usage_28d"] is not None else -1),
            -r["desc_chars"],
            r["name"],
        )
    )
    rule_rows.sort(
        key=lambda r: (
            -(r["usage_28d"] if r["usage_28d"] is not None else -1),
            -r["desc_chars"],
            r["name"],
        )
    )

    plugin_names = [p.name for p in _iter_plugin_roots_for_inventory(repo_root)]
    boundaries = analyze_boundaries_and_conflicts(
        skills,
        rules,
        plugin_names=plugin_names,
    )
    coupling_hooks = analyze_coupling_and_hooks(
        repo_root,
        skills,
        pretool_fallback_7d=tx_data["pretool_fallback_7d"],
        pretool_fallback_28d=tx_data["pretool_fallback_28d"],
        pretool_fallback_top_commands=tx_data.get("pretool_fallback_top_commands", []),
    )
    hygiene_blind_spots = check_doc_hygiene_blind_spots(
        repo_root,
        known_skills={s.name for s in skills},
        known_rules={r.name for r in rules},
        known_plugins=set(plugin_names),
    )
    git_sync = check_git_sync(repo_root, prod_root, use_git=use_git)
    context_audit = (
        run_context_audit_summary(app_data_dir, now_dt=now_dt, days=days)
        if include_context_audit
        else {"status": "skipped", "error": "--include-context-audit 未指定"}
    )

    budget = {
        "skill_count": len(skills),
        "skill_desc_total_chars": total_skill_desc_chars,
        "skill_desc_limit": SKILL_DESCRIPTION_TOTAL_LIMIT,
        "skill_desc_remaining": SKILL_DESCRIPTION_TOTAL_LIMIT - total_skill_desc_chars,
        "skill_desc_utilization_pct": round(
            (total_skill_desc_chars / SKILL_DESCRIPTION_TOTAL_LIMIT) * 100, 1
        ),
        "over_soft_desc_limit": [
            {"name": r["name"], "desc_chars": r["desc_chars"]}
            for r in skill_rows
            if r["desc_chars"] > DESCRIPTION_SOFT_LIMIT
        ],
        "near_skill_line_limit": [
            {"name": r["name"], "body_lines": r["body_lines"]}
            for r in skill_rows
            if r["body_lines"] >= SKILL_BODY_SOFT_LIMIT
        ],
        "rule_count": len(rules),
        "rule_count_threshold": RULE_COUNT_REVIEW_THRESHOLD,
        "rule_review_triggered": len(rules) >= RULE_COUNT_REVIEW_THRESHOLD,
        "rule_desc_total_chars": total_rule_desc_chars,
        "agents_md": agents_info,
        "always_loaded_total_chars": (
            total_skill_desc_chars + total_rule_desc_chars + agents_info.get("chars", 0)
        ),
    }

    inventory_candidates = {
        "usage_status": usage_status,
        "usage_based_pruning_skipped": not usage_complete,
        "zero_usage_28d_skills": (
            [r["name"] for r in skill_rows if r["usage_28d"] == 0]
            if usage_complete
            else []
        ),
        "zero_usage_28d_rules": (
            [r["name"] for r in rule_rows if r["usage_28d"] == 0]
            if usage_complete
            else []
        ),
        "prune_or_merge_candidates": (
            [
                r["name"]
                for r in skill_rows
                if "prune_or_merge_candidate" in r["tags"]
            ]
            if usage_complete
            else []
        ),
        "mechanization_candidates": [
            r["name"]
            for r in skill_rows
            if "mechanization_candidate" in r["tags"]
        ],
        "trim_description_candidates": [
            r["name"]
            for r in skill_rows
            if "trim_description_candidate" in r["tags"]
        ],
        "split_body_candidates": [
            r["name"]
            for r in skill_rows
            if "split_body_candidate" in r["tags"]
        ],
        "high_boilerplate_skills": [
            r["name"]
            for r in skill_rows
            if "high_boilerplate_ratio" in r["tags"]
        ],
        "orthogonal_delegation_skills": [
            r["name"]
            for r in skill_rows
            if "orthogonal_delegation_boilerplate" in r["tags"]
        ],
    }

    return {
        "meta": {
            "generated_at": now_dt.isoformat(),
            "days": days,
            "window_days": window_days,
            "repo_root": str(repo_root),
            "prod_root": str(prod_root),
            "brain_dir_exists": tx_data["brain_dir_exists"],
            "usage_status": usage_status,
            "usage_complete": usage_complete,
            "total_transcripts": tx_data["total_transcripts"],
            "unreadable_transcripts": tx_data["unreadable_transcripts"],
            "active_sessions_7d": tx_data["active_sessions_7d"],
            "active_sessions_28d": tx_data["active_sessions_28d"],
            "malformed_lines": tx_data["malformed_lines"],
        },
        "budget": budget,
        "skills": skill_rows,
        "rules": rule_rows,
        "inventory_candidates": inventory_candidates,
        "boundaries": boundaries,
        "coupling_and_hooks": coupling_hooks,
        "hygiene_blind_spots": hygiene_blind_spots,
        "git_sync": git_sync,
        "context_audit": context_audit,
    }


def _fmt_val(val: Any, *, is_pct: bool = False) -> str:
    if val is None:
        return "-"
    if isinstance(val, float):
        if is_pct:
            return f"{val * 100:.1f}%"
        return f"{val:.2f}"
    return str(val)


def render_markdown(report: dict[str, Any]) -> str:
    """週次監査レポートを Markdown で整形する。"""
    meta = report["meta"]
    budget = report["budget"]
    cand = report["inventory_candidates"]
    bounds = report["boundaries"]
    ch = report["coupling_and_hooks"]
    blind = report["hygiene_blind_spots"]
    gs = report["git_sync"]
    ca = report["context_audit"]

    usage_note = (
        f"`{meta['usage_status']}`（利用ゼロに基づく統廃合候補判定は省略）"
        if not meta.get("usage_complete", True)
        else "`ok`"
    )

    lines: list[str] = [
        "# 週次 SKILL 監査定量レポート",
        "",
        f"- **計測時刻 (UTC)**: `{meta['generated_at']}`",
        f"- **計測窓**: 直近 `{meta['days']}` 日 / `{meta['window_days']}` 日",
        f"- **ログ走査**: `{meta['total_transcripts']}` トランスクリプト（読込不可 `{meta.get('unreadable_transcripts', 0)}` 件、直近窓アクティブ `{meta['active_sessions_28d']}` セッション、7日 `{meta['active_sessions_7d']}` セッション）",
        f"- **利用集計状態**: {usage_note}",
        "",
        "## 1. 常時コンテキスト予算と規模サマリ",
        "",
        f"- **スキル数 / description 合計**: `{budget['skill_count']}` 件 / `{budget['skill_desc_total_chars']}` / `{budget['skill_desc_limit']}` 文字（使用率 `{budget['skill_desc_utilization_pct']}%`、残 `{budget['skill_desc_remaining']}` 文字）",
        f"- **条件ルール数 / description 合計**: `{budget['rule_count']}` 件（見直し閾値 `{budget['rule_count_threshold']}` 件、超過={budget['rule_review_triggered']}） / `{budget['rule_desc_total_chars']}` 文字",
        f"- **常時読込 (`{budget['agents_md'].get('path') or 'plugins/agy-core/rules/AGENTS.md'}`)**: `{budget['agents_md'].get('chars', 0)}` 文字 / `{budget['agents_md'].get('lines', 0)}` 行",
        f"- **常時注入文字数総計**: `{budget['always_loaded_total_chars']}` 文字",
        "",
    ]

    if ca.get("status") == "ok":
        lines.extend(
            [
                f"### セッション指標比較 (`audit_context_metrics.py`, cutoff `{ca['cutoff']}`, until `{ca.get('until', '-')}`)",
                "",
                f"比較母数: before `{ca['before_sessions']}` 件 / after `{ca['after_sessions']}` 件（代表値: 既定 `p50`、`(mean)` は平均値、`weighted_*` は全体加重率）",
                "",
                "| 指標 | before | after | delta(%) |",
                "| --- | ---: | ---: | ---: |",
            ]
        )
        for k, vals in ca["kpis"].items():
            is_pct = "rate" in k
            label = f"`{k}` (mean)" if k in MEAN_KPI_KEYS else f"`{k}`"
            lines.append(
                f"| {label} | {_fmt_val(vals['before'], is_pct=is_pct)} | {_fmt_val(vals['after'], is_pct=is_pct)} | {_fmt_val(vals['delta_pct'])} |"
            )
        mid_zero = ca.get("mid_zero_cache_new_input_share")
        b_mid_zero = (
            _coerce_finite_float(mid_zero.get("before"))
            if isinstance(mid_zero, dict)
            else None
        )
        a_mid_zero = (
            _coerce_finite_float(mid_zero.get("after"))
            if isinstance(mid_zero, dict)
            else None
        )
        lines.extend(
            [
                "",
                f"- **途中キャッシュ失効由来新規入力比率 (`mid_zero_cache_new_input_share`)**: before `{_fmt_val(b_mid_zero, is_pct=True)}` → after `{_fmt_val(a_mid_zero, is_pct=True)}`",
            ]
        )
        new_model_share = _coerce_finite_float(ca.get("after_new_model_session_share"))
        if new_model_share is not None and new_model_share > 0:
            lines.append(
                f"- **注記（モデル構成比シフト）**: after セッションのうち before=0 の新規モデル群が `{_fmt_val(new_model_share, is_pct=True)}` を占有（キャッシュ率等はモデル構成差の交絡に注意）"
            )
        lines.append("")
    else:
        reason = ca.get("error") or ca.get("status") or "unknown"
        lines.extend(
            [
                "### セッション指標比較 (`audit_context_metrics.py`)",
                "",
                f"- **状態**: `{ca.get('status', 'unknown')}`（詳細: {reason}）",
                "",
            ]
        )

    lines.extend(
        [
            "## 2. スキル利用率・コスト・棚卸し一覧",
            "",
            "| スキル | 7d利用 | 28d利用 | SKILL/Aux/Run(28d) | セッション(28d) | 保守(28d) | desc文字 | 本文行 | 定型文字/比 | スクリプト/テスト | タグ |",
            "| --- | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | --- | --- |",
        ]
    )
    for r in report["skills"]:
        triple = (
            "-"
            if r["skill_md_reads_28d"] is None
            else f"{r['skill_md_reads_28d']}/{r['aux_reads_28d']}/{r['script_runs_28d']}"
        )
        bp_chars = r.get("boilerplate_chars", 0)
        bp_ratio = r.get("boilerplate_ratio", 0.0)
        bp_info = f"{bp_chars} ({bp_ratio * 100:.1f}%)"
        st_info = f"{r['script_count']}/{r['test_case_count']}件"
        tags = ", ".join(f"`{t}`" for t in r["tags"]) if r["tags"] else "-"
        lines.append(
            f"| `{r['name']}` | {_fmt_val(r['usage_7d'])} | {_fmt_val(r['usage_28d'])} | {triple} | {_fmt_val(r['sessions_28d'])} | {_fmt_val(r['maintenance_touches_28d'])} | {r['desc_chars']} | {r['body_lines']} | {bp_info} | {st_info} | {tags} |"
        )
    lines.append("")

    lines.extend(
        [
            "## 3. 条件ルール利用率・棚卸し一覧",
            "",
            "| ルール | 7d読込 | 28d読込 | セッション(28d) | 保守(28d) | desc文字 | 本文行 | タグ |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
        ]
    )
    for r in report["rules"]:
        tags = ", ".join(f"`{t}`" for t in r["tags"]) if r["tags"] else "-"
        lines.append(
            f"| `{r['name']}` | {_fmt_val(r['usage_7d'])} | {_fmt_val(r['usage_28d'])} | {_fmt_val(r['sessions_28d'])} | {_fmt_val(r['maintenance_touches_28d'])} | {r['desc_chars']} | {r['body_lines']} | {tags} |"
        )
    lines.append("")

    if cand.get("usage_based_pruning_skipped"):
        skip_msg = f"判定省略（利用集計状態: `{cand.get('usage_status')}`）"
        zero_skill_txt = skip_msg
        zero_rule_txt = skip_msg
        prune_txt = skip_msg
    else:
        zero_skill_txt = ", ".join(f"`{n}`" for n in cand["zero_usage_28d_skills"]) or "なし"
        zero_rule_txt = ", ".join(f"`{n}`" for n in cand["zero_usage_28d_rules"]) or "なし"
        prune_txt = ", ".join(f"`{n}`" for n in cand["prune_or_merge_candidates"]) or "なし"

    lines.extend(
        [
            "## 4. 機械化・統合・廃止の一次候補",
            "",
            f"- **28日実利用ゼロのスキル ({len(cand['zero_usage_28d_skills'])}件)**: {zero_skill_txt}",
            f"- **28日実利用ゼロのルール ({len(cand['zero_usage_28d_rules'])}件)**: {zero_rule_txt}",
            f"- **統廃合・見直し候補 (`prune_or_merge_candidate`)**: {prune_txt}",
            f"- **機械化候補 (`mechanization_candidate`)**: "
            + (", ".join(f"`{n}`" for n in cand["mechanization_candidates"]) or "なし"),
            f"- **description 圧縮候補 (>220文字)**: "
            + (", ".join(f"`{n}`" for n in cand["trim_description_candidates"]) or "なし"),
            f"- **本文分割候補 (>=180行)**: "
            + (", ".join(f"`{n}`" for n in cand["split_body_candidates"]) or "なし"),
            f"- **高ボイラープレート比率候補 (`high_boilerplate_ratio`)**: "
            + (", ".join(f"`{n}`" for n in cand.get("high_boilerplate_skills", ())) or "なし"),
            f"- **直交委譲定型重複候補 (`orthogonal_delegation_boilerplate`)**: "
            + (", ".join(f"`{n}`" for n in cand.get("orthogonal_delegation_skills", ())) or "なし"),
            "",
            "## 5. トリガー競合・ドリフト・結合・同期・衛生チェック",
            "",
            f"- **委譲・参照リンク切れ**: {len(bounds['dangling_references'])} 件"
            + (
                " — "
                + ", ".join(
                    f"{d['source']} -> `{d['target']}`"
                    for d in bounds["dangling_references"]
                )
                if bounds["dangling_references"]
                else ""
            ),
            "- **description 類似上位ペア (Jaccard >= 0.12)**: "
            + (
                ", ".join(
                    f"`{p['pair'][0]}` × `{p['pair'][1]}` ({p['jaccard']})"
                    for p in bounds["top_description_overlaps"][:5]
                )
                or "なし"
            ),
            "- **CLI --flag 文書ドリフト候補**: "
            + (
                ", ".join(
                    f"`{r['name']}`: {' '.join(r['doc_only_flags'])}"
                    for r in report["skills"]
                    if r["doc_only_flags"]
                )
                or "なし"
            ),
            f"- **横断スクリプト import 結合**: {len(ch['cross_skill_imports'])} 件",
        ]
    )
    for edge in ch["cross_skill_imports"]:
        lines.append(
            f"  - `{edge['from_skill']}/{edge['from_script']}` -> `{edge['to_skill']}` (`{edge['module']}`)"
        )

    hooks_list = ch.get("hooks") or []
    if ch.get("hooks_error"):
        hooks_txt = f"存在=True, 読込エラー={ch['hooks_error']}"
    elif not ch.get("hooks_exists"):
        hooks_txt = "hooks.json なし"
    elif not hooks_list:
        hooks_txt = "hooks.json あり（定義 0 件）"
    else:
        hooks_txt = "; ".join(
            f"`{h['name']}` enabled={h['enabled']} timeout={h['timeouts']} cmd={h['commands']} events={h.get('events', [])}"
            for h in hooks_list
        )
    lines.append(f"- **`hooks.json` 状態**: {hooks_txt}")
    lines.append(
        f"- **`PreToolUse` フックフォールバック発生**: 7d `{ch['pretool_fallback_7d']}` 件 / 28d `{ch['pretool_fallback_28d']}` 件"
    )
    top_fb_cmds = ch.get("pretool_fallback_top_commands") or []
    if top_fb_cmds:
        lines.append("- **Stage 2 フォールバック上位コマンド（28d）**:")
        for row in top_fb_cmds:
            lines.append(
                f"  - `{row['command']}`: 28d={row['count_28d']} / 7d={row['count_7d']}"
            )

    missing_rev = blind["missing_review_exclusions"]
    missing_slop = blind["missing_slop_ignores"]
    aux_stale = blind.get("aux_guide_stale_refs") or []
    pj_stale = blind.get("plugin_json_stale_refs") or []
    lines.append(
        f"- **REVIEW.md / .sloplintignore 実在切れ**: REVIEW={len(missing_rev)} 件, sloplintignore={len(missing_slop)} 件"
    )
    for p in missing_rev:
        lines.append(f"  - REVIEW.md 除外切れ: `{p}`")
    for p in missing_slop:
        lines.append(f"  - .sloplintignore 切れ: `{p}`")
    lines.append(
        f"- **補助ガイド・`register-to-skills4agy.md` 残留識別子/旧規約**: {len(aux_stale)} 件"
    )
    for item in aux_stale:
        lines.append(
            f"  - `{item['file']}:L{item['line']}` [{item['kind']}]: `{item['detail']}`"
        )
    lines.append(
        f"- **`plugin.json` 残留識別子**: {len(pj_stale)} 件"
    )
    for item in pj_stale:
        lines.append(
            f"  - `{item['file']}` (`{item['field']}`): `{item['identifier']}`"
        )

    if not gs.get("skipped"):
        repo_g = gs.get("repo", {})
        prod_g = gs.get("prod", {})
        lines.extend(
            [
                f"- **Git 同期状態**: `HEAD` 一致={gs.get('head_in_sync')} "
                f"(repo=`{repo_g.get('branch')}@{repo_g.get('head_sha')}` dirty={repo_g.get('dirty_count')}, "
                f"prod=`{prod_g.get('branch')}@{prod_g.get('head_sha')}` dirty={prod_g.get('dirty_count')})",
                f"- **マージ済み残存ローカルブランチ**: "
                + (
                    ", ".join(f"`{b}`" for b in repo_g.get("merged_local_branches") or [])
                    or "なし"
                ),
            ]
        )

    overlap_hints = ch.get("hook_rule_overlap_hints") or []
    overlap_allowed = ch.get("hook_rule_overlap_allowed") or []
    lines.extend(["", "## フック重複点検ヒント", ""])
    if overlap_hints:
        for h in overlap_hints:
            lines.append(
                f"- `{h['script']}` (`{h['hook']}`) ⇄ `{h['file']}:L{h['line']}`（キーワード: `{h['keyword']}`）"
            )
    else:
        lines.append("- なし")
    if overlap_allowed:
        lines.extend(["", "### 既知の許容例（フック重複除外）", ""])
        for a in overlap_allowed:
            lines.append(
                f"- `{a['script']}` (`{a['hook']}`) ⇄ `{a['file']}:L{a['line']}`（キーワード: `{a['keyword']}` / 理由: {a['reason']}）"
            )
    lines.append("")

    return "\n".join(lines) + "\n"


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="skills4agy 週次 SKILL 監査の決定論的計測 CLI（読み取り専用）"
    )
    parser.add_argument(
        "--repo",
        type=Path,
        default=DEFAULT_REPO_ROOT,
        help="PR 作業用リポジトリルート（既定: スクリプト位置から自動解決）",
    )
    parser.add_argument(
        "--prod-root",
        type=Path,
        default=DEFAULT_PROD_ROOT,
        help="本番稼働ディレクトリ（既定: ~/.gemini/config/skills4agy）",
    )
    parser.add_argument(
        "--app-data-dir",
        type=Path,
        default=DEFAULT_APP_DATA_DIR,
        help="Antigravity App Data ディレクトリ（既定: ~/.gemini/antigravity）",
    )
    parser.add_argument(
        "--days",
        type=int,
        default=7,
        help="短期集計窓の日数（既定: 7）",
    )
    parser.add_argument(
        "--window-days",
        type=int,
        default=28,
        help="中期集計窓の日数（既定: 28、--days 以上）",
    )
    parser.add_argument(
        "--now",
        type=str,
        default=None,
        help="基準時刻（タイムゾーン付き ISO 8601、既定: 現在 UTC）",
    )
    parser.add_argument(
        "--include-context-audit",
        action="store_true",
        help="session-context-audit の週次前後比較 KPI を統合する",
    )
    parser.add_argument(
        "--no-git",
        action="store_true",
        help="Git 同期・更新経過日数の計測をスキップする",
    )
    parser.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="出力形式（既定: markdown）",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    configure_utf8_stdio()
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.days < 1:
        print("エラー: --days は 1 以上を指定してください", file=sys.stderr)
        return 2
    if args.window_days < args.days:
        print("エラー: --window-days は --days 以上を指定してください", file=sys.stderr)
        return 2

    if args.now:
        try:
            now_dt = parse_iso_datetime(args.now)
        except ValueError as exc:
            print(f"エラー: --now の形式が不正です ({exc})", file=sys.stderr)
            return 2
    else:
        now_dt = datetime.now(timezone.utc)

    raw_repo = args.repo.expanduser()
    repo_root = raw_repo.resolve()
    if not repo_root.is_dir():
        print(f"エラー: --repo ディレクトリが見つかりません: {repo_root}", file=sys.stderr)
        return 2
    raw_prod = args.prod_root.expanduser()
    prod_root = raw_prod.resolve() if raw_prod.exists() else raw_prod
    app_data_dir = args.app_data_dir.expanduser()

    report = build_weekly_report(
        repo_root=repo_root,
        prod_root=prod_root,
        app_data_dir=app_data_dir,
        now_dt=now_dt,
        days=args.days,
        window_days=args.window_days,
        use_git=not args.no_git,
        include_context_audit=args.include_context_audit,
        repo_root_aliases=(raw_repo,),
        prod_root_aliases=(raw_prod,),
    )

    if args.format == "json":
        print(json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False))
    else:
        print(render_markdown(report), end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
