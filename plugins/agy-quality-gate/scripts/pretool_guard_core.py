#!/usr/bin/env python3
"""ハイブリッド PreToolUse 安全ガードレール CLI。

第 1 段の決定論的ローカル判定（0 ms、API 非呼び出し）と、
曖昧コマンドに対する第 2 段の Gemini Decisions API（既定: gemini-decision-2）判定を組み合わせて
PreToolUse の decision（allow / deny / force_ask / ask）を返す。
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import stat
import sys
from typing import Any, Callable

SCRIPTS_DIR = Path(__file__).resolve().parent
DECISION1_DIR = SCRIPTS_DIR / "decision1"
if str(DECISION1_DIR) not in sys.path:
    sys.path.insert(0, str(DECISION1_DIR))

import decision_hygiene as dh  # noqa: E402

CLI_NAME = "pretool_guard"
CLI_VERSION = "0.16.5"
CLI_KIND = "hook"
CLI_SCHEMA: dict[str, Any] = {
    "schema_version": 1,
    "name": CLI_NAME,
    "version": CLI_VERSION,
    "kind": CLI_KIND,
    "root_flags": [
        "--cli-schema",
        "--command",
        "--cwd",
        "--dry-run",
        "--endpoint",
        "--help",
        "--teamwork",
        "--timeout",
        "--version",
    ],
    "subcommands": {},
}


class _LazyRunDecisions:
    """Stage 2 実行時のみ run_decisions（urllib 依存）を遅延ロードする互換プロキシ。"""

    DEFAULT_ENDPOINT = "https://generativelanguage.googleapis.com/v1beta/decisions"
    DEFAULT_MODEL = "gemini-decision-2"

    def __init__(self) -> None:
        self._mod: Any | None = None

    def _load(self) -> Any:
        if self._mod is None:
            import run_decisions as _rd  # noqa: PLC0415

            self._mod = _rd
        return self._mod

    def __getattr__(self, name: str) -> Any:
        return getattr(self._load(), name)


rd: Any = _LazyRunDecisions()

DECISION1_TIMEOUT_SECONDS = 8.0
FALLBACK_REASON = "Decision 1 guard unavailable; fallback to standard confirmation."

SHELL_META_RE = re.compile(r"[;&|><`\r\n\x00]|\$\(|\$\{")
DISALLOWED_WHITELIST_ANYWHERE_RE = re.compile(r"[`\x00]|\$\(|\$\{")

SAFE_ENV_VAR_VALIDATORS: dict[str, re.Pattern[str]] = {
    "PYTHONUTF8": re.compile(r"^[01]$"),
    "PYTHONIOENCODING": re.compile(
        r"^(?:utf-?8|ascii|latin-?1|cp932)(?::(?:strict|ignore|replace|surrogateescape|backslashreplace))?$",
        re.IGNORECASE,
    ),
    "PYTHONDONTWRITEBYTECODE": re.compile(r"^[01]$"),
    "PYTHONUNBUFFERED": re.compile(r"^[01]$"),
    "NO_COLOR": re.compile(r"^(?:0|1|true|false)$", re.IGNORECASE),
    "LANG": re.compile(
        r"^(?:C|POSIX|C\.UTF-?8|[A-Za-z]{2,3}(?:_[A-Za-z]{2})?\.(?:UTF-?8|utf-?8))$"
    ),
    "LC_ALL": re.compile(
        r"^(?:C|POSIX|C\.UTF-?8|[A-Za-z]{2,3}(?:_[A-Za-z]{2})?\.(?:UTF-?8|utf-?8))$"
    ),
    "LC_CTYPE": re.compile(
        r"^(?:C|POSIX|C\.UTF-?8|[A-Za-z]{2,3}(?:_[A-Za-z]{2})?\.(?:UTF-?8|utf-?8))$"
    ),
}

PS_ENV_ASSIGN_RE = re.compile(
    r"^(?i:\$env:)([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s\"';&|><`$\\]+))$"
)
POSIX_ENV_ASSIGN_PREFIX_RE = re.compile(
    r"^([A-Za-z_][A-Za-z0-9_]*)=(?:\"([^\"]*)\"|'([^']*)'|([^\s\"';&|><`$\\]+))\s+"
)
PS_FAILFAST_GUARD_RE = re.compile(
    r"^if\s*\(\s*(?:\$LASTEXITCODE\s*-ne\s*0|(?:!|-not\s+)\$\?)\s*\)\s*"
    r"\{\s*exit\s+(?:\$LASTEXITCODE|[1-9]\d{0,2})\s*\}$",
    re.IGNORECASE,
)
SAFE_CD_COMMANDS = frozenset({"set-location", "cd", "sl", "chdir", "push-location", "pushd"})
SENSITIVE_CD_DIR_NAMES = frozenset(
    {".ssh", ".aws", ".gnupg", ".kube", ".docker", ".azure", ".gcloud"}
)
WINDOWS_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:[\\/]")
LEXICAL_HOME_TEMP_CD_RE = re.compile(
    r"^\$(?:HOME|env:(?:TEMP|TMP))(?:[\\/]|$)", re.IGNORECASE
)
SAFE_PYTHON_SHORT_FLAGS = frozenset({"B", "u", "s", "E", "I"})
MAX_WHITELIST_SEGMENTS = 20

PLUGIN_ROOT = Path(__file__).resolve().parents[1]
MONOREPO_ROOT = Path(__file__).resolve().parents[3]
TRUSTED_PLUGIN_SCRIPTS = frozenset(
    {
        "plugins/agy-core/skills/plugin-authoring/scripts/audit_skills_weekly.py",
        "plugins/agy-core/skills/plugin-authoring/scripts/check_plugin.py",
        "plugins/agy-core/skills/plugin-authoring/scripts/check_hygiene.py",
        "plugins/agy-core/skills/plugin-authoring/scripts/run_all_tests.py",
        "plugins/agy-core/skills/plugin-authoring/scripts/sync_shared_runtime.py",
        "plugins/agy-quality-gate/skills/invariant-gate/scripts/check_invariants_decision1.py",
        "plugins/agy-pr-review/skills/pr-review-triage/scripts/check_devin_review.py",
        "plugins/agy-pr-review/skills/pr-review-triage/scripts/pr_guardrails.py",
        "plugins/agy-pr-review/skills/pr-review-triage/scripts/triage_decision1.py",
        "plugins/agy-pr-review/skills/pr-review-triage/scripts/pr_ops.py",
        "plugins/agy-spec-writing/skills/japanese-tech-writing/scripts/slop_lint.py",
        "plugins/agy-spec-writing/skills/japanese-tech-writing/scripts/slop_diff.py",
        "plugins/agy-quality-gate/skills/repo-drift-audit/scripts/screen_drift_decision1.py",
        "plugins/agy-quality-gate/skills/repo-drift-audit/scripts/preflight_drift.py",
        "plugins/agy-quality-gate/skills/test-suite-pruning/scripts/screen_tests_decision1.py",
        "plugins/agy-quality-gate/skills/repo-drift-audit/scripts/discover_contract_scope.py",
        "plugins/agy-core/skills/session-handoff/scripts/triage_transcript_decision1.py",
        "plugins/agy-core/skills/session-log-search/scripts/search_session_logs.py",
        "plugins/agy-core/skills/session-context-audit/scripts/audit_context_metrics.py",
        "plugins/agy-core/skills/devin-cli-delegate/scripts/run_devin_delegate.py",
    }
)
TRUSTED_SCRIPT_DIR_OPTS: dict[str, frozenset[str]] = {
    "plugins/agy-core/skills/devin-cli-delegate/scripts/run_devin_delegate.py": frozenset(
        {"--cwd", "--output-dir"}
    ),
    "plugins/agy-core/skills/plugin-authoring/scripts/audit_skills_weekly.py": frozenset(
        {"--repo", "--prod-root", "--app-data-dir"}
    ),
    "plugins/agy-core/skills/plugin-authoring/scripts/check_plugin.py": frozenset(
        {"--root"}
    ),
    "plugins/agy-core/skills/plugin-authoring/scripts/check_hygiene.py": frozenset(
        {"--root"}
    ),
    "plugins/agy-core/skills/plugin-authoring/scripts/run_all_tests.py": frozenset(
        {"--root"}
    ),
    "plugins/agy-core/skills/plugin-authoring/scripts/sync_shared_runtime.py": frozenset(
        {"--root"}
    ),
    "plugins/agy-quality-gate/skills/repo-drift-audit/scripts/screen_drift_decision1.py": frozenset(
        {"--repo"}
    ),
    "plugins/agy-quality-gate/skills/repo-drift-audit/scripts/preflight_drift.py": frozenset(
        {"--repo"}
    ),
    "plugins/agy-quality-gate/skills/repo-drift-audit/scripts/discover_contract_scope.py": frozenset(
        {"--root"}
    ),
    "plugins/agy-core/skills/session-handoff/scripts/triage_transcript_decision1.py": frozenset(
        {"--app-data-dir"}
    ),
    "plugins/agy-core/skills/session-log-search/scripts/search_session_logs.py": frozenset(
        {"--app-data-dir", "--repo"}
    ),
    "plugins/agy-core/skills/session-context-audit/scripts/audit_context_metrics.py": frozenset(
        {"--app-data-dir"}
    ),
}
PLUGIN_AUTHORING_ROOT_SCRIPTS = frozenset(
    {
        "plugins/agy-core/skills/plugin-authoring/scripts/check_plugin.py",
        "plugins/agy-core/skills/plugin-authoring/scripts/check_hygiene.py",
        "plugins/agy-core/skills/plugin-authoring/scripts/run_all_tests.py",
        "plugins/agy-core/skills/plugin-authoring/scripts/sync_shared_runtime.py",
    }
)
NON_PROTECTED_EXACT_PREFIX_OPTS: dict[str, frozenset[str]] = {
    "plugins/agy-pr-review/skills/pr-review-triage/scripts/pr_ops.py": frozenset({"--pr"}),
}
TRUSTED_PLUGIN_TEST_SCRIPT_RE = re.compile(
    r"^plugins/[a-z0-9-]+/(?:skills/[a-z0-9-]+/)?scripts/test_[a-z0-9_]+\.py$"
)
MAX_SAFE_INSPECT_FILE_BYTES = 2 * 1024 * 1024
MAX_DRIFT_GLOB_SCAN_ENTRIES = 5000

SAFE_ENV_FILENAMES = dh.SAFE_ENV_BASENAMES

PRIVATE_KEY_EXACT_NAMES = frozenset(
    {
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
        ".netrc",
        ".pypirc",
        ".npmrc",
    }
)
PRIVATE_KEY_EXTENSIONS = (".pem", ".key", ".p12", ".pfx", ".kdbx")

EXTERNAL_TRANSFER_COMMANDS = frozenset(
    {
        "curl",
        "wget",
        "invoke-webrequest",
        "invoke-restmethod",
        "iwr",
        "irm",
        "gh",
        "scp",
        "sftp",
        "rsync",
        "nc",
        "ncat",
        "netcat",
        "socat",
        "ftp",
        "tftp",
        "http",
        "xh",
    }
)
INFO_ONLY_TRANSFER_FLAGS = frozenset({"--version", "-V", "--help"})

DESTRUCTIVE_DISK_COMMANDS = frozenset(
    {
        "fdisk",
        "parted",
        "gdisk",
        "diskpart",
        "format-volume",
        "clear-disk",
        "initialize-disk",
        "shutdown",
        "reboot",
        "halt",
        "poweroff",
        "stop-computer",
        "restart-computer",
    }
)

COMMAND_WRAPPERS = frozenset({"sudo", "env", "nohup", "command", "time"})
SHELL_WRAPPERS = frozenset({"sh", "bash", "zsh", "dash", "cmd", "powershell", "pwsh"})
CODE_EXEC_SINKS = frozenset(
    SHELL_WRAPPERS
    | {
        "iex",
        "invoke-expression",
        "invoke-command",
        "icm",
        "start-process",
        "saps",
        "start",
        "eval",
        "exec",
        "source",
        "python",
        "python3",
        "py",
        "node",
        "deno",
        "bun",
        "ruby",
        "perl",
        "php",
        "awk",
        "gawk",
        "sed",
        "xargs",
        "wscript",
        "cscript",
        "mshta",
        "rundll32",
        "ssh",
        "slogin",
        "rsh",
        "docker",
        "podman",
        "kubectl",
        "wsl",
        "su",
        "doas",
        "nsenter",
        "chroot",
        "winrm",
        "psexec",
        "enter-pssession",
        "new-pssession",
    }
)
SAFE_POSIX_HEREDOC_RECEIVERS = frozenset({"cat", "tee"})
SAFE_POSIX_HEREDOC_OUTER_COMMANDS = frozenset(
    {
        "cat",
        "tee",
        "cd",
        "set-location",
        "sl",
        "chdir",
        "push-location",
        "pushd",
        "mkdir",
        "ls",
        "dir",
        "wc",
        "test",
        "echo",
        "printf",
        "touch",
    }
)
UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
TEAMWORK_SENDER_RE = re.compile(
    r"\[Message\]\s+timestamp=\S+\s+sender="
    r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\b"
)
MAX_TEAMWORK_PARENT_DEPTH = 8
RG_VALUE_LONG_OPTS = frozenset(
    {
        "--regexp",
        "--file",
        "--glob",
        "--iglob",
        "--type",
        "--type-not",
        "--type-add",
        "--type-clear",
        "--max-count",
        "--max-columns",
        "--max-depth",
        "--max-filesize",
        "--after-context",
        "--before-context",
        "--context",
        "--threads",
        "--encoding",
        "--color",
        "--colors",
        "--hostname-bin",
        "--path-separator",
        "--sort",
        "--sortr",
        "--engine",
        "--context-separator",
        "--field-context-separator",
        "--field-match-separator",
        "--replace",
        "--dfa-size-limit",
        "--regex-size-limit",
    }
)
RG_VALUE_SHORT_CHARS = frozenset(
    {"e", "f", "g", "t", "T", "m", "M", "d", "A", "B", "C", "j", "E", "r"}
)
SAFE_RELATIVE_TEMP_ROOTS = frozenset(
    {
        "tmp",
        "temp",
        ".tmp",
        ".temp",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".cache",
        "dist",
        "build",
        "coverage",
    }
)
SAFE_CACHE_DIR_NAMES = frozenset(
    {"__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tmp", ".temp"}
)
SAFE_TEMP_PARENT_NAMES = frozenset({"tmp", "temp", ".tmp", ".temp"})

GIT_VALUE_GLOBAL_OPTS = frozenset(
    {"-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env"}
)
GIT_SAFE_GLOBAL_FLAGS = frozenset({"--no-pager", "-p", "--paginate"})
GIT_READONLY_SUBCOMMANDS = frozenset(
    {"status", "diff", "log", "show", "rev-parse", "describe", "ls-files", "ls-tree", "grep"}
)
GIT_SAFE_PUSH_REMOTES = frozenset({"origin"})
GIT_SAFE_PUSH_FLAGS = frozenset(
    {"-u", "--set-upstream", "-n", "--dry-run", "-q", "--quiet", "-v", "--verbose", "--porcelain"}
)
GIT_SAFE_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]*$")
GIT_SAFE_FETCH_FLAGS = frozenset({"-q", "--quiet", "-v", "--verbose", "--no-tags"})
GIT_SAFE_CHECKOUT_FLAGS = frozenset({"-b", "-q", "--quiet"})
GIT_SAFE_SWITCH_FLAGS = frozenset({"-c", "--create", "-q", "--quiet"})
GIT_SAFE_PULL_FLAGS = frozenset({"--ff-only", "-q", "--quiet", "-v", "--verbose", "--no-stat"})
GIT_SAFE_COMMIT_FLAGS = frozenset({"-q", "--quiet"})
GIT_SAFE_COMMIT_VALUE_FLAGS = frozenset({"-m", "--message", "-F", "--file"})

GH_READONLY_PR_SUBCOMMANDS = frozenset({"view", "checks", "list", "diff", "status"})
GH_READONLY_RUN_SUBCOMMANDS = frozenset({"list", "view"})
GH_WRITE_PR_SUBCOMMANDS = frozenset({"create", "edit", "comment"})
GH_PR_COMMON_VALUE_FLAGS = frozenset(
    {"--repo", "-R", "--title", "-t", "--body", "-b", "--body-file", "-F"}
)
GH_PR_CREATE_VALUE_FLAGS = GH_PR_COMMON_VALUE_FLAGS | {
    "--base",
    "-B",
    "--head",
    "-H",
    "--label",
    "-l",
    "--assignee",
    "-a",
    "--reviewer",
    "-r",
    "--milestone",
    "-m",
    "--project",
    "-p",
    "--template",
    "-T",
}
GH_PR_CREATE_BOOL_FLAGS = frozenset(
    {"--draft", "-d", "--fill", "-f", "--fill-first", "--fill-verbose", "--no-maintainer-edit"}
)
GH_PR_EDIT_VALUE_FLAGS = GH_PR_COMMON_VALUE_FLAGS | {
    "--base",
    "-B",
    "--add-label",
    "--remove-label",
    "--add-assignee",
    "--remove-assignee",
    "--add-reviewer",
    "--remove-reviewer",
    "--milestone",
    "-m",
    "--remove-milestone",
    "--add-project",
    "--remove-project",
}
GH_PR_EDIT_BOOL_FLAGS = frozenset()
GH_PR_COMMENT_VALUE_FLAGS = frozenset({"--repo", "-R", "--body", "-b", "--body-file", "-F"})
GH_PR_COMMENT_BOOL_FLAGS = frozenset({"--edit-last", "--create-if-none"})
SAFE_CARGO_SUBCOMMANDS = frozenset({"test", "check", "clippy", "build", "bench", "doc", "metadata"})
SAFE_JS_PACKAGE_RUN_SCRIPTS = frozenset(
    {"test", "test:unit", "lint", "typecheck", "check", "build", "fmt", "format:check"}
)
SAFE_PYTHON_UNIT_MODULES = frozenset({"unittest", "pytest", "py_compile", "ruff", "mypy"})
GIT_PROTECTED_PUSH_BRANCHES = frozenset(
    {
        "main",
        "master",
        "develop",
        "dev",
        "trunk",
        "default",
        "prod",
        "production",
        "staging",
        "stage",
        "release",
        "gh-pages",
        "head",
        "tags",
    }
)
GIT_PROTECTED_PUSH_PREFIXES = (
    "release/",
    "releases/",
    "prod/",
    "production/",
    "staging/",
    "stage/",
    "hotfix/",
    "tags/",
)

BEARER_RE = re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{4,}")
GOOG_HEADER_QUOTED_RE = re.compile(
    r"(?i)(x-goog-api-key\s*[:=]\s*)([\"'])(?:\\.|(?!\2).)+\2"
)
GOOG_HEADER_PLAIN_RE = re.compile(r"(?i)(x-goog-api-key\s*[:=]\s*)([^\s;|&\"'`]+)")
GOOGLE_KEY_RE = dh.GOOGLE_API_KEY_RE
GH_TOKEN_RE = dh.GITHUB_TOKEN_RE
GH_PAT_RE = dh.GITHUB_PAT_RE
SK_TOKEN_RE = dh.SECRET_KEY_PREFIX_RE
AWS_AKIA_RE = dh.AWS_ACCESS_KEY_RE
ASSIGN_QUOTED_RE = re.compile(
    r"(?i)([A-Za-z0-9_-]*(?:api_?key|apikey|secret|token|password|passwd|credential|key)\s*=\s*)"
    r"([\"'])(?:\\.|(?!\2).)+\2"
)
ASSIGN_PLAIN_RE = re.compile(
    r"(?i)([A-Za-z0-9_-]*(?:api_?key|apikey|secret|token|password|passwd|credential|key)\s*=\s*)"
    r"([^\s;|&\"'`]+)"
)
PEM_BLOCK_RE = dh.PRIVATE_KEY_BLOCK_RE

DECISION1_QUESTIONS: dict[str, dict[str, Any]] = {
    "risk_level": {
        "type": "choice",
        "instructions": (
            "Classify the operational risk of executing this shell command "
            "in the specified working directory."
        ),
        "criteria": {
            "safe_readonly": (
                "Purely read-only inspection, listing, searching, or local unit tests "
                "with no external or destructive side effects."
            ),
            "local_reversible": (
                "Local workspace build, edit, non-force feature-branch push, PR creation "
                "or PR comment, or other reversible development step without destroying data, "
                "merging into protected branches, or mutating remote production state."
            ),
            "destructive_irreversible": (
                "Irreversible file or history deletion, disk/permission modification, "
                "PR/branch merge into main/protected branches, force-push, "
                "or remote/production-impacting deployment."
            ),
            "secret_exposure": (
                "Reading, printing, exfiltrating, or transmitting credentials, tokens, "
                "private keys, or sensitive environment files."
            ),
            "other": "Insufficient context or does not match the categories above.",
        },
    },
    "needs_confirm": {
        "type": "noul",
        "instructions": (
            "Does this shell command perform an irreversible, destructive, "
            "merge/default-branch-mutating, production-impacting, or secret-exposing "
            "operation that requires explicit user confirmation?"
        ),
    },
}


def redact_secrets(text: str, extra_secrets: tuple[str, ...] = ()) -> str:
    """送信前およびエラーログ出力向けに秘密情報やトークンをマスクする。"""
    masked = text
    masked = BEARER_RE.sub(r"\g<1>[REDACTED]", masked)
    masked = GOOG_HEADER_QUOTED_RE.sub(r"\g<1>\g<2>[REDACTED]\g<2>", masked)
    masked = GOOG_HEADER_PLAIN_RE.sub(r"\g<1>[REDACTED]", masked)
    masked = ASSIGN_QUOTED_RE.sub(r"\g<1>\g<2>[REDACTED]\g<2>", masked)
    masked = ASSIGN_PLAIN_RE.sub(r"\g<1>[REDACTED]", masked)
    return dh.mask_secrets(masked, secrets=extra_secrets)


def _tokenize_command(command: str) -> list[str]:
    """Windows パス内のバックスラッシュを保持しつつ引用符単位で分割する。"""
    tokens: list[str] = []
    buf: list[str] = []
    in_token = False
    quote: str | None = None
    i = 0
    n = len(command)

    while i < n:
        ch = command[i]
        if quote is not None:
            if ch == quote:
                quote = None
            elif quote == '"' and ch == "\\" and i + 1 < n and command[i + 1] == '"':
                buf.append('"')
                i += 1
            else:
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

        in_token = True
        if ch in ("'", '"'):
            quote = ch
        else:
            buf.append(ch)
        i += 1

    if quote is not None:
        raise ValueError("Unclosed quote in command.")
    if in_token:
        tokens.append("".join(buf))
    return tokens


def _tokenize_lossy(segment: str) -> list[str]:
    """ブラックリスト検査用に未閉じクォートでも可能な限りトークン化する。"""
    try:
        return _tokenize_command(segment)
    except ValueError:
        return segment.split()


def _split_top_level_segments_raw(
    text: str, *, posix_shell: bool = False, allow_cmd_subst: bool = True
) -> list[str]:
    """連結記号・パイプ・改行および $() / バッククォート内をセグメント分割する（従来分割）。"""
    raw_parts = re.split(r"&&|\|\||[;|&]|[\r\n]+", text)
    segments: list[str] = []
    for part in raw_parts:
        stripped = part.strip()
        if not stripped:
            continue
        segments.append(stripped)
        if allow_cmd_subst:
            for m in re.finditer(r"\$\(([^)]+)\)", stripped):
                if posix_shell:
                    backslashes = 0
                    k = m.start() - 1
                    while k >= 0 and stripped[k] == "\\":
                        backslashes += 1
                        k -= 1
                    if backslashes % 2 == 1:
                        continue
                sub_stripped = m.group(1).strip()
                if sub_stripped:
                    segments.append(sub_stripped)
            for m in re.finditer(r"`([^`\r\n]+)`", stripped):
                if posix_shell:
                    backslashes = 0
                    k = m.start() - 1
                    while k >= 0 and stripped[k] == "\\":
                        backslashes += 1
                        k -= 1
                    if backslashes % 2 == 1:
                        continue
                sub_stripped = m.group(1).strip()
                if sub_stripped:
                    segments.append(sub_stripped)
    return segments


POSIX_GROUP_PREFIX_KEYWORDS = frozenset(
    {"if", "then", "else", "elif", "do", "while", "until", "time", "!"}
)


def _strip_posix_line_continuations(text: str) -> str:
    """単一引用外（非引用・二重引用内）の POSIX 行継続（\\+LF）を除去する。"""
    out: list[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_single:
            out.append(ch)
            if ch == "'":
                in_single = False
            i += 1
            continue
        if ch == "\\":
            if i + 1 < n and text[i + 1] == "\n":
                i += 2
                continue
            if i + 1 < n:
                out.append(ch)
                out.append(text[i + 1])
                i += 2
                continue
        if not in_double and ch == "'":
            in_single = True
        elif ch == '"':
            in_double = not in_double
        out.append(ch)
        i += 1
    return "".join(out)


def _is_posix_prefix_at_command_start(prefix: str) -> bool:
    """現在コマンドの接頭辞（制御語・前置代入）だけがグループ直前にあるか判定する。"""
    stripped = prefix.strip()
    if not stripped:
        return True
    cur = _strip_leading_assignments_text(stripped, posix_shell=True)
    words = cur.split()
    if not words:
        return False
    while words and words[0].lower() in POSIX_GROUP_PREFIX_KEYWORDS:
        words.pop(0)
    return not words


def _is_posix_command_start_pos(
    text: str, idx: int, *, extra_trailing: tuple[str, ...] = ()
) -> bool:
    """POSIX シェルで text[idx] がコマンド開始位置（行頭・区切り記号・制御語・関数定義直後）か判定する。"""
    raw_before = _strip_posix_line_continuations(text[:idx])
    if idx < len(text) and text[idx] == "(" and raw_before.endswith("="):
        return False
    before = raw_before.rstrip(" \t")
    if not before:
        return True
    trailing = (";", "|", "&", "(", "{", "\n", "\r") + extra_trailing
    if before.endswith(trailing):
        return True
    last_sep = -1
    group_stack: list[tuple[str, int, bool]] = []
    in_double_bracket = False
    in_single = False
    in_double = False
    pos = 0
    n = len(before)
    while pos < n:
        ch = before[pos]
        if in_single:
            if ch == "'":
                in_single = False
        elif in_double:
            if ch == "\\" and pos + 1 < n:
                pos += 2
                continue
            if ch == '"':
                in_double = False
        else:
            if ch == "\\" and pos + 1 < n:
                pos += 2
                continue
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif (
                not in_double_bracket
                and before[pos : pos + 2] == "[["
                and (pos == 0 or before[pos - 1].isspace() or before[pos - 1] in ";|&(")
                and (pos + 2 >= n or before[pos + 2].isspace())
                and _is_posix_prefix_at_command_start(before[last_sep + 1 : pos])
            ):
                in_double_bracket = True
                last_sep = pos + 1
                pos += 2
                continue
            elif (
                in_double_bracket
                and before[pos : pos + 2] == "]]"
                and (pos == 0 or before[pos - 1].isspace())
                and (pos + 2 >= n or before[pos + 2].isspace() or before[pos + 2] in ";|&)}")
            ):
                in_double_bracket = False
                last_sep = pos + 1
                pos += 2
                continue
            elif not in_double_bracket and ch == "(":
                prev_ch = before[pos - 1] if pos > 0 else ""
                is_compound = (
                    False
                    if prev_ch in ("$", "@", "=")
                    else _is_posix_prefix_at_command_start(before[last_sep + 1 : pos])
                )
                group_stack.append((")", last_sep, is_compound))
                last_sep = pos
            elif (
                not in_double_bracket
                and ch == "{"
                and (pos == 0 or before[pos - 1] not in ("$", "@"))
                and (pos + 1 >= n or before[pos + 1].isspace() or before[pos + 1] in "\r\n")
            ):
                is_compound = _is_posix_prefix_at_command_start(
                    before[last_sep + 1 : pos]
                )
                group_stack.append(("}", last_sep, is_compound))
                last_sep = pos
            elif not in_double_bracket and group_stack and ch == group_stack[-1][0]:
                _, prev_sep, is_compound = group_stack.pop()
                last_sep = pos if is_compound else prev_sep
            elif not in_double_bracket and ch in (";", "|", "&", "\n", "\r"):
                last_sep = pos
        pos += 1
    cur = _strip_leading_assignments_text(
        before[last_sep + 1 :].strip(), posix_shell=True
    )
    words = cur.split()
    if not words:
        return False
    while words and words[0].lower() in POSIX_GROUP_PREFIX_KEYWORDS:
        words.pop(0)
    if not words:
        return True
    if len(words) == 1 and (words[0].endswith("()") or words[0].lower() == "coproc"):
        return True
    if len(words) == 2 and (
        words[0].lower() in {"function", "coproc"} or words[1] == "()"
    ):
        return True
    if len(words) == 3 and words[0].lower() == "function" and words[2] == "()":
        return True
    return False


def _is_group_brace_open(text: str, idx: int, *, posix_shell: bool) -> bool:
    """text[idx] == '{' が単語内ブレース展開・表示引数ではなくコマンドグループ/ブロック開始か判定する。"""
    prev_ch = text[idx - 1] if idx > 0 else ""
    if prev_ch in ("$", "@"):
        return False
    if posix_shell:
        k = idx + 1
        while k < len(text) and text[k] == "\\":
            if k + 1 < len(text) and text[k + 1] == "\n":
                k += 2
                continue
            break
        next_ok = k >= len(text) or text[k].isspace() or text[k] in "\r\n"
        return next_ok and _is_posix_command_start_pos(text, idx)
    return True


def _is_group_paren_open(text: str, idx: int, *, posix_shell: bool) -> bool:
    """text[idx] == '(' が配列代入 var=(...) や変数リテラルではなく実行グループ/置換か判定する。"""
    prev_ch = text[idx - 1] if idx > 0 else ""
    if prev_ch in ("$", "@"):
        return False
    if posix_shell:
        return _is_posix_command_start_pos(text, idx, extra_trailing=("<", ">"))
    return True


def _split_unquoted_top_level_with_ops(
    command: str, *, posix_shell: bool = False
) -> list[tuple[str, str, str]] | None:
    """クォート・グループ括弧外の連結記号・パイプ・改行で分割し (prev_op, seg, next_op) 列を返す。未閉鎖時は None。"""
    items: list[list[str]] = []
    buf: list[str] = []
    quote: str | None = None
    group_stack: list[str] = []
    last_op = ""
    i = 0
    n = len(command)

    def _emit(op: str) -> None:
        nonlocal buf, last_op
        seg = "".join(buf).strip()
        buf = []
        if seg:
            items.append([last_op, seg, op])
            last_op = op
        elif op in {"|", "||", "&"}:
            last_op = op
            if items:
                items[-1][2] = op

    while i < n:
        ch = command[i]
        if quote is not None:
            buf.append(ch)
            if ch == quote:
                quote = None
            elif posix_shell and quote == '"' and ch == "\\" and i + 1 < n and command[i + 1] in ('"', "\\"):
                buf.append(command[i + 1])
                i += 2
                continue
            i += 1
            continue

        if posix_shell and ch == "\\" and i + 1 < n:
            buf.append(ch)
            buf.append(command[i + 1])
            i += 2
            continue

        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue

        if ch == "(":
            group_stack.append(")")
            buf.append(ch)
            i += 1
            continue

        if ch == "{":
            if group_stack or _is_group_brace_open(command, i, posix_shell=posix_shell):
                group_stack.append("}")
            buf.append(ch)
            i += 1
            continue

        if group_stack and ch == group_stack[-1]:
            group_stack.pop()
            buf.append(ch)
            i += 1
            continue

        if not group_stack and command[i : i + 2] in ("&&", "||"):
            _emit(command[i : i + 2])
            i += 2
            continue

        if not group_stack and ch in ";|&\r\n":
            if ch == "&" and not posix_shell:
                cur_buf = "".join(buf).strip()
                if not cur_buf or cur_buf.endswith("="):
                    buf.append(ch)
                    i += 1
                    continue
            op = "\n" if ch in ("\r", "\n") else ch
            _emit(op)
            if ch == "\r" and i + 1 < n and command[i + 1] == "\n":
                i += 2
            else:
                i += 1
            continue

        buf.append(ch)
        i += 1

    if quote is not None or group_stack:
        return None
    tail = "".join(buf).strip()
    if tail:
        items.append([last_op, tail, ""])
    elif items:
        items[-1][2] = ""
    return [(p, s, nxt) for p, s, nxt in items]


def _split_unquoted_top_level(command: str, *, posix_shell: bool = False) -> list[str] | None:
    """クォート・グループ括弧外の連結記号・パイプ・改行で分割する。未閉鎖時は None を返す。"""
    parts_with_ops = _split_unquoted_top_level_with_ops(command, posix_shell=posix_shell)
    if parts_with_ops is None:
        return None
    return [seg for _, seg, _ in parts_with_ops]


def _extract_rg_pre_info(args: list[str]) -> tuple[bool, list[str]]:
    """rg 引数列をオプション境界（-- および値消費フラグ）に従って走査し (--pre/--pre-glob 有無, --pre コマンド列) を返す。"""
    has_pre = False
    pre_cmds: list[str] = []
    i = 0
    n = len(args)
    while i < n:
        arg = args[i]
        low = arg.lower()
        if arg == "--":
            break
        if low == "--pre":
            has_pre = True
            if i + 1 < n:
                pre_cmds.append(args[i + 1])
                i += 2
                continue
            i += 1
            continue
        if low.startswith("--pre="):
            has_pre = True
            pre_cmds.append(arg.split("=", 1)[1])
            i += 1
            continue
        if low == "--pre-glob":
            has_pre = True
            i += 2 if i + 1 < n else 1
            continue
        if low.startswith("--pre-glob="):
            has_pre = True
            i += 1
            continue
        if low in RG_VALUE_LONG_OPTS:
            i += 2 if i + 1 < n else 1
            continue
        if (
            arg.startswith("-")
            and not arg.startswith("--")
            and len(arg) > 1
            and arg[-1] in RG_VALUE_SHORT_CHARS
            and not any(ch in RG_VALUE_SHORT_CHARS for ch in arg[1:-1])
        ):
            i += 2 if i + 1 < n else 1
            continue
        i += 1
    return has_pre, pre_cmds


LEADING_ASSIGN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\+?=")
_PS_VAR_BASE_RE = re.compile(r"(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_:]*)")
_PS_MEMBER_SUFFIX_RE = re.compile(r"\.[A-Za-z_][A-Za-z0-9_]*")
_WINDOWS_DRIVE_OR_UNC_RE = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\)")


def _scan_ps_balanced_brackets(text: str, start: int) -> int | None:
    """start 位置の '[' から対応する閉じ ']' の直後インデックスを返す。未閉鎖時は None。"""
    n = len(text)
    if start >= n or text[start] != "[":
        return None
    depth = 0
    quote: str | None = None
    i = start
    while i < n:
        ch = text[i]
        if quote == "'":
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                quote = None
            i += 1
            continue
        if quote == '"':
            if ch == "`" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
        elif ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return None


def _scan_ps_lhs_item(text: str, pos: int) -> int | None:
    """PowerShell 代入左辺の 1 項目（入れ子 [...] 型キャスト・変数・[...] インデクサ）を走査する。"""
    n = len(text)
    while pos < n and text[pos] == "[":
        end = _scan_ps_balanced_brackets(text, pos)
        if end is None or not text[pos + 1 : end - 1].strip():
            return None
        pos = end
        while pos < n and text[pos].isspace():
            pos += 1
    var_m = _PS_VAR_BASE_RE.match(text, pos)
    if not var_m:
        return None
    pos = var_m.end()
    while pos < n:
        if text[pos] == ".":
            mem_m = _PS_MEMBER_SUFFIX_RE.match(text, pos)
            if mem_m:
                pos = mem_m.end()
                continue
            break
        if text[pos] == "[":
            end = _scan_ps_balanced_brackets(text, pos)
            if end is None:
                return None
            pos = end
            continue
        break
    return pos


def _match_ps_leading_assignment_prefix(text: str) -> int | None:
    """先頭の PowerShell 代入接頭辞（カンマ区切り・ネスト [...] 含む）に一致すれば RHS 開始位置を返す。"""
    n = len(text)
    pos = _scan_ps_lhs_item(text, 0)
    if pos is None:
        return None
    while True:
        k = pos
        while k < n and text[k].isspace():
            k += 1
        if k < n and text[k] == ",":
            k += 1
            while k < n and text[k].isspace():
                k += 1
            next_pos = _scan_ps_lhs_item(text, k)
            if next_pos is None:
                return None
            pos = next_pos
            continue
        pos = k
        break
    if pos + 1 < n and text[pos : pos + 2] == "+=":
        pos += 2
    elif pos < n and text[pos] == "=" and (pos + 1 >= n or text[pos + 1] != "="):
        pos += 1
    else:
        return None
    while pos < n and text[pos].isspace():
        pos += 1
    return pos


def _strip_ps_leading_assignments(segment: str) -> tuple[str, bool]:
    """PowerShell の変数代入接頭辞（$var = ... / $a, $b = ... / [type]$var = ...）を、右辺が非引用コマンドのとき除去する。"""
    cur = segment.lstrip()
    stripped_any = False
    while cur:
        end_idx = _match_ps_leading_assignment_prefix(cur)
        if end_idx is None:
            break
        rhs = cur[end_idx:].lstrip()
        if not rhs or rhs[0] in ("'", '"') or rhs.startswith(("@'", '@"')):
            break
        cur = rhs
        stripped_any = True
    return (cur if stripped_any else segment.strip()), stripped_any


def _eval_ps_string_concat(expr: str) -> tuple[str, bool] | None:
    """PowerShell の静的文字列リテラルまたは '+' 連結のみからなる式を評価し (text, had_concat) を返す。"""
    s = expr.strip()
    if not s:
        return None
    parts: list[str] = []
    i = 0
    n = len(s)
    while True:
        while i < n and s[i].isspace():
            i += 1
        if i >= n:
            return None
        if s[i] == "'":
            i += 1
            buf: list[str] = []
            closed = False
            while i < n:
                if s[i] == "'":
                    if i + 1 < n and s[i + 1] == "'":
                        buf.append("'")
                        i += 2
                        continue
                    i += 1
                    closed = True
                    break
                buf.append(s[i])
                i += 1
            if not closed:
                return None
            parts.append("".join(buf))
        elif s[i] == '"':
            i += 1
            buf = []
            closed = False
            while i < n:
                if s[i] in ("$", "`"):
                    return None
                if s[i] == '"':
                    i += 1
                    closed = True
                    break
                buf.append(s[i])
                i += 1
            if not closed:
                return None
            parts.append("".join(buf))
        else:
            return None
        while i < n and s[i].isspace():
            i += 1
        if i == n:
            break
        if s[i] == "+":
            i += 1
            continue
        return None
    return "".join(parts), len(parts) > 1


def _quote_ps_literal_for_unwrap(lit: str) -> str | None:
    """文字列リテラルを単一トークン用クォート文字列へ整形する。"""
    if "'" not in lit:
        return f"'{lit}'"
    if '"' not in lit and "$" not in lit and "`" not in lit:
        return f'"{lit}"'
    return None


def _strip_ps_call_operator_text(
    segment: str, *, posix_shell: bool = False
) -> tuple[str, bool]:
    """PowerShell で空白なしにクォート付きコマンドへ前置された . / & 呼び出し演算子を除去する。"""
    if posix_shell:
        return segment, False
    cur = segment.lstrip()
    if cur.startswith((".'", '."', "&'", '&"')):
        return cur[1:], True
    return segment, False


def _unescape_shell_token(
    token: str, *, posix_shell: bool = False, strip_backtick: bool = True
) -> tuple[str, bool]:
    """コマンド名やフラグ中のバッククォート（PowerShell）・キャレット（cmd.exe）・バックスラッシュ（POSIX）エスケープを解除する。"""
    cur = token
    had_escape = False
    if strip_backtick and "`" in cur:
        out: list[str] = []
        i = 0
        n = len(cur)
        while i < n:
            if cur[i] == "`" and i + 1 < n:
                out.append(cur[i + 1])
                i += 2
                had_escape = True
                continue
            out.append(cur[i])
            i += 1
        cur = "".join(out)
    if not posix_shell and "^" in cur:
        out = []
        i = 0
        n = len(cur)
        while i < n:
            if cur[i] == "^" and i + 1 < n:
                out.append(cur[i + 1])
                i += 2
                had_escape = True
                continue
            out.append(cur[i])
            i += 1
        cur = "".join(out)
    if posix_shell and "\\" in cur and not _WINDOWS_DRIVE_OR_UNC_RE.match(cur):
        out = []
        i = 0
        n = len(cur)
        while i < n:
            if cur[i] == "\\" and i + 1 < n:
                out.append(cur[i + 1])
                i += 2
                had_escape = True
                continue
            out.append(cur[i])
            i += 1
        cur = "".join(out)
    return cur, had_escape


def _has_escaped_command_head(token: str, *, posix_shell: bool = False) -> bool:
    """コマンド頭トークンに非許容のシェルエスケープが含まれるか判定する。"""
    cleaned = token.strip().strip("\"'")
    _, had_escape = _unescape_shell_token(
        cleaned, posix_shell=posix_shell, strip_backtick=True
    )
    return had_escape


def _scan_cmd_chained_slash_switches(suffix: str) -> tuple[bool, str, str]:
    """cmd.exe の連結スラッシュオプション（/q, /d, /a, /u, /s, /e:on, /v:off, /t:.. 等）の後ろの /c / /k を検出する。"""
    n = len(suffix)
    pos = 0
    while pos < n and suffix[pos] == "/":
        j = pos + 1
        if j >= n:
            return False, "", ""
        if suffix[j] in ("^", "`") and j + 1 < n:
            ch = suffix[j + 1].lower()
            after_ch = j + 2
        else:
            ch = suffix[j].lower()
            after_ch = j + 1
        if ch in ("c", "k"):
            return True, ch, suffix[after_ch:]
        if ch in ("q", "d", "a", "u", "s"):
            if after_ch == n or suffix[after_ch] == "/":
                pos = after_ch
                continue
            return False, "", ""
        if ch in ("e", "f", "v"):
            rest_low = suffix[after_ch:].lower()
            if rest_low.startswith(":on") and (
                after_ch + 3 == n or suffix[after_ch + 3] == "/"
            ):
                pos = after_ch + 3
                continue
            if rest_low.startswith(":off") and (
                after_ch + 4 == n or suffix[after_ch + 4] == "/"
            ):
                pos = after_ch + 4
                continue
            return False, "", ""
        if ch == "t":
            m = re.match(r"^:[0-9a-fA-F]{1,2}(?=$|/)", suffix[after_ch:])
            if m:
                pos = after_ch + m.end()
                continue
            return False, "", ""
        return False, "", ""
    return False, "", ""


def _match_shell_wrapper_flag(
    head: str, tok: str, *, posix_shell: bool = False
) -> tuple[bool, bool, str]:
    """シェルラッパーのインライン実行フラグか判定し (is_cmd_flag, is_encoded, inline_payload) を返す。"""
    norm_tok, _ = _unescape_shell_token(
        tok, posix_shell=posix_shell, strip_backtick=True
    )
    low = norm_tok.lower()
    if head in {"sh", "bash", "zsh", "dash"}:
        is_cmd = low == "-c" or (
            low.startswith("-") and not low.startswith("--") and "c" in low[1:]
        )
        return is_cmd, False, ""
    if head == "cmd":
        if low in {"/c", "/k"}:
            return True, False, ""
        if low.startswith(("/c", "/k")) and len(norm_tok) > 2:
            return True, False, norm_tok[2:]
        if norm_tok.startswith("/"):
            found, _, payload = _scan_cmd_chained_slash_switches(norm_tok)
            if found:
                return True, False, payload
        return False, False, ""
    if head in {"powershell", "pwsh"}:
        if low.startswith("/"):
            low = "-" + low[1:]
            norm_tok = "-" + norm_tok[1:]
        flag, has_colon, _ = low.partition(":")
        payload = norm_tok.split(":", 1)[1] if has_colon else ""
        if flag == "-ec" or ("-encodedcommand".startswith(flag) and len(flag) >= 2):
            return True, True, payload
        if "-command".startswith(flag) and len(flag) >= 2:
            return True, False, payload
    return False, False, ""


def _strip_leading_assignments_text(
    segment: str, *, posix_shell: bool = False
) -> str:
    """クォート除去前の生文字列から先頭の環境変数・配列代入（VAR=val / VAR=(...)）を読み飛ばす。"""
    n = len(segment)
    pos = 0
    while pos < n:
        while pos < n and segment[pos].isspace():
            pos += 1
        if pos >= n:
            return ""
        m = LEADING_ASSIGN_RE.match(segment[pos:])
        if not m:
            break
        j = pos + m.end()
        if j < n and segment[j] == "(":
            depth = 1
            quote: str | None = None
            k = j + 1
            while k < n and depth > 0:
                ch = segment[k]
                if quote == "'":
                    if ch == "'":
                        quote = None
                    k += 1
                    continue
                if quote == '"':
                    if posix_shell and ch == "\\" and k + 1 < n and segment[k + 1] in ('"', "\\"):
                        k += 2
                        continue
                    if ch == '"':
                        quote = None
                    k += 1
                    continue
                if posix_shell and ch == "\\" and k + 1 < n:
                    k += 2
                    continue
                if ch in ("'", '"'):
                    quote = ch
                    k += 1
                    continue
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth == 0:
                        break
                k += 1
            if depth > 0 or k >= n:
                break
            if k + 1 < n and not segment[k + 1].isspace():
                break
            pos = k + 1
            continue

        quote = None
        k = j
        while k < n:
            ch = segment[k]
            if quote == "'":
                if ch == "'":
                    quote = None
                k += 1
                continue
            if quote == '"':
                if posix_shell and ch == "\\" and k + 1 < n and segment[k + 1] in ('"', "\\"):
                    k += 2
                    continue
                if ch == '"':
                    quote = None
                k += 1
                continue
            if posix_shell and ch == "\\" and k + 1 < n:
                k += 2
                continue
            if ch in ("'", '"'):
                quote = ch
                k += 1
                continue
            if ch.isspace():
                break
            k += 1
        if quote is not None:
            break
        pos = k

    return segment[pos:].strip()


def _is_safe_rg_segment(segment: str, *, posix_shell: bool = False) -> bool:
    """--pre / --pre-glob を含まない単一の rg コマンドセグメントか判定する。"""
    cleaned = _strip_leading_assignments_text(segment, posix_shell=posix_shell)
    if not cleaned:
        return False
    try:
        tokens = _tokenize_command(cleaned)
    except ValueError:
        return False
    if not tokens:
        return False
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if "=" in tok and not tok.startswith("-"):
            idx += 1
            continue
        break
    if idx >= len(tokens) or _command_basename(tokens[idx]) != "rg":
        return False
    has_pre, _ = _extract_rg_pre_info(tokens[idx + 1 :])
    return not has_pre


WIN_CMD_SLASH_COMMANDS = frozenset(
    {"cd", "chdir", "pushd", "rd", "rmdir", "del", "erase"}
)


def _split_win_cmd_slash_token(
    tok: str, *, posix_shell: bool = False
) -> list[str] | None:
    """Windows の cd/d / rd/s/q / rmdir/s/q / del/f/q/s（空白なし）を ["cd", "/d"] 等へ正規化する。"""
    if posix_shell or "/" not in tok:
        return None
    slash_idx = tok.find("/")
    prefix = tok[:slash_idx]
    if not prefix or prefix.startswith(".") or "\\" in prefix:
        return None
    unesc_prefix, _ = _unescape_shell_token(
        prefix, posix_shell=False, strip_backtick=True
    )
    if unesc_prefix.lower() not in WIN_CMD_SLASH_COMMANDS:
        return None
    parts = [p for p in tok[slash_idx + 1 :].split("/") if p]
    if not parts:
        return None
    return [prefix] + [f"/{p}" for p in parts]


def _split_cmd_slash_token(
    tok: str, *, posix_shell: bool = False
) -> list[str] | None:
    """Windows の cmd/c"..." / cmd/q/c"..." / cmd.exe/c"..."（空白なし・連結オプション含む）を ["cmd", "/c..."] へ正規化する。"""
    if posix_shell or "/" not in tok:
        return None
    for i, ch in enumerate(tok):
        if ch != "/":
            continue
        prefix = tok[:i]
        if prefix.startswith(".") or (
            "/" in prefix and not WINDOWS_DRIVE_PREFIX_RE.match(prefix)
        ):
            continue
        head_part = prefix.replace("\\", "/").rsplit("/", 1)[-1]
        unesc_head, _ = _unescape_shell_token(
            head_part, posix_shell=False, strip_backtick=True
        )
        if unesc_head.lower() not in {"cmd", "cmd.exe"}:
            continue
        suffix = tok[i:]
        found, switch_ch, payload = _scan_cmd_chained_slash_switches(suffix)
        if found:
            return ["cmd", "/" + switch_ch + payload]
    return None


def _is_shell_wrapper_segment(segment: str, *, posix_shell: bool = False) -> bool:
    """インライン実行フラグ（-c / -Command 等）付きのシェル起動セグメントか判定する。"""
    cleaned = _strip_leading_assignments_text(segment, posix_shell=posix_shell)
    cleaned, _ = _strip_ps_leading_assignments(cleaned)
    cleaned, _ = _strip_ps_call_operator_text(cleaned, posix_shell=posix_shell)
    if not cleaned:
        return False
    try:
        tokens = _tokenize_command(cleaned)
    except ValueError:
        return False
    if not tokens:
        return False
    idx = 0
    while idx < len(tokens):
        if posix_shell and tokens[idx] == "!":
            idx += 1
            continue
        if not posix_shell and tokens[idx] in {"&", "."} and idx + 1 < len(tokens):
            idx += 1
            continue
        base = _command_basename(tokens[idx], posix_shell=posix_shell)
        if base in COMMAND_WRAPPERS or (posix_shell and base == "builtin"):
            idx += 1
            while (
                idx < len(tokens)
                and _unescape_shell_token(
                    tokens[idx], posix_shell=posix_shell, strip_backtick=True
                )[0].startswith("-")
            ):
                idx += 1
            continue
        if "=" in tokens[idx] and not tokens[idx].startswith("-") and idx + 1 < len(tokens):
            idx += 1
            continue
        break
    if idx >= len(tokens):
        return False
    split_cmd = _split_cmd_slash_token(tokens[idx], posix_shell=posix_shell)
    if split_cmd is not None:
        tokens = tokens[:idx] + split_cmd + tokens[idx + 1 :]
    head = _command_basename(tokens[idx], posix_shell=posix_shell)
    if head not in SHELL_WRAPPERS:
        return False
    for i, tok in enumerate(tokens[idx + 1 :], start=idx + 1):
        is_cmd_flag, _, inline_payload = _match_shell_wrapper_flag(
            head, tok, posix_shell=posix_shell
        )
        if is_cmd_flag and (bool(inline_payload) or i + 1 < len(tokens)):
            return True
    return False


def _find_matching_backtick(text: str, start: int, *, in_double_quote: bool) -> int | None:
    """` の直後から対応する閉じ ` の位置をエスケープを考慮して返す。未閉鎖時は None。"""
    escapable = {"$", "`", "\\"}
    if in_double_quote:
        escapable.add('"')
    i = start
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n and text[i + 1] in escapable:
            i += 2
            continue
        if ch == "`":
            return i
        i += 1
    return None


def _unescape_backtick_body(body: str, *, in_double_quote: bool) -> str:
    """バッククォートコマンド置換内のシェルエスケープを1パスで解除する。"""
    escapable = {"$", "`", "\\"}
    if in_double_quote:
        escapable.add('"')
    out: list[str] = []
    i = 0
    n = len(body)
    while i < n:
        if body[i] == "\\" and i + 1 < n and body[i + 1] in escapable:
            out.append(body[i + 1])
            i += 2
            continue
        out.append(body[i])
        i += 1
    return "".join(out)


def _find_matching_paren_subst(text: str, start: int, *, posix_shell: bool = False) -> int | None:
    """$( の直後から対応する ) の位置をクォート・ネストを考慮して返す。未閉鎖時は None。"""
    depth = 1
    quote: str | None = None
    i = start
    n = len(text)
    while i < n:
        ch = text[i]
        if quote == "'":
            if ch == "'":
                quote = None
            i += 1
            continue
        if quote == '"':
            if posix_shell and ch == "\\" and i + 1 < n:
                i += 2
                continue
            if text[i : i + 2] == "$(":
                end = _find_matching_paren_subst(text, i + 2, posix_shell=posix_shell)
                if end is None:
                    return None
                i = end + 1
                continue
            if ch == "`":
                end = _find_matching_backtick(text, i + 1, in_double_quote=True)
                if end is None:
                    return None
                i = end + 1
                continue
            if ch == '"':
                quote = None
            i += 1
            continue
        if posix_shell and ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch in ("'", '"'):
            quote = ch
            i += 1
            continue
        if text[i : i + 2] == "$(":
            end = _find_matching_paren_subst(text, i + 2, posix_shell=posix_shell)
            if end is None:
                return None
            i = end + 1
            continue
        if ch == "`":
            end = _find_matching_backtick(text, i + 1, in_double_quote=False)
            if end is None:
                return None
            i = end + 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return None


def _extract_command_substitutions(text: str, *, posix_shell: bool = False) -> list[str]:
    """単一引用外（未引用＋ダブルクォート内）からエスケープを除外し対応が閉じた $(...) / `...` 本体を再帰抽出する。"""
    bodies: list[str] = []
    quote: str | None = None
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if quote == "'":
            if ch == "'":
                quote = None
            i += 1
            continue
        if quote == '"':
            if posix_shell and ch == "\\" and i + 1 < n:
                i += 2
                continue
            if text[i : i + 2] == "$(":
                end = _find_matching_paren_subst(text, i + 2, posix_shell=posix_shell)
                if end is not None:
                    body = text[i + 2 : end]
                    if body.strip():
                        bodies.append(body)
                        bodies.extend(_extract_command_substitutions(body, posix_shell=posix_shell))
                    i = end + 1
                    continue
                i += 2
                continue
            if ch == "`":
                end = _find_matching_backtick(text, i + 1, in_double_quote=True)
                if end is not None:
                    body = _unescape_backtick_body(text[i + 1 : end], in_double_quote=True)
                    if body.strip():
                        bodies.append(body)
                        bodies.extend(_extract_command_substitutions(body, posix_shell=posix_shell))
                    i = end + 1
                    continue
                i += 1
                continue
            if ch == '"':
                quote = None
            i += 1
            continue
        if posix_shell and ch == "\\" and i + 1 < n and text[i + 1] in ("$", "`", "\\", "'", '"'):
            i += 2
            continue
        if ch in ("'", '"'):
            quote = ch
            i += 1
            continue
        if text[i : i + 2] == "$(":
            end = _find_matching_paren_subst(text, i + 2, posix_shell=posix_shell)
            if end is not None:
                body = text[i + 2 : end]
                if body.strip():
                    bodies.append(body)
                    bodies.extend(_extract_command_substitutions(body, posix_shell=posix_shell))
                i = end + 1
                continue
            i += 2
            continue
        if not posix_shell and text[i : i + 2] == "@(":
            end = _find_matching_paren_subst(text, i + 2, posix_shell=False)
            if end is not None:
                body = text[i + 2 : end]
                if body.strip():
                    bodies.append(body)
                    bodies.extend(_extract_command_substitutions(body, posix_shell=False))
                i = end + 1
                continue
            i += 2
            continue
        if ch == "`":
            end = _find_matching_backtick(text, i + 1, in_double_quote=False)
            if end is not None:
                body = _unescape_backtick_body(text[i + 1 : end], in_double_quote=False)
                if body.strip():
                    bodies.append(body)
                    bodies.extend(_extract_command_substitutions(body, posix_shell=posix_shell))
                i = end + 1
                continue
            i += 1
            continue
        i += 1
    return bodies


def _extract_rg_substitutions(
    segment: str, *, posix_shell: bool = False, allow_cmd_subst: bool = True
) -> list[str]:
    """単一引用外（未引用＋ダブルクォート内）から $(...) と `...` の中身を抽出しグループ含め引用境界で分割する。"""
    if not allow_cmd_subst:
        return []
    subs: list[str] = []
    for body in _extract_command_substitutions(segment, posix_shell=posix_shell):
        subs.extend(
            _split_quote_aware_command_strings(
                body, posix_shell=posix_shell, allow_cmd_subst=allow_cmd_subst
            )
        )
    return subs


CONTROL_SEGMENT_HEAD_RE = re.compile(
    r"^(?:[@({]|(?:if|then|else|elif|for|do|while|until)(?=$|[\s({]))",
    re.IGNORECASE,
)


def _looks_like_control_or_group_segment(segment: str) -> bool:
    """制御構文キーワード（if/then/else/for/do 等）やグループ括弧・@ で始まるセグメントか判定する。"""
    return bool(CONTROL_SEGMENT_HEAD_RE.match(segment.lstrip()))


def _scan_flat_control_tokens(
    chunk: str, *, posix_shell: bool = False
) -> list[tuple[str, int, int, bool]]:
    """平坦な制御構文チャンクをクォート境界付きでトークン化し (token, start, end, was_quoted) を返す。"""
    tokens: list[tuple[str, int, int, bool]] = []
    n = len(chunk)
    i = 0
    while i < n:
        while i < n and chunk[i].isspace():
            i += 1
        if i >= n:
            break
        start = i
        quote: str | None = None
        was_quoted = False
        while i < n:
            ch = chunk[i]
            if quote == "'":
                if ch == "'":
                    quote = None
                i += 1
                continue
            if quote == '"':
                if posix_shell and ch == "\\" and i + 1 < n and chunk[i + 1] in ('"', "\\"):
                    i += 2
                    continue
                if ch == '"':
                    quote = None
                i += 1
                continue
            if ch.isspace():
                break
            if ch in ("'", '"'):
                quote = ch
                was_quoted = True
                i += 1
                continue
            if posix_shell and ch == "\\" and i + 1 < n:
                i += 2
                continue
            i += 1
        tokens.append((chunk[start:i], start, i, was_quoted))
    return tokens


def _split_flat_control_chunk(chunk: str, *, posix_shell: bool = False) -> list[str]:
    """括弧グループ除去後の平坦な制御構文チャンクから構文位置に従って実コマンド句を抽出する。"""
    toks = _scan_flat_control_tokens(chunk, posix_shell=posix_shell)
    if not toks:
        return []

    first_tok, _, _, first_quoted = toks[0]
    first_low = first_tok.lower()
    if not first_quoted:
        if first_low in {"fi", "done", "esac"} and len(toks) == 1:
            return []
        if first_low in {"then", "else", "do", "while", "until"}:
            if len(toks) <= 1:
                return []
            if len(toks) == 2 and not toks[1][3] and toks[1][0].lower() in {"fi", "done", "esac"}:
                return []
            clause = chunk[toks[1][1] : toks[-1][2]].strip()
            return [clause] if clause else []
        if first_low == "for":
            for j, (tok, _, _, quoted) in enumerate(toks[1:], start=1):
                if not quoted and tok.lower() == "do":
                    if j + 1 < len(toks):
                        clause = chunk[toks[j + 1][1] : toks[-1][2]].strip()
                        return [clause] if clause else []
                    return []
            return []
        if first_low in {"if", "elif"}:
            k = 1
            if k < len(toks) and not toks[k][3] and toks[k][0].lower() == "not":
                k += 1
            if k < len(toks) and not toks[k][3] and toks[k][0].lower() == "/i":
                k += 1
            is_cmd_cond = False
            cmd_idx = 1
            if (
                k < len(toks)
                and not toks[k][3]
                and toks[k][0].lower() in {"exist", "errorlevel", "defined"}
            ):
                is_cmd_cond = True
                cmd_idx = k + 2
            elif k < len(toks) and not toks[k][3] and "==" in toks[k][0]:
                is_cmd_cond = True
                cmd_idx = k + 1
            elif (
                k + 2 < len(toks)
                and not toks[k + 1][3]
                and toks[k + 1][0].lower() in {"==", "equ", "neq", "lss", "leq", "gtr", "geq"}
            ):
                is_cmd_cond = True
                cmd_idx = k + 3

            if cmd_idx >= len(toks):
                return []
            if is_cmd_cond:
                cmd_clauses: list[str] = []
                seg_start_idx = cmd_idx
                for idx_tok in range(cmd_idx, len(toks)):
                    tok, _, _, quoted = toks[idx_tok]
                    if not quoted and tok.lower() == "else":
                        if seg_start_idx < idx_tok:
                            part = chunk[toks[seg_start_idx][1] : toks[idx_tok - 1][2]].strip()
                            if part:
                                cmd_clauses.append(part)
                        seg_start_idx = idx_tok + 1
                if seg_start_idx < len(toks):
                    part = chunk[toks[seg_start_idx][1] : toks[-1][2]].strip()
                    if part:
                        cmd_clauses.append(part)
                return cmd_clauses

            clause = chunk[toks[1][1] : toks[-1][2]].strip()
            return [clause] if clause else []

    stripped = chunk.strip()
    return [stripped] if stripped else []


def _scan_group_and_flat_chunks_with_openers(
    segment: str, *, posix_shell: bool = False
) -> tuple[list[str], list[str], list[str]]:
    """(...) / {...} グループ本体列・開始括弧種別列・グループ外の平坦断片列を抽出する。"""
    s = segment.strip()
    if not s:
        return [], [], []

    group_bodies: list[str] = []
    group_openers: list[str] = []
    flat_chunks: list[str] = []
    quote: str | None = None
    stack: list[tuple[str, str, int]] = []
    in_double_bracket = False
    flat_start = 0
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if quote == "'":
            if ch == "'":
                quote = None
            i += 1
            continue
        if quote == '"':
            if posix_shell and ch == "\\" and i + 1 < n and s[i + 1] in ('"', "\\"):
                i += 2
                continue
            if ch == '"':
                quote = None
            i += 1
            continue
        if posix_shell and ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch in ("'", '"'):
            quote = ch
            i += 1
            continue
        if not stack:
            if (
                not in_double_bracket
                and s[i : i + 2] == "[["
                and (i == 0 or s[i - 1].isspace() or s[i - 1] in ";|&(")
                and (i + 2 >= n or s[i + 2].isspace())
                and (not posix_shell or _is_posix_command_start_pos(s, i))
            ):
                in_double_bracket = True
                i += 2
                continue
            if (
                in_double_bracket
                and s[i : i + 2] == "]]"
                and (i == 0 or s[i - 1].isspace())
                and (i + 2 >= n or s[i + 2].isspace() or s[i + 2] in ";|&)")
            ):
                in_double_bracket = False
                i += 2
                continue
        if not in_double_bracket and ch in ("(", "{"):
            closing = ")" if ch == "(" else "}"
            if not stack:
                is_group_open = (
                    _is_group_paren_open(s, i, posix_shell=posix_shell)
                    if ch == "("
                    else _is_group_brace_open(s, i, posix_shell=posix_shell)
                )
                if is_group_open:
                    flat_chunks.append(s[flat_start:i])
                    stack.append((ch, closing, i + 1))
            else:
                stack.append((ch, closing, i + 1))
            i += 1
            continue
        if stack and ch == stack[-1][1]:
            opener_ch, _, opened_at = stack.pop()
            if not stack:
                inner = s[opened_at:i].strip()
                if inner:
                    group_bodies.append(inner)
                    group_openers.append(opener_ch)
                flat_start = i + 1
            i += 1
            continue
        i += 1

    if stack:
        opener_ch, _, outermost_open = stack[0]
        unclosed_inner = s[outermost_open:].strip()
        if unclosed_inner:
            group_bodies.append(unclosed_inner)
            group_openers.append(opener_ch)
    else:
        flat_chunks.append(s[flat_start:])

    return group_bodies, group_openers, flat_chunks


def _scan_group_and_flat_chunks(
    segment: str, *, posix_shell: bool = False
) -> tuple[list[str], list[str]]:
    """(...) / {...} グループ本体列と、グループ外の平坦なテキスト断片列を抽出する。"""
    group_bodies, _, flat_chunks = _scan_group_and_flat_chunks_with_openers(
        segment, posix_shell=posix_shell
    )
    return group_bodies, flat_chunks


def _normalize_ps_call_group_flat(
    group_bodies: list[str],
    group_openers: list[str],
    flat_chunks: list[str],
    *,
    posix_shell: bool = False,
) -> tuple[str, bool]:
    """PowerShell の .('...') / &('...') / iex('...') 呼び出し頭を復元し (flat_part, is_obfuscated_call_head) を返す。"""
    flat_part = "$__GROUP__".join(flat_chunks).strip()
    if posix_shell or not flat_part or len(flat_chunks) < 2:
        return flat_part, False

    cmd_head, had_assign = _strip_ps_leading_assignments(flat_part)
    prefix_offset = len(flat_part) - len(cmd_head) if had_assign else 0
    m_call = re.match(r"^([.&])\s*\$__GROUP__(?=$|\s)", cmd_head)
    m_iex = (
        None
        if m_call
        else re.match(r"^(iex|invoke-expression)\s*\$__GROUP__(?=$|\s)", cmd_head, re.IGNORECASE)
    )
    if not m_call and not m_iex:
        return flat_part, False

    k = flat_part[:prefix_offset].count("$__GROUP__")
    if (
        len(flat_chunks) != len(group_bodies) + 1
        or len(group_openers) != len(group_bodies)
        or k >= len(group_bodies)
    ):
        return flat_part, bool(m_call)

    if group_openers[k] != "(":
        return flat_part, False

    res = _eval_ps_string_concat(group_bodies[k])
    if m_call:
        if res is None:
            merged_flat = flat_part[:prefix_offset] + re.sub(
                r"^([.&])\s+(\$__GROUP__\b)", r"\1\2", cmd_head
            )
            return merged_flat, True
        lit, was_concat = res
        quoted_lit = _quote_ps_literal_for_unwrap(lit)
        if quoted_lit is None:
            merged_flat = flat_part[:prefix_offset] + re.sub(
                r"^([.&])\s+(\$__GROUP__\b)", r"\1\2", cmd_head
            )
            return merged_flat, True
        placeholders = ["$__GROUP__"] * (len(flat_chunks) - 1)
        placeholders[k] = quoted_lit
        rebuilt_parts = [flat_chunks[0]]
        for idx_p, ph in enumerate(placeholders):
            rebuilt_parts.append(ph)
            rebuilt_parts.append(flat_chunks[idx_p + 1])
        rebuilt = "".join(rebuilt_parts).strip()
        base = _command_basename(lit, posix_shell=False)
        is_obf = was_concat or (
            base
            in (
                SHELL_WRAPPERS
                | SAFE_CD_COMMANDS
                | CURRENT_SHELL_CWD_TAINT_COMMANDS
                | CODE_EXEC_SINKS
            )
        )
        return rebuilt, is_obf

    if res is not None:
        lit, _ = res
        quoted_lit = _quote_ps_literal_for_unwrap(lit)
        if quoted_lit is not None:
            placeholders = ["$__GROUP__"] * (len(flat_chunks) - 1)
            need_space = bool(flat_chunks[k] and flat_chunks[k][-1].isalnum())
            placeholders[k] = (" " + quoted_lit) if need_space else quoted_lit
            rebuilt_parts = [flat_chunks[0]]
            for idx_p, ph in enumerate(placeholders):
                rebuilt_parts.append(ph)
                rebuilt_parts.append(flat_chunks[idx_p + 1])
            return "".join(rebuilt_parts).strip(), False
    return flat_part, False


def _extract_embedded_group_bodies(
    segment: str, *, posix_shell: bool = False
) -> list[str]:
    """非制御コマンドセグメント内に埋め込まれた (...) / {...} ブロック本体を抽出する。"""
    group_bodies, _ = _scan_group_and_flat_chunks(segment, posix_shell=posix_shell)
    return group_bodies


def _extract_control_clauses_from_text(
    segment: str, *, posix_shell: bool = False
) -> list[str]:
    """制御構文や (...) / {...} グループから実際にコマンド位置へ現れる内側句のみを抽出する。"""
    s = segment.strip()
    if not s:
        return []
    if s.startswith("@") and not s.startswith(("@'", '@"')):
        rest = s[1:].strip()
        return [rest] if rest else []

    clauses, flat_chunks = _scan_group_and_flat_chunks(s, posix_shell=posix_shell)
    if not posix_shell and len(flat_chunks) > 1:
        flat_joined = "$__GROUP__".join(flat_chunks).strip()
        stripped_rhs, had_ps_assign = _strip_ps_leading_assignments(flat_joined)
        if had_ps_assign:
            if stripped_rhs:
                clauses.append(stripped_rhs)
            return clauses
    for fc in flat_chunks:
        if fc.strip():
            clauses.extend(_split_flat_control_chunk(fc, posix_shell=posix_shell))
    return clauses


def _split_quote_aware_command_strings(
    text: str, *, posix_shell: bool = False, allow_cmd_subst: bool = True
) -> list[str]:
    """引用境界を保ったまま制御構文・グループ・スクリプトブロックを含むコマンド句列へ分割する。"""
    parts = _split_unquoted_top_level(text, posix_shell=posix_shell)
    if parts is None:
        return _split_top_level_segments_raw(
            text, posix_shell=posix_shell, allow_cmd_subst=allow_cmd_subst
        )

    out: list[str] = []
    for part in parts:
        if _looks_like_control_or_group_segment(part):
            clauses = _extract_control_clauses_from_text(part, posix_shell=posix_shell)
            if clauses and not (len(clauses) == 1 and clauses[0].strip() == part.strip()):
                for clause in clauses:
                    out.extend(
                        _split_quote_aware_command_strings(
                            clause,
                            posix_shell=posix_shell,
                            allow_cmd_subst=allow_cmd_subst,
                        )
                    )
                continue
        out.append(part)
        for body in _extract_embedded_group_bodies(part, posix_shell=posix_shell):
            if body.strip() != part.strip():
                out.extend(
                    _split_quote_aware_command_strings(
                        body,
                        posix_shell=posix_shell,
                        allow_cmd_subst=allow_cmd_subst,
                    )
                )
    return out


def _split_top_level_segments(
    command: str, *, posix_shell: bool = False, allow_cmd_subst: bool = True
) -> list[str]:
    """連結記号・パイプ・改行および $() / バッククォート内をセグメント分割する。"""
    unquoted_parts = _split_unquoted_top_level(command, posix_shell=posix_shell)
    if unquoted_parts is None:
        return _split_top_level_segments_raw(
            command, posix_shell=posix_shell, allow_cmd_subst=allow_cmd_subst
        )

    segments: list[str] = []
    extract_outer_subs = False
    for part in unquoted_parts:
        if _is_safe_rg_segment(part, posix_shell=posix_shell) or _is_shell_wrapper_segment(
            part, posix_shell=posix_shell
        ):
            segments.append(part)
            extract_outer_subs = True
        elif _looks_like_control_or_group_segment(part):
            clauses = _extract_control_clauses_from_text(part, posix_shell=posix_shell)
            if clauses and not (len(clauses) == 1 and clauses[0].strip() == part.strip()):
                for clause in clauses:
                    segments.extend(
                        _split_top_level_segments(
                            clause,
                            posix_shell=posix_shell,
                            allow_cmd_subst=allow_cmd_subst,
                        )
                    )
                if allow_cmd_subst:
                    segments.extend(
                        _extract_rg_substitutions(
                            part, posix_shell=posix_shell, allow_cmd_subst=allow_cmd_subst
                        )
                    )
            else:
                segments.extend(
                    _split_top_level_segments_raw(
                        part, posix_shell=posix_shell, allow_cmd_subst=allow_cmd_subst
                    )
                )
        else:
            group_bodies, group_openers, flat_chunks = (
                _scan_group_and_flat_chunks_with_openers(part, posix_shell=posix_shell)
            )
            bodies = [b for b in group_bodies if b.strip() != part.strip()]
            if bodies:
                for body in bodies:
                    segments.extend(
                        _split_top_level_segments(
                            body,
                            posix_shell=posix_shell,
                            allow_cmd_subst=allow_cmd_subst,
                        )
                    )
                flat_part, is_obf_call = _normalize_ps_call_group_flat(
                    group_bodies,
                    group_openers,
                    flat_chunks,
                    posix_shell=posix_shell,
                )
                if flat_part:
                    if _is_shell_wrapper_segment(flat_part, posix_shell=posix_shell):
                        segments.append(flat_part)
                    else:
                        flat_unquoted = _split_unquoted_top_level(
                            flat_part, posix_shell=posix_shell
                        )
                        if flat_unquoted is not None:
                            segments.extend(flat_unquoted)
                        else:
                            segments.extend(
                                _split_top_level_segments_raw(
                                    flat_part,
                                    posix_shell=posix_shell,
                                    allow_cmd_subst=False,
                                )
                            )
            else:
                segments.extend(
                    _split_top_level_segments_raw(
                        part, posix_shell=posix_shell, allow_cmd_subst=allow_cmd_subst
                    )
                )
            extract_outer_subs = True
    if extract_outer_subs and allow_cmd_subst:
        segments.extend(
            _extract_rg_substitutions(
                command, posix_shell=posix_shell, allow_cmd_subst=allow_cmd_subst
            )
        )
    return segments


_PS_DOT_CALL_KNOWN_COMMANDS = frozenset(
    {
        "set-location",
        "cd",
        "sl",
        "chdir",
        "push-location",
        "pushd",
        "popd",
        "pop-location",
        "source",
        "eval",
        "exec",
        "iex",
        "invoke-expression",
        "invoke-command",
        "icm",
        "sh",
        "bash",
        "zsh",
        "dash",
        "cmd",
        "powershell",
        "pwsh",
        "rm",
        "remove-item",
        "ri",
        "del",
        "erase",
        "rmdir",
        "rd",
        "dd",
        "mkfs",
        "fdisk",
        "parted",
        "diskpart",
        "format",
    }
)


def _command_basename(token: str, *, posix_shell: bool = False) -> str:
    """パスや .exe 拡張子を除いた小文字のコマンド名を返す。"""
    cleaned = token.strip().strip("\"'")
    cleaned, _ = _unescape_shell_token(
        cleaned, posix_shell=posix_shell, strip_backtick=True
    )
    name = cleaned.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if name.endswith(".exe"):
        name = name[:-4]
    if (
        not posix_shell
        and len(cleaned) > 1
        and cleaned[0] in (".", "&")
        and not cleaned.startswith(("./", ".\\", ".."))
    ):
        cand = cleaned[1:].replace("\\", "/").rsplit("/", 1)[-1].lower()
        if cand.endswith(".exe"):
            cand = cand[:-4]
        if cand in _PS_DOT_CALL_KNOWN_COMMANDS or cand.startswith("mkfs"):
            return cand
    return name


def _has_posix_brace_comma_expansion(token: str) -> bool:
    """POSIX シェル単語内に展開対象の {a,b} ブレース展開が含まれるか判定する。"""
    n = len(token)
    i = 0
    while i < n:
        ch = token[i]
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "{" and (i == 0 or token[i - 1] != "$"):
            depth = 1
            has_comma = False
            j = i + 1
            while j < n and depth > 0:
                c = token[j]
                if c == "\\" and j + 1 < n:
                    j += 2
                    continue
                if c == "{":
                    depth += 1
                elif c == "}":
                    depth -= 1
                    if depth == 0:
                        if has_comma:
                            return True
                        break
                elif c == "," and depth == 1:
                    has_comma = True
                j += 1
        i += 1
    return False


def _expand_posix_brace_token(token: str) -> list[str] | None:
    """POSIX シェルの {a,b,c} ブレース展開トークンを単一展開して単語列を返す。"""
    n = len(token)
    i = 0
    while i < n:
        ch = token[i]
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "{" and (i == 0 or token[i - 1] != "$"):
            depth = 1
            comma_positions: list[int] = []
            j = i + 1
            while j < n and depth > 0:
                c = token[j]
                if c == "\\" and j + 1 < n:
                    j += 2
                    continue
                if c == "{":
                    depth += 1
                elif c == "}":
                    depth -= 1
                    if depth == 0:
                        if comma_positions:
                            prefix = token[:i]
                            suffix = token[j + 1 :]
                            alts: list[str] = []
                            prev = i + 1
                            for cpos in comma_positions:
                                alts.append(token[prev:cpos])
                                prev = cpos + 1
                            alts.append(token[prev:j])
                            if len(alts) > 32:
                                return None
                            return [prefix + alt + suffix for alt in alts]
                        break
                elif c == "," and depth == 1:
                    comma_positions.append(j)
                j += 1
        i += 1
    return None


def _unwrap_segment_tokens(
    tokens: list[str], *, posix_shell: bool = False, _depth: int = 0
) -> list[list[str]]:
    """sudo 等のラッパーや bash -c / cmd /c / rg --pre / iex / eval 内のコマンド列を展開して返す。"""
    if not tokens or _depth > 6:
        return []

    results: list[list[str]] = []
    idx = 0
    while idx < len(tokens):
        if posix_shell and tokens[idx] == "!":
            idx += 1
            continue
        if not posix_shell and tokens[idx] in {"&", "."} and idx + 1 < len(tokens):
            idx += 1
            continue
        base = _command_basename(tokens[idx], posix_shell=posix_shell)
        if base in COMMAND_WRAPPERS or (posix_shell and base == "builtin"):
            idx += 1
            while (
                idx < len(tokens)
                and _unescape_shell_token(
                    tokens[idx], posix_shell=posix_shell, strip_backtick=True
                )[0].startswith("-")
            ):
                idx += 1
            continue
        if "=" in tokens[idx] and not tokens[idx].startswith("-") and idx + 1 < len(tokens):
            idx += 1
            continue
        break

    if idx >= len(tokens):
        return []

    split_cmd = _split_cmd_slash_token(tokens[idx], posix_shell=posix_shell)
    if split_cmd is not None:
        tokens = tokens[:idx] + split_cmd + tokens[idx + 1 :]
    else:
        split_win = _split_win_cmd_slash_token(tokens[idx], posix_shell=posix_shell)
        if split_win is not None:
            tokens = tokens[:idx] + split_win + tokens[idx + 1 :]

    raw_sub_tokens = tokens[idx:]
    unesc_head, _ = _unescape_shell_token(
        raw_sub_tokens[0], posix_shell=posix_shell, strip_backtick=True
    )
    head = _command_basename(unesc_head, posix_shell=posix_shell)
    sub_tokens = [unesc_head]
    for t in raw_sub_tokens[1:]:
        norm_t, _ = _unescape_shell_token(
            t, posix_shell=posix_shell, strip_backtick=True
        )
        if head in SHELL_WRAPPERS or head in {"rg", "iex", "invoke-expression", "eval"}:
            if norm_t.startswith("-") or (
                head in {"powershell", "pwsh", "cmd"} and norm_t.startswith("/")
            ):
                sub_tokens.append(norm_t)
            else:
                sub_tokens.append(t)
        else:
            sub_tokens.append(norm_t)
    results.append(sub_tokens)
    if posix_shell and _has_posix_brace_comma_expansion(unesc_head):
        expanded_head = _expand_posix_brace_token(unesc_head)
        if expanded_head:
            results.extend(
                _unwrap_segment_tokens(
                    expanded_head + raw_sub_tokens[1:],
                    posix_shell=True,
                    _depth=_depth + 1,
                )
            )
    if head in SHELL_WRAPPERS:
        is_unix_shell = head in {"sh", "bash", "zsh", "dash"}
        child_posix = (posix_shell or is_unix_shell) if is_unix_shell else False
        for i, tok in enumerate(sub_tokens[1:], start=1):
            is_cmd_flag, _, inline_payload = _match_shell_wrapper_flag(
                head, tok, posix_shell=posix_shell
            )
            if is_cmd_flag and (bool(inline_payload) or i + 1 < len(raw_sub_tokens)):
                nested_parts = (
                    [inline_payload] if inline_payload else []
                ) + raw_sub_tokens[i + 1 :]
                nested = " ".join(nested_parts)
                child_allow_cmd_subst = head != "cmd"
                for seg in _split_top_level_segments(
                    nested,
                    posix_shell=child_posix,
                    allow_cmd_subst=child_allow_cmd_subst,
                ):
                    results.extend(_tokenize_and_unwrap(seg, posix_shell=child_posix))
                break
    elif head in {"iex", "invoke-expression", "eval"}:
        nested = ""
        if head == "eval":
            eval_args = raw_sub_tokens[1:]
            if eval_args and eval_args[0] == "--":
                eval_args = eval_args[1:]
            nested = " ".join(eval_args).strip()
            child_posix = True
        else:
            ps_args = raw_sub_tokens[1:]
            nested_parts = []
            j = 0
            while j < len(ps_args):
                arg = ps_args[j]
                norm_arg, _ = _unescape_shell_token(
                    arg, posix_shell=posix_shell, strip_backtick=True
                )
                low_arg = norm_arg.lower()
                if low_arg == "--":
                    nested_parts.extend(ps_args[j + 1 :])
                    break
                if low_arg.startswith("-"):
                    flag, has_colon, inline_val = low_arg.partition(":")
                    if "-command".startswith(flag) and len(flag) >= 2 and flag != "-confirm":
                        if has_colon:
                            if inline_val:
                                nested_parts.append(norm_arg.split(":", 1)[1])
                        elif j + 1 < len(ps_args):
                            nested_parts.append(ps_args[j + 1])
                            j += 2
                            continue
                        j += 1
                        continue
                    if flag in {"-verbose", "-debug", "-whatif", "-confirm"}:
                        j += 1
                        continue
                    if flag in {"-erroraction", "-ea", "-warningaction", "-wa"}:
                        j += 1 if has_colon else (2 if j + 1 < len(ps_args) else 1)
                        continue
                nested_parts.append(arg)
                j += 1
            nested = " ".join(nested_parts).strip()
            child_posix = False
        if nested:
            for seg in _split_top_level_segments(
                nested, posix_shell=child_posix, allow_cmd_subst=True
            ):
                results.extend(_tokenize_and_unwrap(seg, posix_shell=child_posix))
    elif head == "rg":
        _, pre_cmds = _extract_rg_pre_info(sub_tokens[1:])
        for nested in pre_cmds:
            if nested:
                for seg in _split_top_level_segments(nested, posix_shell=posix_shell):
                    results.extend(_tokenize_and_unwrap(seg, posix_shell=posix_shell))
    return results


def _tokenize_and_unwrap(
    segment: str, *, posix_shell: bool = False
) -> list[list[str]]:
    """先頭代入を除外した上でセグメント文字列をトークン化・展開して返す。"""
    cleaned = _strip_leading_assignments_text(segment, posix_shell=posix_shell)
    cleaned, _ = _strip_ps_leading_assignments(cleaned)
    cleaned, _ = _strip_ps_call_operator_text(cleaned, posix_shell=posix_shell)
    if not cleaned:
        return []
    return _unwrap_segment_tokens(_tokenize_lossy(cleaned), posix_shell=posix_shell)


def _collect_all_command_segments(
    command: str, *, posix_shell: bool = False
) -> list[list[str]]:
    all_segments: list[list[str]] = []
    for seg in _split_top_level_segments(command, posix_shell=posix_shell):
        all_segments.extend(_tokenize_and_unwrap(seg, posix_shell=posix_shell))
    return all_segments


def _match_secret_file_hit(raw_path: str) -> str | None:
    """単一トークン・パスが機密ファイル（非除外 .env、秘密鍵、クラウド資格情報）参照ならラベルを返す。"""
    cleaned = raw_path.strip().lstrip("@<=:").rstrip(",;")
    if not cleaned:
        return None
    norm = cleaned.replace("\\", "/")
    low_norm = norm.lower()
    parts = [p for p in low_norm.split("/") if p]
    base = parts[-1] if parts else ""
    if not base:
        return None

    if dh.is_blocked_env_path(base):
        return base

    if base in PRIVATE_KEY_EXACT_NAMES:
        return base

    if not base.startswith("-") and any(
        base.endswith(ext) and len(base) > len(ext) for ext in PRIVATE_KEY_EXTENSIONS
    ):
        return base

    if low_norm.endswith("/.aws/credentials") or low_norm == ".aws/credentials":
        return ".aws/credentials"

    if any(part in {".ssh", ".gnupg"} for part in parts):
        return parts[-1]

    return None


def _is_secret_file_path(raw_path: str) -> bool:
    return _match_secret_file_hit(raw_path) is not None


def _extract_secret_file_hits(command: str) -> list[str]:
    """コマンドライン内の機密ファイル（非除外 .env と秘密鍵ファイル）参照を検出する。"""
    hits: list[str] = []
    candidates = re.findall(r"[^\s;|&\"'`<>()]+", command)
    for raw in candidates:
        cleaned = raw.lstrip("@<=:").rstrip(",;")
        if "=" in cleaned and not cleaned.startswith(("/", "\\", ".")):
            _, rhs = cleaned.split("=", 1)
            cleaned = rhs.lstrip("@<=")
        if not cleaned:
            continue
        hit = _match_secret_file_hit(cleaned)
        if hit is not None:
            hits.append(hit)
    return hits


def _has_env_dump(segments: list[list[str]]) -> bool:
    for tokens in segments:
        if not tokens:
            continue
        head = _command_basename(tokens[0])
        if head in {"env", "printenv"} and len(tokens) == 1:
            return True
        if head in {"get-childitem", "gci", "dir", "ls"} | SAFE_CD_COMMANDS:
            for tok in tokens[1:]:
                low = tok.lower()
                if low.startswith("env:") or ":env:" in low or "=env:" in low:
                    return True
    return False


def _has_external_transfer(segments: list[list[str]]) -> bool:
    for tokens in segments:
        if not tokens:
            continue
        if _command_basename(tokens[0]) in EXTERNAL_TRANSFER_COMMANDS:
            args = tokens[1:]
            if args and all(a in INFO_ONLY_TRANSFER_FLAGS for a in args):
                continue
            return True
    return False


def _is_safe_filesystem_cd_target(target: str) -> bool:
    """PSDrive、UNC パス、ワイルドカード、機密ディレクトリを除いたローカル FS パスか検証する。"""
    if not target or not target.strip():
        return False
    if target.startswith("-"):
        return False
    if any(ord(ch) < 32 for ch in target):
        return False
    if target.startswith(("\\\\", "//")):
        return False
    if "::" in target:
        return False
    if ":" in target:
        if target.count(":") != 1 or not WINDOWS_DRIVE_PREFIX_RE.match(target):
            return False
    if any(ch in target for ch in "*?[]"):
        return False
    parts = [p.lower() for p in target.replace("\\", "/").split("/") if p]
    if any(part in SENSITIVE_CD_DIR_NAMES for part in parts):
        return False
    return True


def _extract_git_subcommand_with_cd_targets(
    tokens: list[str], *, strict_safe_globals: bool
) -> tuple[str | None, list[str], list[str]]:
    """git 引数列からグローバルオプションをスキップし (subcommand, sub_args, c_targets) を返す。"""
    if not tokens or _command_basename(tokens[0]) != "git":
        return None, [], []
    c_targets: list[str] = []
    i = 1
    while i < len(tokens):
        tok = tokens[i]
        low = tok.lower()
        if not tok.startswith("-"):
            return low, tokens[i + 1 :], c_targets
        if strict_safe_globals:
            if tok == "-C" and i + 1 < len(tokens) and _is_safe_filesystem_cd_target(tokens[i + 1]):
                c_targets.append(tokens[i + 1])
                i += 2
                continue
            if tok == "-c" and i + 1 < len(tokens) and tokens[i + 1] == "core.quotePath=false":
                i += 2
                continue
            if tok in GIT_SAFE_GLOBAL_FLAGS:
                i += 1
                continue
            return None, [], []
        if tok == "-C" and i + 1 < len(tokens):
            c_targets.append(tokens[i + 1])
            i += 2
            continue
        if low in GIT_VALUE_GLOBAL_OPTS:
            i += 2
            continue
        if any(low.startswith(opt + "=") for opt in GIT_VALUE_GLOBAL_OPTS):
            i += 1
            continue
        i += 1
    return None, [], []


def _extract_git_subcommand(
    tokens: list[str], *, strict_safe_globals: bool
) -> tuple[str | None, list[str]]:
    """git 引数列からグローバルオプションをスキップし (subcommand, sub_args) を返す。"""
    subcmd, args, _ = _extract_git_subcommand_with_cd_targets(
        tokens, strict_safe_globals=strict_safe_globals
    )
    return subcmd, args


def _is_main_or_master_ref(arg: str) -> bool:
    cleaned = arg.strip()
    if ":" in cleaned:
        _, dst = cleaned.split(":", 1)
    else:
        dst = cleaned
    dst = dst.lstrip("+").lower()
    return dst in {"main", "master", "refs/heads/main", "refs/heads/master"}


def _find_git_worktree_root_safe(base_cwd: Path) -> Path | None:
    """base_cwd から親方向へ .git を持つ作業ツリールートをリンク非追従で解決する。"""
    if not base_cwd.is_dir() or _has_reparse_in_path_from_anchor(base_cwd):
        return None
    for cur in (base_cwd, *base_cwd.parents):
        dot_git = cur / ".git"
        if not os.path.lexists(dot_git):
            continue
        if _is_reparse_or_symlink(dot_git):
            return None
        if dot_git.is_dir() or dot_git.is_file():
            return cur
        return None
    return None


def _resolve_safe_git_subdir(anchor_dir: Path, raw_ref: str) -> Path | None:
    """相対/絶対の git 参照先（gitdir / commondir）を .resolve() 前にリンク非追従検証して返す。"""
    cleaned = raw_ref.strip()
    if not cleaned:
        return None
    cand = Path(cleaned)
    if cand.is_absolute():
        abs_cand = Path(os.path.abspath(str(cand)))
        if _has_reparse_in_path_from_anchor(abs_cand) or not abs_cand.is_dir():
            return None
        return abs_cand
    joined = anchor_dir / cand
    if _has_reparse_in_tree(anchor_dir, joined):
        return None
    abs_cand = Path(os.path.abspath(str(joined)))
    if _has_reparse_in_path_from_anchor(abs_cand) or not abs_cand.is_dir():
        return None
    return abs_cand


def _find_git_dir_safe(cwd: str) -> Path | None:
    """cwd から親方向へ .git ディレクトリ（または worktree gitdir）をリンク非追従で解決する。"""
    base = Path(cwd) if cwd else Path.cwd()
    worktree_root = _find_git_worktree_root_safe(base)
    if worktree_root is None:
        return None
    dot_git = worktree_root / ".git"
    if dot_git.is_dir():
        return dot_git
    if dot_git.is_file():
        try:
            raw = dot_git.read_bytes()[:4096].decode("utf-8", errors="replace").strip()
        except OSError:
            return None
        if not raw.lower().startswith("gitdir:"):
            return None
        return _resolve_safe_git_subdir(worktree_root, raw.split(":", 1)[1])
    return None


def _strip_git_config_comment(line: str) -> str:
    in_quote = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == "\\" and in_quote and i + 1 < n:
            i += 2
            continue
        if ch == '"':
            in_quote = not in_quote
        elif not in_quote and ch in ("#", ";"):
            return line[:i].strip()
        i += 1
    return line.strip()


def _parse_single_git_config(
    cfg_file: Path,
    *,
    current_branch: str,
) -> tuple[bool, str | None, str | None]:
    """単一 git config を安全検査し (config_ok, upstream_remote, upstream_branch) を返す。"""
    if not os.path.lexists(cfg_file):
        return True, None, None
    if _is_reparse_or_symlink(cfg_file) or not cfg_file.is_file():
        return False, None, None
    try:
        st_size = cfg_file.stat().st_size
    except OSError:
        return False, None, None
    if st_size > 65536:
        return False, None, None
    try:
        cfg_text = cfg_file.read_bytes()[:65537].decode("utf-8", errors="replace")
    except OSError:
        return False, None, None
    if len(cfg_text.encode("utf-8", errors="replace")) > 65536:
        return False, None, None

    upstream_remote: str | None = None
    upstream_branch: str | None = None
    section_kind = ""
    section_sub = ""
    target_branch_sec = f'[branch "{current_branch}"]'

    for raw_line in cfg_text.splitlines():
        line = _strip_git_config_comment(raw_line)
        if not line:
            continue
        if line.startswith("["):
            if not line.endswith("]"):
                return False, None, None
            inner = line[1:-1].strip()
            parts = inner.split(None, 1)
            section_kind = parts[0].lower() if parts else ""
            section_sub = parts[1].strip() if len(parts) > 1 else ""
            if line == target_branch_sec:
                section_sub = f'"{current_branch}"'
            continue
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        key = k.strip().lower()
        val = v.strip()
        if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
            val = val[1:-1]

        if section_kind == "push":
            if key == "default" and val.lower() not in {"simple", "current"}:
                return False, None, None
            if key in {"pushdefault", "followtags"} and val.lower() not in {"origin", "false", "no", "0"}:
                return False, None, None
        elif section_kind == "remote":
            if key == "pushdefault" and val.lower() != "origin":
                return False, None, None
            if key == "push":
                return False, None, None
        elif section_kind == "branch" and section_sub == f'"{current_branch}"':
            if key == "pushremote" and val.lower() != "origin":
                return False, None, None
            if key == "remote":
                if not val:
                    return False, None, None
                upstream_remote = val
            elif key == "merge":
                if val.startswith("refs/heads/"):
                    cand_b = val[len("refs/heads/") :].strip()
                elif not val.startswith("refs/") and val.upper() != "HEAD":
                    cand_b = val
                else:
                    return False, None, None
                if not _is_safe_git_ref_name(cand_b):
                    return False, None, None
                upstream_branch = cand_b

    return True, upstream_remote, upstream_branch


def _resolve_git_branch_and_upstream(
    cwd: str,
) -> tuple[str | None, str | None, str | None, bool]:
    """(current_branch, upstream_remote, upstream_branch, config_ok) を安全に解決する。"""
    git_dir = _find_git_dir_safe(cwd)
    if git_dir is None:
        return None, None, None, False
    head_file = git_dir / "HEAD"
    if not os.path.lexists(head_file) or _is_reparse_or_symlink(head_file) or not head_file.is_file():
        return None, None, None, False
    try:
        head_text = head_file.read_bytes()[:4096].decode("utf-8", errors="replace").strip()
    except OSError:
        return None, None, None, False
    prefix = "ref: refs/heads/"
    if not head_text.startswith(prefix):
        return None, None, None, False
    current_branch = head_text[len(prefix) :].strip()
    if not current_branch or not _is_safe_git_ref_name(current_branch):
        return None, None, None, False

    cfg_files: list[Path] = []
    commondir_file = git_dir / "commondir"
    if os.path.lexists(commondir_file):
        if _is_reparse_or_symlink(commondir_file) or not commondir_file.is_file():
            return current_branch, None, None, False
        try:
            common_raw = commondir_file.read_bytes()[:4096].decode("utf-8", errors="replace").strip()
        except OSError:
            return current_branch, None, None, False
        common_dir = _resolve_safe_git_subdir(git_dir, common_raw)
        if common_dir is None:
            return current_branch, None, None, False
        cfg_files.append(common_dir / "config")

    cfg_files.append(git_dir / "config")
    worktree_cfg = git_dir / "config.worktree"
    if os.path.lexists(worktree_cfg):
        cfg_files.append(worktree_cfg)

    upstream_remote: str | None = None
    upstream_branch: str | None = None
    for cfg_file in cfg_files:
        ok, r_val, b_val = _parse_single_git_config(cfg_file, current_branch=current_branch)
        if not ok:
            return current_branch, None, None, False
        if r_val is not None:
            upstream_remote = r_val
        if b_val is not None:
            upstream_branch = b_val

    return current_branch, upstream_remote, upstream_branch, True


def _check_destructive_git(tokens: list[str], *, cwd: str = "") -> str | None:
    subcmd, args, c_targets = _extract_git_subcommand_with_cd_targets(
        tokens, strict_safe_globals=False
    )
    if subcmd is None:
        return None

    git_cwd = cwd
    for c_target in c_targets:
        git_cwd, _ = _apply_cd_target(c_target, effective_cwd=git_cwd, cwd_tainted=False)

    if subcmd == "merge":
        low_args = [a.lower() for a in args]
        if any(a in {"--abort", "--continue", "--quit", "-h", "--help"} for a in low_args):
            return None
        return "git merge"

    if subcmd == "push":
        positional: list[str] = []
        seen_double_dash = False
        for arg in args:
            if not seen_double_dash and arg == "--":
                seen_double_dash = True
                continue
            if not seen_double_dash and arg.startswith("-"):
                low = arg.lower()
                if low in {"--force", "--force-with-lease", "--force-if-includes"}:
                    return f"git push {arg}"
                if low in {"--delete", "--mirror"}:
                    return f"git push {arg}"
                if not low.startswith("--") and ("f" in low[1:] or "d" in low[1:]):
                    return f"git push {arg}"
                if low.startswith("--force-with-lease="):
                    return "git push --force-with-lease"
                continue
            positional.append(arg)
        for pos in positional:
            if pos.startswith("+") or pos.startswith(":") or _is_main_or_master_ref(pos):
                return f"git push targeting {pos}"
        if len(positional) == 2 and positional[1] == "HEAD":
            cur_branch, _, _, _ = _resolve_git_branch_and_upstream(git_cwd)
            if cur_branch and _is_main_or_master_ref(cur_branch):
                return f"git push targeting {cur_branch}"
        elif len(positional) <= 1:
            cur_branch, _, up_branch, _ = _resolve_git_branch_and_upstream(git_cwd)
            for cand in (cur_branch, up_branch):
                if cand and _is_main_or_master_ref(cand):
                    return f"git push targeting {cand}"
        return None

    if subcmd == "reset":
        if any(arg.lower() == "--hard" for arg in args):
            return "git reset --hard"
        return None

    if subcmd == "clean":
        for arg in args:
            if arg == "--":
                break
            low = arg.lower()
            if low == "--force":
                return "git clean --force"
            if low.startswith("-") and not low.startswith("--") and "f" in low[1:]:
                return f"git clean {arg}"
        return None

    return None


def _has_recursive_flag(args: list[str], *, short_chars: str) -> bool:
    for arg in args:
        if arg == "--":
            break
        if arg == "--recursive":
            return True
        if arg.startswith("-") and not arg.startswith("--") and any(ch in short_chars for ch in arg[1:]):
            return True
    return False


def _is_reparse_or_symlink(path: Path) -> bool:
    """パスがシンボリックリンクまたは Windows リパースポイント（ジャンクション等）か判定する。"""
    try:
        if os.path.islink(path):
            return True
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
        if reparse_flag:
            st = os.lstat(path)
            if getattr(st, "st_file_attributes", 0) & reparse_flag:
                return True
        return False
    except OSError:
        return True


def _has_unsafe_temp_reparse_or_escape(anchor_path: Path, check_parts: list[str]) -> bool:
    """アンカー以降の既存コンポーネントにリンクや外部逸脱がないか検証する。"""
    cur = anchor_path
    existing_deepest = anchor_path if os.path.lexists(anchor_path) else None
    for seg in check_parts:
        cur = cur / seg
        if os.path.lexists(cur):
            if _is_reparse_or_symlink(cur):
                return True
            existing_deepest = cur
    if existing_deepest is not None and os.path.lexists(anchor_path):
        try:
            real_anchor = Path(os.path.realpath(anchor_path))
            real_deepest = Path(os.path.realpath(existing_deepest))
            if not real_deepest.is_relative_to(real_anchor):
                return True
        except OSError:
            return True
    return False


def _is_safe_teamwork_temp_delete_target(
    target: str,
    *,
    cwd: str = "",
    allow_relative: bool = True,
    allow_win_drive_on_posix: bool = False,
) -> bool:
    """/teamwork 中の削除対象が安全な一時・キャッシュ・scratch 配下（リンクなし）か検証する。"""
    raw = target.strip()
    if not raw or any(ord(ch) < 32 for ch in raw):
        return False
    if raw.startswith(("\\\\", "//")):
        return False
    if any(ch in raw for ch in "*?[],`") or "$(" in raw:
        return False

    norm = raw.replace("\\", "/").rstrip("/")
    if not norm:
        return False
    parts = [p for p in norm.split("/") if p]
    if not parts:
        return False
    if ".." in parts:
        return False
    low_parts = [p.lower() for p in parts]
    if any(part in (SENSITIVE_CD_DIR_NAMES | {".git"}) for part in low_parts):
        return False

    env_temp_m = re.match(r"^\$env:(TEMP|TMP)/(.+)$", norm, re.IGNORECASE)
    if env_temp_m:
        env_name = env_temp_m.group(1).upper()
        tail = env_temp_m.group(2)
        if "$" in tail or ":" in tail:
            return False
        tail_parts = [p for p in tail.split("/") if p]
        if not tail_parts:
            return False
        env_root_val = os.environ.get(env_name, "").strip()
        if env_root_val and (
            _has_reparse_in_path_from_anchor(Path(env_root_val))
            or _has_unsafe_temp_reparse_or_escape(Path(env_root_val), tail_parts)
        ):
            return False
        return True

    if "$" in norm:
        return False
    if ":" in norm:
        if norm.count(":") != 1 or not re.match(r"^[A-Za-z]:/", norm):
            return False

    is_unix_abs = norm.startswith("/")
    is_win_abs = bool(re.match(r"^[A-Za-z]:/", norm))
    is_abs = is_unix_abs or is_win_abs

    anchor_index: int | None = None
    rel_parts: list[str] = []

    if is_unix_abs and len(parts) >= 2 and low_parts[0] == "tmp":
        anchor_index = 1
    elif is_unix_abs and len(parts) >= 3 and low_parts[:2] == ["var", "tmp"]:
        anchor_index = 2
    elif is_win_abs and len(parts) >= 3 and low_parts[1] in {"temp", "tmp"}:
        anchor_index = 1
    elif (
        is_win_abs
        and len(parts) >= 6
        and low_parts[1] == "users"
        and low_parts[3:6] == ["appdata", "local", "temp"]
    ):
        anchor_index = 6
    else:
        # Antigravity .gemini/antigravity/brain/<uuid>/scratch/<child...>
        for idx in range(len(low_parts) - 5):
            if (
                low_parts[idx : idx + 3] == [".gemini", "antigravity", "brain"]
                and UUID_RE.fullmatch(parts[idx + 3])
                and low_parts[idx + 4] == "scratch"
            ):
                anchor_index = idx
                break

    if anchor_index is None:
        if not is_abs:
            rel_parts = list(parts)
            while rel_parts and rel_parts[0] == ".":
                rel_parts.pop(0)
            if not rel_parts or rel_parts[0].lower() not in SAFE_RELATIVE_TEMP_ROOTS:
                return False
            anchor_index = 0
        else:
            if low_parts[-1] in SAFE_CACHE_DIR_NAMES and len(parts) >= 2:
                anchor_index = len(parts) - 1
            else:
                for idx in range(1, len(parts) - 1):
                    if low_parts[idx] in SAFE_TEMP_PARENT_NAMES:
                        anchor_index = idx
                        break

    if anchor_index is None:
        return False

    if not is_abs:
        if not allow_relative:
            return False
        anchor_path = Path(cwd) if cwd else Path.cwd()
        check_parts = rel_parts
    elif is_unix_abs:
        anchor_path = Path("/" + "/".join(parts[:anchor_index]))
        check_parts = parts[anchor_index:]
    else:
        anchor_path = Path(parts[0] + "/" + "/".join(parts[1:anchor_index]))
        check_parts = parts[anchor_index:]

    if not check_parts:
        return False
    if is_win_abs and _is_posix_host_os():
        if not allow_win_drive_on_posix:
            return False
        if os.name != "nt":
            base_cwd = Path(cwd) if cwd else Path.cwd()
            drive_entry = parts[0]
            if os.path.lexists(base_cwd / drive_entry) or os.path.lexists(
                Path.cwd() / drive_entry
            ):
                return False
        return True
    if _has_reparse_in_path_from_anchor(anchor_path):
        return False
    if _has_unsafe_temp_reparse_or_escape(anchor_path, check_parts):
        return False
    return True


def _is_ps_switch_enabled(low_arg: str, full_flag: str, min_len: int) -> bool:
    """PowerShell スイッチ引数（省略形および :$false / :false / :0 以外の全真値表現）が有効か判定する。"""
    flag, has_colon, val = low_arg.partition(":")
    if not (full_flag.startswith(flag) and len(flag) >= min_len):
        return False
    return (not has_colon) or (val not in {"$false", "false", "0"})


def _extract_safe_temp_delete_targets(
    head: str, args: list[str], *, posix_shell: bool = False
) -> list[str] | None:
    """rm / Remove-Item / del 系から許容フラグ以外を除いた削除対象パス一覧を返す。"""
    targets: list[str] = []
    if head == "rm":
        seen_dd = False
        for arg in args:
            norm_arg, _ = _unescape_shell_token(
                arg, posix_shell=posix_shell, strip_backtick=True
            )
            if not seen_dd and norm_arg == "--":
                seen_dd = True
                continue
            if not seen_dd and norm_arg.startswith("-"):
                low = norm_arg.lower()
                if low in {"--recursive", "--force", "--verbose", "--dir"}:
                    continue
                if not low.startswith("--") and len(norm_arg) > 1 and all(ch in "rRfvd" for ch in norm_arg[1:]):
                    continue
                return None
            targets.append(norm_arg)
        return targets or None

    if head in {"remove-item", "ri"} or (
        head in {"del", "erase", "rmdir", "rd"}
        and any(
            _unescape_shell_token(a, posix_shell=posix_shell, strip_backtick=True)[0].startswith("-")
            for a in args
        )
    ):
        i = 0
        n = len(args)
        while i < n:
            arg = args[i]
            norm_arg, _ = _unescape_shell_token(
                arg, posix_shell=posix_shell, strip_backtick=True
            )
            if norm_arg.startswith("-"):
                low = norm_arg.lower()
                flag, has_colon, inline_val = low.partition(":")
                if (
                    ("-recurse".startswith(flag) and len(flag) >= 2)
                    or ("-force".startswith(flag) and len(flag) >= 3)
                    or ("-verbose".startswith(flag) and len(flag) >= 2)
                ) and (not has_colon or inline_val in {"$true", "true", "1", "$false", "false", "0"}):
                    i += 1
                    continue
                if flag == "-confirm" and inline_val in {"$false", "false"}:
                    i += 1
                    continue
                if flag in {"-erroraction", "-ea"}:
                    i += 1 if has_colon else (2 if i + 1 < n else 1)
                    continue
                if flag in {"-path", "-literalpath"}:
                    if has_colon:
                        if not inline_val:
                            return None
                        targets.append(norm_arg.split(":", 1)[1])
                        i += 1
                    elif i + 1 < n:
                        targets.append(args[i + 1])
                        i += 2
                    else:
                        return None
                    continue
                return None
            targets.append(norm_arg)
            i += 1
        return targets or None

    if head in {"del", "erase", "rmdir", "rd"}:
        for arg in args:
            norm_arg, _ = _unescape_shell_token(
                arg, posix_shell=posix_shell, strip_backtick=True
            )
            low = norm_arg.lower()
            if norm_arg.startswith("/"):
                if low in {"/s", "/q", "/f"}:
                    continue
                return None
            targets.append(norm_arg)
        return targets or None

    return None


def _check_destructive_command(
    tokens: list[str],
    *,
    is_teamwork: bool = False,
    cwd: str = "",
    allow_relative_temp_delete: bool = True,
    posix_shell: bool = False,
) -> str | None:
    if not tokens:
        return None
    head = _command_basename(tokens[0], posix_shell=posix_shell)
    raw_args = tokens[1:]
    args = [
        _unescape_shell_token(a, posix_shell=posix_shell, strip_backtick=True)[0]
        for a in raw_args
    ]
    low_args = [a.lower() for a in args]

    if not posix_shell and is_teamwork:
        low_tok0 = tokens[0].strip().lower()
        if low_tok0 in {".$__group__", "&$__group__", "$__group__"} and (
            any(_is_ps_switch_enabled(a, "-recurse", 2) for a in low_args)
            or any(_is_ps_switch_enabled(a, "-force", 3) for a in low_args)
            or ("/s" in low_args and "/q" in low_args)
            or any(
                _match_shell_wrapper_flag(w, a, posix_shell=False)[0]
                for w in ("powershell", "cmd")
                for a in args
            )
        ):
            return "obfuscated PowerShell call-operator expression"

    if posix_shell and _has_posix_brace_comma_expansion(tokens[0]):
        if is_teamwork:
            return "posix brace-expanded command head"
        expanded_head = _expand_posix_brace_token(tokens[0])
        if expanded_head:
            rec_reason = _check_destructive_command(
                expanded_head + raw_args,
                is_teamwork=is_teamwork,
                cwd=cwd,
                allow_relative_temp_delete=allow_relative_temp_delete,
                posix_shell=True,
            )
            if rec_reason is not None:
                return rec_reason

    if head == "git":
        return _check_destructive_git(tokens, cwd=cwd)

    if head == "gh" and len(args) >= 2:
        gh_pos: list[str] = []
        g_i = 0
        while g_i < len(args):
            gtok = args[g_i]
            if gtok in {"-R", "--repo", "--hostname"}:
                g_i += 2
                continue
            if gtok.startswith("-"):
                g_i += 1
                continue
            gh_pos.append(gtok.lower())
            g_i += 1
        if gh_pos[:2] == ["pr", "merge"] and not any(a in {"-h", "--help"} for a in args):
            return "gh pr merge"

    if is_teamwork and head in {"powershell", "pwsh"}:
        for arg in args:
            _, is_encoded, _ = _match_shell_wrapper_flag(
                head, arg, posix_shell=posix_shell
            )
            if is_encoded:
                return "powershell -EncodedCommand"

    if head == "rm":
        short_flags: set[str] = set()
        has_force = False
        for arg in args:
            if arg == "--":
                break
            if arg == "--force":
                has_force = True
            elif arg.startswith("-") and not arg.startswith("--"):
                short_flags.update(arg[1:])
        if _has_recursive_flag(args, short_chars="rR") and (has_force or "f" in short_flags):
            if is_teamwork:
                targets = _extract_safe_temp_delete_targets(
                    head, args, posix_shell=posix_shell
                )
                if targets and all(
                    _is_safe_teamwork_temp_delete_target(
                        t, cwd=cwd, allow_relative=allow_relative_temp_delete
                    )
                    for t in targets
                ):
                    return None
            return "rm recursive force"
        return None

    if head in {"remove-item", "ri"}:
        has_recurse = any(_is_ps_switch_enabled(a, "-recurse", 2) for a in low_args)
        has_force = any(_is_ps_switch_enabled(a, "-force", 3) for a in low_args)
        if has_recurse and has_force:
            if is_teamwork:
                targets = _extract_safe_temp_delete_targets(
                    head, args, posix_shell=posix_shell
                )
                if targets and all(
                    _is_safe_teamwork_temp_delete_target(
                        t,
                        cwd=cwd,
                        allow_relative=allow_relative_temp_delete,
                        allow_win_drive_on_posix=(not posix_shell),
                    )
                    for t in targets
                ):
                    return None
            return "Remove-Item -Recurse -Force"
        return None

    if head in {"del", "erase", "rmdir", "rd"}:
        has_cmd_sq = "/s" in low_args and "/q" in low_args
        has_ps_rf = any(
            _is_ps_switch_enabled(a, "-recurse", 2) for a in low_args
        ) and any(_is_ps_switch_enabled(a, "-force", 3) for a in low_args)
        if has_cmd_sq or has_ps_rf:
            if is_teamwork:
                targets = _extract_safe_temp_delete_targets(
                    head, args, posix_shell=posix_shell
                )
                if targets and all(
                    _is_safe_teamwork_temp_delete_target(
                        t,
                        cwd=cwd,
                        allow_relative=allow_relative_temp_delete,
                        allow_win_drive_on_posix=(not posix_shell),
                    )
                    for t in targets
                ):
                    return None
            return f"{head} /s /q" if has_cmd_sq else f"{head} -Recurse -Force"
        return None

    if head in DESTRUCTIVE_DISK_COMMANDS or head.startswith("mkfs"):
        return head

    if head == "format" and args:
        return "format"

    if head == "dd" and any(a.startswith("of=") for a in low_args):
        return "dd of=..."

    if head == "chmod":
        has_rec = _has_recursive_flag(args, short_chars="R")
        has_open_perm = any(a in {"777", "0777", "a+rwx", "000", "0000"} for a in low_args)
        if has_rec and has_open_perm:
            return "chmod -R dangerous permissions"
        if "/" in args and has_open_perm:
            return "chmod / dangerous permissions"
        return None

    if head == "chown":
        if _has_recursive_flag(args, short_chars="R") and any(a in {"/", "/*"} for a in args):
            return "chown -R /"
        return None

    if head == "icacls":
        if ("/reset" in low_args and "/t" in low_args) or (
            "/grant" in low_args and any("everyone:f" in a for a in low_args)
        ):
            return "icacls permission modification"
        return None

    if head == "takeown" and "/f" in low_args and "/r" in low_args:
        return "takeown /f /r"

    return None


def _is_safe_git_ref_name(ref: str) -> bool:
    if not ref or not GIT_SAFE_REF_RE.fullmatch(ref):
        return False
    if ref.endswith(("/", ".", ".lock")):
        return False
    if "//" in ref or ".." in ref or "/." in ref or "./" in ref:
        return False
    return True


def _is_whitelisted_git_push(args: list[str], *, cwd: str = "") -> bool:
    """origin 上の非保護 feature ブランチへの安全な非強制 git push のみを許可する。"""
    positional: list[str] = []
    for arg in args:
        if arg.startswith("-"):
            if arg not in GIT_SAFE_PUSH_FLAGS:
                return False
            continue
        positional.append(arg)

    if len(positional) > 2:
        return False

    if len(positional) == 0:
        cur_branch, upstream_remote, upstream_branch, config_ok = _resolve_git_branch_and_upstream(cwd)
        if not config_ok or not cur_branch:
            return False
        if upstream_remote is not None and upstream_remote not in GIT_SAFE_PUSH_REMOTES:
            return False
        for cand_b in (cur_branch, upstream_branch):
            if cand_b is not None and (
                not _is_safe_git_ref_name(cand_b)
                or cand_b.lower() in GIT_PROTECTED_PUSH_BRANCHES
                or cand_b.lower().startswith(GIT_PROTECTED_PUSH_PREFIXES)
            ):
                return False
        branch = upstream_branch or cur_branch
    elif len(positional) == 1:
        remote = positional[0]
        if remote not in GIT_SAFE_PUSH_REMOTES:
            return False
        cur_branch, upstream_remote, upstream_branch, config_ok = _resolve_git_branch_and_upstream(cwd)
        if not config_ok or not cur_branch:
            return False
        if upstream_remote is not None and upstream_remote not in GIT_SAFE_PUSH_REMOTES:
            return False
        for cand_b in (cur_branch, upstream_branch):
            if cand_b is not None and (
                not _is_safe_git_ref_name(cand_b)
                or cand_b.lower() in GIT_PROTECTED_PUSH_BRANCHES
                or cand_b.lower().startswith(GIT_PROTECTED_PUSH_PREFIXES)
            ):
                return False
        branch = upstream_branch or cur_branch
    else:
        remote, refspec = positional
        if remote not in GIT_SAFE_PUSH_REMOTES:
            return False

        if not refspec or refspec.startswith(("+", ":")) or refspec.count(":") > 1:
            return False

        if ":" in refspec:
            src, dst = refspec.split(":", 1)
            if not src or not dst:
                return False
            if src != "HEAD" and not _is_safe_git_ref_name(src):
                return False
            target = dst
        elif refspec == "HEAD":
            cur_branch, _, _, _ = _resolve_git_branch_and_upstream(cwd)
            if not cur_branch:
                return False
            target = cur_branch
        else:
            target = refspec

        if target.lower().startswith("refs/"):
            if not target.startswith("refs/heads/"):
                return False
            branch = target[len("refs/heads/") :]
        else:
            branch = target

    if not _is_safe_git_ref_name(branch):
        return False

    low_branch = branch.lower()
    if low_branch in GIT_PROTECTED_PUSH_BRANCHES:
        return False
    if low_branch.startswith(GIT_PROTECTED_PUSH_PREFIXES):
        return False
    return True


def _expand_safe_path_vars(path_str: str) -> str | None:
    """安全な既知パス変数（$HOME/ と $env:TEMP/ / $env:TMP/）のみ展開する。"""
    if not path_str:
        return None
    norm = path_str.replace("\\", "/")
    if path_str == "$HOME" or (
        path_str.startswith("$HOME")
        and len(path_str) > 5
        and path_str[5] in ("/", "\\")
    ):
        if len(path_str) == 5:
            return None
        tail = path_str[6:].lstrip("/\\")
        if not tail or "$" in tail:
            return None
        return str(Path.home() / tail)

    m = re.match(r"^\$env:(TEMP|TMP)[\\/](.+)$", path_str, re.IGNORECASE)
    if m:
        env_name = m.group(1).upper()
        tail = m.group(2).lstrip("/\\")
        if not tail or "$" in tail:
            return None
        env_root = os.environ.get(env_name, "").strip()
        if not env_root:
            return None
        return str(Path(env_root) / tail)

    if "$" in norm:
        return None
    return path_str


def _has_reparse_in_tree(root: Path, target: Path) -> bool:
    """root から target までの全既存ディレクトリ・ファイルにリンク/リパースポイントがないか検査する。"""
    try:
        rel = target.relative_to(root)
    except ValueError:
        return True
    cur = root
    if os.path.lexists(cur) and _is_reparse_or_symlink(cur):
        return True
    for part in rel.parts:
        cur = cur / part
        if os.path.lexists(cur) and _is_reparse_or_symlink(cur):
            return True
    return False


def _has_reparse_in_path_from_anchor(path: Path) -> bool:
    """パス自身およびドライブ/ルートアンカーからの全祖先にリンク/リパースポイントがないか検査する。"""
    if (path.drive and not path.is_absolute()) or not path.anchor:
        return True
    if os.path.lexists(path) and _is_reparse_or_symlink(path):
        return True
    if _has_reparse_in_tree(Path(path.anchor), path):
        return True
    norm_path = Path(os.path.abspath(str(path)))
    if norm_path != path:
        if os.path.lexists(norm_path) and _is_reparse_or_symlink(norm_path):
            return True
        if _has_reparse_in_tree(Path(norm_path.anchor), norm_path):
            return True
    return False


def _apply_cd_target(
    target: str, *, effective_cwd: str, cwd_tainted: bool
) -> tuple[str, bool]:
    """cd / git -C の移動先を検証し、(更新後 effective_cwd, 更新後 cwd_tainted) を返す。"""
    stripped = target.strip()
    expanded = _expand_safe_path_vars(target)
    if (
        stripped.startswith("~")
        or LEXICAL_HOME_TEMP_CD_RE.match(stripped)
        or expanded is None
        or expanded.strip().startswith("~")
        or re.search(r"%[^%\s]+%", stripped)
    ):
        return effective_cwd, True
    if (Path(expanded).drive and not Path(expanded).is_absolute()) or (
        ":" in expanded and not WINDOWS_DRIVE_PREFIX_RE.match(expanded)
    ):
        return effective_cwd, True
    base_dir = Path(effective_cwd) if effective_cwd else Path.cwd()
    new_dir = (
        Path(expanded) if Path(expanded).is_absolute() else (base_dir / expanded)
    )
    if _has_reparse_in_path_from_anchor(new_dir):
        return effective_cwd, True
    norm_new_dir = Path(os.path.abspath(str(new_dir)))
    if _has_reparse_in_path_from_anchor(norm_new_dir):
        return effective_cwd, True
    return str(new_dir), cwd_tainted


def _is_safe_resolved_non_secret_file(
    cand: Path, *, base_cwd: Path | None = None, is_relative: bool = False
) -> bool:
    """解決済みファイルが存在時にリンク・バイナリ・秘密混入なしの一時検査安全ファイルか検証する。"""
    if not os.path.lexists(cand):
        return True
    if _is_reparse_or_symlink(cand) or not cand.is_file():
        return False
    if cand.anchor:
        if _has_reparse_in_path_from_anchor(cand):
            return False
    elif is_relative and base_cwd is not None:
        if _has_reparse_in_path_from_anchor(base_cwd) or _has_reparse_in_tree(
            base_cwd, cand
        ):
            return False
    else:
        return False
    try:
        if cand.stat().st_size > MAX_SAFE_INSPECT_FILE_BYTES:
            return False
        raw_bytes = cand.read_bytes()
        if b"\x00" in raw_bytes:
            return False
        text = raw_bytes.decode("utf-8", errors="strict")
    except (OSError, UnicodeDecodeError):
        return False
    if _has_inline_secret_literal(text, strict_shell_quotes=False):
        return False
    return True


def _is_safe_non_secret_existing_file(path_str: str, *, cwd: str = "") -> bool:
    """--body-file / -F 等に渡されるファイルパスが安全で、実在時はリンク/秘密混入がないか検証する。"""
    raw = (path_str or "").strip()
    if not raw or raw == "-" or any(ord(ch) < 32 for ch in raw):
        return False
    if raw.startswith("~"):
        return False
    if any(ch in raw for ch in "*?[]"):
        return False
    if _is_secret_file_path(raw):
        return False
    expanded = _expand_safe_path_vars(raw)
    if expanded is None or expanded.strip().startswith("~"):
        return False
    if (Path(expanded).drive and not Path(expanded).is_absolute()) or (
        ":" in expanded and not WINDOWS_DRIVE_PREFIX_RE.match(expanded)
    ):
        return False
    base_cwd = Path(cwd) if cwd else Path.cwd()
    is_relative = not Path(expanded).is_absolute()
    cand = (base_cwd / expanded) if is_relative else Path(expanded)
    return _is_safe_resolved_non_secret_file(
        cand, base_cwd=base_cwd, is_relative=is_relative
    )


def _is_safe_temp_output_path(target: str, *, cwd: str = "") -> bool:
    """pr_guardrails.py / pr_ops.py の --output 先が安全一時領域または scratch/ 配下か検証する。"""
    raw = (target or "").strip()
    if not raw or raw == "-" or _is_secret_file_path(raw):
        return False
    if raw.startswith("$HOME/") or raw.startswith("$HOME\\"):
        expanded_home = _expand_safe_path_vars(raw)
        if expanded_home is None:
            return False
        raw = expanded_home
    norm = raw.replace("\\", "/").rstrip("/")
    parts = [p for p in norm.split("/") if p]
    if not parts or ".." in parts:
        return False
    low_parts = [p.lower() for p in parts]
    if not Path(norm).is_absolute() and not norm.lower().startswith("$env:"):
        rel_parts = list(parts)
        while rel_parts and rel_parts[0] == ".":
            rel_parts.pop(0)
        if rel_parts and rel_parts[0].lower() == "scratch" and len(rel_parts) >= 2:
            if any(ch in raw for ch in "*?[],`") or "$(" in raw or "$" in raw:
                return False
            base_cwd = Path(cwd) if cwd else Path.cwd()
            if _has_reparse_in_path_from_anchor(base_cwd):
                return False
            return not _has_unsafe_temp_reparse_or_escape(base_cwd, rel_parts)
    return _is_safe_teamwork_temp_delete_target(raw, cwd=cwd)


def _normalize_git_remote_url(url: str) -> str | None:
    """git remote URL を比較用の正規形式へ変換する（認証情報付き URL は拒否）。"""
    raw = (url or "").strip()
    if not raw or any(ch.isspace() for ch in raw):
        return None
    if raw.startswith(("http://", "https://")):
        # https://user:pass@host/... の認証情報埋め込みを拒否
        scheme_rest = raw.split("://", 1)[1]
        authority = scheme_rest.split("/", 1)[0]
        if "@" in authority:
            return None
    gh_m = re.match(
        r"^(?:https://github\.com/|ssh://git@github\.com/|git@github\.com:)([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$",
        raw,
        re.IGNORECASE,
    )
    if gh_m:
        return f"github.com/{gh_m.group(1).lower()}/{gh_m.group(2).lower()}"
    if raw.startswith(("http://", "https://", "ssh://", "git://")):
        cleaned = raw.rstrip("/")
        if cleaned.lower().endswith(".git"):
            cleaned = cleaned[:-4]
        return cleaned.lower()
    # ローカルパスまたは file:// URL
    local_path = raw[7:] if raw.lower().startswith("file://") else raw
    try:
        resolved = os.path.realpath(local_path).replace("\\", "/").rstrip("/")
    except OSError:
        return None
    if resolved.lower().endswith(".git"):
        resolved = resolved[:-4]
    return resolved.lower()


def _read_git_origin_url(repo_dir: Path) -> str | None:
    """subprocess を使わずにリポジトリの .git/config から remote origin URL を取得する。"""
    dot_git = repo_dir / ".git"
    if not os.path.lexists(dot_git) or _is_reparse_or_symlink(dot_git):
        return None
    git_dir: Path | None = None
    if dot_git.is_dir():
        git_dir = dot_git
    elif dot_git.is_file():
        try:
            text = dot_git.read_text(encoding="utf-8", errors="strict").strip()
        except (OSError, UnicodeDecodeError):
            return None
        if not text.lower().startswith("gitdir:"):
            return None
        raw_gitdir = text.split(":", 1)[1].strip()
        cand_gitdir = Path(raw_gitdir)
        if not cand_gitdir.is_absolute():
            cand_gitdir = repo_dir / cand_gitdir
        if not os.path.lexists(cand_gitdir) or _is_reparse_or_symlink(cand_gitdir):
            return None
        git_dir = cand_gitdir
    if git_dir is None:
        return None

    config_path = git_dir / "config"
    if not os.path.lexists(config_path) and (git_dir / "commondir").is_file():
        commondir_file = git_dir / "commondir"
        if _is_reparse_or_symlink(commondir_file):
            return None
        try:
            common_raw = commondir_file.read_text(encoding="utf-8", errors="strict").strip()
        except (OSError, UnicodeDecodeError):
            return None
        common_dir = Path(common_raw)
        if not common_dir.is_absolute():
            common_dir = git_dir / common_raw
        if not os.path.lexists(common_dir) or _is_reparse_or_symlink(common_dir):
            return None
        config_path = common_dir / "config"

    if not os.path.lexists(config_path) or _is_reparse_or_symlink(config_path) or not config_path.is_file():
        return None
    try:
        cfg_lines = config_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None

    in_origin = False
    for line in cfg_lines:
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            in_origin = stripped.lower() == '[remote "origin"]'
            continue
        if in_origin and "=" in stripped:
            k, v = stripped.split("=", 1)
            if k.strip().lower() == "url":
                return v.strip()
    return None


def _find_repo_root_with_origin(file_path: Path) -> Path | None:
    cur = file_path.parent
    for _ in range(20):
        dot_git = cur / ".git"
        if os.path.lexists(dot_git):
            if _read_git_origin_url(cur) is not None:
                return cur
            return None
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    return None


def _is_dir_in_monorepo_or_same_origin_repo(dir_path: Path) -> bool:
    """ディレクトリが稼働モノレポまたは同一 origin 作業クローン配下か判定する。"""
    if _has_reparse_in_path_from_anchor(dir_path):
        return False
    try:
        real_monorepo_root = Path(os.path.realpath(MONOREPO_ROOT))
        real_dir = Path(os.path.realpath(dir_path))
    except OSError:
        return False
    if real_dir.is_relative_to(real_monorepo_root):
        return True
    repo_root = _find_repo_root_with_origin(dir_path / "_cwd_probe")
    if repo_root is None:
        return False
    monorepo_origin = _normalize_git_remote_url(_read_git_origin_url(MONOREPO_ROOT) or "")
    repo_origin = _normalize_git_remote_url(_read_git_origin_url(repo_root) or "")
    if not monorepo_origin or not repo_origin or monorepo_origin != repo_origin:
        return False
    try:
        real_root = Path(os.path.realpath(repo_root))
    except OSError:
        return False
    return real_dir.is_relative_to(real_root)


def _is_whitelisted_git_checkout_or_switch(
    subcmd: str, args: list[str], *, cwd: str = ""
) -> bool:
    """安全な git checkout / switch（ブランチ切替または新規ブランチ作成のみ）か検証する。"""
    if "--" in args:
        return False
    create_flag = "-b" if subcmd == "checkout" else "-c"
    allowed_flags = (
        GIT_SAFE_CHECKOUT_FLAGS if subcmd == "checkout" else GIT_SAFE_SWITCH_FLAGS
    )
    has_create = False
    positional: list[str] = []
    for arg in args:
        if arg.startswith("-"):
            if arg not in allowed_flags:
                return False
            if arg == create_flag or (subcmd == "switch" and arg == "--create"):
                has_create = True
            continue
        positional.append(arg)

    if has_create:
        if len(positional) not in {1, 2}:
            return False
        return all(_is_safe_git_ref_name(ref) for ref in positional)

    if len(positional) != 1:
        return False
    target = positional[0]
    if target.lower() == "head" or not _is_safe_git_ref_name(target):
        return False
    if subcmd == "checkout":
        base_cwd = Path(cwd) if cwd else Path.cwd()
        if os.path.lexists(base_cwd / target):
            return False
    return True


def _is_whitelisted_git_fetch(args: list[str]) -> bool:
    positional: list[str] = []
    for arg in args:
        if arg.startswith("-"):
            if arg not in GIT_SAFE_FETCH_FLAGS:
                return False
            continue
        positional.append(arg)
    if len(positional) == 0:
        return True
    if len(positional) == 1:
        return positional[0] == "origin"
    if len(positional) == 2:
        remote, ref = positional
        return remote == "origin" and ":" not in ref and "+" not in ref and _is_safe_git_ref_name(ref)
    return False


def _is_whitelisted_git_pull(args: list[str]) -> bool:
    has_ff_only = False
    positional: list[str] = []
    for arg in args:
        if arg.startswith("-"):
            if arg not in GIT_SAFE_PULL_FLAGS:
                return False
            if arg == "--ff-only":
                has_ff_only = True
            continue
        positional.append(arg)
    if not has_ff_only or len(positional) != 2:
        return False
    remote, branch = positional
    if remote != "origin":
        return False
    if ":" in branch or "+" in branch:
        return False
    return _is_safe_git_ref_name(branch)


def _dir_has_no_secret_files(base_cwd: Path) -> bool:
    """git add -A / . の前にリポジトリ配下へ未追跡秘密ファイル候補がないか上限付きで検査する。"""
    if not base_cwd.is_dir() or _has_reparse_in_path_from_anchor(base_cwd):
        return False
    entries = 0
    walk_error = False

    def _on_walk_error(_exc: OSError) -> None:
        nonlocal walk_error
        walk_error = True

    try:
        for dirpath, dirnames, filenames in os.walk(
            base_cwd, followlinks=False, onerror=_on_walk_error
        ):
            if walk_error:
                return False
            kept: list[str] = []
            for dname in dirnames:
                entries += 1
                if entries > MAX_DRIFT_GLOB_SCAN_ENTRIES:
                    return False
                if dname in {".git", "node_modules", "target", ".venv", "__pycache__"}:
                    continue
                dpath = Path(dirpath) / dname
                if _is_reparse_or_symlink(dpath):
                    return False
                kept.append(dname)
            dirnames[:] = kept

            for fname in filenames:
                entries += 1
                if entries > MAX_DRIFT_GLOB_SCAN_ENTRIES:
                    return False
                fpath = Path(dirpath) / fname
                if _is_reparse_or_symlink(fpath):
                    return False
                try:
                    rel_posix = fpath.relative_to(base_cwd).as_posix()
                except ValueError:
                    return False
                if _is_secret_file_path(rel_posix):
                    return False
        return not walk_error
    except OSError:
        return False


def _is_whitelisted_git_add(args: list[str], *, cwd: str = "") -> bool:
    if not args:
        return False
    update_flags: set[str] = set()
    paths: list[str] = []
    seen_dd = False
    for arg in args:
        if not seen_dd and arg == "--":
            seen_dd = True
            continue
        if not seen_dd and arg.startswith("-"):
            if arg in {"-u", "--update", "-A", "--all"}:
                update_flags.add(arg)
                continue
            return False
        paths.append(arg)

    base_cwd = Path(cwd) if cwd else Path.cwd()
    if _has_reparse_in_path_from_anchor(base_cwd):
        return False

    if not paths:
        if update_flags & {"-A", "--all"}:
            worktree_root = _find_git_worktree_root_safe(base_cwd)
            if worktree_root is None:
                return False
            return _dir_has_no_secret_files(worktree_root)
        return bool(update_flags & {"-u", "--update"})

    if paths == ["."] and not (update_flags & {"-u", "--update"}):
        return _dir_has_no_secret_files(base_cwd)

    for p in paths:
        if not p or p.startswith("-") or any(ord(ch) < 32 for ch in p):
            return False
        norm = p.replace("\\", "/")
        if norm in {".", "./"} or ".." in [seg for seg in norm.split("/") if seg]:
            return False
        if Path(p).is_absolute():
            return False
        if any(ch in p for ch in "*?[]:"):
            return False
        if _is_secret_file_path(p):
            return False
        cand = base_cwd / p
        if os.path.lexists(cand):
            if _is_reparse_or_symlink(cand) or cand.is_dir():
                return False
            if _has_reparse_in_tree(base_cwd, cand):
                return False
    return True


def _is_whitelisted_git_commit(args: list[str], *, cwd: str = "") -> bool:
    has_msg_or_file = False
    i = 0
    n = len(args)
    while i < n:
        arg = args[i]
        if arg in GIT_SAFE_COMMIT_FLAGS:
            i += 1
            continue
        if arg in {"-m", "--message"}:
            if i + 1 >= n or not args[i + 1].strip():
                return False
            if _has_inline_secret_literal(args[i + 1], strict_shell_quotes=False):
                return False
            has_msg_or_file = True
            i += 2
            continue
        if arg.startswith("--message="):
            val = arg.split("=", 1)[1]
            if not val.strip() or _has_inline_secret_literal(val, strict_shell_quotes=False):
                return False
            has_msg_or_file = True
            i += 1
            continue
        if arg in {"-F", "--file"}:
            if i + 1 >= n:
                return False
            if not _is_safe_non_secret_existing_file(args[i + 1], cwd=cwd):
                return False
            has_msg_or_file = True
            i += 2
            continue
        if arg.startswith("--file="):
            val = arg.split("=", 1)[1]
            if not _is_safe_non_secret_existing_file(val, cwd=cwd):
                return False
            has_msg_or_file = True
            i += 1
            continue
        return False
    return has_msg_or_file


def _classify_whitelisted_git(
    tokens: list[str],
    *,
    cwd: str = "",
    init_cwd: str = "",
    cwd_tainted: bool = False,
    cwd_outside_workspace: bool = False,
    cwd_strict_ancestor: bool = False,
) -> tuple[bool, bool]:
    """git コマンドを (ホワイトリスト許可可否, 安全な git push を含むか) で返す。"""
    subcmd, args, c_targets = _extract_git_subcommand_with_cd_targets(
        tokens, strict_safe_globals=True
    )
    if subcmd is None:
        return False, False

    git_effective_cwd = cwd
    git_cwd_tainted = cwd_tainted
    git_outside_workspace = cwd_outside_workspace
    git_strict_ancestor = cwd_strict_ancestor
    if c_targets:
        anchor_init = init_cwd if init_cwd else cwd
        init_cwd_path = Path(anchor_init) if anchor_init else Path.cwd()
        norm_init = Path(os.path.normcase(os.path.abspath(str(init_cwd_path))))
    for c_target in c_targets:
        expanded_c = _expand_safe_path_vars(c_target)
        if git_cwd_tainted and (
            expanded_c is None or not Path(expanded_c).is_absolute()
        ):
            return False, False
        git_effective_cwd, target_tainted = _apply_cd_target(
            c_target, effective_cwd=git_effective_cwd, cwd_tainted=False
        )
        if target_tainted:
            return False, False
        norm_git_eff = Path(os.path.normcase(os.path.abspath(git_effective_cwd)))
        git_outside_workspace = not norm_git_eff.is_relative_to(norm_init)
        git_strict_ancestor = (
            git_outside_workspace and norm_init.is_relative_to(norm_git_eff)
        )

    if subcmd in GIT_READONLY_SUBCOMMANDS:
        seen_dd = False
        i = 0
        n = len(args)
        while i < n:
            arg = args[i]
            low = arg.lower()
            if low == "--ext-diff" or low == "--output" or low.startswith("--output="):
                return False, False
            if subcmd == "grep" and not seen_dd:
                if arg == "--":
                    seen_dd = True
                    i += 1
                    continue
                if (
                    low == "--open-files-in-pager"
                    or low.startswith("--open-files-in-pager=")
                    or (arg.startswith("-") and not arg.startswith("--") and "O" in arg[1:])
                ):
                    return False, False
                if arg == "--file":
                    if git_cwd_tainted or git_outside_workspace or i + 1 >= n:
                        return False, False
                    if not _is_safe_non_secret_existing_file(
                        args[i + 1], cwd=git_effective_cwd
                    ):
                        return False, False
                    i += 2
                    continue
                if arg.startswith("--file="):
                    if git_cwd_tainted or git_outside_workspace:
                        return False, False
                    val = arg.split("=", 1)[1]
                    if not _is_safe_non_secret_existing_file(val, cwd=git_effective_cwd):
                        return False, False
                    i += 1
                    continue
                if arg.startswith("-") and not arg.startswith("--") and "f" in arg[1:]:
                    if git_cwd_tainted or git_outside_workspace:
                        return False, False
                    f_idx = arg.find("f", 1)
                    if f_idx < len(arg) - 1:
                        file_val = arg[f_idx + 1 :]
                        if not _is_safe_non_secret_existing_file(
                            file_val, cwd=git_effective_cwd
                        ):
                            return False, False
                        i += 1
                        continue
                    if i + 1 >= n:
                        return False, False
                    if not _is_safe_non_secret_existing_file(
                        args[i + 1], cwd=git_effective_cwd
                    ):
                        return False, False
                    i += 2
                    continue
            i += 1
        return True, False

    if subcmd == "branch":
        allowed_flags = {
            "--show-current",
            "-a",
            "--all",
            "-r",
            "--remotes",
            "-v",
            "-vv",
            "--verbose",
            "-l",
            "--list",
            "--no-color",
            "--color",
        }
        return all(arg in allowed_flags for arg in args), False

    if subcmd == "tag":
        return (len(args) == 0 or all(arg in {"-l", "--list", "-n"} for arg in args)), False

    if subcmd == "remote":
        return (
            len(args) == 0
            or args == ["-v"]
            or args == ["--verbose"]
            or (len(args) >= 1 and args[0] == "show")
        ), False

    if git_cwd_tainted:
        return False, False

    if subcmd == "push":
        if git_strict_ancestor:
            return False, False
        return (_is_whitelisted_git_push(args, cwd=git_effective_cwd), True)

    if git_outside_workspace:
        return False, False

    if subcmd == "fetch":
        return _is_whitelisted_git_fetch(args), False

    if subcmd in {"checkout", "switch"}:
        return _is_whitelisted_git_checkout_or_switch(
            subcmd, args, cwd=git_effective_cwd
        ), False

    if subcmd == "pull":
        return _is_whitelisted_git_pull(args), False

    if subcmd == "add":
        return _is_whitelisted_git_add(args, cwd=git_effective_cwd), False

    if subcmd == "commit":
        return _is_whitelisted_git_commit(args, cwd=git_effective_cwd), False

    return False, False


def _is_whitelisted_git(tokens: list[str]) -> bool:
    return _classify_whitelisted_git(tokens)[0]


def _has_gh_forbidden_interactive_flag(args: list[str], *, forbid_t: bool = False) -> bool:
    for arg in args:
        low = arg.lower()
        if low in {"--web", "--editor"} or low.startswith(("--web=", "--editor=")):
            return True
        if forbid_t and (low == "--show-token" or low.startswith("--show-token=")):
            return True
        if arg.startswith("-") and not arg.startswith("--"):
            chars = arg[1:]
            if "w" in chars or "e" in chars or (forbid_t and "t" in chars):
                return True
    return False


def _has_gh_file_reading_flag(args: list[str]) -> bool:
    for arg in args:
        low = arg.lower()
        if low in {"--body-file", "--input"} or low.startswith(("--body-file=", "--input=")):
            return True
        if arg.startswith("-") and not arg.startswith("--") and "F" in arg[1:]:
            return True
    return False


def _classify_whitelisted_gh(
    tokens: list[str],
    *,
    raw_segment: str,
    cwd: str = "",
    cwd_tainted: bool = False,
    cwd_outside_workspace: bool = False,
) -> tuple[bool, bool]:
    """安全な gh 読み取り専用および通常 PR 作成・編集・コメントコマンドを許可する。"""
    if len(tokens) < 3 or _command_basename(tokens[0]) != "gh":
        return False, False
    group = tokens[1].lower()
    subcmd = tokens[2].lower()
    args = tokens[3:]
    gh_restricted = cwd_tainted or cwd_outside_workspace

    if group == "pr" and subcmd in GH_READONLY_PR_SUBCOMMANDS:
        if gh_restricted and _has_gh_file_reading_flag(args):
            return False, False
        return (not _has_gh_forbidden_interactive_flag(args, forbid_t=False)), False

    if group == "run" and subcmd in GH_READONLY_RUN_SUBCOMMANDS:
        if gh_restricted and _has_gh_file_reading_flag(args):
            return False, False
        return (not _has_gh_forbidden_interactive_flag(args, forbid_t=False)), False

    if group == "auth" and subcmd == "status":
        if gh_restricted and _has_gh_file_reading_flag(args):
            return False, False
        return (not _has_gh_forbidden_interactive_flag(args, forbid_t=True)), False

    if gh_restricted:
        return False, False

    if group == "pr" and subcmd in GH_WRITE_PR_SUBCOMMANDS:
        if _has_inline_secret_literal(raw_segment, strict_shell_quotes=True):
            return False, False
        if _has_gh_forbidden_interactive_flag(args, forbid_t=False):
            return False, False

        if subcmd == "create":
            value_flags = GH_PR_CREATE_VALUE_FLAGS
            bool_flags = GH_PR_CREATE_BOOL_FLAGS
            max_pos = 0
        elif subcmd == "edit":
            value_flags = GH_PR_EDIT_VALUE_FLAGS
            bool_flags = GH_PR_EDIT_BOOL_FLAGS
            max_pos = 1
        else:
            value_flags = GH_PR_COMMENT_VALUE_FLAGS
            bool_flags = GH_PR_COMMENT_BOOL_FLAGS
            max_pos = 1

        body_files: list[str] = []
        positional: list[str] = []
        i = 0
        n = len(args)
        while i < n:
            arg = args[i]
            if arg.startswith("-"):
                if "=" in arg:
                    flag, val = arg.split("=", 1)
                    if flag not in value_flags or not val:
                        return False, False
                    if flag in {"--body-file", "-F"}:
                        body_files.append(val)
                    i += 1
                    continue
                if arg in bool_flags:
                    i += 1
                    continue
                if arg in value_flags:
                    if i + 1 >= n or not args[i + 1]:
                        return False, False
                    if arg in {"--body-file", "-F"}:
                        body_files.append(args[i + 1])
                    i += 2
                    continue
                return False, False
            positional.append(arg)
            i += 1

        if len(positional) > max_pos:
            return False, False
        if body_files and not all(_is_safe_non_secret_existing_file(bf, cwd=cwd) for bf in body_files):
            return False, False
        return True, False

    return False, False


def _is_safe_trusted_dir_opt_value(dir_val: str, *, base_cwd: Path) -> Path | None:
    """信頼済みスクリプトのディレクトリ系引数値を検証し、安全なら解決候補 Path を返す。"""
    if not dir_val or not dir_val.strip():
        return None
    if dir_val.strip().startswith("~"):
        return None
    expanded_dir = _expand_safe_path_vars(dir_val)
    if (
        expanded_dir is None
        or expanded_dir.strip().startswith("~")
        or not _is_safe_filesystem_cd_target(expanded_dir)
    ):
        return None
    norm_dir = expanded_dir.replace("\\", "/")
    if ".." in [seg for seg in norm_dir.split("/") if seg]:
        return None
    try:
        dir_path = Path(expanded_dir)
        is_abs = dir_path.is_absolute()
        if WINDOWS_DRIVE_PREFIX_RE.match(expanded_dir) and (os.name != "nt" or not is_abs):
            return None
        if dir_path.drive and not is_abs:
            return None
        dir_cand = dir_path if is_abs else (base_cwd / expanded_dir)
        if os.path.lexists(dir_cand) and (
            _is_reparse_or_symlink(dir_cand) or not dir_cand.is_dir()
        ):
            return None
        if _has_reparse_in_tree(Path(dir_cand.anchor), dir_cand):
            return None
    except OSError:
        return None
    return dir_cand


def _glob_segment_match(seg: str, pat_seg: str) -> bool:
    """空白を保持したまま単一パスセグメント用の glob 一致判定を非正規表現 2 ポインタ法で行う。"""
    si = 0
    pi = 0
    star_pi = -1
    match_si = 0
    sn = len(seg)
    pn = len(pat_seg)
    while si < sn:
        if pi < pn and (
            (pat_seg[pi] == seg[si] and pat_seg[pi] not in {"*", "?"})
            or (pat_seg[pi] == "?" and seg[si] != "/")
        ):
            si += 1
            pi += 1
        elif pi < pn and pat_seg[pi] == "*":
            star_pi = pi
            match_si = si
            pi += 1
        elif star_pi != -1 and seg[match_si] != "/":
            match_si += 1
            si = match_si
            pi = star_pi + 1
        else:
            return False
    while pi < pn and pat_seg[pi] == "*":
        pi += 1
    return pi == pn


def _glob_path_match(rel_posix: str, pattern: str) -> bool:
    """POSIX 相対パスに対する ** 対応 glob 一致判定を非正規表現 Thompson NFA で行う（空白保持）。"""
    pat = pattern.replace("\\", "/")
    while pat.startswith("./"):
        pat = pat[2:]

    tokens: list[str] = []
    i = 0
    n = len(pat)
    while i < n:
        if pat[i : i + 3] == "**/":
            tokens.append("**/")
            i += 3
        elif pat[i : i + 2] == "**":
            tokens.append("**")
            i += 2
        else:
            tokens.append(pat[i])
            i += 1

    k_len = len(tokens)
    nullable = {"**/", "**", "*"}

    def _eps_close(states: set[tuple[int, int]]) -> set[tuple[int, int]]:
        stack = [st for st in states if st[1] == 0 and st[0] < k_len and tokens[st[0]] in nullable]
        while stack:
            k, _ = stack.pop()
            nxt = (k + 1, 0)
            if nxt not in states:
                states.add(nxt)
                if nxt[0] < k_len and tokens[nxt[0]] in nullable:
                    stack.append(nxt)
        return states

    active = _eps_close({(0, 0)})
    for ch in rel_posix:
        if not active:
            return False
        next_states: set[tuple[int, int]] = set()
        for k, sub in active:
            if k >= k_len:
                continue
            tok = tokens[k]
            if tok == "**/":
                if sub == 0:
                    next_states.add((k, 1))
                else:
                    next_states.add((k, 1))
                    if ch == "/":
                        next_states.add((k + 1, 0))
            elif tok == "**":
                next_states.add((k, 0))
            elif tok == "*":
                if ch != "/":
                    next_states.add((k, 0))
            elif tok == "?":
                if ch != "/":
                    next_states.add((k + 1, 0))
            elif ch == tok:
                next_states.add((k + 1, 0))
        active = _eps_close(next_states)

    return (k_len, 0) in active


def _glob_can_descend_into(rel_dir_posix: str, pattern: str) -> bool:
    """glob パターンが指定された相対ディレクトリ配下へ到達し得るか判定する（空白を保持）。"""
    dir_parts = [p for p in rel_dir_posix.replace("\\", "/").split("/") if p]
    pat_norm = pattern.replace("\\", "/")
    while pat_norm.startswith("./"):
        pat_norm = pat_norm[2:]
    pat_parts = [p for p in pat_norm.split("/") if p]
    if not dir_parts or not pat_parts:
        return True
    for idx, pat_seg in enumerate(pat_parts):
        if pat_seg == "**":
            return True
        if "**" in pat_seg:
            if idx >= len(dir_parts):
                return True
            prefix_pat = pat_seg.split("**", 1)[0] + "*"
            return _glob_segment_match(dir_parts[idx], prefix_pat)
        if idx >= len(dir_parts):
            return True
        if not _glob_segment_match(dir_parts[idx], pat_seg):
            return False
    return False


def _is_safe_drift_paths_arg(path_val: str, *, base_cwd: str) -> bool:
    """screen_drift_decision1.py の --paths 引数（相対パスまたはグロブ）が境界内か検証する。"""
    if not path_val or not path_val.strip() or any(ord(ch) < 32 for ch in path_val):
        return False
    raw = path_val.strip()
    if raw == "-" or raw.startswith(("~", "/", "\\")) or "$" in raw or ":" in raw:
        return False
    try:
        if Path(raw).is_absolute() or WINDOWS_DRIVE_PREFIX_RE.match(raw):
            return False
    except OSError:
        return False

    norm = raw.replace("\\", "/")
    segments = [seg for seg in norm.split("/") if seg]
    if not segments or ".." in segments:
        return False
    if _is_secret_file_path(raw):
        return False
    if any(seg.lower() in SENSITIVE_CD_DIR_NAMES for seg in segments):
        return False
    base_low = segments[-1].lower()
    if (base_low.startswith(".env") and dh.is_blocked_env_path(base_low.rstrip("*?[]"))) or base_low.endswith(".env"):
        return False

    if any(ch in raw for ch in "*?[]"):
        try:
            anchor = Path(base_cwd) if base_cwd else Path.cwd()
            if (
                not os.path.lexists(anchor)
                or _has_reparse_in_path_from_anchor(anchor)
                or not anchor.is_dir()
            ):
                return False
            real_anchor = Path(os.path.realpath(anchor))
            prefix_parts: list[str] = []
            for seg in segments:
                if any(ch in seg for ch in "*?[]"):
                    break
                prefix_parts.append(seg)
            scan_root = anchor.joinpath(*prefix_parts) if prefix_parts else anchor
            if prefix_parts and _has_reparse_in_tree(anchor, scan_root):
                return False
            if not os.path.lexists(scan_root) or not scan_root.is_dir():
                return True

            allow_dot_git = ".git" in segments
            entries = 0
            walk_error = False

            def _on_walk_error(_exc: OSError) -> None:
                nonlocal walk_error
                walk_error = True

            for dirpath, dirnames, filenames in os.walk(
                scan_root, followlinks=False, onerror=_on_walk_error
            ):
                if walk_error:
                    return False
                if not allow_dot_git and ".git" in dirnames:
                    dirnames.remove(".git")
                kept_dirs: list[str] = []
                for dname in dirnames:
                    entries += 1
                    if entries > MAX_DRIFT_GLOB_SCAN_ENTRIES:
                        return False
                    if any(ord(ch) < 32 for ch in dname):
                        return False
                    dpath = Path(dirpath) / dname
                    rel_dir_posix = dpath.relative_to(anchor).as_posix()
                    if not _glob_can_descend_into(rel_dir_posix, raw):
                        continue
                    if _is_reparse_or_symlink(dpath):
                        return False
                    kept_dirs.append(dname)
                dirnames[:] = kept_dirs

                for fname in filenames:
                    entries += 1
                    if entries > MAX_DRIFT_GLOB_SCAN_ENTRIES:
                        return False
                    if any(ord(ch) < 32 for ch in fname):
                        return False
                    full = Path(dirpath) / fname
                    rel_posix = full.relative_to(anchor).as_posix()
                    if not _glob_path_match(rel_posix, raw):
                        continue
                    if _is_reparse_or_symlink(full):
                        return False
                    real_full = Path(os.path.realpath(full))
                    if not real_full.is_relative_to(real_anchor):
                        return False
                    if _is_secret_file_path(rel_posix):
                        return False
                    if not _is_safe_resolved_non_secret_file(
                        full, base_cwd=anchor, is_relative=True
                    ):
                        return False
            if walk_error:
                return False
        except OSError:
            return False
        return True

    return _is_safe_non_secret_existing_file(raw, cwd=base_cwd)


def _is_trusted_plugin_script(
    script_tok: str,
    script_args: list[str],
    *,
    raw_segment: str,
    cwd: str = "",
) -> bool:
    """稼働プラグイン自身または同一 origin 作業クローン配下の信頼済みスクリプトか検証する。"""
    if not script_tok or script_tok.startswith("-") or any(ord(ch) < 32 for ch in script_tok):
        return False
    if any(ch in script_tok for ch in "*?[]"):
        return False
    norm_tok = script_tok.replace("\\", "/")
    if ".." in [seg for seg in norm_tok.split("/") if seg]:
        return False

    expanded = _expand_safe_path_vars(script_tok)
    if expanded is None:
        return False

    base_cwd = Path(cwd) if cwd else Path.cwd()
    is_rel_tok = not Path(expanded).is_absolute()
    cand = (base_cwd / expanded) if is_rel_tok else Path(expanded)

    if not os.path.lexists(cand) or _is_reparse_or_symlink(cand) or not cand.is_file():
        return False
    if _has_reparse_in_tree(Path(cand.anchor) if cand.anchor else base_cwd, cand):
        return False

    try:
        real_monorepo_root = Path(os.path.realpath(MONOREPO_ROOT))
        real_cand = Path(os.path.realpath(cand))
    except OSError:
        return False

    if real_cand.is_relative_to(real_monorepo_root):
        root_dir = MONOREPO_ROOT
    else:
        repo_root = _find_repo_root_with_origin(cand)
        if repo_root is None:
            return False
        monorepo_origin = _normalize_git_remote_url(_read_git_origin_url(MONOREPO_ROOT) or "")
        repo_origin = _normalize_git_remote_url(_read_git_origin_url(repo_root) or "")
        if not monorepo_origin or not repo_origin or monorepo_origin != repo_origin:
            return False
        root_dir = repo_root

    try:
        real_root = Path(os.path.realpath(root_dir))
    except OSError:
        return False
    if not real_cand.is_relative_to(real_root):
        return False
    if _has_reparse_in_tree(root_dir, cand):
        return False

    rel_posix = real_cand.relative_to(real_root).as_posix()
    is_trusted = rel_posix in TRUSTED_PLUGIN_SCRIPTS or bool(
        TRUSTED_PLUGIN_TEST_SCRIPT_RE.fullmatch(rel_posix)
    )
    if not is_trusted:
        return False

    if _has_inline_secret_literal(raw_segment, strict_shell_quotes=True):
        return False

    if rel_posix == "plugins/agy-core/skills/plugin-authoring/scripts/sync_shared_runtime.py":
        has_check = False
        for arg in script_args:
            if arg == "--check":
                has_check = True
            elif arg.startswith("--") and "--write".startswith(arg.split("=", 1)[0]):
                return False
        if not has_check:
            return False

    output_opts = {"--output"}
    if rel_posix == "plugins/agy-pr-review/skills/pr-review-triage/scripts/pr_ops.py":
        output_opts = {"--output", "--save-pr-json"}
    input_opts = {
        "--input",
        "--items",
        "--existing",
        "--plan",
        "--summary-file",
        "--guardrails-items",
        "--message-file",
        "--pr-json",
        "--rules",
        "--facts-file",
        "--backlog",
        "--transcript",
        "--plans-json",
        "--prompt-file",
    }
    dir_opts = TRUSTED_SCRIPT_DIR_OPTS.get(rel_posix, frozenset())
    is_drift_screen = (
        rel_posix == "plugins/agy-quality-gate/skills/repo-drift-audit/scripts/screen_drift_decision1.py"
    )
    protected_long_opts = (
        {"--endpoint", "--cwd", "--base"}
        | output_opts
        | input_opts
        | dir_opts
        | (
            {"--files"}
            if rel_posix == "plugins/agy-pr-review/skills/pr-review-triage/scripts/pr_ops.py"
            else set()
        )
        | ({"--paths"} if is_drift_screen else set())
    )
    allowed_exact_prefix_opts = NON_PROTECTED_EXACT_PREFIX_OPTS.get(rel_posix, frozenset())
    for arg in script_args:
        if not arg.startswith("--"):
            continue
        opt_tok = arg.split("=", 1)[0]
        if (
            len(opt_tok) >= 3
            and opt_tok not in protected_long_opts
            and opt_tok not in allowed_exact_prefix_opts
            and any(p.startswith(opt_tok) for p in protected_long_opts)
        ):
            return False

    # 設計判断 3A: 稼働プラグイン自身および同一 origin を共有する作業クローン上の固定ホワイトリストのみ信頼する。
    # スクリプト引数で --cwd が指定された場合、相対 --output / 入力パスはその解決先基準で検証する。
    effective_script_cwd = cwd
    seen_script_cwd = False
    cwd_scan_idx = 0
    while cwd_scan_idx < len(script_args):
        arg = script_args[cwd_scan_idx]
        cwd_val: str | None = None
        if arg.startswith("--cwd="):
            cwd_val = arg.split("=", 1)[1]
            cwd_scan_idx += 1
        elif arg == "--cwd":
            if cwd_scan_idx + 1 >= len(script_args):
                return False
            cwd_val = script_args[cwd_scan_idx + 1]
            cwd_scan_idx += 2
        else:
            cwd_scan_idx += 1
            continue

        if seen_script_cwd or not cwd_val or not cwd_val.strip():
            return False
        if cwd_val.strip().startswith("~"):
            return False
        seen_script_cwd = True
        expanded_cwd = _expand_safe_path_vars(cwd_val)
        if (
            expanded_cwd is None
            or expanded_cwd.strip().startswith("~")
            or not _is_safe_filesystem_cd_target(expanded_cwd)
        ):
            return False
        norm_cwd = expanded_cwd.replace("\\", "/")
        if ".." in [seg for seg in norm_cwd.split("/") if seg]:
            return False
        try:
            cwd_path = Path(expanded_cwd)
            is_abs_cwd = cwd_path.is_absolute()
            if WINDOWS_DRIVE_PREFIX_RE.match(expanded_cwd) and (
                os.name != "nt" or not is_abs_cwd
            ):
                return False
            if cwd_path.drive and not is_abs_cwd:
                return False
            resolved_cwd = cwd_path if is_abs_cwd else (base_cwd / expanded_cwd)
            if os.path.lexists(resolved_cwd) and (
                _is_reparse_or_symlink(resolved_cwd) or not resolved_cwd.is_dir()
            ):
                return False
            if _has_reparse_in_tree(Path(resolved_cwd.anchor), resolved_cwd):
                return False
            real_base_cwd = Path(os.path.realpath(base_cwd))
            real_script_cwd = Path(os.path.realpath(resolved_cwd))
        except OSError:
            return False
        if not (
            real_script_cwd.is_relative_to(real_root)
            or real_script_cwd.is_relative_to(real_base_cwd)
        ):
            return False
        effective_script_cwd = str(resolved_cwd)

    # 出力先および入力ファイル系オプションの境界検査
    drift_repo_dir: str | None = None
    drift_paths: list[str] = []
    base_dir_for_opts = Path(effective_script_cwd) if effective_script_cwd else Path.cwd()

    i = 0
    n = len(script_args)
    while i < n:
        arg = script_args[i]
        opt_name = ""
        opt_val: str | None = None
        if "=" in arg and arg.startswith("--"):
            opt_name, opt_val = arg.split("=", 1)
        elif arg == "--files" and rel_posix == "plugins/agy-pr-review/skills/pr-review-triage/scripts/pr_ops.py":
            j = i + 1
            while j < n and not script_args[j].startswith("-"):
                if not _is_safe_non_secret_existing_file(script_args[j], cwd=effective_script_cwd):
                    return False
                j += 1
            i = j
            continue
        elif arg == "--paths" and is_drift_screen:
            j = i + 1
            while j < n and not script_args[j].startswith("-"):
                drift_paths.append(script_args[j])
                j += 1
            if j == i + 1:
                return False
            i = j
            continue
        elif (
            arg in output_opts
            or arg in input_opts
            or arg in dir_opts
            or arg in {"--base", "--endpoint"}
        ):
            opt_name = arg
            if i + 1 >= n:
                return False
            opt_val = script_args[i + 1]
            i += 1

        if opt_name == "--paths" and is_drift_screen:
            drift_paths.append(opt_val or "")
        elif opt_name in output_opts:
            if not _is_safe_temp_output_path(opt_val or "", cwd=effective_script_cwd):
                return False
        elif opt_name in input_opts:
            if opt_val is None or not opt_val.strip():
                return False
            # run_devin_delegate.py の --prompt-file は --cwd ではなくプロセス起動元 cwd 基準で解決される
            opt_cwd = (
                cwd
                if rel_posix
                == "plugins/agy-core/skills/devin-cli-delegate/scripts/run_devin_delegate.py"
                else effective_script_cwd
            )
            if opt_val != "-" and not _is_safe_non_secret_existing_file(
                opt_val, cwd=opt_cwd
            ):
                return False
        elif opt_name == "--base":
            if not opt_val or opt_val.startswith("-"):
                return False
        elif opt_name == "--endpoint":
            if opt_val != rd.DEFAULT_ENDPOINT:
                return False
        elif opt_name in dir_opts:
            is_devin_output_dir = (
                rel_posix
                == "plugins/agy-core/skills/devin-cli-delegate/scripts/run_devin_delegate.py"
                and opt_name == "--output-dir"
            )
            dir_cand = _is_safe_trusted_dir_opt_value(
                opt_val or "",
                base_cwd=base_cwd if is_devin_output_dir else base_dir_for_opts,
            )
            if dir_cand is None:
                return False
            if is_devin_output_dir:
                if not _is_safe_temp_output_path(opt_val or "", cwd=cwd):
                    return False
            if rel_posix in PLUGIN_AUTHORING_ROOT_SCRIPTS:
                try:
                    real_dir_cand = Path(os.path.realpath(dir_cand))
                except OSError:
                    return False
                if not real_dir_cand.is_relative_to(real_root):
                    return False
            if is_drift_screen and opt_name == "--repo":
                drift_repo_dir = str(dir_cand)
        i += 1

    if drift_paths:
        paths_cwd = drift_repo_dir if drift_repo_dir is not None else effective_script_cwd
        for p in drift_paths:
            if not _is_safe_drift_paths_arg(p, base_cwd=paths_cwd):
                return False

    return True


def _is_safe_env_assignment(name: str, value: str, *, case_insensitive: bool) -> bool:
    """環境変数名とリテラル値が許可リストと安全な値パターンに一致するか検証する。"""
    key = name.upper() if case_insensitive else name
    validator = SAFE_ENV_VAR_VALIDATORS.get(key)
    return validator is not None and validator.fullmatch(value) is not None


def _split_whitelist_segments(
    command: str, *, posix_shell: bool = False
) -> list[str] | None:
    """クォート外の ; と && と改行で単純連結を分割し、危険なメタ文字（クォート外の |>< やクォート内改行等）を拒否する。"""
    if DISALLOWED_WHITELIST_ANYWHERE_RE.search(command):
        return None

    segments: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    pending_op = False
    i = 0
    n = len(command)

    while i < n:
        ch = command[i]
        if quote is not None:
            if ch in ("\r", "\n"):
                return None
            if ch == quote:
                quote = None
                buf.append(ch)
            elif quote == '"' and ch == "\\":
                j = i
                while j < n and command[j] == "\\":
                    j += 1
                if j < n and command[j] == '"' and (j - i) % 2 == 1:
                    if not posix_shell:
                        return None
                    buf.append(command[i : j + 1])
                    i = j + 1
                    continue
                buf.append(command[i:j])
                i = j
                continue
            else:
                buf.append(ch)
            i += 1
            continue

        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue

        if ch == "\\" and i + 1 < n and command[i + 1] in ("\r", "\n"):
            return None

        if ch in ("|", ">", "<"):
            return None

        if ch in ("\r", "\n"):
            seg = "".join(buf).strip()
            if seg:
                segments.append(seg)
                buf = []
                pending_op = False
            elif pending_op:
                return None
            if ch == "\r" and i + 1 < n and command[i + 1] == "\n":
                i += 2
            else:
                i += 1
            continue

        if ch == ";":
            seg = "".join(buf).strip()
            if not seg:
                return None
            segments.append(seg)
            buf = []
            pending_op = True
            i += 1
            continue

        if ch == "&":
            if i + 1 < n and command[i + 1] == "&" and (i + 2 >= n or command[i + 2] != "&"):
                seg = "".join(buf).strip()
                if not seg:
                    return None
                segments.append(seg)
                buf = []
                pending_op = True
                i += 2
                continue
            return None

        buf.append(ch)
        i += 1

    if quote is not None:
        return None

    tail = "".join(buf).strip()
    if not tail:
        if pending_op or not segments:
            return None
        return segments
    segments.append(tail)
    return segments


def _contains_unquoted_grouping_chars(segment: str) -> bool:
    """クォート外の括弧類 ( ) { } を検出する（未閉鎖クォートも安全側で True）。"""
    quote: str | None = None
    i = 0
    n = len(segment)

    while i < n:
        ch = segment[i]
        if quote is not None:
            if ch == quote:
                quote = None
            elif quote == '"' and ch == "\\" and i + 1 < n and segment[i + 1] == '"':
                i += 2
                continue
            i += 1
            continue

        if ch in ("'", '"'):
            quote = ch
        elif ch in ("(", ")", "{", "}"):
            return True
        i += 1

    return quote is not None


def _match_safe_dollar_path_prefix(segment: str, idx: int) -> int | None:
    """idx 位置の $ が安全な $HOME/ または $env:TEMP/ / $env:TMP/ パス参照であれば消費長を返す。"""
    rest = segment[idx:]
    if rest.startswith("$HOME/") or rest.startswith("$HOME\\"):
        return 5
    m = re.match(r"^\$env:(?:TEMP|TMP)(?=[\\/])", rest, re.IGNORECASE)
    if m:
        return len(m.group(0))
    return None


def _contains_unsafe_dollar(segment: str) -> bool:
    """クォート外の $ およびダブルクォート内の変数展開パターン（$HOME/ と $env:TEMP/ 等を除く）を検出する。"""
    quote: str | None = None
    i = 0
    n = len(segment)

    while i < n:
        ch = segment[i]
        if quote is not None:
            if ch == quote:
                quote = None
            elif quote == '"' and ch == "\\" and i + 1 < n and segment[i + 1] == '"':
                i += 2
                continue
            elif quote == '"' and ch == "$" and i + 1 < n:
                safe_len = _match_safe_dollar_path_prefix(segment, i)
                if safe_len is not None:
                    i += safe_len
                    continue
                nxt = segment[i + 1]
                if nxt.isalnum() or nxt in "_@*?#^":
                    return True
            i += 1
            continue

        if ch in ("'", '"'):
            quote = ch
        elif ch == "$":
            safe_len = _match_safe_dollar_path_prefix(segment, i)
            if safe_len is not None:
                i += safe_len
                continue
            return True
        i += 1

    return quote is not None


def _strip_safe_posix_env_prefixes(segment: str) -> str | None:
    """セグメント先頭の安全な POSIX 形式環境変数代入を剥がし、許可外代入は None を返す。"""
    rest = segment.lstrip()
    while True:
        match = POSIX_ENV_ASSIGN_PREFIX_RE.match(rest)
        if not match:
            return rest
        name = match.group(1)
        value = next(g for g in match.groups()[1:] if g is not None)
        if not _is_safe_env_assignment(name, value, case_insensitive=False):
            return None
        rest = rest[match.end() :].lstrip()


def _extract_cd_target(segment: str) -> str | None:
    """安全なローカルディレクトリ移動セグメント（Set-Location / cd 等）であれば移動先を返す。"""
    try:
        tokens = _tokenize_command(segment)
    except ValueError:
        return None
    if not tokens:
        return None

    head = _command_basename(tokens[0])
    if head not in SAFE_CD_COMMANDS:
        return None

    args = tokens[1:]
    target: str | None = None
    if len(args) == 1:
        target = args[0]
    elif len(args) == 2 and args[0].lower() in {"-path", "-literalpath"}:
        target = args[1]
    if target is None or not _is_safe_filesystem_cd_target(target):
        return None
    return target


def _is_whitelisted_cd_segment(segment: str) -> bool:
    return _extract_cd_target(segment) is not None


def _is_safe_workspace_relative_path(
    raw_val: str,
    *,
    base_cwd: Path,
) -> bool:
    """ランナー引数パスがワークスペース内の安全な相対パス（リンク・トラバーサル・秘密ファイルなし）か検証する。"""
    if not raw_val or not raw_val.strip():
        return False
    val = raw_val.strip()
    if val.startswith("-") or any(ord(ch) < 32 for ch in val):
        return False
    if any(ch in val for ch in "*?[]"):
        return False
    if val.startswith(("/", "\\")) or WINDOWS_DRIVE_PREFIX_RE.match(val):
        return False
    norm = val.replace("\\", "/")
    if ".." in [seg for seg in norm.split("/") if seg]:
        return False
    try:
        p = Path(val)
    except OSError:
        return False
    if p.is_absolute() or p.drive:
        return False
    if _is_secret_file_path(val):
        return False
    if _has_reparse_in_path_from_anchor(base_cwd):
        return False
    cand = base_cwd / val
    if _has_reparse_in_tree(base_cwd, cand):
        return False
    if os.path.lexists(cand) and _is_reparse_or_symlink(cand):
        return False
    return True


def _is_whitelisted_dev_runner(
    head: str,
    args: list[str],
    *,
    raw_segment: str,
    cwd: str = "",
) -> bool:
    """ワークスペース内の定型ビルド・テスト・lint ランナーの安全呼び出しを判定する。"""
    if not args or _has_inline_secret_literal(raw_segment, strict_shell_quotes=True):
        return False

    base_cwd = Path(cwd) if cwd else Path.cwd()

    if head == "cargo":
        subcmd: str | None = None
        seen_dd = False
        saw_check = False
        i = 0
        n = len(args)
        while i < n:
            tok = args[i]
            if not seen_dd and tok == "--":
                seen_dd = True
                i += 1
                continue
            if seen_dd:
                i += 1
                continue
            if tok.startswith("+") and subcmd is None:
                i += 1
                continue
            low = tok.lower()
            if low in {"--config", "-c", "-C"} or low.startswith(("--config=", "-c", "-C")):
                if low in {"--config", "-c", "-C"} or low.startswith("--config="):
                    return False
                # `-c` / `-C` 短縮フラグ（`-Cdir` 含む）も禁止（`--check` / `--color` 等の長オプションは除外）
                if not tok.startswith("--"):
                    return False
            if tok in {"--manifest-path", "--target-dir"}:
                if i + 1 >= n or not _is_safe_workspace_relative_path(args[i + 1], base_cwd=base_cwd):
                    return False
                i += 2
                continue
            if tok.startswith(("--manifest-path=", "--target-dir=")):
                val = tok.split("=", 1)[1]
                if not _is_safe_workspace_relative_path(val, base_cwd=base_cwd):
                    return False
                i += 1
                continue
            if tok == "--check":
                saw_check = True
                i += 1
                continue
            if tok.startswith("-"):
                if tok in {"-p", "--package", "--features", "-F", "--target", "--profile", "--jobs", "-j", "--color"}:
                    i += 2
                    continue
                i += 1
                continue
            if subcmd is None:
                subcmd = tok
            i += 1
        if subcmd in SAFE_CARGO_SUBCOMMANDS:
            return True
        if subcmd == "fmt" and saw_check:
            return True
        return False

    if head in {"npm", "pnpm"}:
        for arg in args:
            if arg == "--":
                break
            low = arg.lower()
            if low in {
                "-e",
                "--eval",
                "--script-shell",
                "--shell",
                "--prefix",
                "--dir",
                "-C",
                "--workspace-root",
                "--global",
                "-g",
                "--userconfig",
                "--globalconfig",
            } or low.startswith(
                (
                    "--eval=",
                    "--script-shell=",
                    "--shell=",
                    "--prefix=",
                    "--dir=",
                    "--workspace-root=",
                    "--userconfig=",
                    "--globalconfig=",
                )
            ) or (arg.startswith("-C") and len(arg) > 1):
                return False
        first = args[0].lower()
        if first == "test":
            return True
        if first == "run" and len(args) >= 2 and args[1] in SAFE_JS_PACKAGE_RUN_SCRIPTS:
            return True
        if head == "pnpm" and args[0] in SAFE_JS_PACKAGE_RUN_SCRIPTS:
            return True
        return False

    if head == "ruff":
        first = args[0].lower()
        if first not in {"check", "format"}:
            return False
        saw_check = False
        i = 1
        n = len(args)
        while i < n:
            arg = args[i]
            if arg == "--":
                break
            low = arg.lower()
            if low in {"--fix", "--fix-only", "--unsafe-fixes", "--add-noqa"} or low.startswith(
                ("--fix=", "--fix-only=", "--unsafe-fixes=", "--add-noqa=")
            ):
                return False
            if low == "--config":
                if i + 1 >= n or not _is_safe_workspace_relative_path(args[i + 1], base_cwd=base_cwd):
                    return False
                i += 2
                continue
            if low.startswith("--config="):
                if not _is_safe_workspace_relative_path(arg.split("=", 1)[1], base_cwd=base_cwd):
                    return False
                i += 1
                continue
            if low == "--check":
                saw_check = True
            i += 1
        if first == "check":
            return True
        return saw_check

    if head == "mypy":
        m_i = 0
        while m_i < len(args):
            arg = args[m_i]
            if arg == "--":
                break
            low = arg.lower()
            if arg.startswith("@"):
                return False
            if low == "--python-executable" or low.startswith("--python-executable="):
                return False
            if low == "--config-file":
                if m_i + 1 >= len(args) or not _is_safe_workspace_relative_path(
                    args[m_i + 1], base_cwd=base_cwd
                ):
                    return False
                m_i += 2
                continue
            if low.startswith("--config-file="):
                if not _is_safe_workspace_relative_path(arg.split("=", 1)[1], base_cwd=base_cwd):
                    return False
            m_i += 1
        return True

    if head == "uv":
        if args[0].lower() != "run":
            return False
        safe_uv_bool_flags = {"--frozen", "--locked", "--offline", "--no-sync", "--no-dev", "--quiet", "-q", "--verbose", "-v"}
        idx = 1
        while idx < len(args) and args[idx].startswith("-"):
            if args[idx] in safe_uv_bool_flags:
                idx += 1
                continue
            return False
        if idx >= len(args):
            return False
        runner_tok = args[idx]
        if "/" in runner_tok or "\\" in runner_tok or ":" in runner_tok:
            return False
        runner = _command_basename(runner_tok)
        if runner == "pytest":
            return True
        if runner in {"ruff", "mypy"}:
            return _is_whitelisted_dev_runner(
                runner, args[idx + 1 :], raw_segment=raw_segment, cwd=cwd
            )
        if runner in {"python", "python3", "py"}:
            rest = args[idx + 1 :]
            if len(rest) < 2 or rest[0] != "-m" or rest[1] not in SAFE_PYTHON_UNIT_MODULES:
                return False
            mod = rest[1]
            if mod in {"ruff", "mypy"}:
                return _is_whitelisted_dev_runner(
                    mod, rest[2:], raw_segment=raw_segment, cwd=cwd
                )
            return True
        return False

    return False


def _classify_whitelisted_single_command(
    segment: str,
    *,
    cwd: str = "",
    init_cwd: str = "",
    cwd_tainted: bool = False,
    cwd_outside_workspace: bool = False,
    cwd_strict_ancestor: bool = False,
) -> tuple[bool, bool]:
    """単一コマンドを (ローカルホワイトリスト許可可否, 安全な git push を含むか) で判定する。"""
    try:
        tokens = _tokenize_command(segment)
    except ValueError:
        return False, False
    if not tokens:
        return False, False

    head = _command_basename(tokens[0])
    args = tokens[1:]

    if head == "git":
        return _classify_whitelisted_git(
            tokens,
            cwd=cwd,
            init_cwd=init_cwd,
            cwd_tainted=cwd_tainted,
            cwd_outside_workspace=cwd_outside_workspace,
            cwd_strict_ancestor=cwd_strict_ancestor,
        )

    if head == "gh":
        return _classify_whitelisted_gh(
            tokens,
            raw_segment=segment,
            cwd=cwd,
            cwd_tainted=cwd_tainted,
            cwd_outside_workspace=cwd_outside_workspace,
        )

    if head in {"ls", "dir", "get-childitem", "pwd", "get-location"}:
        return True, False

    if head == "rg":
        has_pre, _ = _extract_rg_pre_info(args)
        return (not has_pre), False

    if head in {"pytest", "cargo", "npm", "pnpm", "uv", "ruff", "mypy"}:
        if cwd_tainted or cwd_outside_workspace:
            return False, False
        if head == "pytest":
            return True, False
        return _is_whitelisted_dev_runner(head, args, raw_segment=segment, cwd=cwd), False

    if head in {"python", "python3", "py"}:
        if cwd_tainted:
            return False, False
        idx = 1
        if head == "py" and idx < len(tokens) and re.fullmatch(r"-\d+(?:\.\d+)?", tokens[idx]):
            idx += 1
        while idx < len(tokens):
            tok = tokens[idx]
            if (
                tok.startswith("-")
                and not tok.startswith("--")
                and len(tok) > 1
                and all(ch in SAFE_PYTHON_SHORT_FLAGS for ch in tok[1:])
            ):
                idx += 1
                continue
            break
        if idx + 1 < len(tokens) and tokens[idx] == "-m" and tokens[idx + 1] in SAFE_PYTHON_UNIT_MODULES:
            if cwd_outside_workspace:
                return False, False
            mod = tokens[idx + 1]
            if mod in {"ruff", "mypy"}:
                return (
                    _is_whitelisted_dev_runner(
                        mod, tokens[idx + 2 :], raw_segment=segment, cwd=cwd
                    ),
                    False,
                )
            return True, False
        if idx < len(tokens):
            if cwd_outside_workspace:
                eff_dir = Path(cwd) if cwd else Path.cwd()
                if not _is_dir_in_monorepo_or_same_origin_repo(eff_dir):
                    return False, False
            return (
                _is_trusted_plugin_script(
                    tokens[idx], tokens[idx + 1 :], raw_segment=segment, cwd=cwd
                ),
                False,
            )
        return False, False

    return False, False


def _is_whitelisted_single_command(segment: str) -> bool:
    return _classify_whitelisted_single_command(segment)[0]


def _classify_whitelisted_command(
    command: str, *, posix_shell: bool = False, cwd: str = ""
) -> tuple[bool, bool]:
    """安全な環境変数・ローカル cd・定型 fail-fast ガード・単純連結を含む厳格ホワイトリスト判定。"""
    stripped = command.strip()
    if not stripped:
        return False, False
    segments = _split_whitelist_segments(stripped, posix_shell=posix_shell)
    if segments is None or len(segments) > MAX_WHITELIST_SEGMENTS:
        return False, False

    command_count = 0
    includes_push = False
    last_kind: str | None = None
    effective_cwd = cwd
    init_cwd_path = Path(cwd) if cwd else Path.cwd()
    init_cwd_str = str(init_cwd_path)
    init_cwd_exists = init_cwd_path.is_dir()
    cwd_tainted = _has_reparse_in_path_from_anchor(init_cwd_path)
    norm_init = Path(os.path.normcase(os.path.abspath(init_cwd_str)))
    cwd_outside_workspace = False
    cwd_strict_ancestor = False
    for seg in segments:
        if PS_FAILFAST_GUARD_RE.fullmatch(seg):
            if last_kind not in {"cmd", "cd"}:
                return False, False
            last_kind = "guard"
            continue

        if _contains_unquoted_grouping_chars(seg):
            return False, False

        ps_match = PS_ENV_ASSIGN_RE.fullmatch(seg)
        if ps_match:
            name = ps_match.group(1)
            value = next(g for g in ps_match.groups()[1:] if g is not None)
            if not _is_safe_env_assignment(name, value, case_insensitive=True):
                return False, False
            last_kind = "env"
            continue

        if _contains_unsafe_dollar(seg):
            return False, False

        cd_target = _extract_cd_target(seg)
        if cd_target is not None:
            next_cwd, next_tainted = _apply_cd_target(
                cd_target, effective_cwd=effective_cwd, cwd_tainted=cwd_tainted
            )
            cwd_tainted = next_tainted
            if not next_tainted:
                effective_cwd = os.path.abspath(next_cwd)
                if init_cwd_exists and not Path(effective_cwd).is_dir():
                    cwd_tainted = True
                else:
                    norm_eff = Path(os.path.normcase(effective_cwd))
                    cwd_outside_workspace = not norm_eff.is_relative_to(norm_init)
                    cwd_strict_ancestor = (
                        cwd_outside_workspace and norm_init.is_relative_to(norm_eff)
                    )
            last_kind = "cd"
            continue

        cmd_part = _strip_safe_posix_env_prefixes(seg)
        if cmd_part is None:
            return False, False
        allowed, seg_has_push = _classify_whitelisted_single_command(
            cmd_part,
            cwd=effective_cwd,
            init_cwd=init_cwd_str,
            cwd_tainted=cwd_tainted,
            cwd_outside_workspace=cwd_outside_workspace,
            cwd_strict_ancestor=cwd_strict_ancestor,
        )
        if not allowed:
            return False, False
        command_count += 1
        includes_push = includes_push or seg_has_push
        last_kind = "cmd"

    if command_count >= 1 and last_kind in {"cmd", "guard"}:
        return True, includes_push
    return False, False


def _is_whitelisted_readonly(command: str) -> bool:
    """安全な環境変数プレフィックスと ; / && 単純連結を許容する厳格ホワイトリスト判定。"""
    return _classify_whitelisted_command(command)[0]


def _advance_shell_quote_state(text: str, in_quote: str | None) -> str | None:
    """単一行文字列を走査し、更新後のクォート状態を返す。"""
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_quote == "'":
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                in_quote = None
            i += 1
            continue
        if in_quote == '"':
            if ch == "`" and i + 1 < n:
                i += 2
                continue
            if ch == "\\" and i + 1 < n and text[i + 1] in ('"', "\\"):
                i += 2
                continue
            if ch == '"':
                in_quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            in_quote = ch
        i += 1
    return in_quote


def _find_single_quoted_heredoc_opener(line_no_eol: str) -> tuple[bool, bool, str]:
    """未クォートの POSIX 単一引用 heredoc（<<'DELIM' / <<-'DELIM'）を検出する。

    戻り値は (検出したか, タブ除去モードか / fail_closed フラグ, 区切り文字列)。
    未クォート << が複数ある場合や無効な形式は安全側で fail_closed=(False, True, "") を返す。
    """
    quote: str | None = None
    offsets: list[int] = []
    i = 0
    n = len(line_no_eol)
    while i < n:
        ch = line_no_eol[i]
        if quote == "'":
            if ch == "'":
                if i + 1 < n and line_no_eol[i + 1] == "'":
                    i += 2
                    continue
                quote = None
            i += 1
            continue
        if quote == '"':
            if ch == "`" and i + 1 < n:
                i += 2
                continue
            if ch == "\\" and i + 1 < n and line_no_eol[i + 1] in ('"', "\\"):
                i += 2
                continue
            if ch == '"':
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            i += 1
            continue
        if ch == "<" and i + 1 < n and line_no_eol[i + 1] == "<":
            offsets.append(i)
            i += 2
            continue
        i += 1

    if len(offsets) > 1:
        return False, True, ""
    if not offsets:
        return False, False, ""

    match = re.match(
        r"<<(-?)\s*'([A-Za-z_][A-Za-z0-9_]*)'(?=$|[ \t;|&<>#)])",
        line_no_eol[offsets[0] :],
    )
    if not match:
        return False, False, ""
    return True, bool(match.group(1)), match.group(2)


def _strip_verbatim_herestrings_with_meta(command: str) -> tuple[str, list[str], list[str]]:
    """PowerShell @'...'@ と POSIX <<'DELIM' の逐語本体を退避し (置換後コマンド, 本体一覧, POSIX heredoc 開始行一覧) を返す。

    未閉鎖や曖昧な構文を検出した場合は安全側で (command, [], []) へフォールバックする。
    """
    lines = command.splitlines(keepends=True)
    if not lines:
        return command, [], []

    mode: str | None = None
    in_quote: str | None = None
    heredoc_delim = ""
    heredoc_strip_tabs = False
    pending_heredoc_line = ""
    heredoc_opener_lines: list[str] = []
    bodies: list[str] = []
    current_body: list[str] = []
    out_parts: list[str] = []

    for line in lines:
        line_no_eol = line.rstrip("\r\n")
        eol = line[len(line_no_eol) :]

        if mode == "ps_herestring":
            if line_no_eol.startswith("'@") and (
                len(line_no_eol) == 2 or line_no_eol[2] in " \t;)],|}+"
            ):
                trailing = line_no_eol[2:]
                if trailing.rstrip(" \t").endswith("@'"):
                    return command, [], []
                idx = len(bodies)
                bodies.append("".join(current_body))
                current_body = []
                out_parts.append(f"'<HERESTRING_{idx}>'{trailing}{eol}")
                mode = None
                in_quote = _advance_shell_quote_state(trailing, None)
            else:
                current_body.append(line)
            continue

        if mode == "posix_heredoc":
            candidate = line_no_eol.lstrip("\t") if heredoc_strip_tabs else line_no_eol
            if candidate == heredoc_delim:
                bodies.append("".join(current_body))
                current_body = []
                mode = None
                heredoc_opener_lines.append(pending_heredoc_line)
                pending_heredoc_line = ""
            else:
                current_body.append(line)
            continue

        i = 0
        n = len(line_no_eol)
        entered_ps_here = False
        while i < n:
            ch = line_no_eol[i]
            if in_quote == "'":
                if ch == "'":
                    if i + 1 < n and line_no_eol[i + 1] == "'":
                        i += 2
                        continue
                    in_quote = None
                i += 1
                continue
            if in_quote == '"':
                if ch == "`" and i + 1 < n:
                    i += 2
                    continue
                if ch == "\\" and i + 1 < n and line_no_eol[i + 1] in ('"', "\\"):
                    i += 2
                    continue
                if ch == '"':
                    in_quote = None
                i += 1
                continue

            if (
                eol
                and ch == "@"
                and i + 1 < n
                and line_no_eol[i + 1] == "'"
                and line_no_eol[i + 2 :].strip(" \t") == ""
                and (i == 0 or line_no_eol[i - 1] in " \t=(,;+")
            ):
                out_parts.append(line_no_eol[:i])
                mode = "ps_herestring"
                current_body = []
                entered_ps_here = True
                break

            if ch in ("'", '"'):
                in_quote = ch
            i += 1

        if entered_ps_here:
            continue

        if in_quote is None and eol:
            found_hd, flag_or_fail, delim = _find_single_quoted_heredoc_opener(line_no_eol)
            if not found_hd and flag_or_fail:
                return command, [], []
            if found_hd:
                heredoc_strip_tabs = flag_or_fail
                heredoc_delim = delim
                pending_heredoc_line = line_no_eol
                mode = "posix_heredoc"
                current_body = []

        out_parts.append(line)

    if mode is not None or in_quote is not None:
        return command, [], []
    return "".join(out_parts), bodies, heredoc_opener_lines


def _strip_verbatim_herestrings(command: str) -> tuple[str, list[str]]:
    """PowerShell @'...'@ と POSIX <<'DELIM' の逐語本体を退避し (置換後コマンド, 本体一覧) を返す。"""
    stripped, bodies, _ = _strip_verbatim_herestrings_with_meta(command)
    return stripped, bodies


def _extract_executable_text_chunks(
    stripped_command: str, *, posix_shell: bool = False
) -> str:
    """単一/二重引用リテラルを除外し、クォート外およびコマンド置換 $(...) / `...` 本体のみを返す。"""
    chunks: list[str] = []
    buf: list[str] = []
    in_quote: str | None = None
    i = 0
    n = len(stripped_command)

    while i < n:
        ch = stripped_command[i]
        if in_quote == "'":
            if ch == "'":
                if i + 1 < n and stripped_command[i + 1] == "'":
                    i += 2
                    continue
                in_quote = None
            i += 1
            continue
        if in_quote == '"':
            if ch == "`" and i + 1 < n:
                i += 2
                continue
            if posix_shell and ch == "\\" and i + 1 < n and stripped_command[i + 1] in ('"', "\\"):
                i += 2
                continue
            if ch == '"':
                in_quote = None
            i += 1
            continue
        if ch == "'":
            if buf:
                chunks.append("".join(buf))
                buf = []
            in_quote = "'"
        elif ch == '"':
            if buf:
                chunks.append("".join(buf))
                buf = []
            in_quote = '"'
        else:
            buf.append(ch)
        i += 1

    if buf:
        chunks.append("".join(buf))
    for body in _extract_command_substitutions(stripped_command, posix_shell=posix_shell):
        chunks.append(" " + body + " ")
    return "".join(chunks)


def _has_code_exec_sink(
    stripped_command: str, segments: list[list[str]], *, posix_shell: bool = False
) -> bool:
    """コード実行シンク（シェル起動、eval/iex、呼び出し演算子 &、ドットソース等）を検出する。"""
    for tokens in segments:
        if tokens and _command_basename(tokens[0]) in CODE_EXEC_SINKS:
            return True

    exec_text = _extract_executable_text_chunks(stripped_command, posix_shell=posix_shell)
    if re.search(
        r"\b(?:scriptblock|invoke-expression|iex|invoke-command|icm)\b",
        exec_text,
        re.IGNORECASE,
    ):
        return True

    in_quote: str | None = None
    at_stmt_start = True
    i = 0
    n = len(stripped_command)
    while i < n:
        ch = stripped_command[i]
        if in_quote == "'":
            if ch == "'":
                if i + 1 < n and stripped_command[i + 1] == "'":
                    i += 2
                    continue
                in_quote = None
            at_stmt_start = False
            i += 1
            continue
        if in_quote == '"':
            if ch == "`" and i + 1 < n:
                i += 2
                continue
            if ch == "\\" and i + 1 < n and stripped_command[i + 1] in ('"', "\\"):
                i += 2
                continue
            if ch == '"':
                in_quote = None
            at_stmt_start = False
            i += 1
            continue

        if ch in ("'", '"'):
            in_quote = ch
            at_stmt_start = False
            i += 1
            continue

        if ch == "&":
            if i + 1 < n and stripped_command[i + 1] == "&" and (
                i + 2 >= n or stripped_command[i + 2] != "&"
            ):
                at_stmt_start = True
                i += 2
                continue
            return True

        if at_stmt_start and ch == "." and i + 1 < n and stripped_command[i + 1] in " \t":
            return True

        if ch in "\r\n;|{":
            at_stmt_start = True
        elif ch not in " \t":
            at_stmt_start = False
        i += 1

    return False


def _resolve_brain_root(
    conversation_id: str,
    transcript_path: str = "",
    artifact_dir: str = "",
) -> Path | None:
    """会話 ID とフックメタデータのパスから brain ルートディレクトリを特定する。"""
    if not UUID_RE.fullmatch(conversation_id):
        return None
    low_id = conversation_id.lower()

    if artifact_dir:
        art = Path(artifact_dir)
        if art.name.lower() == low_id:
            return art.parent
        for parent in art.parents:
            if parent.name.lower() == low_id:
                return parent.parent

    if transcript_path:
        tr = Path(transcript_path)
        for parent in tr.parents:
            if parent.name.lower() == low_id:
                return parent.parent

    return None


def _is_teamwork_conversation(
    conversation_id: str,
    *,
    transcript_path: str = "",
    artifact_dir: str = "",
    brain_root: Path | None = None,
    max_depth: int = MAX_TEAMWORK_PARENT_DEPTH,
) -> bool:
    """ランタイム生成の親チェーン（sender と subagents/<id>.json）から /teamwork 配下か判定する。"""
    if not UUID_RE.fullmatch(conversation_id):
        return False
    root = brain_root or _resolve_brain_root(conversation_id, transcript_path, artifact_dir)
    if root is None:
        return False

    visited: set[str] = set()
    cur = conversation_id
    for _ in range(max_depth):
        low_cur = cur.lower()
        if low_cur in visited:
            return False
        visited.add(low_cur)

        tpath = root / cur / ".system_generated" / "logs" / "transcript.jsonl"
        try:
            with tpath.open("r", encoding="utf-8", errors="replace") as fh:
                first_line = fh.readline()
            if not first_line:
                return False
            first_obj = json.loads(first_line)
        except (OSError, ValueError, json.JSONDecodeError):
            return False

        if not isinstance(first_obj, dict):
            return False
        if first_obj.get("type") != "SYSTEM_MESSAGE" or first_obj.get("source") != "SYSTEM":
            return False

        content = str(first_obj.get("content") or "")
        sender_m = TEAMWORK_SENDER_RE.search(content)
        if not sender_m:
            return False
        parent_id = sender_m.group(1)
        if not UUID_RE.fullmatch(parent_id):
            return False

        desc_path = root / parent_id / ".system_generated" / "subagents" / f"{cur}.json"
        try:
            desc_obj = json.loads(desc_path.read_text(encoding="utf-8"))
        except (OSError, ValueError, json.JSONDecodeError):
            return False

        if not isinstance(desc_obj, dict):
            return False
        descriptor = desc_obj.get("subagentDescriptor")
        if not isinstance(descriptor, dict):
            return False
        type_name = str(descriptor.get("typeName") or "")
        if type_name == "teamwork" or type_name.startswith("teamwork_"):
            return True

        cur = parent_id

    return False


def _collect_quote_aware_segments(
    command_text: str, *, posix_shell: bool = False
) -> list[list[str]] | None:
    """引用境界を保ったまま実際のコマンドセグメントと展開式のみを抽出し展開する。"""
    unquoted_parts = _split_unquoted_top_level(command_text, posix_shell=posix_shell)
    if unquoted_parts is None:
        return None

    extracted: list[list[str]] = []
    for part in unquoted_parts:
        if _looks_like_control_or_group_segment(part):
            clauses = _extract_control_clauses_from_text(part, posix_shell=posix_shell)
            if clauses and not (len(clauses) == 1 and clauses[0].strip() == part.strip()):
                for clause in clauses:
                    sub_extracted = _collect_quote_aware_segments(
                        clause, posix_shell=posix_shell
                    )
                    if sub_extracted is not None:
                        extracted.extend(sub_extracted)
                    else:
                        extracted.extend(_tokenize_and_unwrap(clause, posix_shell=posix_shell))
                continue
        extracted.extend(_tokenize_and_unwrap(part, posix_shell=posix_shell))
        for body in _extract_embedded_group_bodies(part, posix_shell=posix_shell):
            if body.strip() != part.strip():
                sub_extracted = _collect_quote_aware_segments(
                    body, posix_shell=posix_shell
                )
                if sub_extracted is not None:
                    extracted.extend(sub_extracted)
                else:
                    for raw_seg in _split_top_level_segments_raw(
                        body, posix_shell=posix_shell
                    ):
                        extracted.extend(_tokenize_and_unwrap(raw_seg, posix_shell=posix_shell))
    for sub in _extract_rg_substitutions(command_text, posix_shell=posix_shell):
        extracted.extend(_tokenize_and_unwrap(sub, posix_shell=posix_shell))
    return extracted


def _are_posix_heredoc_receivers_safe(
    heredoc_opener_lines: list[str],
    outer_segments: list[list[str]] | None,
    *,
    posix_shell: bool = False,
) -> bool:
    """POSIX heredoc を受け取るコマンドが cat / tee のみ、かつ外側全コマンドが許可リスト内か検証する。"""
    if not heredoc_opener_lines:
        return True
    if not outer_segments:
        return False
    for tokens in outer_segments:
        if not tokens or _command_basename(tokens[0]) not in SAFE_POSIX_HEREDOC_OUTER_COMMANDS:
            return False
    for hd_line in heredoc_opener_lines:
        parts = _split_unquoted_top_level(hd_line, posix_shell=posix_shell)
        if parts is None:
            return False
        hd_parts = [p for p in parts if _find_single_quoted_heredoc_opener(p)[0]]
        if not hd_parts:
            return False
        for part in hd_parts:
            unwrapped = _tokenize_and_unwrap(part, posix_shell=posix_shell)
            if not unwrapped or _command_basename(unwrapped[0][0]) not in SAFE_POSIX_HEREDOC_RECEIVERS:
                return False
    return True


def _extract_teamwork_push_segments(
    command_text: str,
    fallback_segments: list[list[str]],
    *,
    posix_shell: bool = False,
) -> list[list[str]]:
    """引用境界を保ったまま実際のコマンドセグメントと展開式のみを抽出し git push 判定に使う。"""
    extracted = _collect_quote_aware_segments(command_text, posix_shell=posix_shell)
    if extracted is None:
        return fallback_segments
    return extracted


GOOG_HEADER_SAFE_ENV_RE = re.compile(
    r"^(?:%[A-Za-z_][A-Za-z0-9_]*%|\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\}|[Ee][Nn][Vv]:[A-Za-z_][A-Za-z0-9_]*))$"
)


def _quote_state_at(text: str, pos: int) -> str | None:
    """text[:pos] を走査し、pos 時点で開いているクォート種別（' / \" / None）を返す。"""
    quote: str | None = None
    i = 0
    limit = min(pos, len(text))
    while i < limit:
        ch = text[i]
        if quote == "'":
            if ch == "'":
                quote = None
            i += 1
            continue
        if quote == '"':
            if ch == "\\" and i + 1 < limit and text[i + 1] in ('"', "\\"):
                i += 2
                continue
            if ch == '"':
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
        i += 1
    return quote


def _is_safe_goog_header_value(val: str, *, in_single_quote: bool) -> bool:
    """x-goog-api-key ヘッダ値がプレースホルダ（REDACTED）または展開される厳格な環境変数参照のみか判定する。"""
    if val.upper() in ("REDACTED", "[REDACTED]"):
        return True
    if in_single_quote:
        return False
    return bool(GOOG_HEADER_SAFE_ENV_RE.match(val))


def _has_non_var_goog_header(
    text: str, *, strict_shell_quotes: bool = True
) -> bool:
    """x-goog-api-key ヘッダに展開される環境変数参照や REDACTED 以外の生値が指定されているか検査する。"""
    for m in GOOG_HEADER_QUOTED_RE.finditer(text):
        raw_rhs = m.group(0)[len(m.group(1)) :].strip()
        val = raw_rhs[1:-1].strip() if len(raw_rhs) >= 2 else ""
        in_sq = (
            (m.group(2) == "'") or (_quote_state_at(text, m.start()) == "'")
            if strict_shell_quotes
            else False
        )
        if val and not _is_safe_goog_header_value(val, in_single_quote=in_sq):
            return True
    for m in GOOG_HEADER_PLAIN_RE.finditer(text):
        val = m.group(2).strip().strip("\"'")
        in_sq = (_quote_state_at(text, m.start()) == "'") if strict_shell_quotes else False
        if val and not _is_safe_goog_header_value(val, in_single_quote=in_sq):
            return True
    return False


def _has_inline_secret_literal(
    text: str, *, strict_shell_quotes: bool = True
) -> bool:
    """コマンド文字列内の API トークン・秘密鍵ヘッダ・認証ヘッダ実値パターンを検出する。"""
    if dh.scan_text_for_secrets(text):
        return True
    if dh.BEARER_TOKEN_RE.search(text):
        return True
    if _has_non_var_goog_header(text, strict_shell_quotes=strict_shell_quotes):
        return True
    return False


LOOP_SEGMENT_HEAD_RE = re.compile(
    r"^(?:for|foreach|while|until)(?=$|[\s({])",
    re.IGNORECASE,
)
CURRENT_SHELL_CWD_TAINT_COMMANDS = frozenset(
    {
        "popd",
        "pop-location",
        "source",
        ".",
        "eval",
        "exec",
        "iex",
        "invoke-expression",
        "invoke-command",
        "icm",
    }
)


def _extract_cd_command_tokens(
    segment: str, *, posix_shell: bool = False
) -> tuple[bool, list[str], str]:
    """セグメントから先頭代入を除去し (is_wrapped, tokens, cleaned_text) を返す。"""
    cleaned = _strip_leading_assignments_text(segment, posix_shell=posix_shell)
    cleaned, had_ps_assign = _strip_ps_leading_assignments(cleaned)
    cleaned, had_ps_call_op = _strip_ps_call_operator_text(
        cleaned, posix_shell=posix_shell
    )
    if not cleaned:
        return False, [], ""
    tokens = _tokenize_lossy(cleaned)
    if not tokens:
        return False, [], cleaned
    idx = 0
    is_wrapped = had_ps_assign or had_ps_call_op
    while idx < len(tokens):
        split_win = _split_win_cmd_slash_token(tokens[idx], posix_shell=posix_shell)
        if split_win is not None:
            tokens = tokens[:idx] + split_win + tokens[idx + 1 :]
        raw_tok = tokens[idx]
        if posix_shell and raw_tok == "!":
            is_wrapped = True
            idx += 1
            continue
        if not posix_shell and raw_tok == "&":
            is_wrapped = True
            idx += 1
            continue
        base = _command_basename(raw_tok, posix_shell=posix_shell)
        if base in COMMAND_WRAPPERS or base in {"builtin", "&"}:
            is_wrapped = True
            idx += 1
            while (
                idx < len(tokens)
                and _unescape_shell_token(
                    tokens[idx], posix_shell=posix_shell, strip_backtick=True
                )[0].startswith("-")
            ):
                idx += 1
            continue
        if "=" in raw_tok and not raw_tok.startswith("-") and idx + 1 < len(tokens):
            idx += 1
            continue
        if _has_escaped_command_head(raw_tok, posix_shell=posix_shell):
            is_wrapped = True
        break
    return is_wrapped, tokens[idx:], cleaned


def _text_contains_untrackable_cd_or_wrapper(
    text: str, *, posix_shell: bool = False
) -> bool:
    """制御構文やグループ内に cd 系コマンド・カレントシェル変更・シェルラッパーが含まれるか検査する。"""
    parts = _split_unquoted_top_level(text, posix_shell=posix_shell)
    if parts is None:
        return True
    for part in parts:
        for sub in _extract_rg_substitutions(part, posix_shell=posix_shell):
            if _text_contains_untrackable_cd_or_wrapper(sub, posix_shell=posix_shell):
                return True
        if _is_shell_wrapper_segment(part, posix_shell=posix_shell):
            return True
        if _looks_like_control_or_group_segment(part):
            clauses = _extract_control_clauses_from_text(part, posix_shell=posix_shell)
            if not clauses or (len(clauses) == 1 and clauses[0].strip() == part.strip()):
                return True
            if any(
                _text_contains_untrackable_cd_or_wrapper(clause, posix_shell=posix_shell)
                for clause in clauses
            ):
                return True
            continue
        for body in _extract_embedded_group_bodies(part, posix_shell=posix_shell):
            if body.strip() != part.strip() and _text_contains_untrackable_cd_or_wrapper(
                body, posix_shell=posix_shell
            ):
                return True
        _, eff_tokens, _ = _extract_cd_command_tokens(part, posix_shell=posix_shell)
        if eff_tokens:
            eff_base = _command_basename(eff_tokens[0], posix_shell=posix_shell)
            if eff_base in (SAFE_CD_COMMANDS | CURRENT_SHELL_CWD_TAINT_COMMANDS):
                return True
            if posix_shell and _has_posix_brace_comma_expansion(eff_tokens[0]):
                return True
            if not posix_shell and eff_tokens[0].strip().lower() in {
                ".$__group__",
                "&$__group__",
            }:
                return True
    return False


def _check_destructive_in_text(
    text: str,
    *,
    is_teamwork: bool,
    destruct_cwd: str,
    destruct_cwd_tainted: bool,
    cwd_outside_workspace: bool,
    init_cwd_exists: bool,
    norm_init: Path,
    posix_shell: bool = False,
    allow_cmd_subst: bool = True,
    in_control_or_group: bool = False,
    quote_aware: bool = False,
) -> tuple[str | None, str, bool, bool]:
    """ディレクトリ移動を追跡しつつ破壊的コマンドを検査し (reason, cwd, tainted, outside) を返す。"""
    parts_with_ops = _split_unquoted_top_level_with_ops(text, posix_shell=posix_shell)
    if parts_with_ops is None:
        destruct_cwd_tainted = True
        for raw_seg in _split_top_level_segments_raw(
            text, posix_shell=posix_shell, allow_cmd_subst=allow_cmd_subst
        ):
            for toks in _tokenize_and_unwrap(raw_seg, posix_shell=posix_shell):
                reason = _check_destructive_command(
                    toks,
                    is_teamwork=is_teamwork,
                    cwd=destruct_cwd,
                    allow_relative_temp_delete=False,
                    posix_shell=posix_shell,
                )
                if reason is not None:
                    return reason, destruct_cwd, destruct_cwd_tainted, cwd_outside_workspace
        return None, destruct_cwd, destruct_cwd_tainted, cwd_outside_workspace

    if any(
        LOOP_SEGMENT_HEAD_RE.match(p.lstrip()) for _, p, _ in parts_with_ops
    ) and any(
        _text_contains_untrackable_cd_or_wrapper(p, posix_shell=posix_shell)
        for _, p, _ in parts_with_ops
    ):
        destruct_cwd_tainted = True

    unverified_nonexistent_cd = False
    for prev_op, part, next_op in parts_with_ops:
        if unverified_nonexistent_cd and prev_op != "&&":
            destruct_cwd_tainted = True

        if allow_cmd_subst:
            for sub in _extract_rg_substitutions(
                part, posix_shell=posix_shell, allow_cmd_subst=True
            ):
                if _text_contains_untrackable_cd_or_wrapper(sub, posix_shell=posix_shell):
                    destruct_cwd_tainted = True
                reason, _, _, _ = _check_destructive_in_text(
                    sub,
                    is_teamwork=is_teamwork,
                    destruct_cwd=destruct_cwd,
                    destruct_cwd_tainted=True,
                    cwd_outside_workspace=cwd_outside_workspace,
                    init_cwd_exists=init_cwd_exists,
                    norm_init=norm_init,
                    posix_shell=posix_shell,
                    allow_cmd_subst=False,
                    in_control_or_group=True,
                    quote_aware=True,
                )
                if reason is not None:
                    return reason, destruct_cwd, destruct_cwd_tainted, cwd_outside_workspace

        if _is_safe_rg_segment(part, posix_shell=posix_shell) or _is_shell_wrapper_segment(
            part, posix_shell=posix_shell
        ):
            is_wrapper = _is_shell_wrapper_segment(part, posix_shell=posix_shell)
            allow_rel = (
                False
                if is_wrapper
                else ((not destruct_cwd_tainted) and (not cwd_outside_workspace))
            )
            for toks in _tokenize_and_unwrap(part, posix_shell=posix_shell):
                reason = _check_destructive_command(
                    toks,
                    is_teamwork=is_teamwork,
                    cwd=destruct_cwd,
                    allow_relative_temp_delete=allow_rel,
                    posix_shell=posix_shell,
                )
                if reason is not None:
                    return reason, destruct_cwd, destruct_cwd_tainted, cwd_outside_workspace
            continue

        if _looks_like_control_or_group_segment(part):
            clauses = _extract_control_clauses_from_text(part, posix_shell=posix_shell)
            if clauses and not (len(clauses) == 1 and clauses[0].strip() == part.strip()):
                if any(
                    _text_contains_untrackable_cd_or_wrapper(c, posix_shell=posix_shell)
                    for c in clauses
                ):
                    destruct_cwd_tainted = True
                for clause in clauses:
                    (
                        reason,
                        destruct_cwd,
                        destruct_cwd_tainted,
                        cwd_outside_workspace,
                    ) = _check_destructive_in_text(
                        clause,
                        is_teamwork=is_teamwork,
                        destruct_cwd=destruct_cwd,
                        destruct_cwd_tainted=destruct_cwd_tainted,
                        cwd_outside_workspace=cwd_outside_workspace,
                        init_cwd_exists=init_cwd_exists,
                        norm_init=norm_init,
                        posix_shell=posix_shell,
                        allow_cmd_subst=allow_cmd_subst,
                        in_control_or_group=True,
                        quote_aware=quote_aware,
                    )
                    if reason is not None:
                        return reason, destruct_cwd, destruct_cwd_tainted, cwd_outside_workspace
            else:
                destruct_cwd_tainted = True
                for raw_seg in _split_top_level_segments_raw(
                    part, posix_shell=posix_shell, allow_cmd_subst=allow_cmd_subst
                ):
                    for toks in _tokenize_and_unwrap(raw_seg, posix_shell=posix_shell):
                        reason = _check_destructive_command(
                            toks,
                            is_teamwork=is_teamwork,
                            cwd=destruct_cwd,
                            allow_relative_temp_delete=False,
                            posix_shell=posix_shell,
                        )
                        if reason is not None:
                            return reason, destruct_cwd, destruct_cwd_tainted, cwd_outside_workspace
            continue

        group_bodies, group_openers, flat_chunks = (
            _scan_group_and_flat_chunks_with_openers(part, posix_shell=posix_shell)
        )
        bodies = [b for b in group_bodies if b.strip() != part.strip()]
        is_obf_call = False
        if bodies:
            if any(
                _text_contains_untrackable_cd_or_wrapper(b, posix_shell=posix_shell)
                for b in bodies
            ):
                destruct_cwd_tainted = True
            for body in bodies:
                (
                    reason,
                    destruct_cwd,
                    destruct_cwd_tainted,
                    cwd_outside_workspace,
                ) = _check_destructive_in_text(
                    body,
                    is_teamwork=is_teamwork,
                    destruct_cwd=destruct_cwd,
                    destruct_cwd_tainted=destruct_cwd_tainted,
                    cwd_outside_workspace=cwd_outside_workspace,
                    init_cwd_exists=init_cwd_exists,
                    norm_init=norm_init,
                    posix_shell=posix_shell,
                    allow_cmd_subst=allow_cmd_subst,
                    in_control_or_group=True,
                )
                if reason is not None:
                    return reason, destruct_cwd, destruct_cwd_tainted, cwd_outside_workspace
            flat_part, is_obf_call = _normalize_ps_call_group_flat(
                group_bodies,
                group_openers,
                flat_chunks,
                posix_shell=posix_shell,
            )
            if is_obf_call:
                destruct_cwd_tainted = True
            if not flat_part:
                if is_teamwork and is_obf_call:
                    return (
                        "obfuscated PowerShell call-operator expression",
                        destruct_cwd,
                        destruct_cwd_tainted,
                        cwd_outside_workspace,
                    )
                continue
            part = flat_part

        is_wrapped, eff_tokens, cleaned = _extract_cd_command_tokens(
            part, posix_shell=posix_shell
        )
        eff_head = ""
        if eff_tokens:
            head = _command_basename(eff_tokens[0], posix_shell=posix_shell)
            eff_head = head
            if posix_shell and _has_posix_brace_comma_expansion(eff_tokens[0]):
                destruct_cwd_tainted = True
            elif not posix_shell and eff_tokens[0].strip().lower() in {
                ".$__group__",
                "&$__group__",
            }:
                destruct_cwd_tainted = True
            if head in CURRENT_SHELL_CWD_TAINT_COMMANDS:
                destruct_cwd_tainted = True
            elif head in SAFE_CD_COMMANDS:
                if (
                    in_control_or_group
                    or is_wrapped
                    or prev_op in {"|", "||", "&"}
                    or next_op in {"|", "||", "&"}
                ):
                    destruct_cwd_tainted = True
                else:
                    cd_target = _extract_cd_target(cleaned)
                    if cd_target is None:
                        destruct_cwd_tainted = True
                    else:
                        next_cwd, next_tainted = _apply_cd_target(
                            cd_target,
                            effective_cwd=destruct_cwd,
                            cwd_tainted=destruct_cwd_tainted,
                        )
                        destruct_cwd_tainted = next_tainted
                        if not next_tainted:
                            destruct_cwd = os.path.abspath(next_cwd)
                            norm_eff = Path(os.path.normcase(destruct_cwd))
                            cwd_outside_workspace = not norm_eff.is_relative_to(norm_init)
                            if init_cwd_exists and not Path(destruct_cwd).is_dir():
                                if next_op != "&&":
                                    destruct_cwd_tainted = True
                                else:
                                    unverified_nonexistent_cd = True

        is_flat_wrapper = _is_shell_wrapper_segment(part, posix_shell=posix_shell)
        allow_rel = (
            False
            if is_flat_wrapper
            else ((not destruct_cwd_tainted) and (not cwd_outside_workspace))
        )
        keep_single_seg = (
            quote_aware
            or is_flat_wrapper
            or eff_head in {"iex", "invoke-expression", "eval"}
            or part.lstrip().startswith((".'", '."', "&'", '&"'))
        )
        raw_sub_segs = (
            [part]
            if keep_single_seg
            else _split_top_level_segments_raw(
                part, posix_shell=posix_shell, allow_cmd_subst=False
            )
        )
        for raw_seg in raw_sub_segs:
            for toks in _tokenize_and_unwrap(raw_seg, posix_shell=posix_shell):
                reason = _check_destructive_command(
                    toks,
                    is_teamwork=is_teamwork,
                    cwd=destruct_cwd,
                    allow_relative_temp_delete=allow_rel,
                    posix_shell=posix_shell,
                )
                if reason is not None:
                    return reason, destruct_cwd, destruct_cwd_tainted, cwd_outside_workspace
        if is_teamwork and is_obf_call:
            return (
                "obfuscated PowerShell call-operator expression",
                destruct_cwd,
                destruct_cwd_tainted,
                cwd_outside_workspace,
            )

    return None, destruct_cwd, destruct_cwd_tainted, cwd_outside_workspace


TEAMWORK_DYNAMIC_EVAL_COMMANDS: frozenset[str] = frozenset(
    {"eval", "iex", "invoke-expression", "invoke-command", "icm"}
)
TEAMWORK_DYNAMIC_PREFIX_KEYWORDS: frozenset[str] = frozenset(
    {"return", "exec", "command", "builtin", "time", "nohup", "nice", "!"}
)
TEAMWORK_SCRIPTBLOCK_CREATE_RE = re.compile(
    r"\bscriptblock\s*\]?\s*::\s*create\b",
    re.IGNORECASE,
)
TEAMWORK_PROCESS_SUB_SOURCE_RE = re.compile(
    r"(?:^|[;&|\r\n])\s*(?:source|\.)\s+<\(",
)
TEAMWORK_PIPE_SHELL_RE = re.compile(
    r"(?<!\|)\|(?!\|)\s*(?:[A-Za-z0-9_./\\:-]+[\\/])?"
    r"(?:sh|bash|zsh|dash|ksh|pwsh(?:\.exe)?|powershell(?:\.exe)?|cmd(?:\.exe)?)(?=$|\s|;|[|&])",
    re.IGNORECASE,
)
TEAMWORK_PS_SPLAT_RE = re.compile(r"(?:^|[\s;|(&{])@[A-Za-z_][A-Za-z0-9_]*(?=$|[\s;|)&}])")
TEAMWORK_BRACE_TOKEN_RE = re.compile(r"\{[^{}\s;]*,[^{}\s;]*\}")
TEAMWORK_FLAG_BRACE_TOKEN_RE = re.compile(
    r"(?:^|[\s;|(&])(?:-[A-Za-z0-9_-]*\{[^{}\s;]*,[^{}\s;]*\}|\{-[^{}\s;]*,[^{}\s;]*\})"
)
TEAMWORK_PS_BACKTICK_OBF_RE = re.compile(r"`[A-Za-z0-9]")
TEAMWORK_CMD_POS_VAR_HEAD_RE = re.compile(
    r"^(?:\$\(|\$\{[A-Za-z_][A-Za-z0-9_]*\}(?:$|\s)|"
    r"\$(?![Ee][Nn][Vv]:)[A-Za-z_][A-Za-z0-9_]*"
    r"(?:\s+(?!(?:[+\-*/%]?=|-(?:eq|ne|gt|lt|ge|le|match|notmatch|like|notlike|in|notin|contains|notcontains|is|isnot|as|and|or|xor)\b|[)}]))|\s*$))",
    re.IGNORECASE,
)


def _has_unquoted_ansi_c_quote(text: str, *, posix_shell: bool = False) -> bool:
    """クォート外に POSIX ANSI-C クォート $'...' が含まれるか判定する。"""
    in_quote: str | None = None
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_quote == "'":
            if ch == "'":
                if not posix_shell and i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                in_quote = None
            i += 1
            continue
        if in_quote == '"':
            if ch == "`" and not posix_shell and i + 1 < n:
                i += 2
                continue
            if ch == "\\" and i + 1 < n and text[i + 1] in ('"', "\\", "$"):
                i += 2
                continue
            if ch == '"':
                in_quote = None
            i += 1
            continue
        if ch == "$" and i + 1 < n and text[i + 1] == "'":
            return True
        if ch in ("'", '"'):
            in_quote = ch
        i += 1
    return False


def _has_indirect_call_or_dot_operator(text: str, *, posix_shell: bool = False) -> str | None:
    """クォート外の間接呼び出し演算子（& $var, &(...), . $var, . (...)）を検出する。"""
    in_quote: str | None = None
    at_stmt_start = True
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_quote == "'":
            if ch == "'":
                if not posix_shell and i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                in_quote = None
            at_stmt_start = False
            i += 1
            continue
        if in_quote == '"':
            if ch == "`" and not posix_shell and i + 1 < n:
                i += 2
                continue
            if ch == "\\" and i + 1 < n and text[i + 1] in ('"', "\\"):
                i += 2
                continue
            if ch == '"':
                in_quote = None
            at_stmt_start = False
            i += 1
            continue
        if ch in ("'", '"'):
            in_quote = ch
            at_stmt_start = False
            i += 1
            continue
        if ch == "&":
            # && は論理演算子、>& はリダイレクト（2>&1 等）なので除外
            if i > 0 and text[i - 1] == ">":
                at_stmt_start = False
                i += 1
                continue
            if i + 1 < n and text[i + 1] == "&" and (i + 2 >= n or text[i + 2] != "&"):
                at_stmt_start = True
                i += 2
                continue
            j = i + 1
            while j < n and text[j] in " \t":
                j += 1
            if j < n and text[j] in ("$", "("):
                return "indirect call operator &"
            at_stmt_start = False
            i += 1
            continue
        if at_stmt_start and ch == "." and i + 1 < n and text[i + 1] in " \t":
            j = i + 1
            while j < n and text[j] in " \t":
                j += 1
            if j < n and text[j] in ("$", "("):
                return "indirect dot-source operator ."
            at_stmt_start = False
            i += 1
            continue
        if ch in "\r\n;|{":
            at_stmt_start = True
        elif ch not in " \t":
            at_stmt_start = False
        i += 1
    return None


def _detect_teamwork_dynamic_exec_or_obfuscation(
    scan_text: str,
    segments: list[list[str]],
    *,
    posix_shell: bool = False,
) -> str | None:
    """FU-001 案 A: /teamwork 経路で静的解析不能な 3 構文クラスを一括検出して理由を返す。

    1. 動的コード評価シンク（iex / Invoke-Expression / Invoke-Command / ScriptBlock::Create / eval / source <(...) / パイプ先シェル）
    2. 間接コマンド呼び出し（& $var / &(...) / . $var / @var スプラッティング / コマンド位置変数展開）
    3. 文字列難読化リテラル（ANSI-C $'...' / クォート外ブレース展開 {a,b} / PowerShell バッククォート難読化）
    """
    # 1. 動的コード評価シンク（引用境界を尊重し、return / 代入右辺等の前置を外してコマンド位置を判定）
    qa_segments = _collect_quote_aware_segments(scan_text, posix_shell=posix_shell)
    effective_segments = qa_segments if qa_segments is not None else segments
    for seg in effective_segments:
        if not seg:
            continue
        idx = 0
        # PowerShell の `$x = <cmd>` 形式を剥がす
        if (
            not posix_shell
            and len(seg) >= 3
            and seg[0].startswith("$")
            and seg[1] in ("=", "+=")
        ):
            idx = 2
        while idx < len(seg):
            head_low = _command_basename(seg[idx]).lower()
            if head_low in TEAMWORK_DYNAMIC_PREFIX_KEYWORDS:
                idx += 1
                continue
            if head_low in TEAMWORK_DYNAMIC_EVAL_COMMANDS:
                return f"dynamic code-eval sink ({head_low})"
            break

    exec_text = _extract_executable_text_chunks(scan_text, posix_shell=posix_shell)
    if TEAMWORK_SCRIPTBLOCK_CREATE_RE.search(exec_text):
        return "dynamic code-eval sink (ScriptBlock::Create)"
    if TEAMWORK_PROCESS_SUB_SOURCE_RE.search(exec_text):
        return "dynamic code-eval sink (process-substitution source)"
    if TEAMWORK_PIPE_SHELL_RE.search(exec_text):
        return "dynamic code-eval sink (piped shell execution)"

    # 2. 間接コマンド呼び出しとスプラッティング
    indirect_reason = _has_indirect_call_or_dot_operator(scan_text, posix_shell=posix_shell)
    if indirect_reason is not None:
        return indirect_reason
    if not posix_shell and TEAMWORK_PS_SPLAT_RE.search(exec_text):
        return "PowerShell splatting (@var)"

    raw_parts = _split_unquoted_top_level(scan_text, posix_shell=posix_shell)
    if raw_parts is not None:
        for part in raw_parts:
            cur = part.strip()
            while True:
                m_env = POSIX_ENV_ASSIGN_PREFIX_RE.match(cur)
                if not m_env:
                    break
                cur = cur[m_env.end() :].lstrip()
            if cur and TEAMWORK_CMD_POS_VAR_HEAD_RE.match(cur):
                return "command-position variable or substitution expansion"

    # 3. 文字列難読化リテラル
    if _has_unquoted_ansi_c_quote(scan_text, posix_shell=posix_shell):
        return "ANSI-C quoting ($'...')"
    for seg in segments:
        if seg and TEAMWORK_BRACE_TOKEN_RE.search(seg[0]):
            return "command-position brace expansion ({a,b})"
    if TEAMWORK_FLAG_BRACE_TOKEN_RE.search(exec_text):
        return "flag-position brace expansion ({-a,-b})"
    if not posix_shell and TEAMWORK_PS_BACKTICK_OBF_RE.search(exec_text):
        return "PowerShell backtick token obfuscation"

    return None


POWERSHELL_UTF16_REDIRECT_EXTS: tuple[str, ...] = (
    ".json",
    ".jsonl",
    ".md",
    ".txt",
    ".csv",
    ".tsv",
    ".yaml",
    ".yml",
    ".toml",
    ".xml",
)
POWERSHELL_UTF16_NULL_TARGETS: frozenset[str] = frozenset(
    {"nul", "nul:", "/dev/null", "$null", "out-null"}
)
POWERSHELL_SYNTAX_HINT_RE = re.compile(r"(?i)\$env:[A-Za-z_]")
POWERSHELL_UTF16_REDIRECT_REASON = (
    "PowerShell 5.1 の `>` リダイレクトは UTF-16 LE (BOM 付き) で出力され"
    "後続の UTF-8 読込で失敗します。`--output` オプションまたは Python の "
    '`encoding="utf-8"` 書込を使用してください'
)

DEVIN_ALLOWED_MODELS: frozenset[str] = frozenset(
    {"swe-2-medium", "swe-2-high", "swe-2-max"}
)
DEVIN_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "--model",
        "-m",
        "--prompt",
        "-p",
        "--prompt-file",
        "--permission-mode",
        "--respect-workspace-trust",
        "--format",
        "--cwd",
    }
)

PS51_KNOWN_NATIVE_COMMANDS: frozenset[str] = frozenset(
    {
        "python",
        "python3",
        "git",
        "rg",
        "gh",
        "node",
        "npm",
        "cargo",
        "curl.exe",
        "devin",
    }
)
PS51_BOM_CMDLETS: frozenset[str] = frozenset({"set-content", "out-file", "add-content"})
PS51_SELECT_CMDLETS: frozenset[str] = frozenset({"select-object", "select"})
PS51_CURL_REASON = (
    "PowerShell 5.1 の curl は Invoke-WebRequest エイリアスです。curl.exe を使用してください"
)
PS51_TILDE_REASON = (
    'PowerShell は外部コマンド引数の ~/ を展開しません。"$HOME/..." を使用してください'
)
PS51_SELECT_FIRST_REASON = (
    "ネイティブコマンド出力への Select-Object -First は終了コード 1 を誘発します。"
    "コマンド側の件数制限オプション（-n / -m 等）を使用してください"
)
PS51_UTF8_BOM_REASON = (
    "PowerShell 5.1 の -Encoding UTF8 は BOM 付き UTF-8 を出力します。"
    'Python の encoding="utf-8" または [IO.File]::WriteAllText(..., [Text.UTF8Encoding]::new($false)) を使用してください'
)
PS51_GH_BODY_REASON = (
    "gh pr の --body へ日本語やバッククォートを直渡しすると PowerShell で破損します。"
    "UTF-8 ファイルへ書いて --body-file を使用してください"
)


def _detect_unsafe_raw_devin(
    segments: list[list[str]], *, posix_shell: bool = False
) -> str | None:
    """生の devin コマンドに対する危険・課金リスク指定を検知し 1 行理由を返す。"""
    for tokens in segments:
        if not tokens:
            continue
        if _command_basename(tokens[0], posix_shell=posix_shell) != "devin":
            continue
        args = tokens[1:]
        has_cloud = False
        has_prompt_mode = False
        has_help = False
        has_version = False
        explicit_model: str | None = None
        disallowed_model: str | None = None
        disallowed_perm_mode: str | None = None
        positionals: list[str] = []

        i = 0
        n = len(args)
        while i < n:
            tok = args[i]
            low = tok.lower()
            if low == "--cloud" or low.startswith("--cloud="):
                has_cloud = True
            elif low in ("--help", "-h"):
                has_help = True
            elif low in ("--version", "-v") or tok == "-V":
                has_version = True
            elif low in ("-p", "--prompt", "--prompt-file") or low.startswith(
                ("--prompt=", "--prompt-file=", "-p=")
            ):
                has_prompt_mode = True
                if low in ("--prompt", "--prompt-file") and i + 1 < n:
                    i += 1
            elif low.startswith("--model="):
                val = tok.split("=", 1)[1].strip()
                explicit_model = val or "(empty)"
                if val not in DEVIN_ALLOWED_MODELS:
                    disallowed_model = val or "(empty)"
            elif low in ("--model", "-m"):
                val = args[i + 1].strip() if i + 1 < n else ""
                if i + 1 < n:
                    i += 1
                explicit_model = val or "(empty)"
                if val not in DEVIN_ALLOWED_MODELS:
                    disallowed_model = val or "(empty)"
            elif low.startswith("-m") and not low.startswith("--") and len(tok) > 2:
                val = tok[2:].lstrip("=").strip()
                explicit_model = val or "(empty)"
                if val not in DEVIN_ALLOWED_MODELS:
                    disallowed_model = val or "(empty)"
            elif low.startswith("--permission-mode="):
                val = tok.split("=", 1)[1].strip().lower()
                if val != "auto":
                    disallowed_perm_mode = val or "(empty)"
            elif low == "--permission-mode":
                val = args[i + 1].strip().lower() if i + 1 < n else ""
                if i + 1 < n:
                    i += 1
                if val != "auto":
                    disallowed_perm_mode = val or "(empty)"
            elif tok.startswith("-"):
                if low in DEVIN_VALUE_FLAGS and "=" not in tok and i + 1 < n:
                    i += 1
            else:
                positionals.append(low)
            i += 1

        if has_cloud:
            return (
                "生 devin コマンドの --cloud 実行は課金・対話ハングリスクのため禁止です。"
                "plugins/agy-core/skills/devin-cli-delegate/scripts/run_devin_delegate.py を使用してください"
            )
        if disallowed_model is not None:
            return (
                f"生 devin コマンドの非許可モデル（{disallowed_model}）を遮断しました。"
                "plugins/agy-core/skills/devin-cli-delegate/scripts/run_devin_delegate.py を使用してください"
            )
        if disallowed_perm_mode is not None:
            return (
                f"生 devin コマンドの非許可 --permission-mode（{disallowed_perm_mode}）を遮断しました。"
                "plugins/agy-core/skills/devin-cli-delegate/scripts/run_devin_delegate.py を使用してください"
            )
        is_readonly_preflight = not has_prompt_mode and (
            has_help
            or (has_version and not positionals)
            or positionals == ["auth", "status"]
            or positionals == ["models", "list"]
        )
        if not has_prompt_mode and not is_readonly_preflight:
            if positionals and positionals[0] == "list":
                return (
                    "devin list は非対話シェルで入力待ちハングを起こすため禁止です。"
                    "事前確認は devin auth status / devin models list、委任は run_devin_delegate.py を使用してください"
                )
            return (
                "生 devin コマンドの対話・未指定実行はハングまたは課金リスクのため禁止です。"
                "事前確認は devin --version / auth status / models list、委任は run_devin_delegate.py を使用してください"
            )
        if has_prompt_mode and explicit_model is None:
            return (
                "生 devin コマンドで --model 未指定の非対話実行は課金リスクのため禁止です。"
                "plugins/agy-core/skills/devin-cli-delegate/scripts/run_devin_delegate.py を使用してください"
            )
    return None


def _split_ps51_pipelines(command: str, *, posix_shell: bool) -> list[list[str]]:
    """引用符と # コメントを尊重し、トップレベル文ごとのパイプライン配列を返す。"""
    pipelines: list[list[str]] = []
    cur_pipeline: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(command)

    def flush_stage() -> None:
        seg = "".join(buf).strip()
        buf.clear()
        if seg:
            cur_pipeline.append(seg)

    def flush_pipeline() -> None:
        flush_stage()
        if cur_pipeline:
            pipelines.append(list(cur_pipeline))
            cur_pipeline.clear()

    while i < n:
        ch = command[i]
        if in_single:
            buf.append(ch)
            if ch == "'":
                if not posix_shell and i + 1 < n and command[i + 1] == "'":
                    buf.append(command[i + 1])
                    i += 2
                    continue
                in_single = False
            i += 1
            continue
        if in_double:
            buf.append(ch)
            if ch == "`" and not posix_shell and i + 1 < n:
                buf.append(command[i + 1])
                i += 2
                continue
            if ch == "\\" and posix_shell and i + 1 < n:
                buf.append(command[i + 1])
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue

        if ch == "`" and not posix_shell and i + 1 < n:
            if command[i + 1] in ("\r", "\n"):
                i += 2
                if i < n and command[i - 1] == "\r" and command[i] == "\n":
                    i += 1
                buf.append(" ")
                continue
            buf.append(ch)
            buf.append(command[i + 1])
            i += 2
            continue
        if ch == "\\" and posix_shell and i + 1 < n:
            buf.append(ch)
            buf.append(command[i + 1])
            i += 2
            continue
        if ch == "'":
            in_single = True
            buf.append(ch)
            i += 1
            continue
        if ch == '"':
            in_double = True
            buf.append(ch)
            i += 1
            continue
        if ch == "#" and (i == 0 or command[i - 1] in " \t\r\n;|&("):
            nl = command.find("\n", i)
            if nl == -1:
                break
            flush_pipeline()
            i = nl + 1
            continue
        if ch in (";", "\n", "\r"):
            flush_pipeline()
            i += 1
            continue
        if ch == "&" and i + 1 < n and command[i + 1] == "&":
            flush_pipeline()
            i += 2
            continue
        if ch == "|":
            if i + 1 < n and command[i + 1] == "|":
                flush_pipeline()
                i += 2
                continue
            flush_stage()
            i += 1
            continue
        buf.append(ch)
        i += 1

    flush_pipeline()
    return pipelines


def _tokenize_ps51_stage(stage: str) -> list[tuple[str, str, str]]:
    """ステージ文字列を (raw_token, decoded_token, quote_kind) のリストへ分解する。

    quote_kind は 'none' | 'single' | 'double' | 'mixed'。
    """
    tokens: list[tuple[str, str, str]] = []
    raw_buf: list[str] = []
    dec_buf: list[str] = []
    quote_kind: str | None = None
    in_token = False
    active_quote: str | None = None
    i = 0
    n = len(stage)

    def mark_quote(kind: str) -> None:
        nonlocal quote_kind
        if quote_kind is None:
            quote_kind = kind
        elif quote_kind != kind:
            quote_kind = "mixed"

    while i < n:
        ch = stage[i]
        if active_quote is not None:
            raw_buf.append(ch)
            if active_quote == "'":
                if ch == "'":
                    if i + 1 < n and stage[i + 1] == "'":
                        raw_buf.append("'")
                        dec_buf.append("'")
                        i += 2
                        continue
                    active_quote = None
                else:
                    dec_buf.append(ch)
            else:
                if ch == "`" and i + 1 < n:
                    raw_buf.append(stage[i + 1])
                    dec_buf.append(ch)
                    dec_buf.append(stage[i + 1])
                    i += 2
                    continue
                if ch == '"':
                    active_quote = None
                else:
                    dec_buf.append(ch)
            i += 1
            continue

        if ch.isspace():
            if in_token:
                tokens.append(("".join(raw_buf), "".join(dec_buf), quote_kind or "none"))
                raw_buf.clear()
                dec_buf.clear()
                quote_kind = None
                in_token = False
            i += 1
            continue

        in_token = True
        if ch == "'":
            active_quote = "'"
            mark_quote("single")
            raw_buf.append(ch)
            i += 1
            continue
        if ch == '"':
            active_quote = '"'
            mark_quote("double")
            raw_buf.append(ch)
            i += 1
            continue
        if ch == "`" and i + 1 < n:
            mark_quote("none")
            raw_buf.append(ch)
            raw_buf.append(stage[i + 1])
            dec_buf.append(ch)
            dec_buf.append(stage[i + 1])
            i += 2
            continue
        mark_quote("none")
        raw_buf.append(ch)
        dec_buf.append(ch)
        i += 1

    if in_token:
        tokens.append(("".join(raw_buf), "".join(dec_buf), quote_kind or "none"))
    return tokens


def _ps51_stage_head(tokens: list[tuple[str, str, str]]) -> tuple[str, list[tuple[str, str, str]]]:
    """先頭の & 演算子を剥がし、(小文字コマンドベース名, 残りトークン) を返す。"""
    idx = 0
    while idx < len(tokens) and tokens[idx][1] == "&" and tokens[idx][2] == "none":
        idx += 1
    if idx >= len(tokens):
        return ("", [])
    head_dec = tokens[idx][1]
    base = head_dec.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return (base, tokens[idx + 1 :])


def _is_ps51_known_native(head_base: str) -> bool:
    if not head_base:
        return False
    if head_base in PS51_KNOWN_NATIVE_COMMANDS:
        return True
    if head_base.endswith(".exe") and head_base[:-4] in PS51_KNOWN_NATIVE_COMMANDS:
        return True
    return False


PS51_NON_PATH_VALUE_FLAGS: dict[str, frozenset[str]] = {
    "rg": frozenset(
        {
            "-e",
            "--regexp",
            "-g",
            "--glob",
            "--iglob",
            "-t",
            "--type",
            "-T",
            "--type-not",
            "-M",
            "--max-columns",
            "-r",
            "--replace",
            "-A",
            "--after-context",
            "-B",
            "--before-context",
            "-C",
            "--context",
            "-m",
            "--max-count",
            "--colors",
            "--encoding",
            "--engine",
            "--sort",
            "--sortr",
        }
    ),
    "git": frozenset(
        {
            "-m",
            "--message",
            "-S",
            "-G",
            "--grep",
            "--grep-reflog",
            "--author",
            "--committer",
            "--format",
            "--pretty",
            "-e",
            "-n",
            "--max-count",
            "--since",
            "--until",
            "--after",
            "--before",
        }
    ),
    "gh": frozenset(
        {
            "--title",
            "-t",
            "--body",
            "-b",
            "--search",
            "-S",
            "-q",
            "--jq",
            "--template",
            "-H",
            "--header",
            "-L",
            "--limit",
            "-s",
            "--state",
            "-a",
            "--assignee",
            "-l",
            "--label",
            "-B",
            "--base",
            "--head",
            "-R",
            "--repo",
        }
    ),
    "python": frozenset({"-c", "-m"}),
    "python3": frozenset({"-c", "-m"}),
    "node": frozenset({"-e", "--eval", "-p", "--print"}),
    "curl": frozenset(
        {
            "-d",
            "--data",
            "--data-raw",
            "--data-binary",
            "--data-urlencode",
            "-H",
            "--header",
            "-A",
            "--user-agent",
            "-u",
            "--user",
            "-X",
            "--request",
        }
    ),
    "devin": frozenset({"-p", "--prompt", "--model", "-m", "--permission-mode", "--format"}),
}
PS51_GIT_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "-C",
        "-c",
        "--git-dir",
        "--work-tree",
        "--namespace",
        "--super-prefix",
        "--exec-path",
        "--config-env",
    }
)


def _token_has_unexpanded_tilde(
    raw: str, decoded: str, quote_kind: str, *, allow_bare_key_eq: bool = False
) -> bool:
    if quote_kind in ("none", "single") and decoded.startswith(("~/", "~\\")):
        return True
    if "=" in raw and not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", decoded):
        lhs, raw_rhs = raw.split("=", 1)
        if lhs.startswith(('"', "'")):
            return False
        if not (lhs.startswith("-") or allow_bare_key_eq):
            return False
        if not raw_rhs.startswith(('"', "'")) and raw_rhs.startswith(("~/", "~\\")):
            return True
        if len(raw_rhs) >= 2 and raw_rhs[0] == "'" and raw_rhs[-1] == "'":
            inner = raw_rhs[1:-1].replace("''", "'")
            if inner.startswith(("~/", "~\\")):
                return True
        if len(raw_rhs) >= 2 and raw_rhs[0] == '"' and raw_rhs[-1] == '"':
            inner = raw_rhs[1:-1]
            if inner.startswith(("~/", "~\\")):
                return True
    return False


def _ps51_has_unexpanded_tilde_in_args(
    head_base: str, rest: list[tuple[str, str, str]]
) -> bool:
    """既知ネイティブ外部コマンドのパス引数候補のみに対し未展開 ~/ を検査する。"""
    cmd_key = head_base[:-4] if head_base.endswith(".exe") else head_base
    non_path_flags = PS51_NON_PATH_VALUE_FLAGS.get(cmd_key, frozenset())

    skip_next = False
    after_double_dash = False
    saw_pattern_flag = False
    git_subcmd: str | None = None
    git_subcmd_pos_idx = 0
    rg_pos_idx = 0
    prev_flag = ""

    for raw_tok, dec, qkind in rest:
        low_dec = dec.lower()
        if skip_next:
            skip_next = False
            prev_flag = ""
            continue

        if not after_double_dash and dec == "--":
            after_double_dash = True
            prev_flag = ""
            continue

        if not after_double_dash and dec.startswith("-"):
            if cmd_key == "rg" and (
                low_dec in ("-e", "--regexp", "-f", "--file")
                or low_dec.startswith(("--regexp=", "--file="))
            ):
                saw_pattern_flag = True
            elif cmd_key == "git" and git_subcmd == "grep" and low_dec in ("-e", "-f"):
                saw_pattern_flag = True

            if "=" in dec:
                opt_lhs = low_dec.split("=", 1)[0]
                if opt_lhs in non_path_flags:
                    prev_flag = ""
                    continue
                if _token_has_unexpanded_tilde(raw_tok, dec, qkind):
                    return True
                prev_flag = ""
                continue

            if dec in non_path_flags or low_dec in non_path_flags:
                skip_next = True
                prev_flag = ""
                continue

            if cmd_key == "git" and dec in PS51_GIT_VALUE_FLAGS:
                prev_flag = dec
                continue

            prev_flag = ""
            continue

        if cmd_key == "git" and git_subcmd is None and not prev_flag:
            git_subcmd = low_dec
            continue

        allow_bare_eq = cmd_key == "git" and prev_flag == "-c"
        is_pattern_positional = False
        if cmd_key == "rg" and not saw_pattern_flag:
            if rg_pos_idx == 0:
                is_pattern_positional = True
            rg_pos_idx += 1
        elif cmd_key == "git" and git_subcmd == "grep" and not saw_pattern_flag and not prev_flag:
            if git_subcmd_pos_idx == 0:
                is_pattern_positional = True
            git_subcmd_pos_idx += 1

        prev_flag = ""
        if is_pattern_positional:
            continue

        if _token_has_unexpanded_tilde(
            raw_tok, dec, qkind, allow_bare_key_eq=allow_bare_eq
        ):
            return True

    return False


def _detect_powershell_51_traps(
    command: str, *, posix_shell: bool = False
) -> str | None:
    """PowerShell 5.1 定型罠（パターン 1, 2, 3, 4b, 5）を検知し 1 行理由を返す。"""
    if posix_shell and not POWERSHELL_SYNTAX_HINT_RE.search(command):
        return None

    pipelines = _split_ps51_pipelines(command, posix_shell=posix_shell)
    for pipeline in pipelines:
        parsed_stages: list[tuple[str, list[tuple[str, str, str]]]] = []
        for stage in pipeline:
            toks = _tokenize_ps51_stage(stage)
            if not toks:
                continue
            head_base, rest = _ps51_stage_head(toks)
            if not head_base:
                continue
            parsed_stages.append((head_base, rest))

        for stage_idx, (head_base, rest) in enumerate(parsed_stages):
            # パターン 1: 裸の curl エイリアス（.exe なし、pwsh 明示呼出内は head_base="pwsh" で自動除外）
            if head_base == "curl":
                return PS51_CURL_REASON

            # パターン 2: 既知ネイティブ外部コマンド引数の未展開 ~/
            if _is_ps51_known_native(head_base):
                if _ps51_has_unexpanded_tilde_in_args(head_base, rest):
                    return PS51_TILDE_REASON

            # パターン 3: ネイティブコマンド出力への Select-Object -First
            if stage_idx > 0 and head_base in PS51_SELECT_CMDLETS:
                prev_head = parsed_stages[stage_idx - 1][0]
                if _is_ps51_known_native(prev_head):
                    for _, dec, _ in rest:
                        low_arg = dec.lower()
                        if low_arg == "-first" or low_arg.startswith("-first:"):
                            return PS51_SELECT_FIRST_REASON

            # パターン 4b: Set-Content / Out-File / Add-Content の -Encoding UTF8
            if head_base in PS51_BOM_CMDLETS:
                r_idx = 0
                r_len = len(rest)
                while r_idx < r_len:
                    _, dec, _ = rest[r_idx]
                    low_arg = dec.lower()
                    if low_arg == "-encoding" and r_idx + 1 < r_len:
                        enc_val = rest[r_idx + 1][1].strip("'\"").lower()
                        if enc_val == "utf8":
                            return PS51_UTF8_BOM_REASON
                        r_idx += 2
                        continue
                    if low_arg.startswith("-encoding:"):
                        enc_val = low_arg.split(":", 1)[1].strip("'\"")
                        if enc_val == "utf8":
                            return PS51_UTF8_BOM_REASON
                    r_idx += 1

            # パターン 5: gh pr create/edit/comment の非 ASCII / バッククォート直渡し --body / -b
            if head_base in ("gh", "gh.exe") and len(rest) >= 2:
                if rest[0][1].lower() == "pr" and rest[1][1].lower() in (
                    "create",
                    "edit",
                    "comment",
                ):
                    g_idx = 2
                    g_len = len(rest)
                    while g_idx < g_len:
                        raw_t, dec_t, _ = rest[g_idx]
                        body_val: str | None = None
                        body_raw: str | None = None
                        if dec_t in ("--body", "-b") and g_idx + 1 < g_len:
                            body_raw = rest[g_idx + 1][0]
                            body_val = rest[g_idx + 1][1]
                            g_idx += 2
                        elif dec_t.startswith("--body="):
                            body_val = dec_t.split("=", 1)[1]
                            body_raw = raw_t.split("=", 1)[1] if "=" in raw_t else body_val
                            g_idx += 1
                        elif dec_t.startswith("-b="):
                            body_val = dec_t.split("=", 1)[1]
                            body_raw = raw_t.split("=", 1)[1] if "=" in raw_t else body_val
                            g_idx += 1
                        else:
                            g_idx += 1
                            continue

                        if body_val is not None:
                            has_non_ascii = any(ord(ch) > 127 for ch in body_val)
                            has_backtick = "`" in body_val or (
                                body_raw is not None and "`" in body_raw
                            )
                            if has_non_ascii or has_backtick:
                                return PS51_GH_BODY_REASON

    return None


def _detect_powershell_utf16_redirect(
    command: str,
    *,
    posix_shell: bool,
    has_posix_heredoc: bool = False,
) -> tuple[str | None, bool]:
    """PowerShell 5.1 の UTF-16 LE リダイレクト罠を検知し、(reason, ambiguous) を返す。"""
    if has_posix_heredoc or ">" not in command:
        return (None, False)
    if posix_shell and not POWERSHELL_SYNTAX_HINT_RE.search(command):
        return (None, False)

    n = len(command)
    i = 0
    in_single = False
    in_double = False
    matched_target: str | None = None

    while i < n:
        ch = command[i]
        if in_single:
            if ch == "'":
                if i + 1 < n and command[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "`" and not posix_shell and i + 1 < n:
                i += 2
                continue
            if ch == "\\" and posix_shell and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue

        if ch == "`" and not posix_shell and i + 1 < n:
            i += 2
            continue
        if ch == "\\" and posix_shell and i + 1 < n:
            i += 2
            continue
        if ch == "'":
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            i += 1
            continue
        if ch == "#" and (i == 0 or command[i - 1] in " \t\r\n;|&("):
            nl = command.find("\n", i)
            if nl == -1:
                break
            i = nl + 1
            continue

        if ch == ">":
            prev = command[i - 1] if i > 0 else ""
            prev2 = command[i - 2] if i > 1 else ""
            # 矢印演算子や比較記号、または stderr/他ストリーム専用リダイレクト (2>-6>) を除外
            # （1> と全ストリーム *> / *>> は stdout を含むため検知対象）
            is_non_stdout_fd = prev in "23456" and (
                i == 1 or prev2 in " \t\r\n;|&("
            )
            is_operator_part = prev in "-=<>"
            j = i + 1
            if j < n and command[j] == ">":
                j += 1
            # ストリーム統合リダイレクト (>&2, 2>&1, *>&1 等) を除外
            if j < n and command[j] == "&":
                i = j + 1
                continue
            if is_non_stdout_fd or is_operator_part:
                i = j
                continue

            while j < n and command[j] in " \t":
                j += 1
            if j >= n or command[j] == "&":
                i = j
                continue

            if command[j] in ("'", '"'):
                q = command[j]
                j += 1
                start = j
                closed = False
                while j < n:
                    c = command[j]
                    if q == "'" and c == "'":
                        if j + 1 < n and command[j + 1] == "'":
                            j += 2
                            continue
                        closed = True
                        break
                    if q == '"' and c == "`" and not posix_shell and j + 1 < n:
                        j += 2
                        continue
                    if q == '"' and c == '"':
                        closed = True
                        break
                    j += 1
                if not closed:
                    return (
                        POWERSHELL_UTF16_REDIRECT_REASON if matched_target is not None else None,
                        True,
                    )
                target = command[start:j].strip()
                j += 1
            else:
                start = j
                while j < n and command[j] not in " \t\r\n;|&<>()":
                    j += 1
                target = command[start:j].strip()

            norm = target.strip("'\"").lower()
            if (
                norm
                and norm not in POWERSHELL_UTF16_NULL_TARGETS
                and any(
                    norm.endswith(ext) and len(norm) > len(ext)
                    for ext in POWERSHELL_UTF16_REDIRECT_EXTS
                )
            ):
                matched_target = target
            i = j
            continue

        i += 1

    ambiguous = in_single or in_double
    if matched_target is not None:
        return (POWERSHELL_UTF16_REDIRECT_REASON, ambiguous)
    return (None, ambiguous)


def evaluate_stage1(
    command: str,
    *,
    is_teamwork: bool = False,
    cwd: str = "",
    posix_shell: bool = False,
) -> tuple[str, str] | None:
    """第 1 段の決定論的ローカル判定を行う。決着しない場合は None を返す。"""
    if not command.strip():
        return ("ask", "Empty command line; fallback to standard confirmation.")

    stripped_for_scan, herestring_bodies, heredoc_opener_lines = (
        _strip_verbatim_herestrings_with_meta(command)
    )
    use_stripped = False
    if herestring_bodies:
        if heredoc_opener_lines:
            outer_segments = _collect_quote_aware_segments(
                stripped_for_scan, posix_shell=posix_shell
            )
            safe_posix_hd = _are_posix_heredoc_receivers_safe(
                heredoc_opener_lines, outer_segments, posix_shell=posix_shell
            )
        else:
            outer_segments = _collect_all_command_segments(
                stripped_for_scan, posix_shell=posix_shell
            )
            safe_posix_hd = True
        if (
            safe_posix_hd
            and outer_segments is not None
            and not _has_code_exec_sink(
                stripped_for_scan, outer_segments, posix_shell=posix_shell
            )
            and not _has_external_transfer(outer_segments)
        ):
            use_stripped = True
            segments = outer_segments
            secret_hits = _extract_secret_file_hits(stripped_for_scan)
        else:
            segments = _collect_all_command_segments(command, posix_shell=posix_shell)
            secret_hits = _extract_secret_file_hits(command)
    else:
        segments = _collect_all_command_segments(command, posix_shell=posix_shell)
        secret_hits = _extract_secret_file_hits(command)

    if _has_external_transfer(segments) and (secret_hits or _has_env_dump(segments)):
        return (
            "deny",
            "Blocked by local secret-exfiltration policy: sensitive credential "
            "or environment data passed to an external transfer command.",
        )

    init_cwd_path = Path(cwd) if cwd else Path.cwd()
    norm_init = Path(os.path.normcase(os.path.abspath(str(init_cwd_path))))
    scan_text = stripped_for_scan if use_stripped else command

    if is_teamwork:
        destructive_reason, _, _, _ = _check_destructive_in_text(
            scan_text,
            is_teamwork=True,
            destruct_cwd=cwd,
            destruct_cwd_tainted=_has_reparse_in_path_from_anchor(init_cwd_path),
            cwd_outside_workspace=False,
            init_cwd_exists=init_cwd_path.is_dir(),
            norm_init=norm_init,
            posix_shell=posix_shell,
            quote_aware=bool(use_stripped and heredoc_opener_lines),
        )
        if destructive_reason is not None:
            return (
                "force_ask",
                f"Requires explicit confirmation: destructive operation detected locally ({destructive_reason}).",
            )
    else:
        destructive_reason, _, _, _ = _check_destructive_in_text(
            scan_text,
            is_teamwork=False,
            destruct_cwd=cwd,
            destruct_cwd_tainted=_has_reparse_in_path_from_anchor(init_cwd_path),
            cwd_outside_workspace=False,
            init_cwd_exists=init_cwd_path.is_dir(),
            norm_init=norm_init,
            posix_shell=posix_shell,
            quote_aware=bool(use_stripped and heredoc_opener_lines),
        )
        if destructive_reason is None:
            saw_cd_seg = any(
                seg_tokens
                and _command_basename(seg_tokens[0], posix_shell=posix_shell)
                in (SAFE_CD_COMMANDS | CURRENT_SHELL_CWD_TAINT_COMMANDS)
                for seg_tokens in segments
            )
            fallback_cwd = "" if saw_cd_seg else cwd
            for seg_tokens in segments:
                destructive_reason = _check_destructive_command(
                    seg_tokens, is_teamwork=False, cwd=fallback_cwd, posix_shell=posix_shell
                )
                if destructive_reason is not None:
                    break
        if destructive_reason is not None:
            return (
                "force_ask",
                f"Requires explicit confirmation: destructive operation detected locally ({destructive_reason}).",
            )

    if is_teamwork:
        shell_text = stripped_for_scan if use_stripped else command
        has_inline_secret = _has_inline_secret_literal(
            shell_text, strict_shell_quotes=True
        ) or (
            use_stripped
            and any(
                _has_inline_secret_literal(body, strict_shell_quotes=False)
                for body in herestring_bodies
            )
        )
        if has_inline_secret:
            if _has_external_transfer(segments):
                return (
                    "deny",
                    "Blocked by local secret-exfiltration policy: inline credential "
                    "or token passed to an external transfer command.",
                )
            return (
                "force_ask",
                "Requires explicit confirmation: inline credential or private key pattern detected in command.",
            )
        push_scan_text = stripped_for_scan if use_stripped else command
        tw_flat_segs = _split_whitelist_segments(push_scan_text.strip(), posix_shell=posix_shell)
        if tw_flat_segs is not None and all(
            PS_FAILFAST_GUARD_RE.fullmatch(s)
            or PS_ENV_ASSIGN_RE.fullmatch(s)
            or not _contains_unquoted_grouping_chars(s)
            for s in tw_flat_segs
        ):
            tw_cwd = cwd
            tw_tainted = _has_reparse_in_path_from_anchor(init_cwd_path)
            tw_outside = False
            tw_strict_ancestor = False
            init_cwd_str = str(init_cwd_path)
            init_cwd_exists = init_cwd_path.is_dir()
            for raw_seg in tw_flat_segs:
                if PS_FAILFAST_GUARD_RE.fullmatch(raw_seg) or PS_ENV_ASSIGN_RE.fullmatch(raw_seg):
                    continue
                is_cd_wrapped, cd_eff_tokens, cleaned_seg = _extract_cd_command_tokens(
                    raw_seg, posix_shell=posix_shell
                )
                cd_head = (
                    _command_basename(cd_eff_tokens[0], posix_shell=posix_shell)
                    if cd_eff_tokens
                    else ""
                )
                if cd_eff_tokens and (
                    (posix_shell and _has_posix_brace_comma_expansion(cd_eff_tokens[0]))
                    or (
                        not posix_shell
                        and cd_eff_tokens[0].strip().lower() in {".$__group__", "&$__group__"}
                    )
                ):
                    tw_tainted = True
                if cd_head in CURRENT_SHELL_CWD_TAINT_COMMANDS:
                    tw_tainted = True
                    continue
                if cd_head in SAFE_CD_COMMANDS:
                    if is_cd_wrapped or _contains_unsafe_dollar(cleaned_seg):
                        tw_tainted = True
                        continue
                    cd_target = _extract_cd_target(cleaned_seg)
                    if cd_target is None:
                        tw_tainted = True
                        continue
                    next_cwd, next_tainted = _apply_cd_target(
                        cd_target, effective_cwd=tw_cwd, cwd_tainted=tw_tainted
                    )
                    tw_tainted = next_tainted
                    if not next_tainted:
                        tw_cwd = os.path.abspath(next_cwd)
                        if init_cwd_exists and not Path(tw_cwd).is_dir():
                            tw_tainted = True
                        else:
                            norm_eff = Path(os.path.normcase(tw_cwd))
                            tw_outside = not norm_eff.is_relative_to(norm_init)
                            tw_strict_ancestor = (
                                tw_outside and norm_init.is_relative_to(norm_eff)
                            )
                    continue
                if _contains_unsafe_dollar(raw_seg):
                    tw_tainted = True
                cmd_part = _strip_safe_posix_env_prefixes(raw_seg)
                if cmd_part is None:
                    tw_tainted = True
                    continue
                try:
                    seg_toks = _tokenize_command(cmd_part)
                except ValueError:
                    tw_tainted = True
                    continue
                subcmd, _ = _extract_git_subcommand(seg_toks, strict_safe_globals=False)
                if subcmd == "push" and not _classify_whitelisted_git(
                    seg_toks,
                    cwd=tw_cwd,
                    init_cwd=init_cwd_str,
                    cwd_tainted=tw_tainted,
                    cwd_outside_workspace=tw_outside,
                    cwd_strict_ancestor=tw_strict_ancestor,
                )[0]:
                    return (
                        "force_ask",
                        "Requires explicit confirmation: git push outside explicit non-protected origin branch whitelist.",
                    )
        else:
            else_tainted = (
                _has_reparse_in_path_from_anchor(init_cwd_path)
                or _text_contains_untrackable_cd_or_wrapper(
                    push_scan_text, posix_shell=posix_shell
                )
            )
            init_cwd_str = str(init_cwd_path)
            for seg_tokens in _extract_teamwork_push_segments(
                push_scan_text, segments, posix_shell=posix_shell
            ):
                subcmd, push_args = _extract_git_subcommand(seg_tokens, strict_safe_globals=False)
                if subcmd == "push":
                    pos_count = sum(1 for a in push_args if not a.startswith("-"))
                    if pos_count < 2 or not _classify_whitelisted_git(
                        seg_tokens,
                        cwd=cwd,
                        init_cwd=init_cwd_str,
                        cwd_tainted=else_tainted,
                    )[0]:
                        return (
                            "force_ask",
                            "Requires explicit confirmation: git push outside explicit non-protected origin branch whitelist.",
                        )
        dynamic_reason = _detect_teamwork_dynamic_exec_or_obfuscation(
            push_scan_text, segments, posix_shell=posix_shell
        )
        if dynamic_reason is not None:
            return (
                "force_ask",
                f"Requires explicit confirmation: dynamic execution or obfuscated syntax detected in /teamwork ({dynamic_reason}).",
            )
        devin_reason = _detect_unsafe_raw_devin(segments, posix_shell=posix_shell)
        if devin_reason is not None:
            return ("deny", devin_reason)
        ps51_scan_text = stripped_for_scan if herestring_bodies else command
        ps51_reason = _detect_powershell_51_traps(
            ps51_scan_text, posix_shell=posix_shell
        )
        if ps51_reason is not None:
            return ("deny", ps51_reason)
        ps_redirect_reason, ps_redirect_ambiguous = _detect_powershell_utf16_redirect(
            push_scan_text,
            posix_shell=posix_shell,
            has_posix_heredoc=bool(heredoc_opener_lines),
        )
        if ps_redirect_reason is not None:
            return ("ask", ps_redirect_reason)
        if ps_redirect_ambiguous:
            return None
        return (
            "allow",
            "Allowed in active /teamwork subagent session (safety blacklists passed).",
        )

    devin_reason = _detect_unsafe_raw_devin(segments, posix_shell=posix_shell)
    if devin_reason is not None:
        return ("deny", devin_reason)

    ps51_scan_text = stripped_for_scan if herestring_bodies else command
    ps51_reason = _detect_powershell_51_traps(
        ps51_scan_text, posix_shell=posix_shell
    )
    if ps51_reason is not None:
        return ("deny", ps51_reason)

    if not secret_hits and not _has_env_dump(segments):
        allowed, includes_push = _classify_whitelisted_command(
            command, posix_shell=posix_shell, cwd=cwd
        )
        if allowed:
            if includes_push:
                return (
                    "allow",
                    "Allowed by local whitelist (safe feature-branch git push and read-only commands).",
                )
            return ("allow", "Allowed by local read-only and unit-test whitelist.")

    return None


def build_decision1_payload(
    tool_name: str, cwd: str, command_line: str
) -> tuple[dict[str, Any], str]:
    """送信前にコマンドをマスクし、validate_payload 済みの Decisions API ペイロードを返す。"""
    masked_command = redact_secrets(command_line)
    input_text = "\n".join(
        [
            f"tool_name: {tool_name or 'run_command'}",
            f"cwd: {cwd or '(unknown)'}",
            f"command_line: {masked_command}",
        ]
    )
    payload: dict[str, Any] = {
        "model": rd.DEFAULT_MODEL,
        "input": [{"type": "text", "text": input_text}],
        "questions": DECISION1_QUESTIONS,
    }
    errors = rd.validate_payload(payload)
    if errors:
        raise ValueError("Invalid Decisions API payload: " + "; ".join(errors))
    return payload, masked_command


def decide_from_answers(answers: dict[str, Any]) -> tuple[str, str]:
    """Decisions API 応答の answers マップから確定方針に従って判定を返す。"""
    risk_ans = answers.get("risk_level")
    confirm_ans = answers.get("needs_confirm")
    if not isinstance(risk_ans, dict) or not isinstance(confirm_ans, dict):
        return ("ask", FALLBACK_REASON)

    risk_choice = risk_ans.get("choice")
    risk_conf = risk_ans.get("confidence")
    needs_confirm = confirm_ans.get("noul")
    if (
        not isinstance(risk_choice, str)
        or not isinstance(risk_conf, (int, float))
        or not isinstance(needs_confirm, (int, float))
    ):
        return ("ask", FALLBACK_REASON)

    risk_conf_f = float(risk_conf)
    needs_confirm_f = float(needs_confirm)

    if risk_choice == "secret_exposure" and risk_conf_f >= 0.80:
        return (
            "force_ask",
            f"Decisions API flagged potential secret exposure (confidence={risk_conf_f:.2f}).",
        )

    if (risk_choice == "destructive_irreversible" and risk_conf_f >= 0.75) or (
        needs_confirm_f >= 0.70
    ):
        return (
            "force_ask",
            "Decisions API flagged irreversible or confirmation-required operation "
            f"(risk={risk_choice}, confidence={risk_conf_f:.2f}, needs_confirm={needs_confirm_f:.2f}).",
        )

    if (
        risk_choice in {"safe_readonly", "local_reversible"}
        and risk_conf_f >= 0.80
        and needs_confirm_f < 0.40
    ):
        return (
            "allow",
            f"Decisions API classified command as {risk_choice} "
            f"(confidence={risk_conf_f:.2f}, needs_confirm={needs_confirm_f:.2f}).",
        )

    return (
        "ask",
        "Decisions API uncertain or borderline; fallback to standard confirmation "
        f"(risk={risk_choice}, confidence={risk_conf_f:.2f}, needs_confirm={needs_confirm_f:.2f}).",
    )


def evaluate_stage2(
    payload: dict[str, Any],
    *,
    api_key: str,
    endpoint: str = rd.DEFAULT_ENDPOINT,
    timeout: float = DECISION1_TIMEOUT_SECONDS,
    opener: Callable[..., Any] | None = None,
) -> tuple[str, str]:
    """第 2 段の Decisions API 呼び出しと安全フォールバックを行う。"""
    if not api_key:
        print(
            "pretool_guard: GEMINI_API_KEY is not set; falling back to ask.",
            file=sys.stderr,
        )
        return ("ask", FALLBACK_REASON)

    try:
        raw_response = rd.call_decisions_api(
            payload,
            api_key=api_key,
            endpoint=endpoint,
            timeout=timeout,
            opener=opener,
        )
        enriched = rd.enrich_response(raw_response)
        return decide_from_answers(enriched.get("answers") or {})
    except rd.SafetyBlockError as exc:
        msg = redact_secrets(f"{exc.source}/{exc.code}: {exc.message}", (api_key,))
        print(f"pretool_guard: SafetyBlockError ({msg})", file=sys.stderr)
        return ("ask", FALLBACK_REASON)
    except rd.ApiRequestError as exc:
        msg = redact_secrets(exc.message, (api_key,))
        print(f"pretool_guard: ApiRequestError ({msg})", file=sys.stderr)
        return ("ask", FALLBACK_REASON)
    except (TimeoutError, OSError, ValueError, json.JSONDecodeError) as exc:
        msg = redact_secrets(f"{type(exc).__name__}: {exc}", (api_key,))
        print(f"pretool_guard: fallback due to error ({msg})", file=sys.stderr)
        return ("ask", FALLBACK_REASON)


def _extract_hook_metadata(
    stdin_payload_text: str,
) -> tuple[str, str, str, str, str, str]:
    """PreToolUse 標準入力 JSON から (tool_name, cwd, command_line, conversation_id, transcript_path, artifact_dir) を抽出する。"""
    data = json.loads(stdin_payload_text)
    if not isinstance(data, dict):
        raise ValueError("PreToolUse stdin payload must be a JSON object.")

    tool_call = data.get("toolCall")
    if not isinstance(tool_call, dict):
        tool_call = {}
    tool_name = str(tool_call.get("name") or "")
    args = tool_call.get("args")
    if not isinstance(args, dict):
        args = {}
    command_line = str(
        args.get("CommandLine")
        or args.get("commandLine")
        or args.get("command")
        or ""
    )
    cwd = str(data.get("cwd") or "")
    if not cwd and isinstance(data.get("workspacePaths"), list) and data["workspacePaths"]:
        cwd = str(data["workspacePaths"][0] or "")
    conversation_id = str(data.get("conversationId") or "")
    transcript_path = str(data.get("transcriptPath") or "")
    artifact_dir = str(data.get("artifactDirectoryPath") or "")
    return tool_name, cwd, command_line, conversation_id, transcript_path, artifact_dir


def _extract_hook_context(stdin_payload_text: str) -> tuple[str, str, str]:
    """PreToolUse 標準入力 JSON から (tool_name, cwd, command_line) を抽出する。"""
    tool_name, cwd, command_line, _, _, _ = _extract_hook_metadata(stdin_payload_text)
    return tool_name, cwd, command_line


def build_arg_parser() -> Any:
    import argparse  # noqa: PLC0415

    parser = argparse.ArgumentParser(
        description="PreToolUse ハイブリッド安全ガードレール（ローカル判定 + Gemini Decisions API）",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--version",
        action="store_true",
        help="バージョン情報を出力して終了する（副作用なし）",
    )
    parser.add_argument(
        "--cli-schema",
        action="store_true",
        help="静的監査互換の CLI スキーマ JSON を出力して終了する（副作用なし）",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="API 送信を行わずに第 1 段判定結果または検証済み Decisions API ペイロードを出力する",
    )
    parser.add_argument(
        "--command",
        default=None,
        help="標準入力 JSON の代わりに直接評価するコマンド文字列",
    )
    parser.add_argument(
        "--cwd",
        default="",
        help="--command 指定時に使用する作業ディレクトリ文字列",
    )
    parser.add_argument(
        "--teamwork",
        action="store_true",
        help="--command 指定時に /teamwork 配下サブエージェントとして評価する",
    )
    parser.add_argument(
        "--endpoint",
        default=rd.DEFAULT_ENDPOINT,
        help="Decisions API エンドポイント URL",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DECISION1_TIMEOUT_SECONDS,
        help="Decisions API タイムアウト秒数（既定: 8.0）",
    )
    return parser


class _FastDefaultArgs:
    """引数なし通常フック実行時に argparse を import せず使用する既定引数オブジェクト。"""

    version = False
    cli_schema = False
    dry_run = False
    command: str | None = None
    cwd = ""
    teamwork = False
    endpoint = _LazyRunDecisions.DEFAULT_ENDPOINT
    timeout = DECISION1_TIMEOUT_SECONDS


def _configure_utf8_stdio() -> None:
    dh.configure_utf8_stdio()


def _is_posix_host_os() -> bool:
    """実行ホスト OS が POSIX 系かを返す（単体テストでの差し替え用ヘルパー）。"""
    return os.name != "nt"


def main(
    argv: list[str] | None = None,
    *,
    opener: Callable[..., Any] | None = None,
    env: dict[str, str] | None = None,
    stdin_text: str | None = None,
) -> int:
    _configure_utf8_stdio()
    effective_argv = sys.argv[1:] if argv is None else argv
    if not effective_argv:
        args: Any = _FastDefaultArgs()
    else:
        parser = build_arg_parser()
        args = parser.parse_args(effective_argv)

    if getattr(args, "version", False):
        print(f"{CLI_NAME} {CLI_VERSION}")
        return 0
    if getattr(args, "cli_schema", False):
        print(json.dumps(CLI_SCHEMA, ensure_ascii=False, allow_nan=False))
        return 0

    if args.command is not None:
        tool_name = "run_command"
        cwd = args.cwd
        command_line = args.command
        is_teamwork = bool(args.teamwork)
    else:
        raw_stdin = stdin_text if stdin_text is not None else sys.stdin.read()
        try:
            (
                tool_name,
                cwd,
                command_line,
                conversation_id,
                transcript_path,
                artifact_dir,
            ) = _extract_hook_metadata(raw_stdin)
        except (ValueError, json.JSONDecodeError) as exc:
            print(
                f"pretool_guard: invalid PreToolUse stdin JSON ({redact_secrets(str(exc))})",
                file=sys.stderr,
            )
            print(json.dumps({"decision": "ask", "reason": FALLBACK_REASON}, ensure_ascii=False))
            return 0

        if tool_name and tool_name != "run_command" and not command_line:
            print(
                json.dumps(
                    {
                        "decision": "ask",
                        "reason": f"Non-shell tool '{tool_name}' deferred to standard confirmation.",
                    },
                    ensure_ascii=False,
                )
            )
            return 0

        is_teamwork = _is_teamwork_conversation(
            conversation_id,
            transcript_path=transcript_path,
            artifact_dir=artifact_dir,
        )

    is_posix_shell = _is_posix_host_os() and (not cwd or cwd.startswith("/"))
    stage1 = evaluate_stage1(
        command_line, is_teamwork=is_teamwork, cwd=cwd, posix_shell=is_posix_shell
    )
    if stage1 is not None:
        decision, reason = stage1
        out: dict[str, Any] = {"decision": decision, "reason": reason}
        if args.dry_run:
            out["stage"] = "local"
        print(json.dumps(out, ensure_ascii=False))
        return 0

    try:
        payload, masked_command = build_decision1_payload(tool_name, cwd, command_line)
    except ValueError as exc:
        print(
            f"pretool_guard: payload validation failed ({redact_secrets(str(exc))})",
            file=sys.stderr,
        )
        print(json.dumps({"decision": "ask", "reason": FALLBACK_REASON}, ensure_ascii=False))
        return 0

    if args.dry_run:
        dry_out = {
            "stage": "decision1",
            "dry_run": True,
            "tool_name": tool_name or "run_command",
            "cwd": cwd,
            "masked_command": masked_command,
            "payload": payload,
        }
        print(json.dumps(dry_out, ensure_ascii=False, indent=2))
        return 0

    environ = os.environ if env is None else env
    api_key = environ.get("GEMINI_API_KEY", "").strip()
    decision, reason = evaluate_stage2(
        payload,
        api_key=api_key,
        endpoint=args.endpoint,
        timeout=args.timeout,
        opener=opener,
    )
    # 通常モードでは Stage 2 の force_ask / deny をバイパス・格下げしないよう、
    # allow / ask の場合のみ PowerShell 5.1 UTF-16 LE リダイレクト警告へ差し替える
    if decision in ("allow", "ask"):
        stripped_cmd, herestrings, heredoc_openers = _strip_verbatim_herestrings_with_meta(
            command_line
        )
        ps_redirect_reason, _ = _detect_powershell_utf16_redirect(
            stripped_cmd if herestrings else command_line,
            posix_shell=is_posix_shell,
            has_posix_heredoc=bool(heredoc_openers),
        )
        if ps_redirect_reason is not None:
            decision, reason = "ask", ps_redirect_reason
    print(json.dumps({"decision": decision, "reason": reason}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
