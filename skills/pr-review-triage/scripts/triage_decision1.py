#!/usr/bin/env python3
"""pr-review-triage Stage 1 一次トリアージ CLI。

PR の未 Resolve スレッドとレビュー総評コメントを入力 JSON 配列として受け取り、
送信前の機密検出・文字数ガード・ペイロード検証を行った上で、
Gemini Decision 1（run_decisions.py 経由）で並列プリラベルする。
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import ntpath
import os
from pathlib import Path
import posixpath
import re
import stat
import subprocess
import sys
from typing import Any, Callable

_DECISIONS_SCRIPTS_DIR = Path(__file__).resolve().parents[2] / "gemini-decisions-api" / "scripts"
if str(_DECISIONS_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_DECISIONS_SCRIPTS_DIR))

import decision_common  # noqa: E402
import decision_hygiene  # noqa: E402
import run_decisions  # noqa: E402

DEFAULT_MODEL = run_decisions.DEFAULT_MODEL
DEFAULT_ENDPOINT = run_decisions.DEFAULT_ENDPOINT
DEFAULT_TIMEOUT = 30.0
DEFAULT_MAX_WORKERS = 4
DEFAULT_MAX_CHARS = 50_000
DEFAULT_MIN_CONFIDENCE = 0.80
DEFAULT_HUMAN_CONFIRM_THRESHOLD = 0.50

VALID_SOURCES = frozenset({"review_thread", "review_body"})

TRIAGE_BUCKET_CRITERIA: dict[str, str] = {
    "unfixed_reproduces": (
        "The issue pointed out by the review comment still reproduces in the current code and remains unfixed."
    ),
    "partial_followup": (
        "The main point has largely been addressed, but residual risk, edge cases, or follow-up work remain."
    ),
    "already_resolved": (
        "The review comment has already been completely resolved in the current code and recent commits."
    ),
    "needs_spec_decision": (
        "Addressing or dismissing the review comment requires a specification policy choice or explicit user decision."
    ),
    "other": (
        "Insufficient context to classify accurately, or none of the other categories apply."
    ),
}

NEEDS_HUMAN_CONFIRMATION_INSTRUCTIONS = (
    "Does addressing or resolving this review comment require user confirmation "
    "on specification policy or auto-resolve permission?"
)

NEEDS_HUMAN_CONFIRMATION_CRITERIA: dict[str, str] = {
    "true_description": (
        "Addressing or resolving this comment requires user confirmation on specification policy, "
        "design trade-offs, or auto-resolve permission."
    ),
    "false_description": (
        "The fix or resolution status can be verified directly from code and commits without policy confirmation."
    ),
}

SEVERITY_CRITERIA: list[str] = [
    "0: nit or style",
    "1: minor clarity or maintainability",
    "2: functional bug or edge case",
    "3: security, data loss, or concurrency defect",
]

DISPATCH_MODE_CRITERIA: dict[str, str] = {
    "single_session": (
        "Can be resolved or closed in a single focused session with small, localized edits or thread-only cleanup."
    ),
    "boost_deep": (
        "Requires deep single-thread reasoning, root-cause debugging, or delicate invariant verification across tightly coupled modules."
    ),
    "swarm_parallel": (
        "Splits cleanly into multiple independent files or modules that benefit from parallel workers with exclusive file boundaries."
    ),
    "plan_first": (
        "Requires specification alignment, design decisions, or explicit user confirmation before writing code."
    ),
    "other": (
        "Insufficient context to recommend an execution mode, or none of the above apply."
    ),
}

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    *decision_hygiene.SECRET_DETECT_PATTERNS,
    ("Bearer トークン", decision_hygiene.BEARER_TOKEN_RE),
)

MAX_SNIPPET_FILE_BYTES = 2 * 1024 * 1024
SNIPPET_CONTEXT_LINES = 15
PRIVATE_KEY_EXACT_NAMES = decision_hygiene.PRIVATE_KEY_EXACT_NAMES
PRIVATE_KEY_EXTENSIONS = decision_hygiene.PRIVATE_KEY_EXTENSIONS
SENSITIVE_PATH_DIRS = decision_hygiene.SENSITIVE_PATH_DIRS
WINDOWS_RESERVED_DEVICE_NAMES: frozenset[str] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "CONIN$",
        "CONOUT$",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)
DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:(?=/|$)")
COMMIT_OID_40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
GUARDRAILS_BLOCK_RE = re.compile(
    r"<!--\s*pr-review-triage:guardrails:v1\s*-->.*?<!--\s*/pr-review-triage:guardrails:v1\s*-->",
    re.DOTALL,
)


class TriageError(RuntimeError):
    """トリアージ処理中の検証・実行エラー。"""

    def __init__(self, code: str, message: str, exit_code: int = 2) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.exit_code = exit_code


def mask_secret(text: str, secret: str | None = None) -> str:
    """エラー出力等から API キーおよび秘密トークン実値をマスクする。"""
    return decision_hygiene.mask_secrets(
        text,
        secrets=(secret,) if secret else (),
        extra_patterns=(decision_hygiene.BEARER_TOKEN_RE,),
    )


def scan_text_for_secrets(text: str) -> list[str]:
    """テキスト内に含まれる秘密情報パターンのラベル一覧を返す（実値は返さない）。"""
    return decision_hygiene.scan_text_for_secrets(text, patterns=SECRET_PATTERNS)


def _format_recent_commits(recent_commits: Any) -> str:
    """任意の recent_commits フィールドをテキストへ正規化する。"""
    if recent_commits is None:
        return ""
    if isinstance(recent_commits, str):
        return recent_commits.strip()
    if isinstance(recent_commits, list):
        lines: list[str] = []
        for idx, entry in enumerate(recent_commits):
            if isinstance(entry, str):
                cleaned = entry.strip()
                if cleaned:
                    lines.append(f"- {cleaned}")
            elif isinstance(entry, dict):
                lines.append(f"- {json.dumps(entry, ensure_ascii=False)}")
            else:
                raise TriageError(
                    "invalid_input_schema",
                    f"recent_commits[{idx}] は文字列またはオブジェクトである必要があります。",
                )
        return "\n".join(lines)
    raise TriageError(
        "invalid_input_schema",
        "recent_commits は文字列または配列である必要があります。",
    )


def normalize_review_items(raw_items: Any) -> list[dict[str, Any]]:
    """入力 JSON 配列を検証し、正規化済みレビュー項目リストを返す。"""
    if not isinstance(raw_items, list):
        raise TriageError(
            "invalid_input_schema",
            "入力 JSON のトップレベルはレビュー指摘の配列である必要があります。",
        )

    normalized: list[dict[str, Any]] = []
    for idx, raw in enumerate(raw_items):
        prefix = f"items[{idx}]"
        if not isinstance(raw, dict):
            raise TriageError("invalid_input_schema", f"{prefix} は JSON オブジェクトである必要があります。")

        raw_id = raw.get("id")
        if isinstance(raw_id, bool) or raw_id is None or not str(raw_id).strip():
            raise TriageError("invalid_input_schema", f"{prefix}.id は空でない文字列または整数が必要です。")
        item_id = str(raw_id).strip()

        source = raw.get("source")
        if not isinstance(source, str) or source not in VALID_SOURCES:
            raise TriageError(
                "invalid_input_schema",
                f"{prefix}.source は 'review_thread' または 'review_body' を指定してください。",
            )

        path = raw.get("path")
        if path is not None and not isinstance(path, str):
            raise TriageError("invalid_input_schema", f"{prefix}.path は文字列または null である必要があります。")

        line = raw.get("line")
        if line is not None and (isinstance(line, bool) or not isinstance(line, int) or line < 0):
            raise TriageError(
                "invalid_input_schema",
                f"{prefix}.line は 0 以上の整数または null である必要があります。",
            )

        comment_body = raw.get("comment_body")
        if not isinstance(comment_body, str) or not comment_body.strip():
            raise TriageError(
                "invalid_input_schema",
                f"{prefix}.comment_body は空でない文字列である必要があります。",
            )

        code_snippet = raw.get("code_snippet")
        if code_snippet is not None and not isinstance(code_snippet, str):
            raise TriageError(
                "invalid_input_schema",
                f"{prefix}.code_snippet は文字列または null である必要があります。",
            )

        recent_commits_text = _format_recent_commits(raw.get("recent_commits"))

        normalized.append(
            {
                "id": item_id,
                "source": source,
                "path": path.strip() if isinstance(path, str) and path.strip() else None,
                "line": line,
                "comment_body": comment_body,
                "code_snippet": code_snippet if code_snippet else None,
                "recent_commits_text": recent_commits_text,
            }
        )
    return normalized


def _is_reparse_or_symlink(path: Path) -> bool:
    """パスがシンボリックリンクまたは Windows リパースポイントか判定する。"""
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


def _has_reparse_in_relative_walk(anchor: Path, rel_path: Path) -> bool:
    """anchor から rel_path を辿る各既存セグメントにリンク/リパースポイントがないか検査する。"""
    cur = anchor
    if os.path.lexists(cur) and _is_reparse_or_symlink(cur):
        return True
    for part in rel_path.parts:
        if not part or part == ".":
            continue
        if part == "..":
            cur = cur.parent
            if os.path.lexists(cur) and _is_reparse_or_symlink(cur):
                return True
            continue
        cur = cur / part
        if os.path.lexists(cur) and _is_reparse_or_symlink(cur):
            return True
    return False


def _has_reparse_from_root(target: Path) -> bool:
    """ルートから対象までの全既存セグメント（絶対パス内 '..' 畳み込み前と abspath 後の双方）を検査する。"""
    raw_parts = target.parts
    if target.is_absolute() and raw_parts:
        if _has_reparse_in_relative_walk(Path(raw_parts[0]), Path(*raw_parts[1:]) if len(raw_parts) > 1 else Path(".")):
            return True
    abs_path = Path(os.path.abspath(target))
    parts = abs_path.parts
    if not parts:
        return False
    cur = Path(parts[0])
    if os.path.lexists(cur) and _is_reparse_or_symlink(cur):
        return True
    for seg in parts[1:]:
        cur = cur / seg
        if os.path.lexists(cur) and _is_reparse_or_symlink(cur):
            return True
    return False


def _check_windows_path_hazards(
    raw_path: str,
    *,
    allow_drive_prefix: bool,
    allow_dot_nav: bool,
) -> str | None:
    """Windows ADS (:<stream>)、予約デバイス名、末尾空白・末尾ドットを OS 非依存で検査する。"""
    norm = raw_path.replace("\\", "/")
    if allow_drive_prefix and DRIVE_PREFIX_RE.match(norm):
        rest = norm[2:]
    else:
        rest = norm
    if ":" in rest:
        return "colon_or_ads"
    for seg in rest.split("/"):
        if not seg:
            continue
        if allow_dot_nav and seg in {".", ".."}:
            continue
        if seg.endswith((" ", ".")):
            return "trailing_space_or_dot"
        stem = seg.split(".", 1)[0].strip().upper()
        if stem in WINDOWS_RESERVED_DEVICE_NAMES:
            return "reserved_device_name"
    return None


def _classify_secret_path(path_str: str) -> str | None:
    kind = decision_hygiene.classify_secret_path(path_str)
    if kind == "env":
        return "secret_env_file"
    if kind == "secret":
        return "blocked_secret_path"
    return None


def _raise_if_secret_path(path_str: str, label: str, *, display: str | None = None) -> None:
    shown = display if display is not None else path_str
    secret_kind = _classify_secret_path(path_str)
    if secret_kind == "secret_env_file":
        raise TriageError(
            "secret_env_file",
            f"機密環境ファイル (.env) は {label} に指定できません: {shown}",
            exit_code=2,
        )
    if secret_kind == "blocked_secret_path":
        raise TriageError(
            "blocked_secret_path",
            f"秘密鍵または資格情報ファイルを {label} に指定できません: {shown}",
            exit_code=2,
        )


def _resolve_cwd(cwd_arg: str | None) -> Path | None:
    if cwd_arg is None:
        return None
    if not cwd_arg.strip():
        raise TriageError("invalid_argument", "--cwd が空です。", exit_code=2)
    if any(ord(ch) < 32 for ch in cwd_arg):
        raise TriageError("invalid_cwd", "--cwd に制御文字が含まれています。", exit_code=2)
    trimmed_left = cwd_arg.lstrip()
    _raise_if_secret_path(trimmed_left, "--cwd", display=cwd_arg)
    hazard = _check_windows_path_hazards(trimmed_left, allow_drive_prefix=True, allow_dot_nav=True)
    if hazard is not None:
        raise TriageError("invalid_cwd", f"--cwd に使用できないパス形式が含まれています: {cwd_arg}", exit_code=2)

    raw_path = Path(trimmed_left)
    if not raw_path.is_absolute():
        if _has_reparse_from_root(Path.cwd()) or _has_reparse_in_relative_walk(Path.cwd(), raw_path):
            raise TriageError("symlink_rejected", f"--cwd にシンボリックリンク/リパースポイントは指定できません: {cwd_arg}", exit_code=2)
    p = Path(os.path.abspath(raw_path))
    if _has_reparse_from_root(raw_path) or _has_reparse_from_root(p):
        raise TriageError("symlink_rejected", f"--cwd にシンボリックリンク/リパースポイントは指定できません: {cwd_arg}", exit_code=2)
    _raise_if_secret_path(str(p), "--cwd", display=cwd_arg)
    if not p.exists() or not p.is_dir():
        raise TriageError("invalid_cwd", f"--cwd が有効なディレクトリではありません: {cwd_arg}", exit_code=2)
    return p


def _resolve_cli_path(path_str: str, label: str, *, cwd: Path | None = None) -> Path:
    if not path_str or not path_str.strip():
        raise TriageError("invalid_path", f"{label} が空です。", exit_code=2)
    trimmed_left = path_str.lstrip()
    if trimmed_left.strip() == "-":
        raise TriageError("invalid_path", f"{label} に '-' は指定できません。", exit_code=2)
    if any(ord(ch) < 32 for ch in path_str):
        raise TriageError("invalid_path", f"{label} に制御文字が含まれています。", exit_code=2)

    _raise_if_secret_path(trimmed_left, label, display=path_str)

    hazard = _check_windows_path_hazards(trimmed_left, allow_drive_prefix=True, allow_dot_nav=True)
    if hazard is not None:
        raise TriageError(
            "invalid_path",
            f"{label} に使用できないパス形式（ADS・予約デバイス名・末尾ドット/空白等）が含まれています: {path_str}",
            exit_code=2,
        )

    base_cwd = cwd if cwd is not None else Path.cwd()
    path = Path(trimmed_left)
    if not path.is_absolute():
        if _has_reparse_from_root(base_cwd) or _has_reparse_in_relative_walk(base_cwd, path):
            raise TriageError(
                "symlink_rejected",
                f"シンボリックリンクまたはリパースポイントは {label} に指定できません: {path_str}",
                exit_code=2,
            )
        target = base_cwd / path
    else:
        target = path
    if _has_reparse_from_root(target):
        raise TriageError(
            "symlink_rejected",
            f"シンボリックリンクまたはリパースポイントは {label} に指定できません: {path_str}",
            exit_code=2,
        )
    norm_target = Path(os.path.abspath(target))
    if _has_reparse_from_root(norm_target):
        raise TriageError(
            "symlink_rejected",
            f"シンボリックリンクまたはリパースポイントは {label} に指定できません: {path_str}",
            exit_code=2,
        )
    _raise_if_secret_path(str(norm_target), label, display=path_str)
    return norm_target


def _read_json_file_checked(path: Path, label: str) -> Any:
    if not path.exists() or not path.is_file():
        raise TriageError("input_read_error", f"{label} が見つからないか通常ファイルではありません: {path}", exit_code=2)
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise TriageError("input_read_error", f"{label} を読み込めません: {exc}", exit_code=2) from exc

    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise TriageError("bom_rejected", f"{label} に UTF-8 BOM が含まれています（BOM なし UTF-8 のみ許可）: {path}", exit_code=2)
    if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
        raise TriageError("bom_rejected", f"{label} に UTF-16 BOM が含まれています（BOM なし UTF-8 のみ許可）: {path}", exit_code=2)

    try:
        raw_text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise TriageError("invalid_input_encoding", f"入力ファイルは UTF-8 としてデコードできません: {exc}", exit_code=2) from exc

    try:
        return json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise TriageError("invalid_json", f"入力 JSON の構文が不正です: {exc}", exit_code=2) from exc


def _write_utf8_file(target: Path, content: str) -> None:
    norm_target = Path(os.path.abspath(target))
    _raise_if_secret_path(str(norm_target), "--output", display=str(target))
    if _has_reparse_from_root(target) or _has_reparse_from_root(norm_target):
        raise TriageError(
            "symlink_rejected",
            f"シンボリックリンクまたはリパースポイントは --output に指定できません: {target}",
            exit_code=2,
        )
    normalized = content.replace("\r\n", "\n").replace("\r", "\n")
    if normalized and not normalized.endswith("\n"):
        normalized += "\n"
    try:
        norm_target.parent.mkdir(parents=True, exist_ok=True)
        norm_target.write_text(normalized, encoding="utf-8", newline="\n")
    except OSError as exc:
        raise TriageError("output_write_error", f"出力ファイルへ書き込めません ({norm_target}): {exc}", exit_code=2) from exc


def _validate_safe_repo_rel_parts(raw_path: str) -> list[str] | None:
    if not raw_path or not raw_path.strip() or any(ord(ch) < 32 for ch in raw_path):
        return None
    if ":" in raw_path:
        return None
    trimmed_left = raw_path.lstrip()
    norm = trimmed_left.replace("\\", "/")
    if norm.startswith("/") or Path(trimmed_left).is_absolute() or ntpath.isabs(trimmed_left) or posixpath.isabs(norm):
        return None
    raw_segments = norm.split("/")
    if ".." in raw_segments:
        return None
    if _check_windows_path_hazards(norm, allow_drive_prefix=False, allow_dot_nav=True) is not None:
        return None
    rel_parts = [seg for seg in raw_segments if seg and seg != "."]
    if not rel_parts:
        return None
    if _classify_secret_path("/".join(rel_parts)) is not None:
        return None
    return rel_parts


def _has_reparse_along_rel_path(cwd: Path, rel_parts: list[str]) -> bool:
    cur = cwd
    for part in rel_parts:
        cur = cur / part
        if os.path.lexists(cur) and _is_reparse_or_symlink(cur):
            return True
    return False


def _extract_valid_head_oid(status_data: dict[str, Any]) -> str | None:
    pr_obj = status_data.get("pr")
    if not isinstance(pr_obj, dict):
        return None
    raw = pr_obj.get("headRefOid")
    if isinstance(raw, str) and COMMIT_OID_40_RE.fullmatch(raw.strip()):
        return raw.strip().lower()
    return None


def _resolve_git_repo_top(cwd: Path) -> Path | None:
    if _has_reparse_from_root(cwd):
        return None
    try:
        proc = subprocess.run(
            ["git", "-C", str(cwd), "rev-parse", "--show-toplevel"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="strict",
            shell=False,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError, UnicodeDecodeError):
        return None
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    top = Path(proc.stdout.strip())
    if not top.exists() or not top.is_dir() or _has_reparse_from_root(top):
        return None
    dot_git = top / ".git"
    if os.path.lexists(dot_git) and _is_reparse_or_symlink(dot_git):
        return None
    return top


def _read_safe_code_snippet(
    cwd: Path,
    rel_parts: list[str],
    target_line: int | None,
    *,
    head_oid: str | None = None,
    repo_top: Path | None = None,
) -> str | None:
    if head_oid is None or not COMMIT_OID_40_RE.fullmatch(head_oid):
        return None
    if _has_reparse_along_rel_path(cwd, rel_parts):
        return None
    top = repo_top if repo_top is not None else _resolve_git_repo_top(cwd)
    if top is None:
        return None
    if top != cwd and _has_reparse_along_rel_path(top, rel_parts):
        return None
    rel_posix = "/".join(rel_parts)

    try:
        tree_proc = subprocess.run(
            [
                "git",
                "--literal-pathspecs",
                "-C",
                str(top),
                "-c",
                "core.quotePath=false",
                "ls-tree",
                "-z",
                "-l",
                head_oid,
                "--",
                rel_posix,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="strict",
            shell=False,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError, UnicodeDecodeError):
        return None
    if tree_proc.returncode != 0 or not tree_proc.stdout:
        return None

    blob_size: int | None = None
    for entry in tree_proc.stdout.split("\0"):
        if "\t" not in entry:
            continue
        meta, entry_path = entry.split("\t", 1)
        if entry_path != rel_posix:
            continue
        meta_parts = meta.split()
        if len(meta_parts) < 4:
            return None
        mode, obj_type, _oid, size_str = meta_parts[0], meta_parts[1], meta_parts[2], meta_parts[3]
        if mode not in {"100644", "100755"} or obj_type != "blob":
            return None
        try:
            blob_size = int(size_str)
        except ValueError:
            return None
        break
    if blob_size is None or blob_size > MAX_SNIPPET_FILE_BYTES:
        return None

    try:
        show_proc = subprocess.run(
            ["git", "-C", str(top), "show", f"{head_oid}:{rel_posix}"],
            capture_output=True,
            text=False,
            shell=False,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if show_proc.returncode != 0:
        return None
    raw_bytes = show_proc.stdout
    if len(raw_bytes) > MAX_SNIPPET_FILE_BYTES or b"\x00" in raw_bytes:
        return None
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None

    lines = text.splitlines()
    if not lines:
        return None
    if target_line is not None and target_line >= 1:
        center = min(target_line, len(lines))
        start = max(1, center - SNIPPET_CONTEXT_LINES)
        end = min(len(lines), center + SNIPPET_CONTEXT_LINES)
    else:
        start = 1
        end = min(len(lines), 1 + 2 * SNIPPET_CONTEXT_LINES)
    return "\n".join(f"{ln}: {lines[ln - 1]}" for ln in range(start, end + 1))


def _get_recent_commits(
    cwd: Path,
    rel_parts: list[str],
    *,
    head_oid: str | None = None,
    repo_top: Path | None = None,
) -> list[str]:
    if head_oid is None or not COMMIT_OID_40_RE.fullmatch(head_oid):
        return []
    if _has_reparse_along_rel_path(cwd, rel_parts):
        return []
    top = repo_top if repo_top is not None else _resolve_git_repo_top(cwd)
    if top is None:
        return []
    if top != cwd and _has_reparse_along_rel_path(top, rel_parts):
        return []
    rel_posix = "/".join(rel_parts)
    try:
        proc = subprocess.run(
            [
                "git",
                "--literal-pathspecs",
                "-C",
                str(top),
                "-c",
                "core.quotePath=false",
                "log",
                "-n",
                "5",
                "--oneline",
                head_oid,
                "--",
                rel_posix,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            shell=False,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if proc.returncode != 0:
        return []
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def _extract_actor_login(entry: dict[str, Any]) -> str:
    actor = entry.get("author")
    if isinstance(actor, dict):
        login = actor.get("login") or actor.get("name")
        if isinstance(login, str) and login.strip():
            return login.strip()
    elif isinstance(actor, str) and actor.strip():
        return actor.strip()
    return ""


def extract_review_body_items_from_pr_data(
    pr_data: dict[str, Any],
    *,
    exclude_ids: set[str] | None = None,
) -> list[dict[str, Any]]:
    """pr.json の reviews からレビュー総評本文（guardrails:v1 のみ除外）を抽出し、重複 ID をスキップする。"""
    if not isinstance(pr_data, dict):
        raise TriageError(
            "invalid_input_schema",
            "--pr-json のトップレベルは JSON オブジェクトである必要があります。",
        )
    raw_reviews = pr_data.get("reviews")
    if raw_reviews is None:
        review_list: list[Any] = []
    elif isinstance(raw_reviews, dict) and isinstance(raw_reviews.get("nodes"), list):
        review_list = raw_reviews["nodes"]
    elif isinstance(raw_reviews, list):
        review_list = raw_reviews
    else:
        raise TriageError(
            "invalid_input_schema",
            "--pr-json 内の reviews は配列または nodes を持つオブジェクトである必要があります。",
        )

    seen_ids: set[str] = set(exclude_ids) if exclude_ids else set()
    items: list[dict[str, Any]] = []
    for r_idx, rev in enumerate(review_list):
        if not isinstance(rev, dict):
            continue
        raw_body = rev.get("body")
        if not isinstance(raw_body, str):
            continue
        stripped_body = GUARDRAILS_BLOCK_RE.sub("", raw_body).strip()
        if not stripped_body:
            continue

        raw_rev_id = rev.get("id")
        if not isinstance(raw_rev_id, bool) and raw_rev_id is not None and str(raw_rev_id).strip():
            rev_id = str(raw_rev_id).strip()
        else:
            rev_id = f"PRR_{r_idx + 1}"

        if rev_id in seen_ids:
            continue
        seen_ids.add(rev_id)

        author = _extract_actor_login(rev)
        state = rev.get("state")
        state_str = state.strip() if isinstance(state, str) and state.strip() else ""
        header_parts = [p for p in (f"@{author}" if author else "", f"[{state_str}]" if state_str else "") if p]
        if header_parts:
            full_body = f"{' '.join(header_parts)}\n{stripped_body}"
        else:
            full_body = stripped_body

        items.append(
            {
                "id": rev_id,
                "source": "review_body",
                "path": None,
                "line": None,
                "comment_body": full_body,
                "code_snippet": None,
                "recent_commits": [],
            }
        )
    return items


def _fit_snippet_to_budget(
    code_snippet: str,
    *,
    target_line: int | None,
    allowed_chars: int,
) -> str | None:
    """秘密情報検査済みのコード抜粋を、レビュー対象行を最優先で残しつつ文字数枠へ収める。"""
    if not code_snippet or allowed_chars < 64:
        return None
    if len(code_snippet) <= allowed_chars:
        return code_snippet

    snippet_lines = code_snippet.splitlines()
    if not snippet_lines:
        return None

    center_idx = 0
    if target_line is not None:
        target_prefix = f"{target_line}: "
        for idx, entry in enumerate(snippet_lines):
            if entry.startswith(target_prefix):
                center_idx = idx
                break

    trunc_marker = "... [truncated to fit --max-chars]"
    target_entry = snippet_lines[center_idx]
    if len(target_entry) > allowed_chars:
        avail = allowed_chars - len("\n" + trunc_marker)
        if avail < 32:
            return None
        return target_entry[:avail] + "\n" + trunc_marker

    reserve_for_markers = 2 * (len(trunc_marker) + 1)
    budget = allowed_chars - reserve_for_markers
    if len(target_entry) > budget:
        # 対象行単体で枠の大半を使う場合は対象行のみを無加工で返す
        parts = [target_entry]
        if center_idx > 0 and len(target_entry) + len(trunc_marker) + 1 <= allowed_chars:
            parts.insert(0, trunc_marker)
        if center_idx < len(snippet_lines) - 1 and sum(len(p) for p in parts) + len(parts) - 1 + len(trunc_marker) + 1 <= allowed_chars:
            parts.append(trunc_marker)
        return "\n".join(parts)

    start_idx = center_idx
    end_idx = center_idx
    used = len(target_entry)
    can_go_up = True
    can_go_down = True

    while can_go_up or can_go_down:
        progressed = False
        if can_go_up:
            if start_idx > 0:
                cand = snippet_lines[start_idx - 1]
                if used + 1 + len(cand) <= budget:
                    start_idx -= 1
                    used += 1 + len(cand)
                    progressed = True
                else:
                    can_go_up = False
            else:
                can_go_up = False
        if can_go_down:
            if end_idx < len(snippet_lines) - 1:
                cand = snippet_lines[end_idx + 1]
                if used + 1 + len(cand) <= budget:
                    end_idx += 1
                    used += 1 + len(cand)
                    progressed = True
                else:
                    can_go_down = False
            else:
                can_go_down = False
        if not progressed:
            break

    selected = snippet_lines[start_idx : end_idx + 1]
    if start_idx > 0:
        selected.insert(0, trunc_marker)
    if end_idx < len(snippet_lines) - 1:
        selected.append(trunc_marker)
    return "\n".join(selected)


def extract_items_from_status_payload(
    status_data: dict[str, Any],
    *,
    pr_data: dict[str, Any] | None = None,
    cwd: Path | None = None,
    max_chars: int = DEFAULT_MAX_CHARS,
) -> list[dict[str, Any]]:
    """pr_ops.py status 出力（と任意の pr.json / cwd）からレビュー指摘配列を構築する。"""
    rt = status_data.get("review_threads")
    if not isinstance(rt, dict) or not isinstance(rt.get("unresolved"), list):
        raise TriageError(
            "invalid_input_schema",
            "入力 JSON のトップレベルはレビュー指摘の配列、または pr_ops.py status の出力オブジェクトである必要があります。",
        )

    head_oid = _extract_valid_head_oid(status_data)
    repo_top = _resolve_git_repo_top(cwd) if (cwd is not None and head_oid is not None) else None

    items: list[dict[str, Any]] = []
    for idx, thread in enumerate(rt["unresolved"]):
        if not isinstance(thread, dict):
            raise TriageError(
                "invalid_input_schema",
                f"review_threads.unresolved[{idx}] は JSON オブジェクトである必要があります。",
            )
        if thread.get("isResolved") is True:
            continue

        raw_id = thread.get("id")
        if isinstance(raw_id, bool) or raw_id is None or not str(raw_id).strip():
            raise TriageError(
                "invalid_input_schema",
                f"review_threads.unresolved[{idx}].id は空でない文字列または整数が必要です。",
            )
        tid = str(raw_id).strip()

        raw_path = thread.get("path")
        if raw_path is not None and not isinstance(raw_path, str):
            raise TriageError(
                "invalid_input_schema",
                f"review_threads.unresolved[{idx}].path は文字列または null である必要があります。",
            )
        clean_path = raw_path.strip() if isinstance(raw_path, str) and raw_path.strip() else None

        raw_line = thread.get("line")
        raw_orig = thread.get("originalLine")
        is_outdated = thread.get("isOutdated") is True
        has_current_line = isinstance(raw_line, int) and not isinstance(raw_line, bool) and raw_line >= 0
        has_orig_line = isinstance(raw_orig, int) and not isinstance(raw_orig, bool) and raw_orig >= 0

        resolved_line: int | None = None
        skip_snippet_outdated = False
        outdated_prefix = ""
        if is_outdated and not has_current_line:
            skip_snippet_outdated = True
            if has_orig_line:
                outdated_prefix = f"[outdated: originalLine={raw_orig} (現行 HEAD で行位置未確定のため抜粋省略)]\n"
        elif isinstance(raw_line, int) and not isinstance(raw_line, bool) and raw_line > 0:
            resolved_line = raw_line
        elif has_orig_line:
            resolved_line = raw_orig
        elif isinstance(raw_line, int) and not isinstance(raw_line, bool) and raw_line == 0:
            resolved_line = 0

        raw_comments = thread.get("comments")
        if raw_comments is None:
            comment_nodes: list[Any] = []
        elif isinstance(raw_comments, dict) and isinstance(raw_comments.get("nodes"), list):
            comment_nodes = raw_comments["nodes"]
        elif isinstance(raw_comments, list):
            comment_nodes = raw_comments
        else:
            raise TriageError(
                "invalid_input_schema",
                f"review_threads.unresolved[{idx}].comments の形式が不正です。",
            )

        formatted_comments: list[str] = []
        for c in comment_nodes:
            if not isinstance(c, dict):
                continue
            body = c.get("body")
            if not isinstance(body, str) or not body.strip():
                continue
            author = _extract_actor_login(c)
            cleaned_body = body.strip()
            formatted_comments.append(f"@{author}: {cleaned_body}" if author else cleaned_body)

        if len(formatted_comments) >= 2:
            comment_body = f"{formatted_comments[0]}\n\n[最新返信]\n{formatted_comments[-1]}"
        elif len(formatted_comments) == 1:
            comment_body = formatted_comments[0]
        else:
            comment_body = "(empty comment)"
        if outdated_prefix:
            comment_body = outdated_prefix + comment_body

        code_snippet: str | None = None
        recent_commits: list[str] = []
        if cwd is not None and head_oid is not None and repo_top is not None and isinstance(raw_path, str) and raw_path.strip():
            rel_parts = _validate_safe_repo_rel_parts(raw_path)
            if rel_parts is not None:
                recent_commits = _get_recent_commits(
                    cwd,
                    rel_parts,
                    head_oid=head_oid,
                    repo_top=repo_top,
                )
                if not skip_snippet_outdated:
                    code_snippet = _read_safe_code_snippet(
                        cwd,
                        rel_parts,
                        resolved_line,
                        head_oid=head_oid,
                        repo_top=repo_top,
                    )
                    if code_snippet:
                        secret_labels = scan_text_for_secrets(code_snippet)
                        if secret_labels:
                            joined = ", ".join(secret_labels)
                            raise TriageError(
                                "secret_detected",
                                f"指摘 {tid} の code_snippet に秘密情報パターン（{joined}）が含まれているため送信を遮断しました。",
                                exit_code=2,
                            )
                        probe_item = {
                            "id": tid,
                            "source": "review_thread",
                            "path": clean_path,
                            "line": resolved_line,
                            "comment_body": comment_body,
                            "code_snippet": None,
                            "recent_commits_text": _format_recent_commits(recent_commits),
                        }
                        base_len = len(build_item_input_text(probe_item))
                        wrapper_overhead = len("\nCode Snippet:\n```\n\n```\n")
                        allowed = max_chars - base_len - wrapper_overhead
                        if len(code_snippet) > allowed:
                            code_snippet = _fit_snippet_to_budget(
                                code_snippet,
                                target_line=resolved_line,
                                allowed_chars=allowed,
                            )

        items.append(
            {
                "id": tid,
                "source": "review_thread",
                "path": clean_path,
                "line": resolved_line,
                "comment_body": comment_body,
                "code_snippet": code_snippet,
                "recent_commits": recent_commits,
            }
        )

    if pr_data is not None:
        seen_ids = {it["id"] for it in items}
        items.extend(extract_review_body_items_from_pr_data(pr_data, exclude_ids=seen_ids))

    return items


def build_item_input_text(item: dict[str, Any]) -> str:
    """1 件のレビュー指摘から Decisions API 用の単一テキスト入力を組み立てる。"""
    parts = [
        f"Review Item ID: {item['id']}\n",
        f"Source: {item['source']}\n",
        f"Path: {item['path'] or '(none)'}\n",
        f"Line: {item['line'] if item['line'] is not None else '(none)'}\n",
        f"\nReview Comment:\n{item['comment_body']}\n",
    ]
    if item.get("code_snippet"):
        parts.append(f"\nCode Snippet:\n```\n{item['code_snippet']}\n```\n")
    if item.get("recent_commits_text"):
        parts.append(f"\nRecent Commits:\n{item['recent_commits_text']}\n")
    return "".join(parts)


def check_item_secrets(item: dict[str, Any], input_text: str) -> None:
    """送信前に各項目のフィールドと構築済みテキストの秘密情報混入を検査する。"""
    fields_to_check = (
        ("id", item["id"]),
        ("path", item.get("path") or ""),
        ("comment_body", item["comment_body"]),
        ("code_snippet", item.get("code_snippet") or ""),
        ("recent_commits", item.get("recent_commits_text") or ""),
        ("input_text", input_text),
    )
    for field_name, value in fields_to_check:
        if not value:
            continue
        labels = scan_text_for_secrets(value)
        if labels:
            joined = ", ".join(labels)
            raise TriageError(
                "secret_detected",
                f"指摘 {item['id']} の {field_name} に秘密情報パターン（{joined}）が含まれているため送信を遮断しました。",
                exit_code=2,
            )


def build_triage_questions() -> dict[str, dict[str, Any]]:
    """Stage 1 一次トリアージ用の 4 問マップを構築する。"""
    return {
        "triage_bucket": {
            "type": "choice",
            "instructions": (
                "Classify the current triage status of this PR review comment based on the "
                "comment body, current code snippet, and recent commits."
            ),
            "criteria": dict(TRIAGE_BUCKET_CRITERIA),
        },
        "needs_human_confirmation": {
            "type": "noul",
            "instructions": NEEDS_HUMAN_CONFIRMATION_INSTRUCTIONS,
            "criteria": dict(NEEDS_HUMAN_CONFIRMATION_CRITERIA),
        },
        "severity": {
            "type": "score",
            "instructions": "Evaluate the severity of the issue raised in this PR review comment.",
            "criteria": list(SEVERITY_CRITERIA),
        },
        "dispatch_mode": {
            "type": "choice",
            "instructions": (
                "Select the most appropriate execution mode to address or resolve this "
                "PR review comment based on its scope, complexity, and specification needs."
            ),
            "criteria": dict(DISPATCH_MODE_CRITERIA),
        },
    }


def build_item_payload(
    item: dict[str, Any],
    *,
    model: str = DEFAULT_MODEL,
    max_chars: int = DEFAULT_MAX_CHARS,
) -> dict[str, Any]:
    """1 件の指摘を検証して Decisions API ペイロードを構築する。"""
    input_text = build_item_input_text(item)
    check_item_secrets(item, input_text)

    if len(input_text) > max_chars:
        raise TriageError(
            "input_size_limit_exceeded",
            (
                f"指摘 {item['id']} の入力文字数（{len(input_text):,} 文字）が上限 "
                f"{max_chars:,} 文字を超えています。code_snippet や recent_commits を絞って再実行してください。"
            ),
            exit_code=2,
        )

    payload: dict[str, Any] = {
        "model": model,
        "input": [{"type": "text", "text": input_text}],
        "questions": build_triage_questions(),
    }
    errors = run_decisions.validate_payload(payload)
    if errors:
        raise TriageError(
            "payload_validation_failed",
            "ペイロード検証に失敗しました: " + "; ".join(errors),
            exit_code=2,
        )
    return payload


_is_real_number = decision_common.is_real_number


def evaluate_item_response(
    item: dict[str, Any],
    enriched: dict[str, Any],
    *,
    min_confidence: float = DEFAULT_MIN_CONFIDENCE,
    human_threshold: float = DEFAULT_HUMAN_CONFIRM_THRESHOLD,
) -> dict[str, Any]:
    """enrich_response 後の応答を解釈し、信頼度分岐と深掘りフラグを付与する。"""
    answers = enriched.get("answers")
    if not isinstance(answers, dict):
        answers = {}

    bucket_ans = answers.get("triage_bucket") if isinstance(answers.get("triage_bucket"), dict) else {}
    human_ans = (
        answers.get("needs_human_confirmation")
        if isinstance(answers.get("needs_human_confirmation"), dict)
        else {}
    )
    sev_ans = answers.get("severity") if isinstance(answers.get("severity"), dict) else {}
    dispatch_ans = answers.get("dispatch_mode") if isinstance(answers.get("dispatch_mode"), dict) else {}

    bucket = bucket_ans.get("choice")
    bucket_conf_raw = bucket_ans.get("confidence")
    bucket_conf = float(bucket_conf_raw) if _is_real_number(bucket_conf_raw) else None

    human_prob_raw = human_ans.get("noul")
    human_prob = float(human_prob_raw) if _is_real_number(human_prob_raw) else None
    human_conf_raw = human_ans.get("confidence")
    human_conf = float(human_conf_raw) if _is_real_number(human_conf_raw) else None

    sev_score_raw = sev_ans.get("score")
    sev_score = float(sev_score_raw) if _is_real_number(sev_score_raw) else None
    sev_conf_raw = sev_ans.get("confidence")
    sev_conf = float(sev_conf_raw) if _is_real_number(sev_conf_raw) else None

    top_level = sev_ans.get("top_level")
    top_label = sev_ans.get("top_level_label")
    if top_label is None and isinstance(top_level, str) and top_level.isdigit():
        idx = int(top_level)
        if 0 <= idx < len(SEVERITY_CRITERIA):
            top_label = SEVERITY_CRITERIA[idx]
    norm_score = sev_ans.get("normalized_score")
    if norm_score is None and sev_score is not None and len(SEVERITY_CRITERIA) >= 2:
        norm_score = round(sev_score / (len(SEVERITY_CRITERIA) - 1), 4)

    dispatch_mode = dispatch_ans.get("choice") if isinstance(dispatch_ans.get("choice"), str) else None
    dispatch_conf_raw = dispatch_ans.get("confidence")
    dispatch_conf = float(dispatch_conf_raw) if _is_real_number(dispatch_conf_raw) else None

    escalation_reasons: list[str] = []
    if not isinstance(bucket, str) or bucket not in TRIAGE_BUCKET_CRITERIA:
        escalation_reasons.append("missing_triage_bucket")
    else:
        if bucket == "other":
            escalation_reasons.append("bucket_other")
        if bucket_conf is None:
            escalation_reasons.append("missing_confidence")
        elif bucket_conf < min_confidence:
            escalation_reasons.append("low_confidence")

    if human_prob is None:
        escalation_reasons.append("missing_human_confirmation")
    elif human_prob >= human_threshold:
        escalation_reasons.append("human_confirmation_required")

    needs_deep_review = bool(escalation_reasons)

    result: dict[str, Any] = {
        "id": item["id"],
        "source": item["source"],
        "path": item["path"],
        "line": item["line"],
        "triage_bucket": bucket,
        "triage_confidence": bucket_conf,
        "needs_human_confirmation": human_prob,
        "human_confirmation_confidence": human_conf,
        "severity": sev_score,
        "severity_top_level": top_level,
        "severity_label": top_label,
        "severity_normalized": norm_score,
        "severity_confidence": sev_conf,
        "dispatch_mode": dispatch_mode,
        "dispatch_confidence": dispatch_conf,
        "needs_deep_review": needs_deep_review,
        "escalation_reasons": escalation_reasons,
        "answers": answers,
    }
    if "usage" in enriched:
        result["usage"] = enriched["usage"]
    return result


_sanitize_cell = decision_common.escape_md_cell


def _format_location(path: str | None, line: int | None) -> str:
    if path and line is not None:
        return f"{path}:{line}"
    if path:
        return path
    return "-"


def format_triage_table(report: dict[str, Any]) -> str:
    """トリアージ結果を Markdown 表形式の UTF-8 文字列へ整形する。"""
    if report.get("status") == "dry_run":
        lines = [
            "| id | source | location | input_chars | model | questions |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for entry in report.get("items") or []:
            payload = entry.get("payload") or {}
            input_chars = sum(len(b.get("text", "")) for b in payload.get("input") or [])
            q_count = len(payload.get("questions") or {})
            loc = _format_location(entry.get("path"), entry.get("line"))
            lines.append(
                f"| {_sanitize_cell(entry.get('id'))} | {_sanitize_cell(entry.get('source'))} "
                f"| {_sanitize_cell(loc)} | {input_chars} | {_sanitize_cell(payload.get('model'))} | {q_count} |"
            )
        lines.append("")
        lines.append(f"dry_run: item_count={report.get('item_count', 0)}")
        return "\n".join(lines)

    lines = [
        "| id | source | location | triage_bucket | confidence | human_confirm | severity | dispatch | needs_deep_review | reason |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for entry in report.get("items") or []:
        loc = _format_location(entry.get("path"), entry.get("line"))
        conf = entry.get("triage_confidence")
        conf_str = f"{float(conf):.2f}" if _is_real_number(conf) else "-"
        human = entry.get("needs_human_confirmation")
        human_str = f"{float(human):.2f}" if _is_real_number(human) else "-"
        sev = entry.get("severity")
        sev_label = entry.get("severity_label")
        if _is_real_number(sev) and sev_label:
            sev_str = f"{float(sev):.2f} ({sev_label})"
        elif _is_real_number(sev):
            sev_str = f"{float(sev):.2f}"
        else:
            sev_str = "-"
        dispatch_mode = entry.get("dispatch_mode")
        dispatch_conf = entry.get("dispatch_confidence")
        if dispatch_mode and _is_real_number(dispatch_conf):
            dispatch_str = f"{dispatch_mode} ({float(dispatch_conf):.2f})"
        elif dispatch_mode:
            dispatch_str = str(dispatch_mode)
        else:
            dispatch_str = "-"
        deep_str = "true" if entry.get("needs_deep_review") else "false"
        reasons = ", ".join(entry.get("escalation_reasons") or []) or "-"
        lines.append(
            f"| {_sanitize_cell(entry.get('id'))} | {_sanitize_cell(entry.get('source'))} "
            f"| {_sanitize_cell(loc)} | {_sanitize_cell(entry.get('triage_bucket'))} "
            f"| {conf_str} | {human_str} | {_sanitize_cell(sev_str)} "
            f"| {_sanitize_cell(dispatch_str)} | {deep_str} "
            f"| {_sanitize_cell(reasons)} |"
        )

    lines.append("")
    lines.append(
        f"summary: total={report.get('item_count', 0)}, "
        f"prelabeled={report.get('prelabeled_count', 0)}, "
        f"deep_review={report.get('deep_review_count', 0)}"
    )
    return "\n".join(lines)


def triage_items_parallel(
    prepared: list[tuple[dict[str, Any], dict[str, Any]]],
    *,
    api_key: str,
    endpoint: str = DEFAULT_ENDPOINT,
    timeout: float = DEFAULT_TIMEOUT,
    max_workers: int = DEFAULT_MAX_WORKERS,
    min_confidence: float = DEFAULT_MIN_CONFIDENCE,
    human_threshold: float = DEFAULT_HUMAN_CONFIRM_THRESHOLD,
    opener: Callable[..., Any] | None = None,
) -> list[dict[str, Any]]:
    """準備済みアイテム群を並列に Decisions API へ送信し、入力順を保持して返す。"""
    if not prepared:
        return []

    def process_one(item: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        raw = run_decisions.call_decisions_api(
            payload,
            api_key=api_key,
            endpoint=endpoint,
            timeout=timeout,
            opener=opener,
        )
        enriched = run_decisions.enrich_response(raw, min_confidence=min_confidence)
        return evaluate_item_response(
            item,
            enriched,
            min_confidence=min_confidence,
            human_threshold=human_threshold,
        )

    worker_count = max(1, min(max_workers, len(prepared)))
    results: list[dict[str, Any] | None] = [None] * len(prepared)
    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        futures = [executor.submit(process_one, item, payload) for item, payload in prepared]
        for idx, future in enumerate(futures):
            results[idx] = future.result()

    return [r for r in results if r is not None]


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="PR レビュー指摘を Gemini Decision 1 で並列プリラベルする Stage 1 トリアージ CLI"
    )
    parser.add_argument("--input", default=None, help="レビュー指摘配列または pr_ops.py status 出力 JSON ファイルパス")
    parser.add_argument("--stdin", action="store_true", help="標準入力から UTF-8 JSON を読み込む")
    parser.add_argument("--pr-json", default=None, help="レビュー総評本文を補完抽出する PR JSON ファイルパス（配列入力と status JSON 入力の双方で有効、ID 重複時は入力側を優先）")
    parser.add_argument("--cwd", default=None, help="status JSON の pr.headRefOid 基準で code_snippet と recent_commits を取得するローカルリポジトリのディレクトリ")
    parser.add_argument("--output", default=None, help="結果 JSON または Markdown 表の保存先パス（BOM なし UTF-8）")
    parser.add_argument("--model", default=DEFAULT_MODEL, help="モデル ID（既定: gemini-decision-1）")
    parser.add_argument("--endpoint", default=DEFAULT_ENDPOINT, help="Decisions API エンドポイント URL")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help="HTTP タイムアウト秒数（既定: 30）")
    parser.add_argument(
        "--max-workers",
        type=int,
        default=DEFAULT_MAX_WORKERS,
        help="並列実行ワーカー数上限（既定: 4）",
    )
    parser.add_argument(
        "--max-chars",
        type=int,
        default=DEFAULT_MAX_CHARS,
        help="1 件あたりの入力文字数上限（既定: 50000）",
    )
    parser.add_argument(
        "--min-confidence",
        type=float,
        default=DEFAULT_MIN_CONFIDENCE,
        help="プリラベル確定候補の triage_bucket 信頼度下限（既定: 0.80）",
    )
    parser.add_argument(
        "--human-threshold",
        type=float,
        default=DEFAULT_HUMAN_CONFIRM_THRESHOLD,
        help="要人間確認エスカレーションの noul 閾値（既定: 0.50）",
    )
    parser.add_argument(
        "--format",
        choices=("json", "table"),
        default="json",
        help="出力形式（既定: json）",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="API 送信せず検証済みペイロード群を出力して終了する（GEMINI_API_KEY 不要）",
    )
    return parser


def _paths_refer_to_same_file(path_a: Path, path_b: Path) -> bool:
    if os.path.normcase(os.path.abspath(path_a)) == os.path.normcase(os.path.abspath(path_b)):
        return True
    if path_a.exists() and path_b.exists():
        try:
            return os.path.samefile(path_a, path_b)
        except OSError:
            return False
    return False


def _load_raw_input(
    args: argparse.Namespace,
    stdin_text: str | None,
    *,
    cwd: Path | None = None,
    resolved_input_path: Path | None = None,
) -> Any:
    if (args.input is not None) == bool(args.stdin):
        raise TriageError(
            "invalid_input_source",
            "--input <path> または --stdin のどちらか一方のみを指定してください。",
            exit_code=2,
        )
    if args.input is not None:
        target = resolved_input_path if resolved_input_path is not None else _resolve_cli_path(args.input, "--input", cwd=cwd)
        return _read_json_file_checked(target, "--input")
    try:
        raw_text = stdin_text if stdin_text is not None else sys.stdin.read()
        return json.loads(raw_text)
    except UnicodeDecodeError as exc:
        raise TriageError(
            "invalid_input_encoding",
            f"入力ファイルは UTF-8 としてデコードできません: {exc}",
            exit_code=2,
        ) from exc
    except OSError as exc:
        raise TriageError("input_read_error", f"入力ファイルを読み込めません: {exc}", exit_code=2) from exc
    except json.JSONDecodeError as exc:
        raise TriageError("invalid_json", f"入力 JSON の構文が不正です: {exc}", exit_code=2) from exc


def main(
    argv: list[str] | None = None,
    *,
    opener: Callable[..., Any] | None = None,
    env: dict[str, str] | None = None,
    stdin_text: str | None = None,
) -> int:
    decision_hygiene.configure_utf8_stdio()
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    environ = os.environ if env is None else env
    api_key = environ.get("GEMINI_API_KEY", "").strip()

    try:
        if args.max_workers < 1:
            raise TriageError("invalid_argument", "--max-workers は 1 以上を指定してください。", exit_code=2)
        if args.max_chars < 1:
            raise TriageError("invalid_argument", "--max-chars は 1 以上を指定してください。", exit_code=2)
        if args.timeout <= 0:
            raise TriageError("invalid_argument", "--timeout は 0 より大きい値を指定してください。", exit_code=2)
        if not (0.0 <= args.min_confidence <= 1.0):
            raise TriageError(
                "invalid_argument",
                "--min-confidence は 0.0 から 1.0 の範囲で指定してください。",
                exit_code=2,
            )
        if not (0.0 <= args.human_threshold <= 1.0):
            raise TriageError(
                "invalid_argument",
                "--human-threshold は 0.0 から 1.0 の範囲で指定してください。",
                exit_code=2,
            )

        cwd = _resolve_cwd(getattr(args, "cwd", None))
        if (args.input is not None) == bool(args.stdin):
            raise TriageError(
                "invalid_input_source",
                "--input <path> または --stdin のどちらか一方のみを指定してください。",
                exit_code=2,
            )
        input_path = _resolve_cli_path(args.input, "--input", cwd=cwd) if args.input is not None else None
        out_arg = getattr(args, "output", None)
        out_target = _resolve_cli_path(out_arg, "--output", cwd=cwd) if out_arg is not None else None
        pr_json_arg = getattr(args, "pr_json", None)
        pr_path = _resolve_cli_path(pr_json_arg, "--pr-json", cwd=cwd) if pr_json_arg is not None else None

        if out_target is not None:
            if input_path is not None and _paths_refer_to_same_file(out_target, input_path):
                raise TriageError(
                    "output_overwrites_input",
                    "--output に --input と同じファイルは指定できません。",
                    exit_code=2,
                )
            if pr_path is not None and _paths_refer_to_same_file(out_target, pr_path):
                raise TriageError(
                    "output_overwrites_input",
                    "--output に --pr-json と同じファイルは指定できません。",
                    exit_code=2,
                )

        pr_data: dict[str, Any] | None = None
        if pr_path is not None:
            loaded_pr = _read_json_file_checked(pr_path, "--pr-json")
            if not isinstance(loaded_pr, dict):
                raise TriageError(
                    "invalid_input_schema",
                    "--pr-json のトップレベルは JSON オブジェクトである必要があります。",
                    exit_code=2,
                )
            pr_data = loaded_pr

        raw_data = _load_raw_input(args, stdin_text, cwd=cwd, resolved_input_path=input_path)
        if isinstance(raw_data, dict) and "review_threads" in raw_data:
            raw_items = extract_items_from_status_payload(
                raw_data,
                pr_data=pr_data,
                cwd=cwd,
                max_chars=args.max_chars,
            )
            items = normalize_review_items(raw_items)
        else:
            items = normalize_review_items(raw_data)
            if pr_data is not None:
                existing_ids = {it["id"] for it in items}
                extra_raw = extract_review_body_items_from_pr_data(pr_data, exclude_ids=existing_ids)
                items.extend(normalize_review_items(extra_raw))
        prepared: list[tuple[dict[str, Any], dict[str, Any]]] = [
            (item, build_item_payload(item, model=args.model, max_chars=args.max_chars))
            for item in items
        ]

        def emit_output(report_obj: dict[str, Any]) -> None:
            rendered = (
                format_triage_table(report_obj)
                if args.format == "table"
                else json.dumps(report_obj, ensure_ascii=False, indent=2)
            )
            if out_target is not None:
                _write_utf8_file(out_target, rendered)
            print(rendered)

        if args.dry_run:
            dry_report = {
                "status": "dry_run",
                "model": args.model,
                "item_count": len(prepared),
                "items": [
                    {
                        "id": item["id"],
                        "source": item["source"],
                        "path": item["path"],
                        "line": item["line"],
                        "payload": payload,
                    }
                    for item, payload in prepared
                ],
            }
            emit_output(dry_report)
            return 0

        if not prepared:
            empty_report = {
                "status": "ok",
                "model": args.model,
                "item_count": 0,
                "prelabeled_count": 0,
                "deep_review_count": 0,
                "items": [],
            }
            emit_output(empty_report)
            return 0

        if not api_key:
            raise TriageError(
                "missing_api_key",
                (
                    "環境変数 GEMINI_API_KEY が設定されていません。"
                    "API キーを設定するか --dry-run を使用してください。"
                ),
                exit_code=2,
            )

        results = triage_items_parallel(
            prepared,
            api_key=api_key,
            endpoint=args.endpoint,
            timeout=args.timeout,
            max_workers=args.max_workers,
            min_confidence=args.min_confidence,
            human_threshold=args.human_threshold,
            opener=opener,
        )
        deep_count = sum(1 for r in results if r["needs_deep_review"])
        report = {
            "status": "ok",
            "model": args.model,
            "item_count": len(results),
            "prelabeled_count": len(results) - deep_count,
            "deep_review_count": deep_count,
            "items": results,
        }
        emit_output(report)
        return 0

    except TriageError as exc:
        print(mask_secret(f"エラー [{exc.code}]: {exc.message}", api_key), file=sys.stderr)
        return exc.exit_code
    except run_decisions.SafetyBlockError as exc:
        blocked = exc.to_dict()
        blocked["message"] = mask_secret(str(blocked.get("message", "")), api_key)
        print(json.dumps(blocked, ensure_ascii=False, indent=2), file=sys.stderr)
        return 3
    except run_decisions.ApiRequestError as exc:
        print(mask_secret(f"API エラー: {exc.message}", api_key), file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001
        print(mask_secret(f"予期しないエラー: {exc}", api_key), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
