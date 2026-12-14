#!/usr/bin/env python3
"""PostToolUse (write_file / edit_file) 書込後整合ガード。

ファイル書込直後に UTF-8 妥当性、置換文字（U+FFFD）、および 3 種セットの
マージ競合マーカー（<<<<<<< / ======= / >>>>>>>）を機械検査する。
異常がない場合は `{}` を返し、異常検出時のみ Antigravity 公式 `PostToolUse`
スキーマに従い `{"overwriteResult": "..."}` を返す（行本文は一切出力しない）。

トップレベルでは標準ライブラリの最小モジュールのみを import し、`argparse`・`pathlib`・
`re`・`urllib` をホットパスへ読み込まない。
"""

from __future__ import annotations

import errno
import json
import os
import stat
import sys
from typing import Any

CLI_NAME = "post_write_guard"
CLI_VERSION = "0.16.1"
CLI_KIND = "hook"

DEFAULT_MODE = "on"
VALID_MODES: frozenset[str] = frozenset({"on", "off"})
DEFAULT_MAX_BYTES = 2 * 1024 * 1024  # 2 MiB (2,097,152 bytes)

ENV_MODE = "SKILLS4AGY_POST_WRITE_GUARD_MODE"
ENV_MAX_BYTES = "SKILLS4AGY_POST_WRITE_GUARD_MAX_BYTES"

BINARY_PROBE_BYTES = 8_192
MAX_REPORTED_FINDINGS = 10
MAX_STDERR_SUMMARY_CHARS = 300
FIXTURE_MARKER = "# post-write-guard: allow-fixtures"
FIXTURE_HEADER_LINES = 20

TARGET_TOOL_NAMES: frozenset[str] = frozenset({"write_file", "edit_file"})

KNOWN_BINARY_SUFFIXES: tuple[str, ...] = (
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".pdf",
    ".zip",
    ".gz",
    ".tar",
    ".7z",
    ".exe",
    ".dll",
    ".so",
    ".dylib",
    ".pyd",
    ".pyc",
    ".wasm",
    ".mp3",
    ".mp4",
    ".wav",
    ".ttf",
    ".woff",
    ".woff2",
)
KNOWN_TEXT_SUFFIXES: tuple[str, ...] = (
    ".md",
    ".py",
    ".json",
    ".yml",
    ".yaml",
    ".txt",
    ".toml",
    ".ps1",
    ".sh",
    ".rs",
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".css",
    ".html",
    ".xml",
    ".csv",
    ".ini",
    ".cfg",
)
_UTF16_32_BOMS: tuple[bytes, ...] = (b"\xff\xfe", b"\xfe\xff", b"\x00\x00\xfe\xff")

_SECRET_ENV_NAMES: tuple[str, ...] = (
    "GEMINI_API_KEY",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "DEVIN_API_KEY",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "AWS_SECRET_ACCESS_KEY",
)

CLI_SCHEMA: dict[str, Any] = {
    "schema_version": 1,
    "name": CLI_NAME,
    "version": CLI_VERSION,
    "kind": CLI_KIND,
    "root_flags": [
        "--cli-schema",
        "--dry-run",
        "--help",
        "--max-bytes",
        "--path",
        "--version",
    ],
    "subcommands": {},
}


def _configure_utf8_stdio() -> None:
    """Windows cp932 環境でも標準入出力を UTF-8 (LF) に統一する。"""
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if not callable(reconfigure):
            continue
        try:
            if stream is sys.stdin:
                reconfigure(encoding="utf-8", errors="replace")
            else:
                reconfigure(encoding="utf-8", newline="\n", errors="replace")
        except (OSError, ValueError):
            pass


def _reject_non_json_constant(value: str) -> None:
    raise ValueError(f"Non-standard JSON constant is not allowed: {value}")


def _load_strict_json(text: str) -> Any:
    return json.loads(text, parse_constant=_reject_non_json_constant)


def _dump_strict_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, allow_nan=False)


def _is_broken_pipe_error(exc: BaseException) -> bool:
    if isinstance(exc, BrokenPipeError):
        return True
    if isinstance(exc, OSError):
        return exc.errno in (errno.EPIPE, errno.EINVAL) or getattr(exc, "winerror", None) == 232
    return False


def _silence_broken_stdout() -> None:
    """終了時 flush で BrokenPipeError が再発しないよう stdout を devnull へ退避する。"""
    try:
        devnull = open(os.devnull, "w", encoding="utf-8")
    except OSError:
        return
    try:
        old_stdout = sys.stdout
        sys.stdout = devnull
        try:
            old_stdout.close()
        except OSError:
            pass
    except OSError:
        try:
            devnull.close()
        except OSError:
            pass


def _safe_write_line(stream: Any, text: str) -> bool:
    try:
        stream.write(text + "\n")
        stream.flush()
        return True
    except BaseException as exc:
        if _is_broken_pipe_error(exc):
            if stream is sys.stdout:
                _silence_broken_stdout()
            return False
        raise


def redact_secrets(
    text: str,
    *,
    env: dict[str, str] | None = None,
    max_len: int | None = None,
) -> str:
    """診断出力に秘密情報（URL エンコード済みを含む）が混入しないようマスクする（遅延 import）。"""
    import re

    redacted = text
    environ = os.environ if env is None else env
    secret_values: list[str] = []
    for env_name in _SECRET_ENV_NAMES:
        val = environ.get(env_name, "")
        if len(val) >= 8:
            secret_values.append(val)
    if secret_values:
        from urllib.parse import quote as url_quote

        for val in secret_values:
            redacted = redacted.replace(val, "[REDACTED]")
            quoted = url_quote(val, safe="")
            if quoted and quoted != val:
                redacted = redacted.replace(quoted, "[REDACTED]")
    patterns = (
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?:\s+BLOCK)?-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?:\s+BLOCK)?-----",
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?:\s+BLOCK)?-----",
        r"AIza[0-9A-Za-z_-]{20,}",
        r"gh[pousr]_[A-Za-z0-9]{20,}",
        r"github_pat_[A-Za-z0-9_]{20,}",
        r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{20,}",
        r"AKIA[0-9A-Z]{16}",
        r"(?<![A-Za-z0-9_])cog_[A-Za-z0-9_-]{20,}",
        r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}",
    )
    for pattern in patterns:
        redacted = re.sub(pattern, "[REDACTED]", redacted)
    if max_len is not None and len(redacted) > max_len:
        redacted = redacted[: max(0, max_len - 3)] + "..."
    return redacted


def _emit_diag(summary: str, *, env: dict[str, str] | None = None) -> None:
    one_line = " ".join(summary.splitlines()).strip()
    safe = redact_secrets(one_line, env=env, max_len=MAX_STDERR_SUMMARY_CHARS)
    try:
        _safe_write_line(sys.stderr, f"[{CLI_NAME}] {safe}")
    except BaseException:
        pass


def _is_reparse_or_symlink(path: str | os.PathLike[str]) -> bool:
    """シンボリックリンク・Windows ジャンクション等のリパースポイントを検知する。"""
    p = os.fspath(path)
    if os.path.islink(p):
        return True
    try:
        st = os.lstat(p)
    except OSError:
        return True
    if stat.S_ISLNK(st.st_mode):
        return True
    file_attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
    return bool(file_attrs & reparse_flag)


def _path_anchor(path_str: str) -> str:
    if not path_str:
        return ""
    drive, tail = os.path.splitdrive(path_str)
    if drive:
        if tail.startswith(("\\", "/")):
            return drive + os.sep
        return ""
    if path_str.startswith(("/", "\\")):
        return os.sep
    return ""


def _walk_components_has_reparse(path_str: str) -> bool:
    anchor = _path_anchor(path_str)
    if not anchor:
        return True
    if os.path.lexists(anchor) and _is_reparse_or_symlink(anchor):
        return True
    _, tail = os.path.splitdrive(path_str)
    rel = tail.lstrip("\\/")
    parts = [seg for seg in rel.replace("\\", "/").split("/") if seg and seg != "."]
    cur = anchor
    for seg in parts:
        if seg == "..":
            cur = os.path.dirname(cur.rstrip("\\/")) or anchor
            if os.path.lexists(cur) and _is_reparse_or_symlink(cur):
                return True
            continue
        cur = os.path.join(cur, seg)
        if os.path.lexists(cur) and _is_reparse_or_symlink(cur):
            return True
    return False


def _has_reparse_in_path_from_anchor(path: str | os.PathLike[str]) -> bool:
    raw = os.fspath(path)
    if not _path_anchor(raw):
        return True
    if os.path.lexists(raw) and _is_reparse_or_symlink(raw):
        return True
    if _walk_components_has_reparse(raw):
        return True
    abs_target = os.path.abspath(raw)
    if abs_target != raw:
        if os.path.lexists(abs_target) and _is_reparse_or_symlink(abs_target):
            return True
        if _walk_components_has_reparse(abs_target):
            return True
    return False


def _resolve_mode(env: dict[str, str]) -> str:
    raw = env.get(ENV_MODE, "").strip().lower()
    if not raw:
        return DEFAULT_MODE
    if raw in VALID_MODES:
        return raw
    _emit_diag(f"invalid {ENV_MODE}={raw!r}; fallback to {DEFAULT_MODE}", env=env)
    return DEFAULT_MODE


def _resolve_positive_env_int(env: dict[str, str], key: str, default: int) -> int:
    raw = env.get(key, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
    except ValueError:
        _emit_diag(f"invalid integer for {key}; fallback to {default}", env=env)
        return default
    if val < 1:
        _emit_diag(f"non-positive integer for {key}; fallback to {default}", env=env)
        return default
    return val


def _resolve_target_path(raw_path: str, cwd: str) -> tuple[str, str] | None:
    cleaned = raw_path.strip()
    if not cleaned:
        return None
    if os.path.isabs(cleaned):
        return cleaned, os.path.abspath(cleaned)
    if cwd and cwd.strip():
        abs_cwd = os.path.abspath(cwd.strip())
        joined = os.path.join(abs_cwd, cleaned)
        return joined, os.path.abspath(joined)
    return None


def _is_known_binary_path(path_str: str) -> bool:
    lower = os.path.basename(path_str).lower()
    return lower.endswith(KNOWN_BINARY_SUFFIXES)


def _is_fixture_test_file(basename: str, lines: list[str]) -> bool:
    """test_*.py / *_test.py かつ先頭 20 行以内に allow-fixtures マーカーがあるか判定する。"""
    lower = basename.lower()
    if not (lower.endswith(".py") and (lower.startswith("test_") or lower.endswith("_test.py"))):
        return False
    for line in lines[:FIXTURE_HEADER_LINES]:
        if FIXTURE_MARKER in line:
            return True
    return False


def _is_conflict_start(line: str) -> bool:
    return line == "<<<<<<<" or line.startswith("<<<<<<< ")


def _is_conflict_mid(line: str) -> bool:
    return line == "======="


def _is_conflict_end(line: str) -> bool:
    return line == ">>>>>>>" or line.startswith(">>>>>>> ")


def detect_conflict_marker_lines(lines: list[str]) -> list[int]:
    """3 種セット状態機械でマージ競合マーカー行番号一覧（1 始まり、昇順）を返す。

    - 単独の `<<<<<<<` / `<<<<<<< ...` および `>>>>>>>` / `>>>>>>> ...` は常に検出する。
    - `=======` は前方に `<<<<<<<`、後方に `>>>>>>>` が揃った 3 種セット内のみ検出し、
      Markdown の Setext 見出し下線など孤立した `=======` は誤検知しない。
    """
    hits: list[int] = []
    in_conflict = False
    pending_mids: list[int] = []

    for idx, line in enumerate(lines, start=1):
        if _is_conflict_start(line):
            hits.append(idx)
            in_conflict = True
            pending_mids = []
        elif _is_conflict_mid(line):
            if in_conflict:
                pending_mids.append(idx)
        elif _is_conflict_end(line):
            if in_conflict and pending_mids:
                hits.extend(pending_mids)
            hits.append(idx)
            in_conflict = False
            pending_mids = []

    hits.sort()
    return hits


def scan_bytes(
    raw_bytes: bytes,
    *,
    basename: str,
) -> list[tuple[int, str]]:
    """ファイル内容を検査し、(行番号, 種別) のリストを返す（行本文は保持しない）。"""
    has_utf16_32_bom = raw_bytes.startswith(_UTF16_32_BOMS)
    is_known_text = basename.lower().endswith(KNOWN_TEXT_SUFFIXES)
    if not has_utf16_32_bom and not is_known_text and b"\x00" in raw_bytes[:BINARY_PROBE_BYTES]:
        return []

    if has_utf16_32_bom or (is_known_text and b"\x00" in raw_bytes):
        return [(0, "invalid_utf8")]

    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError:
        return [(0, "invalid_utf8")]

    lines = text.splitlines()
    if _is_fixture_test_file(basename, lines):
        return []

    findings: list[tuple[int, str]] = []
    for idx, line in enumerate(lines, start=1):
        if "\ufffd" in line:
            findings.append((idx, "replacement_char"))

    for idx in detect_conflict_marker_lines(lines):
        findings.append((idx, "conflict_marker"))

    findings.sort(key=lambda item: (item[0], 0 if item[1] == "replacement_char" else 1))
    return findings


def _format_overwrite_result(basename: str, findings: list[tuple[int, str]]) -> str:
    shown = findings[:MAX_REPORTED_FINDINGS]
    parts: list[str] = []
    for line_no, kind in shown:
        if line_no > 0:
            parts.append(f"{basename}:L{line_no} [{kind}]")
        else:
            parts.append(f"{basename} [{kind}]")
    suffix = ""
    remaining = len(findings) - len(shown)
    if remaining > 0:
        suffix = f" (他 {remaining} 件)"
    return (
        f"[{CLI_NAME}] 書込後検査で異常を検出しました（直ちに修正してください）: "
        + ", ".join(parts)
        + suffix
    )


def evaluate_post_write(
    *,
    tool_name: str,
    raw_path: str,
    error_text: str = "",
    cwd: str = "",
    mode: str = DEFAULT_MODE,
    max_bytes: int = DEFAULT_MAX_BYTES,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """PostToolUse (write_file / edit_file) 入力を評価し、応答辞書を返す。"""
    if mode == "off":
        return {}
    if error_text and error_text.strip():
        return {}
    if tool_name and tool_name not in TARGET_TOOL_NAMES:
        return {}

    resolved_pair = _resolve_target_path(raw_path, cwd)
    if resolved_pair is None:
        return {}
    raw_joined, resolved = resolved_pair

    if not os.path.lexists(resolved):
        return {}

    if _has_reparse_in_path_from_anchor(raw_joined):
        _emit_diag("skipped symlink/reparse target path", env=env)
        return {}

    try:
        st = os.lstat(resolved)
    except OSError as exc:
        _emit_diag(f"failed to stat target path ({exc})", env=env)
        return {}

    if not stat.S_ISREG(st.st_mode):
        return {}

    if _is_known_binary_path(resolved):
        return {}

    if st.st_size > max_bytes:
        _emit_diag(
            f"skipped oversized file ({os.path.basename(resolved)}: {st.st_size} > {max_bytes} bytes)",
            env=env,
        )
        return {}

    try:
        with open(resolved, "rb") as fh:
            raw_bytes = fh.read(max_bytes + 1)
    except OSError as exc:
        _emit_diag(f"failed to read target path ({exc})", env=env)
        return {}

    if len(raw_bytes) > max_bytes:
        _emit_diag(
            f"skipped oversized file ({os.path.basename(resolved)}: > {max_bytes} bytes)",
            env=env,
        )
        return {}

    basename = os.path.basename(resolved)
    findings = scan_bytes(raw_bytes, basename=basename)
    if not findings:
        return {}

    return {"overwriteResult": _format_overwrite_result(basename, findings)}


def build_arg_parser() -> Any:
    import argparse

    parser = argparse.ArgumentParser(
        prog=CLI_NAME,
        description="PostToolUse (write_file / edit_file) 書込後整合ガード",
    )
    parser.add_argument(
        "--version",
        action="store_true",
        help="スクリプト名とバージョンを表示して終了する",
    )
    parser.add_argument(
        "--cli-schema",
        action="store_true",
        help="静的 CLI フラグスキーマ JSON を標準出力へ出して終了する",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="オフライン検証モードで実行する",
    )
    parser.add_argument(
        "--max-bytes",
        type=int,
        default=None,
        help=f"検査対象とする最大ファイルサイズ（バイト、既定: {DEFAULT_MAX_BYTES}）",
    )
    parser.add_argument(
        "--path",
        default=None,
        help="オフライン検証用に対象ファイルパスを指定する",
    )
    return parser


def _parse_cli_args(argv: list[str] | None) -> tuple[dict[str, Any], Any | None]:
    """引数が空なら argparse を import せず高速既定値を返す。"""
    effective_argv = sys.argv[1:] if argv is None else argv
    if not effective_argv:
        return (
            {
                "version": False,
                "cli_schema": False,
                "dry_run": False,
                "max_bytes": None,
                "path": None,
            },
            None,
        )
    parser = build_arg_parser()
    ns = parser.parse_args(effective_argv)
    return vars(ns), parser


def main(
    argv: list[str] | None = None,
    *,
    env: dict[str, str] | None = None,
    stdin_text: str | None = None,
) -> int:
    _configure_utf8_stdio()
    environ = os.environ if env is None else env

    try:
        opts, parser = _parse_cli_args(argv)
    except SystemExit as exc:
        code = exc.code
        rc = int(code) if isinstance(code, int) else (0 if code is None else 1)
        if rc == 0:
            try:
                sys.stdout.flush()
            except BaseException as flush_exc:
                if _is_broken_pipe_error(flush_exc):
                    _silence_broken_stdout()
                    return 0
                raise
        return rc
    except BaseException as exc:
        if _is_broken_pipe_error(exc):
            _silence_broken_stdout()
            return 0
        raise

    try:
        if opts["version"]:
            _safe_write_line(sys.stdout, f"{CLI_NAME} {CLI_VERSION}")
            return 0
        if opts["cli_schema"]:
            _safe_write_line(sys.stdout, _dump_strict_json(CLI_SCHEMA))
            return 0

        if parser is not None:
            if opts["max_bytes"] is not None and opts["max_bytes"] < 1:
                parser.error("--max-bytes must be >= 1")

        mode = _resolve_mode(environ)
        max_bytes = (
            opts["max_bytes"]
            if opts["max_bytes"] is not None
            else _resolve_positive_env_int(environ, ENV_MAX_BYTES, DEFAULT_MAX_BYTES)
        )

        has_offline_override = opts["path"] is not None
        payload: dict[str, Any] = {}
        should_read_stdin = stdin_text is not None or not has_offline_override
        if should_read_stdin:
            if stdin_text is None and opts["dry_run"] and hasattr(sys.stdin, "isatty") and sys.stdin.isatty():
                raw_stdin = "{}"
            else:
                raw_stdin = stdin_text if stdin_text is not None else sys.stdin.read()
            if not raw_stdin.strip():
                if not opts["dry_run"]:
                    _emit_diag("empty PostToolUse stdin", env=environ)
                _safe_write_line(sys.stdout, _dump_strict_json({}))
                return 0
            try:
                parsed = _load_strict_json(raw_stdin)
            except (ValueError, json.JSONDecodeError) as exc:
                _emit_diag(f"invalid PostToolUse stdin JSON ({exc})", env=environ)
                _safe_write_line(sys.stdout, _dump_strict_json({}))
                return 0
            if not isinstance(parsed, dict):
                _emit_diag("PostToolUse stdin JSON root must be an object", env=environ)
                _safe_write_line(sys.stdout, _dump_strict_json({}))
                return 0
            payload = parsed

        tool_call = payload.get("toolCall")
        if not isinstance(tool_call, dict):
            tool_call = {}
        tool_args = tool_call.get("args")
        if not isinstance(tool_args, dict):
            tool_args = {}

        if has_offline_override and not tool_call.get("name"):
            tool_name = "write_file"
        else:
            tool_name = str(tool_call.get("name") or "")

        raw_path_val = opts["path"]
        if raw_path_val is None:
            raw_path_val = tool_args.get("Path")
            if raw_path_val is None:
                raw_path_val = tool_args.get("path")
        raw_path = str(raw_path_val or "")

        top_error = payload.get("error")
        call_error = tool_call.get("error")
        error_text = ""
        if isinstance(top_error, str) and top_error.strip():
            error_text = top_error
        elif isinstance(call_error, str) and call_error.strip():
            error_text = call_error

        cwd = str(payload.get("cwd") or "")
        if not cwd and isinstance(payload.get("workspacePaths"), list) and payload["workspacePaths"]:
            cwd = str(payload["workspacePaths"][0] or "")
        if not cwd and has_offline_override:
            cwd = os.getcwd()

        result = evaluate_post_write(
            tool_name=tool_name,
            raw_path=raw_path,
            error_text=error_text,
            cwd=cwd,
            mode=mode,
            max_bytes=max_bytes,
            env=environ,
        )
        _safe_write_line(sys.stdout, _dump_strict_json(result))
        return 0
    except SystemExit as exc:
        code = exc.code
        return int(code) if isinstance(code, int) else (0 if code is None else 1)
    except BaseException as exc:
        if _is_broken_pipe_error(exc):
            _silence_broken_stdout()
            return 0
        if isinstance(exc, KeyboardInterrupt):
            return 130
        _emit_diag(f"unexpected error ({type(exc).__name__}: {exc})", env=environ)
        _safe_write_line(sys.stdout, _dump_strict_json({}))
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
