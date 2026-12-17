#!/usr/bin/env python3
"""PreToolUse (read_file) 読込規律ガード。

200 行超のソースコードやロックファイルの範囲未指定読込、および 250 行超の過大範囲読込を
`read_file` 実行前に機械検査し、既定の `clamp` モードでは範囲を自動クランプしつつ
`rg -n` によるピンポイント読込を案内する。環境変数 `SKILLS4AGY_READ_GUARD_MODE` で
`clamp` / `deny` / `ask` / `off` を切り替えられる。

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

CLI_NAME = "read_file_guard"
CLI_VERSION = "0.16.5"
CLI_KIND = "hook"

DEFAULT_MODE = "clamp"
VALID_MODES: frozenset[str] = frozenset({"deny", "clamp", "ask", "off"})
DEFAULT_MAX_BLIND_LINES = 200
DEFAULT_MAX_RANGE_SPAN = 250

ENV_MODE = "SKILLS4AGY_READ_GUARD_MODE"
ENV_MAX_BLIND_LINES = "SKILLS4AGY_READ_GUARD_MAX_BLIND_LINES"
ENV_MAX_RANGE_SPAN = "SKILLS4AGY_READ_GUARD_MAX_RANGE_SPAN"

READ_CHUNK_BYTES = 65_536
BINARY_PROBE_BYTES = 8_192
MAX_STDERR_SUMMARY_CHARS = 300

LOCK_BASENAMES: frozenset[str] = frozenset(
    {
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "cargo.lock",
        "poetry.lock",
        "uv.lock",
        "composer.lock",
        "gemfile.lock",
    }
)
LOCK_SUFFIXES: tuple[str, ...] = (".min.js", ".min.css", ".map", ".pb.go")

EXEMPT_BASENAMES: frozenset[str] = frozenset({"agents.md", "gemini.md", "skill.md"})
EXEMPT_SUFFIXES: tuple[str, ...] = (
    ".md",
    ".mdx",
    ".txt",
    ".rst",
    ".json",
    ".jsonc",
    ".toml",
    ".yaml",
    ".yml",
    ".xml",
    ".ini",
    ".cfg",
    ".conf",
    ".schema",
    ".env.example",
    ".env.sample",
    ".env.template",
)

MEDIA_BINARY_SUFFIXES: tuple[str, ...] = (
    ".png",
    ".jpg",
    ".jpeg",
    ".webp",
    ".gif",
    ".pdf",
    ".mp4",
    ".mp3",
    ".wav",
)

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
        "--end-line",
        "--help",
        "--max-blind-lines",
        "--max-range-span",
        "--mode",
        "--path",
        "--start-line",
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
    """Windows を含む終了時 flush で BrokenPipeError が再発しないよう stdout を devnull へ退避する。"""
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
    """絶対パスのアンカー（例: C:\\ や /）を返す。相対またはドライブ相対なら空文字。"""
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
    """アンカーから未正規化パス文字列の各実在コンポーネントを順に検査する。"""
    anchor = _path_anchor(path_str)
    if not anchor:
        return True
    if os.path.lexists(anchor) and _is_reparse_or_symlink(anchor):
        return True
    drive, tail = os.path.splitdrive(path_str)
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
    """正規化前後の両パスについて、アンカーから対象までの全実在コンポーネントにリパースポイントがないか検証する。"""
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


def _parse_positive_int(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value if value >= 1 else None
    if isinstance(value, str):
        s = value.strip()
        if s.isdigit():
            parsed = int(s)
            return parsed if parsed >= 1 else None
    return None


def _resolve_mode(env: dict[str, str], cli_mode: str | None) -> str:
    if cli_mode is not None:
        return cli_mode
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


def _is_system_generated_path(path_str: str) -> bool:
    norm = path_str.replace("\\", "/").lower()
    return "/.system_generated/" in norm


def classify_file(path_str: str) -> str:
    """対象パスを 'system_generated' | 'lock' | 'media' | 'exempt' | 'code' へ分類する。"""
    if _is_system_generated_path(path_str):
        return "system_generated"
    basename = os.path.basename(path_str).lower()
    if basename in LOCK_BASENAMES or basename.endswith(LOCK_SUFFIXES):
        return "lock"
    if basename.endswith(MEDIA_BINARY_SUFFIXES):
        return "media"
    if basename in EXEMPT_BASENAMES or basename.endswith(EXEMPT_SUFFIXES):
        return "exempt"
    return "code"


def _count_lines_capped(file_path: str, stop_at: int) -> tuple[int, bool, bool]:
    """64 KB チャンクで改行を数え、stop_at 行に到達した時点で早期打ち切りする。

    Returns:
        (line_count, reached_cap, is_binary)
    """
    newlines = 0
    total_bytes = 0
    last_byte_was_nl = False
    probed_binary = False

    with open(file_path, "rb") as fh:
        while True:
            chunk = fh.read(READ_CHUNK_BYTES)
            if not chunk:
                break
            if not probed_binary:
                probed_binary = True
                if b"\x00" in chunk[:BINARY_PROBE_BYTES]:
                    return 0, False, True
            total_bytes += len(chunk)
            newlines += chunk.count(b"\n")
            last_byte_was_nl = chunk.endswith(b"\n")
            if newlines >= stop_at or (newlines == stop_at - 1 and not last_byte_was_nl):
                return stop_at, True, False

    if total_bytes == 0:
        return 0, False, False
    lines = newlines + (0 if last_byte_was_nl else 1)
    return lines, lines >= stop_at, False


def _resolve_target_path(raw_path: str, cwd: str) -> tuple[str, str] | None:
    """(未正規化絶対パス, 正規化後絶対パス) を返す。解決不能なら None。"""
    cleaned = raw_path.strip()
    if not cleaned:
        return None
    if os.path.isabs(cleaned):
        return cleaned, os.path.abspath(cleaned)
    if cwd and cwd.strip():
        joined = os.path.join(cwd.strip(), cleaned)
        return joined, os.path.abspath(joined)
    return None


def _build_reason(
    *,
    violation: str,
    basename: str,
    max_blind_lines: int,
    max_range_span: int,
    start_line: int | None,
    end_line: int | None,
    mode: str,
) -> str:
    if violation == "lock_blind_read":
        detail = f"{basename} はロックファイルまたは生成物であり、範囲未指定の全文読込は禁止されています。"
    elif violation == "oversized_range_read":
        range_desc = (
            f"StartLine={start_line}, EndLine={end_line}"
            if start_line is not None and end_line is not None
            else (
                f"StartLine={start_line}（EndLine 省略）"
                if start_line is not None
                else f"EndLine={end_line}（StartLine 省略）"
            )
        )
        detail = (
            f"{basename} の指定範囲（{range_desc}）は実効 {max_range_span} 行超です（上限: {max_range_span} 行）。"
        )
    else:
        detail = (
            f"{basename} は {max_blind_lines} 行超のコードファイルです（盲目読込上限: {max_blind_lines} 行）。"
        )

    if mode == "clamp":
        return (
            f"[{violation}] {detail}"
            f"clamp モードにより読込範囲を自動制限しました。"
            f"続きが必要な場合は `rg -n \"<symbol>\" {basename}` で行番号を特定し、`StartLine` と `EndLine` を 200 行以内で指定してください。"
        )
    return (
        f"[{violation}] {detail}"
        f"先に `rg -n \"<symbol>\" {basename}` で行番号を特定し、`StartLine` と `EndLine` を 200 行以内で指定してください。"
    )


def evaluate_read_file(
    *,
    tool_name: str,
    raw_path: str,
    start_line: int | None,
    end_line: int | None,
    byte_offset: int | None,
    cwd: str = "",
    mode: str = DEFAULT_MODE,
    max_blind_lines: int = DEFAULT_MAX_BLIND_LINES,
    max_range_span: int = DEFAULT_MAX_RANGE_SPAN,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """read_file の PreToolUse 入力を評価し、応答辞書を返す。"""
    if mode == "off" or tool_name != "read_file":
        return {"decision": "allow"}

    resolved_pair = _resolve_target_path(raw_path, cwd)
    if resolved_pair is None:
        return {"decision": "allow"}
    raw_joined, resolved = resolved_pair

    if not os.path.lexists(resolved):
        return {"decision": "allow"}

    if _has_reparse_in_path_from_anchor(raw_joined):
        _emit_diag("refused to inspect symlink/reparse target path", env=env)
        return {"decision": "allow"}

    try:
        st = os.lstat(resolved)
    except OSError as exc:
        _emit_diag(f"failed to stat target path ({exc})", env=env)
        return {"decision": "allow"}

    if not stat.S_ISREG(st.st_mode):
        return {"decision": "allow"}

    if byte_offset is not None and byte_offset > 0:
        return {"decision": "allow"}

    category = classify_file(resolved)
    if category in ("system_generated", "media", "exempt"):
        return {"decision": "allow"}

    violation: str | None = None

    if category == "lock":
        if start_line is None and end_line is None:
            violation = "lock_blind_read"
        elif start_line is not None and end_line is not None:
            if end_line >= start_line and (end_line - start_line + 1) > max_range_span:
                try:
                    lines, _, is_binary = _count_lines_capped(resolved, start_line + max_range_span)
                except OSError as exc:
                    _emit_diag(f"failed to read lock file ({exc})", env=env)
                    return {"decision": "allow"}
                if not is_binary and (min(end_line, lines) - start_line + 1) > max_range_span:
                    violation = "oversized_range_read"
        elif start_line is not None:
            try:
                lines, _, is_binary = _count_lines_capped(resolved, start_line + max_range_span)
            except OSError as exc:
                _emit_diag(f"failed to read lock file ({exc})", env=env)
                return {"decision": "allow"}
            if not is_binary and (lines - start_line + 1) > max_range_span:
                violation = "oversized_range_read"
        else:
            assert end_line is not None
            if end_line > max_range_span:
                try:
                    lines, _, is_binary = _count_lines_capped(resolved, max_range_span + 1)
                except OSError as exc:
                    _emit_diag(f"failed to read lock file ({exc})", env=env)
                    return {"decision": "allow"}
                if not is_binary and min(end_line, lines) > max_range_span:
                    violation = "oversized_range_read"
    else:
        # category == "code"
        if start_line is not None and end_line is not None:
            if end_line >= start_line and (end_line - start_line + 1) > max_range_span:
                try:
                    lines, _, is_binary = _count_lines_capped(resolved, start_line + max_range_span)
                except OSError as exc:
                    _emit_diag(f"failed to read code file ({exc})", env=env)
                    return {"decision": "allow"}
                if not is_binary and (min(end_line, lines) - start_line + 1) > max_range_span:
                    violation = "oversized_range_read"
        elif start_line is not None:
            try:
                lines, _, is_binary = _count_lines_capped(resolved, start_line + max_range_span)
            except OSError as exc:
                _emit_diag(f"failed to read code file ({exc})", env=env)
                return {"decision": "allow"}
            if not is_binary and (lines - start_line + 1) > max_range_span:
                violation = "oversized_range_read"
        elif end_line is not None:
            if end_line > max_range_span:
                try:
                    lines, _, is_binary = _count_lines_capped(resolved, max_range_span + 1)
                except OSError as exc:
                    _emit_diag(f"failed to read code file ({exc})", env=env)
                    return {"decision": "allow"}
                if not is_binary and min(end_line, lines) > max_range_span:
                    violation = "oversized_range_read"
        else:
            try:
                lines, _, is_binary = _count_lines_capped(resolved, max_blind_lines + 1)
            except OSError as exc:
                _emit_diag(f"failed to read code file ({exc})", env=env)
                return {"decision": "allow"}
            if not is_binary and lines > max_blind_lines:
                violation = "blind_large_code_read"

    if violation is None:
        return {"decision": "allow"}

    basename = os.path.basename(resolved)
    reason = _build_reason(
        violation=violation,
        basename=basename,
        max_blind_lines=max_blind_lines,
        max_range_span=max_range_span,
        start_line=start_line,
        end_line=end_line,
        mode=mode,
    )

    if mode == "clamp":
        if start_line is None:
            clamp_end = max_range_span if violation == "oversized_range_read" else max_blind_lines
            overwrite = {"StartLine": 1, "EndLine": clamp_end}
        else:
            overwrite = {"StartLine": start_line, "EndLine": start_line + max_range_span - 1}
        return {"decision": "allow", "reason": reason, "overwrite": overwrite}
    if mode == "ask":
        return {"decision": "ask", "reason": reason}
    return {"decision": "deny", "reason": reason}


def build_arg_parser() -> Any:
    """CLI 引数パーサを構築する（ホットパス外でのみ argparse を遅延 import する）。"""
    import argparse

    parser = argparse.ArgumentParser(
        prog=CLI_NAME,
        description="PreToolUse (read_file) 読込規律ガード（200 行超盲目読込・過大範囲読込・ロックファイル保護）",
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
        help="オフライン検証用に判定結果 JSON を出力する",
    )
    parser.add_argument(
        "--mode",
        choices=sorted(VALID_MODES),
        default=None,
        help=f"動作モード（既定: {DEFAULT_MODE}、環境変数 {ENV_MODE} より優先）",
    )
    parser.add_argument(
        "--max-blind-lines",
        type=int,
        default=None,
        help=f"範囲未指定を許容するコード最大行数（既定: {DEFAULT_MAX_BLIND_LINES}）",
    )
    parser.add_argument(
        "--max-range-span",
        type=int,
        default=None,
        help=f"1 回の範囲指定で許容する最大行数幅（既定: {DEFAULT_MAX_RANGE_SPAN}）",
    )
    parser.add_argument(
        "--path",
        default=None,
        help="オフライン検証用に対象ファイルパスを指定する",
    )
    parser.add_argument(
        "--start-line",
        type=int,
        default=None,
        help="オフライン検証用に StartLine を指定する",
    )
    parser.add_argument(
        "--end-line",
        type=int,
        default=None,
        help="オフライン検証用に EndLine を指定する",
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
                "mode": None,
                "max_blind_lines": None,
                "max_range_span": None,
                "path": None,
                "start_line": None,
                "end_line": None,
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
            if opts["max_blind_lines"] is not None and opts["max_blind_lines"] < 1:
                parser.error("--max-blind-lines must be >= 1")
            if opts["max_range_span"] is not None and opts["max_range_span"] < 1:
                parser.error("--max-range-span must be >= 1")
            if opts["start_line"] is not None and opts["start_line"] < 1:
                parser.error("--start-line must be >= 1")
            if opts["end_line"] is not None and opts["end_line"] < 1:
                parser.error("--end-line must be >= 1")

        mode = _resolve_mode(environ, opts["mode"])
        max_blind_lines = (
            opts["max_blind_lines"]
            if opts["max_blind_lines"] is not None
            else _resolve_positive_env_int(environ, ENV_MAX_BLIND_LINES, DEFAULT_MAX_BLIND_LINES)
        )
        max_range_span = (
            opts["max_range_span"]
            if opts["max_range_span"] is not None
            else _resolve_positive_env_int(environ, ENV_MAX_RANGE_SPAN, DEFAULT_MAX_RANGE_SPAN)
        )

        has_offline_override = any(
            (
                opts["path"] is not None,
                opts["start_line"] is not None,
                opts["end_line"] is not None,
            )
        )

        payload: dict[str, Any] = {}
        should_read_stdin = stdin_text is not None or not has_offline_override
        if should_read_stdin:
            if stdin_text is None and opts["dry_run"] and hasattr(sys.stdin, "isatty") and sys.stdin.isatty():
                raw_stdin = "{}"
            else:
                raw_stdin = stdin_text if stdin_text is not None else sys.stdin.read()
            if not raw_stdin.strip():
                if not opts["dry_run"]:
                    _emit_diag("empty PreToolUse stdin", env=environ)
                _safe_write_line(sys.stdout, _dump_strict_json({"decision": "allow"}))
                return 0
            try:
                parsed = _load_strict_json(raw_stdin)
            except (ValueError, json.JSONDecodeError) as exc:
                _emit_diag(f"invalid PreToolUse stdin JSON ({exc})", env=environ)
                _safe_write_line(sys.stdout, _dump_strict_json({"decision": "allow"}))
                return 0
            if not isinstance(parsed, dict):
                _emit_diag("PreToolUse stdin JSON root must be an object", env=environ)
                _safe_write_line(sys.stdout, _dump_strict_json({"decision": "allow"}))
                return 0
            payload = parsed

        tool_call = payload.get("toolCall")
        if not isinstance(tool_call, dict):
            tool_call = {}
        tool_args = tool_call.get("args")
        if not isinstance(tool_args, dict):
            tool_args = {}

        if has_offline_override and not tool_call.get("name"):
            tool_name = "read_file"
        else:
            tool_name = str(tool_call.get("name") or "")

        raw_path = str(opts["path"] if opts["path"] is not None else (tool_args.get("Path") or ""))
        start_line = (
            opts["start_line"]
            if opts["start_line"] is not None
            else _parse_positive_int(tool_args.get("StartLine"))
        )
        end_line = (
            opts["end_line"]
            if opts["end_line"] is not None
            else _parse_positive_int(tool_args.get("EndLine"))
        )
        byte_offset = _parse_positive_int(tool_args.get("ByteOffset"))

        cwd = str(payload.get("cwd") or "")
        if not cwd and isinstance(payload.get("workspacePaths"), list) and payload["workspacePaths"]:
            cwd = str(payload["workspacePaths"][0] or "")
        if not cwd and has_offline_override:
            cwd = os.getcwd()

        result = evaluate_read_file(
            tool_name=tool_name,
            raw_path=raw_path,
            start_line=start_line,
            end_line=end_line,
            byte_offset=byte_offset,
            cwd=cwd,
            mode=mode,
            max_blind_lines=max_blind_lines,
            max_range_span=max_range_span,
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
        _safe_write_line(sys.stdout, _dump_strict_json({"decision": "allow"}))
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
