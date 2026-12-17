#!/usr/bin/env python3
"""PostToolUse (run_command) pr-review-watcher 自動登録・再開フック。

`gh pr create` 成功時に現在スレッド（`conversationId`）と解決済み PR を
`~/.gemini/config/sidecars/pr-review-watcher/manage.py` へ自動登録する。
無限ループ防止のため、`git push` 時の自動 `resume` は既定オフとし、
`SKILLS4AGY_PR_WATCHER_AUTO_RESUME_ON_PUSH=on` 指定時のみ有効化する。

ホットパス保護のため、トップレベルでは最小の標準ライブラリ（`errno`, `json`, `os`,
`re`, `sys`, `time`）のみを import し、対象外ツール・失敗時・対象外コマンド・Sidecar
無効時は外部プロセスを一切起動せず即座に `{}` を出力して終了コード `0` で終了する。
"""

from __future__ import annotations

import errno
import json
import os
import re
import sys
import time
from typing import Any

CLI_NAME = "auto_register_pr_watcher"
CLI_VERSION = "0.2.0"

ENV_AUTO_REGISTER = "SKILLS4AGY_PR_WATCHER_AUTO_REGISTER"
ENV_AUTO_RESUME_ON_PUSH = "SKILLS4AGY_PR_WATCHER_AUTO_RESUME_ON_PUSH"
ENV_GEMINI_CONFIG_DIR = "SKILLS4AGY_GEMINI_CONFIG_DIR"

DISABLED_VALUES: frozenset[str] = frozenset({"off", "0", "false", "no", "disabled"})
ENABLED_VALUES: frozenset[str] = frozenset({"on", "1", "true", "yes", "enabled"})

OVERALL_DEADLINE_SEC = 12.5
MIN_MANAGE_WRITE_BUDGET_SEC = 2.0
GH_TIMEOUT_SEC = 6.0
GIT_BRANCH_TIMEOUT_SEC = 2.0
MANAGE_TIMEOUT_SEC = 4.0
MAX_STDERR_SUMMARY_CHARS = 300

_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_SAFE_IDENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
_WIN_DRIVE_PATH_RE = re.compile(r"^[A-Za-z]:[\\/]")
_WIN_UNC_PATH_RE = re.compile(r"^\\\\[^\\]+")
_URL_CRED_RE = re.compile(r"(https?://)([^/\s]+)@")
_DYNAMIC_PATH_RE = re.compile(r"(\$\(|\$\{?|\`|%[A-Za-z0-9_]+%)")
_SHORT_COMBINED_FLAG_RE = re.compile(r"^-[A-Za-z]+$")
_HEREDOC_OPENER_RE = re.compile(
    r"(?<!<)<<(-?)(?!<)\s*(?:'([A-Za-z_][A-Za-z0-9_]*)'|\"([A-Za-z_][A-Za-z0-9_]*)\"|([A-Za-z_][A-Za-z0-9_]*))"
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

_GH_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "-R",
        "--repo",
        "--hostname",
        "-t",
        "--title",
        "-b",
        "--body",
        "-F",
        "--body-file",
        "-B",
        "--base",
        "-H",
        "--head",
        "-l",
        "--label",
        "-a",
        "--assignee",
        "-r",
        "--reviewer",
        "-m",
        "--milestone",
        "-p",
        "--project",
        "-T",
        "--template",
        "--recover",
    }
)
_GIT_PRE_VALUE_FLAGS: frozenset[str] = frozenset(
    {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--exec-path"}
)
_CD_COMMANDS: frozenset[str] = frozenset({"cd", "set-location", "sl", "pushd"})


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


def _is_broken_pipe_error(exc: BaseException) -> bool:
    if isinstance(exc, BrokenPipeError):
        return True
    if isinstance(exc, OSError):
        return exc.errno in (errno.EPIPE, errno.EINVAL) or getattr(exc, "winerror", None) == 232
    return False


def _silence_broken_stdout() -> None:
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


def _redact_secrets(text: str, *, env: dict[str, str] | None = None) -> str:
    """診断ログへ秘密情報（URL エンコード済み・URL 埋め込み認証含む）が露出しないようマスクする。"""
    environ = os.environ if env is None else env
    secret_values = tuple(
        val
        for env_name in _SECRET_ENV_NAMES
        if len(val := str(environ.get(env_name, ""))) >= 8
    )

    masked = text
    script_dir = os.path.dirname(os.path.abspath(__file__))
    if script_dir not in sys.path:
        sys.path.insert(0, script_dir)
    try:
        from decision1.decision_hygiene import BEARER_TOKEN_RE, mask_secrets

        masked = mask_secrets(
            masked,
            secrets=secret_values,
            extra_patterns=(BEARER_TOKEN_RE,),
        )
    except Exception:
        from urllib.parse import quote as url_quote

        for val in secret_values:
            masked = masked.replace(val, "[REDACTED]")
            quoted = url_quote(val, safe="")
            if quoted and quoted != val:
                masked = masked.replace(quoted, "[REDACTED]")
        for pattern in (
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?:\s+BLOCK)?-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?:\s+BLOCK)?-----",
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?:\s+BLOCK)?-----",
            r"AIza[0-9A-Za-z_-]{20,}",
            r"gh[pousr]_[A-Za-z0-9]{20,}",
            r"github_pat_[A-Za-z0-9_]{20,}",
            r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{20,}",
            r"AKIA[0-9A-Z]{16}",
            r"(?<![A-Za-z0-9_])cog_[A-Za-z0-9_-]{20,}",
            r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}",
        ):
            masked = re.sub(pattern, "[REDACTED]", masked)

    # 先に既知秘密値を置換してから、残る URL 埋め込み認証（`@` を含む値を含む）を除去する
    masked = _URL_CRED_RE.sub(r"\1[REDACTED]@", masked)

    if len(masked) > MAX_STDERR_SUMMARY_CHARS:
        masked = masked[: MAX_STDERR_SUMMARY_CHARS - 3] + "..."
    return masked


def _emit_diag(summary: str, *, env: dict[str, str] | None = None) -> None:
    one_line = " ".join(summary.splitlines()).strip()
    if not one_line:
        return
    safe = _redact_secrets(one_line, env=env)
    try:
        _safe_write_line(sys.stderr, f"[{CLI_NAME}] {safe}")
    except BaseException:
        pass


def _is_auto_register_enabled(env: dict[str, str]) -> bool:
    raw = str(env.get(ENV_AUTO_REGISTER, "")).strip().lower()
    return raw not in DISABLED_VALUES


def _is_push_resume_enabled(env: dict[str, str]) -> bool:
    raw = str(env.get(ENV_AUTO_RESUME_ON_PUSH, "")).strip().lower()
    return raw in ENABLED_VALUES


def _is_safe_identifier(value: str) -> bool:
    if not value or value in (".", ".."):
        return False
    return bool(_SAFE_IDENT_RE.match(value))


def _is_safe_conversation_id(value: str) -> bool:
    if not value or value.startswith("-"):
        return False
    return not any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _strip_herestrings(command: str) -> str:
    """PowerShell @'...'@ / @"..."@ と POSIX heredoc 本体を退避プレースホルダへ置換する。"""
    lines = command.splitlines(keepends=True)
    if not lines:
        return command

    mode: str | None = None
    ps_closer = "'@"
    heredoc_delim = ""
    heredoc_strip_tabs = False
    in_quote: str | None = None
    idx_counter = 0
    out_parts: list[str] = []

    for line in lines:
        line_no_eol = line.rstrip("\r\n")
        eol = line[len(line_no_eol) :]

        if mode == "ps_herestring":
            if line_no_eol.startswith(ps_closer) and (
                len(line_no_eol) == 2 or line_no_eol[2] in " \t;)],|}+"
            ):
                trailing = line_no_eol[2:]
                out_parts.append(f"'<HERESTRING_{idx_counter}>'{trailing}{eol}")
                idx_counter += 1
                mode = None
                in_quote = None
            continue

        if mode == "posix_heredoc":
            candidate = line_no_eol.lstrip("\t") if heredoc_strip_tabs else line_no_eol
            if candidate == heredoc_delim:
                mode = None
            continue

        i = 0
        n = len(line_no_eol)
        entered_ps_here = False
        buf: list[str] = []
        scan_chars: list[str] = []
        keep_quoted_for_heredoc = False
        while i < n:
            ch = line_no_eol[i]
            if in_quote == "'":
                if keep_quoted_for_heredoc:
                    scan_chars.append(ch)
                if ch == "'":
                    if i + 1 < n and line_no_eol[i + 1] == "'":
                        if keep_quoted_for_heredoc:
                            scan_chars.append(line_no_eol[i + 1])
                        i += 2
                        continue
                    in_quote = None
                    keep_quoted_for_heredoc = False
                i += 1
                continue
            if in_quote == '"':
                if keep_quoted_for_heredoc:
                    scan_chars.append(ch)
                if ch == "`" and i + 1 < n:
                    buf.append(line_no_eol[i + 1])
                    if keep_quoted_for_heredoc:
                        scan_chars.append(line_no_eol[i + 1])
                    i += 2
                    continue
                if ch == "\\" and i + 1 < n:
                    nxt = line_no_eol[i + 1]
                    if nxt == '"' and _should_treat_backslash_quote_as_escape(
                        buf, line_no_eol[i + 2 :]
                    ):
                        buf.append('"')
                        if keep_quoted_for_heredoc:
                            scan_chars.append('"')
                        i += 2
                        continue
                    if nxt == "\\":
                        buf.append("\\")
                        if keep_quoted_for_heredoc:
                            scan_chars.append("\\")
                        i += 2
                        continue
                if ch == '"':
                    in_quote = None
                    keep_quoted_for_heredoc = False
                    buf.clear()
                else:
                    buf.append(ch)
                i += 1
                continue

            if (
                eol
                and ch == "@"
                and i + 1 < n
                and line_no_eol[i + 1] in ("'", '"')
                and line_no_eol[i + 2 :].strip(" \t") == ""
                and (i == 0 or line_no_eol[i - 1] in " \t=(,;+")
            ):
                out_parts.append(line_no_eol[:i])
                ps_closer = f"{line_no_eol[i + 1]}@"
                mode = "ps_herestring"
                entered_ps_here = True
                break

            if ch in ("'", '"'):
                in_quote = ch
                buf.clear()
                scan_tail = "".join(scan_chars).rstrip(" \t")
                keep_quoted_for_heredoc = bool(
                    re.search(r"(?<!<)<<-?$", scan_tail)
                )
                scan_chars.append(ch if keep_quoted_for_heredoc else " ")
            else:
                scan_chars.append(ch)
            i += 1

        if entered_ps_here:
            continue

        if in_quote is None and eol:
            hd_match = _HEREDOC_OPENER_RE.search("".join(scan_chars))
            if hd_match is not None:
                heredoc_strip_tabs = bool(hd_match.group(1))
                heredoc_delim = hd_match.group(2) or hd_match.group(3) or hd_match.group(4) or ""
                if heredoc_delim:
                    mode = "posix_heredoc"

        out_parts.append(line)

    if mode is not None:
        return command
    return "".join(out_parts)


def _join_line_continuations(command: str) -> str:
    """単一引用外（二重引用内を含む）の行末 `\\` および PowerShell `` ` `` 行継続を結合する。"""
    out: list[str] = []
    in_single = False
    in_double = False
    double_buf: list[str] = []
    i = 0
    n = len(command)

    while i < n:
        ch = command[i]
        if in_single:
            out.append(ch)
            if ch == "'":
                if i + 1 < n and command[i + 1] == "'":
                    out.append(command[i + 1])
                    i += 2
                    continue
                in_single = False
            i += 1
            continue

        if in_double:
            if ch == "`" and i + 1 < n:
                if command[i + 1] == "\n":
                    out.append(" ")
                    double_buf.append(" ")
                    i += 2
                    continue
                if command[i + 1] == "\r" and i + 2 < n and command[i + 2] == "\n":
                    out.append(" ")
                    double_buf.append(" ")
                    i += 3
                    continue
                out.append(ch)
                out.append(command[i + 1])
                double_buf.append(command[i + 1])
                i += 2
                continue
            if ch == "\\" and i + 1 < n:
                if command[i + 1] == "\n":
                    out.append(" ")
                    double_buf.append(" ")
                    i += 2
                    continue
                if command[i + 1] == "\r" and i + 2 < n and command[i + 2] == "\n":
                    out.append(" ")
                    double_buf.append(" ")
                    i += 3
                    continue
                if command[i + 1] == '"' and _should_treat_backslash_quote_as_escape(
                    double_buf, command[i + 2 :]
                ):
                    out.append(ch)
                    out.append('"')
                    double_buf.append('"')
                    i += 2
                    continue
                if command[i + 1] == "\\":
                    out.append(ch)
                    out.append("\\")
                    double_buf.append("\\")
                    i += 2
                    continue
            if ch == '"':
                in_double = False
                double_buf.clear()
            else:
                double_buf.append(ch)
            out.append(ch)
            i += 1
            continue

        if ch == "`" and i + 1 < n:
            if command[i + 1] == "\n":
                out.append(" ")
                i += 2
                continue
            if command[i + 1] == "\r" and i + 2 < n and command[i + 2] == "\n":
                out.append(" ")
                i += 3
                continue
            out.append(ch)
            out.append(command[i + 1])
            i += 2
            continue

        if ch == "\\" and i + 1 < n:
            if command[i + 1] == "\n":
                out.append(" ")
                i += 2
                continue
            if command[i + 1] == "\r" and i + 2 < n and command[i + 2] == "\n":
                out.append(" ")
                i += 3
                continue

        if ch == "'":
            in_single = True
            out.append(ch)
            i += 1
            continue
        if ch == '"':
            in_double = True
            double_buf.clear()
            out.append(ch)
            i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def _should_treat_backslash_quote_as_escape(buf: list[str], tail: str) -> bool:
    """二重引用内の `\\"` が POSIX エスケープか Windows 末尾バックスラッシュパスかを判定する。"""
    current = "".join(buf)
    if _WIN_DRIVE_PATH_RE.match(current) or current.startswith("\\\\"):
        return False
    if tail[:1] in ("", " ", "\t", ";", "&", "|", "\r", "\n"):
        # 後ろに閉じ二重引用符が存在しない場合、Windows 相対パス末尾 `\"` とみなす
        if '"' not in tail:
            return False
    return True


def _split_command_segments(command_line: str) -> list[list[str]]:
    """ヒアストリング・行継続・PowerShell/POSIX クォートを考慮してセグメント分割する。"""
    normalized = _join_line_continuations(_strip_herestrings(command_line))
    segments: list[list[str]] = []
    current_seg: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(normalized)

    def flush_token() -> None:
        if buf:
            current_seg.append("".join(buf))
            buf.clear()

    def flush_segment() -> None:
        flush_token()
        if current_seg:
            segments.append(list(current_seg))
            current_seg.clear()

    while i < n:
        ch = normalized[i]
        if in_single:
            if ch == "'":
                if i + 1 < n and normalized[i + 1] == "'":
                    buf.append("'")
                    i += 2
                    continue
                in_single = False
            else:
                buf.append(ch)
            i += 1
            continue

        if in_double:
            if ch == "`" and i + 1 < n:
                buf.append(normalized[i + 1])
                i += 2
                continue
            if ch == "\\" and i + 1 < n:
                nxt = normalized[i + 1]
                if nxt == '"' and _should_treat_backslash_quote_as_escape(buf, normalized[i + 2 :]):
                    buf.append('"')
                    i += 2
                    continue
                if nxt == "\\":
                    buf.append("\\")
                    i += 2
                    continue
            if ch == '"':
                if i + 1 < n and normalized[i + 1] == '"':
                    # `""` が空文字終端（例: `$env:GH_PAGER=""`）か内部エスケープかを保つためそのまま閉じる
                    in_double = False
                    i += 1
                    continue
                in_double = False
            else:
                buf.append(ch)
            i += 1
            continue

        if ch == "'":
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            i += 1
            continue

        if ch == "`" and i + 1 < n:
            buf.append(normalized[i + 1])
            i += 2
            continue

        if ch in (" ", "\t"):
            flush_token()
            i += 1
            continue

        if ch in ("\r", "\n", ";"):
            flush_segment()
            i += 1
            continue

        if ch == "|":
            flush_segment()
            if i + 1 < n and normalized[i + 1] == "|":
                i += 2
            else:
                i += 1
            continue

        if ch == "&":
            prev_ch = normalized[i - 1] if i > 0 else ""
            if prev_ch in (">", "<"):
                buf.append(ch)
                i += 1
                continue
            flush_segment()
            if i + 1 < n and normalized[i + 1] == "&":
                i += 2
            else:
                i += 1
            continue

        buf.append(ch)
        i += 1

    flush_segment()
    return segments


def _strip_leading_wrappers(tokens: list[str]) -> tuple[list[str], str | None, bool, bool]:
    """先頭の環境変数代入・`env`・`command` 修飾を剥ぐ。

    Returns:
        (remaining_tokens, chdir_from_env, chdir_ambiguous, non_exec_query)
    """
    idx = 0
    n = len(tokens)
    env_chdir: str | None = None
    env_ambiguous = False

    while idx < n:
        tok = tokens[idx]
        low = tok.lower()
        if low == "command":
            idx += 1
            while idx < n and tokens[idx].startswith("-"):
                flag = tokens[idx]
                idx += 1
                if flag in ("-v", "-V"):
                    return [], env_chdir, env_ambiguous, True
                if flag == "--":
                    break
            continue
        if low == "env":
            idx += 1
            while idx < n:
                etok = tokens[idx]
                if etok == "--":
                    idx += 1
                    break
                if etok in ("-u", "--unset", "-S", "--split-string"):
                    idx += 2
                    continue
                if etok in ("-C", "--chdir"):
                    if idx + 1 < n:
                        env_chdir = tokens[idx + 1]
                    else:
                        env_ambiguous = True
                    idx += 2
                    continue
                if etok.startswith("--chdir="):
                    env_chdir = etok.split("=", 1)[1]
                    idx += 1
                    continue
                if etok.startswith("-C") and len(etok) > 2:
                    env_chdir = etok[2:]
                    idx += 1
                    continue
                if etok.startswith("-") or _ENV_ASSIGN_RE.match(etok):
                    idx += 1
                    continue
                break
            continue
        if _ENV_ASSIGN_RE.match(tok):
            idx += 1
            continue
        if low.startswith("$env:"):
            if "=" in tok:
                idx += 1
                continue
            if idx + 2 < n and tokens[idx + 1] == "=":
                idx += 3
                continue
            break
        break
    return tokens[idx:], env_chdir, env_ambiguous, False


def _command_basename(token: str) -> str:
    base = token.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if base.endswith(".exe"):
        base = base[:-4]
    return base


def _is_windows_path(path: str) -> bool:
    return bool(_WIN_DRIVE_PATH_RE.match(path) or _WIN_UNC_PATH_RE.match(path) or "\\" in path)


def _resolve_dir_step(base_cwd: str, target: str) -> tuple[str, bool]:
    """静的な相対・絶対パスを base_cwd 基準で解決する。変数展開等があれば (base_cwd, True)。"""
    cleaned = target.strip()
    if not cleaned or _DYNAMIC_PATH_RE.search(cleaned):
        return base_cwd, True
    if cleaned.startswith("~"):
        cleaned = os.path.expanduser(cleaned)
        if _DYNAMIC_PATH_RE.search(cleaned):
            return base_cwd, True

    if _is_windows_path(base_cwd) or _is_windows_path(cleaned):
        import ntpath

        win_cleaned = cleaned.replace("/", "\\")
        if ntpath.isabs(win_cleaned) or _WIN_DRIVE_PATH_RE.match(win_cleaned):
            return ntpath.normpath(win_cleaned), False
        return ntpath.normpath(ntpath.join(base_cwd.replace("/", "\\"), win_cleaned)), False

    import posixpath

    if posixpath.isabs(cleaned):
        return posixpath.normpath(cleaned), False
    return posixpath.normpath(posixpath.join(base_cwd, cleaned)), False


def _extract_cd_target(args: list[str]) -> tuple[str | None, bool]:
    i = 0
    n = len(args)
    while i < n:
        tok = args[i]
        low = tok.lower()
        if low in ("/d", "-passthru"):
            i += 1
            continue
        if low in ("-path", "-literalpath"):
            if i + 1 < n:
                return args[i + 1], False
            return None, True
        if low.startswith("-path:") or low.startswith("-literalpath:"):
            return tok.split(":", 1)[1], False
        if tok == "-":
            return None, True
        if tok.startswith("-"):
            i += 1
            continue
        return tok, False
    return None, True


def _match_gh_pr_create(args: list[str]) -> tuple[bool, str | None, str | None]:
    """`gh pr create` 呼び出しを判定し、(matched, repo_arg, head_arg) を返す。"""
    positionals: list[str] = []
    repo_arg: str | None = None
    head_arg: str | None = None
    saw_repo_flag = False
    saw_head_flag = False
    i = 0
    n = len(args)
    while i < n:
        tok = args[i]
        if tok in ("-h", "--help", "--dry-run", "-w", "--web"):
            return False, None, None
        if tok in ("-R", "--repo"):
            saw_repo_flag = True
            if i + 1 < n:
                repo_arg = args[i + 1].strip()
            i += 2
            continue
        if tok.startswith("--repo="):
            saw_repo_flag = True
            repo_arg = tok.split("=", 1)[1].strip()
            i += 1
            continue
        if tok.startswith("-R") and len(tok) > 2:
            saw_repo_flag = True
            repo_arg = tok[2:].strip()
            i += 1
            continue
        if tok in ("-H", "--head"):
            saw_head_flag = True
            if i + 1 < n:
                head_arg = args[i + 1].strip()
            i += 2
            continue
        if tok.startswith("--head="):
            saw_head_flag = True
            head_arg = tok.split("=", 1)[1].strip()
            i += 1
            continue
        if tok.startswith("-H") and len(tok) > 2:
            saw_head_flag = True
            head_arg = tok[2:].strip()
            i += 1
            continue
        if tok in _GH_VALUE_FLAGS:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        positionals.append(tok)
        i += 1

    if len(positionals) >= 2 and positionals[0] == "pr" and positionals[1] == "create":
        if saw_repo_flag and (not repo_arg or repo_arg.startswith("-")):
            return False, None, None
        if saw_head_flag and (
            not head_arg or head_arg.startswith("-") or any(ch.isspace() for ch in head_arg)
        ):
            return False, None, None
        return True, repo_arg, head_arg
    return False, None, None


def _match_git_push(args: list[str]) -> tuple[bool, list[str]]:
    """`git [-C dir] push`（非削除・非 dry-run）を判定し、(matched, c_dirs) を返す。"""
    i = 0
    n = len(args)
    c_dirs: list[str] = []
    subcommand: str | None = None
    while i < n:
        tok = args[i]
        if tok == "-C":
            if i + 1 < n:
                c_dirs.append(args[i + 1])
            i += 2
            continue
        if tok.startswith("-C") and len(tok) > 2:
            c_dirs.append(tok[2:])
            i += 1
            continue
        if tok in _GIT_PRE_VALUE_FLAGS:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        subcommand = tok
        i += 1
        break

    if subcommand != "push":
        return False, c_dirs

    positionals: list[str] = []
    j = i
    while j < n:
        rest = args[j]
        if rest in ("-h", "--help", "-n", "--dry-run", "-d", "--delete"):
            return False, c_dirs
        if _SHORT_COMBINED_FLAG_RE.match(rest) and any(ch in rest[1:] for ch in ("n", "d", "h")):
            return False, c_dirs
        if rest in ("-o", "--push-option", "--repo", "--receive-pack", "--exec"):
            j += 2
            continue
        if rest.startswith("-"):
            j += 1
            continue
        positionals.append(rest)
        j += 1

    # remote 以降の refspec が `:<branch>`（削除 push）なら対象外
    for refspec in positionals[1:]:
        if refspec.startswith(":"):
            return False, c_dirs
    return True, c_dirs


def _detect_trigger_action(
    command_line: str,
    *,
    allow_push_resume: bool,
    initial_cwd: str = "",
) -> tuple[str, str | None, str | None, str, bool] | None:
    """CommandLine からトリガー操作を検出し、(action, repo_arg, head_arg, effective_cwd, cwd_ambiguous) を返す。"""
    current_cwd = initial_cwd
    cwd_ambiguous = False
    push_candidate: tuple[str, str | None, str | None, str, bool] | None = None

    for raw_seg in _split_command_segments(command_line):
        seg, env_chdir, env_ambig, non_exec = _strip_leading_wrappers(raw_seg)
        if non_exec or not seg:
            continue

        seg_cwd = current_cwd
        seg_ambig = cwd_ambiguous or env_ambig
        if env_chdir is not None and not seg_ambig:
            seg_cwd, step_ambig = _resolve_dir_step(seg_cwd, env_chdir)
            seg_ambig = seg_ambig or step_ambig

        cmd = _command_basename(seg[0])
        if cmd in _CD_COMMANDS:
            target, cd_ambig = _extract_cd_target(seg[1:])
            if cd_ambig or target is None:
                cwd_ambiguous = True
            elif not cwd_ambiguous:
                current_cwd, step_ambig = _resolve_dir_step(current_cwd, target)
                cwd_ambiguous = cwd_ambiguous or step_ambig
            continue
        if cmd == "popd":
            cwd_ambiguous = True
            continue

        if cmd == "gh":
            matched, repo_arg, head_arg = _match_gh_pr_create(seg[1:])
            if matched:
                return ("create", repo_arg, head_arg, seg_cwd, seg_ambig)
        elif cmd == "git" and allow_push_resume:
            matched, c_dirs = _match_git_push(seg[1:])
            if matched:
                push_cwd = seg_cwd
                push_ambig = seg_ambig
                for c_dir in c_dirs:
                    if push_ambig:
                        break
                    push_cwd, step_ambig = _resolve_dir_step(push_cwd, c_dir)
                    push_ambig = push_ambig or step_ambig
                push_candidate = ("push", None, None, push_cwd, push_ambig)

    return push_candidate


def _resolve_gemini_config_dir(env: dict[str, str]) -> str:
    explicit = str(env.get(ENV_GEMINI_CONFIG_DIR, "")).strip()
    if explicit:
        return explicit
    home = str(env.get("HOME") or env.get("USERPROFILE") or "").strip()
    if not home:
        home = os.path.expanduser("~")
    return os.path.join(home, ".gemini", "config")


def _resolve_sidecar_manage_py(env: dict[str, str]) -> str | None:
    """manage.py 実在と sidecars.pr-review-watcher.enabled == True（BOM 許容）を確認する。"""
    config_dir = _resolve_gemini_config_dir(env)
    manage_py = os.path.join(config_dir, "sidecars", "pr-review-watcher", "manage.py")
    if not os.path.isfile(manage_py):
        return None
    config_json = os.path.join(config_dir, "config.json")
    if not os.path.isfile(config_json):
        return None
    try:
        with open(config_json, "r", encoding="utf-8-sig") as fp:
            config_data = json.load(fp)
    except (OSError, ValueError) as exc:
        _emit_diag(f"failed to parse config.json ({exc})", env=env)
        return None
    if not isinstance(config_data, dict):
        return None
    sidecars = config_data.get("sidecars")
    if not isinstance(sidecars, dict):
        return None
    watcher_cfg = sidecars.get("pr-review-watcher")
    if not isinstance(watcher_cfg, dict):
        return None
    if watcher_cfg.get("enabled") is not True:
        return None
    return manage_py


def _parse_owner_repo_from_pr_url(url: str) -> tuple[str, str] | None:
    from urllib.parse import urlsplit

    if not url:
        return None
    parts = [p for p in urlsplit(url.strip()).path.split("/") if p]
    if len(parts) >= 4 and parts[-2] == "pull":
        owner, repo = parts[-4], parts[-3]
        if _is_safe_identifier(owner) and _is_safe_identifier(repo):
            return owner, repo
    return None


def _parse_owner_repo_from_spec(spec: str) -> tuple[str, str] | None:
    from urllib.parse import urlsplit

    cleaned = spec.strip()
    if not cleaned:
        return None
    if "://" in cleaned:
        cleaned = urlsplit(cleaned).path
    elif ":" in cleaned and not cleaned.startswith("/"):
        # SCP/SSH 形式（例: git@github.com:owner/repo.git）
        cleaned = cleaned.split(":", 1)[1]
    cleaned = cleaned.strip("/")
    if cleaned.endswith(".git"):
        cleaned = cleaned[:-4]
    parts = [p for p in cleaned.split("/") if p]
    if len(parts) >= 2:
        owner, repo = parts[-2], parts[-1]
        if _is_safe_identifier(owner) and _is_safe_identifier(repo):
            return owner, repo
    return None


def _parse_owner_repo_from_base_repo(base_repo: Any) -> tuple[str, str] | None:
    if not isinstance(base_repo, dict):
        return None
    name_with_owner = base_repo.get("nameWithOwner")
    if isinstance(name_with_owner, str):
        parsed = _parse_owner_repo_from_spec(name_with_owner)
        if parsed is not None:
            return parsed
    owner_obj = base_repo.get("owner")
    owner = owner_obj.get("login") if isinstance(owner_obj, dict) else owner_obj
    repo = base_repo.get("name")
    if isinstance(owner, str) and isinstance(repo, str):
        o_clean = owner.strip()
        r_clean = repo.strip()
        if _is_safe_identifier(o_clean) and _is_safe_identifier(r_clean):
            return o_clean, r_clean
    return None


def _remaining_timeout(deadline: float, step_cap: float) -> float | None:
    remaining = deadline - time.monotonic()
    if remaining <= 0.1:
        return None
    return min(step_cap, remaining)


def _run_external(
    cmd: list[str],
    *,
    cwd: str | None,
    timeout_sec: float,
    env: dict[str, str],
) -> Any:
    import subprocess

    return subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_sec,
        check=False,
    )


def _resolve_git_branch(
    cwd: str,
    *,
    env: dict[str, str],
    deadline: float,
) -> str | None:
    import subprocess

    timeout = _remaining_timeout(deadline, GIT_BRANCH_TIMEOUT_SEC)
    if timeout is None:
        return None
    try:
        res = _run_external(
            ["git", "branch", "--show-current"],
            cwd=cwd,
            timeout_sec=timeout,
            env=env,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        _emit_diag(f"git branch --show-current failed ({type(exc).__name__}: {exc})", env=env)
        return None
    if res.returncode != 0:
        return None
    branch = res.stdout.strip()
    if not branch or branch.startswith("-") or any(ch.isspace() for ch in branch):
        return None
    return branch


def _resolve_open_pr(
    cwd: str,
    repo_arg: str | None,
    head_arg: str | None,
    *,
    env: dict[str, str],
    deadline: float,
) -> tuple[str, str, int] | None:
    """`gh pr view`（および必要時のフォールバック）で OPEN な PR の (owner, repo, pr_num) を解決する。"""
    import subprocess

    selector: str | None = None
    if head_arg:
        if ":" in head_arg:
            head_owner, head_branch = head_arg.split(":", 1)
            if not head_owner or not head_branch or head_branch.startswith("-"):
                return None
            base_owner = None
            if repo_arg:
                parsed_repo = _parse_owner_repo_from_spec(repo_arg)
                if parsed_repo is not None:
                    base_owner = parsed_repo[0]
            if base_owner and head_owner.lower() == base_owner.lower():
                selector = head_branch
            else:
                selector = head_arg
        else:
            selector = head_arg
        if not selector or selector.startswith("-"):
            return None
    elif repo_arg:
        selector = _resolve_git_branch(cwd, env=env, deadline=deadline)
        if not selector:
            _emit_diag("cannot resolve PR with -R without branch selector", env=env)
            return None

    gh_cmd = ["gh", "pr", "view"]
    if selector:
        gh_cmd.append(selector)
    gh_cmd.extend(["--json", "number,url,state"])
    if repo_arg:
        gh_cmd.extend(["-R", repo_arg])

    timeout = _remaining_timeout(deadline, GH_TIMEOUT_SEC)
    if timeout is None:
        _emit_diag("deadline exceeded before gh pr view", env=env)
        return None

    try:
        res = _run_external(gh_cmd, cwd=cwd, timeout_sec=timeout, env=env)
    except (OSError, subprocess.SubprocessError) as exc:
        _emit_diag(f"gh pr view failed ({type(exc).__name__}: {exc})", env=env)
        return None

    if res.returncode != 0:
        err_msg = (res.stderr or res.stdout or "").strip()
        _emit_diag(f"gh pr view exited {res.returncode}: {err_msg}", env=env)
        return None

    try:
        pr_data = json.loads(res.stdout)
    except ValueError as exc:
        _emit_diag(f"gh pr view returned invalid JSON ({exc})", env=env)
        return None

    if not isinstance(pr_data, dict):
        _emit_diag("gh pr view returned non-object JSON", env=env)
        return None

    state = str(pr_data.get("state") or "").strip().upper()
    if state != "OPEN":
        return None

    raw_num = pr_data.get("number")
    if isinstance(raw_num, bool):
        return None
    try:
        pr_num = int(raw_num)
    except (TypeError, ValueError):
        _emit_diag("gh pr view missing valid PR number", env=env)
        return None
    if pr_num <= 0:
        return None

    owner_repo = _parse_owner_repo_from_pr_url(str(pr_data.get("url") or ""))
    if owner_repo is None:
        owner_repo = _parse_owner_repo_from_base_repo(pr_data.get("baseRepository"))
    if owner_repo is None and repo_arg:
        owner_repo = _parse_owner_repo_from_spec(repo_arg)
    if owner_repo is None:
        repo_timeout = _remaining_timeout(deadline, GH_TIMEOUT_SEC)
        if repo_timeout is None:
            _emit_diag("deadline exceeded before gh repo view", env=env)
            return None
        repo_cmd = ["gh", "repo", "view", "--json", "owner,name"]
        if repo_arg:
            repo_cmd.extend(["-R", repo_arg])
        try:
            repo_res = _run_external(repo_cmd, cwd=cwd, timeout_sec=repo_timeout, env=env)
        except (OSError, subprocess.SubprocessError) as exc:
            _emit_diag(f"gh repo view failed ({type(exc).__name__}: {exc})", env=env)
            return None
        if repo_res.returncode != 0:
            _emit_diag(f"gh repo view exited {repo_res.returncode}", env=env)
            return None
        try:
            repo_data = json.loads(repo_res.stdout)
        except ValueError as exc:
            _emit_diag(f"gh repo view returned invalid JSON ({exc})", env=env)
            return None
        owner_repo = _parse_owner_repo_from_base_repo(repo_data)

    if owner_repo is None:
        _emit_diag("failed to resolve repository owner/repo for PR", env=env)
        return None

    return owner_repo[0], owner_repo[1], pr_num


def _register_pr(
    manage_py: str,
    owner: str,
    repo: str,
    pr_num: int,
    conversation_id: str,
    *,
    env: dict[str, str],
    deadline: float,
) -> None:
    import subprocess

    remaining = deadline - time.monotonic()
    if remaining < MIN_MANAGE_WRITE_BUDGET_SEC:
        _emit_diag("insufficient remaining deadline before manage.py add", env=env)
        return

    cmd = [
        sys.executable,
        manage_py,
        "add",
        f"--owner={owner}",
        f"--repo={repo}",
        f"--pr={pr_num}",
        f"--conversation-id={conversation_id}",
    ]
    try:
        res = _run_external(
            cmd,
            cwd=None,
            timeout_sec=min(MANAGE_TIMEOUT_SEC, remaining),
            env=env,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        _emit_diag(f"manage.py add failed ({type(exc).__name__}: {exc})", env=env)
        return
    if res.returncode != 0:
        err_msg = (res.stderr or res.stdout or "").strip()
        _emit_diag(f"manage.py add exited {res.returncode}: {err_msg}", env=env)


def _resume_stopped_pr_if_needed(
    manage_py: str,
    owner: str,
    repo: str,
    pr_num: int,
    *,
    env: dict[str, str],
    deadline: float,
) -> None:
    import subprocess

    list_timeout = _remaining_timeout(deadline, MANAGE_TIMEOUT_SEC)
    if list_timeout is None:
        _emit_diag("deadline exceeded before manage.py list", env=env)
        return

    list_cmd = [sys.executable, manage_py, "list", "--json"]
    try:
        list_res = _run_external(list_cmd, cwd=None, timeout_sec=list_timeout, env=env)
    except (OSError, subprocess.SubprocessError) as exc:
        _emit_diag(f"manage.py list failed ({type(exc).__name__}: {exc})", env=env)
        return
    if list_res.returncode != 0:
        _emit_diag(f"manage.py list exited {list_res.returncode}", env=env)
        return
    try:
        rows = json.loads(list_res.stdout)
    except ValueError as exc:
        _emit_diag(f"manage.py list returned invalid JSON ({exc})", env=env)
        return
    if not isinstance(rows, list):
        return

    expected_target = f"{owner}/{repo}#{pr_num}".lower()
    matched_row = next(
        (
            row
            for row in rows
            if isinstance(row, dict)
            and str(row.get("target") or "").strip().lower() == expected_target
        ),
        None,
    )
    if matched_row is None or matched_row.get("stopped") is not True:
        return

    remaining = deadline - time.monotonic()
    if remaining < MIN_MANAGE_WRITE_BUDGET_SEC:
        _emit_diag("insufficient remaining deadline before manage.py resume", env=env)
        return

    resume_cmd = [
        sys.executable,
        manage_py,
        "resume",
        f"--owner={owner}",
        f"--repo={repo}",
        f"--pr={pr_num}",
        "--reset-rounds",
    ]
    try:
        res = _run_external(
            resume_cmd,
            cwd=None,
            timeout_sec=min(MANAGE_TIMEOUT_SEC, remaining),
            env=env,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        _emit_diag(f"manage.py resume failed ({type(exc).__name__}: {exc})", env=env)
        return
    if res.returncode != 0:
        err_msg = (res.stderr or res.stdout or "").strip()
        _emit_diag(f"manage.py resume exited {res.returncode}: {err_msg}", env=env)


def _extract_failure_indicator(
    payload: dict[str, Any],
    tool_call: dict[str, Any],
    tool_args: dict[str, Any],
) -> bool:
    for candidate in (payload.get("error"), tool_call.get("error")):
        if isinstance(candidate, str) and candidate.strip():
            return True
        if candidate is not None and not isinstance(candidate, str) and bool(candidate):
            return True
    for code in (payload.get("exitCode"), tool_call.get("exitCode")):
        if isinstance(code, int) and not isinstance(code, bool) and code != 0:
            return True
    if tool_args.get("IsBackground") is True or tool_args.get("isBackground") is True:
        return True
    return False


def _resolve_initial_cwd(payload: dict[str, Any], tool_args: dict[str, Any]) -> str:
    for candidate in (
        tool_args.get("Cwd"),
        tool_args.get("cwd"),
        payload.get("cwd"),
    ):
        if isinstance(candidate, str) and candidate.strip():
            return candidate.strip()
    ws = payload.get("workspacePaths")
    if isinstance(ws, list) and ws:
        first = ws[0]
        if isinstance(first, str) and first.strip():
            return first.strip()
    return ""


def process_hook_payload(
    payload: dict[str, Any],
    *,
    env: dict[str, str],
    deadline: float | None = None,
) -> dict[str, Any]:
    """PostToolUse ペイロードを評価し、必要時のみ pr-review-watcher へ登録/再開する。"""
    if not _is_auto_register_enabled(env):
        return {}

    tool_call = payload.get("toolCall")
    if not isinstance(tool_call, dict):
        return {}
    if str(tool_call.get("name") or "") != "run_command":
        return {}

    tool_args = tool_call.get("args")
    if not isinstance(tool_args, dict):
        return {}

    if _extract_failure_indicator(payload, tool_call, tool_args):
        return {}

    raw_conv_id = payload.get("conversationId")
    if not isinstance(raw_conv_id, str):
        return {}
    conversation_id = raw_conv_id.strip()
    if not _is_safe_conversation_id(conversation_id):
        return {}

    initial_cwd = _resolve_initial_cwd(payload, tool_args)
    if not initial_cwd:
        return {}

    command_line = (
        tool_args.get("CommandLine")
        or tool_args.get("commandLine")
        or tool_args.get("command")
    )
    if not isinstance(command_line, str) or not command_line.strip():
        return {}

    action_info = _detect_trigger_action(
        command_line,
        allow_push_resume=_is_push_resume_enabled(env),
        initial_cwd=initial_cwd,
    )
    if action_info is None:
        return {}

    action, repo_arg, head_arg, effective_cwd, cwd_ambiguous = action_info
    if cwd_ambiguous and not repo_arg:
        _emit_diag("ambiguous directory change without --repo; skipping", env=env)
        return {}

    manage_py = _resolve_sidecar_manage_py(env)
    if manage_py is None:
        return {}

    effective_deadline = (
        deadline if deadline is not None else time.monotonic() + OVERALL_DEADLINE_SEC
    )
    pr_info = _resolve_open_pr(
        effective_cwd,
        repo_arg,
        head_arg,
        env=env,
        deadline=effective_deadline,
    )
    if pr_info is None:
        return {}

    owner, repo, pr_num = pr_info
    if action == "create":
        _register_pr(
            manage_py,
            owner,
            repo,
            pr_num,
            conversation_id,
            env=env,
            deadline=effective_deadline,
        )
    elif action == "push":
        _resume_stopped_pr_if_needed(
            manage_py,
            owner,
            repo,
            pr_num,
            env=env,
            deadline=effective_deadline,
        )

    return {}


def main(
    *,
    env: dict[str, str] | None = None,
    stdin_text: str | None = None,
) -> int:
    _configure_utf8_stdio()
    environ = dict(os.environ) if env is None else env
    deadline = time.monotonic() + OVERALL_DEADLINE_SEC

    try:
        if not _is_auto_register_enabled(environ):
            _safe_write_line(sys.stdout, "{}")
            return 0

        raw_stdin = stdin_text if stdin_text is not None else sys.stdin.read()
        if not raw_stdin.strip():
            _safe_write_line(sys.stdout, "{}")
            return 0

        try:
            parsed = json.loads(raw_stdin)
        except ValueError as exc:
            _emit_diag(f"invalid PostToolUse stdin JSON ({exc})", env=environ)
            _safe_write_line(sys.stdout, "{}")
            return 0

        if not isinstance(parsed, dict):
            _emit_diag("PostToolUse stdin JSON root must be an object", env=environ)
            _safe_write_line(sys.stdout, "{}")
            return 0

        result = process_hook_payload(parsed, env=environ, deadline=deadline)
        _safe_write_line(sys.stdout, json.dumps(result, ensure_ascii=False))
        return 0
    except BaseException as exc:
        if _is_broken_pipe_error(exc):
            _silence_broken_stdout()
            return 0
        if isinstance(exc, KeyboardInterrupt):
            return 130
        _emit_diag(f"unexpected error ({type(exc).__name__}: {exc})", env=environ)
        _safe_write_line(sys.stdout, "{}")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
