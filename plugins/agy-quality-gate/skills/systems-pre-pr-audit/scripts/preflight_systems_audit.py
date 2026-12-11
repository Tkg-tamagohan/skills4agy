#!/usr/bin/env python3
"""systems-pre-pr-audit 向け決定論的静的プリフライト CLI。

常駐システムと複数モジュール境界の PR 前監査において、以下の 3 カテゴリを
決定論的なヒューリスティック候補として抽出する（断定は行わず、実コード裏取りの起点を提供する）。
  1. timeout_unset: タイムアウト未設定候補
  2. unbounded_buffer_queue: 無制限バッファとキュー候補
  3. shutdown_order_signal: 停止順序とシグナル候補

外部依存を持たず Python 標準ライブラリのみで動作する。
"""

from __future__ import annotations

import argparse
from collections import defaultdict
from dataclasses import dataclass
import errno
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
from typing import Any, Sequence

_DECISIONS_SCRIPTS_DIR = Path(__file__).resolve().parents[3] / "scripts" / "decision1"
if str(_DECISIONS_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_DECISIONS_SCRIPTS_DIR))

import decision_hygiene  # noqa: E402

CLI_NAME = "preflight_systems_audit"
CLI_VERSION = "0.13.3"
CLI_KIND = "cli"
SCHEMA_VERSION = 1

MAX_FINDINGS_PER_CATEGORY = 50
MAX_SCAN_FILE_BYTES = 2 * 1024 * 1024
MAX_EXCERPT_CHARS = 160
GIT_DIFF_TIMEOUT_SECONDS = 30

DISCLAIMER_TEXT = (
    "本出力は決定論的ヒューリスティックによる監査候補であり、不具合の断定ではありません。"
    "各 path:line の実コードと周辺境界を確認して裏取りしてください。"
)

CATEGORY_ORDER: tuple[str, ...] = (
    "timeout_unset",
    "unbounded_buffer_queue",
    "shutdown_order_signal",
)

CATEGORY_LABELS: dict[str, str] = {
    "timeout_unset": "タイムアウト未設定候補",
    "unbounded_buffer_queue": "無制限バッファとキュー候補",
    "shutdown_order_signal": "停止順序とシグナル候補",
}

LANGUAGE_BY_EXT: dict[str, str] = {
    ".py": "python",
    ".rs": "rust",
    ".js": "js",
    ".jsx": "js",
    ".ts": "js",
    ".tsx": "js",
    ".mjs": "js",
    ".cjs": "js",
}

IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        "node_modules",
        "target",
        "dist",
        "build",
        ".next",
        "vendor",
    }
)

# --- 検出パターン ---
_PY_SUBPROCESS_RE = re.compile(
    r"\bsubprocess\.(?:run|call|check_call|check_output)\s*\("
)
_PY_URLOPEN_RE = re.compile(r"\burllib\.request\.urlopen\s*\(")
_RS_REQWEST_NEW_RE = re.compile(r"\breqwest::(?:blocking::)?Client::new\s*\(")
_JS_FETCH_RE = re.compile(r"(?<![.\w$])fetch\s*\(")

_RS_UNBOUNDED_CHANNEL_RE = re.compile(
    r"(?:\bmpsc::unbounded_channel\b|(?<![.\w])unbounded_channel\s*\()"
)
_PY_QUEUE_RE = re.compile(
    r"\b(?:queue\.(?:Lifo|Priority)?Queue|asyncio\.Queue)\s*\("
)
_PY_DEQUE_RE = re.compile(r"(?:\bcollections\.deque|(?<![.\w])deque)\s*\(")
_RS_VEC_NEW_RE = re.compile(r"\bVec::new\s*\(\s*\)")
_RS_INFINITE_LOOP_RE = re.compile(r"\b(?:loop\s*\{|while\s+true\b)")
_RS_PUSH_CALL_RE = re.compile(r"\.push\s*\(")

_RS_TOKIO_SPAWN_RE = re.compile(r"\btokio::(?:task::)?spawn\s*\(")
_RS_DISCARD_ASSIGN_RE = re.compile(r"^\s*let\s+_\s*=\s*$")
_RS_HANDLE_KEPT_RE = re.compile(
    r"(?:=|return\b|push\s*\(|insert\s*\(|Some\s*\(|Ok\s*\(|spawn_set|\(\s*$|\[\s*$)"
)
_RS_SHUTDOWN_SIGNAL_RE = re.compile(
    r"\b(?:CancellationToken|shutdown|Notify|watch::channel|AtomicBool|ctrl_c|SIGINT|SIGTERM)\b",
    re.IGNORECASE,
)
_RS_TOKIO_SELECT_RE = re.compile(r"\btokio::select!\s*\{")

_PY_THREAD_RE = re.compile(r"\bthreading\.Thread\s*\(")
_PY_DAEMON_ATTR_RE = re.compile(r"\.daemon\s*=\s*True\b")
_PY_DAEMON_ARG_RE = re.compile(r"\bdaemon\s*=\s*True\b")
_PY_TIMEOUT_KW_RE = re.compile(r"\btimeout\s*=")
_JS_FETCH_TIMEOUT_RE = re.compile(r"\b(?:AbortSignal|signal|timeout)\b")
_PY_MAXSIZE_KW_RE = re.compile(r"\bmaxsize\s*=")
_PY_MAXSIZE_ZERO_RE = re.compile(r"\bmaxsize\s*=\s*(?:0|-\d+|None)\b")
_PY_MAXLEN_KW_RE = re.compile(r"\bmaxlen\s*=")
_PY_MAXLEN_NONE_RE = re.compile(r"\bmaxlen\s*=\s*None\b")
_PY_DEF_OR_CLASS_RE = re.compile(r"^\s*(?:def|class|from|import)\b")


class CliError(Exception):
    """終了コードとエラーコードを持つ CLI 例外。"""

    def __init__(self, exit_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.exit_code = exit_code
        self.code = code
        self.message = message


@dataclass(frozen=True)
class Candidate:
    """静的プリフライトで抽出した 1 件の監査候補。"""

    category: str
    path: str
    line: int
    rule: str
    message: str
    excerpt: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "line": self.line,
            "location": f"{self.path}:{self.line}",
            "rule": self.rule,
            "message": self.message,
            "excerpt": self.excerpt,
        }


def _configure_stdio() -> None:
    """Windows の cp932 環境でも UTF-8 / LF 出力で例外終了しないよう設定する。"""
    decision_hygiene.configure_utf8_stdio()
    for stream in (sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8", newline="\n")
            except (AttributeError, OSError, ValueError):
                pass


def _mask_text(text: str) -> str:
    """秘密情報パターンおよび Bearer トークンを [REDACTED] へ置換する。"""
    return decision_hygiene.mask_secrets(
        text,
        extra_patterns=(decision_hygiene.BEARER_TOKEN_RE,),
    )


def _format_excerpt(raw_line: str) -> str:
    """秘密情報を切り詰め前にマスクし、1 行抜粋を返す。"""
    masked = _mask_text(raw_line.strip())
    if len(masked) > MAX_EXCERPT_CHARS:
        return masked[: MAX_EXCERPT_CHARS - 3] + "..."
    return masked


def _is_reparse_or_symlink(path: str | os.PathLike[str]) -> bool:
    """シンボリックリンクまたは Windows リパースポイントかを判定する。"""
    p = os.fspath(path)
    if os.path.islink(p):
        return True
    try:
        st = os.lstat(p)
    except OSError:
        return True
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(attrs & reparse_flag)


def _path_anchor(path_str: str) -> str:
    """絶対パスのアンカー（例: C:\\ や /）を返す。"""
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


def _has_reparse_in_tree(root: str, target: str) -> bool:
    """root から target までの既存ディレクトリ・ファイルにリンク/リパースポイントがないか検査する。"""
    root_norm = os.path.normcase(root)
    target_norm = os.path.normcase(target)
    try:
        if os.path.commonpath([root_norm, target_norm]) != root_norm:
            return True
    except ValueError:
        return True
    if os.path.lexists(root) and _is_reparse_or_symlink(root):
        return True
    rel = os.path.relpath(target, root)
    if rel in ("", "."):
        return False
    parts = [part for part in re.split(r"[\\/]+", rel) if part and part != "."]
    cur = root
    for part in parts:
        if part == "..":
            return True
        cur = os.path.join(cur, part)
        if os.path.lexists(cur) and _is_reparse_or_symlink(cur):
            return True
    return False


def _has_reparse_in_path_from_anchor(path: str | os.PathLike[str]) -> bool:
    """パス自身およびアンカーからの全祖先にリンク/リパースポイントがないか検査する。"""
    p = os.path.abspath(os.fspath(path))
    anchor = _path_anchor(p)
    if not anchor:
        return True
    if os.path.lexists(p) and _is_reparse_or_symlink(p):
        return True
    return _has_reparse_in_tree(anchor, p)


def write_output_file_atomic(output_path: Path, text: str) -> Path:
    """リパースポイントと機密パスを拒否したうえで BOM なし UTF-8（LF 改行）で原子的に書き出す。"""
    raw_str = os.fspath(output_path)
    if decision_hygiene.classify_secret_path(raw_str) is not None:
        raise CliError(
            2,
            "SECRET_OUTPUT_PATH",
            f"機密ファイルパスへの出力は拒否されました: {output_path}",
        )
    if os.path.lexists(raw_str) and _is_reparse_or_symlink(raw_str):
        raise CliError(
            2,
            "REPARSE_OUTPUT_PATH",
            f"シンボリックリンクまたはリパースポイントへの出力は拒否されました: {output_path}",
        )
    abs_path = Path(os.path.abspath(raw_str))
    if decision_hygiene.classify_secret_path(abs_path) is not None:
        raise CliError(
            2,
            "SECRET_OUTPUT_PATH",
            f"機密ファイルパスへの出力は拒否されました: {output_path}",
        )
    if _has_reparse_in_path_from_anchor(abs_path):
        raise CliError(
            2,
            "REPARSE_OUTPUT_PATH",
            f"出力先パス鎖にシンボリックリンクまたはリパースポイントが含まれます: {output_path}",
        )
    if os.path.lexists(abs_path) and os.path.isdir(abs_path):
        raise CliError(
            2,
            "INVALID_OUTPUT_PATH",
            f"出力先にディレクトリは指定できません: {output_path}",
        )

    parent = abs_path.parent
    try:
        parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise CliError(1, "OUTPUT_WRITE_ERROR", f"出力先ディレクトリを作成できません: {exc}") from exc

    if _has_reparse_in_path_from_anchor(abs_path):
        raise CliError(
            2,
            "REPARSE_OUTPUT_PATH",
            f"出力先パス鎖にシンボリックリンクまたはリパースポイントが含まれます: {output_path}",
        )

    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=parent,
            prefix=f".{abs_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as fp:
            tmp_path = fp.name
            fp.write(text)
            fp.flush()
        os.replace(tmp_path, abs_path)
        tmp_path = None
    except OSError as exc:
        raise CliError(1, "OUTPUT_WRITE_ERROR", f"出力ファイルの書込に失敗しました: {exc}") from exc
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
    return abs_path


def _strip_comments_and_strings_python(lines: list[str]) -> list[str]:
    """Python ソースの各行からコメントと文字列リテラル中身を同長スペースへ置換する。"""
    out: list[str] = []
    in_triple: str | None = None
    for line in lines:
        chars = list(line)
        n = len(chars)
        i = 0
        while i < n:
            if in_triple is not None:
                if line[i : i + 3] == in_triple:
                    chars[i] = " "
                    chars[i + 1] = " "
                    chars[i + 2] = " "
                    i += 3
                    in_triple = None
                else:
                    chars[i] = " "
                    i += 1
                continue

            ch = chars[i]
            if ch == "#":
                for j in range(i, n):
                    chars[j] = " "
                break
            if ch in ("'", '"'):
                if line[i : i + 3] in ("'''", '"""'):
                    in_triple = line[i : i + 3]
                    chars[i] = " "
                    chars[i + 1] = " "
                    chars[i + 2] = " "
                    i += 3
                    continue
                quote = ch
                # 外側のクォート記号は位置引数カウントのため保持し、中身だけをスペース化する
                i += 1
                while i < n:
                    cur = chars[i]
                    if cur == "\\" and i + 1 < n:
                        chars[i] = " "
                        chars[i + 1] = " "
                        i += 2
                        continue
                    if cur == quote:
                        i += 1
                        break
                    chars[i] = " "
                    i += 1
                continue
            i += 1
        out.append("".join(chars))
    return out


def _strip_comments_and_strings_c_like(lines: list[str], *, rust: bool) -> list[str]:
    """Rust / JS / TS ソースの各行からコメントと文字列リテラル中身を同長スペースへ置換する。"""
    out: list[str] = []
    in_block_comment = False
    in_template_literal = False
    for line in lines:
        chars = list(line)
        n = len(chars)
        i = 0
        while i < n:
            if in_block_comment:
                if i + 1 < n and line[i : i + 2] == "*/":
                    chars[i] = " "
                    chars[i + 1] = " "
                    i += 2
                    in_block_comment = False
                else:
                    chars[i] = " "
                    i += 1
                continue

            if in_template_literal:
                cur = chars[i]
                if cur == "\\" and i + 1 < n:
                    chars[i] = " "
                    chars[i + 1] = " "
                    i += 2
                    continue
                if cur == "`":
                    in_template_literal = False
                    i += 1
                    continue
                chars[i] = " "
                i += 1
                continue

            if i + 1 < n and line[i : i + 2] == "//":
                for j in range(i, n):
                    chars[j] = " "
                break
            if i + 1 < n and line[i : i + 2] == "/*":
                chars[i] = " "
                chars[i + 1] = " "
                i += 2
                in_block_comment = True
                continue

            ch = chars[i]
            if ch == '"':
                i += 1
                while i < n:
                    cur = chars[i]
                    if cur == "\\" and i + 1 < n:
                        chars[i] = " "
                        chars[i + 1] = " "
                        i += 2
                        continue
                    if cur == '"':
                        i += 1
                        break
                    chars[i] = " "
                    i += 1
                continue
            if not rust and ch == "'":
                i += 1
                while i < n:
                    cur = chars[i]
                    if cur == "\\" and i + 1 < n:
                        chars[i] = " "
                        chars[i + 1] = " "
                        i += 2
                        continue
                    if cur == "'":
                        i += 1
                        break
                    chars[i] = " "
                    i += 1
                continue
            if not rust and ch == "`":
                in_template_literal = True
                i += 1
                continue
            if rust and ch == "'" and i + 2 < n and line[i + 2] == "'":
                chars[i] = " "
                chars[i + 1] = " "
                chars[i + 2] = " "
                i += 3
                continue
            i += 1
        out.append("".join(chars))
    return out


def _extract_call_window(
    code_lines: list[str],
    start_idx: int,
    open_paren_col: int,
    *,
    max_lines: int = 30,
) -> tuple[str, int, int]:
    """開始行の '(' から対応する ')' までの引数テキストと終了位置 (line_idx, col) を返す。"""
    depth = 0
    buf: list[str] = []
    end_limit = min(len(code_lines), start_idx + max_lines)
    for line_idx in range(start_idx, end_limit):
        line = code_lines[line_idx]
        col_start = open_paren_col if line_idx == start_idx else 0
        for col in range(col_start, len(line)):
            ch = line[col]
            if ch == "(":
                depth += 1
                if depth > 1:
                    buf.append(ch)
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    return "".join(buf), line_idx, col
                buf.append(ch)
            else:
                if depth >= 1:
                    buf.append(ch)
        buf.append("\n")
    return "".join(buf), end_limit - 1, len(code_lines[end_limit - 1]) if end_limit > 0 else 0


def _split_top_level_args(arg_text: str) -> list[str]:
    """括弧ネストを考慮してトップレベル引数をカンマ分割する。"""
    args: list[str] = []
    depth = 0
    cur: list[str] = []
    for ch in arg_text:
        if ch in "([{":
            depth += 1
            cur.append(ch)
        elif ch in ")]}":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            item = "".join(cur).strip()
            if item:
                args.append(item)
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        args.append(tail)
    return args


def _scan_python(rel_path: str, raw_lines: list[str], code_lines: list[str]) -> list[Candidate]:
    """Python ファイルから 3 カテゴリのヒューリスティック候補を抽出する。"""
    findings: list[Candidate] = []
    for idx, code in enumerate(code_lines):
        if not code.strip():
            continue
        lineno = idx + 1
        excerpt = _format_excerpt(raw_lines[idx])

        # 1. タイムアウト未設定候補
        for m in _PY_SUBPROCESS_RE.finditer(code):
            args_text, _, _ = _extract_call_window(code_lines, idx, m.end() - 1)
            if not _PY_TIMEOUT_KW_RE.search(args_text):
                findings.append(
                    Candidate(
                        category="timeout_unset",
                        path=rel_path,
                        line=lineno,
                        rule="python_subprocess_no_timeout",
                        message="subprocess 呼び出しに timeout= が見当たりません",
                        excerpt=excerpt,
                    )
                )

        for m in _PY_URLOPEN_RE.finditer(code):
            args_text, _, _ = _extract_call_window(code_lines, idx, m.end() - 1)
            pos_args = [a for a in _split_top_level_args(args_text) if "=" not in a]
            if not _PY_TIMEOUT_KW_RE.search(args_text) and len(pos_args) < 3:
                findings.append(
                    Candidate(
                        category="timeout_unset",
                        path=rel_path,
                        line=lineno,
                        rule="python_urlopen_no_timeout",
                        message="urllib.request.urlopen 呼び出しに timeout が見当たりません",
                        excerpt=excerpt,
                    )
                )

        # 2. 無制限バッファとキュー候補
        for m in _PY_QUEUE_RE.finditer(code):
            args_text, _, _ = _extract_call_window(code_lines, idx, m.end() - 1)
            top_args = _split_top_level_args(args_text)
            if (
                not top_args
                or _PY_MAXSIZE_ZERO_RE.search(args_text)
                or (not _PY_MAXSIZE_KW_RE.search(args_text) and all("=" in a for a in top_args))
            ):
                findings.append(
                    Candidate(
                        category="unbounded_buffer_queue",
                        path=rel_path,
                        line=lineno,
                        rule="python_unbounded_queue",
                        message="Queue 生成に正の maxsize 上限が見当たりません",
                        excerpt=excerpt,
                    )
                )

        if not _PY_DEF_OR_CLASS_RE.match(code):
            for m in _PY_DEQUE_RE.finditer(code):
                args_text, _, _ = _extract_call_window(code_lines, idx, m.end() - 1)
                pos_args = [a for a in _split_top_level_args(args_text) if "=" not in a]
                has_bounded_maxlen = bool(_PY_MAXLEN_KW_RE.search(args_text)) and not bool(
                    _PY_MAXLEN_NONE_RE.search(args_text)
                )
                if not has_bounded_maxlen and len(pos_args) < 2:
                    findings.append(
                        Candidate(
                            category="unbounded_buffer_queue",
                            path=rel_path,
                            line=lineno,
                            rule="python_unbounded_deque",
                            message="deque 生成に maxlen 上限が見当たりません",
                            excerpt=excerpt,
                        )
                    )

        # 3. 停止順序とシグナル候補
        for m in _PY_THREAD_RE.finditer(code):
            args_text, end_idx, end_col = _extract_call_window(code_lines, idx, m.end() - 1)
            if _PY_DAEMON_ARG_RE.search(args_text):
                findings.append(
                    Candidate(
                        category="shutdown_order_signal",
                        path=rel_path,
                        line=lineno,
                        rule="python_daemon_thread",
                        message="threading.Thread(daemon=True) は終了時のドレインを待たずに強制終了します",
                        excerpt=excerpt,
                    )
                )
            prefix = code[: m.start()]
            suffix = code_lines[end_idx][end_col + 1 :] if end_idx < len(code_lines) else ""
            if ".start(" in suffix and "=" not in prefix and "return" not in prefix:
                findings.append(
                    Candidate(
                        category="shutdown_order_signal",
                        path=rel_path,
                        line=lineno,
                        rule="python_untracked_thread",
                        message="threading.Thread のハンドルが保持されず .start() されています",
                        excerpt=excerpt,
                    )
                )

        if _PY_DAEMON_ATTR_RE.search(code):
            findings.append(
                Candidate(
                    category="shutdown_order_signal",
                    path=rel_path,
                    line=lineno,
                    rule="python_daemon_attr",
                    message=".daemon = True により終了時の停止順序制御が効かない可能性があります",
                    excerpt=excerpt,
                )
            )

    return findings


def _scan_rust(rel_path: str, raw_lines: list[str], code_lines: list[str]) -> list[Candidate]:
    """Rust ファイルから 3 カテゴリのヒューリスティック候補を抽出する。"""
    findings: list[Candidate] = []
    full_code = "\n".join(code_lines)
    has_vec_new = bool(_RS_VEC_NEW_RE.search(full_code))
    has_shutdown_signal = bool(_RS_SHUTDOWN_SIGNAL_RE.search(full_code))
    first_spawn_line: int | None = None
    first_select_loop_line: int | None = None

    brace_depth = 0
    infinite_loop_depths: list[int] = []
    pending_loop_brace = False

    for idx, code in enumerate(code_lines):
        lineno = idx + 1
        excerpt = _format_excerpt(raw_lines[idx])

        loop_match_starts = [m.start() for m in _RS_INFINITE_LOOP_RE.finditer(code)]
        in_infinite_loop = bool(infinite_loop_depths) or bool(loop_match_starts)

        if code.strip():
            # 1. タイムアウト未設定候補
            if _RS_REQWEST_NEW_RE.search(code):
                findings.append(
                    Candidate(
                        category="timeout_unset",
                        path=rel_path,
                        line=lineno,
                        rule="rust_reqwest_client_new",
                        message="reqwest::Client::new() はタイムアウト未設定の既定クライアントを生成します",
                        excerpt=excerpt,
                    )
                )

            # 2. 無制限バッファとキュー候補
            if _RS_UNBOUNDED_CHANNEL_RE.search(code):
                findings.append(
                    Candidate(
                        category="unbounded_buffer_queue",
                        path=rel_path,
                        line=lineno,
                        rule="rust_unbounded_channel",
                        message="unbounded_channel はバックプレッシャが効かずメモリ無制限増加の候補です",
                        excerpt=excerpt,
                    )
                )

            if has_vec_new and in_infinite_loop and _RS_PUSH_CALL_RE.search(code):
                findings.append(
                    Candidate(
                        category="unbounded_buffer_queue",
                        path=rel_path,
                        line=lineno,
                        rule="rust_vec_push_in_infinite_loop",
                        message="Vec::new() 併用ファイルの無限ループ内 .push() に容量上限があるか確認してください",
                        excerpt=excerpt,
                    )
                )

            # 3. 停止順序とシグナル候補
            for m in _RS_TOKIO_SPAWN_RE.finditer(code):
                if first_spawn_line is None:
                    first_spawn_line = lineno
                prefix = code[: m.start()]
                if _RS_DISCARD_ASSIGN_RE.match(prefix) or not _RS_HANDLE_KEPT_RE.search(prefix):
                    findings.append(
                        Candidate(
                            category="shutdown_order_signal",
                            path=rel_path,
                            line=lineno,
                            rule="rust_tokio_spawn_detached",
                            message="tokio::spawn の JoinHandle が保持されず停止待機できない可能性があります",
                            excerpt=excerpt,
                        )
                    )

            if in_infinite_loop and _RS_TOKIO_SELECT_RE.search(code) and first_select_loop_line is None:
                first_select_loop_line = lineno

        # 波括弧深さの更新（同行の loop / while true 直後の '{' の正確な深さを記録）
        loop_pos_idx = 0
        for col, ch in enumerate(code):
            while loop_pos_idx < len(loop_match_starts) and col >= loop_match_starts[loop_pos_idx]:
                pending_loop_brace = True
                loop_pos_idx += 1
            if ch == "{":
                brace_depth += 1
                if pending_loop_brace:
                    infinite_loop_depths.append(brace_depth)
                    pending_loop_brace = False
            elif ch == "}":
                brace_depth = max(0, brace_depth - 1)
                while infinite_loop_depths and brace_depth < infinite_loop_depths[-1]:
                    infinite_loop_depths.pop()
        if loop_pos_idx < len(loop_match_starts):
            pending_loop_brace = True

    # CancellationToken / 停止シグナル不在候補（ファイルあたり最大 1 件）
    signal_anchor = first_spawn_line or first_select_loop_line
    if signal_anchor is not None and not has_shutdown_signal:
        findings.append(
            Candidate(
                category="shutdown_order_signal",
                path=rel_path,
                line=signal_anchor,
                rule="rust_missing_cancellation_token",
                message="非同期常駐処理に対し CancellationToken 等の停止シグナル参照が見当たりません",
                excerpt=_format_excerpt(raw_lines[signal_anchor - 1]),
            )
        )

    return findings


def _scan_js(rel_path: str, raw_lines: list[str], code_lines: list[str]) -> list[Candidate]:
    """JavaScript / TypeScript ファイルからヒューリスティック候補を抽出する。"""
    findings: list[Candidate] = []
    for idx, code in enumerate(code_lines):
        if not code.strip():
            continue
        lineno = idx + 1
        excerpt = _format_excerpt(raw_lines[idx])

        for m in _JS_FETCH_RE.finditer(code):
            args_text, _, _ = _extract_call_window(code_lines, idx, m.end() - 1)
            if not _JS_FETCH_TIMEOUT_RE.search(args_text):
                findings.append(
                    Candidate(
                        category="timeout_unset",
                        path=rel_path,
                        line=lineno,
                        rule="js_fetch_no_timeout",
                        message="fetch() 呼び出しに AbortSignal / signal / timeout が見当たりません",
                        excerpt=excerpt,
                    )
                )
    return findings


def scan_source_text(rel_path: str, lang: str, text: str) -> list[Candidate]:
    """言語に応じてテキストから決定論的ヒューリスティック候補を抽出する。"""
    raw_lines = text.splitlines()
    if not raw_lines:
        return []
    if lang == "python":
        code_lines = _strip_comments_and_strings_python(raw_lines)
        return _scan_python(rel_path, raw_lines, code_lines)
    if lang == "rust":
        code_lines = _strip_comments_and_strings_c_like(raw_lines, rust=True)
        return _scan_rust(rel_path, raw_lines, code_lines)
    if lang == "js":
        code_lines = _strip_comments_and_strings_c_like(raw_lines, rust=False)
        return _scan_js(rel_path, raw_lines, code_lines)
    return []


def _validate_base_ref(base: str) -> str:
    """--base 引数にオプションインジェクションや制御文字がないことを検証する。"""
    ref = base.strip()
    if not ref:
        raise CliError(2, "INVALID_BASE_REF", "--base には空でない Git 参照を指定してください")
    if ref.startswith("-") or any(ord(ch) < 0x20 or ch == "\x7f" for ch in ref):
        raise CliError(2, "INVALID_BASE_REF", f"不正な --base 参照です: {ref}")
    return ref


def _collect_git_diff_files(repo_root: Path, base_ref: str) -> list[str]:
    """git diff --relative --name-only -z <base>...HEAD から変更対象相対パス一覧を取得する。"""
    cmd = [
        "git",
        "-c",
        "core.quotePath=false",
        "diff",
        "--relative",
        "--name-only",
        "-z",
        "--diff-filter=ACMR",
        f"{base_ref}...HEAD",
        "--",
    ]
    try:
        proc = subprocess.run(
            cmd,
            cwd=repo_root,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=GIT_DIFF_TIMEOUT_SECONDS,
            check=False,
        )
    except FileNotFoundError as exc:
        raise CliError(1, "GIT_NOT_FOUND", f"git コマンドが見つかりません: {exc}") from exc
    except subprocess.TimeoutExpired as exc:
        raise CliError(1, "GIT_TIMEOUT", f"git diff がタイムアウトしました ({GIT_DIFF_TIMEOUT_SECONDS}s)") from exc
    except OSError as exc:
        raise CliError(1, "GIT_EXEC_ERROR", f"git diff の起動に失敗しました: {exc}") from exc

    if proc.returncode != 0:
        detail = _mask_text((proc.stderr or proc.stdout or "").strip())
        raise CliError(1, "GIT_DIFF_FAILED", f"git diff --name-only {base_ref}...HEAD が失敗しました: {detail}")

    paths: list[str] = []
    seen: set[str] = set()
    for raw_entry in proc.stdout.split("\x00"):
        rel = raw_entry.strip().replace("\\", "/")
        if rel and rel not in seen:
            seen.add(rel)
            paths.append(rel)
    return sorted(paths)


def _validate_repo_root(repo_arg: str) -> Path:
    """--repo の存在、ディレクトリ種別、リパースポイント不在を検証する。"""
    raw = os.fspath(repo_arg)
    if not raw.strip():
        raise CliError(2, "INVALID_REPO", "--repo には有効なディレクトリを指定してください")
    if not os.path.lexists(raw):
        raise CliError(2, "REPO_NOT_FOUND", f"リポジトリパスが存在しません: {repo_arg}")
    if _is_reparse_or_symlink(raw):
        raise CliError(2, "REPARSE_REPO_PATH", f"リポジトリルートにシンボリックリンク/リパースポイントは指定できません: {repo_arg}")
    abs_root = Path(os.path.abspath(raw))
    if _has_reparse_in_path_from_anchor(abs_root):
        raise CliError(2, "REPARSE_REPO_PATH", f"リポジトリパス鎖にシンボリックリンク/リパースポイントが含まれます: {repo_arg}")
    if not abs_root.is_dir():
        raise CliError(2, "INVALID_REPO", f"リポジトリパスがディレクトリではありません: {repo_arg}")
    return abs_root


def _is_within_repo(repo_root: Path, candidate_path: Path) -> bool:
    """candidate_path が repo_root 配下に収まるかを検証する。"""
    try:
        root_norm = os.path.normcase(os.path.abspath(os.fspath(repo_root)))
        cand_norm = os.path.normcase(os.path.abspath(os.fspath(candidate_path)))
        return os.path.commonpath([root_norm, cand_norm]) == root_norm
    except ValueError:
        return False


def _gather_target_files(
    repo_root: Path,
    base_ref: str | None,
) -> tuple[list[tuple[str, str, Path]], list[dict[str, str]]]:
    """走査対象の (rel_posix, lang, abs_path) 一覧とスキップ一覧を返す。"""
    targets: list[tuple[str, str, Path]] = []
    skipped: list[dict[str, str]] = []
    root_str = os.fspath(repo_root)

    if base_ref is not None:
        rel_list = _collect_git_diff_files(repo_root, base_ref)
        for rel in rel_list:
            ext = Path(rel).suffix.lower()
            lang = LANGUAGE_BY_EXT.get(ext)
            if lang is None:
                continue
            if decision_hygiene.classify_secret_path(rel) is not None:
                skipped.append({"path": rel, "reason": "secret_path"})
                continue
            cand = repo_root / rel
            if not _is_within_repo(repo_root, cand):
                skipped.append({"path": rel, "reason": "outside_repo"})
                continue
            if not os.path.lexists(cand):
                skipped.append({"path": rel, "reason": "missing"})
                continue
            if _has_reparse_in_tree(root_str, os.fspath(cand)):
                skipped.append({"path": rel, "reason": "reparse_or_symlink"})
                continue
            if not cand.is_file():
                continue
            targets.append((rel, lang, cand))
        return targets, skipped

    for dirpath, dirnames, filenames in os.walk(root_str, topdown=True, followlinks=False):
        kept_dirs: list[str] = []
        for dname in sorted(dirnames):
            if dname in IGNORED_DIRS:
                continue
            full_dir = os.path.join(dirpath, dname)
            rel_dir = os.path.relpath(full_dir, root_str).replace("\\", "/")
            if decision_hygiene.classify_secret_path(rel_dir) is not None:
                skipped.append({"path": rel_dir, "reason": "secret_path"})
                continue
            if _is_reparse_or_symlink(full_dir):
                skipped.append({"path": rel_dir, "reason": "reparse_or_symlink"})
                continue
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            ext = Path(fname).suffix.lower()
            lang = LANGUAGE_BY_EXT.get(ext)
            if lang is None:
                continue
            full_file = os.path.join(dirpath, fname)
            rel_file = os.path.relpath(full_file, root_str).replace("\\", "/")
            if decision_hygiene.classify_secret_path(rel_file) is not None:
                skipped.append({"path": rel_file, "reason": "secret_path"})
                continue
            if _is_reparse_or_symlink(full_file):
                skipped.append({"path": rel_file, "reason": "reparse_or_symlink"})
                continue
            targets.append((rel_file, lang, Path(full_file)))

    targets.sort(key=lambda item: item[0])
    return targets, skipped


def _is_test_path(rel_path: str) -> bool:
    """テストファイル相当のパスかを判定する（表示優先度付けに使用）。"""
    parts = [p.lower() for p in rel_path.replace("\\", "/").split("/") if p]
    if not parts:
        return False
    if any(p in ("tests", "test", "__tests__") for p in parts[:-1]):
        return True
    name = parts[-1]
    return (
        name.startswith("test_")
        or name.endswith("_test.py")
        or name.endswith("_test.rs")
        or ".test." in name
        or ".spec." in name
    )


def run_preflight(repo_root: Path, base_ref: str | None) -> dict[str, Any]:
    """対象リポジトリ（または差分）を走査し、構造化プリフライト結果を返す。"""
    targets, skipped = _gather_target_files(repo_root, base_ref)
    scanned_files = 0
    by_category_all: dict[str, list[Candidate]] = {cat: [] for cat in CATEGORY_ORDER}
    by_file_counts: dict[str, dict[str, int]] = defaultdict(lambda: {cat: 0 for cat in CATEGORY_ORDER})

    for rel_path, lang, abs_path in targets:
        try:
            st = os.lstat(abs_path)
        except OSError:
            skipped.append({"path": rel_path, "reason": "stat_error"})
            continue
        if not stat.S_ISREG(st.st_mode):
            continue
        if st.st_size > MAX_SCAN_FILE_BYTES:
            skipped.append({"path": rel_path, "reason": "file_too_large"})
            continue
        try:
            raw_bytes = abs_path.read_bytes()
        except OSError:
            skipped.append({"path": rel_path, "reason": "read_error"})
            continue
        if b"\x00" in raw_bytes[:8192]:
            skipped.append({"path": rel_path, "reason": "binary"})
            continue
        text = raw_bytes.decode("utf-8", errors="replace")
        scanned_files += 1

        file_findings = scan_source_text(rel_path, lang, text)
        for cand in file_findings:
            by_category_all[cand.category].append(cand)
            by_file_counts[cand.path][cand.category] += 1

    categories_payload: dict[str, list[dict[str, Any]]] = {}
    by_category_summary: dict[str, dict[str, int]] = {}
    total_candidates = 0

    for cat in CATEGORY_ORDER:
        items = sorted(
            by_category_all[cat],
            key=lambda c: (1 if _is_test_path(c.path) else 0, c.path, c.line, c.rule),
        )
        total = len(items)
        shown_items = items[:MAX_FINDINGS_PER_CATEGORY]
        truncated = max(0, total - len(shown_items))
        total_candidates += total
        by_category_summary[cat] = {
            "total": total,
            "shown": len(shown_items),
            "truncated": truncated,
        }
        categories_payload[cat] = [item.to_dict() for item in shown_items]

    by_file_summary: list[dict[str, Any]] = []
    for path_key in sorted(by_file_counts.keys()):
        counts = by_file_counts[path_key]
        file_total = sum(counts.values())
        by_file_summary.append(
            {
                "path": path_key,
                "total": file_total,
                "by_category": dict(counts),
            }
        )
    by_file_summary.sort(key=lambda row: (-row["total"], row["path"]))

    return {
        "schema_version": SCHEMA_VERSION,
        "tool": CLI_NAME,
        "version": CLI_VERSION,
        "repo": _mask_text(str(repo_root)),
        "base": base_ref,
        "scope": "git-diff" if base_ref is not None else "full-repo",
        "disclaimer": DISCLAIMER_TEXT,
        "summary": {
            "scanned_files": scanned_files,
            "skipped_files": len(skipped),
            "total_candidates": total_candidates,
            "max_per_category": MAX_FINDINGS_PER_CATEGORY,
            "by_category": by_category_summary,
            "by_file": by_file_summary,
        },
        "categories": categories_payload,
        "skipped": skipped,
    }


def _md_escape(text: str) -> str:
    """Markdown 表セル内のパイプと改行を安全にエスケープする。"""
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def render_markdown(report: dict[str, Any]) -> str:
    """構造化プリフライト結果を Markdown レポートへ整形する。"""
    summary = report["summary"]
    lines: list[str] = [
        "# systems-pre-pr-audit 静的プリフライト候補一覧",
        "",
        f"- 対象リポジトリ: `{report['repo']}`",
        f"- 走査範囲: `{report['scope']}`" + (f" (`{report['base']}...HEAD`)" if report["base"] else ""),
        f"- 走査ファイル数: {summary['scanned_files']}（スキップ: {summary['skipped_files']}）",
        f"- 抽出候補合計: {summary['total_candidates']} 件（カテゴリ別表示上限: {summary['max_per_category']} 件）",
        f"- 注記: {report['disclaimer']}",
        "",
        "## カテゴリ別サマリ",
        "",
        "| カテゴリ | 説明 | 検出数 | 表示数 | 省略数 |",
        "| --- | --- | ---: | ---: | ---: |",
    ]

    for cat in CATEGORY_ORDER:
        stats = summary["by_category"][cat]
        lines.append(
            f"| `{cat}` | {CATEGORY_LABELS[cat]} | {stats['total']} | {stats['shown']} | {stats['truncated']} |"
        )

    lines.extend(["", "## ファイル別サマリ", ""])
    if summary["by_file"]:
        lines.extend(
            [
                "| ファイル | 合計 | timeout_unset | unbounded_buffer_queue | shutdown_order_signal |",
                "| --- | ---: | ---: | ---: | ---: |",
            ]
        )
        for row in summary["by_file"]:
            bc = row["by_category"]
            lines.append(
                f"| `{_md_escape(row['path'])}` | {row['total']} | "
                f"{bc['timeout_unset']} | {bc['unbounded_buffer_queue']} | {bc['shutdown_order_signal']} |"
            )
    else:
        lines.append("該当する候補はありませんでした。")

    for cat in CATEGORY_ORDER:
        stats = summary["by_category"][cat]
        items = report["categories"][cat]
        lines.extend(["", f"## {CATEGORY_LABELS[cat]} (`{cat}`)", ""])
        if not items:
            lines.append("候補なし。")
            continue
        lines.extend(
            [
                "| 箇所 (`path:line`) | ルール | 概要 | 抜粋 |",
                "| --- | --- | --- | --- |",
            ]
        )
        for item in items:
            lines.append(
                f"| `{_md_escape(item['location'])}` | `{_md_escape(item['rule'])}` | "
                f"{_md_escape(item['message'])} | `{_md_escape(item['excerpt'])}` |"
            )
        if stats["truncated"] > 0:
            lines.append("")
            lines.append(
                f"※ 上限 {summary['max_per_category']} 件を超えたため、ほか {stats['truncated']} 件を省略しました（総計 {stats['total']} 件）。"
            )

    return "\n".join(lines) + "\n"


def build_cli_schema() -> dict[str, Any]:
    """--cli-schema 用の自己記述 JSON オブジェクトを構築する。"""
    return {
        "schema_version": SCHEMA_VERSION,
        "name": CLI_NAME,
        "version": CLI_VERSION,
        "kind": CLI_KIND,
        "root_flags": [
            "--base",
            "--cli-schema",
            "--format",
            "--help",
            "--output",
            "--repo",
            "--version",
        ],
        "subcommands": {},
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=CLI_NAME,
        description=(
            "systems-pre-pr-audit 向けの決定論的静的プリフライト CLI。"
            "タイムアウト未設定、無制限バッファ/キュー、停止順序/シグナルの候補を抽出する。"
        ),
        allow_abbrev=False,
        exit_on_error=False,
    )
    parser.add_argument(
        "--repo",
        default=".",
        help="走査対象のリポジトリディレクトリ（既定: .）",
    )
    parser.add_argument(
        "--base",
        default=None,
        help="指定時は git diff --name-only <base>...HEAD の変更ファイルのみを対象にする",
    )
    parser.add_argument(
        "--format",
        choices=("json", "markdown"),
        default="markdown",
        help="出力形式（既定: markdown）",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="結果の書込先パス（BOM なし UTF-8 / LF で原子的書込。リパースポイント拒否）",
    )
    parser.add_argument(
        "--version",
        action="store_true",
        help="バージョンを表示して終了する",
    )
    parser.add_argument(
        "--cli-schema",
        action="store_true",
        help="CLI フラグスキーマを厳格 JSON で出力して終了する",
    )
    return parser


def _detect_requested_format(argv: Sequence[str]) -> str:
    """引数パース失敗時でもエラー出力形式を揃えるため --format 指定を先読みする。"""
    for idx, token in enumerate(argv):
        if token == "--format" and idx + 1 < len(argv):
            if argv[idx + 1] in ("json", "markdown"):
                return argv[idx + 1]
        elif token.startswith("--format="):
            val = token.split("=", 1)[1]
            if val in ("json", "markdown"):
                return val
    return "markdown"


def _emit_error(exit_code: int, code: str, message: str, *, fmt: str) -> int:
    """共通 CLI 規約に従い秘密マスク済みエラーを標準エラーへ出力する。"""
    masked = _mask_text(message)
    if fmt == "json":
        payload = {
            "status": "error",
            "exit_code": exit_code,
            "code": code,
            "error": masked,
        }
        sys.stderr.write(json.dumps(payload, ensure_ascii=False, allow_nan=False) + "\n")
    else:
        sys.stderr.write(f"ERROR [{code}]: {masked}\n")
    return exit_code


def _is_broken_pipe(exc: BaseException) -> bool:
    if isinstance(exc, BrokenPipeError):
        return True
    if isinstance(exc, OSError) and exc.errno in (errno.EPIPE, errno.EINVAL):
        return True
    return False


def main(argv: Sequence[str] | None = None) -> int:
    _configure_stdio()
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    requested_format = _detect_requested_format(raw_argv)

    parser = _build_parser()
    try:
        args, unknown = parser.parse_known_args(raw_argv)
        if unknown:
            raise CliError(2, "UNKNOWN_ARGUMENT", f"未知の引数です: {' '.join(unknown)}")
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 0
        return code
    except argparse.ArgumentError as exc:
        return _emit_error(2, "INVALID_ARGUMENT", str(exc), fmt=requested_format)
    except CliError as exc:
        return _emit_error(exc.exit_code, exc.code, exc.message, fmt=requested_format)

    try:
        if args.version:
            sys.stdout.write(f"{CLI_NAME} {CLI_VERSION}\n")
            return 0
        if args.cli_schema:
            sys.stdout.write(
                json.dumps(build_cli_schema(), ensure_ascii=False, allow_nan=False, indent=2) + "\n"
            )
            return 0

        repo_root = _validate_repo_root(args.repo)
        base_ref = _validate_base_ref(args.base) if args.base is not None else None
        report = run_preflight(repo_root, base_ref)

        if args.format == "json":
            rendered = json.dumps(report, ensure_ascii=False, allow_nan=False, indent=2) + "\n"
        else:
            rendered = render_markdown(report)

        if args.output is not None:
            written = write_output_file_atomic(Path(args.output), rendered)
            sys.stderr.write(
                f"{CLI_NAME}: wrote {args.format} report ({report['summary']['total_candidates']} candidates) to {_mask_text(str(written))}\n"
            )
        else:
            sys.stdout.write(rendered)
        return 0
    except CliError as exc:
        return _emit_error(exc.exit_code, exc.code, exc.message, fmt=args.format)
    except Exception as exc:
        if _is_broken_pipe(exc):
            return 3
        return _emit_error(3, "INTERNAL_ERROR", f"予期しない内部エラー: {exc}", fmt=args.format)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except BaseException as exc:
        if _is_broken_pipe(exc):
            os._exit(3)
        raise
