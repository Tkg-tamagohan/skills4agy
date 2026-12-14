#!/usr/bin/env python3
"""
check_file_writes.py - 文字化け（U+FFFD）およびマージ競合マーカーの一括検査 CLI

ファイル作成・編集後にマルチバイト文字の文字化け（置換文字 U+FFFD）や
未解決のマージ競合マーカー（<<<<<<< / ======= / >>>>>>>）が残っていないかを
ワークスペース非依存で検査する。

終了コード:
  0: 問題なし
  1: U+FFFD、競合マーカー、UTF-8 不正、または読み取りエラーを検出
  2: 引数エラーまたは対象パス不存在

標準ライブラリのみで動作する。
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, List, Sequence

def _is_conflict_start(line: str) -> bool:
    return line == "<<<<<<<" or line.startswith("<<<<<<< ")


def _is_conflict_mid(line: str) -> bool:
    return line == "======="


def _is_conflict_end(line: str) -> bool:
    return line == ">>>>>>>" or line.startswith(">>>>>>> ")


def detect_conflict_marker_lines(lines: Sequence[str]) -> list[int]:
    """3 種セット状態機械でマージ競合マーカー行番号一覧（1 始まり、昇順）を返す。"""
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


DEFAULT_SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        ".tox",
        "node_modules",
        ".venv",
        "venv",
        "target",
        "dist",
        "build",
    }
)


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    kind: str
    excerpt: str


def configure_utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError):
                pass


def iter_target_files(paths: Sequence[Path]) -> Iterable[Path]:
    seen: set[Path] = set()
    for raw in paths:
        if raw.is_file() or raw.is_symlink():
            resolved = raw.resolve()
            if resolved not in seen:
                seen.add(resolved)
                yield raw
        elif raw.is_dir():
            for root, dirs, files in os.walk(raw):
                dirs[:] = sorted(d for d in dirs if d not in DEFAULT_SKIP_DIRS)
                for name in sorted(files):
                    candidate = Path(root) / name
                    resolved = candidate.resolve()
                    if resolved not in seen:
                        seen.add(resolved)
                        yield candidate


KNOWN_TEXT_SUFFIXES = frozenset(
    {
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
    }
)
_UTF16_32_BOMS: tuple[bytes, ...] = (b"\xff\xfe", b"\xfe\xff", b"\x00\x00\xfe\xff")


def scan_file(
    path: Path,
    *,
    check_conflicts: bool = True,
) -> tuple[List[Finding], bool]:
    """1 ファイルを検査し (検出一覧, スキップされたか) を返す。"""
    try:
        with path.open("rb") as fh:
            head = fh.read(8192)
            has_utf16_32_bom = head.startswith(_UTF16_32_BOMS)
            is_known_text = path.suffix.lower() in KNOWN_TEXT_SUFFIXES
            if not has_utf16_32_bom and not is_known_text and b"\x00" in head:
                return [], True
            raw_bytes = head + fh.read()
    except OSError as exc:
        return [Finding(str(path), 0, "read_error", str(exc))], False

    if has_utf16_32_bom or (is_known_text and b"\x00" in raw_bytes):
        return [Finding(str(path), 0, "invalid_utf8", "UTF-16/UTF-32 or NUL bytes in text file")], False

    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        return [Finding(str(path), 0, "invalid_utf8", str(exc))], False

    lines = text.splitlines()
    conflict_lines: set[int] = (
        set(detect_conflict_marker_lines(lines)) if check_conflicts else set()
    )
    findings: List[Finding] = []
    for idx, line in enumerate(lines, start=1):
        if "\ufffd" in line:
            findings.append(
                Finding(str(path), idx, "replacement_char", line[:120])
            )
        if idx in conflict_lines:
            findings.append(
                Finding(str(path), idx, "conflict_marker", line[:120])
            )
    return findings, False


def check_paths(
    paths: Sequence[Path],
    *,
    check_conflicts: bool = True,
) -> dict:
    missing = [str(p) for p in paths if not p.exists() and not p.is_symlink()]
    if missing:
        return {
            "status": "error",
            "missing_paths": missing,
            "checked_files": 0,
            "skipped_binary_files": 0,
            "findings": [],
        }

    checked = 0
    skipped = 0
    all_findings: List[Finding] = []
    for file_path in iter_target_files(paths):
        findings, was_skipped = scan_file(
            file_path, check_conflicts=check_conflicts
        )
        if was_skipped:
            skipped += 1
        else:
            checked += 1
            all_findings.extend(findings)

    return {
        "status": "fail" if all_findings else "pass",
        "missing_paths": [],
        "checked_files": checked,
        "skipped_binary_files": skipped,
        "findings": [asdict(f) for f in all_findings],
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="U+FFFD 文字化けおよびマージ競合マーカーを一括検査する"
    )
    parser.add_argument(
        "paths",
        nargs="+",
        help="検査対象のファイルまたはディレクトリパス（複数指定可）",
    )
    parser.add_argument(
        "--no-conflict-check",
        action="store_true",
        help="競合マーカー検査を省略し、UTF-8 妥当性と U+FFFD のみ検査する",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="出力形式（既定: text）",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    configure_utf8_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)
    targets = [Path(p) for p in args.paths]
    result = check_paths(targets, check_conflicts=not args.no_conflict_check)

    if args.format == "json":
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        if result["status"] == "error":
            for m in result["missing_paths"]:
                print(f"[ERROR] path not found: {m}", file=sys.stderr)
        elif result["findings"]:
            for item in result["findings"]:
                print(
                    f"[FAIL] {item['path']}:{item['line']} [{item['kind']}] {item['excerpt']}"
                )
            print(
                f"NG: {len(result['findings'])} finding(s) in {result['checked_files']} file(s)."
            )
        else:
            print(
                f"OK: 0 findings in {result['checked_files']} file(s) "
                f"(skipped binary: {result['skipped_binary_files']})."
            )

    if result["status"] == "error":
        return 2
    return 1 if result["findings"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
