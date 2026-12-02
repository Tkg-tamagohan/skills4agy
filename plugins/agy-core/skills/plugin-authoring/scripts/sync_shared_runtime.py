#!/usr/bin/env python3
"""sync_shared_runtime.py - 共有ランタイム原本を各プラグイン配下へ同期・検証する CLI。

shared/decision1_runtime/ および shared/audit_runtime/ を単一の正本とし、
各プラグインの scripts/decision1/ と scripts/audit_runtime/ へ UTF-8・LF 改行で
決定論的にコピー（--write）または SHA-256 一致検証（--check）を行う。
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

DEFAULT_REPO_ROOT = Path(__file__).resolve().parents[5]

SYNC_MANIFEST: Tuple[Tuple[str, Tuple[str, ...], Tuple[str, ...]], ...] = (
    (
        "shared/decision1_runtime",
        ("decision_hygiene.py", "decision_common.py", "run_decisions.py"),
        (
            "plugins/agy-core/scripts/decision1",
            "plugins/agy-pr-review/scripts/decision1",
            "plugins/agy-quality-gate/scripts/decision1",
            "plugins/agy-spec-writing/scripts/decision1",
            "plugins/agy-web-cloud/scripts/decision1",
        ),
    ),
    (
        "shared/audit_runtime",
        ("argparse_flag_audit.py",),
        (
            "plugins/agy-core/scripts/audit_runtime",
            "plugins/agy-quality-gate/scripts/audit_runtime",
        ),
    ),
)


def configure_utf8_stdio() -> None:
    """標準出力・標準エラーを UTF-8 (errors='replace') に再設定する。"""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError):
                pass


def _normalize_text_bytes(raw: bytes) -> bytes:
    """CRLF および単独 CR 改行を LF へ正規化したバイト列を返す。"""
    return raw.replace(b"\r\n", b"\n").replace(b"\r", b"\n")


def sha256_file(path: Path) -> str:
    """ファイルの改行正規化済み SHA-256 hex ダイジェストを返す。"""
    raw = _normalize_text_bytes(path.read_bytes())
    return hashlib.sha256(raw).hexdigest()


def _iter_target_files(target_dir: Path) -> List[Path]:
    """__pycache__ を除き、同期先ディレクトリ内の実ファイルを相対パス昇順で返す。"""
    found: List[Path] = []
    for item in sorted(target_dir.rglob("*"), key=lambda p: p.relative_to(target_dir).as_posix()):
        rel_parts = item.relative_to(target_dir).parts
        if "__pycache__" in rel_parts:
            continue
        if item.is_file():
            found.append(item)
    return found


def sync_write(root: Path) -> Tuple[List[str], List[str]]:
    """原本から全同期先へ UTF-8・LF でコピーし、マニフェスト外の不要 .py を削除する。"""
    resolved_root = root.resolve()
    copied: List[str] = []
    removed: List[str] = []

    for src_dir_rel, filenames, target_dirs in SYNC_MANIFEST:
        src_dir = resolved_root / src_dir_rel
        if not src_dir.is_dir():
            raise FileNotFoundError(f"共有ランタイム原本ディレクトリが見つかりません: {src_dir_rel}")

        src_contents: Dict[str, str] = {}
        for filename in filenames:
            src_file = src_dir / filename
            if not src_file.is_file():
                raise FileNotFoundError(
                    f"共有ランタイム原本ファイルが見つかりません: {src_dir_rel}/{filename}"
                )
            text = src_file.read_text(encoding="utf-8")
            src_contents[filename] = text.replace("\r\n", "\n").replace("\r", "\n")

        expected_set = set(filenames)
        for target_dir_rel in target_dirs:
            target_dir = resolved_root / target_dir_rel
            target_dir.mkdir(parents=True, exist_ok=True)

            for existing in _iter_target_files(target_dir):
                rel_name = existing.relative_to(target_dir).as_posix()
                if rel_name not in expected_set and existing.suffix.lower() == ".py":
                    existing.unlink()
                    removed.append(f"{target_dir_rel}/{rel_name}")

            for filename in filenames:
                dst_file = target_dir / filename
                with dst_file.open("w", encoding="utf-8", newline="\n") as fh:
                    fh.write(src_contents[filename])
                copied.append(f"{target_dir_rel}/{filename}")

    return copied, removed


def check_sync(root: Path) -> Tuple[bool, List[str]]:
    """原本と全同期先のファイル集合および SHA-256 ダイジェスト一致を検証する。"""
    resolved_root = root.resolve()
    errors: List[str] = []

    for src_dir_rel, filenames, target_dirs in SYNC_MANIFEST:
        src_dir = resolved_root / src_dir_rel
        if not src_dir.is_dir():
            errors.append(f"missing source directory: {src_dir_rel}")
            continue

        src_hashes: Dict[str, str] = {}
        for filename in filenames:
            src_file = src_dir / filename
            if not src_file.is_file():
                errors.append(f"missing source file: {src_dir_rel}/{filename}")
                continue
            src_hashes[filename] = sha256_file(src_file)

        expected_set = set(filenames)
        for target_dir_rel in target_dirs:
            target_dir = resolved_root / target_dir_rel
            if not target_dir.is_dir():
                errors.append(f"missing target directory: {target_dir_rel}")
                continue

            actual_files = {
                path.relative_to(target_dir).as_posix(): path
                for path in _iter_target_files(target_dir)
            }

            for extra in sorted(set(actual_files) - expected_set):
                extra_hash = sha256_file(actual_files[extra])[:12]
                errors.append(
                    f"extra file in target: {target_dir_rel}/{extra} (sha256={extra_hash})"
                )

            for missing in sorted(expected_set - set(actual_files)):
                expected_hash = src_hashes.get(missing, "unknown")[:12]
                errors.append(
                    f"missing target file: {target_dir_rel}/{missing} (expected={expected_hash})"
                )

            for filename in filenames:
                if filename not in src_hashes or filename not in actual_files:
                    continue
                src_digest = src_hashes[filename]
                dst_digest = sha256_file(actual_files[filename])
                if src_digest != dst_digest:
                    errors.append(
                        f"hash mismatch: {target_dir_rel}/{filename} "
                        f"target={dst_digest[:12]} expected={src_digest[:12]}"
                    )

    return len(errors) == 0, errors


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="共有ランタイム原本を各プラグインの scripts/ 配下へ同期・検証する"
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--write",
        action="store_true",
        help="原本から全同期先へ UTF-8・LF でコピーし、不要 .py を削除する",
    )
    mode.add_argument(
        "--check",
        action="store_true",
        help="原本と全同期先のファイル集合と SHA-256 一致を検証する",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=DEFAULT_REPO_ROOT,
        help="モノレポのルートディレクトリ（既定: リポジトリルート）",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    configure_utf8_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)
    root: Path = args.root

    if args.write:
        copied, removed = sync_write(root)
        print(f"[OK] synced {len(copied)} file(s), removed {len(removed)} extraneous file(s).")
        for rel in removed:
            print(f"  removed: {rel}")
        return 0

    ok, errors = check_sync(root)
    if ok:
        total_targets = sum(len(files) * len(targets) for _, files, targets in SYNC_MANIFEST)
        print(f"[PASS] shared runtime sync verified ({total_targets} target file(s)).")
        return 0

    print(f"[FAIL] shared runtime sync mismatch ({len(errors)} issue(s)):")
    for err in errors:
        print(f"  - {err}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
