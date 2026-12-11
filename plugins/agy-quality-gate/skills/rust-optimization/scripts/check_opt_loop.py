#!/usr/bin/env python3
"""Rust 最適化の 2 段階検証ループ（参照オラクル固定 / Gate 1 / Gate 2）補助 CLI。

Python 標準ライブラリのみで動作し、以下の 3 サブコマンドを提供する。
- pin-oracle: // opt-oracle:begin <sym>〜// opt-oracle:end <sym> の SHA-256 記録と照合
- gate1-asm: cargo-show-asm と llvm-mca によるベースライン記録およびコスト比較
- gate2-equiv: オラクル非改ざん確認、タイムアウト付き cargo test、非空通過判定
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from typing import Any, Sequence

SCHEMA_VERSION = 1
CLI_NAME = "check_opt_loop"
CLI_VERSION = "0.13.3"
CLI_KIND = "cli"

PLUGIN_ROOT = Path(__file__).resolve().parents[3]

IDENT_RE = re.compile(r"^[A-Za-z0-9_:][A-Za-z0-9_:-]*$")
MCPU_RE = re.compile(r"^[A-Za-z0-9_.][A-Za-z0-9_.-]*$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

X86_BRANCH_RE = re.compile(r"^j[a-z]+$")
AARCH64_BRANCH_EXACT = frozenset({"b", "cbz", "cbnz", "tbz", "tbnz"})

MCA_INSTRUCTIONS_RE = re.compile(r"^\s*Instructions:\s*(\d+)\s*$", re.MULTILINE)
MCA_RTHROUGHPUT_RE = re.compile(
    r"^\s*Block RThroughput:\s*([0-9]+(?:\.[0-9]+)?)\s*$", re.MULTILINE
)
CARGO_TEST_RESULT_RE = re.compile(
    r"test result:\s+\w+\.\s+(\d+)\s+passed;\s+(\d+)\s+failed;\s+(\d+)\s+ignored;"
)

SECRET_MASK_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"gh[pousr]_[A-Za-z0-9_]{16,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"AIza[0-9A-Za-z\-_]{20,}"),
    re.compile(r"sk-[A-Za-z0-9\-_]{16,}"),
    re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-]{12,}"),
)

EXIT_OK = 0
EXIT_CHECK_OR_RUNTIME_FAIL = 1
EXIT_VALIDATION_OR_MISMATCH = 2
EXIT_INTERNAL_OR_SAFETY = 3


class CliError(Exception):
    """終了コードとエラー種別を保持する CLI 例外。"""

    def __init__(
        self,
        exit_code: int,
        status: str,
        message: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.exit_code = exit_code
        self.status = status
        self.message = message
        self.details = details or {}


def _mask_secrets(text: str) -> str:
    masked = text
    for pat in SECRET_MASK_PATTERNS:
        masked = pat.sub("[REDACTED]", masked)
    return masked


def _is_broken_pipe(exc: OSError) -> bool:
    if isinstance(exc, BrokenPipeError):
        return True
    err = getattr(exc, "errno", None)
    if err in (errno.EPIPE, errno.EINVAL):
        return True
    winerr = getattr(exc, "winerror", None)
    return winerr in (232, 109)


def _safe_write(stream: Any, text: str) -> bool:
    try:
        stream.write(text)
        stream.flush()
        return True
    except OSError as exc:
        if _is_broken_pipe(exc):
            return False
        raise


def _strict_json_dumps(data: Any) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False) + "\n"


def _reject_non_json_constant(value: str) -> None:
    raise ValueError(f"Invalid JSON constant: {value}")


def build_cli_schema() -> dict[str, Any]:
    """--cli-schema 用の自己記述 JSON オブジェクトを構築する。"""
    return {
        "schema_version": SCHEMA_VERSION,
        "name": CLI_NAME,
        "version": CLI_VERSION,
        "kind": CLI_KIND,
        "root_flags": [
            "--cli-schema",
            "--help",
            "--version",
        ],
        "subcommands": {
            "pin-oracle": [
                "--expected-sha256",
                "--file",
                "--format",
                "--help",
                "--mode",
                "--state-file",
                "--symbol",
            ],
            "gate1-asm": [
                "--bin",
                "--format",
                "--help",
                "--lib",
                "--manifest-path",
                "--mcpu",
                "--mode",
                "--package",
                "--primary-metric",
                "--state-file",
                "--symbol",
            ],
            "gate2-equiv": [
                "--expected-sha256",
                "--format",
                "--help",
                "--manifest-path",
                "--oracle-file",
                "--oracle-symbol",
                "--state-file",
                "--test-filter",
                "--timeout-sec",
            ],
        },
    }


def _validate_ident(value: str, flag_name: str) -> str:
    if not value or not IDENT_RE.fullmatch(value):
        raise CliError(
            EXIT_VALIDATION_OR_MISMATCH,
            "invalid_argument",
            f"{flag_name} に不正な値が指定されました。",
            {"flag": flag_name},
        )
    return value


def _validate_mcpu(value: str | None) -> str | None:
    if value is None:
        return None
    if not value or not MCPU_RE.fullmatch(value):
        raise CliError(
            EXIT_VALIDATION_OR_MISMATCH,
            "invalid_argument",
            "--mcpu に不正な値が指定されました。",
            {"flag": "--mcpu"},
        )
    return value


def _validate_sha256(value: str | None) -> str | None:
    if value is None:
        return None
    if not SHA256_RE.fullmatch(value):
        raise CliError(
            EXIT_VALIDATION_OR_MISMATCH,
            "invalid_argument",
            "--expected-sha256 は 64 桁の小文字 16 進数で指定してください。",
            {"flag": "--expected-sha256"},
        )
    return value


def _is_reparse_or_symlink(path: Path) -> bool:
    if os.path.islink(path):
        return True
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(attrs & reparse_flag)


def _check_safe_path(raw_path: str, flag_name: str, *, must_exist: bool) -> Path:
    if not raw_path or "\x00" in raw_path:
        raise CliError(
            EXIT_VALIDATION_OR_MISMATCH,
            "invalid_path",
            f"{flag_name} のパスが不正です。",
            {"flag": flag_name},
        )
    abs_path = Path(os.path.abspath(raw_path))
    anchor = Path(abs_path.anchor) if abs_path.anchor else None

    # 対象自身および全親階層についてシンボリックリンクとリパースポイントを検査する
    candidates = [abs_path, *abs_path.parents]
    for candidate in candidates:
        if anchor is not None and candidate == anchor:
            continue
        if os.path.lexists(candidate) and _is_reparse_or_symlink(candidate):
            raise CliError(
                EXIT_INTERNAL_OR_SAFETY,
                "safety_block",
                f"{flag_name} または親ディレクトリにシンボリックリンク／リパースポイントが含まれています。",
                {"flag": flag_name},
            )

    # 既存最深階層で realpath と abspath を比較（Windows 8.3 短縮名を含む場合を除く）
    existing = abs_path
    while not os.path.lexists(existing) and existing != existing.parent:
        existing = existing.parent
    if os.path.lexists(existing):
        raw_str = str(existing)
        if "~" not in raw_str:
            real_norm = os.path.normcase(os.path.realpath(raw_str))
            abs_norm = os.path.normcase(os.path.abspath(raw_str))
            if real_norm != abs_norm:
                raise CliError(
                    EXIT_INTERNAL_OR_SAFETY,
                    "safety_block",
                    f"{flag_name} の実体パスが一致しません（シンボリックリンクまたはジャンクションを拒否）。",
                    {"flag": flag_name},
                )

    if must_exist and not abs_path.is_file():
        raise CliError(
            EXIT_VALIDATION_OR_MISMATCH,
            "file_not_found",
            f"{flag_name} のファイルが存在しません。",
            {"flag": flag_name},
        )
    return abs_path


def _is_under_plugin_root(path: Path) -> bool:
    plugin_root_real = os.path.normcase(os.path.realpath(str(PLUGIN_ROOT)))
    sep = os.sep
    prefix = plugin_root_real if plugin_root_real.endswith(sep) else plugin_root_real + sep
    for candidate in (
        os.path.normcase(os.path.realpath(str(path))),
        os.path.normcase(os.path.abspath(str(path))),
    ):
        if candidate == plugin_root_real or candidate.startswith(prefix):
            return True
    return False


def _default_state_file(scope_key: str, symbol: str) -> Path:
    repo_hash = hashlib.sha256(scope_key.encode("utf-8")).hexdigest()[:16]
    sym_hash = hashlib.sha256(symbol.encode("utf-8")).hexdigest()[:16]
    temp_root = Path(os.path.realpath(tempfile.gettempdir()))
    return temp_root / "skills4agy-opt-loop" / repo_hash / f"{sym_hash}.json"


def _resolve_state_file(
    raw_state_file: str | None,
    scope_key: str,
    symbol: str,
    *,
    for_write: bool,
) -> Path:
    if raw_state_file is not None:
        state_path = _check_safe_path(raw_state_file, "--state-file", must_exist=False)
    else:
        state_path = _default_state_file(scope_key, symbol)
        state_path = _check_safe_path(str(state_path), "--state-file", must_exist=False)

    if for_write and _is_under_plugin_root(state_path):
        raise CliError(
            EXIT_INTERNAL_OR_SAFETY,
            "safety_block",
            "PLUGIN_ROOT 配下への状態ファイル書き込みは禁止されています。",
            {"flag": "--state-file"},
        )
    return state_path


def _load_state_json(state_path: Path) -> dict[str, Any]:
    if not state_path.is_file():
        return {}
    try:
        raw = state_path.read_text(encoding="utf-8")
        data = json.loads(raw, parse_constant=_reject_non_json_constant)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        raise CliError(
            EXIT_VALIDATION_OR_MISMATCH,
            "invalid_state_file",
            f"状態 JSON の読み込みに失敗しました: {exc}",
        ) from exc
    if not isinstance(data, dict):
        raise CliError(
            EXIT_VALIDATION_OR_MISMATCH,
            "invalid_state_file",
            "状態 JSON のルートはオブジェクトである必要があります。",
        )
    return data


def _write_state_json_atomic(state_path: Path, payload: dict[str, Any]) -> None:
    if _is_under_plugin_root(state_path):
        raise CliError(
            EXIT_INTERNAL_OR_SAFETY,
            "safety_block",
            "PLUGIN_ROOT 配下への書き込みは禁止されています。",
        )
    state_path.parent.mkdir(parents=True, exist_ok=True)
    # 作成後も親階層にシンボリックリンクが混入していないか再確認する
    _check_safe_path(str(state_path), "--state-file", must_exist=False)

    serialized = _strict_json_dumps(payload)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=str(state_path.parent),
            prefix=f".{state_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(serialized)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, state_path)
    except OSError as exc:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise CliError(
            EXIT_INTERNAL_OR_SAFETY,
            "state_write_failed",
            f"状態ファイルの書き込みに失敗しました: {exc}",
        ) from exc


def extract_oracle_sha256(file_path: Path, symbol: str) -> str:
    """マーカーで囲まれた厳密 1 ブロックを正規化して SHA-256 を算出する。"""
    try:
        raw = file_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise CliError(
            EXIT_VALIDATION_OR_MISMATCH,
            "oracle_read_failed",
            f"オラクルファイルの読み込みに失敗しました: {exc}",
        ) from exc

    normalized = raw.replace("\r\n", "\n").replace("\r", "\n")
    lines = [line.rstrip(" \t") for line in normalized.split("\n")]

    begin_marker = f"// opt-oracle:begin {symbol}"
    end_marker = f"// opt-oracle:end {symbol}"

    begin_indices: list[int] = []
    end_indices: list[int] = []
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if stripped == begin_marker:
            begin_indices.append(idx)
        elif stripped == end_marker:
            end_indices.append(idx)

    if len(begin_indices) == 0 and len(end_indices) == 0:
        raise CliError(
            EXIT_VALIDATION_OR_MISMATCH,
            "marker_not_found",
            f"マーカー '{begin_marker}' が見つかりません。",
            {"symbol": symbol},
        )
    if len(begin_indices) != 1 or len(end_indices) != 1:
        raise CliError(
            EXIT_VALIDATION_OR_MISMATCH,
            "marker_malformed",
            f"マーカー '{begin_marker}' / '{end_marker}' の個数が不正です（開始 {len(begin_indices)} 件、終了 {len(end_indices)} 件）。",
            {"symbol": symbol},
        )
    if begin_indices[0] >= end_indices[0]:
        raise CliError(
            EXIT_VALIDATION_OR_MISMATCH,
            "marker_malformed",
            f"マーカーの開始と終了の順序が不正です（{symbol}）。",
            {"symbol": symbol},
        )

    block_lines = lines[begin_indices[0] + 1 : end_indices[0]]
    canonical = "\n".join(block_lines) + "\n"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def count_branch_instructions(asm_text: str) -> int:
    """アセンブリ出力から x86_64 / aarch64 の分岐命令数を集計する。"""
    branches = 0
    for raw_line in asm_text.replace("\r\n", "\n").split("\n"):
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith(("#", ";", "//", ".")):
            continue
        if line.endswith(":"):
            continue
        # 行内コメントの除去
        for comment_tok in ("#", ";", "//"):
            if comment_tok in line:
                line = line.split(comment_tok, 1)[0].strip()
        if not line or line.endswith(":"):
            continue
        opcode = line.split(None, 1)[0].lower()
        if X86_BRANCH_RE.fullmatch(opcode):
            branches += 1
        elif opcode in AARCH64_BRANCH_EXACT or opcode.startswith("b."):
            branches += 1
    return branches


def parse_llvm_mca_metrics(mca_stdout: str) -> tuple[int, float]:
    """llvm-mca 出力から Instructions と Block RThroughput を抽出する。"""
    inst_match = MCA_INSTRUCTIONS_RE.search(mca_stdout)
    rt_match = MCA_RTHROUGHPUT_RE.search(mca_stdout)
    if not inst_match or not rt_match:
        raise CliError(
            EXIT_CHECK_OR_RUNTIME_FAIL,
            "mca_parse_failed",
            "llvm-mca 出力から Instructions または Block RThroughput を抽出できませんでした。",
        )
    return int(inst_match.group(1)), float(rt_match.group(1))


def parse_cargo_test_totals(output: str) -> tuple[int, int, int, int]:
    """全 test result: 行から passed / failed / ignored と一致行数を合算する。"""
    passed = 0
    failed = 0
    ignored = 0
    suites = 0
    for match in CARGO_TEST_RESULT_RE.finditer(output):
        passed += int(match.group(1))
        failed += int(match.group(2))
        ignored += int(match.group(3))
        suites += 1
    return passed, failed, ignored, suites


def _run_subprocess(
    cmd: list[str],
    *,
    input_text: str | None = None,
    timeout_sec: int = 60,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        input=input_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_sec,
        check=False,
    )


def _terminate_process_tree(proc: subprocess.Popen[str]) -> None:
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=15,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            pass
        try:
            proc.kill()
        except OSError:
            pass
    else:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass


def _run_cargo_test_with_timeout(
    cmd: list[str], timeout_sec: int
) -> tuple[int, str, bool]:
    kwargs: dict[str, Any] = {
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
    }
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        kwargs["start_new_session"] = True

    proc = subprocess.Popen(cmd, **kwargs)
    try:
        stdout, stderr = proc.communicate(timeout=timeout_sec)
        return int(proc.returncode or 0), f"{stdout}\n{stderr}", False
    except subprocess.TimeoutExpired:
        _terminate_process_tree(proc)
        try:
            stdout, stderr = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            stdout, stderr = "", ""
        return -1, f"{stdout}\n{stderr}", True


def _oracle_scope_key(file_path: Path) -> str:
    return "oracle:" + os.path.normcase(os.path.realpath(str(file_path)))


def _gate1_scope_key(
    manifest_path: Path,
    package: str | None,
    lib: bool,
    bin_name: str | None,
) -> str:
    norm_manifest = os.path.normcase(os.path.realpath(str(manifest_path)))
    return f"gate1:{norm_manifest}|pkg={package or ''}|lib={int(lib)}|bin={bin_name or ''}"


def _load_expected_oracle_sha(
    state_path: Path, file_path: Path, symbol: str
) -> str:
    state = _load_state_json(state_path)
    oracle_entry = state.get("oracle")
    if not isinstance(oracle_entry, dict):
        raise CliError(
            EXIT_VALIDATION_OR_MISMATCH,
            "missing_expected_sha256",
            "照合対象の期待 SHA-256 が状態ファイルに見つかりません。",
        )
    saved_symbol = oracle_entry.get("symbol")
    saved_file = oracle_entry.get("file")
    if saved_symbol != symbol or not isinstance(saved_file, str):
        raise CliError(
            EXIT_VALIDATION_OR_MISMATCH,
            "oracle_state_mismatch",
            "状態ファイル内のオラクル対象（symbol / file）が指定引数と一致しません。",
            {"expected_symbol": symbol, "recorded_symbol": saved_symbol},
        )
    if os.path.normcase(os.path.realpath(saved_file)) != os.path.normcase(
        os.path.realpath(str(file_path))
    ):
        raise CliError(
            EXIT_VALIDATION_OR_MISMATCH,
            "oracle_state_mismatch",
            "状態ファイル内のオラクル対象ファイルが指定引数と一致しません。",
            {"expected_symbol": symbol},
        )
    candidate = oracle_entry.get("sha256")
    if not isinstance(candidate, str) or not SHA256_RE.fullmatch(candidate):
        raise CliError(
            EXIT_VALIDATION_OR_MISMATCH,
            "missing_expected_sha256",
            "状態ファイル内の期待 SHA-256 が不正です。",
        )
    return candidate


def _handle_pin_oracle(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    symbol = _validate_ident(args.symbol, "--symbol")
    expected_arg = _validate_sha256(args.expected_sha256)
    file_path = _check_safe_path(args.file, "--file", must_exist=True)
    actual_sha = extract_oracle_sha256(file_path, symbol)
    scope_key = _oracle_scope_key(file_path)

    if args.mode == "pin":
        state_path = _resolve_state_file(
            args.state_file, scope_key, symbol, for_write=True
        )
        state = _load_state_json(state_path)
        state["oracle"] = {
            "symbol": symbol,
            "file": str(file_path),
            "sha256": actual_sha,
            "pinned_at": datetime.now(timezone.utc).isoformat(),
        }
        _write_state_json_atomic(state_path, state)
        return EXIT_OK, {
            "status": "pinned",
            "symbol": symbol,
            "file": str(file_path),
            "sha256": actual_sha,
            "state_file": str(state_path),
        }

    # verify
    expected_sha = expected_arg
    state_path_used: str | None = None
    if expected_sha is None:
        state_path = _resolve_state_file(
            args.state_file, scope_key, symbol, for_write=False
        )
        state_path_used = str(state_path)
        expected_sha = _load_expected_oracle_sha(state_path, file_path, symbol)

    if actual_sha != expected_sha:
        return EXIT_VALIDATION_OR_MISMATCH, {
            "status": "oracle_tampered",
            "symbol": symbol,
            "file": str(file_path),
            "expected_sha256": expected_sha,
            "actual_sha256": actual_sha,
            "state_file": state_path_used,
        }

    return EXIT_OK, {
        "status": "verified",
        "symbol": symbol,
        "file": str(file_path),
        "sha256": actual_sha,
        "state_file": state_path_used,
    }


def _check_gate1_tools() -> list[str]:
    missing: list[str] = []
    for name, cmd in (
        ("cargo-show-asm", ["cargo", "asm", "--version"]),
        ("llvm-mca", ["llvm-mca", "--version"]),
    ):
        try:
            proc = _run_subprocess(cmd, timeout_sec=15)
            if proc.returncode != 0:
                missing.append(name)
        except (OSError, subprocess.TimeoutExpired):
            missing.append(name)
    return missing


def _get_rustc_version() -> str:
    try:
        proc = _run_subprocess(["rustc", "-V"], timeout_sec=15)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise CliError(
            EXIT_CHECK_OR_RUNTIME_FAIL,
            "rustc_failed",
            f"rustc -V の実行に失敗しました: {exc}",
        ) from exc
    if proc.returncode != 0:
        raise CliError(
            EXIT_CHECK_OR_RUNTIME_FAIL,
            "rustc_failed",
            "rustc -V が非ゼロで終了しました。",
        )
    return proc.stdout.strip().splitlines()[0] if proc.stdout.strip() else ""


def _handle_gate1_asm(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    symbol = _validate_ident(args.symbol, "--symbol")
    package = _validate_ident(args.package, "--package") if args.package else None
    bin_name = _validate_ident(args.bin, "--bin") if args.bin else None
    mcpu = _validate_mcpu(args.mcpu)
    manifest_path = _check_safe_path(
        args.manifest_path, "--manifest-path", must_exist=True
    )
    scope_key = _gate1_scope_key(manifest_path, package, bool(args.lib), bin_name)
    state_path = _resolve_state_file(
        args.state_file,
        scope_key,
        symbol,
        for_write=(args.mode == "baseline"),
    )

    missing_tools = _check_gate1_tools()
    if missing_tools:
        return EXIT_OK, {
            "status": "skipped_missing_tools",
            "missing_tools": missing_tools,
            "symbol": symbol,
            "fallback_guidance": (
                "cargo-show-asm または llvm-mca が未導入のため Gate 1 をスキップしました。"
                "同一条件の cargo bench 短縮実行で代替してください。"
            ),
        }

    rustc_version = _get_rustc_version()

    asm_cmd = [
        "cargo",
        "asm",
        "--manifest-path",
        str(manifest_path),
        "--release",
    ]
    if package:
        asm_cmd.extend(["--package", package])
    if args.lib:
        asm_cmd.append("--lib")
    if bin_name:
        asm_cmd.extend(["--bin", bin_name])
    asm_cmd.append(symbol)

    try:
        asm_proc = _run_subprocess(asm_cmd, timeout_sec=120)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise CliError(
            EXIT_CHECK_OR_RUNTIME_FAIL,
            "asm_failed",
            f"cargo asm の実行に失敗しました: {exc}",
        ) from exc
    if asm_proc.returncode != 0:
        raise CliError(
            EXIT_CHECK_OR_RUNTIME_FAIL,
            "asm_failed",
            "cargo asm が非ゼロで終了しました。",
            {"returncode": asm_proc.returncode},
        )

    branches = count_branch_instructions(asm_proc.stdout)

    mca_cmd = ["llvm-mca"]
    if mcpu:
        mca_cmd.append(f"-mcpu={mcpu}")
    try:
        mca_proc = _run_subprocess(
            mca_cmd, input_text=asm_proc.stdout, timeout_sec=60
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise CliError(
            EXIT_CHECK_OR_RUNTIME_FAIL,
            "mca_failed",
            f"llvm-mca の実行に失敗しました: {exc}",
        ) from exc
    if mca_proc.returncode != 0:
        raise CliError(
            EXIT_CHECK_OR_RUNTIME_FAIL,
            "mca_failed",
            "llvm-mca が非ゼロで終了しました。",
            {"returncode": mca_proc.returncode},
        )

    instructions, rthroughput = parse_llvm_mca_metrics(mca_proc.stdout)
    metrics = {
        "rthroughput": rthroughput,
        "instructions": instructions,
        "branches": branches,
    }
    mcpu_recorded = mcpu or ""
    pkg_recorded = package or ""
    lib_recorded = bool(args.lib)
    bin_recorded = bin_name or ""

    if args.mode == "baseline":
        state = _load_state_json(state_path)
        state["gate1_baseline"] = {
            "rustc_version": rustc_version,
            "mcpu": mcpu_recorded,
            "symbol": symbol,
            "package": pkg_recorded,
            "lib": lib_recorded,
            "bin": bin_recorded,
            "metrics": metrics,
            "recorded_at": datetime.now(timezone.utc).isoformat(),
        }
        _write_state_json_atomic(state_path, state)
        return EXIT_OK, {
            "status": "baseline_recorded",
            "symbol": symbol,
            "rustc_version": rustc_version,
            "mcpu": mcpu_recorded,
            "metrics": metrics,
            "state_file": str(state_path),
        }

    # compare
    state = _load_state_json(state_path)
    baseline = state.get("gate1_baseline")
    if not isinstance(baseline, dict) or not isinstance(baseline.get("metrics"), dict):
        raise CliError(
            EXIT_VALIDATION_OR_MISMATCH,
            "missing_baseline",
            "比較対象のベースラインスナップショットが状態ファイルに見つかりません。",
        )

    if (
        baseline.get("rustc_version") != rustc_version
        or baseline.get("mcpu") != mcpu_recorded
        or baseline.get("symbol") != symbol
        or baseline.get("package", "") != pkg_recorded
        or baseline.get("lib", False) != lib_recorded
        or baseline.get("bin", "") != bin_recorded
    ):
        return EXIT_VALIDATION_OR_MISMATCH, {
            "status": "env_mismatch",
            "expected": {
                "rustc_version": baseline.get("rustc_version"),
                "mcpu": baseline.get("mcpu"),
                "symbol": baseline.get("symbol"),
                "package": baseline.get("package", ""),
                "lib": baseline.get("lib", False),
                "bin": baseline.get("bin", ""),
            },
            "actual": {
                "rustc_version": rustc_version,
                "mcpu": mcpu_recorded,
                "symbol": symbol,
                "package": pkg_recorded,
                "lib": lib_recorded,
                "bin": bin_recorded,
            },
        }

    primary = args.primary_metric
    base_metrics = baseline["metrics"]
    base_val = base_metrics.get(primary)
    curr_val = metrics[primary]
    if not isinstance(base_val, (int, float)) or isinstance(base_val, bool):
        raise CliError(
            EXIT_VALIDATION_OR_MISMATCH,
            "invalid_baseline",
            f"ベースラインの主指標 '{primary}' が不正です。",
        )

    improved = curr_val < base_val
    delta = {
        key: round(metrics[key] - base_metrics[key], 6)
        for key in ("rthroughput", "instructions", "branches")
        if isinstance(base_metrics.get(key), (int, float))
        and not isinstance(base_metrics.get(key), bool)
    }
    verdict = "improved" if improved else "rejected"
    exit_code = EXIT_OK if improved else EXIT_CHECK_OR_RUNTIME_FAIL
    return exit_code, {
        "status": "completed",
        "verdict": verdict,
        "primary_metric": primary,
        "symbol": symbol,
        "rustc_version": rustc_version,
        "mcpu": mcpu_recorded,
        "baseline": base_metrics,
        "current": metrics,
        "delta": delta,
    }


def _handle_gate2_equiv(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    manifest_path = _check_safe_path(
        args.manifest_path, "--manifest-path", must_exist=True
    )
    oracle_file = _check_safe_path(
        args.oracle_file, "--oracle-file", must_exist=True
    )
    test_filter = _validate_ident(args.test_filter, "--test-filter")
    oracle_symbol = _validate_ident(args.oracle_symbol, "--oracle-symbol")
    expected_arg = _validate_sha256(args.expected_sha256)

    if args.timeout_sec < 1:
        raise CliError(
            EXIT_VALIDATION_OR_MISMATCH,
            "invalid_argument",
            "--timeout-sec は 1 以上の整数で指定してください。",
            {"flag": "--timeout-sec"},
        )

    if expected_arg is None and args.state_file is None:
        raise CliError(
            EXIT_VALIDATION_OR_MISMATCH,
            "invalid_argument",
            "--expected-sha256 または --state-file のいずれかを指定してください。",
        )

    expected_sha = expected_arg
    if expected_sha is None:
        state_path = _resolve_state_file(
            args.state_file, _oracle_scope_key(oracle_file), oracle_symbol, for_write=False
        )
        expected_sha = _load_expected_oracle_sha(state_path, oracle_file, oracle_symbol)

    actual_sha = extract_oracle_sha256(oracle_file, oracle_symbol)
    if actual_sha != expected_sha:
        return EXIT_VALIDATION_OR_MISMATCH, {
            "status": "oracle_tampered",
            "oracle_symbol": oracle_symbol,
            "oracle_file": str(oracle_file),
            "expected_sha256": expected_sha,
            "actual_sha256": actual_sha,
            "cargo_test_executed": False,
        }

    cmd = [
        "cargo",
        "test",
        "--manifest-path",
        str(manifest_path),
        test_filter,
    ]
    try:
        returncode, combined_output, timed_out = _run_cargo_test_with_timeout(
            cmd, args.timeout_sec
        )
    except OSError as exc:
        raise CliError(
            EXIT_CHECK_OR_RUNTIME_FAIL,
            "cargo_test_failed",
            f"cargo test の起動に失敗しました: {exc}",
        ) from exc

    if timed_out:
        return EXIT_CHECK_OR_RUNTIME_FAIL, {
            "status": "timeout",
            "timeout_sec": args.timeout_sec,
            "test_filter": test_filter,
            "oracle_verified": True,
        }

    total_passed, total_failed, total_ignored, suite_count = parse_cargo_test_totals(
        combined_output
    )

    if total_failed > 0 or returncode != 0:
        return EXIT_CHECK_OR_RUNTIME_FAIL, {
            "status": "test_failed",
            "returncode": returncode,
            "oracle_verified": True,
            "test_filter": test_filter,
            "total_passed": total_passed,
            "total_failed": total_failed,
            "total_ignored": total_ignored,
            "suite_count": suite_count,
        }

    if total_passed < 1:
        return EXIT_CHECK_OR_RUNTIME_FAIL, {
            "status": "vacuous_pass",
            "returncode": returncode,
            "oracle_verified": True,
            "test_filter": test_filter,
            "total_passed": total_passed,
            "total_failed": total_failed,
            "total_ignored": total_ignored,
            "suite_count": suite_count,
        }

    return EXIT_OK, {
        "status": "passed",
        "returncode": returncode,
        "oracle_verified": True,
        "test_filter": test_filter,
        "total_passed": total_passed,
        "total_failed": total_failed,
        "total_ignored": total_ignored,
        "suite_count": suite_count,
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=CLI_NAME,
        description="Rust 最適化の 2 段階検証ループ補助 CLI。",
        allow_abbrev=False,
        exit_on_error=False,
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

    subparsers = parser.add_subparsers(dest="subcommand")

    pin = subparsers.add_parser(
        "pin-oracle",
        help="参照オラクルブロックの SHA-256 記録または照合を行う",
        allow_abbrev=False,
        exit_on_error=False,
    )
    pin.add_argument("--mode", choices=("pin", "verify"), required=True)
    pin.add_argument("--file", required=True)
    pin.add_argument("--symbol", required=True)
    pin.add_argument("--state-file", default=None)
    pin.add_argument("--expected-sha256", default=None)
    pin.add_argument("--format", choices=("json", "text"), default="json")

    gate1 = subparsers.add_parser(
        "gate1-asm",
        help="cargo-show-asm と llvm-mca でコスト指標を記録または比較する",
        allow_abbrev=False,
        exit_on_error=False,
    )
    gate1.add_argument("--mode", choices=("baseline", "compare"), required=True)
    gate1.add_argument("--manifest-path", required=True)
    gate1.add_argument("--symbol", required=True)
    gate1.add_argument("--package", default=None)
    gate1.add_argument("--lib", action="store_true")
    gate1.add_argument("--bin", default=None)
    gate1.add_argument("--mcpu", default=None)
    gate1.add_argument("--state-file", default=None)
    gate1.add_argument(
        "--primary-metric",
        choices=("rthroughput", "instructions", "branches"),
        default="rthroughput",
    )
    gate1.add_argument("--format", choices=("json", "text"), default="json")

    gate2 = subparsers.add_parser(
        "gate2-equiv",
        help="オラクル照合後にタイムアウト付き差分テストを実行し非空通過を検証する",
        allow_abbrev=False,
        exit_on_error=False,
    )
    gate2.add_argument("--manifest-path", required=True)
    gate2.add_argument("--test-filter", required=True)
    gate2.add_argument("--oracle-file", required=True)
    gate2.add_argument("--oracle-symbol", required=True)
    gate2.add_argument("--expected-sha256", default=None)
    gate2.add_argument("--state-file", default=None)
    gate2.add_argument("--timeout-sec", type=int, default=60)
    gate2.add_argument("--format", choices=("json", "text"), default="json")

    return parser


def _format_text(payload: dict[str, Any]) -> str:
    lines = [f"{key}: {value}" for key, value in payload.items()]
    return "\n".join(lines) + "\n"


def _detect_format(argv: Sequence[str]) -> str:
    for idx, token in enumerate(argv):
        if token == "--format" and idx + 1 < len(argv):
            if argv[idx + 1] in ("json", "text"):
                return argv[idx + 1]
        elif token.startswith("--format="):
            val = token.split("=", 1)[1]
            if val in ("json", "text"):
                return val
    return "json"


def _emit_error(err: CliError, fmt: str) -> int:
    payload: dict[str, Any] = {
        "status": err.status,
        "error": _mask_secrets(err.message),
    }
    if err.details:
        payload["details"] = err.details
    if fmt == "json":
        _safe_write(sys.stderr, _strict_json_dumps(payload))
    else:
        _safe_write(sys.stderr, f"ERROR [{err.status}]: {_mask_secrets(err.message)}\n")
    return err.exit_code


def main(argv: Sequence[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    fmt = _detect_format(raw_argv)

    parser = _build_parser()
    try:
        args = parser.parse_args(raw_argv)
    except SystemExit as exc:
        code = int(exc.code) if isinstance(exc.code, int) else EXIT_VALIDATION_OR_MISMATCH
        return EXIT_OK if code == 0 else EXIT_VALIDATION_OR_MISMATCH
    except argparse.ArgumentError as exc:
        return _emit_error(
            CliError(EXIT_VALIDATION_OR_MISMATCH, "invalid_argument", str(exc)),
            fmt,
        )

    if args.version:
        _safe_write(sys.stdout, f"{CLI_NAME} {CLI_VERSION}\n")
        return EXIT_OK
    if args.cli_schema:
        _safe_write(sys.stdout, _strict_json_dumps(build_cli_schema()))
        return EXIT_OK

    if not args.subcommand:
        return _emit_error(
            CliError(
                EXIT_VALIDATION_OR_MISMATCH,
                "missing_subcommand",
                "サブコマンド（pin-oracle / gate1-asm / gate2-equiv）を指定してください。",
            ),
            fmt,
        )

    try:
        if args.subcommand == "pin-oracle":
            exit_code, payload = _handle_pin_oracle(args)
        elif args.subcommand == "gate1-asm":
            exit_code, payload = _handle_gate1_asm(args)
        elif args.subcommand == "gate2-equiv":
            exit_code, payload = _handle_gate2_equiv(args)
        else:
            raise CliError(
                EXIT_VALIDATION_OR_MISMATCH,
                "unknown_subcommand",
                f"未知のサブコマンドです: {args.subcommand}",
            )
    except CliError as err:
        return _emit_error(err, getattr(args, "format", fmt))
    except Exception as exc:  # pragma: no cover - 予期しない内部例外の捕捉
        return _emit_error(
            CliError(
                EXIT_INTERNAL_OR_SAFETY,
                "internal_error",
                f"予期しない内部エラーが発生しました: {type(exc).__name__}",
            ),
            getattr(args, "format", fmt),
        )

    out_fmt = getattr(args, "format", fmt)
    rendered = _strict_json_dumps(payload) if out_fmt == "json" else _format_text(payload)
    if not _safe_write(sys.stdout, rendered):
        return EXIT_OK
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
