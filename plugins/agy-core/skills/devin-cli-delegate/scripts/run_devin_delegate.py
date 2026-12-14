#!/usr/bin/env python3
"""run_devin_delegate.py - Devin CLI 非対話委任の安全実行ラッパー。

無料枠モデル（swe-2-medium / swe-2-high / swe-2-max）完全一致、--permission-mode auto 固定、
--cloud 付与不能、ACP_BACKEND 環境変数除去、送信前秘密情報フェイルクローズ検査、
プロンプト文字数上限検査、同時実行数 1〜2 制限、および出力の原子的保存を機械強制する。

終了コード:
  0: 全ジョブ成功（または --dry-run / --version / --cli-schema 成功）
  1: 1 件以上のジョブが非 0 終了、タイムアウト、または起動失敗
  2: 引数エラー、モデル非許可、リパースポイント拒否、秘密情報検出、文字数上限超過などの実行前検証エラー
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Sequence
from urllib.parse import quote as url_quote

_PLUGIN_DECISION1_DIR = Path(__file__).resolve().parents[3] / "scripts" / "decision1"
if str(_PLUGIN_DECISION1_DIR) not in sys.path:
    sys.path.insert(0, str(_PLUGIN_DECISION1_DIR))

import decision_hygiene as dh  # noqa: E402

CLI_NAME = "run_devin_delegate"
CLI_VERSION = "0.11.0"
CLI_KIND = "cli"

ALLOWED_MODELS: frozenset[str] = frozenset(
    {
        "swe-2-medium",
        "swe-2-high",
        "swe-2-max",
    }
)
DEFAULT_MODEL = "swe-2-max"
DEFAULT_MAX_WORKERS = 2
MIN_WORKERS = 1
MAX_WORKERS = 2
DEFAULT_TIMEOUT = 300
MIN_TIMEOUT = 10
MAX_TIMEOUT = 1800
DEFAULT_MAX_PROMPT_CHARS = 9000
MAX_STDERR_SUMMARY_CHARS = 500

# 接続文字列のユーザー:パスワード@ホスト形式（[REDACTED] 等プレースホルダは後段で除外）
URL_CREDENTIAL_RE = re.compile(
    r"(?i)\b[a-z][a-z0-9+.-]{1,15}://[^/\s:@]{1,64}:([^/\s@]{3,})@[^\s/]+"
)

EXTRA_SECRET_DETECT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Bearer トークン", dh.BEARER_TOKEN_RE),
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
        "--cwd",
        "--dry-run",
        "--format",
        "--help",
        "--max-prompt-chars",
        "--max-workers",
        "--model",
        "--output-dir",
        "--prompt-file",
        "--respect-workspace-trust-false",
        "--timeout",
        "--version",
    ],
    "subcommands": {},
}


def _dump_strict_json(obj: Any, *, indent: int | None = None) -> str:
    return json.dumps(obj, ensure_ascii=False, allow_nan=False, indent=indent)


def _is_reparse_or_symlink(path: Path | str) -> bool:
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


def _has_reparse_in_path(path: Path | str) -> bool:
    raw = os.fspath(path)
    abs_target = os.path.abspath(raw)
    if os.path.lexists(raw) and _is_reparse_or_symlink(raw):
        return True
    if _path_anchor(raw) and _walk_components_has_reparse(raw):
        return True
    if os.path.lexists(abs_target) and _is_reparse_or_symlink(abs_target):
        return True
    if _walk_components_has_reparse(abs_target):
        return True
    return False


def _detect_prompt_secrets(text: str, env: dict[str, str]) -> list[str]:
    """プロンプト本文内の秘密情報カテゴリ一覧を返す（秘密実値は一切返さない）。"""
    hits = dh.scan_text_for_secrets(text)
    for label, pattern in EXTRA_SECRET_DETECT_PATTERNS:
        if pattern.search(text):
            hits.append(label)
    for m in URL_CREDENTIAL_RE.finditer(text):
        password = m.group(1)
        if password.upper() not in {"[REDACTED]", "REDACTED", "PASSWORD", "PASS", "<PASSWORD>"}:
            hits.append("接続文字列パスワード")
            break
    for env_name in _SECRET_ENV_NAMES:
        val = env.get(env_name, "")
        if len(val) >= 8:
            if val in text:
                hits.append(f"環境変数シークレット ({env_name})")
                continue
            quoted = url_quote(val, safe="")
            if quoted != val and quoted in text:
                hits.append(f"環境変数シークレット ({env_name})")
    # 重複除去（順序維持）
    seen: set[str] = set()
    unique: list[str] = []
    for h in hits:
        if h not in seen:
            seen.add(h)
            unique.append(h)
    return unique


def _sanitize_stderr_summary(stderr_text: str, env: dict[str, str]) -> str:
    """秘密情報を先にマスクしてから 1 行へ要約する。"""
    one_line = " ".join(stderr_text.splitlines()).strip()
    if not one_line:
        return ""
    env_secrets = tuple(
        val for name in _SECRET_ENV_NAMES if len(val := env.get(name, "")) >= 8
    )
    masked = dh.mask_secrets(
        one_line,
        secrets=env_secrets,
        extra_patterns=(dh.BEARER_TOKEN_RE, URL_CREDENTIAL_RE),
    )
    if len(masked) > MAX_STDERR_SUMMARY_CHARS:
        return masked[: MAX_STDERR_SUMMARY_CHARS - 3] + "..."
    return masked


def _build_devin_command(
    *,
    model: str,
    prompt_file: Path,
    respect_workspace_trust_false: bool,
) -> list[str]:
    cmd = [
        "devin",
        "--model",
        model,
        "--permission-mode",
        "auto",
        "-p",
        "--prompt-file",
        str(prompt_file),
    ]
    if respect_workspace_trust_false:
        cmd.extend(["--respect-workspace-trust", "false"])
    return cmd


def _atomic_write_utf8_lf(target: Path, content: str) -> None:
    """UTF-8 (BOM なし) かつ LF 改行で一時ファイル経由の原子的書込を行う。"""
    normalized = content.replace("\r\n", "\n").replace("\r", "\n")
    fd, tmp_name = tempfile.mkstemp(
        prefix=".run_devin_tmp_",
        suffix=".txt",
        dir=str(target.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(normalized)
        os.replace(tmp_path, target)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _plan_output_paths(
    prompt_files: Sequence[Path], output_dir: Path | None
) -> list[Path | None]:
    if output_dir is None:
        return [None for _ in prompt_files]
    assigned_lower: set[str] = set()
    planned: list[Path | None] = []
    for pf in prompt_files:
        stem = pf.stem or "prompt"
        candidate = f"{stem}.out.txt"
        suffix = 2
        while candidate.lower() in assigned_lower:
            candidate = f"{stem}_{suffix}.out.txt"
            suffix += 1
        assigned_lower.add(candidate.lower())
        planned.append(output_dir / candidate)
    return planned


def _validate_inputs(
    *,
    prompt_files_raw: Sequence[str],
    model: str,
    max_workers: int,
    cwd_raw: str,
    timeout: int,
    max_prompt_chars: int,
    output_dir_raw: str | None,
    env: dict[str, str],
) -> tuple[list[tuple[Path, int]], Path, Path | None, list[str]]:
    """全引数を実行前に検証し、(検証済みプロンプト一覧, cwd, output_dir, エラー一覧) を返す。"""
    errors: list[str] = []

    if model not in ALLOWED_MODELS:
        allowed_str = ", ".join(sorted(ALLOWED_MODELS))
        errors.append(
            f"許可されていないモデル '{model}' です（許可一覧: {allowed_str}）。"
        )

    if isinstance(max_workers, bool) or not (MIN_WORKERS <= max_workers <= MAX_WORKERS):
        errors.append(
            f"--max-workers は {MIN_WORKERS}〜{MAX_WORKERS} の整数で指定してください（指定値: {max_workers}）。"
        )

    if isinstance(timeout, bool) or not (MIN_TIMEOUT <= timeout <= MAX_TIMEOUT):
        errors.append(
            f"--timeout は {MIN_TIMEOUT}〜{MAX_TIMEOUT} 秒の整数で指定してください（指定値: {timeout}）。"
        )

    if isinstance(max_prompt_chars, bool) or max_prompt_chars < 1:
        errors.append(
            f"--max-prompt-chars は 1 以上の整数で指定してください（指定値: {max_prompt_chars}）。"
        )

    if not prompt_files_raw:
        errors.append("--prompt-file を 1 件以上指定してください。")

    cwd_path = Path(cwd_raw) if cwd_raw else Path.cwd()
    if _has_reparse_in_path(cwd_path):
        errors.append(f"--cwd にシンボリックリンクまたはリパースポイントを含めることはできません: {cwd_path}")
    elif not cwd_path.is_dir():
        errors.append(f"--cwd が実在ディレクトリではありません: {cwd_path}")
    else:
        cwd_path = Path(os.path.abspath(str(cwd_path)))

    output_dir: Path | None = None
    if output_dir_raw is not None:
        if not output_dir_raw.strip():
            errors.append("--output-dir に空文字列または空白のみは指定できません。")
        elif "\x00" in output_dir_raw:
            errors.append(
                "--output-dir に不正な制御文字（NUL）を含めることはできません。"
            )
        else:
            out_candidate = Path(output_dir_raw)
            if _has_reparse_in_path(out_candidate):
                errors.append(
                    f"--output-dir にシンボリックリンクまたはリパースポイントを含めることはできません: {out_candidate}"
                )
            elif out_candidate.exists() and not out_candidate.is_dir():
                errors.append(f"--output-dir がディレクトリではありません: {out_candidate}")
            else:
                output_dir = Path(os.path.abspath(str(out_candidate)))

    validated_prompts: list[tuple[Path, int]] = []
    for raw_pf in prompt_files_raw:
        pf = Path(raw_pf)
        if dh.classify_secret_path(pf) is not None:
            errors.append(
                f"機密ファイルパスをプロンプトとして送信できません: {pf.name}"
            )
            continue
        if _has_reparse_in_path(pf):
            errors.append(
                f"シンボリックリンクまたはリパースポイントのプロンプトファイルは拒否されます: {pf.name}"
            )
            continue
        if not pf.exists():
            errors.append(f"プロンプトファイルが存在しません: {pf}")
            continue
        try:
            st = os.lstat(pf)
        except OSError as exc:
            errors.append(f"プロンプトファイルの状態取得に失敗しました ({pf.name}): {exc}")
            continue
        if not stat.S_ISREG(st.st_mode):
            errors.append(f"通常ファイルではないプロンプトパスは拒否されます: {pf.name}")
            continue

        if max_prompt_chars >= 1 and st.st_size > max_prompt_chars * 4:
            errors.append(
                f"プロンプトファイルサイズが文字数上限を大きく超過しています ({pf.name}: {st.st_size} bytes > {max_prompt_chars} 文字上限)。"
            )
            continue

        try:
            raw_bytes = pf.read_bytes()
        except OSError as exc:
            errors.append(f"プロンプトファイルの読込に失敗しました ({pf.name}): {exc}")
            continue

        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            errors.append(f"プロンプトファイルが有効な UTF-8 ではありません: {pf.name}")
            continue

        char_count = len(text)
        if max_prompt_chars >= 1 and char_count > max_prompt_chars:
            errors.append(
                f"プロンプト文字数が上限を超過しています ({pf.name}: {char_count} > {max_prompt_chars} 文字)。"
            )
            continue

        secret_labels = _detect_prompt_secrets(text, env)
        if secret_labels:
            errors.append(
                f"秘密情報を検出したため送信を中止しました ({pf.name}: {', '.join(secret_labels)})。"
            )
            continue

        validated_prompts.append((Path(os.path.abspath(str(pf))), char_count))

    return validated_prompts, cwd_path, output_dir, errors


def _run_single_job(
    *,
    prompt_file: Path,
    model: str,
    cwd: Path,
    timeout: int,
    respect_workspace_trust_false: bool,
    output_path: Path | None,
    child_env: dict[str, str],
    runner: Callable[..., subprocess.CompletedProcess[str]],
) -> dict[str, Any]:
    cmd = _build_devin_command(
        model=model,
        prompt_file=prompt_file,
        respect_workspace_trust_false=respect_workspace_trust_false,
    )
    resolved_exe = shutil.which("devin", path=child_env.get("PATH"))
    if resolved_exe:
        cmd[0] = resolved_exe
    started = time.monotonic()
    timed_out = False
    exit_code = 1
    stdout_text = ""
    stderr_text = ""

    try:
        proc = runner(
            cmd,
            cwd=str(cwd),
            env=child_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            shell=False,
        )
        exit_code = int(proc.returncode)
        stdout_text = proc.stdout or ""
        stderr_text = proc.stderr or ""
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        exit_code = 124
        if isinstance(exc.stdout, bytes):
            stdout_text = exc.stdout.decode("utf-8", errors="replace")
        elif isinstance(exc.stdout, str):
            stdout_text = exc.stdout
        if isinstance(exc.stderr, bytes):
            stderr_text = exc.stderr.decode("utf-8", errors="replace")
        elif isinstance(exc.stderr, str):
            stderr_text = exc.stderr
        if not stderr_text:
            stderr_text = f"timeout after {timeout}s"
    except OSError as exc:
        exit_code = 127
        stderr_text = f"failed to launch devin: {exc}"

    elapsed_ms = int(round((time.monotonic() - started) * 1000))
    saved_output_path: str | None = None
    if output_path is not None and exit_code == 0 and not timed_out:
        try:
            _atomic_write_utf8_lf(output_path, stdout_text)
            saved_output_path = str(output_path)
        except OSError as exc:
            exit_code = 1
            write_err = f"failed to write output file ({output_path.name}): {exc}"
            stderr_text = f"{stderr_text}\n{write_err}".strip() if stderr_text else write_err

    return {
        "prompt_file": str(prompt_file),
        "exit_code": exit_code,
        "timed_out": timed_out,
        "elapsed_ms": elapsed_ms,
        "stdout": stdout_text,
        "stderr_summary": _sanitize_stderr_summary(stderr_text, child_env),
        "output_path": saved_output_path,
    }


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=CLI_NAME,
        description="無料枠 SWE-2 モデル・読み取り専用・同時最大 2 枠で Devin CLI を安全に委任実行する",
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
        "--prompt-file",
        action="append",
        default=[],
        help="送信する UTF-8 プロンプトファイルパス（複数回指定可）",
    )
    parser.add_argument(
        "--model",
        default=DEFAULT_MODEL,
        help=f"使用モデル（許可: {', '.join(sorted(ALLOWED_MODELS))}、既定: {DEFAULT_MODEL}）",
    )
    parser.add_argument(
        "--max-workers",
        type=int,
        default=DEFAULT_MAX_WORKERS,
        help=f"同時実行上限（{MIN_WORKERS}〜{MAX_WORKERS}、既定: {DEFAULT_MAX_WORKERS}）",
    )
    parser.add_argument(
        "--cwd",
        default="",
        help="実行時の作業ディレクトリ（既定: カレントディレクトリ）",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT,
        help=f"1 ジョブあたりのタイムアウト秒数（{MIN_TIMEOUT}〜{MAX_TIMEOUT}、既定: {DEFAULT_TIMEOUT}）",
    )
    parser.add_argument(
        "--max-prompt-chars",
        type=int,
        default=DEFAULT_MAX_PROMPT_CHARS,
        help=f"プロンプト文字数上限（既定: {DEFAULT_MAX_PROMPT_CHARS}）",
    )
    parser.add_argument(
        "--output-dir",
        default=None,
        help="各ジョブの標準出力を <stem>.out.txt へ原子的保存するディレクトリ",
    )
    parser.add_argument(
        "--format",
        choices=("json", "text"),
        default="json",
        help="出力形式（既定: json）",
    )
    parser.add_argument(
        "--respect-workspace-trust-false",
        action="store_true",
        help="信頼済みディレクトリ外で実行する際に --respect-workspace-trust false を付与する",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="外部コマンドを実行せず、検証結果と実行予定引数のみを返す",
    )
    return parser


def _render_text_output(report: dict[str, Any]) -> str:
    lines: list[str] = [
        f"{CLI_NAME} {CLI_VERSION} (model={report['model']}, dry_run={report['dry_run']}, max_workers={report['max_workers']})"
    ]
    if report["dry_run"]:
        for idx, job in enumerate(report["planned_jobs"], start=1):
            lines.append(
                f"[{idx}] {job['prompt_file']} ({job['prompt_chars']} chars) -> {' '.join(job['command'])}"
            )
    else:
        for idx, res in enumerate(report["results"], start=1):
            status = "TIMEOUT" if res["timed_out"] else f"rc={res['exit_code']}"
            lines.append(
                f"[{idx}] {res['prompt_file']} {status} ({res['elapsed_ms']} ms)"
                + (f" -> {res['output_path']}" if res["output_path"] else "")
            )
            if res["stderr_summary"]:
                lines.append(f"    stderr: {res['stderr_summary']}")
    return "\n".join(lines)


def main(
    argv: Sequence[str] | None = None,
    *,
    env: dict[str, str] | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> int:
    dh.configure_utf8_stdio()
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.version:
        print(f"{CLI_NAME} {CLI_VERSION}")
        return 0
    if args.cli_schema:
        print(_dump_strict_json(CLI_SCHEMA))
        return 0

    environ = dict(os.environ if env is None else env)
    validated_prompts, cwd_path, output_dir, errors = _validate_inputs(
        prompt_files_raw=args.prompt_file,
        model=args.model,
        max_workers=args.max_workers,
        cwd_raw=args.cwd,
        timeout=args.timeout,
        max_prompt_chars=args.max_prompt_chars,
        output_dir_raw=args.output_dir,
        env=environ,
    )
    if errors:
        for err in errors:
            safe_err = _sanitize_stderr_summary(err, environ) or err
            print(f"[{CLI_NAME}] ERROR: {safe_err}", file=sys.stderr)
        return 2

    prompt_paths = [p for p, _ in validated_prompts]
    planned_outputs = _plan_output_paths(prompt_paths, output_dir)

    if args.dry_run:
        planned_jobs = []
        for (pf, char_count), out_p in zip(validated_prompts, planned_outputs):
            planned_jobs.append(
                {
                    "prompt_file": str(pf),
                    "prompt_chars": char_count,
                    "command": _build_devin_command(
                        model=args.model,
                        prompt_file=pf,
                        respect_workspace_trust_false=args.respect_workspace_trust_false,
                    ),
                    "output_path": str(out_p) if out_p is not None else None,
                }
            )
        report: dict[str, Any] = {
            "status": "dry_run_ok",
            "dry_run": True,
            "model": args.model,
            "cwd": str(cwd_path),
            "max_workers": args.max_workers,
            "timeout": args.timeout,
            "acp_backend_removed": "ACP_BACKEND" in environ,
            "planned_jobs": planned_jobs,
        }
        if args.format == "json":
            print(_dump_strict_json(report, indent=2))
        else:
            print(_render_text_output(report))
        return 0

    if output_dir is not None:
        try:
            output_dir.mkdir(parents=True, exist_ok=True)
        except (OSError, ValueError) as exc:
            err_detail = _sanitize_stderr_summary(f"{output_dir}: {exc}", environ)
            print(
                f"[{CLI_NAME}] ERROR: --output-dir の作成に失敗しました ({err_detail})",
                file=sys.stderr,
            )
            return 2
        if _has_reparse_in_path(output_dir):
            print(
                f"[{CLI_NAME}] ERROR: --output-dir にリパースポイントが含まれています。",
                file=sys.stderr,
            )
            return 2

    child_env = dict(environ)
    child_env.pop("ACP_BACKEND", None)

    results: list[dict[str, Any]]
    with ThreadPoolExecutor(max_workers=args.max_workers) as pool:
        futures = [
            pool.submit(
                _run_single_job,
                prompt_file=pf,
                model=args.model,
                cwd=cwd_path,
                timeout=args.timeout,
                respect_workspace_trust_false=args.respect_workspace_trust_false,
                output_path=out_p,
                child_env=child_env,
                runner=runner,
            )
            for pf, out_p in zip(prompt_paths, planned_outputs)
        ]
        results = [f.result() for f in futures]

    any_failed = any(r["timed_out"] or r["exit_code"] != 0 for r in results)
    report = {
        "status": "partial_or_failed" if any_failed else "ok",
        "dry_run": False,
        "model": args.model,
        "cwd": str(cwd_path),
        "max_workers": args.max_workers,
        "timeout": args.timeout,
        "results": results,
    }
    if args.format == "json":
        print(_dump_strict_json(report, indent=2))
    else:
        print(_render_text_output(report))

    return 1 if any_failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
