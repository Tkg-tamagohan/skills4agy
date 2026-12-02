#!/usr/bin/env python3
"""実証的・非破壊コードレビュー用 Read-Only プリフライト CLI。

変更差分の取得、-M による純粋リネーム分離、linguist-generated・ロック・バイナリ除外、
規約文書探索、差分追加行のシークレット検出（実値マスク）と危険 API ヒント抽出、
check-only 検証コマンド候補検出およびオプトイン実行（前後 git status 検証付き）を行う。
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
from typing import Any, Callable

_DECISIONS_SCRIPTS_DIR = Path(__file__).resolve().parents[3] / "scripts" / "decision1"
if str(_DECISIONS_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_DECISIONS_SCRIPTS_DIR))

import decision_hygiene  # noqa: E402

DEFAULT_TIMEOUT_SECONDS = 60
MAX_UNTRACKED_SCAN_BYTES = 512 * 1024
MAX_DANGEROUS_HINTS = 100
MAX_OUTPUT_EXCERPT_CHARS = 800

LOCKFILE_NAMES: frozenset[str] = frozenset(
    {
        "Cargo.lock",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "bun.lock",
        "bun.lockb",
        "uv.lock",
        "poetry.lock",
        "Pipfile.lock",
        "Gemfile.lock",
        "composer.lock",
        "go.sum",
        "flake.lock",
        "pubspec.lock",
        "Podfile.lock",
        "packages.lock.json",
    }
)

MANIFEST_NAMES: frozenset[str] = frozenset(
    {
        "package.json",
        "Cargo.toml",
        "pyproject.toml",
        "requirements.txt",
        "go.mod",
        "Gemfile",
        "composer.json",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "pubspec.yaml",
    }
)

GOVERNANCE_DOC_EXACT_NAMES: tuple[str, ...] = (
    "REVIEW.md",
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "SECURITY_MODEL.md",
    "THREAT_MODEL.md",
)

SECRET_SCAN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    *decision_hygiene.SECRET_DETECT_PATTERNS,
    ("Bearer トークン", decision_hygiene.BEARER_TOKEN_RE),
)

DANGEROUS_API_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("Injection / 動的実行", "eval/exec/new Function", re.compile(r"\b(?:eval|exec)\s*\(|\bnew\s+Function\s*\(")),
    ("Command Injection", "shell=True / os.system / child_process", re.compile(r"\bshell\s*=\s*True\b|\bos\.system\s*\(|\bchild_process\b")),
    ("XSS / DOM 注入", "innerHTML / outerHTML / dangerouslySetInnerHTML / document.write", re.compile(r"\b(?:innerHTML|outerHTML|dangerouslySetInnerHTML)\b|\bdocument\.write\s*\(")),
    ("安全でないデシリアライズ", "pickle.loads / yaml.load", re.compile(r"\bpickle\.loads?\s*\(|\byaml\.load\s*\(")),
    ("TLS 検証無効化", "verify=False / rejectUnauthorized: false", re.compile(r"\bverify\s*=\s*False\b|\brejectUnauthorized\s*:\s*false\b")),
    ("メモリ安全性 (Rust)", "unsafe ブロック/関数", re.compile(r"\bunsafe\s*(?:\{|fn\b|impl\b)")),
)

DIFF_GIT_HEADER_RE = re.compile(r"^diff --git a/(.+?) b/(.+)$")
DIFF_PLUS_HEADER_RE = re.compile(r"^\+\+\+ b/(.+)$")
HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


class ReviewContextError(RuntimeError):
    """プリフライト収集時の実行エラー。"""


@dataclass
class RenameEntry:
    """-M で検出されたリネームまたは移動ファイル。"""

    old_path: str
    new_path: str
    similarity: int


@dataclass
class SecretFinding:
    """差分追加行または機密パスから検出したシークレット候補（実値は保持しない）。"""

    file: str
    line: int | None
    kinds: list[str]


@dataclass
class DangerousApiHint:
    """要 Traced 精査の危険 API シンク候補。"""

    file: str
    line: int
    category: str
    pattern: str


@dataclass
class CheckResult:
    """非破壊チェックコマンドの候補および実行結果。"""

    name: str
    command: list[str]
    status: str  # PASS | FAIL | SKIP
    exit_code: int | None = None
    summary: str = ""


@dataclass
class ReviewContext:
    """プリフライト CLI が生成する構造化コンテキスト。"""

    repo_root: str
    mode: str
    target: str
    substantive_files: list[str] = field(default_factory=list)
    pure_renames: list[RenameEntry] = field(default_factory=list)
    modified_renames: list[RenameEntry] = field(default_factory=list)
    untracked_files: list[str] = field(default_factory=list)
    excluded_generated: list[str] = field(default_factory=list)
    excluded_lockfiles: list[str] = field(default_factory=list)
    excluded_binaries: list[str] = field(default_factory=list)
    changed_manifests: list[str] = field(default_factory=list)
    governance_docs: list[str] = field(default_factory=list)
    secret_findings: list[SecretFinding] = field(default_factory=list)
    dangerous_api_hints: list[DangerousApiHint] = field(default_factory=list)
    dangerous_api_hints_truncated: bool = False
    checks: list[CheckResult] = field(default_factory=list)
    checks_executed: bool = False
    working_tree_dirty_after_checks: bool = False
    working_tree_diff_after_checks: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _normalize_rel_path(path_str: str) -> str:
    """パス区切りを POSIX 形式に正規化する。"""
    return path_str.strip().replace("\\", "/").removeprefix("./")


def _run_cmd(
    cmd: list[str],
    *,
    cwd: Path,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
) -> subprocess.CompletedProcess[str]:
    """UTF-8 デコード付きで外部コマンドを実行する。"""
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )


def resolve_repo_root(repo_root_arg: str | None, timeout: int = DEFAULT_TIMEOUT_SECONDS) -> Path:
    """対象 Git リポジトリのルートディレクトリを解決する。"""
    start_dir = Path(repo_root_arg).resolve() if repo_root_arg else Path.cwd().resolve()
    if not start_dir.exists():
        raise ReviewContextError(f"指定されたパスが存在しません: {start_dir}")
    res = _run_cmd(["git", "rev-parse", "--show-toplevel"], cwd=start_dir, timeout=timeout)
    if res.returncode != 0 or not res.stdout.strip():
        raise ReviewContextError(f"Git リポジトリのルートを解決できません: {start_dir}")
    return Path(res.stdout.strip()).resolve()


def has_head_commit(repo_root: Path, timeout: int = DEFAULT_TIMEOUT_SECONDS) -> bool:
    """リポジトリに HEAD コミットが存在するか判定する。"""
    res = _run_cmd(["git", "rev-parse", "--verify", "HEAD"], cwd=repo_root, timeout=timeout)
    return res.returncode == 0


def git_status_porcelain(repo_root: Path, timeout: int = DEFAULT_TIMEOUT_SECONDS) -> list[str]:
    """git status --porcelain=v1 の行一覧を返す。"""
    res = _run_cmd(
        ["git", "-c", "core.quotePath=false", "status", "--porcelain=v1", "-uall"],
        cwd=repo_root,
        timeout=timeout,
    )
    if res.returncode != 0:
        raise ReviewContextError(f"git status の実行に失敗しました: {res.stderr.strip()}")
    return [line.rstrip("\r\n") for line in res.stdout.splitlines() if line.strip()]


def parse_name_status(output: str) -> tuple[list[str], list[RenameEntry], list[RenameEntry]]:
    """git diff --name-status -M の出力から変更パス・純粋移動・移動+変更を分離する。"""
    all_paths: list[str] = []
    pure_renames: list[RenameEntry] = []
    modified_renames: list[RenameEntry] = []

    for raw_line in output.splitlines():
        line = raw_line.strip("\r\n")
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        status = parts[0]
        if status.startswith("R") and len(parts) >= 3:
            similarity_str = status[1:]
            similarity = int(similarity_str) if similarity_str.isdigit() else 0
            old_path = _normalize_rel_path(parts[1])
            new_path = _normalize_rel_path(parts[2])
            entry = RenameEntry(old_path=old_path, new_path=new_path, similarity=similarity)
            if similarity >= 100:
                pure_renames.append(entry)
            else:
                modified_renames.append(entry)
                all_paths.append(new_path)
        elif status.startswith("C") and len(parts) >= 3:
            all_paths.append(_normalize_rel_path(parts[2]))
        else:
            all_paths.append(_normalize_rel_path(parts[1]))

    return all_paths, pure_renames, modified_renames


def parse_numstat_binaries(output: str) -> set[str]:
    """git diff --numstat -M の出力からバイナリファイル集合を抽出する。"""
    binaries: set[str] = set()
    for raw_line in output.splitlines():
        line = raw_line.strip("\r\n")
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        if parts[0] == "-" and parts[1] == "-":
            path_part = parts[-1]
            # リネーム表記 "{a => b}" や "old => new" の場合は移動先を抽出
            if " => " in path_part:
                if "{" in path_part and "}" in path_part:
                    path_part = re.sub(r"\{[^{}]*? => ([^{}]*?)\}", r"\1", path_part)
                else:
                    path_part = path_part.split(" => ", 1)[1]
            binaries.add(_normalize_rel_path(path_part))
    return binaries


def check_linguist_generated(
    repo_root: Path,
    paths: list[str],
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
) -> set[str]:
    """git check-attr linguist-generated で生成ファイル集合を判定する。"""
    if not paths:
        return set()
    generated: set[str] = set()
    batch_size = 100
    for i in range(0, len(paths), batch_size):
        batch = paths[i : i + batch_size]
        res = _run_cmd(
            ["git", "-c", "core.quotePath=false", "check-attr", "linguist-generated", "--", *batch],
            cwd=repo_root,
            timeout=timeout,
        )
        if res.returncode != 0:
            continue
        for line in res.stdout.splitlines():
            # 形式: "<path>: linguist-generated: <value>"
            if ": linguist-generated: " not in line:
                continue
            path_part, value = line.rsplit(": linguist-generated: ", 1)
            if value.strip().lower() in {"set", "true"}:
                generated.add(_normalize_rel_path(path_part))
    return generated


def is_lockfile(path_str: str) -> bool:
    """パスがロックファイルに該当するか判定する。"""
    name = _normalize_rel_path(path_str).rsplit("/", 1)[-1]
    return name in LOCKFILE_NAMES


def is_manifest(path_str: str) -> bool:
    """パスが依存マニフェストに該当するか判定する。"""
    name = _normalize_rel_path(path_str).rsplit("/", 1)[-1]
    return name in MANIFEST_NAMES


def discover_governance_docs(repo_root: Path, changed_files: list[str]) -> list[str]:
    """リポジトリルートおよび変更ファイルの親ディレクトリ配下から規約・セキュリティ文書を収集する。"""
    candidate_dirs: set[Path] = {repo_root}
    for rel in changed_files:
        norm = _normalize_rel_path(rel)
        parent = (repo_root / norm).parent
        while True:
            try:
                parent.relative_to(repo_root)
            except ValueError:
                break
            candidate_dirs.add(parent)
            if parent == repo_root:
                break
            parent = parent.parent

    found: set[str] = set()
    for directory in candidate_dirs:
        if not directory.is_dir():
            continue
        for name in GOVERNANCE_DOC_EXACT_NAMES:
            target = directory / name
            if target.is_file():
                found.add(_normalize_rel_path(str(target.relative_to(repo_root))))
        for sec_file in directory.glob("SECURITY*.md"):
            if sec_file.is_file() and sec_file.name.startswith("SECURITY"):
                found.add(_normalize_rel_path(str(sec_file.relative_to(repo_root))))
        agents_rules = directory / ".agents" / "rules"
        if agents_rules.is_dir():
            for rule_file in agents_rules.glob("*.md"):
                if rule_file.is_file():
                    found.add(_normalize_rel_path(str(rule_file.relative_to(repo_root))))

    return sorted(found)


def scan_unified_diff_additions(
    diff_text: str,
    excluded_paths: set[str],
    *,
    max_hints: int = MAX_DANGEROUS_HINTS,
) -> tuple[list[SecretFinding], list[DangerousApiHint], bool]:
    """Unified diff の追加行（+）を走査し、シークレット候補（実値マスク済み）と危険 API ヒントを返す。"""
    secret_findings: list[SecretFinding] = []
    dangerous_hints: list[DangerousApiHint] = []
    hints_truncated = False

    current_file: str | None = None
    current_line = 0

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("diff --git "):
            match = DIFF_GIT_HEADER_RE.match(raw_line)
            current_file = _normalize_rel_path(match.group(2)) if match else None
            current_line = 0
            continue
        if raw_line.startswith("+++ "):
            plus_match = DIFF_PLUS_HEADER_RE.match(raw_line)
            if plus_match:
                current_file = _normalize_rel_path(plus_match.group(1))
            elif raw_line.strip() == "+++ /dev/null":
                current_file = None
            continue
        if raw_line.startswith("@@ "):
            hunk_match = HUNK_HEADER_RE.match(raw_line)
            if hunk_match:
                current_line = int(hunk_match.group(1))
            continue

        if current_file is None or current_file in excluded_paths:
            continue

        if raw_line.startswith("+") and not raw_line.startswith("+++"):
            added_text = raw_line[1:]
            kinds = decision_hygiene.scan_text_for_secrets(added_text, patterns=SECRET_SCAN_PATTERNS)
            if kinds:
                secret_findings.append(SecretFinding(file=current_file, line=current_line, kinds=kinds))

            for category, pattern_label, regex in DANGEROUS_API_PATTERNS:
                if regex.search(added_text):
                    if len(dangerous_hints) < max_hints:
                        dangerous_hints.append(
                            DangerousApiHint(
                                file=current_file,
                                line=current_line,
                                category=category,
                                pattern=pattern_label,
                            )
                        )
                    else:
                        hints_truncated = True
            current_line += 1
        elif raw_line.startswith(" "):
            current_line += 1

    return secret_findings, dangerous_hints, hints_truncated


def scan_untracked_files(
    repo_root: Path,
    untracked_files: list[str],
    excluded_paths: set[str],
    *,
    max_hints: int = MAX_DANGEROUS_HINTS,
) -> tuple[list[SecretFinding], list[DangerousApiHint], bool]:
    """未追跡テキストファイルを走査し、シークレット候補と危険 API ヒントを返す。"""
    secret_findings: list[SecretFinding] = []
    dangerous_hints: list[DangerousApiHint] = []
    hints_truncated = False

    for rel in untracked_files:
        if rel in excluded_paths:
            continue
        full_path = repo_root / rel
        if not full_path.is_file():
            continue
        try:
            raw_bytes = full_path.read_bytes()
        except OSError:
            continue
        if len(raw_bytes) > MAX_UNTRACKED_SCAN_BYTES or b"\x00" in raw_bytes[:4096]:
            continue
        text = raw_bytes.decode("utf-8", errors="replace")
        for line_no, line_text in enumerate(text.splitlines(), start=1):
            kinds = decision_hygiene.scan_text_for_secrets(line_text, patterns=SECRET_SCAN_PATTERNS)
            if kinds:
                secret_findings.append(SecretFinding(file=rel, line=line_no, kinds=kinds))
            for category, pattern_label, regex in DANGEROUS_API_PATTERNS:
                if regex.search(line_text):
                    if len(dangerous_hints) < max_hints:
                        dangerous_hints.append(
                            DangerousApiHint(
                                file=rel,
                                line=line_no,
                                category=category,
                                pattern=pattern_label,
                            )
                        )
                    else:
                        hints_truncated = True

    return secret_findings, dangerous_hints, hints_truncated


def detect_check_candidates(
    repo_root: Path,
    *,
    which_fn: Callable[[str], str | None] = shutil.which,
) -> list[tuple[str, list[str]]]:
    """リポジトリのマニフェスト構成からホワイトリスト範囲の check-only 検証コマンド候補を検出する。"""
    candidates: list[tuple[str, list[str]]] = []

    if (repo_root / "tsconfig.json").is_file():
        if which_fn("tsc"):
            candidates.append(("TypeScript 型チェック", ["tsc", "--noEmit"]))
        else:
            candidates.append(("TypeScript 型チェック", ["npx", "--no-install", "tsc", "--noEmit"]))

    if (repo_root / "Cargo.toml").is_file():
        candidates.append(("Rust コンパイル確認", ["cargo", "check", "--all-targets"]))

    if (repo_root / "go.mod").is_file():
        candidates.append(("Go 静的解析", ["go", "vet", "./..."]))

    pyproject_path = repo_root / "pyproject.toml"
    pyproject_text = ""
    if pyproject_path.is_file():
        try:
            pyproject_text = pyproject_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            pyproject_text = ""

    has_ruff_cfg = (
        (repo_root / "ruff.toml").is_file()
        or (repo_root / ".ruff.toml").is_file()
        or "[tool.ruff" in pyproject_text
    )
    if has_ruff_cfg:
        candidates.append(("Ruff 静的解析", ["ruff", "check", "."]))

    has_mypy_cfg = (
        (repo_root / "mypy.ini").is_file()
        or (repo_root / ".mypy.ini").is_file()
        or "[tool.mypy" in pyproject_text
    )
    if has_mypy_cfg:
        candidates.append(("Mypy 型チェック", ["mypy", "."]))

    return candidates


def _summarize_output(stdout: str, stderr: str) -> str:
    """検証コマンド出力をシークレットマスク済みで短く要約する。"""
    combined = "\n".join(part.strip() for part in (stdout, stderr) if part and part.strip())
    if not combined:
        return "出力なし"
    masked = decision_hygiene.mask_secrets(
        combined,
        extra_patterns=(decision_hygiene.BEARER_TOKEN_RE,),
    )
    first_lines = " / ".join(line.strip() for line in masked.splitlines()[:5] if line.strip())
    if len(first_lines) > MAX_OUTPUT_EXCERPT_CHARS:
        return first_lines[:MAX_OUTPUT_EXCERPT_CHARS] + "..."
    return first_lines


def execute_checks(
    repo_root: Path,
    candidates: list[tuple[str, list[str]]],
    *,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
    which_fn: Callable[[str], str | None] = shutil.which,
    runner: Callable[..., subprocess.CompletedProcess[str]] = _run_cmd,
) -> tuple[list[CheckResult], bool, list[str]]:
    """ホワイトリスト候補をタイムアウト付きで実行し、実行前後の git status --porcelain 一致を検証する。"""
    before_status = git_status_porcelain(repo_root, timeout=timeout)
    results: list[CheckResult] = []

    for name, command in candidates:
        if not which_fn(command[0]):
            results.append(
                CheckResult(
                    name=name,
                    command=command,
                    status="SKIP",
                    exit_code=None,
                    summary=f"コマンド未導入: {command[0]}",
                )
            )
            continue
        try:
            proc = runner(command, cwd=repo_root, timeout=timeout)
        except subprocess.TimeoutExpired:
            results.append(
                CheckResult(
                    name=name,
                    command=command,
                    status="SKIP",
                    exit_code=None,
                    summary=f"タイムアウト ({timeout}s)",
                )
            )
            continue
        except OSError as exc:
            results.append(
                CheckResult(
                    name=name,
                    command=command,
                    status="SKIP",
                    exit_code=None,
                    summary=f"実行不可: {exc}",
                )
            )
            continue

        status = "PASS" if proc.returncode == 0 else "FAIL"
        summary = "通過" if status == "PASS" else _summarize_output(proc.stdout, proc.stderr)
        results.append(
            CheckResult(
                name=name,
                command=command,
                status=status,
                exit_code=proc.returncode,
                summary=summary,
            )
        )

    after_status = git_status_porcelain(repo_root, timeout=timeout)
    dirty = before_status != after_status
    diff_entries = sorted(set(after_status) ^ set(before_status)) if dirty else []
    return results, dirty, diff_entries


def _collect_base_diff(
    repo_root: Path,
    base_ref: str,
    timeout: int,
) -> tuple[list[str], list[RenameEntry], list[RenameEntry], set[str], str]:
    """--base <ref> モードの差分データを収集する。"""
    diff_range = f"{base_ref}...HEAD"
    ns = _run_cmd(
        ["git", "-c", "core.quotePath=false", "diff", "--name-status", "-M", diff_range],
        cwd=repo_root,
        timeout=timeout,
    )
    if ns.returncode != 0:
        raise ReviewContextError(f"git diff ({diff_range}) の取得に失敗しました: {ns.stderr.strip()}")
    paths, pure_renames, modified_renames = parse_name_status(ns.stdout)

    numstat = _run_cmd(
        ["git", "-c", "core.quotePath=false", "diff", "--numstat", "-M", diff_range],
        cwd=repo_root,
        timeout=timeout,
    )
    binaries = parse_numstat_binaries(numstat.stdout) if numstat.returncode == 0 else set()

    diff_proc = _run_cmd(
        ["git", "-c", "core.quotePath=false", "diff", "-M", "-U0", diff_range],
        cwd=repo_root,
        timeout=timeout,
    )
    if diff_proc.returncode != 0:
        raise ReviewContextError(f"git diff 本文の取得に失敗しました: {diff_proc.stderr.strip()}")

    return paths, pure_renames, modified_renames, binaries, diff_proc.stdout


def _collect_working_tree_diff(
    repo_root: Path,
    timeout: int,
) -> tuple[list[str], list[RenameEntry], list[RenameEntry], list[str], set[str], str]:
    """--working-tree モードの未コミット変更と未追跡ファイルを収集する。"""
    status_lines = git_status_porcelain(repo_root, timeout=timeout)
    untracked = sorted(
        _normalize_rel_path(line[3:])
        for line in status_lines
        if line.startswith("?? ")
    )

    if has_head_commit(repo_root, timeout=timeout):
        base_args = ["HEAD"]
    else:
        base_args = ["--cached"]

    ns = _run_cmd(
        ["git", "-c", "core.quotePath=false", "diff", "--name-status", "-M", *base_args],
        cwd=repo_root,
        timeout=timeout,
    )
    if ns.returncode != 0:
        raise ReviewContextError(f"作業ツリー diff の取得に失敗しました: {ns.stderr.strip()}")
    paths, pure_renames, modified_renames = parse_name_status(ns.stdout)

    numstat = _run_cmd(
        ["git", "-c", "core.quotePath=false", "diff", "--numstat", "-M", *base_args],
        cwd=repo_root,
        timeout=timeout,
    )
    binaries = parse_numstat_binaries(numstat.stdout) if numstat.returncode == 0 else set()

    diff_proc = _run_cmd(
        ["git", "-c", "core.quotePath=false", "diff", "-M", "-U0", *base_args],
        cwd=repo_root,
        timeout=timeout,
    )
    if diff_proc.returncode != 0:
        raise ReviewContextError(f"作業ツリー diff 本文の取得に失敗しました: {diff_proc.stderr.strip()}")

    return paths, pure_renames, modified_renames, untracked, binaries, diff_proc.stdout


def _collect_pr_diff(
    repo_root: Path,
    pr_ref: str,
    timeout: int,
) -> tuple[list[str], str]:
    """--pr <num-or-url> モードで gh CLI 経由の Read-Only 差分を取得する。"""
    if not shutil.which("gh"):
        raise ReviewContextError("--pr の利用には gh CLI が必要です。")
    view_proc = _run_cmd(
        ["gh", "pr", "view", pr_ref, "--json", "files"],
        cwd=repo_root,
        timeout=timeout,
    )
    if view_proc.returncode != 0:
        raise ReviewContextError(f"gh pr view の取得に失敗しました: {view_proc.stderr.strip()}")
    try:
        payload = json.loads(view_proc.stdout)
    except json.JSONDecodeError as exc:
        raise ReviewContextError(f"gh pr view の JSON 解析に失敗しました: {exc}") from exc
    paths = [
        _normalize_rel_path(str(item.get("path", "")))
        for item in payload.get("files", [])
        if isinstance(item, dict) and item.get("path")
    ]
    diff_proc = _run_cmd(["gh", "pr", "diff", pr_ref], cwd=repo_root, timeout=timeout)
    if diff_proc.returncode != 0:
        raise ReviewContextError(f"gh pr diff の取得に失敗しました: {diff_proc.stderr.strip()}")
    return paths, diff_proc.stdout


def build_review_context(
    *,
    repo_root: Path,
    mode: str,
    target: str,
    run_checks: bool = False,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
    check_candidates_override: list[tuple[str, list[str]]] | None = None,
    which_fn: Callable[[str], str | None] = shutil.which,
) -> ReviewContext:
    """指定モードでコードレビュー用プリフライトコンテキストを組み立てる。"""
    untracked_files: list[str] = []
    pure_renames: list[RenameEntry] = []
    modified_renames: list[RenameEntry] = []
    binaries: set[str] = set()

    if mode == "base":
        paths, pure_renames, modified_renames, binaries, diff_text = _collect_base_diff(
            repo_root, target, timeout
        )
    elif mode == "working-tree":
        paths, pure_renames, modified_renames, untracked_files, binaries, diff_text = (
            _collect_working_tree_diff(repo_root, timeout)
        )
    elif mode == "pr":
        paths, diff_text = _collect_pr_diff(repo_root, target, timeout)
    else:
        raise ReviewContextError(f"未対応のモードです: {mode}")

    all_changed = sorted(set(paths) | set(untracked_files))
    generated_set = check_linguist_generated(repo_root, all_changed, timeout=timeout)
    lockfile_set = {p for p in all_changed if is_lockfile(p)}
    binary_set = {p for p in all_changed if p in binaries}

    excluded_all = generated_set | lockfile_set | binary_set
    substantive_files = [p for p in all_changed if p not in excluded_all]
    changed_manifests = [p for p in all_changed if is_manifest(p)]

    governance_docs = discover_governance_docs(repo_root, all_changed)

    # 機密ファイルパス自体の変更検出（実値は読まない）
    secret_findings: list[SecretFinding] = []
    for p in all_changed:
        path_kind = decision_hygiene.classify_secret_path(p)
        if path_kind is not None:
            label = "機密 .env ファイルパス" if path_kind == "env" else "機密鍵・認証情報ファイルパス"
            secret_findings.append(SecretFinding(file=p, line=None, kinds=[label]))

    diff_secrets, diff_hints, diff_truncated = scan_unified_diff_additions(
        diff_text, excluded_all
    )
    secret_findings.extend(diff_secrets)

    remaining_hints = max(0, MAX_DANGEROUS_HINTS - len(diff_hints))
    ut_secrets, ut_hints, ut_truncated = scan_untracked_files(
        repo_root,
        untracked_files,
        excluded_all,
        max_hints=remaining_hints,
    )
    secret_findings.extend(ut_secrets)
    dangerous_hints = diff_hints + ut_hints
    hints_truncated = diff_truncated or ut_truncated

    candidates = (
        check_candidates_override
        if check_candidates_override is not None
        else detect_check_candidates(repo_root, which_fn=which_fn)
    )

    warnings: list[str] = []
    dirty_after = False
    dirty_diff: list[str] = []
    if run_checks:
        checks, dirty_after, dirty_diff = execute_checks(
            repo_root,
            candidates,
            timeout=timeout,
            which_fn=which_fn,
        )
        if dirty_after:
            warnings.append(
                "検証コマンド実行後に git status --porcelain の変化を検知しました（非破壊制約の侵害疑い）。"
            )
    else:
        checks = [
            CheckResult(
                name=name,
                command=command,
                status="SKIP",
                exit_code=None,
                summary="--run-checks 未指定（候補検出のみ）",
            )
            for name, command in candidates
        ]

    return ReviewContext(
        repo_root=str(repo_root),
        mode=mode,
        target=target,
        substantive_files=substantive_files,
        pure_renames=pure_renames,
        modified_renames=modified_renames,
        untracked_files=untracked_files,
        excluded_generated=sorted(generated_set),
        excluded_lockfiles=sorted(lockfile_set),
        excluded_binaries=sorted(binary_set),
        changed_manifests=changed_manifests,
        governance_docs=governance_docs,
        secret_findings=secret_findings,
        dangerous_api_hints=dangerous_hints,
        dangerous_api_hints_truncated=hints_truncated,
        checks=checks,
        checks_executed=run_checks,
        working_tree_dirty_after_checks=dirty_after,
        working_tree_diff_after_checks=dirty_diff,
        warnings=warnings,
    )


def render_markdown(ctx: ReviewContext) -> str:
    """ReviewContext を Markdown 形式のサマリへ整形する。"""
    lines: list[str] = [
        "# コードレビュー プリフライト結果",
        "",
        f"- **対象モード**: `{ctx.mode}` (`{ctx.target}`)",
        f"- **実質レビュー対象**: {len(ctx.substantive_files)} 件",
        f"- **純粋リネーム (R100)**: {len(ctx.pure_renames)} 件",
        f"- **移動＋実質変更 (R<100)**: {len(ctx.modified_renames)} 件",
        f"- **除外 (生成 / ロック / バイナリ)**: {len(ctx.excluded_generated)} / {len(ctx.excluded_lockfiles)} / {len(ctx.excluded_binaries)} 件",
        f"- **シークレット検出候補**: {len(ctx.secret_findings)} 件",
        f"- **危険 API ヒント**: {len(ctx.dangerous_api_hints)} 件",
        "",
    ]

    if ctx.warnings:
        lines.append("## 警告")
        lines.append("")
        for warn in ctx.warnings:
            lines.append(f"- {warn}")
        lines.append("")

    if ctx.governance_docs:
        lines.append("## 検出した規約・セキュリティ文書")
        lines.append("")
        for doc in ctx.governance_docs:
            lines.append(f"- `{doc}`")
        lines.append("")

    if ctx.substantive_files:
        lines.append("## 実質レビュー対象ファイル")
        lines.append("")
        for path in ctx.substantive_files:
            lines.append(f"- `{path}`")
        lines.append("")

    if ctx.pure_renames:
        lines.append("## 純粋リネーム (R100)")
        lines.append("")
        for item in ctx.pure_renames:
            lines.append(f"- `{item.old_path}` -> `{item.new_path}` (R{item.similarity})")
        lines.append("")

    if ctx.secret_findings:
        lines.append("## シークレット検出候補（実値非表示）")
        lines.append("")
        for finding in ctx.secret_findings:
            loc = f"{finding.file}:{finding.line}" if finding.line is not None else finding.file
            lines.append(f"- `{loc}`: {', '.join(finding.kinds)}")
        lines.append("")

    lines.append("## 機械検証結果")
    lines.append("")
    lines.append("| 検証項目 | コマンド | 結果 | 要点 |")
    lines.append("| :--- | :--- | :--- | :--- |")
    if ctx.checks:
        for chk in ctx.checks:
            cmd_str = " ".join(chk.command)
            lines.append(f"| {chk.name} | `{cmd_str}` | {chk.status} | {chk.summary} |")
    else:
        lines.append("| 検出なし | - | SKIP | 対応する check-only 検証候補を未検出 |")
    lines.append("")

    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    """CLI 引数パーサーを構築する。"""
    parser = argparse.ArgumentParser(
        description="実証的・非破壊コードレビュー用 Read-Only プリフライト CLI"
    )
    target_group = parser.add_mutually_exclusive_group()
    target_group.add_argument("--base", help="比較ベース参照（例: main, origin/main）")
    target_group.add_argument(
        "--working-tree",
        action="store_true",
        help="未コミット変更と未追跡ファイルを対象にする",
    )
    target_group.add_argument("--pr", help="PR 番号または URL（gh CLI 経由・Read-Only）")

    parser.add_argument("--repo-root", help="対象 Git リポジトリのルートパス（省略時はカレントから解決）")
    parser.add_argument(
        "--format",
        choices=("json", "markdown"),
        default="json",
        help="出力形式（既定: json）",
    )
    parser.add_argument("--output", help="出力先ファイルパス（BOM なし UTF-8・LF で書き出し）")
    parser.add_argument(
        "--run-checks",
        action="store_true",
        help="ホワイトリスト範囲の check-only 検証コマンドを実行し、前後 git status を検証する",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"コマンド実行タイムアウト秒数（既定: {DEFAULT_TIMEOUT_SECONDS}）",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI エントリーポイント。"""
    decision_hygiene.configure_utf8_stdio()
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.timeout <= 0:
        print("エラー: --timeout には 1 以上の整数を指定してください。", file=sys.stderr)
        return 2

    try:
        repo_root = resolve_repo_root(args.repo_root, timeout=args.timeout)
        if args.working_tree:
            mode, target = "working-tree", "HEAD"
        elif args.pr:
            mode, target = "pr", args.pr
        else:
            mode, target = "base", args.base or "main"

        ctx = build_review_context(
            repo_root=repo_root,
            mode=mode,
            target=target,
            run_checks=args.run_checks,
            timeout=args.timeout,
        )
    except ReviewContextError as exc:
        print(f"エラー: {exc}", file=sys.stderr)
        return 2

    if args.format == "markdown":
        rendered = render_markdown(ctx)
    else:
        rendered = json.dumps(asdict(ctx), ensure_ascii=False, indent=2) + "\n"

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(rendered)

    return 1 if ctx.working_tree_dirty_after_checks else 0


if __name__ == "__main__":
    sys.exit(main())
