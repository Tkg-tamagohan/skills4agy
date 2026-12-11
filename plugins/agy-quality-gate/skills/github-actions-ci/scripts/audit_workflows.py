#!/usr/bin/env python3
"""
audit_workflows.py - GitHub Actions ワークフロー YAML の静的構成監査 CLI

github-actions-ci スキルが定める決定論的不変条件を Python 標準ライブラリのみで検査する。
  - GHA-PATHS-IGNORE: on: 配下の paths-ignore 使用（必須チェック永久 Pending の原因）
  - GHA-GIT-DIFF-RENAMES: git diff --name-only / --name-status での --no-renames 欠落
  - GHA-TOP-PERMISSIONS: トップレベル permissions 未設定または過剰な write 権限
  - GHA-JOB-TIMEOUT: ジョブ単位の timeout-minutes 未設定
  - GHA-CONCURRENCY-CANCEL: push / merge_group を含むワークフローでの無条件 cancel-in-progress: true
  - GHA-MERGE-GROUP: pull_request と push を持つワークフローでの merge_group 未定義（既定 warn）
  - GHA-AGGREGATE-ALWAYS: 集約ジョブ（summary/gate 系）での if: always() 未設定

終了コード:
  0: error 級の違反なし
  1: error 級の違反あり
  2: 引数エラー、対象ワークフローなし、または読み込み・UTF-8 デコードエラー
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

TOP_KEY_RE = re.compile(r"""^['"]?([A-Za-z0-9_-]+)['"]?\s*:(.*)$""")
KEY_RE = re.compile(r"""^['"]?([A-Za-z0-9_-]+)['"]?\s*:(.*)$""")
SEQ_ITEM_RE = re.compile(r"""^-\s+['"]?([A-Za-z0-9_-]+)['"]?(?:\s|$)""")
AGGREGATE_JOB_RE = re.compile(
    r"(summary|all[-_]?checks|gate|ci[-_]?status|required[-_]?checks)",
    re.IGNORECASE,
)
GIT_DIFF_NAMES_RE = re.compile(
    r"\bgit\s+diff\b[^\n]*(?:--name-only|--name-status)\b"
)
NO_RENAMES_RE = re.compile(r"--no-renames\b")


@dataclass(frozen=True)
class WorkflowFinding:
    file: str
    line: int
    rule: str
    severity: str
    message: str


def configure_utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError):
                pass


def _strip_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _split_top_sections(lines: List[str]) -> Dict[str, Tuple[int, List[Tuple[int, str]]]]:
    sections: Dict[str, Tuple[int, List[Tuple[int, str]]]] = {}
    current_key: Optional[str] = None
    for idx, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not raw.startswith((" ", "\t")):
            m = TOP_KEY_RE.match(raw)
            if m:
                current_key = m.group(1)
                rest = _strip_comment(m.group(2)).strip()
                sections[current_key] = (idx, [(idx, rest)] if rest else [])
            else:
                current_key = None
        elif current_key is not None:
            sections[current_key][1].append((idx, raw))
    return sections


def _parse_on_triggers(on_section: Optional[Tuple[int, List[Tuple[int, str]]]]) -> Tuple[set[str], List[int]]:
    triggers: set[str] = set()
    paths_ignore_lines: List[int] = []
    if not on_section:
        return triggers, paths_ignore_lines
    start_line, entries = on_section
    trigger_indent: Optional[int] = None
    for lineno, content in entries:
        cleaned = _strip_comment(content).strip()
        if not cleaned:
            continue
        if lineno == start_line and not content.startswith((" ", "\t")):
            # inline: on: [push, pull_request] or on: push
            inner = cleaned.strip("[]")
            for tok in inner.split(","):
                tok = tok.strip().strip("'\"")
                if tok:
                    triggers.add(tok)
            continue
        indent = len(content) - len(content.lstrip(" "))
        if trigger_indent is None:
            trigger_indent = indent
        if indent == trigger_indent:
            m_seq = SEQ_ITEM_RE.match(cleaned)
            if m_seq:
                triggers.add(m_seq.group(1))
            else:
                m_key = KEY_RE.match(cleaned)
                if m_key:
                    triggers.add(m_key.group(1))
        if re.search(r"""['"]?paths-ignore['"]?\s*:""", cleaned):
            paths_ignore_lines.append(lineno)
    return triggers, paths_ignore_lines


def _split_jobs(jobs_section: Optional[Tuple[int, List[Tuple[int, str]]]]) -> Dict[str, Tuple[int, List[Tuple[int, str]]]]:
    jobs: Dict[str, Tuple[int, List[Tuple[int, str]]]] = {}
    if not jobs_section:
        return jobs
    job_indent: Optional[int] = None
    current_job: Optional[str] = None
    for lineno, content in jobs_section[1]:
        cleaned = _strip_comment(content).strip()
        if not cleaned:
            continue
        indent = len(content) - len(content.lstrip(" "))
        if job_indent is None:
            job_indent = indent
        if indent == job_indent:
            m = KEY_RE.match(cleaned)
            if m:
                current_job = m.group(1)
                jobs[current_job] = (lineno, [])
                continue
        if current_job is not None:
            jobs[current_job][1].append((lineno, content))
    return jobs


def _iter_logical_lines(lines: List[str]) -> List[Tuple[int, str]]:
    """末尾のバックスラッシュによる行継続を結合した (開始行番号, 論理行) を返す。"""
    logical: List[Tuple[int, str]] = []
    buf: List[str] = []
    start_lineno: Optional[int] = None
    for idx, raw in enumerate(lines, start=1):
        cleaned = _strip_comment(raw).rstrip()
        if start_lineno is None:
            if not cleaned.strip():
                continue
            start_lineno = idx
        if cleaned.endswith("\\"):
            buf.append(cleaned[:-1].rstrip())
        else:
            buf.append(cleaned.strip() if len(buf) > 0 else cleaned)
            logical.append((start_lineno, " ".join(part for part in buf if part)))
            buf = []
            start_lineno = None
    if buf and start_lineno is not None:
        logical.append((start_lineno, " ".join(part for part in buf if part)))
    return logical


def audit_workflow_text(
    file_label: str,
    text: str,
    *,
    require_merge_group: bool = False,
) -> List[WorkflowFinding]:
    lines = text.splitlines()
    sections = _split_top_sections(lines)
    findings: List[WorkflowFinding] = []

    # 1. on: triggers & paths-ignore
    triggers, paths_ignore_lines = _parse_on_triggers(sections.get("on"))
    for lineno in paths_ignore_lines:
        findings.append(
            WorkflowFinding(
                file=file_label,
                line=lineno,
                rule="GHA-PATHS-IGNORE",
                severity="error",
                message="on: 配下で paths-ignore を使用しています（必須チェックが永久 Pending になる恐れ）",
            )
        )

    # 2. merge_group presence for PR+push CI workflows
    if "pull_request" in triggers and "push" in triggers and "merge_group" not in triggers:
        on_line = sections["on"][0] if "on" in sections else 1
        findings.append(
            WorkflowFinding(
                file=file_label,
                line=on_line,
                rule="GHA-MERGE-GROUP",
                severity="error" if require_merge_group else "warn",
                message="pull_request と push を持つワークフローに merge_group トリガーがありません",
            )
        )

    # 3. top-level permissions
    perm_section = sections.get("permissions")
    if perm_section is None:
        findings.append(
            WorkflowFinding(
                file=file_label,
                line=1,
                rule="GHA-TOP-PERMISSIONS",
                severity="error",
                message="トップレベル permissions が未定義です（contents: read 等で最小権限を明示してください）",
            )
        )
    else:
        _, perm_entries = perm_section
        for lineno, content in perm_entries:
            cleaned = _strip_comment(content).strip()
            if (
                re.search(r"""['"]?write-all['"]?""", cleaned)
                or re.search(r""":\s*['"]?write\b""", cleaned)
            ):
                findings.append(
                    WorkflowFinding(
                        file=file_label,
                        line=lineno,
                        rule="GHA-TOP-PERMISSIONS",
                        severity="error",
                        message="トップレベル permissions に write 権限があります（最小権限にして必要ジョブへ限定してください）",
                    )
                )
                break

    # 4. concurrency cancel-in-progress
    conc_section = sections.get("concurrency")
    if conc_section is not None and ({"push", "merge_group"} & triggers):
        for lineno, content in conc_section[1]:
            cleaned = _strip_comment(content).strip()
            if re.match(r"^cancel-in-progress\s*:\s*true\s*$", cleaned, re.IGNORECASE):
                findings.append(
                    WorkflowFinding(
                        file=file_label,
                        line=lineno,
                        rule="GHA-CONCURRENCY-CANCEL",
                        severity="error",
                        message="push/merge_group を含むワークフローで cancel-in-progress: true が無条件です（pull_request 限定にしてください）",
                    )
                )

    # 5. per-job timeout-minutes & aggregate job if: always()
    jobs = _split_jobs(sections.get("jobs"))
    for job_name, (job_line, job_entries) in jobs.items():
        has_timeout = False
        has_needs = False
        has_if_always = False
        is_reusable_call = False
        prop_indent: Optional[int] = None
        in_if_block = False
        for _, content in job_entries:
            cleaned = _strip_comment(content).strip()
            if not cleaned:
                continue
            indent = len(content) - len(content.lstrip(" "))
            if prop_indent is None:
                prop_indent = indent
            if indent == prop_indent:
                in_if_block = False
                if re.match(r"""^['"]?timeout-minutes['"]?\s*:""", cleaned):
                    has_timeout = True
                if re.match(r"""^['"]?needs['"]?\s*:""", cleaned):
                    has_needs = True
                if re.match(r"""^['"]?uses['"]?\s*:""", cleaned):
                    is_reusable_call = True
                if re.match(r"""^['"]?if['"]?\s*:""", cleaned):
                    in_if_block = True
                    if re.search(r"\balways\(\)", cleaned):
                        has_if_always = True
            elif in_if_block and indent > prop_indent:
                if re.search(r"\balways\(\)", cleaned):
                    has_if_always = True
        if not has_timeout and not is_reusable_call:
            findings.append(
                WorkflowFinding(
                    file=file_label,
                    line=job_line,
                    rule="GHA-JOB-TIMEOUT",
                    severity="error",
                    message=f"ジョブ '{job_name}' に timeout-minutes が設定されていません",
                )
            )
        if has_needs and AGGREGATE_JOB_RE.search(job_name) and not has_if_always:
            findings.append(
                WorkflowFinding(
                    file=file_label,
                    line=job_line,
                    rule="GHA-AGGREGATE-ALWAYS",
                    severity="error",
                    message=f"集約ジョブ '{job_name}' に if: always() が設定されていません",
                )
            )

    # 6. git diff --name-only / --name-status without --no-renames (line-continuation aware)
    for start_lineno, logical_line in _iter_logical_lines(lines):
        if GIT_DIFF_NAMES_RE.search(logical_line) and not NO_RENAMES_RE.search(logical_line):
            findings.append(
                WorkflowFinding(
                    file=file_label,
                    line=start_lineno,
                    rule="GHA-GIT-DIFF-RENAMES",
                    severity="error",
                    message="git diff のファイル列挙に --no-renames が欠落しています（移動元削除の見落とし防止）",
                )
            )

    return findings


def discover_workflows(repo: Path, explicit: Sequence[Path]) -> List[Path]:
    if explicit:
        return [p for p in explicit]
    wf_dir = repo / ".github" / "workflows"
    if not wf_dir.is_dir():
        return []
    found = sorted(
        p for p in wf_dir.iterdir()
        if p.is_file() and p.suffix.lower() in {".yml", ".yaml"}
    )
    return found


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="GitHub Actions ワークフロー YAML の静的構成監査 CLI"
    )
    parser.add_argument(
        "--repo",
        default=".",
        help="対象リポジトリのルートパス（既定: カレントディレクトリ）",
    )
    parser.add_argument(
        "--workflow",
        action="append",
        default=[],
        help="個別に検査するワークフロー YAML パス（複数指定可）",
    )
    parser.add_argument(
        "--require-merge-group",
        action="store_true",
        help="merge_group トリガー欠落を warn ではなく error として扱う",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "markdown"),
        default="text",
        help="出力形式（既定: text）",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    configure_utf8_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)
    repo = Path(args.repo).resolve()
    explicit = [Path(w) for w in args.workflow]
    missing = [str(p) for p in explicit if not p.is_file()]
    if missing:
        for m in missing:
            print(f"[ERROR] workflow not found: {m}", file=sys.stderr)
        return 2

    workflows = discover_workflows(repo, explicit)
    if not workflows:
        print(f"[ERROR] no workflow files found under {repo / '.github' / 'workflows'}", file=sys.stderr)
        return 2

    all_findings: List[WorkflowFinding] = []
    for wf in workflows:
        try:
            rel = str(wf.resolve().relative_to(repo)).replace("\\", "/")
        except ValueError:
            rel = str(wf)
        try:
            text = wf.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError) as exc:
            print(f"[ERROR] failed to read workflow {rel}: {exc}", file=sys.stderr)
            return 2
        all_findings.extend(
            audit_workflow_text(
                rel, text, require_merge_group=args.require_merge_group
            )
        )

    errors = [f for f in all_findings if f.severity == "error"]
    warns = [f for f in all_findings if f.severity == "warn"]
    payload = {
        "status": "fail" if errors else "pass",
        "workflows_checked": len(workflows),
        "error_count": len(errors),
        "warn_count": len(warns),
        "findings": [asdict(f) for f in all_findings],
    }

    if args.format == "json":
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    elif args.format == "markdown":
        print("| file | line | severity | rule | message |")
        print("| --- | ---: | --- | --- | --- |")
        for f in all_findings:
            print(f"| `{f.file}` | {f.line} | {f.severity} | `{f.rule}` | {f.message} |")
        print(
            f"\nSummary: workflows={len(workflows)}, errors={len(errors)}, warns={len(warns)}"
        )
    else:
        for f in all_findings:
            print(f"[{f.severity.upper()}] {f.file}:{f.line} {f.rule}: {f.message}")
        print(
            f"Summary: workflows={len(workflows)}, errors={len(errors)}, warns={len(warns)}"
        )

    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
