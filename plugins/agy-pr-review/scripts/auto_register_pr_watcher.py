#!/usr/bin/env python3
"""PostToolUse (run_command) pr-review-watcher 自動登録・再開フック。

`gh pr create` 成功時に現在スレッド（`conversationId`）と解決済み PR を
`~/.gemini/config/sidecars/pr-review-watcher/manage.py` へ自動登録する。
無限ループ防止のため、`git push` 時の自動 `resume` は既定オフとし、
`SKILLS4AGY_PR_WATCHER_AUTO_RESUME_ON_PUSH=on` 指定時のみ有効化する。

ホットパス保護のため、トップレベルでは最小の標準ライブラリ（`json`, `os`, `re`, `sys`）
のみを import し、対象外ツール・失敗時・対象外コマンド・Sidecar 無効時は外部プロセスを
一切起動せず即座に `{}` を出力して終了コード `0` で終了する。
"""

from __future__ import annotations

import errno
import json
import os
import re
import sys
from typing import Any

CLI_NAME = "auto_register_pr_watcher"
CLI_VERSION = "0.1.0"

ENV_AUTO_REGISTER = "SKILLS4AGY_PR_WATCHER_AUTO_REGISTER"
ENV_AUTO_RESUME_ON_PUSH = "SKILLS4AGY_PR_WATCHER_AUTO_RESUME_ON_PUSH"
ENV_GEMINI_CONFIG_DIR = "SKILLS4AGY_GEMINI_CONFIG_DIR"

DISABLED_VALUES: frozenset[str] = frozenset({"off", "0", "false", "no", "disabled"})
ENABLED_VALUES: frozenset[str] = frozenset({"on", "1", "true", "yes", "enabled"})

GH_TIMEOUT_SEC = 6
MANAGE_TIMEOUT_SEC = 4
MAX_STDERR_SUMMARY_CHARS = 300

_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_SAFE_IDENT_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_SECRET_ENV_NAMES: tuple[str, ...] = (
    "GEMINI_API_KEY",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "DEVIN_API_KEY",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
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
    """診断ログへ秘密情報が露出しないようマスクして短く切り詰める。"""
    redacted = text
    environ = os.environ if env is None else env
    for env_name in _SECRET_ENV_NAMES:
        val = environ.get(env_name, "")
        if len(val) >= 8:
            redacted = redacted.replace(val, "[REDACTED]")
    for pattern in (
        r"gh[pousr]_[A-Za-z0-9]{20,}",
        r"github_pat_[A-Za-z0-9_]{20,}",
        r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}",
    ):
        redacted = re.sub(pattern, "[REDACTED]", redacted)
    if len(redacted) > MAX_STDERR_SUMMARY_CHARS:
        redacted = redacted[: MAX_STDERR_SUMMARY_CHARS - 3] + "..."
    return redacted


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


def _split_command_segments(command_line: str) -> list[list[str]]:
    """クォートとリダイレクト（2>&1 等）を考慮してコマンドラインをセグメント/トークン分割する。"""
    segments: list[list[str]] = []
    current_seg: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(command_line)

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
        ch = command_line[i]
        if in_single:
            if ch == "'":
                in_single = False
            else:
                buf.append(ch)
            i += 1
            continue

        if in_double:
            if ch == "\\" and i + 1 < n and command_line[i + 1] in ('"', "\\"):
                buf.append(command_line[i + 1])
                i += 2
                continue
            if ch == '"':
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
            if i + 1 < n and command_line[i + 1] == "|":
                i += 2
            else:
                i += 1
            continue

        if ch == "&":
            prev_ch = command_line[i - 1] if i > 0 else ""
            if prev_ch in (">", "<"):
                buf.append(ch)
                i += 1
                continue
            flush_segment()
            if i + 1 < n and command_line[i + 1] == "&":
                i += 2
            else:
                i += 1
            continue

        buf.append(ch)
        i += 1

    flush_segment()
    return segments


def _strip_leading_wrappers(tokens: list[str]) -> list[str]:
    """先頭の環境変数代入（VAR=val / $env:VAR = val）や env / command 修飾をスキップする。"""
    idx = 0
    n = len(tokens)
    while idx < n:
        tok = tokens[idx]
        low = tok.lower()
        if low in ("env", "command"):
            idx += 1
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
    return tokens[idx:]


def _command_basename(token: str) -> str:
    base = token.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if base.endswith(".exe"):
        base = base[:-4]
    return base


def _match_gh_pr_create(args: list[str]) -> tuple[bool, str | None]:
    """`gh pr create` 呼び出しを判定し、(matched, repo_arg) を返す。"""
    positionals: list[str] = []
    repo_arg: str | None = None
    i = 0
    n = len(args)
    while i < n:
        tok = args[i]
        if tok in ("-h", "--help"):
            return False, None
        if tok in ("-R", "--repo"):
            if i + 1 < n and args[i + 1].strip():
                repo_arg = args[i + 1].strip()
            i += 2
            continue
        if tok.startswith("--repo="):
            val = tok.split("=", 1)[1].strip()
            if val:
                repo_arg = val
            i += 1
            continue
        if tok.startswith("-R") and len(tok) > 2:
            val = tok[2:].strip()
            if val:
                repo_arg = val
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
        return True, repo_arg
    return False, None


def _match_git_push(args: list[str]) -> bool:
    """`git push` 呼び出し（--dry-run / --delete / --help 除く）を判定する。"""
    i = 0
    n = len(args)
    subcommand: str | None = None
    while i < n:
        tok = args[i]
        if tok in _GIT_PRE_VALUE_FLAGS:
            i += 2
            continue
        if tok.startswith("-C") and len(tok) > 2:
            i += 1
            continue
        if tok.startswith("-"):
            i += 1
            continue
        subcommand = tok
        i += 1
        break

    if subcommand != "push":
        return False

    for rest in args[i:]:
        if rest in ("-h", "--help", "-n", "--dry-run", "-d", "--delete"):
            return False
    return True


def _detect_trigger_action(
    command_line: str,
    *,
    allow_push_resume: bool,
) -> tuple[str, str | None] | None:
    """CommandLine から `("create", repo_arg)` または `("push", None)` を検出する。"""
    push_matched = False
    for raw_seg in _split_command_segments(command_line):
        seg = _strip_leading_wrappers(raw_seg)
        if not seg:
            continue
        cmd = _command_basename(seg[0])
        if cmd == "gh":
            matched, repo_arg = _match_gh_pr_create(seg[1:])
            if matched:
                return ("create", repo_arg)
        elif cmd == "git" and allow_push_resume:
            if _match_git_push(seg[1:]):
                push_matched = True
    if push_matched:
        return ("push", None)
    return None


def _resolve_gemini_config_dir(env: dict[str, str]) -> str:
    explicit = str(env.get(ENV_GEMINI_CONFIG_DIR, "")).strip()
    if explicit:
        return explicit
    home = str(env.get("HOME") or env.get("USERPROFILE") or "").strip()
    if not home:
        home = os.path.expanduser("~")
    return os.path.join(home, ".gemini", "config")


def _resolve_sidecar_manage_py(env: dict[str, str]) -> str | None:
    """manage.py 実在と sidecars.pr-review-watcher.enabled == True を確認する。"""
    config_dir = _resolve_gemini_config_dir(env)
    manage_py = os.path.join(config_dir, "sidecars", "pr-review-watcher", "manage.py")
    if not os.path.isfile(manage_py):
        return None
    config_json = os.path.join(config_dir, "config.json")
    if not os.path.isfile(config_json):
        return None
    try:
        with open(config_json, "r", encoding="utf-8") as fp:
            config_data = json.load(fp)
    except (OSError, ValueError):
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
        if _SAFE_IDENT_RE.match(owner) and _SAFE_IDENT_RE.match(repo):
            return owner, repo
    return None


def _parse_owner_repo_from_spec(spec: str) -> tuple[str, str] | None:
    from urllib.parse import urlsplit

    cleaned = spec.strip()
    if not cleaned:
        return None
    if "://" in cleaned:
        cleaned = urlsplit(cleaned).path
    cleaned = cleaned.strip("/")
    if cleaned.endswith(".git"):
        cleaned = cleaned[:-4]
    parts = [p for p in cleaned.split("/") if p]
    if len(parts) >= 2:
        owner, repo = parts[-2], parts[-1]
        if _SAFE_IDENT_RE.match(owner) and _SAFE_IDENT_RE.match(repo):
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
    if (
        isinstance(owner, str)
        and isinstance(repo, str)
        and _SAFE_IDENT_RE.match(owner.strip())
        and _SAFE_IDENT_RE.match(repo.strip())
    ):
        return owner.strip(), repo.strip()
    return None


def _run_external(
    cmd: list[str],
    *,
    cwd: str | None,
    timeout_sec: int,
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


def _resolve_open_pr(
    cwd: str,
    repo_arg: str | None,
    *,
    env: dict[str, str],
) -> tuple[str, str, int] | None:
    """`gh pr view`（および必要時のフォールバック）で OPEN な PR の (owner, repo, pr_num) を解決する。"""
    import subprocess

    gh_cmd = ["gh", "pr", "view", "--json", "number,url,state"]
    if repo_arg:
        gh_cmd.extend(["-R", repo_arg])

    try:
        res = _run_external(gh_cmd, cwd=cwd, timeout_sec=GH_TIMEOUT_SEC, env=env)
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
        repo_cmd = ["gh", "repo", "view", "--json", "owner,name"]
        if repo_arg:
            repo_cmd.extend(["-R", repo_arg])
        try:
            repo_res = _run_external(repo_cmd, cwd=cwd, timeout_sec=GH_TIMEOUT_SEC, env=env)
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
) -> None:
    import subprocess

    cmd = [
        sys.executable,
        manage_py,
        "add",
        "--owner",
        owner,
        "--repo",
        repo,
        "--pr",
        str(pr_num),
        "--conversation-id",
        conversation_id,
    ]
    try:
        res = _run_external(cmd, cwd=None, timeout_sec=MANAGE_TIMEOUT_SEC, env=env)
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
) -> None:
    import subprocess

    list_cmd = [sys.executable, manage_py, "list", "--json"]
    try:
        list_res = _run_external(list_cmd, cwd=None, timeout_sec=MANAGE_TIMEOUT_SEC, env=env)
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

    resume_cmd = [
        sys.executable,
        manage_py,
        "resume",
        "--owner",
        owner,
        "--repo",
        repo,
        "--pr",
        str(pr_num),
        "--reset-rounds",
    ]
    try:
        res = _run_external(resume_cmd, cwd=None, timeout_sec=MANAGE_TIMEOUT_SEC, env=env)
    except (OSError, subprocess.SubprocessError) as exc:
        _emit_diag(f"manage.py resume failed ({type(exc).__name__}: {exc})", env=env)
        return
    if res.returncode != 0:
        err_msg = (res.stderr or res.stdout or "").strip()
        _emit_diag(f"manage.py resume exited {res.returncode}: {err_msg}", env=env)


def _extract_error_text(payload: dict[str, Any], tool_call: dict[str, Any]) -> str:
    for candidate in (payload.get("error"), tool_call.get("error")):
        if isinstance(candidate, str) and candidate.strip():
            return candidate
        if candidate is not None and not isinstance(candidate, str) and bool(candidate):
            return str(candidate)
    return ""


def process_hook_payload(payload: dict[str, Any], *, env: dict[str, str]) -> dict[str, Any]:
    """PostToolUse ペイロードを評価し、必要時のみ pr-review-watcher へ登録/再開する。"""
    if not _is_auto_register_enabled(env):
        return {}

    tool_call = payload.get("toolCall")
    if not isinstance(tool_call, dict):
        return {}
    if str(tool_call.get("name") or "") != "run_command":
        return {}

    if _extract_error_text(payload, tool_call):
        return {}

    conversation_id = payload.get("conversationId")
    cwd = payload.get("cwd")
    if not isinstance(conversation_id, str) or not conversation_id.strip():
        return {}
    if not isinstance(cwd, str) or not cwd.strip():
        return {}

    tool_args = tool_call.get("args")
    if not isinstance(tool_args, dict):
        return {}
    command_line = tool_args.get("CommandLine")
    if not isinstance(command_line, str) or not command_line.strip():
        return {}

    action_info = _detect_trigger_action(
        command_line,
        allow_push_resume=_is_push_resume_enabled(env),
    )
    if action_info is None:
        return {}

    manage_py = _resolve_sidecar_manage_py(env)
    if manage_py is None:
        return {}

    action, repo_arg = action_info
    pr_info = _resolve_open_pr(cwd.strip(), repo_arg, env=env)
    if pr_info is None:
        return {}

    owner, repo, pr_num = pr_info
    if action == "create":
        _register_pr(
            manage_py,
            owner,
            repo,
            pr_num,
            conversation_id.strip(),
            env=env,
        )
    elif action == "push":
        _resume_stopped_pr_if_needed(manage_py, owner, repo, pr_num, env=env)

    return {}


def main(
    *,
    env: dict[str, str] | None = None,
    stdin_text: str | None = None,
) -> int:
    _configure_utf8_stdio()
    environ = dict(os.environ) if env is None else env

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

        result = process_hook_payload(parsed, env=environ)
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
