#!/usr/bin/env python3
"""PreInvocation Teamwork 反復上限ガード。

`teamwork` および `teamwork_orchestrator` 会話の検証ラウンド数と `invocationNum` を
O(1) で監視し、軟上限超過時に切り出し警告（`systemMessage`）を注入、硬上限超過時に
`errorMessage` と `terminationBehavior: "terminate"` で暴走ループを停止する。

トップレベルでは標準ライブラリの最小モジュールのみを import し、`urllib`・`pathlib`・
`argparse`・`tempfile` をホットパスへ読み込まない。
"""

from __future__ import annotations

import errno
import json
import os
import re
import stat
import sys
from typing import Any

CLI_NAME = "teamwork_iteration_guard"
CLI_VERSION = "0.16.5"
CLI_KIND = "hook"

DEFAULT_SOFT_MAX_ROUNDS = 3
DEFAULT_HARD_MAX_ROUNDS = 6
DEFAULT_MAX_INVOCATIONS = 150
DEFAULT_PARENT_HANDOFF_MILESTONES: tuple[int, ...] = (80, 150)

ENV_SOFT_MAX_ROUNDS = "SKILLS4AGY_TEAMWORK_SOFT_MAX_ROUNDS"
ENV_HARD_MAX_ROUNDS = "SKILLS4AGY_TEAMWORK_HARD_MAX_ROUNDS"
ENV_MAX_INVOCATIONS = "SKILLS4AGY_TEAMWORK_MAX_INVOCATIONS"
ENV_PARENT_HANDOFF_MILESTONES = "SKILLS4AGY_PARENT_HANDOFF_MILESTONES"

MONITORED_SELF_TYPES: frozenset[str] = frozenset({"teamwork", "teamwork_orchestrator"})
VERIFIER_SUBAGENT_TYPES: frozenset[str] = frozenset(
    {"teamwork_reviewer", "teamwork_challenger", "teamwork_auditor"}
)

MAX_SUBAGENT_SCAN_ENTRIES = 512
MAX_SUBAGENT_JSON_BYTES = 262_144
MAX_TRANSCRIPT_FIRST_LINE_BYTES = 65_536
MAX_STATE_JSON_BYTES = 16_384
MAX_STDERR_SUMMARY_CHARS = 300

UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
SAFE_STATE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
TEAMWORK_SENDER_RE = re.compile(
    r"\[Message\]\s+timestamp=\S+\s+sender="
    r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\b"
)

# decision_hygiene.py と同じ秘密情報パターン（トップレベルで urllib を import しない）
_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?:\s+BLOCK)?-----[\s\S]*?"
    r"-----END [A-Z0-9 ]*PRIVATE KEY(?:\s+BLOCK)?-----"
)
_PRIVATE_KEY_HEADER_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?:\s+BLOCK)?-----"
)
_GOOGLE_API_KEY_RE = re.compile(r"AIza[0-9A-Za-z_-]{20,}")
_GITHUB_TOKEN_RE = re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}")
_GITHUB_PAT_RE = re.compile(r"github_pat_[A-Za-z0-9_]{20,}")
_SECRET_KEY_PREFIX_RE = re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{20,}")
_AWS_ACCESS_KEY_RE = re.compile(r"AKIA[0-9A-Z]{16}")
_DEVIN_API_KEY_RE = re.compile(r"(?<![A-Za-z0-9_])cog_[A-Za-z0-9_-]{20,}")
_BEARER_TOKEN_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}")

_SECRET_REDACT_PATTERNS: tuple[re.Pattern[str], ...] = (
    _PRIVATE_KEY_BLOCK_RE,
    _PRIVATE_KEY_HEADER_RE,
    _GOOGLE_API_KEY_RE,
    _GITHUB_TOKEN_RE,
    _GITHUB_PAT_RE,
    _SECRET_KEY_PREFIX_RE,
    _AWS_ACCESS_KEY_RE,
    _DEVIN_API_KEY_RE,
    _BEARER_TOKEN_RE,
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
        "--artifact-dir",
        "--brain-root",
        "--cli-schema",
        "--conversation-id",
        "--dry-run",
        "--hard-max-rounds",
        "--help",
        "--invocation-num",
        "--max-invocations",
        "--parent-handoff-milestones",
        "--soft-max-rounds",
        "--state-dir",
        "--teamwork",
        "--transcript",
        "--version",
    ],
    "subcommands": {},
}


def _configure_utf8_stdio() -> None:
    """Windows の cp932 環境でも UTF-8 と LF 改行で入出力できるよう再構成する。"""
    for stream, set_lf in ((sys.stdin, False), (sys.stdout, True), (sys.stderr, True)):
        reconf = getattr(stream, "reconfigure", None)
        if not callable(reconf):
            continue
        if set_lf:
            try:
                reconf(encoding="utf-8", errors="replace", newline="\n")
                continue
            except (AttributeError, OSError, ValueError, TypeError):
                pass
        try:
            reconf(encoding="utf-8", errors="replace")
        except (AttributeError, OSError, ValueError, TypeError):
            pass


def _reject_non_json_constant(value: str) -> None:
    raise ValueError(f"Invalid JSON constant: {value}")


def _load_strict_json(text: str) -> Any:
    return json.loads(text, parse_constant=_reject_non_json_constant)


def _dump_strict_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, allow_nan=False)


def _is_broken_pipe_error(exc: BaseException) -> bool:
    if isinstance(exc, BrokenPipeError):
        return True
    if isinstance(exc, OSError) and exc.errno in (errno.EPIPE, errno.EINVAL):
        return True
    return False


def _silence_broken_stdout() -> None:
    """出力パイプ切断後に CPython 終了処理の再フラッシュが exit 120 を起こさないよう無害化する。"""
    if sys.stdout is not sys.__stdout__:
        return
    try:
        stdout_fd = sys.stdout.fileno()
    except (OSError, ValueError, AttributeError):
        return
    try:
        devnull_fd = os.open(os.devnull, os.O_WRONLY)
    except OSError:
        return
    try:
        os.dup2(devnull_fd, stdout_fd)
    except OSError:
        pass
    finally:
        try:
            os.close(devnull_fd)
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
    extra_secrets: tuple[str | None, ...] = (),
) -> str:
    """出力切り詰め前に実値（URL エンコード済みを含む）および秘密パターンをマスクする。"""
    masked = text
    environ = os.environ if env is None else env
    secret_values: list[str] = []
    for name in _SECRET_ENV_NAMES:
        val = environ.get(name, "")
        if val and len(val) >= 8:
            secret_values.append(val)
    for sec in extra_secrets:
        if sec:
            secret_values.append(sec)

    if secret_values:
        from urllib.parse import quote as url_quote

        for sec in secret_values:
            masked = masked.replace(sec, "[REDACTED]")
            quoted = url_quote(sec, safe="")
            if quoted and quoted != sec:
                masked = masked.replace(quoted, "[REDACTED]")

    for pattern in _SECRET_REDACT_PATTERNS:
        masked = pattern.sub("[REDACTED]", masked)
    return masked


def _emit_diag(summary: str, *, env: dict[str, str] | None = None) -> None:
    """秘密情報をマスクした単一行診断のみを標準エラーへ出力する。"""
    redacted = redact_secrets(summary, env=env)
    single_line = " ".join(redacted.replace("\r", " ").replace("\n", " ").split())
    if len(single_line) > MAX_STDERR_SUMMARY_CHARS:
        single_line = single_line[: MAX_STDERR_SUMMARY_CHARS - 3] + "..."
    _safe_write_line(sys.stderr, f"{CLI_NAME}: {single_line}")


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
    p = os.fspath(path)
    anchor = _path_anchor(p)
    if not anchor:
        return True
    if os.path.lexists(p) and _is_reparse_or_symlink(p):
        return True
    if _has_reparse_in_tree(anchor, p):
        return True
    norm_p = os.path.abspath(p)
    if norm_p != p:
        norm_anchor = _path_anchor(norm_p)
        if not norm_anchor:
            return True
        if os.path.lexists(norm_p) and _is_reparse_or_symlink(norm_p):
            return True
        if _has_reparse_in_tree(norm_anchor, norm_p):
            return True
    return False


def _plugin_roots(env: dict[str, str]) -> tuple[str, ...]:
    """書込禁止対象の PLUGIN_ROOT パス一覧を返す。"""
    script_dir = os.path.dirname(os.path.realpath(__file__))
    roots: list[str] = [os.path.dirname(script_dir)]
    env_root = env.get("PLUGIN_ROOT", "").strip()
    if env_root:
        roots.append(os.path.abspath(env_root))
    return tuple(roots)


def _is_inside_dir(candidate: str, forbidden_root: str) -> bool:
    cand_norm = os.path.normcase(os.path.abspath(candidate))
    root_norm = os.path.normcase(os.path.abspath(forbidden_root))
    try:
        return os.path.commonpath([cand_norm, root_norm]) == root_norm
    except ValueError:
        return False


def _safe_state_filename(conversation_id: str) -> str:
    """conversationId からパストラバーサル不能な状態ファイル名を生成する。"""
    cid = conversation_id.strip()
    if UUID_RE.fullmatch(cid):
        return f"{cid.lower()}.json"
    if SAFE_STATE_ID_RE.fullmatch(cid):
        return f"{cid}.json"
    import hashlib

    digest = hashlib.sha256(cid.encode("utf-8", errors="replace")).hexdigest()[:24]
    return f"conv-{digest}.json"


def _resolve_os_temp_state_root() -> str:
    import tempfile

    return os.path.join(tempfile.gettempdir(), "skills4agy-teamwork-guard")


def _has_non_dir_existing_ancestor(target_dir: str) -> bool:
    """target_dir 自身または既存祖先に通常ファイル等の非ディレクトリが含まれるか判定する。"""
    cur = os.path.abspath(target_dir)
    while True:
        if os.path.lexists(cur):
            return not os.path.isdir(cur)
        parent = os.path.dirname(cur)
        if not parent or parent == cur:
            return False
        cur = parent


def _iter_state_file_candidates(
    conversation_id: str,
    *,
    explicit_state_dir: str | None,
    artifact_dir: str,
    env: dict[str, str],
) -> list[str]:
    """PLUGIN_ROOT 書込禁止・非リパース・ディレクトリ適格を満たす状態ファイル候補を優先順で返す。

    優先順: --state-dir -> PLUGIN_DATA -> artifactDirectoryPath -> OS 一時領域。
    """
    filename = _safe_state_filename(conversation_id or "anonymous")
    forbidden_roots = _plugin_roots(env)

    raw_candidates: list[tuple[str, str, str | None]] = []
    if explicit_state_dir and explicit_state_dir.strip():
        raw_candidates.append(("state-dir", explicit_state_dir.strip(), None))
    plugin_data = env.get("PLUGIN_DATA", "").strip()
    if plugin_data:
        raw_candidates.append(("PLUGIN_DATA", plugin_data, "teamwork_iteration_guard"))
    if artifact_dir and artifact_dir.strip():
        raw_candidates.append(("artifactDirectoryPath", artifact_dir.strip(), ".teamwork_iteration_guard"))
    raw_candidates.append(("os-temp", _resolve_os_temp_state_root(), None))

    valid_candidates: list[str] = []
    seen: set[str] = set()
    for source_label, base_str, subdir in raw_candidates:
        base_path = os.path.abspath(base_str)
        target_dir = os.path.join(base_path, subdir) if subdir else base_path
        if any(_is_inside_dir(target_dir, root) for root in forbidden_roots):
            _emit_diag(f"rejected state dir inside PLUGIN_ROOT ({source_label})", env=env)
            continue
        state_file = os.path.join(target_dir, filename)
        if _has_reparse_in_path_from_anchor(target_dir):
            _emit_diag(f"rejected symlink/reparse state dir ({source_label})", env=env)
            continue
        if _has_non_dir_existing_ancestor(target_dir):
            _emit_diag(f"rejected non-directory state dir ({source_label})", env=env)
            continue
        if os.path.lexists(state_file):
            if _is_reparse_or_symlink(state_file):
                _emit_diag(f"rejected symlink/reparse state file ({source_label})", env=env)
                continue
            if os.path.isdir(state_file):
                _emit_diag(f"rejected directory at state file path ({source_label})", env=env)
                continue
        norm_key = os.path.normcase(state_file)
        if norm_key in seen:
            continue
        seen.add(norm_key)
        valid_candidates.append(state_file)

    return valid_candidates


def _resolve_state_file_path(
    conversation_id: str,
    *,
    explicit_state_dir: str | None,
    artifact_dir: str,
    env: dict[str, str],
) -> str | None:
    """最優先の安全状態ファイルパスを返す（互換ヘルパ）。"""
    candidates = _iter_state_file_candidates(
        conversation_id,
        explicit_state_dir=explicit_state_dir,
        artifact_dir=artifact_dir,
        env=env,
    )
    return candidates[0] if candidates else None


def _extract_warned_milestones(state: dict[str, Any]) -> list[int]:
    raw_warned = state.get("parent_warned_milestones")
    if not isinstance(raw_warned, list):
        return []
    return sorted(
        {item for item in raw_warned if isinstance(item, int) and not isinstance(item, bool) and item > 0}
    )


def _read_best_state(
    candidates: list[str], conversation_id: str, *, env: dict[str, str]
) -> dict[str, Any]:
    """候補群から有効状態を読み込み、last_warned_round 最大を代表としつつ parent_warned_milestones を和集合マージして返す。"""
    best: dict[str, Any] = {}
    best_key: tuple[int, int, int] = (-1, -1, -1)
    merged_milestones: set[int] = set()
    for cand in candidates:
        st = _read_state(cand, conversation_id, env=env)
        if not st:
            continue
        warned = _parse_non_negative_int(st.get("last_warned_round")) or 0
        milestones = _extract_warned_milestones(st)
        merged_milestones.update(milestones)
        max_milestone = milestones[-1] if milestones else 0
        last_inv = _parse_non_negative_int(st.get("last_invocation_num")) or 0
        cand_key = (warned, max_milestone, last_inv)
        if cand_key > best_key:
            best = dict(st)
            best_key = cand_key
    if best and merged_milestones:
        best["parent_warned_milestones"] = sorted(merged_milestones)
    return best


def _write_state_with_fallback(
    candidates: list[str], state_obj: dict[str, Any], *, env: dict[str, str]
) -> bool:
    """優先順に候補へ原子的書込を試行し、最初に成功した保存先で完了する。"""
    for cand in candidates:
        if _write_state_atomic(cand, state_obj, env=env):
            return True
    return False


def _read_state(state_file: str, conversation_id: str, *, env: dict[str, str]) -> dict[str, Any]:
    """状態 JSON を非リパースポイント検証付きで読み込む（欠損・破損時は空辞書）。"""
    if not os.path.lexists(state_file):
        return {}
    if _has_reparse_in_path_from_anchor(state_file):
        _emit_diag("refused to read symlink/reparse state file", env=env)
        return {}
    try:
        st = os.lstat(state_file)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_STATE_JSON_BYTES:
            return {}
        with open(state_file, "r", encoding="utf-8") as fh:
            raw = fh.read()
        obj = _load_strict_json(raw)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        _emit_diag(f"failed to read state file ({exc})", env=env)
        return {}
    if not isinstance(obj, dict) or obj.get("schema_version") != 1:
        return {}
    if conversation_id and obj.get("conversation_id") not in (None, conversation_id):
        return {}
    return obj


def _write_state_atomic(
    state_file: str, state_obj: dict[str, Any], *, env: dict[str, str]
) -> bool:
    """非リパースポイント検証後に一時ファイルからの原子的置換で UTF-8 LF JSON を書き込む。"""
    target_dir = os.path.dirname(state_file)
    if _has_reparse_in_path_from_anchor(target_dir):
        _emit_diag("refused to write state into symlink/reparse dir", env=env)
        return False
    try:
        os.makedirs(target_dir, exist_ok=True)
    except OSError as exc:
        _emit_diag(f"failed to create state dir ({exc})", env=env)
        return False

    if _has_reparse_in_path_from_anchor(target_dir):
        _emit_diag("state dir became symlink/reparse before write", env=env)
        return False
    if os.path.lexists(state_file) and _is_reparse_or_symlink(state_file):
        _emit_diag("refused to overwrite symlink/reparse state file", env=env)
        return False

    payload_bytes = (_dump_strict_json(state_obj) + "\n").encode("utf-8")
    stem = os.path.splitext(os.path.basename(state_file))[0]
    tmp_name = f".{stem}.{os.getpid()}.{os.urandom(6).hex()}.tmp"
    tmp_path = os.path.join(target_dir, tmp_name)
    open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        open_flags |= os.O_NOFOLLOW
    if hasattr(os, "O_BINARY"):
        open_flags |= os.O_BINARY

    created_tmp = False
    try:
        fd = os.open(tmp_path, open_flags, 0o600)
        created_tmp = True
        try:
            os.write(fd, payload_bytes)
        finally:
            os.close(fd)
        if os.path.lexists(state_file) and _is_reparse_or_symlink(state_file):
            _emit_diag("state file became symlink/reparse before replace", env=env)
            return False
        os.replace(tmp_path, state_file)
        created_tmp = False
        return True
    except OSError as exc:
        _emit_diag(f"failed to persist state ({exc})", env=env)
        return False
    finally:
        if created_tmp:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _find_parent_above_segment(path_str: str, target_lower: str) -> str | None:
    """パス階層を上方向へ辿り、target_lower と一致するコンポーネントの親ディレクトリを返す。"""
    cur = os.path.normpath(path_str)
    while True:
        base = os.path.basename(cur)
        parent = os.path.dirname(cur)
        if base.lower() == target_lower and parent and parent != cur:
            return parent
        if not parent or parent == cur:
            return None
        cur = parent


def _resolve_brain_root(
    conversation_id: str,
    transcript_path: str = "",
    artifact_dir: str = "",
    explicit_brain_root: str | None = None,
) -> str | None:
    """会話 ID とフックメタデータから brain ルートディレクトリを特定する。"""
    if explicit_brain_root and explicit_brain_root.strip():
        return os.path.abspath(explicit_brain_root.strip())
    if not UUID_RE.fullmatch(conversation_id):
        return None
    low_id = conversation_id.lower()

    if artifact_dir:
        found = _find_parent_above_segment(artifact_dir, low_id)
        if found:
            return found

    if transcript_path:
        found = _find_parent_above_segment(transcript_path, low_id)
        if found:
            return found

    return None


def _parse_non_negative_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.isdigit():
            return int(stripped)
    return None


def _scan_verifier_subagents(
    brain_root: str | os.PathLike[str], conversation_id: str, *, env: dict[str, str]
) -> tuple[bool, int, int]:
    """subagents/*.json から検証系サブエージェント有無・検証ラウンド数・件数を O(1) 計測する。"""
    if not UUID_RE.fullmatch(conversation_id):
        return False, 0, 0
    sub_dir = os.path.abspath(
        os.path.join(os.fspath(brain_root), conversation_id, ".system_generated", "subagents")
    )
    if not os.path.lexists(sub_dir):
        return False, 0, 0
    if _has_reparse_in_path_from_anchor(sub_dir):
        _emit_diag("skipped symlink/reparse subagents directory", env=env)
        return False, 0, 0
    if not os.path.isdir(sub_dir):
        return False, 0, 0

    has_verifier = False
    verifier_files = 0
    wave_steps: set[int] = set()
    unstepped_counts: dict[str, int] = {}

    try:
        with os.scandir(sub_dir) as it:
            scanned = 0
            for entry in it:
                if scanned >= MAX_SUBAGENT_SCAN_ENTRIES:
                    break
                if not entry.name.endswith(".json"):
                    continue
                scanned += 1
                if entry.is_symlink() or _is_reparse_or_symlink(entry.path):
                    continue
                try:
                    st = entry.stat(follow_symlinks=False)
                    if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_SUBAGENT_JSON_BYTES:
                        continue
                    with open(entry.path, "r", encoding="utf-8") as fh:
                        obj = _load_strict_json(fh.read())
                except (OSError, ValueError, json.JSONDecodeError):
                    continue
                if not isinstance(obj, dict):
                    continue
                descriptor = obj.get("subagentDescriptor")
                if not isinstance(descriptor, dict):
                    continue
                type_name = str(descriptor.get("typeName") or "")
                if type_name not in VERIFIER_SUBAGENT_TYPES:
                    continue
                has_verifier = True
                verifier_files += 1
                step_idx = _parse_non_negative_int(obj.get("spawnStepIndex"))
                if step_idx is not None:
                    wave_steps.add(step_idx)
                else:
                    unstepped_counts[type_name] = unstepped_counts.get(type_name, 0) + 1
    except OSError as exc:
        _emit_diag(f"failed to scan subagents dir ({exc})", env=env)
        return False, 0, 0

    rounds = len(wave_steps) + max(unstepped_counts.values(), default=0)
    return has_verifier, rounds, verifier_files


def _is_self_teamwork_parent_marked(
    brain_root: str | os.PathLike[str], conversation_id: str, *, env: dict[str, str]
) -> bool:
    """transcript 先頭 1 行の sender と親の subagents/<id>.json から自身の種別を判定する。"""
    if not UUID_RE.fullmatch(conversation_id):
        return False
    root_str = os.fspath(brain_root)
    tpath = os.path.abspath(
        os.path.join(root_str, conversation_id, ".system_generated", "logs", "transcript.jsonl")
    )
    if not os.path.lexists(tpath) or _has_reparse_in_path_from_anchor(tpath):
        return False
    try:
        with open(tpath, "r", encoding="utf-8", errors="replace") as fh:
            first_line = fh.readline(MAX_TRANSCRIPT_FIRST_LINE_BYTES)
        if not first_line:
            return False
        first_obj = _load_strict_json(first_line)
    except (OSError, ValueError, json.JSONDecodeError):
        return False

    if not isinstance(first_obj, dict):
        return False
    if first_obj.get("type") != "SYSTEM_MESSAGE" or first_obj.get("source") != "SYSTEM":
        return False

    content = str(first_obj.get("content") or "")
    sender_m = TEAMWORK_SENDER_RE.search(content)
    if not sender_m:
        return False
    parent_id = sender_m.group(1)
    if not UUID_RE.fullmatch(parent_id):
        return False

    desc_path = os.path.abspath(
        os.path.join(root_str, parent_id, ".system_generated", "subagents", f"{conversation_id}.json")
    )
    if not os.path.lexists(desc_path) or _has_reparse_in_path_from_anchor(desc_path):
        return False
    try:
        st = os.lstat(desc_path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_SUBAGENT_JSON_BYTES:
            return False
        with open(desc_path, "r", encoding="utf-8") as fh:
            desc_obj = _load_strict_json(fh.read())
    except (OSError, ValueError, json.JSONDecodeError):
        return False

    if not isinstance(desc_obj, dict):
        return False
    descriptor = desc_obj.get("subagentDescriptor")
    if not isinstance(descriptor, dict):
        return False
    type_name = str(descriptor.get("typeName") or "")
    return type_name in MONITORED_SELF_TYPES


def _resolve_positive_env_int(env: dict[str, str], key: str, default: int) -> int:
    raw = env.get(key, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
    except ValueError:
        _emit_diag(f"invalid {key}; using default {default}", env=env)
        return default
    if val < 1:
        _emit_diag(f"non-positive {key}; using default {default}", env=env)
        return default
    return val


def _parse_milestones(raw: str) -> tuple[int, ...]:
    """カンマ区切りの正の整数列を昇順・重複除去済みタプルへ変換する。空文字・off・0 は無効化。"""
    cleaned = raw.strip()
    if not cleaned or cleaned.lower() in ("off", "0"):
        return ()
    values: set[int] = set()
    for part in cleaned.split(","):
        token = part.strip()
        if not token or not token.isdigit():
            raise ValueError(f"invalid milestone value: {part!r}")
        num = int(token)
        if num < 1:
            raise ValueError(f"milestone must be >= 1: {num}")
        values.add(num)
    return tuple(sorted(values))


def _resolve_parent_handoff_milestones(env: dict[str, str]) -> tuple[int, ...]:
    if ENV_PARENT_HANDOFF_MILESTONES not in env:
        return DEFAULT_PARENT_HANDOFF_MILESTONES
    raw = env.get(ENV_PARENT_HANDOFF_MILESTONES, "")
    try:
        return _parse_milestones(raw)
    except ValueError as exc:
        _emit_diag(
            f"invalid {ENV_PARENT_HANDOFF_MILESTONES} ({exc}); fallback to {DEFAULT_PARENT_HANDOFF_MILESTONES}",
            env=env,
        )
        return DEFAULT_PARENT_HANDOFF_MILESTONES


def _is_parent_session_transcript(
    brain_root: str | None,
    conversation_id: str,
    transcript_path: str,
    *,
    env: dict[str, str],
) -> bool:
    """transcript.jsonl 先頭 1 行を O(1) 確認し、親セッション（USER_INPUT / USER_EXPLICIT）のみ True を返す。"""
    tpath = ""
    if transcript_path and transcript_path.strip():
        tpath = os.path.abspath(transcript_path.strip())
    elif brain_root is not None and UUID_RE.fullmatch(conversation_id):
        tpath = os.path.abspath(
            os.path.join(brain_root, conversation_id, ".system_generated", "logs", "transcript.jsonl")
        )
    if not tpath:
        return False
    if not os.path.lexists(tpath) or _has_reparse_in_path_from_anchor(tpath):
        return False
    try:
        st = os.lstat(tpath)
        if not stat.S_ISREG(st.st_mode):
            return False
        with open(tpath, "r", encoding="utf-8", errors="replace") as fh:
            first_line = fh.readline(MAX_TRANSCRIPT_FIRST_LINE_BYTES)
        if not first_line:
            return False
        first_obj = _load_strict_json(first_line)
    except (OSError, ValueError, json.JSONDecodeError):
        return False

    if not isinstance(first_obj, dict):
        return False
    if first_obj.get("type") != "USER_INPUT":
        return False
    if first_obj.get("source") != "USER_EXPLICIT":
        return False
    content = str(first_obj.get("content") or "")
    if TEAMWORK_SENDER_RE.search(content):
        return False
    return True


def _build_parent_handoff_message(*, invocation_num: int, target: int) -> str:
    return (
        f"[session-handoff 節目通知] この親セッションは現在 {invocation_num} ターン目（節目: {target} ターン）です。\n"
        "作業の区切りがついた段階でスキル session-handoff による引き継ぎメモ作成と新規セッション移行、"
        "または未記録の決定を退避したうえでの /compact を検討してください。"
    )


def _evaluate_parent_handoff_milestone(
    *,
    brain_root: str | None,
    conversation_id: str,
    transcript_path: str,
    artifact_dir: str,
    invocation_num: int,
    milestones: tuple[int, ...],
    explicit_state_dir: str | None,
    dry_run: bool,
    env: dict[str, str],
) -> dict[str, Any]:
    """非 Teamwork 親セッションの長期化節目通知を評価する（強制停止は行わない）。"""
    if not milestones or invocation_num < milestones[0]:
        return {}

    if not _is_parent_session_transcript(
        brain_root, conversation_id, transcript_path, env=env
    ):
        return {}

    target = max(m for m in milestones if invocation_num >= m)
    candidates = _iter_state_file_candidates(
        conversation_id,
        explicit_state_dir=explicit_state_dir,
        artifact_dir=artifact_dir,
        env=env,
    )
    prev_state: dict[str, Any] = {}
    if candidates:
        prev_state = _read_best_state(candidates, conversation_id, env=env)

    raw_warned = prev_state.get("parent_warned_milestones")
    warned_set: set[int] = set()
    if isinstance(raw_warned, list):
        for item in raw_warned:
            if isinstance(item, int) and not isinstance(item, bool) and item > 0:
                warned_set.add(item)

    if target in warned_set:
        return {}

    updated_warned = sorted(warned_set | {m for m in milestones if m <= target})
    if not dry_run and candidates:
        next_state = {
            "schema_version": 1,
            "conversation_id": conversation_id,
            "last_warned_round": _parse_non_negative_int(prev_state.get("last_warned_round")) or 0,
            "last_seen_rounds": _parse_non_negative_int(prev_state.get("last_seen_rounds")) or 0,
            "last_verifier_files": _parse_non_negative_int(prev_state.get("last_verifier_files")) or 0,
            "last_invocation_num": invocation_num,
            "warn_count": _parse_non_negative_int(prev_state.get("warn_count")) or 0,
            "terminated": bool(prev_state.get("terminated", False)),
            "parent_warned_milestones": updated_warned,
        }
        _write_state_with_fallback(candidates, next_state, env=env)

    return {
        "injectSteps": [
            {
                "systemMessage": {
                    "systemMessage": _build_parent_handoff_message(
                        invocation_num=invocation_num,
                        target=target,
                    )
                }
            }
        ],
        "terminationBehavior": "",
    }


def _build_soft_warning_message(
    *,
    verification_rounds: int,
    soft_max_rounds: int,
    hard_max_rounds: int,
    invocation_num: int,
    max_invocations: int,
) -> str:
    return (
        f"[Teamwork 反復上限ガード（軟上限警告）] "
        f"検証ラウンド数が {verification_rounds} 回に達し、軟上限（{soft_max_rounds} 回）を超過しました"
        f"（硬上限: {hard_max_rounds} 回、invocationNum: {invocation_num}/{max_invocations}）。"
        "ADR-SCOPE-01 および scope-and-iteration-guard.md に従い、主軸外の周辺課題や同種問題の個別パッチ反復を打ち切り、"
        "残課題は「発生元・切り出し理由・一次根拠・原則レベルの対応方針」の形式で報告し、別管理のドキュメントまたは Issue へ切り出してください。"
        "主軸の必須完了条件に関わる不具合のみに絞って収束させ、硬上限到達前に完了判断へ進んでください。"
    )


def _build_hard_stop_message(
    *,
    verification_rounds: int,
    hard_max_rounds: int,
    invocation_num: int,
    max_invocations: int,
) -> str:
    reasons: list[str] = []
    if verification_rounds > hard_max_rounds:
        reasons.append(f"検証ラウンド数 {verification_rounds} > 硬上限 {hard_max_rounds}")
    if invocation_num >= max_invocations:
        reasons.append(f"invocationNum {invocation_num} >= 上限 {max_invocations}")
    reason_text = "、".join(reasons)
    return (
        f"Teamwork 反復上限ガードにより実行を停止しました（{reason_text}）。"
        "主軸外の残課題は別管理のドキュメントまたは Issue へ切り出し、"
        "主軸の必須不具合が残る場合はスコープと停止条件を再整理してから再開してください。"
    )


def evaluate_pre_invocation(
    *,
    conversation_id: str,
    transcript_path: str,
    artifact_dir: str,
    invocation_num: int,
    soft_max_rounds: int,
    hard_max_rounds: int,
    max_invocations: int,
    parent_handoff_milestones: tuple[int, ...] = DEFAULT_PARENT_HANDOFF_MILESTONES,
    force_teamwork: bool = False,
    explicit_brain_root: str | None = None,
    explicit_state_dir: str | None = None,
    dry_run: bool = False,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """PreInvocation 入力を評価し、Antigravity 公式 protojson 応答辞書を返す。"""
    environ = os.environ if env is None else env
    brain_root = _resolve_brain_root(
        conversation_id,
        transcript_path=transcript_path,
        artifact_dir=artifact_dir,
        explicit_brain_root=explicit_brain_root,
    )

    has_verifiers = False
    verification_rounds = 0
    verifier_files = 0
    if brain_root is not None and UUID_RE.fullmatch(conversation_id):
        has_verifiers, verification_rounds, verifier_files = _scan_verifier_subagents(
            brain_root, conversation_id, env=environ
        )

    is_monitored = force_teamwork or has_verifiers
    if not is_monitored and brain_root is not None and UUID_RE.fullmatch(conversation_id):
        is_monitored = _is_self_teamwork_parent_marked(brain_root, conversation_id, env=environ)

    if not is_monitored:
        return _evaluate_parent_handoff_milestone(
            brain_root=brain_root,
            conversation_id=conversation_id,
            transcript_path=transcript_path,
            artifact_dir=artifact_dir,
            invocation_num=invocation_num,
            milestones=parent_handoff_milestones,
            explicit_state_dir=explicit_state_dir,
            dry_run=dry_run,
            env=environ,
        )

    exceeds_hard_rounds = verification_rounds > hard_max_rounds
    exceeds_max_invocations = invocation_num >= max_invocations
    if exceeds_hard_rounds or exceeds_max_invocations:
        if not dry_run:
            candidates = _iter_state_file_candidates(
                conversation_id,
                explicit_state_dir=explicit_state_dir,
                artifact_dir=artifact_dir,
                env=environ,
            )
            if candidates:
                prev = _read_best_state(candidates, conversation_id, env=environ)
                next_state = {
                    "schema_version": 1,
                    "conversation_id": conversation_id,
                    "last_warned_round": _parse_non_negative_int(prev.get("last_warned_round")) or 0,
                    "last_seen_rounds": verification_rounds,
                    "last_verifier_files": verifier_files,
                    "last_invocation_num": invocation_num,
                    "warn_count": _parse_non_negative_int(prev.get("warn_count")) or 0,
                    "terminated": True,
                }
                prev_milestones = _extract_warned_milestones(prev)
                if prev_milestones:
                    next_state["parent_warned_milestones"] = prev_milestones
                _write_state_with_fallback(candidates, next_state, env=environ)
        return {
            "injectSteps": [
                {
                    "errorMessage": {
                        "userMessage": _build_hard_stop_message(
                            verification_rounds=verification_rounds,
                            hard_max_rounds=hard_max_rounds,
                            invocation_num=invocation_num,
                            max_invocations=max_invocations,
                        )
                    }
                }
            ],
            "terminationBehavior": "terminate",
        }

    if verification_rounds > soft_max_rounds:
        candidates = _iter_state_file_candidates(
            conversation_id,
            explicit_state_dir=explicit_state_dir,
            artifact_dir=artifact_dir,
            env=environ,
        )
        prev_state: dict[str, Any] = {}
        if candidates:
            prev_state = _read_best_state(candidates, conversation_id, env=environ)
        last_warned_round = _parse_non_negative_int(prev_state.get("last_warned_round")) or 0

        if verification_rounds <= last_warned_round:
            return {}

        if not dry_run and candidates:
            next_state = {
                "schema_version": 1,
                "conversation_id": conversation_id,
                "last_warned_round": verification_rounds,
                "last_seen_rounds": verification_rounds,
                "last_verifier_files": verifier_files,
                "last_invocation_num": invocation_num,
                "warn_count": (_parse_non_negative_int(prev_state.get("warn_count")) or 0) + 1,
                "terminated": False,
            }
            prev_milestones = _extract_warned_milestones(prev_state)
            if prev_milestones:
                next_state["parent_warned_milestones"] = prev_milestones
            _write_state_with_fallback(candidates, next_state, env=environ)

        return {
            "injectSteps": [
                {
                    "systemMessage": {
                        "systemMessage": _build_soft_warning_message(
                            verification_rounds=verification_rounds,
                            soft_max_rounds=soft_max_rounds,
                            hard_max_rounds=hard_max_rounds,
                            invocation_num=invocation_num,
                            max_invocations=max_invocations,
                        )
                    }
                }
            ],
            "terminationBehavior": "",
        }

    return {}


def build_arg_parser() -> Any:
    """CLI 引数パーサを構築する（ホットパス外でのみ argparse を遅延 import する）。"""
    import argparse

    parser = argparse.ArgumentParser(
        prog=CLI_NAME,
        description="PreInvocation Teamwork 反復上限ガード（軟上限警告・硬上限停止）",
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
        help="状態ファイルへの書込を行わずに評価結果 JSON を出力する",
    )
    parser.add_argument(
        "--soft-max-rounds",
        type=int,
        default=None,
        help=f"軟上限（systemMessage 切り出し警告を発火する検証ラウンド閾値、既定: {DEFAULT_SOFT_MAX_ROUNDS}）",
    )
    parser.add_argument(
        "--hard-max-rounds",
        type=int,
        default=None,
        help=f"硬上限（terminate で停止する検証ラウンド閾値、既定: {DEFAULT_HARD_MAX_ROUNDS}）",
    )
    parser.add_argument(
        "--max-invocations",
        type=int,
        default=None,
        help=f"補助硬上限（terminate で停止する invocationNum 閾値、既定: {DEFAULT_MAX_INVOCATIONS}）",
    )
    parser.add_argument(
        "--parent-handoff-milestones",
        default=None,
        help="親セッション長期化通知の節目ターン数（カンマ区切り正整数、off または 0 で無効化、既定: 80,150）",
    )
    parser.add_argument(
        "--state-dir",
        default=None,
        help="状態 JSON の保存先ディレクトリを明示指定する（PLUGIN_ROOT 配下は拒否）",
    )
    parser.add_argument(
        "--conversation-id",
        default=None,
        help="オフライン検証用に conversationId を指定する",
    )
    parser.add_argument(
        "--transcript",
        default=None,
        help="オフライン検証用に transcriptPath を指定する",
    )
    parser.add_argument(
        "--artifact-dir",
        default=None,
        help="オフライン検証用に artifactDirectoryPath を指定する",
    )
    parser.add_argument(
        "--brain-root",
        default=None,
        help="オフライン検証用に Antigravity brain ルートディレクトリを指定する",
    )
    parser.add_argument(
        "--invocation-num",
        type=int,
        default=None,
        help="オフライン検証用に invocationNum を指定する",
    )
    parser.add_argument(
        "--teamwork",
        action="store_true",
        help="オフライン検証用に Teamwork 監視対象として強制評価する",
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
                "soft_max_rounds": None,
                "hard_max_rounds": None,
                "max_invocations": None,
                "parent_handoff_milestones": None,
                "state_dir": None,
                "conversation_id": None,
                "transcript": None,
                "artifact_dir": None,
                "brain_root": None,
                "invocation_num": None,
                "teamwork": False,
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
            if opts["soft_max_rounds"] is not None and opts["soft_max_rounds"] < 1:
                parser.error("--soft-max-rounds must be >= 1")
            if opts["hard_max_rounds"] is not None and opts["hard_max_rounds"] < 1:
                parser.error("--hard-max-rounds must be >= 1")
            if opts["max_invocations"] is not None and opts["max_invocations"] < 1:
                parser.error("--max-invocations must be >= 1")
            if opts["invocation_num"] is not None and opts["invocation_num"] < 0:
                parser.error("--invocation-num must be >= 0")

        soft_max_rounds = (
            opts["soft_max_rounds"]
            if opts["soft_max_rounds"] is not None
            else _resolve_positive_env_int(environ, ENV_SOFT_MAX_ROUNDS, DEFAULT_SOFT_MAX_ROUNDS)
        )
        hard_max_rounds = (
            opts["hard_max_rounds"]
            if opts["hard_max_rounds"] is not None
            else _resolve_positive_env_int(environ, ENV_HARD_MAX_ROUNDS, DEFAULT_HARD_MAX_ROUNDS)
        )
        max_invocations = (
            opts["max_invocations"]
            if opts["max_invocations"] is not None
            else _resolve_positive_env_int(environ, ENV_MAX_INVOCATIONS, DEFAULT_MAX_INVOCATIONS)
        )
        if opts["parent_handoff_milestones"] is not None:
            try:
                parent_handoff_milestones = _parse_milestones(opts["parent_handoff_milestones"])
            except ValueError as exc:
                if parser is not None:
                    parser.error(f"--parent-handoff-milestones: {exc}")
                return 2
        else:
            parent_handoff_milestones = _resolve_parent_handoff_milestones(environ)

        if hard_max_rounds < soft_max_rounds:
            if parser is not None and (
                opts["soft_max_rounds"] is not None or opts["hard_max_rounds"] is not None
            ):
                parser.error("--hard-max-rounds must be >= --soft-max-rounds")
            _emit_diag(
                f"hard_max_rounds ({hard_max_rounds}) < soft_max_rounds ({soft_max_rounds}); clamping",
                env=environ,
            )
            hard_max_rounds = soft_max_rounds

        has_offline_override = any(
            (
                opts["conversation_id"] is not None,
                opts["transcript"] is not None,
                opts["artifact_dir"] is not None,
                opts["brain_root"] is not None,
                opts["invocation_num"] is not None,
                bool(opts["teamwork"]),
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
                    _emit_diag("empty PreInvocation stdin", env=environ)
                _safe_write_line(sys.stdout, "{}")
                return 0
            try:
                parsed = _load_strict_json(raw_stdin)
            except (ValueError, json.JSONDecodeError) as exc:
                _emit_diag(f"invalid PreInvocation stdin JSON ({exc})", env=environ)
                _safe_write_line(sys.stdout, "{}")
                return 0
            if not isinstance(parsed, dict):
                _emit_diag("PreInvocation stdin JSON root must be an object", env=environ)
                _safe_write_line(sys.stdout, "{}")
                return 0
            payload = parsed

        conversation_id = str(
            opts["conversation_id"]
            if opts["conversation_id"] is not None
            else (payload.get("conversationId") or "")
        )
        transcript_path = str(
            opts["transcript"]
            if opts["transcript"] is not None
            else (payload.get("transcriptPath") or "")
        )
        artifact_dir = str(
            opts["artifact_dir"]
            if opts["artifact_dir"] is not None
            else (payload.get("artifactDirectoryPath") or "")
        )
        if opts["invocation_num"] is not None:
            invocation_num = int(opts["invocation_num"])
        else:
            invocation_num = _parse_non_negative_int(payload.get("invocationNum")) or 0

        result = evaluate_pre_invocation(
            conversation_id=conversation_id,
            transcript_path=transcript_path,
            artifact_dir=artifact_dir,
            invocation_num=invocation_num,
            soft_max_rounds=soft_max_rounds,
            hard_max_rounds=hard_max_rounds,
            max_invocations=max_invocations,
            parent_handoff_milestones=parent_handoff_milestones,
            force_teamwork=bool(opts["teamwork"]),
            explicit_brain_root=opts["brain_root"],
            explicit_state_dir=opts["state_dir"],
            dry_run=bool(opts["dry_run"]),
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
        _emit_diag(f"unexpected internal error ({type(exc).__name__}: {exc})", env=environ)
        _safe_write_line(sys.stdout, "{}")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
