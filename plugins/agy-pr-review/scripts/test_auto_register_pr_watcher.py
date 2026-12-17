#!/usr/bin/env python3
"""test_auto_register_pr_watcher.py - auto_register_pr_watcher.py の仕様ベース単体テスト（ARPW-01〜ARPW-14）。"""

from __future__ import annotations

import io
import json
import ntpath
import os
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

SCRIPT_DIR = Path(__file__).resolve().parent
PLUGIN_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import auto_register_pr_watcher as hook  # noqa: E402


def _setup_sidecar_env(
    root: Path,
    *,
    create_manage: bool = True,
    create_config: bool = True,
    enabled: object = True,
    raw_config: str | None = None,
    bom: bool = False,
) -> dict[str, str]:
    config_dir = root / ".gemini" / "config"
    sidecar_dir = config_dir / "sidecars" / "pr-review-watcher"
    sidecar_dir.mkdir(parents=True, exist_ok=True)
    if create_manage:
        (sidecar_dir / "manage.py").write_text("# stub manage.py\n", encoding="utf-8")
    if create_config:
        encoding = "utf-8-sig" if bom else "utf-8"
        if raw_config is not None:
            (config_dir / "config.json").write_text(raw_config, encoding=encoding)
        else:
            payload = {
                "sidecars": {
                    "pr-review-watcher": {
                        "enabled": enabled,
                    }
                }
            }
            (config_dir / "config.json").write_text(
                json.dumps(payload), encoding=encoding
            )
    return {"HOME": str(root)}


def _make_stdin(
    command_line: str,
    *,
    tool_name: str = "run_command",
    conversation_id: str | None = "conv-1234-5678",
    cwd: str | None = "/workspace/repo",
    args_cwd: str | None = None,
    workspace_paths: list[str] | None = None,
    error: str | None = None,
    tool_call_error: str | None = None,
    exit_code: int | None = None,
    is_background: bool | None = None,
) -> str:
    args: dict[str, object] = {"CommandLine": command_line}
    if args_cwd is not None:
        args["Cwd"] = args_cwd
    if is_background is not None:
        args["IsBackground"] = is_background
    tool_call: dict[str, object] = {
        "id": "toolu_01",
        "name": tool_name,
        "args": args,
    }
    if tool_call_error is not None:
        tool_call["error"] = tool_call_error
    payload: dict[str, object] = {
        "toolCall": tool_call,
    }
    if conversation_id is not None:
        payload["conversationId"] = conversation_id
    if cwd is not None:
        payload["cwd"] = cwd
    if workspace_paths is not None:
        payload["workspacePaths"] = workspace_paths
    if error is not None:
        payload["error"] = error
    if exit_code is not None:
        payload["exitCode"] = exit_code
    return json.dumps(payload, ensure_ascii=False)


def _has_gh_pr_view_selector(cmd: list[str]) -> bool:
    """`gh pr view` に位置引数（number/url/branch）が含まれるかを実機規則どおり判定する。"""
    if cmd[:3] != ["gh", "pr", "view"]:
        return False
    i = 3
    while i < len(cmd):
        tok = cmd[i]
        if tok in ("--json", "-R", "--repo", "-q", "--jq", "-t", "--template"):
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        return True
    return False


class TestAutoRegisterPrWatcher(unittest.TestCase):
    def _run_hook(
        self,
        stdin_text: str,
        *,
        env: dict[str, str] | None = None,
    ) -> tuple[int, str, str]:
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with redirect_stdout(out_buf), redirect_stderr(err_buf):
            rc = hook.main(
                env={} if env is None else env,
                stdin_text=stdin_text,
            )
        return rc, out_buf.getvalue(), err_buf.getvalue()

    def test_arpw_01_ignores_non_target_commands_and_tools_without_subprocess(self) -> None:
        """ARPW-01: 対象外コマンド（pytest, ls 等）と対象外ツールで外部プロセスを起動せず {} を返す。"""
        with tempfile.TemporaryDirectory() as tmp:
            env = _setup_sidecar_env(Path(tmp))
            with mock.patch("subprocess.run") as mock_run:
                for cmd in ("pytest -q", "ls -la", "gh pr view", "gh pr list", "git status"):
                    rc, out, err = self._run_hook(_make_stdin(cmd), env=env)
                    self.assertEqual(rc, 0)
                    self.assertEqual(json.loads(out), {})
                    self.assertEqual(err, "")
                rc_tool, out_tool, _ = self._run_hook(
                    _make_stdin("gh pr create --fill", tool_name="write_file"),
                    env=env,
                )
                self.assertEqual(rc_tool, 0)
                self.assertEqual(json.loads(out_tool), {})
                mock_run.assert_not_called()

    def test_arpw_02_skips_when_error_exit_code_or_background(self) -> None:
        """ARPW-02: error / exitCode != 0 / IsBackground=true 時に外部プロセスを呼ばず {} を返す。"""
        with tempfile.TemporaryDirectory() as tmp:
            env = _setup_sidecar_env(Path(tmp))
            with mock.patch("subprocess.run") as mock_run:
                for kwargs in (
                    {"error": "exit status 1"},
                    {"tool_call_error": "command failed"},
                    {"exit_code": 1},
                    {"is_background": True},
                ):
                    rc, out, err = self._run_hook(
                        _make_stdin("gh pr create --fill", **kwargs),
                        env=env,
                    )
                    self.assertEqual(rc, 0)
                    self.assertEqual(json.loads(out), {})
                    self.assertEqual(err, "")
                mock_run.assert_not_called()

    def test_arpw_03_skips_when_conversation_id_or_cwd_invalid(self) -> None:
        """ARPW-03: conversationId（空・先頭ハイフン・空白含む）または cwd が空のとき外部プロセスを呼ばず {} を返す。"""
        with tempfile.TemporaryDirectory() as tmp:
            env = _setup_sidecar_env(Path(tmp))
            with mock.patch("subprocess.run") as mock_run:
                for kwargs in (
                    {"conversation_id": ""},
                    {"conversation_id": "   "},
                    {"conversation_id": None},
                    {"conversation_id": "-bad-flag"},
                    {"conversation_id": "conv with space"},
                    {"cwd": ""},
                    {"cwd": "   "},
                    {"cwd": None},
                ):
                    rc, out, _ = self._run_hook(
                        _make_stdin("gh pr create --fill", **kwargs),
                        env=env,
                    )
                    self.assertEqual(rc, 0)
                    self.assertEqual(json.loads(out), {})
                mock_run.assert_not_called()

    def test_arpw_04_disable_env_flag_short_circuits(self) -> None:
        """ARPW-04: SKILLS4AGY_PR_WATCHER_AUTO_REGISTER=off で即座に {} を返す。"""
        with tempfile.TemporaryDirectory() as tmp:
            env = _setup_sidecar_env(Path(tmp))
            env[hook.ENV_AUTO_REGISTER] = "off"
            with mock.patch("subprocess.run") as mock_run:
                rc, out, err = self._run_hook(
                    _make_stdin("gh pr create --fill"),
                    env=env,
                )
                self.assertEqual(rc, 0)
                self.assertEqual(json.loads(out), {})
                self.assertEqual(err, "")
                mock_run.assert_not_called()

    def test_arpw_05_noop_when_manage_missing_disabled_or_bom_config(self) -> None:
        """ARPW-05: manage.py 不在・disabled 時は no-op、不正 JSON は診断出力し、UTF-8 BOM 付き config.json は正常認識する。"""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            cases = [
                ("no_manage", _setup_sidecar_env(base / "c1", create_manage=False), False),
                ("no_config", _setup_sidecar_env(base / "c2", create_config=False), False),
                ("disabled_false", _setup_sidecar_env(base / "c3", enabled=False), False),
                ("disabled_str", _setup_sidecar_env(base / "c4", enabled="true"), False),
                ("bad_json", _setup_sidecar_env(base / "c5", raw_config="{broken"), True),
            ]
            with mock.patch("subprocess.run") as mock_run:
                for label, env, expect_diag in cases:
                    with self.subTest(case=label):
                        rc, out, err = self._run_hook(
                            _make_stdin("gh pr create --fill"),
                            env=env,
                        )
                        self.assertEqual(rc, 0)
                        self.assertEqual(json.loads(out), {})
                        if expect_diag:
                            self.assertIn("config.json", err)
                mock_run.assert_not_called()

            # UTF-8 BOM 付き config.json でも正常に登録できること
            bom_env = _setup_sidecar_env(base / "c_bom", enabled=True, bom=True)
            calls: list[list[str]] = []

            def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                calls.append(cmd)
                if cmd[:3] == ["gh", "pr", "view"]:
                    return subprocess.CompletedProcess(
                        cmd,
                        0,
                        stdout=json.dumps(
                            {
                                "number": 5,
                                "url": "https://github.com/acme/demo/pull/5",
                                "state": "OPEN",
                            }
                        ),
                        stderr="",
                    )
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with mock.patch("subprocess.run", side_effect=fake_run):
                rc_bom, out_bom, err_bom = self._run_hook(
                    _make_stdin("gh pr create --fill"),
                    env=bom_env,
                )
            self.assertEqual(rc_bom, 0)
            self.assertEqual(json.loads(out_bom), {})
            self.assertEqual(err_bom, "")
            self.assertEqual(len(calls), 2)

    def test_arpw_06_gh_pr_create_resolves_pr_and_calls_manage_add_with_equals_flags(self) -> None:
        """ARPW-06: gh pr create 成功時に PR を解決し、= 連結フラグ形式で manage.py add を呼ぶ。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env = _setup_sidecar_env(root)
            manage_py = str(
                root / ".gemini" / "config" / "sidecars" / "pr-review-watcher" / "manage.py"
            )
            repo_cwd = str(root / "work" / "demo")

            calls: list[tuple[list[str], dict[str, object]]] = []

            def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                calls.append((cmd, kwargs))
                if cmd[:3] == ["gh", "pr", "view"]:
                    return subprocess.CompletedProcess(
                        cmd,
                        0,
                        stdout=json.dumps(
                            {
                                "number": 42,
                                "url": "https://github.com/acme/demo/pull/42",
                                "state": "OPEN",
                            }
                        ),
                        stderr="",
                    )
                return subprocess.CompletedProcess(cmd, 0, stdout="[登録] acme/demo#42\n", stderr="")

            with mock.patch("subprocess.run", side_effect=fake_run):
                rc, out, err = self._run_hook(
                    _make_stdin(
                        'gh pr create --title "feat: auto" --body "hello"',
                        conversation_id="conv-uuid-42",
                        cwd=repo_cwd,
                    ),
                    env=env,
                )

            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out), {})
            self.assertEqual(err, "")
            self.assertEqual(len(calls), 2)

            gh_cmd, gh_kwargs = calls[0]
            self.assertEqual(gh_cmd, ["gh", "pr", "view", "--json", "number,url,state"])
            self.assertEqual(gh_kwargs["cwd"], repo_cwd)

            add_cmd, _ = calls[1]
            self.assertEqual(
                add_cmd,
                [
                    sys.executable,
                    manage_py,
                    "add",
                    "--owner=acme",
                    "--repo=demo",
                    "--pr=42",
                    "--conversation-id=conv-uuid-42",
                ],
            )

    def test_arpw_07_repo_and_head_flags_enforce_gh_selector_and_fallback(self) -> None:
        """ARPW-07: -R 指定時に実機どおり位置引数を補完し、--head 指定時は該当ブランチを照会する。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env = _setup_sidecar_env(root)
            calls: list[list[str]] = []

            def realistic_gh_run(
                cmd: list[str], **kwargs: object
            ) -> subprocess.CompletedProcess[str]:
                calls.append(cmd)
                if cmd[:3] == ["git", "branch", "--show-current"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout="feat/branch-1\n", stderr="")
                if cmd[:3] == ["gh", "pr", "view"]:
                    if ("-R" in cmd or "--repo" in cmd) and not _has_gh_pr_view_selector(cmd):
                        return subprocess.CompletedProcess(
                            cmd,
                            1,
                            stdout="",
                            stderr="argument required when using the --repo flag",
                        )
                    return subprocess.CompletedProcess(
                        cmd,
                        0,
                        stdout=json.dumps({"number": 77, "state": "OPEN"}),
                        stderr="",
                    )
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            # Case 1: --repo 指定（--head なし）-> git branch --show-current でセレクタ解決
            with mock.patch("subprocess.run", side_effect=realistic_gh_run):
                rc, out, err = self._run_hook(
                    _make_stdin(
                        "gh pr create --repo upstream/target-repo --fill",
                        conversation_id="conv-77",
                    ),
                    env=env,
                )

            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out), {})
            self.assertEqual(err, "")
            self.assertEqual(calls[0], ["git", "branch", "--show-current"])
            self.assertEqual(
                calls[1],
                [
                    "gh",
                    "pr",
                    "view",
                    "feat/branch-1",
                    "--json",
                    "number,url,state",
                    "-R",
                    "upstream/target-repo",
                ],
            )
            self.assertEqual(
                calls[2][2:],
                ["add", "--owner=upstream", "--repo=target-repo", "--pr=77", "--conversation-id=conv-77"],
            )

            # Case 2: --head feat/other-branch 指定（main 上からの実行を想定）
            calls.clear()

            def head_gh_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                calls.append(cmd)
                if cmd[:3] == ["gh", "pr", "view"]:
                    return subprocess.CompletedProcess(
                        cmd,
                        0,
                        stdout=json.dumps(
                            {
                                "number": 88,
                                "url": "https://github.com/org-a/repo-b/pull/88",
                                "state": "OPEN",
                            }
                        ),
                        stderr="",
                    )
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with mock.patch("subprocess.run", side_effect=head_gh_run):
                rc2, out2, _ = self._run_hook(
                    _make_stdin(
                        "gh pr create --base main --head feat/other-branch --fill",
                        conversation_id="conv-88",
                    ),
                    env=env,
                )
            self.assertEqual(rc2, 0)
            self.assertEqual(json.loads(out2), {})
            self.assertEqual(
                calls[0],
                ["gh", "pr", "view", "feat/other-branch", "--json", "number,url,state"],
            )
            self.assertEqual(
                calls[1][2:],
                ["add", "--owner=org-a", "--repo=repo-b", "--pr=88", "--conversation-id=conv-88"],
            )

            # Case 3: フォーク PR (--repo upstream/target-repo --head fork-user:feat/x) で owner: を維持する
            calls.clear()
            with mock.patch("subprocess.run", side_effect=realistic_gh_run):
                rc3, out3, _ = self._run_hook(
                    _make_stdin(
                        "gh pr create --repo upstream/target-repo --head fork-user:feat/x --fill",
                        conversation_id="conv-89",
                    ),
                    env=env,
                )
            self.assertEqual(rc3, 0)
            self.assertEqual(json.loads(out3), {})
            self.assertEqual(
                calls[0],
                [
                    "gh",
                    "pr",
                    "view",
                    "fork-user:feat/x",
                    "--json",
                    "number,url,state",
                    "-R",
                    "upstream/target-repo",
                ],
            )

            # Case 4: 同一リポジトリ明示 (--repo upstream/target-repo --head upstream:feat/x) は branch 部を使う
            calls.clear()
            with mock.patch("subprocess.run", side_effect=realistic_gh_run):
                rc4, out4, _ = self._run_hook(
                    _make_stdin(
                        "gh pr create --repo upstream/target-repo --head upstream:feat/x --fill",
                        conversation_id="conv-90",
                    ),
                    env=env,
                )
            self.assertEqual(rc4, 0)
            self.assertEqual(json.loads(out4), {})
            self.assertEqual(
                calls[0],
                [
                    "gh",
                    "pr",
                    "view",
                    "feat/x",
                    "--json",
                    "number,url,state",
                    "-R",
                    "upstream/target-repo",
                ],
            )

            # Case 5: 不正フラグ値 (-R -bad / -H -bad) はフォールバック照会せず抑止する
            with mock.patch("subprocess.run") as mock_bad:
                for bad_cmd in (
                    "gh pr create -R -bad --fill",
                    "gh pr create -H -bad --fill",
                ):
                    rc_b, out_b, _ = self._run_hook(_make_stdin(bad_cmd), env=env)
                    self.assertEqual(rc_b, 0)
                    self.assertEqual(json.loads(out_b), {})
                mock_bad.assert_not_called()

    def test_arpw_08_non_open_pr_does_not_register(self) -> None:
        """ARPW-08: state が OPEN 以外（CLOSED / MERGED）の場合は manage.py add を呼ばない。"""
        with tempfile.TemporaryDirectory() as tmp:
            env = _setup_sidecar_env(Path(tmp))
            for state in ("CLOSED", "MERGED"):
                calls: list[list[str]] = []

                def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                    calls.append(cmd)
                    return subprocess.CompletedProcess(
                        cmd,
                        0,
                        stdout=json.dumps(
                            {
                                "number": 12,
                                "url": "https://github.com/acme/demo/pull/12",
                                "state": state,
                            }
                        ),
                        stderr="",
                    )

                with mock.patch("subprocess.run", side_effect=fake_run):
                    rc, out, _ = self._run_hook(
                        _make_stdin("gh pr create --fill"),
                        env=env,
                    )
                self.assertEqual(rc, 0)
                self.assertEqual(json.loads(out), {})
                self.assertEqual(len(calls), 1)

    def test_arpw_09_fail_open_redacts_encoded_secrets_and_creds_and_guards_ident(self) -> None:
        """ARPW-09: URL エンコード秘密値・URL 埋め込み認証・共通トークンをマスクし、不正識別子を拒否する。"""
        from urllib.parse import quote as url_quote

        raw_secret = "my+secret/value=1234"
        encoded_secret = url_quote(raw_secret, safe="")
        dummy_google = "AIza" + ("B" * 30)

        with tempfile.TemporaryDirectory() as tmp:
            env = _setup_sidecar_env(Path(tmp))
            env["AWS_SECRET_ACCESS_KEY"] = raw_secret

            for bad_stdin in ("", "{invalid", "[]"):
                rc, out, _ = self._run_hook(bad_stdin, env=env)
                self.assertEqual(rc, 0)
                self.assertEqual(json.loads(out), {})

            with mock.patch(
                "subprocess.run",
                return_value=subprocess.CompletedProcess(
                    ["gh"],
                    1,
                    stdout="",
                    stderr=(
                        f"fatal: https://user:PassWordSecret@github.com/a/b.git "
                        f"token={encoded_secret} key={dummy_google}"
                    ),
                ),
            ):
                rc, out, err = self._run_hook(_make_stdin("gh pr create --fill"), env=env)
                self.assertEqual(rc, 0)
                self.assertEqual(json.loads(out), {})
                self.assertNotIn("PassWordSecret", err)
                self.assertNotIn(encoded_secret, err)
                self.assertNotIn(dummy_google, err)
                self.assertIn("[REDACTED]", err)

            # `@` を含む秘密値が認証 URL 内に混入しても後半まで完全にマスクされること
            at_secret = "tok@part1@part2345"
            env_at = dict(env)
            env_at["GH_TOKEN"] = at_secret
            with mock.patch(
                "subprocess.run",
                return_value=subprocess.CompletedProcess(
                    ["gh"],
                    1,
                    stdout="",
                    stderr=f"fatal: https://x-access-token:{at_secret}@github.com/a/b.git failed",
                ),
            ):
                rc_at, out_at, err_at = self._run_hook(_make_stdin("gh pr create --fill"), env=env_at)
                self.assertEqual(rc_at, 0)
                self.assertEqual(json.loads(out_at), {})
                self.assertNotIn("part1", err_at)
                self.assertNotIn("part2345", err_at)
                self.assertIn("[REDACTED]", err_at)

            # 識別子境界: 先頭ハイフン・`.`・`..` を拒否する
            self.assertIsNone(hook._parse_owner_repo_from_spec("-bad/repo"))
            self.assertIsNone(hook._parse_owner_repo_from_spec("owner/.."))
            self.assertIsNone(hook._parse_owner_repo_from_spec("owner/."))
            self.assertEqual(
                hook._parse_owner_repo_from_spec("git@github.com:acme/demo.git"),
                ("acme", "demo"),
            )

    def test_arpw_10_git_push_auto_resume_default_off_and_opt_in(self) -> None:
        """ARPW-10: git push 自動 resume は既定オフで、明示有効時のみ stopped=true を再開する。"""
        with tempfile.TemporaryDirectory() as tmp:
            env = _setup_sidecar_env(Path(tmp))

            with mock.patch("subprocess.run") as mock_run:
                rc, out, _ = self._run_hook(
                    _make_stdin("git push origin feat/x"),
                    env=env,
                )
                self.assertEqual(rc, 0)
                self.assertEqual(json.loads(out), {})
                mock_run.assert_not_called()

            env_opt_in = dict(env)
            env_opt_in[hook.ENV_AUTO_RESUME_ON_PUSH] = "on"
            calls: list[list[str]] = []

            def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                calls.append(cmd)
                if cmd[:3] == ["gh", "pr", "view"]:
                    return subprocess.CompletedProcess(
                        cmd,
                        0,
                        stdout=json.dumps(
                            {
                                "number": 9,
                                "url": "https://github.com/acme/demo/pull/9",
                                "state": "OPEN",
                            }
                        ),
                        stderr="",
                    )
                if "list" in cmd:
                    return subprocess.CompletedProcess(
                        cmd,
                        0,
                        stdout=json.dumps(
                            [{"target": "acme/demo#9", "stopped": True}]
                        ),
                        stderr="",
                    )
                return subprocess.CompletedProcess(cmd, 0, stdout="[再開]\n", stderr="")

            with mock.patch("subprocess.run", side_effect=fake_run):
                rc2, out2, _ = self._run_hook(
                    _make_stdin("git push origin feat/x"),
                    env=env_opt_in,
                )
            self.assertEqual(rc2, 0)
            self.assertEqual(json.loads(out2), {})
            self.assertEqual(len(calls), 3)
            self.assertEqual(
                calls[2][2:],
                ["resume", "--owner=acme", "--repo=demo", "--pr=9", "--reset-rounds"],
            )

    def test_arpw_11_command_parsing_continuations_quotes_and_flags(self) -> None:
        """ARPW-11: 行継続・PowerShell ヒアストリング・Windows パス末尾 `\\`・非作成フラグ境界を正しく処理する。"""
        false_positives = [
            'rg -n "gh pr create" README.md',
            "echo 'gh pr create --fill'",
            "gh pr create --help",
            "gh pr create --dry-run",
            "gh pr create --web",
            "gh pr create -w",
            "gh pr view 12",
            "command -v gh pr create",
            'echo "a `" && gh pr create --fill `""',
            "@'\nIt's fine\ngh pr create --fill\n'@ | Set-Content body.txt",
        ]
        for cmd in false_positives:
            with self.subTest(false_positive=cmd):
                self.assertIsNone(
                    hook._detect_trigger_action(cmd, allow_push_resume=False)
                )

        # git push の非対象フラグ・削除 refspec
        for push_fp in (
            "git push origin feat/x `\n --dry-run",
            "git push -nd origin feat/x",
            "git push origin :feat/x",
        ):
            with self.subTest(push_false_positive=push_fp):
                self.assertIsNone(
                    hook._detect_trigger_action(push_fp, allow_push_resume=True)
                )

        # PowerShell / POSIX 行継続と env -u
        self.assertEqual(
            hook._detect_trigger_action(
                "gh `\n  pr create `\n  --repo upstream/repo --fill",
                allow_push_resume=False,
            )[:3],
            ("create", "upstream/repo", None),
        )
        self.assertEqual(
            hook._detect_trigger_action(
                "env -u GH_PAGER gh pr create --fill",
                allow_push_resume=False,
            )[:3],
            ("create", None, None),
        )
        # Windows 末尾バックスラッシュ付き引用パス（POSIX 上でも ntpath で独立解決すること）
        res_win = hook._detect_trigger_action(
            r'cd "E:\work\repo\"; gh pr create --fill',
            allow_push_resume=False,
            initial_cwd=r"E:\work",
        )
        self.assertIsNotNone(res_win)
        assert res_win is not None
        self.assertEqual(res_win[0], "create")
        self.assertEqual(res_win[3], ntpath.normpath(r"E:\work\repo"))
        self.assertFalse(res_win[4])

        # Windows 相対 `..` 移動とスラッシュ区切りドライブパス
        res_win_up = hook._detect_trigger_action(
            "cd ..; gh pr create --fill",
            allow_push_resume=False,
            initial_cwd=r"E:\work\sub",
        )
        self.assertIsNotNone(res_win_up)
        assert res_win_up is not None
        self.assertEqual(res_win_up[3], ntpath.normpath(r"E:\work"))

        res_win_slash = hook._detect_trigger_action(
            'cd "E:/work/repo/"; gh pr create --fill',
            allow_push_resume=False,
            initial_cwd=r"E:\work",
        )
        self.assertIsNotNone(res_win_slash)
        assert res_win_slash is not None
        self.assertEqual(res_win_slash[3], ntpath.normpath(r"E:\work\repo"))

        # クォート内 `<<EOF` や Bash `<<<` で後続 `gh pr create` 行が消失しないこと
        for multi_cmd in (
            'cat <<< "EOF"\ngh pr create --fill\nEOF',
            'echo "usage: cat <<EOF"\ngh pr create --fill\nEOF',
        ):
            with self.subTest(multi_cmd=multi_cmd):
                res_multi = hook._detect_trigger_action(multi_cmd, allow_push_resume=False)
                self.assertIsNotNone(res_multi)
                assert res_multi is not None
                self.assertEqual(res_multi[0], "create")

    def test_arpw_12_cwd_resolution_and_cd_git_c_tracking(self) -> None:
        """ARPW-12: toolCall.args.Cwd・workspacePaths・Set-Location・git -C による cwd 追跡と動的移動の抑止を検証する。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env = _setup_sidecar_env(root)
            seen_cwds: list[object] = []

            def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                seen_cwds.append(kwargs.get("cwd"))
                if cmd[:3] == ["gh", "pr", "view"]:
                    return subprocess.CompletedProcess(
                        cmd,
                        0,
                        stdout=json.dumps(
                            {
                                "number": 31,
                                "url": "https://github.com/acme/sub/pull/31",
                                "state": "OPEN",
                            }
                        ),
                        stderr="",
                    )
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            # args.Cwd + Set-Location が payload.cwd より優先されること
            base_dir = str(root / "base")
            args_cwd = str(root / "ws")
            expected_cwd = os.path.normpath(os.path.join(args_cwd, "subrepo"))
            with mock.patch("subprocess.run", side_effect=fake_run):
                rc, out, _ = self._run_hook(
                    _make_stdin(
                        'Set-Location -Path "subrepo"; gh pr create --fill',
                        cwd=base_dir,
                        args_cwd=args_cwd,
                    ),
                    env=env,
                )
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out), {})
            self.assertEqual(seen_cwds[0], expected_cwd)

            # payload.cwd 欠落時に workspacePaths[0] へフォールバックすること
            seen_cwds.clear()
            ws_dir = str(root / "ws_fallback")
            with mock.patch("subprocess.run", side_effect=fake_run):
                rc_ws, _, _ = self._run_hook(
                    _make_stdin("gh pr create --fill", cwd=None, workspace_paths=[ws_dir]),
                    env=env,
                )
            self.assertEqual(rc_ws, 0)
            self.assertEqual(seen_cwds[0], ws_dir)

            # 変数展開を含む動的 cd の後に --repo なしなら gh pr view を抑止すること
            with mock.patch("subprocess.run") as mock_run:
                rc_dyn, out_dyn, err_dyn = self._run_hook(
                    _make_stdin("cd $TARGET_DIR; gh pr create --fill", cwd=base_dir),
                    env=env,
                )
                self.assertEqual(rc_dyn, 0)
                self.assertEqual(json.loads(out_dyn), {})
                self.assertIn("ambiguous", err_dyn)
                mock_run.assert_not_called()

    def test_arpw_13_deadline_guards_manage_py_write(self) -> None:
        """ARPW-13: 全体デッドライン残余が MIN_MANAGE_WRITE_BUDGET_SEC 未満なら manage.py add を起動しない。"""
        with tempfile.TemporaryDirectory() as tmp:
            env = _setup_sidecar_env(Path(tmp))
            calls: list[list[str]] = []

            def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                calls.append(cmd)
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    stdout=json.dumps(
                        {
                            "number": 44,
                            "url": "https://github.com/acme/demo/pull/44",
                            "state": "OPEN",
                        }
                    ),
                    stderr="",
                )

            tight_deadline = time.monotonic() + 1.0
            payload = json.loads(_make_stdin("gh pr create --fill"))
            err_buf = io.StringIO()
            with redirect_stderr(err_buf), mock.patch("subprocess.run", side_effect=fake_run):
                res = hook.process_hook_payload(payload, env=env, deadline=tight_deadline)
            self.assertEqual(res, {})
            self.assertEqual(len(calls), 1)  # gh pr view のみで manage.py add は呼ばれない
            self.assertIn("deadline", err_buf.getvalue())

    def test_arpw_14_hooks_json_subprocess_integration_boundary(self) -> None:
        """ARPW-14: hooks.json のコマンド設定どおりにサブプロセス起動し、cwd=プラグインルートで {} と rc=0 を返す。"""
        hooks_path = PLUGIN_ROOT / "hooks.json"
        hooks_data = json.loads(hooks_path.read_text(encoding="utf-8"))
        spec = hooks_data["auto-register-pr-watcher"]
        self.assertTrue(spec["enabled"])
        handler = spec["PostToolUse"][0]["hooks"][0]
        self.assertEqual(spec["PostToolUse"][0]["matcher"], "run_command")
        self.assertGreaterEqual(handler["timeout"], 10)
        self.assertLessEqual(handler["timeout"], 15)

        cmd_parts = handler["command"].split()
        script_rel = cmd_parts[1]
        self.assertEqual(script_rel, "scripts/auto_register_pr_watcher.py")

        proc = subprocess.run(
            [sys.executable, script_rel],
            cwd=str(PLUGIN_ROOT),
            input=_make_stdin("pytest -q"),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=10,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertEqual(json.loads(proc.stdout), {})


if __name__ == "__main__":
    unittest.main()
