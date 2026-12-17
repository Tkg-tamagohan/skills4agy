#!/usr/bin/env python3
"""test_auto_register_pr_watcher.py - auto_register_pr_watcher.py の仕様ベース単体テスト（ARPW-01〜ARPW-12）。"""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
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
) -> dict[str, str]:
    config_dir = root / ".gemini" / "config"
    sidecar_dir = config_dir / "sidecars" / "pr-review-watcher"
    sidecar_dir.mkdir(parents=True, exist_ok=True)
    if create_manage:
        (sidecar_dir / "manage.py").write_text("# stub manage.py\n", encoding="utf-8")
    if create_config:
        if raw_config is not None:
            (config_dir / "config.json").write_text(raw_config, encoding="utf-8")
        else:
            payload = {
                "sidecars": {
                    "pr-review-watcher": {
                        "enabled": enabled,
                    }
                }
            }
            (config_dir / "config.json").write_text(
                json.dumps(payload), encoding="utf-8"
            )
    return {"HOME": str(root)}


def _make_stdin(
    command_line: str,
    *,
    tool_name: str = "run_command",
    conversation_id: str | None = "conv-1234-5678",
    cwd: str | None = "/workspace/repo",
    error: str | None = None,
    tool_call_error: str | None = None,
) -> str:
    tool_call: dict[str, object] = {
        "id": "toolu_01",
        "name": tool_name,
        "args": {"CommandLine": command_line},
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
    if error is not None:
        payload["error"] = error
    return json.dumps(payload, ensure_ascii=False)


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

    def test_arpw_02_skips_when_error_is_non_empty(self) -> None:
        """ARPW-02: error または toolCall.error が非空のとき外部プロセスを呼ばず {} を返す。"""
        with tempfile.TemporaryDirectory() as tmp:
            env = _setup_sidecar_env(Path(tmp))
            with mock.patch("subprocess.run") as mock_run:
                for kwargs in (
                    {"error": "exit status 1"},
                    {"tool_call_error": "command failed"},
                ):
                    rc, out, err = self._run_hook(
                        _make_stdin("gh pr create --fill", **kwargs),
                        env=env,
                    )
                    self.assertEqual(rc, 0)
                    self.assertEqual(json.loads(out), {})
                    self.assertEqual(err, "")
                mock_run.assert_not_called()

    def test_arpw_03_skips_when_conversation_id_or_cwd_empty(self) -> None:
        """ARPW-03: conversationId または cwd が空のとき外部プロセスを呼ばず {} を返す。"""
        with tempfile.TemporaryDirectory() as tmp:
            env = _setup_sidecar_env(Path(tmp))
            with mock.patch("subprocess.run") as mock_run:
                for kwargs in (
                    {"conversation_id": ""},
                    {"conversation_id": "   "},
                    {"conversation_id": None},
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

    def test_arpw_05_noop_when_manage_missing_or_sidecar_disabled(self) -> None:
        """ARPW-05: manage.py 不在または sidecars.pr-review-watcher.enabled != true 時に no-op で {} を返す。"""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            cases = [
                ("no_manage", _setup_sidecar_env(base / "c1", create_manage=False)),
                ("no_config", _setup_sidecar_env(base / "c2", create_config=False)),
                ("disabled_false", _setup_sidecar_env(base / "c3", enabled=False)),
                ("disabled_str", _setup_sidecar_env(base / "c4", enabled="true")),
                ("bad_json", _setup_sidecar_env(base / "c5", raw_config="{broken")),
            ]
            with mock.patch("subprocess.run") as mock_run:
                for label, env in cases:
                    with self.subTest(case=label):
                        rc, out, _ = self._run_hook(
                            _make_stdin("gh pr create --fill"),
                            env=env,
                        )
                        self.assertEqual(rc, 0)
                        self.assertEqual(json.loads(out), {})
                mock_run.assert_not_called()

    def test_arpw_06_gh_pr_create_resolves_pr_and_calls_manage_add(self) -> None:
        """ARPW-06: gh pr create 成功時に cwd から PR を解決し、正しい引数で manage.py add を呼ぶ。"""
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
            self.assertEqual(gh_kwargs["timeout"], hook.GH_TIMEOUT_SEC)

            add_cmd, add_kwargs = calls[1]
            self.assertEqual(
                add_cmd,
                [
                    sys.executable,
                    manage_py,
                    "add",
                    "--owner",
                    "acme",
                    "--repo",
                    "demo",
                    "--pr",
                    "42",
                    "--conversation-id",
                    "conv-uuid-42",
                ],
            )
            self.assertEqual(add_kwargs["timeout"], hook.MANAGE_TIMEOUT_SEC)

    def test_arpw_07_repo_flag_and_fallback_resolution(self) -> None:
        """ARPW-07: --repo / -R 指定時に gh pr view へ伝播し、url 欠落時もフォールバック解決する。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env = _setup_sidecar_env(root)
            calls: list[list[str]] = []

            def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                calls.append(cmd)
                if cmd[:3] == ["gh", "pr", "view"]:
                    return subprocess.CompletedProcess(
                        cmd,
                        0,
                        stdout=json.dumps({"number": 77, "state": "OPEN"}),
                        stderr="",
                    )
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with mock.patch("subprocess.run", side_effect=fake_run):
                rc, out, _ = self._run_hook(
                    _make_stdin(
                        "gh pr create --repo upstream/target-repo --fill",
                        conversation_id="conv-77",
                    ),
                    env=env,
                )

            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out), {})
            self.assertEqual(
                calls[0],
                ["gh", "pr", "view", "--json", "number,url,state", "-R", "upstream/target-repo"],
            )
            self.assertEqual(calls[1][2:11], [
                "add",
                "--owner",
                "upstream",
                "--repo",
                "target-repo",
                "--pr",
                "77",
                "--conversation-id",
                "conv-77",
            ])

            # -R なし・url 欠落時は gh repo view へフォールバックする
            calls.clear()

            def fake_run_fallback(
                cmd: list[str], **kwargs: object
            ) -> subprocess.CompletedProcess[str]:
                calls.append(cmd)
                if cmd[:3] == ["gh", "pr", "view"]:
                    return subprocess.CompletedProcess(
                        cmd,
                        0,
                        stdout=json.dumps({"number": 88, "state": "OPEN"}),
                        stderr="",
                    )
                if cmd[:3] == ["gh", "repo", "view"]:
                    return subprocess.CompletedProcess(
                        cmd,
                        0,
                        stdout=json.dumps({"owner": {"login": "org-a"}, "name": "repo-b"}),
                        stderr="",
                    )
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with mock.patch("subprocess.run", side_effect=fake_run_fallback):
                rc2, out2, _ = self._run_hook(
                    _make_stdin("gh pr create -R org-a/repo-b --fill", conversation_id="conv-88"),
                    env=env,
                )
            self.assertEqual(rc2, 0)
            self.assertEqual(json.loads(out2), {})
            self.assertIn("-R", calls[0])

            calls.clear()
            with mock.patch("subprocess.run", side_effect=fake_run_fallback):
                rc3, out3, _ = self._run_hook(
                    _make_stdin("gh pr create --fill", conversation_id="conv-88"),
                    env=env,
                )
            self.assertEqual(rc3, 0)
            self.assertEqual(json.loads(out3), {})
            self.assertEqual(calls[1], ["gh", "repo", "view", "--json", "owner,name"])
            self.assertEqual(calls[2][3:9], ["--owner", "org-a", "--repo", "repo-b", "--pr", "88"])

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

    def test_arpw_09_fail_open_on_invalid_json_gh_failure_and_redacts_secrets(self) -> None:
        """ARPW-09: 不正 JSON・gh 失敗・timeout・manage.py 失敗時も fail-open で {} と終了コード 0 を返す。"""
        dummy_token = "ghp_" + ("Z" * 30)
        with tempfile.TemporaryDirectory() as tmp:
            env = _setup_sidecar_env(Path(tmp))
            env["GH_TOKEN"] = dummy_token

            for bad_stdin in ("", "{invalid", "[]"):
                rc, out, _ = self._run_hook(bad_stdin, env=env)
                self.assertEqual(rc, 0)
                self.assertEqual(json.loads(out), {})

            with mock.patch(
                "subprocess.run",
                return_value=subprocess.CompletedProcess(
                    ["gh"], 1, stdout="", stderr=f"auth error with {dummy_token}"
                ),
            ):
                rc, out, err = self._run_hook(_make_stdin("gh pr create --fill"), env=env)
                self.assertEqual(rc, 0)
                self.assertEqual(json.loads(out), {})
                self.assertNotIn(dummy_token, err)
                self.assertIn("[REDACTED]", err)

            with mock.patch(
                "subprocess.run",
                return_value=subprocess.CompletedProcess(["gh"], 0, stdout="{bad", stderr=""),
            ):
                rc, out, err = self._run_hook(_make_stdin("gh pr create --fill"), env=env)
                self.assertEqual(rc, 0)
                self.assertEqual(json.loads(out), {})
                self.assertIn("invalid JSON", err)

            with mock.patch(
                "subprocess.run",
                side_effect=subprocess.TimeoutExpired(cmd="gh", timeout=6),
            ):
                rc, out, err = self._run_hook(_make_stdin("gh pr create --fill"), env=env)
                self.assertEqual(rc, 0)
                self.assertEqual(json.loads(out), {})
                self.assertIn("TimeoutExpired", err)

    def test_arpw_10_git_push_auto_resume_default_off_and_opt_in(self) -> None:
        """ARPW-10: git push 自動 resume は既定オフ（外部呼び出しなし）で、明示有効時のみ stopped=true を再開する。"""
        with tempfile.TemporaryDirectory() as tmp:
            env = _setup_sidecar_env(Path(tmp))

            # 既定オフでは git push で外部プロセスを呼ばない
            with mock.patch("subprocess.run") as mock_run:
                rc, out, _ = self._run_hook(
                    _make_stdin("git push origin feat/x"),
                    env=env,
                )
                self.assertEqual(rc, 0)
                self.assertEqual(json.loads(out), {})
                mock_run.assert_not_called()

            # 明示有効時は stopped=true の対象だけ resume --reset-rounds を呼ぶ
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
                ["resume", "--owner", "acme", "--repo", "demo", "--pr", "9", "--reset-rounds"],
            )

    def test_arpw_11_command_segment_parsing_boundaries(self) -> None:
        """ARPW-11: 引用符内の誤検知を抑止し、複合コマンドや PowerShell 形式を正しく識別する。"""
        false_positives = [
            'rg -n "gh pr create" README.md',
            "echo 'gh pr create --fill'",
            "gh pr create --help",
            "gh pr view 12",
        ]
        for cmd in false_positives:
            with self.subTest(false_positive=cmd):
                self.assertIsNone(
                    hook._detect_trigger_action(cmd, allow_push_resume=False)
                )

        self.assertEqual(
            hook._detect_trigger_action(
                '$env:GH_PAGER=""; gh.exe pr create -R acme/app --title "a && b" 2>&1',
                allow_push_resume=False,
            ),
            ("create", "acme/app"),
        )
        self.assertEqual(
            hook._detect_trigger_action(
                "git push origin feat/a && gh pr create --fill",
                allow_push_resume=True,
            ),
            ("create", None),
        )

    def test_arpw_12_hooks_json_subprocess_integration_boundary(self) -> None:
        """ARPW-12: hooks.json のコマンド設定どおりにサブプロセス起動し、cwd=プラグインルートで {} と rc=0 を返す。"""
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
