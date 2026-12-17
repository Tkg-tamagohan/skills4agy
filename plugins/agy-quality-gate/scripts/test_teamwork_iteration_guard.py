#!/usr/bin/env python3
"""teamwork_iteration_guard.py の単体テストおよびゴールデン I/O 契約テスト。"""

from __future__ import annotations

import errno
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPT_DIR = Path(__file__).resolve().parent
PLUGIN_DIR = SCRIPT_DIR.parent
SCRIPT_PATH = SCRIPT_DIR / "teamwork_iteration_guard.py"
SCHEMA_PATH = SCRIPT_DIR / "teamwork_iteration_guard.cli-schema.json"
PLUGIN_JSON_PATH = PLUGIN_DIR / "plugin.json"

if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import teamwork_iteration_guard as guard  # noqa: E402


CID_PARENT = "11111111-1111-4111-8111-111111111111"
CID_ORCH = "22222222-2222-4222-8222-222222222222"
CID_WORKER = "33333333-3333-4333-8333-333333333333"
CID_NORMAL = "44444444-4444-4444-8444-444444444444"


def _write_json(path: Path, obj: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")


def _setup_conversation(
    brain: Path,
    cid: str,
    *,
    parent_cid: str | None = None,
    self_type_name: str | None = None,
    subagents: list[tuple[str, str, int | None]] | None = None,
) -> tuple[Path, Path]:
    """テスト用の brain/<cid>/ ディレクトリ構造を構築し (transcriptPath, artifactDir) を返す。"""
    art = brain / cid
    art.mkdir(parents=True, exist_ok=True)
    tr = art / ".system_generated" / "logs" / "transcript.jsonl"
    tr.parent.mkdir(parents=True, exist_ok=True)
    if parent_cid is not None:
        first_line = {
            "type": "SYSTEM_MESSAGE",
            "source": "SYSTEM",
            "content": f"[Message] timestamp=2026-12-01T00:00:00Z sender={parent_cid} hello",
        }
        tr.write_text(json.dumps(first_line) + "\n", encoding="utf-8", newline="\n")
        if self_type_name is not None:
            parent_desc = brain / parent_cid / ".system_generated" / "subagents" / f"{cid}.json"
            _write_json(
                parent_desc,
                {
                    "conversationId": cid,
                    "spawnStepIndex": 10,
                    "subagentDescriptor": {"typeName": self_type_name, "role": self_type_name},
                },
            )
    else:
        tr.write_text(
            json.dumps({"type": "USER_MESSAGE", "content": "regular chat"}) + "\n",
            encoding="utf-8",
            newline="\n",
        )

    if subagents:
        sub_dir = art / ".system_generated" / "subagents"
        sub_dir.mkdir(parents=True, exist_ok=True)
        for child_cid, tname, step_idx in subagents:
            entry: dict = {
                "conversationId": child_cid,
                "state": "SUBAGENT_STATE_KILLED",
                "subagentDescriptor": {"typeName": tname, "role": tname},
            }
            if step_idx is not None:
                entry["spawnStepIndex"] = step_idx
            _write_json(sub_dir / f"{child_cid}.json", entry)

    return tr, art


def _run_main(
    argv: list[str],
    *,
    stdin_text: str | None = None,
    env: dict[str, str] | None = None,
) -> tuple[int, str, str]:
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    with mock.patch.object(sys, "stdout", stdout_buf), mock.patch.object(sys, "stderr", stderr_buf):
        rc = guard.main(argv, env=env if env is not None else {}, stdin_text=stdin_text)
    return rc, stdout_buf.getvalue(), stderr_buf.getvalue()


class TestTeamworkIterationGuard(unittest.TestCase):
    def test_TIG_01_meta_flags_and_live_schema_parity(self) -> None:
        plugin_meta = json.loads(PLUGIN_JSON_PATH.read_text(encoding="utf-8"))
        static_schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

        rc, out, err = _run_main(["--cli-schema"])
        self.assertEqual(rc, 0)
        self.assertEqual(err, "")
        live_schema = json.loads(out)
        self.assertEqual(live_schema, static_schema)
        self.assertEqual(live_schema["schema_version"], 1)
        self.assertEqual(live_schema["name"], "teamwork_iteration_guard")
        self.assertEqual(live_schema["kind"], "hook")
        self.assertEqual(live_schema["version"], plugin_meta["version"])

        # argparse 定義のロングフラグ集合と静的スキーマの完全一致を検証
        parser = guard.build_arg_parser()
        parser_flags = sorted(
            opt
            for action in parser._actions
            for opt in action.option_strings
            if opt.startswith("--")
        )
        self.assertEqual(live_schema["root_flags"], parser_flags)

        rc_v, out_v, err_v = _run_main(["--version"])
        self.assertEqual(rc_v, 0)
        self.assertEqual(err_v, "")
        self.assertEqual(out_v.strip(), f"teamwork_iteration_guard {plugin_meta['version']}")

        rc_h, out_h, err_h = _run_main(["--help"])
        self.assertEqual(rc_h, 0)
        self.assertEqual(err_h, "")
        self.assertIn("--soft-max-rounds", out_h)
        self.assertIn("--hard-max-rounds", out_h)
        self.assertIn("--max-invocations", out_h)

    def test_TIG_02_cli_syntax_and_range_errors_return_exit_2(self) -> None:
        bad_invocations = [
            ["--unknown-flag"],
            ["--soft", "2"],  # allow_abbrev=False の検証
            ["--soft-max-rounds", "0"],
            ["--hard-max-rounds", "0"],
            ["--max-invocations", "0"],
            ["--invocation-num", "-1"],
            ["--soft-max-rounds", "5", "--hard-max-rounds", "3"],
            ["--soft-max-rounds", "abc"],
        ]
        for bad_argv in bad_invocations:
            with self.subTest(argv=bad_argv):
                rc, _, err = _run_main(bad_argv)
                self.assertEqual(rc, 2)
                self.assertTrue(err.strip())

    def test_TIG_03_lightweight_fast_path_skips_heavy_imports(self) -> None:
        code = (
            "import json, sys\n"
            f"sys.path.insert(0, {str(SCRIPT_DIR)!r})\n"
            "import teamwork_iteration_guard as g\n"
            "rc = g.main([], env={}, stdin_text=json.dumps({'conversationId': 'not-a-uuid', 'invocationNum': 1}))\n"
            "loaded = {m for m in ('urllib', 'urllib.request', 'urllib.parse', 'argparse', 'tempfile', 'run_decisions') if m in sys.modules}\n"
            "print(json.dumps({'rc': rc, 'loaded': sorted(loaded)}))\n"
        )
        proc = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
        )
        lines = [line for line in proc.stdout.splitlines() if line.strip()]
        self.assertEqual(lines[0], "{}")
        summary = json.loads(lines[-1])
        self.assertEqual(summary["rc"], 0)
        self.assertEqual(summary["loaded"], [])

    def test_TIG_04_non_teamwork_and_worker_conversations_return_empty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            state_dir = Path(tmp) / "state"
            tr_norm, art_norm = _setup_conversation(brain, CID_NORMAL)
            tr_worker, art_worker = _setup_conversation(
                brain,
                CID_WORKER,
                parent_cid=CID_ORCH,
                self_type_name="teamwork_worker",
            )

            for tr, art, cid in (
                (tr_norm, art_norm, CID_NORMAL),
                (tr_worker, art_worker, CID_WORKER),
            ):
                payload = json.dumps(
                    {
                        "conversationId": cid,
                        "transcriptPath": str(tr),
                        "artifactDirectoryPath": str(art),
                        "invocationNum": 999,
                    }
                )
                rc, out, err = _run_main(["--state-dir", str(state_dir)], stdin_text=payload)
                self.assertEqual(rc, 0)
                self.assertEqual(err, "")
                self.assertEqual(json.loads(out), {})
            self.assertFalse(state_dir.exists())

    def test_TIG_05_parallel_wave_counting_and_unstepped_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            # 同一 spawnStepIndex=68 に 5 件の検証系を並列生成 -> 1 ラウンドのみ
            tr, art = _setup_conversation(
                brain,
                CID_ORCH,
                parent_cid=CID_PARENT,
                self_type_name="teamwork_orchestrator",
                subagents=[
                    ("a0000001-0000-4000-8000-000000000001", "teamwork_reviewer", 68),
                    ("a0000002-0000-4000-8000-000000000002", "teamwork_reviewer", 68),
                    ("a0000003-0000-4000-8000-000000000003", "teamwork_challenger", 68),
                    ("a0000004-0000-4000-8000-000000000004", "teamwork_challenger", 68),
                    ("a0000005-0000-4000-8000-000000000005", "teamwork_auditor", 68),
                    # 別波 115 で 2 ラウンド目（既定軟上限 2 以内）
                    ("a0000006-0000-4000-8000-000000000006", "teamwork_reviewer", 115),
                    ("a0000007-0000-4000-8000-000000000007", "teamwork_auditor", 115),
                    # worker や explorer は検証ラウンドに計上しない
                    ("a0000008-0000-4000-8000-000000000008", "teamwork_worker", 200),
                    ("a0000009-0000-4000-8000-000000000009", "teamwork_explorer", 210),
                ],
            )
            has_v, rounds, v_files = guard._scan_verifier_subagents(brain, CID_ORCH, env={})
            self.assertTrue(has_v)
            self.assertEqual(rounds, 2)
            self.assertEqual(v_files, 7)

            payload = json.dumps(
                {
                    "conversationId": CID_ORCH,
                    "transcriptPath": str(tr),
                    "artifactDirectoryPath": str(art),
                    "invocationNum": 20,
                }
            )
            rc, out, _ = _run_main([], stdin_text=payload)
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out), {})

            # spawnStepIndex 欠落フィクスチャのフォールバック（種別ごとの最大数でカウント）
            cid_unstepped = "55555555-5555-4555-8555-555555555555"
            _setup_conversation(
                brain,
                cid_unstepped,
                subagents=[
                    ("b0000001-0000-4000-8000-000000000001", "teamwork_reviewer", None),
                    ("b0000002-0000-4000-8000-000000000002", "teamwork_challenger", None),
                    ("b0000003-0000-4000-8000-000000000003", "teamwork_auditor", None),
                    ("b0000004-0000-4000-8000-000000000004", "teamwork_reviewer", None),
                    ("b0000005-0000-4000-8000-000000000005", "teamwork_reviewer", None),
                ],
            )
            has_v2, rounds2, v_files2 = guard._scan_verifier_subagents(brain, cid_unstepped, env={})
            self.assertTrue(has_v2)
            self.assertEqual(rounds2, 3)
            self.assertEqual(v_files2, 5)

    def test_TIG_06_two_stage_soft_warning_dedup_and_hard_termination(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            plugin_data = Path(tmp) / "plugin_data"
            subagents = [
                ("c0000001-0000-4000-8000-000000000001", "teamwork_reviewer", 50),
                ("c0000002-0000-4000-8000-000000000002", "teamwork_challenger", 50),
                ("c0000003-0000-4000-8000-000000000003", "teamwork_reviewer", 100),
                ("c0000004-0000-4000-8000-000000000004", "teamwork_auditor", 150),
                ("c0000005-0000-4000-8000-000000000005", "teamwork_reviewer", 180),
            ]
            tr, art = _setup_conversation(
                brain,
                CID_ORCH,
                parent_cid=CID_PARENT,
                self_type_name="teamwork_orchestrator",
                subagents=subagents,
            )
            env = {"PLUGIN_DATA": str(plugin_data)}
            base_payload = {
                "conversationId": CID_ORCH,
                "transcriptPath": str(tr),
                "artifactDirectoryPath": str(art),
                "invocationNum": 25,
            }

            # Round 4 (> soft=3): 初回は systemMessage 警告を注入
            rc1, out1, err1 = _run_main([], stdin_text=json.dumps(base_payload), env=env)
            self.assertEqual(rc1, 0)
            self.assertEqual(err1, "")
            res1 = json.loads(out1)
            self.assertEqual(res1["terminationBehavior"], "")
            self.assertEqual(len(res1["injectSteps"]), 1)
            sys_msg = res1["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("ADR-SCOPE-01", sys_msg)
            self.assertIn("別管理のドキュメントまたは Issue", sys_msg)
            self.assertIn("4 回", sys_msg)

            # 状態ファイルが PLUGIN_DATA 配下に作成されていること
            expected_state = plugin_data / "teamwork_iteration_guard" / f"{CID_ORCH}.json"
            self.assertTrue(expected_state.is_file())
            st_data = json.loads(expected_state.read_text(encoding="utf-8"))
            self.assertEqual(st_data["last_warned_round"], 4)
            self.assertEqual(st_data["warn_count"], 1)

            # 同ラウンド再呼び出し: 重複警告を抑止して {} を返す
            base_payload["invocationNum"] = 26
            rc2, out2, _ = _run_main([], stdin_text=json.dumps(base_payload), env=env)
            self.assertEqual(rc2, 0)
            self.assertEqual(json.loads(out2), {})

            # Round 5 へ進行: 新たに 1 回だけ警告注入
            _write_json(
                art / ".system_generated" / "subagents" / "c0000006-0000-4000-8000-000000000006.json",
                {
                    "conversationId": "c0000006-0000-4000-8000-000000000006",
                    "spawnStepIndex": 200,
                    "subagentDescriptor": {"typeName": "teamwork_reviewer", "role": "reviewer"},
                },
            )
            base_payload["invocationNum"] = 35
            rc3, out3, _ = _run_main([], stdin_text=json.dumps(base_payload), env=env)
            self.assertEqual(rc3, 0)
            res3 = json.loads(out3)
            self.assertEqual(res3["terminationBehavior"], "")
            self.assertIn("5 回", res3["injectSteps"][0]["systemMessage"]["systemMessage"])

            # Round 5 の重複抑止
            base_payload["invocationNum"] = 36
            rc4, out4, _ = _run_main([], stdin_text=json.dumps(base_payload), env=env)
            self.assertEqual(rc4, 0)
            self.assertEqual(json.loads(out4), {})

            # Round 7 (> hard=6): errorMessage + terminationBehavior="terminate"
            for idx_num, step_v in ((7, 250), (8, 300)):
                _write_json(
                    art / ".system_generated" / "subagents" / f"c000000{idx_num}-0000-4000-8000-00000000000{idx_num}.json",
                    {
                        "conversationId": f"c000000{idx_num}-0000-4000-8000-00000000000{idx_num}",
                        "spawnStepIndex": step_v,
                        "subagentDescriptor": {"typeName": "teamwork_challenger", "role": "challenger"},
                    },
                )
            base_payload["invocationNum"] = 40
            rc5, out5, _ = _run_main([], stdin_text=json.dumps(base_payload), env=env)
            self.assertEqual(rc5, 0)
            res5 = json.loads(out5)
            self.assertEqual(res5["terminationBehavior"], "terminate")
            err_msg = res5["injectSteps"][0]["errorMessage"]["userMessage"]
            self.assertIn("検証ラウンド数 7 > 硬上限 6", err_msg)
            self.assertIn("別管理のドキュメントまたは Issue", err_msg)

            # 硬上限超過後の再呼び出しも抑止せず継続して terminate を返す
            rc6, out6, _ = _run_main([], stdin_text=json.dumps(base_payload), env=env)
            self.assertEqual(rc6, 0)
            self.assertEqual(json.loads(out6)["terminationBehavior"], "terminate")

    def test_TIG_07_invocation_num_hard_limit_and_dry_run_no_side_effects(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            state_dir = Path(tmp) / "state"
            # 検証サブエージェント 0 件でも親マークが teamwork なら invocationNum >= 150 で停止
            tr, art = _setup_conversation(
                brain,
                CID_ORCH,
                parent_cid=CID_PARENT,
                self_type_name="teamwork",
                subagents=[],
            )
            payload = json.dumps(
                {
                    "conversationId": CID_ORCH,
                    "transcriptPath": str(tr),
                    "artifactDirectoryPath": str(art),
                    "invocationNum": "150",  # protojson int64 文字列形式も受理
                }
            )
            rc_dry, out_dry, err_dry = _run_main(
                ["--dry-run", "--state-dir", str(state_dir)],
                stdin_text=payload,
            )
            self.assertEqual(rc_dry, 0)
            self.assertEqual(err_dry, "")
            res = json.loads(out_dry)
            self.assertEqual(res["terminationBehavior"], "terminate")
            self.assertIn("invocationNum 150 >= 上限 150", res["injectSteps"][0]["errorMessage"]["userMessage"])
            # --dry-run は状態ファイルを作成しない
            self.assertFalse(state_dir.exists())

    def test_TIG_08_state_dir_fallback_and_plugin_root_write_ban(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            tr, art = _setup_conversation(
                brain,
                CID_ORCH,
                subagents=[
                    ("d0000001-0000-4000-8000-000000000001", "teamwork_reviewer", 10),
                    ("d0000002-0000-4000-8000-000000000002", "teamwork_reviewer", 20),
                    ("d0000003-0000-4000-8000-000000000003", "teamwork_reviewer", 30),
                    ("d0000004-0000-4000-8000-000000000004", "teamwork_reviewer", 40),
                ],
            )
            payload = json.dumps(
                {
                    "conversationId": CID_ORCH,
                    "transcriptPath": str(tr),
                    "artifactDirectoryPath": str(art),
                    "invocationNum": 10,
                }
            )
            # PLUGIN_DATA が PLUGIN_ROOT 配下を指す場合は拒否し、artifactDirectoryPath へフォールバック
            bad_plugin_data = str(PLUGIN_DIR / "forbidden_state_dir")
            rc, out, err = _run_main(
                [],
                stdin_text=payload,
                env={"PLUGIN_DATA": bad_plugin_data, "PLUGIN_ROOT": str(PLUGIN_DIR)},
            )
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["terminationBehavior"], "")
            self.assertIn("PLUGIN_ROOT", err)
            self.assertFalse(Path(bad_plugin_data).exists())
            art_state = art / ".teamwork_iteration_guard" / f"{CID_ORCH}.json"
            self.assertTrue(art_state.is_file())

            # PLUGIN_DATA も artifactDirectoryPath も未設定のときは OS 一時領域へフォールバック
            state_path = guard._resolve_state_file_path(
                CID_ORCH,
                explicit_state_dir=None,
                artifact_dir="",
                env={},
            )
            self.assertIsNotNone(state_path)
            assert state_path is not None
            self.assertIn("skills4agy-teamwork-guard", str(state_path))

    def test_TIG_09_reparse_point_rejection_for_state_and_subagents(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            bad_state = Path(tmp) / "symlink_state"
            bad_state.mkdir()
            good_art = Path(tmp) / "brain" / CID_ORCH
            tr, art = _setup_conversation(
                brain,
                CID_ORCH,
                subagents=[
                    ("e0000001-0000-4000-8000-000000000001", "teamwork_reviewer", 10),
                    ("e0000002-0000-4000-8000-000000000002", "teamwork_reviewer", 20),
                    ("e0000003-0000-4000-8000-000000000003", "teamwork_reviewer", 30),
                ],
            )
            bad_sub_file = art / ".system_generated" / "subagents" / "e0000003-0000-4000-8000-000000000003.json"
            orig_check = guard._is_reparse_or_symlink

            def fake_reparse(path: object) -> bool:
                p_norm = os.path.normcase(os.path.abspath(os.fspath(path)))  # type: ignore[arg-type]
                if p_norm in (
                    os.path.normcase(os.path.abspath(str(bad_state))),
                    os.path.normcase(os.path.abspath(str(bad_sub_file))),
                ):
                    return True
                return orig_check(path)  # type: ignore[arg-type]

            with mock.patch.object(guard, "_is_reparse_or_symlink", side_effect=fake_reparse):
                # 3 件目の subagent JSON がリパース扱いで除外されるため 2 ラウンドとなる
                has_v, rounds, v_files = guard._scan_verifier_subagents(brain, CID_ORCH, env={})
                self.assertTrue(has_v)
                self.assertEqual(rounds, 2)
                self.assertEqual(v_files, 2)

                # state_dir がリパース扱いの場合は artifactDirectoryPath へフォールバック
                stderr_buf = io.StringIO()
                with mock.patch.object(sys, "stderr", stderr_buf):
                    resolved = guard._resolve_state_file_path(
                        CID_ORCH,
                        explicit_state_dir=str(bad_state),
                        artifact_dir=str(good_art),
                        env={},
                    )
                self.assertIsNotNone(resolved)
                assert resolved is not None
                self.assertTrue(str(resolved).startswith(str(good_art)))
                self.assertIn("symlink/reparse", stderr_buf.getvalue())

    def test_TIG_10_failsafe_invalid_json_secret_redaction_and_broken_pipe(self) -> None:
        fake_env_secret = "MY_SUPER_SECRET_VALUE_987654321"
        fake_google_key = "AIza" + "SyDummySecretKey123456789012345"
        fake_gh_token = "ghp_" + "1234567890abcdefghij1234567890"
        env = {"GEMINI_API_KEY": fake_env_secret}

        # 不正 JSON / NaN / 非オブジェクトはいずれも終了コード 0 で {} に降格
        for bad_stdin in (
            f"{{broken {fake_google_key}}}",
            '{"invocationNum": NaN}',
            "[]",
            "",
        ):
            with self.subTest(bad_stdin=bad_stdin):
                rc, out, err = _run_main([], stdin_text=bad_stdin, env=env)
                self.assertEqual(rc, 0)
                self.assertEqual(json.loads(out), {})
                self.assertTrue(err.startswith("teamwork_iteration_guard: "))
                self.assertEqual(len(err.strip().splitlines()), 1)
                self.assertNotIn(fake_google_key, err)

        # URL エンコード済み実値とトークンパターンの事前マスク検証
        fake_bearer = "Bearer " + "abcdefghijklmnop1234"
        raw_msg = (
            f"failed with {fake_google_key} and "
            f"{fake_gh_token} and "
            f"{fake_bearer} and "
            f"url={fake_env_secret.replace('_', '%5F')}"
        )
        redacted = guard.redact_secrets(raw_msg, env=env, extra_secrets=("tok/with/slash",))
        self.assertNotIn(fake_google_key, redacted)
        self.assertNotIn(fake_gh_token, redacted)
        self.assertNotIn("abcdefghijklmnop1234", redacted)
        self.assertIn("[REDACTED]", redacted)
        redacted_url = guard.redact_secrets("q=tok%2Fwith%2Fslash", env={}, extra_secrets=("tok/with/slash",))
        self.assertEqual(redacted_url, "q=[REDACTED]")

        # BrokenPipeError および Windows EINVAL でトレースバックを出さず 0 終了
        class _BrokenStream:
            def __init__(self, exc: BaseException) -> None:
                self._exc = exc

            def write(self, _text: str) -> int:
                raise self._exc

            def flush(self) -> None:
                pass

        for pipe_exc in (BrokenPipeError("pipe closed"), OSError(errno.EINVAL, "Invalid argument")):
            with mock.patch.object(sys, "stdout", _BrokenStream(pipe_exc)):
                rc = guard.main(["--version"], env={})
                self.assertEqual(rc, 0)

        # 内部例外でもフェイルセーフ {} / exit 0
        with mock.patch.object(
            guard,
            "evaluate_pre_invocation",
            side_effect=RuntimeError(f"boom {fake_env_secret}"),
        ):
            rc, out, err = _run_main([], stdin_text="{}", env=env)
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out), {})
            self.assertNotIn(fake_env_secret, err)
            self.assertIn("[REDACTED]", err)

    def test_TIG_11_env_overrides_and_offline_cli_subprocess_utf8_lf(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            state_dir = Path(tmp) / "state"
            _setup_conversation(
                brain,
                CID_ORCH,
                subagents=[
                    ("f0000001-0000-4000-8000-000000000001", "teamwork_reviewer", 10),
                    ("f0000002-0000-4000-8000-000000000002", "teamwork_reviewer", 20),
                ],
            )
            # 環境変数で軟上限=1、硬上限=2 とすると 2 ラウンドで軟上限警告になる
            proc_env = os.environ.copy()
            proc_env.pop("PLUGIN_DATA", None)
            proc_env["SKILLS4AGY_TEAMWORK_SOFT_MAX_ROUNDS"] = "1"
            proc_env["SKILLS4AGY_TEAMWORK_HARD_MAX_ROUNDS"] = "2"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_PATH),
                    "--conversation-id",
                    CID_ORCH,
                    "--brain-root",
                    str(brain),
                    "--state-dir",
                    str(state_dir),
                    "--invocation-num",
                    "12",
                ],
                capture_output=True,
                env=proc_env,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", errors="replace"))
            # 出力は BOM なし UTF-8 かつ LF のみ（CRLF を含まない）
            self.assertFalse(proc.stdout.startswith(b"\xef\xbb\xbf"))
            self.assertNotIn(b"\r\n", proc.stdout)
            res = json.loads(proc.stdout.decode("utf-8"))
            self.assertEqual(res["terminationBehavior"], "")
            self.assertIn("2 回", res["injectSteps"][0]["systemMessage"]["systemMessage"])

            # --dry-run を引数のみ（空標準入力）で起動してもブロックせず {} を返す
            proc_dry = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "--dry-run"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                check=False,
            )
            self.assertEqual(proc_dry.returncode, 0)
            self.assertEqual(proc_dry.stdout, b"{}\n")

    def test_TIG_12_real_closed_pipe_subprocess_exits_zero(self) -> None:
        cases = [
            (["--version"], b""),
            (["--cli-schema"], b""),
            (["--help"], b""),
            ([], b"{}"),
        ]
        for args, stdin_bytes in cases:
            with self.subTest(args=args):
                r_fd, w_fd = os.pipe()
                os.close(r_fd)
                try:
                    proc = subprocess.run(
                        [sys.executable, str(SCRIPT_PATH), *args],
                        input=stdin_bytes,
                        stdout=w_fd,
                        stderr=subprocess.PIPE,
                        check=False,
                    )
                finally:
                    os.close(w_fd)
                self.assertEqual(
                    proc.returncode,
                    0,
                    f"unexpected rc={proc.returncode} stderr={proc.stderr.decode('utf-8', errors='replace')!r}",
                )
                self.assertEqual(proc.stderr, b"")

    def test_TIG_13_state_dir_non_directory_and_write_failure_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            tr, art = _setup_conversation(
                brain,
                CID_ORCH,
                subagents=[
                    ("a1000001-0000-4000-8000-000000000001", "teamwork_reviewer", 10),
                    ("a1000002-0000-4000-8000-000000000002", "teamwork_reviewer", 20),
                    ("a1000003-0000-4000-8000-000000000003", "teamwork_reviewer", 30),
                    ("a1000004-0000-4000-8000-000000000004", "teamwork_reviewer", 40),
                ],
            )
            payload = json.dumps(
                {
                    "conversationId": CID_ORCH,
                    "transcriptPath": str(tr),
                    "artifactDirectoryPath": str(art),
                    "invocationNum": 15,
                }
            )

            # (1) PLUGIN_DATA が既存の通常ファイルを指す場合、artifactDirectoryPath へフォールバックし重複警告を抑止
            file_as_dir = Path(tmp) / "not_a_dir.txt"
            file_as_dir.write_text("occupied", encoding="utf-8")
            env_file = {"PLUGIN_DATA": str(file_as_dir)}

            rc1, out1, err1 = _run_main([], stdin_text=payload, env=env_file)
            self.assertEqual(rc1, 0)
            self.assertEqual(json.loads(out1)["terminationBehavior"], "")
            self.assertIn("non-directory", err1)
            art_state = art / ".teamwork_iteration_guard" / f"{CID_ORCH}.json"
            self.assertTrue(art_state.is_file())

            rc2, out2, _ = _run_main([], stdin_text=payload, env=env_file)
            self.assertEqual(rc2, 0)
            self.assertEqual(json.loads(out2), {})

            # (2) 優先保存先への _write_state_atomic 失敗時に次候補へフォールバックして重複警告を抑止
            cid_second = "66666666-6666-4666-8666-666666666666"
            tr2, art2 = _setup_conversation(
                brain,
                cid_second,
                subagents=[
                    ("a2000001-0000-4000-8000-000000000001", "teamwork_reviewer", 10),
                    ("a2000002-0000-4000-8000-000000000002", "teamwork_reviewer", 20),
                    ("a2000003-0000-4000-8000-000000000003", "teamwork_reviewer", 30),
                    ("a2000004-0000-4000-8000-000000000004", "teamwork_reviewer", 40),
                ],
            )
            payload2 = json.dumps(
                {
                    "conversationId": cid_second,
                    "transcriptPath": str(tr2),
                    "artifactDirectoryPath": str(art2),
                    "invocationNum": 15,
                }
            )
            unwritable_pd = Path(tmp) / "unwritable_plugin_data"
            unwritable_pd.mkdir()
            orig_write = guard._write_state_atomic

            def fail_first_candidate(state_file: str, state_obj: dict, *, env: dict) -> bool:
                if str(unwritable_pd) in state_file:
                    return False
                return orig_write(state_file, state_obj, env=env)

            with mock.patch.object(guard, "_write_state_atomic", side_effect=fail_first_candidate):
                rc3, out3, _ = _run_main(
                    [], stdin_text=payload2, env={"PLUGIN_DATA": str(unwritable_pd)}
                )
                self.assertEqual(rc3, 0)
                self.assertEqual(json.loads(out3)["terminationBehavior"], "")
                art2_state = art2 / ".teamwork_iteration_guard" / f"{cid_second}.json"
                self.assertTrue(art2_state.is_file())

                rc4, out4, _ = _run_main(
                    [], stdin_text=payload2, env={"PLUGIN_DATA": str(unwritable_pd)}
                )
                self.assertEqual(rc4, 0)
                self.assertEqual(json.loads(out4), {})

    def _setup_parent_session(self, brain: Path, cid: str) -> tuple[Path, Path]:
        art = brain / cid
        art.mkdir(parents=True, exist_ok=True)
        tr = art / ".system_generated" / "logs" / "transcript.jsonl"
        tr.parent.mkdir(parents=True, exist_ok=True)
        first_line = {
            "type": "USER_INPUT",
            "source": "USER_EXPLICIT",
            "content": "please implement feature X",
        }
        tr.write_text(json.dumps(first_line, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
        return tr, art

    def test_TIG_14_parent_below_first_milestone_returns_empty_without_state_or_transcript_io(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            state_dir = Path(tmp) / "state"
            tr, art = self._setup_parent_session(brain, CID_NORMAL)
            payload = json.dumps(
                {
                    "conversationId": CID_NORMAL,
                    "transcriptPath": str(tr),
                    "artifactDirectoryPath": str(art),
                    "invocationNum": 79,
                }
            )
            with mock.patch.object(
                guard, "_is_parent_session_transcript", side_effect=AssertionError("must not read transcript")
            ):
                rc, out, _ = _run_main([], stdin_text=payload, env={"PLUGIN_DATA": str(state_dir)})
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out), {})
            self.assertFalse((state_dir / "teamwork_iteration_guard" / f"{CID_NORMAL}.json").exists())

    def test_TIG_15_parent_milestone_80_injects_system_message_and_records_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            state_dir = Path(tmp) / "state"
            tr, art = self._setup_parent_session(brain, CID_NORMAL)
            payload = json.dumps(
                {
                    "conversationId": CID_NORMAL,
                    "transcriptPath": str(tr),
                    "artifactDirectoryPath": str(art),
                    "invocationNum": 80,
                }
            )
            rc, out, _ = _run_main([], stdin_text=payload, env={"PLUGIN_DATA": str(state_dir)})
            self.assertEqual(rc, 0)
            res = json.loads(out)
            self.assertEqual(res.get("terminationBehavior"), "")
            msg = res["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("[session-handoff 節目通知]", msg)
            self.assertIn("80 ターン目", msg)
            state_file = state_dir / "teamwork_iteration_guard" / f"{CID_NORMAL}.json"
            self.assertTrue(state_file.is_file())
            state_obj = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertEqual(state_obj.get("parent_warned_milestones"), [80])

    def test_TIG_16_parent_between_81_and_149_is_deduplicated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            state_dir = Path(tmp) / "state"
            tr, art = self._setup_parent_session(brain, CID_NORMAL)
            env = {"PLUGIN_DATA": str(state_dir)}
            p80 = json.dumps(
                {
                    "conversationId": CID_NORMAL,
                    "transcriptPath": str(tr),
                    "artifactDirectoryPath": str(art),
                    "invocationNum": 80,
                }
            )
            rc80, out80, _ = _run_main([], stdin_text=p80, env=env)
            self.assertEqual(rc80, 0)
            self.assertIn("injectSteps", json.loads(out80))

            for turn in (81, 100, 149):
                p = json.dumps(
                    {
                        "conversationId": CID_NORMAL,
                        "transcriptPath": str(tr),
                        "artifactDirectoryPath": str(art),
                        "invocationNum": turn,
                    }
                )
                rc, out, _ = _run_main([], stdin_text=p, env=env)
                self.assertEqual(rc, 0)
                self.assertEqual(json.loads(out), {}, msg=f"turn={turn}")

    def test_TIG_17_parent_milestone_150_injects_second_notice_and_updates_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            state_dir = Path(tmp) / "state"
            tr, art = self._setup_parent_session(brain, CID_NORMAL)
            env = {"PLUGIN_DATA": str(state_dir)}
            for turn in (80, 150):
                p = json.dumps(
                    {
                        "conversationId": CID_NORMAL,
                        "transcriptPath": str(tr),
                        "artifactDirectoryPath": str(art),
                        "invocationNum": turn,
                    }
                )
                rc, out, _ = _run_main([], stdin_text=p, env=env)
                self.assertEqual(rc, 0)
                res = json.loads(out)
                self.assertEqual(res.get("terminationBehavior"), "")
                self.assertIn(f"{turn} ターン目", res["injectSteps"][0]["systemMessage"]["systemMessage"])
            state_file = state_dir / "teamwork_iteration_guard" / f"{CID_NORMAL}.json"
            state_obj = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertEqual(state_obj.get("parent_warned_milestones"), [80, 150])

    def test_TIG_18_parent_turn_200_never_terminates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            state_dir = Path(tmp) / "state"
            tr, art = self._setup_parent_session(brain, CID_NORMAL)
            env = {"PLUGIN_DATA": str(state_dir)}
            p150 = json.dumps(
                {
                    "conversationId": CID_NORMAL,
                    "transcriptPath": str(tr),
                    "artifactDirectoryPath": str(art),
                    "invocationNum": 150,
                }
            )
            _run_main([], stdin_text=p150, env=env)

            p200 = json.dumps(
                {
                    "conversationId": CID_NORMAL,
                    "transcriptPath": str(tr),
                    "artifactDirectoryPath": str(art),
                    "invocationNum": 200,
                }
            )
            rc, out, _ = _run_main([], stdin_text=p200, env=env)
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out), {})

    def test_TIG_19_subagent_and_swarm_worker_system_message_never_get_parent_notice(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            state_dir = Path(tmp) / "state"
            tr, art = _setup_conversation(
                brain, CID_WORKER, parent_cid=CID_PARENT, self_type_name="swarm_worker"
            )
            payload = json.dumps(
                {
                    "conversationId": CID_WORKER,
                    "transcriptPath": str(tr),
                    "artifactDirectoryPath": str(art),
                    "invocationNum": 100,
                }
            )
            rc, out, _ = _run_main([], stdin_text=payload, env={"PLUGIN_DATA": str(state_dir)})
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out), {})

    def test_TIG_20_teamwork_monitored_conversation_prioritizes_teamwork_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            state_dir = Path(tmp) / "state"
            tr, art = _setup_conversation(
                brain,
                CID_ORCH,
                subagents=[
                    ("b1000001-0000-4000-8000-000000000001", "teamwork_reviewer", 10),
                    ("b1000002-0000-4000-8000-000000000002", "teamwork_reviewer", 20),
                    ("b1000003-0000-4000-8000-000000000003", "teamwork_reviewer", 30),
                ],
            )
            payload = json.dumps(
                {
                    "conversationId": CID_ORCH,
                    "transcriptPath": str(tr),
                    "artifactDirectoryPath": str(art),
                    "invocationNum": 150,
                }
            )
            rc, out, _ = _run_main([], stdin_text=payload, env={"PLUGIN_DATA": str(state_dir)})
            self.assertEqual(rc, 0)
            res = json.loads(out)
            self.assertEqual(res.get("terminationBehavior"), "terminate")
            self.assertIn("errorMessage", res["injectSteps"][0])

    def test_TIG_21_env_parent_handoff_milestones_off_disables_notice(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            state_dir = Path(tmp) / "state"
            tr, art = self._setup_parent_session(brain, CID_NORMAL)
            payload = json.dumps(
                {
                    "conversationId": CID_NORMAL,
                    "transcriptPath": str(tr),
                    "artifactDirectoryPath": str(art),
                    "invocationNum": 150,
                }
            )
            for disable_val in ("off", "0", ""):
                rc, out, _ = _run_main(
                    [],
                    stdin_text=payload,
                    env={
                        "PLUGIN_DATA": str(state_dir),
                        guard.ENV_PARENT_HANDOFF_MILESTONES: disable_val,
                    },
                )
                self.assertEqual(rc, 0, msg=f"val={disable_val!r}")
                self.assertEqual(json.loads(out), {}, msg=f"val={disable_val!r}")

    def test_TIG_22_parent_milestone_dry_run_does_not_write_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            state_dir = Path(tmp) / "state"
            tr, art = self._setup_parent_session(brain, CID_NORMAL)
            payload = json.dumps(
                {
                    "conversationId": CID_NORMAL,
                    "transcriptPath": str(tr),
                    "artifactDirectoryPath": str(art),
                    "invocationNum": 80,
                }
            )
            rc, out, _ = _run_main(
                ["--dry-run"], stdin_text=payload, env={"PLUGIN_DATA": str(state_dir)}
            )
            self.assertEqual(rc, 0)
            res = json.loads(out)
            self.assertEqual(res.get("terminationBehavior"), "")
            self.assertIn("[session-handoff 節目通知]", res["injectSteps"][0]["systemMessage"]["systemMessage"])
            self.assertFalse((state_dir / "teamwork_iteration_guard" / f"{CID_NORMAL}.json").exists())

    def test_TIG_23_cli_schema_includes_parent_handoff_milestones_and_validates_flag(self) -> None:
        static_schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        rc, out, _ = _run_main(["--cli-schema"])
        self.assertEqual(rc, 0)
        live_schema = json.loads(out)
        self.assertEqual(live_schema, static_schema)
        self.assertIn("--parent-handoff-milestones", live_schema["root_flags"])

        rc_bad, _, _ = _run_main(["--parent-handoff-milestones", "80,abc"])
        self.assertEqual(rc_bad, 2)

    def test_TIG_24_parent_milestone_fallback_state_merges_and_deduplicates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            state_dir = Path(tmp) / "state"
            tr, art = self._setup_parent_session(brain, CID_NORMAL)
            env = {"PLUGIN_DATA": str(state_dir)}

            # ターン 80 は第 1 候補 (PLUGIN_DATA) へ [80] を保存
            p80 = json.dumps(
                {
                    "conversationId": CID_NORMAL,
                    "transcriptPath": str(tr),
                    "artifactDirectoryPath": str(art),
                    "invocationNum": 80,
                }
            )
            rc80, out80, _ = _run_main([], stdin_text=p80, env=env)
            self.assertEqual(rc80, 0)
            self.assertIn("injectSteps", json.loads(out80))

            # ターン 150 で第 1 候補への書込が失敗し、第 2 候補 (artifactDir) へ [80, 150] をフォールバック保存
            orig_write = guard._write_state_atomic

            def fail_primary(state_file: str, state_obj: dict, *, env: dict) -> bool:
                if str(state_dir) in state_file:
                    return False
                return orig_write(state_file, state_obj, env=env)

            p150 = json.dumps(
                {
                    "conversationId": CID_NORMAL,
                    "transcriptPath": str(tr),
                    "artifactDirectoryPath": str(art),
                    "invocationNum": 150,
                }
            )
            with mock.patch.object(guard, "_write_state_atomic", side_effect=fail_primary):
                rc150, out150, _ = _run_main([], stdin_text=p150, env=env)
                self.assertEqual(rc150, 0)
                self.assertIn("150 ターン目", json.loads(out150)["injectSteps"][0]["systemMessage"]["systemMessage"])

            # ターン 151 では第 1 候補 [80] と第 2 候補 [80, 150] が和集合マージされ重複抑止される
            p151 = json.dumps(
                {
                    "conversationId": CID_NORMAL,
                    "transcriptPath": str(tr),
                    "artifactDirectoryPath": str(art),
                    "invocationNum": 151,
                }
            )
            rc151, out151, _ = _run_main([], stdin_text=p151, env=env)
            self.assertEqual(rc151, 0)
            self.assertEqual(json.loads(out151), {})


if __name__ == "__main__":
    unittest.main()
