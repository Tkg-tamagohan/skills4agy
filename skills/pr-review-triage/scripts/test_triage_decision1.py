#!/usr/bin/env python3
"""triage_decision1.py の単体テスト（P3-01〜P3-25）。

外部ネットワーク通信を行わず、モック opener 注入と一時ディレクトリを用いて
ドライラン、3 区分プリラベル、dispatch_mode 抽出と後方互換、信頼度・要確認エスカレーション、
秘密情報遮断、文字数ガード、Markdown 表出力、並列実行順序保持、およびエラー時マスクを検証する。
"""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock
import urllib.error
import urllib.parse

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

_DECISIONS_SCRIPTS_DIR = Path(__file__).resolve().parents[2] / "gemini-decisions-api" / "scripts"
if str(_DECISIONS_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_DECISIONS_SCRIPTS_DIR))

import run_decisions  # noqa: E402
import triage_decision1 as td  # noqa: E402


class _FakeHTTPResponse:
    def __init__(self, payload: dict[str, object]) -> None:
        self._body = json.dumps(payload, ensure_ascii=False).encode("utf-8")

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> "_FakeHTTPResponse":
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> bool:
        return False


def _run_cli(
    argv: list[str],
    *,
    opener: object | None = None,
    env: dict[str, str] | None = None,
    stdin_text: str | None = None,
) -> tuple[int, str, str]:
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
        code = td.main(
            argv,
            opener=opener,  # type: ignore[arg-type]
            env=env if env is not None else {},
            stdin_text=stdin_text,
        )
    return code, stdout_buf.getvalue(), stderr_buf.getvalue()


def _make_sample_items() -> list[dict[str, object]]:
    return [
        {
            "id": "PRRT_101",
            "source": "review_thread",
            "path": "src/auth.py",
            "line": 42,
            "comment_body": "Null check is missing when user session is expired.",
            "code_snippet": "def get_user(session):\n    return session.user_id",
            "recent_commits": ["abc1234 refactor session loader"],
        },
        {
            "id": "REV_202",
            "source": "review_body",
            "path": None,
            "line": None,
            "comment_body": "Please confirm whether the new rate limit applies to admin endpoints.",
            "recent_commits": ["def5678 add rate limiter middleware"],
        },
    ]


def _make_decision_response(
    bucket: str,
    bucket_conf: float,
    human_prob: float,
    severity_score: float,
    severity_probs: dict[str, float] | None = None,
    *,
    dispatch_mode: str | None = None,
    dispatch_conf: float | None = None,
) -> dict[str, object]:
    probs = severity_probs or {"0": 0.05, "1": 0.15, "2": 0.70, "3": 0.10}
    answers: dict[str, object] = {
        "triage_bucket": {
            "type": "choice",
            "choice": bucket,
            "probabilities": {bucket: bucket_conf, "other": round(1.0 - bucket_conf, 4)},
            "confidence": bucket_conf,
        },
        "needs_human_confirmation": {
            "type": "noul",
            "noul": human_prob,
            "confidence": max(human_prob, 1.0 - human_prob),
        },
        "severity": {
            "type": "score",
            "score": severity_score,
            "legend": {str(i): label for i, label in enumerate(td.SEVERITY_CRITERIA)},
            "probabilities": probs,
            "confidence": max(probs.values()),
        },
    }
    if dispatch_mode is not None:
        dispatch_entry: dict[str, object] = {
            "type": "choice",
            "choice": dispatch_mode,
        }
        if dispatch_conf is not None:
            dispatch_entry["confidence"] = dispatch_conf
        answers["dispatch_mode"] = dispatch_entry
    return {
        "answers": answers,
        "usage": {"total_input_tokens": 180, "total_output_tokens": 0},
    }


class TestTriageDecision1(unittest.TestCase):
    def test_P3_01_dry_run_validates_payload_and_questions(self) -> None:
        """P3-01: --dry-run が API キー不要で 4 問を含む検証済みペイロード群を返す。"""
        items = _make_sample_items()
        with tempfile.TemporaryDirectory() as tmp:
            input_path = Path(tmp) / "reviews.json"
            input_path.write_text(json.dumps(items, ensure_ascii=False), encoding="utf-8")

            code, out, err = _run_cli(["--input", str(input_path), "--dry-run"], env={})
            self.assertEqual(code, 0, msg=err)
            self.assertEqual(err, "")

            report = json.loads(out)
            self.assertEqual(report["status"], "dry_run")
            self.assertEqual(report["item_count"], 2)
            self.assertEqual([entry["id"] for entry in report["items"]], ["PRRT_101", "REV_202"])

            for entry in report["items"]:
                payload = entry["payload"]
                self.assertEqual(run_decisions.validate_payload(payload), [])
                questions = payload["questions"]
                self.assertEqual(
                    set(questions.keys()),
                    {"triage_bucket", "needs_human_confirmation", "severity", "dispatch_mode"},
                )

                self.assertEqual(questions["triage_bucket"]["type"], "choice")
                self.assertEqual(
                    set(questions["triage_bucket"]["criteria"].keys()),
                    {
                        "unfixed_reproduces",
                        "partial_followup",
                        "already_resolved",
                        "needs_spec_decision",
                        "other",
                    },
                )
                self.assertEqual(questions["needs_human_confirmation"]["type"], "noul")
                self.assertEqual(
                    questions["needs_human_confirmation"]["instructions"],
                    "Does addressing or resolving this review comment require user confirmation "
                    "on specification policy or auto-resolve permission?",
                )
                self.assertEqual(questions["severity"]["type"], "score")
                self.assertEqual(
                    questions["severity"]["criteria"],
                    [
                        "0: nit or style",
                        "1: minor clarity or maintainability",
                        "2: functional bug or edge case",
                        "3: security, data loss, or concurrency defect",
                    ],
                )
                self.assertEqual(questions["dispatch_mode"]["type"], "choice")
                self.assertTrue(questions["dispatch_mode"]["instructions"].strip())
                self.assertEqual(
                    set(questions["dispatch_mode"]["criteria"].keys()),
                    {
                        "single_session",
                        "boost_deep",
                        "swarm_parallel",
                        "plan_first",
                        "other",
                    },
                )

    def test_P3_02_stdin_and_input_validation_errors(self) -> None:
        """P3-02: --stdin 入力が動作し、空配列は 0、不正入力は終了コード 2 を返す。"""
        items = [_make_sample_items()[0]]
        code_ok, out_ok, err_ok = _run_cli(
            ["--stdin", "--dry-run"],
            stdin_text=json.dumps(items, ensure_ascii=False),
        )
        self.assertEqual(code_ok, 0, msg=err_ok)
        self.assertEqual(json.loads(out_ok)["item_count"], 1)

        # 空配列は API 呼び出しせず終了コード 0
        called = False

        def fail_if_called(req: object, timeout: float = 30.0) -> object:
            nonlocal called
            called = True
            raise AssertionError("opener should not be called for empty input")

        code_empty, out_empty, _ = _run_cli(
            ["--stdin"],
            opener=fail_if_called,
            env={},
            stdin_text="[]",
        )
        self.assertEqual(code_empty, 0)
        self.assertFalse(called)
        self.assertEqual(json.loads(out_empty)["item_count"], 0)

        invalid_cases: list[tuple[list[str], str | None]] = [
            (["--dry-run"], None),
            (["--stdin", "--min-confidence", "1.5"], "[]"),
            (["--stdin"], "{}"),
            (["--stdin"], json.dumps([{"id": "1", "source": "invalid_src", "comment_body": "hi"}])),
            (["--stdin"], json.dumps([{"id": "1", "source": "review_thread", "comment_body": "  "}])),
        ]
        for argv, stdin_data in invalid_cases:
            with self.subTest(argv=argv, stdin_data=stdin_data):
                code_err, _, err_msg = _run_cli(argv, stdin_text=stdin_data)
                self.assertEqual(code_err, 2)
                self.assertTrue(err_msg.strip())

    def test_P3_03_three_bucket_prelabel_and_severity_enrichment(self) -> None:
        """P3-03: 3 区分（unfixed/partial/resolved）と仕様判断のプリラベル時に needs_deep_review=false になる。"""
        items = [
            {"id": "T1", "source": "review_thread", "path": "a.py", "line": 10, "comment_body": "Still crashes on None"},
            {"id": "T2", "source": "review_thread", "path": "b.py", "line": 20, "comment_body": "Main fix OK, check timeout"},
            {"id": "T3", "source": "review_thread", "path": "c.py", "line": 30, "comment_body": "Already fixed in commit xyz"},
            {"id": "T4", "source": "review_body", "path": None, "line": None, "comment_body": "Pick retry backoff strategy"},
        ]
        responses_by_id = {
            "T1": _make_decision_response(
                "unfixed_reproduces", 0.91, 0.12, 2.0, {"0": 0.0, "1": 0.1, "2": 0.85, "3": 0.05}
            ),
            "T2": _make_decision_response(
                "partial_followup", 0.84, 0.25, 1.2, {"0": 0.1, "1": 0.7, "2": 0.2, "3": 0.0}
            ),
            "T3": _make_decision_response(
                "already_resolved", 0.95, 0.05, 0.2, {"0": 0.85, "1": 0.15, "2": 0.0, "3": 0.0}
            ),
            "T4": _make_decision_response(
                "needs_spec_decision", 0.88, 0.40, 1.5, {"0": 0.05, "1": 0.45, "2": 0.50, "3": 0.0}
            ),
        }

        def fake_opener(req: object, timeout: float = 30.0) -> _FakeHTTPResponse:
            body = json.loads(req.data.decode("utf-8"))  # type: ignore[attr-defined]
            text = body["input"][0]["text"]
            for item_id, resp in responses_by_id.items():
                if f"Review Item ID: {item_id}\n" in text:
                    return _FakeHTTPResponse(resp)
            raise AssertionError(f"Unexpected request text: {text}")

        code, out, err = _run_cli(
            ["--stdin"],
            opener=fake_opener,
            env={"GEMINI_API_KEY": "dummy-api-key"},
            stdin_text=json.dumps(items),
        )
        self.assertEqual(code, 0, msg=err)
        report = json.loads(out)
        self.assertEqual(report["prelabeled_count"], 4)
        self.assertEqual(report["deep_review_count"], 0)

        by_id = {entry["id"]: entry for entry in report["items"]}
        self.assertEqual(by_id["T1"]["triage_bucket"], "unfixed_reproduces")
        self.assertFalse(by_id["T1"]["needs_deep_review"])
        self.assertEqual(by_id["T1"]["severity_top_level"], "2")
        self.assertEqual(by_id["T1"]["severity_label"], "2: functional bug or edge case")
        self.assertAlmostEqual(by_id["T1"]["severity_normalized"], round(2.0 / 3.0, 4))

        self.assertEqual(by_id["T2"]["triage_bucket"], "partial_followup")
        self.assertFalse(by_id["T2"]["needs_deep_review"])
        self.assertEqual(by_id["T3"]["triage_bucket"], "already_resolved")
        self.assertFalse(by_id["T3"]["needs_deep_review"])
        self.assertEqual(by_id["T4"]["triage_bucket"], "needs_spec_decision")
        self.assertFalse(by_id["T4"]["needs_deep_review"])

    def test_P3_04_escalation_on_low_confidence_other_and_human_confirmation(self) -> None:
        """P3-04: 低信頼度・other・needs_human_confirmation>=0.50 で needs_deep_review=true になる。"""
        items = [
            {"id": "BOUNDARY_OK", "source": "review_thread", "path": "a.py", "line": 1, "comment_body": "Exact boundary OK"},
            {"id": "LOW_CONF", "source": "review_thread", "path": "b.py", "line": 2, "comment_body": "Low confidence"},
            {"id": "OTHER_BUCKET", "source": "review_thread", "path": "c.py", "line": 3, "comment_body": "Other bucket"},
            {"id": "HUMAN_BOUNDARY", "source": "review_body", "path": None, "line": None, "comment_body": "Confirm policy"},
        ]
        responses = {
            "BOUNDARY_OK": _make_decision_response("already_resolved", 0.80, 0.49, 0.0),
            "LOW_CONF": _make_decision_response("already_resolved", 0.79, 0.10, 1.0),
            "OTHER_BUCKET": _make_decision_response("other", 0.99, 0.10, 1.0),
            "HUMAN_BOUNDARY": _make_decision_response("already_resolved", 0.95, 0.50, 2.0),
        }

        def fake_opener(req: object, timeout: float = 30.0) -> _FakeHTTPResponse:
            text = json.loads(req.data.decode("utf-8"))["input"][0]["text"]  # type: ignore[attr-defined]
            for item_id, resp in responses.items():
                if f"Review Item ID: {item_id}\n" in text:
                    return _FakeHTTPResponse(resp)
            raise AssertionError("Unknown item")

        code, out, err = _run_cli(
            ["--stdin"],
            opener=fake_opener,
            env={"GEMINI_API_KEY": "dummy-api-key"},
            stdin_text=json.dumps(items),
        )
        self.assertEqual(code, 0, msg=err)
        report = json.loads(out)
        self.assertEqual(report["prelabeled_count"], 1)
        self.assertEqual(report["deep_review_count"], 3)

        by_id = {entry["id"]: entry for entry in report["items"]}
        self.assertFalse(by_id["BOUNDARY_OK"]["needs_deep_review"])
        self.assertEqual(by_id["BOUNDARY_OK"]["escalation_reasons"], [])

        self.assertTrue(by_id["LOW_CONF"]["needs_deep_review"])
        self.assertIn("low_confidence", by_id["LOW_CONF"]["escalation_reasons"])

        self.assertTrue(by_id["OTHER_BUCKET"]["needs_deep_review"])
        self.assertIn("bucket_other", by_id["OTHER_BUCKET"]["escalation_reasons"])

        self.assertTrue(by_id["HUMAN_BOUNDARY"]["needs_deep_review"])
        self.assertIn("human_confirmation_required", by_id["HUMAN_BOUNDARY"]["escalation_reasons"])

    def test_P3_05_secret_detection_blocks_before_send_without_exposing_values(self) -> None:
        """P3-05: 全トークン形式と秘密鍵ヘッダを終了コード 2 で遮断し、実値を出力しない。"""
        dummy_secrets = [
            ("AIza", "AIza" + "Xy9" * 10, "comment_body"),
            ("ghp", "ghp_" + "A1b2" * 6, "code_snippet"),
            ("ghs", "ghs_" + "Z9y8" * 6, "comment_body"),
            ("github_pat", "github_pat_" + "AbCd1234_" * 3, "code_snippet"),
            ("sk", "sk-" + "projTestSecretKey1234567890", "comment_body"),
            ("AKIA", "AKIA" + "1234567890ABCDEF", "recent_commits"),
            ("pem", "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIEowIBAAKCAQEA", "code_snippet"),
        ]

        called = False

        def fail_opener(req: object, timeout: float = 30.0) -> object:
            nonlocal called
            called = True
            raise AssertionError("opener must not be called when secret is detected")

        for label, secret_val, target_field in dummy_secrets:
            with self.subTest(label=label, field=target_field):
                item: dict[str, object] = {
                    "id": f"SEC_{label}",
                    "source": "review_thread",
                    "path": "src/config.py",
                    "line": 12,
                    "comment_body": "Check credential handling.",
                    "code_snippet": "x = 1",
                }
                if target_field == "recent_commits":
                    item[target_field] = [f"commit containing {secret_val}"]
                else:
                    item[target_field] = f"value={secret_val}"

                code, out, err = _run_cli(
                    ["--stdin", "--dry-run"],
                    opener=fail_opener,
                    stdin_text=json.dumps([item]),
                )
                self.assertEqual(code, 2)
                self.assertFalse(called)
                self.assertIn("secret_detected", err)
                self.assertNotIn(secret_val, out + err)

    def test_P3_06_max_chars_guard_blocks_oversized_input(self) -> None:
        """P3-06: 文字数上限超過を終了コード 2 で遮断し、秘密検査がサイズ検査に先行する。"""
        oversized_item = {
            "id": "BIG_1",
            "source": "review_thread",
            "path": "src/big.py",
            "line": 5,
            "comment_body": "Long snippet test",
            "code_snippet": "x" * 1000,
        }
        code, _, err = _run_cli(
            ["--stdin", "--dry-run", "--max-chars", "300"],
            stdin_text=json.dumps([oversized_item]),
        )
        self.assertEqual(code, 2)
        self.assertIn("input_size_limit_exceeded", err)

        # 上限超過位置の後ろに秘密値があっても secret_detected で遮断し露出しない
        secret_tail = "ghp_" + "TailSecret99" * 3
        oversized_secret = dict(oversized_item)
        oversized_secret["code_snippet"] = ("y" * 500) + secret_tail
        code2, out2, err2 = _run_cli(
            ["--stdin", "--dry-run", "--max-chars", "300"],
            stdin_text=json.dumps([oversized_secret]),
        )
        self.assertEqual(code2, 2)
        self.assertIn("secret_detected", err2)
        self.assertNotIn(secret_tail, out2 + err2)

    def test_P3_07_markdown_table_output_escapes_pipes_and_formats_summary(self) -> None:
        """P3-07: --format table が Markdown 表を出力し、パイプ文字や改行を安全に整形する。"""
        items = [
            {
                "id": "TBL|1\nline",
                "source": "review_thread",
                "path": "src/ui|view.py",
                "line": 77,
                "comment_body": "日本語コメントの確認",
            }
        ]

        def fake_opener(req: object, timeout: float = 30.0) -> _FakeHTTPResponse:
            return _FakeHTTPResponse(_make_decision_response("already_resolved", 0.93, 0.12, 0.0))

        code, out, err = _run_cli(
            ["--stdin", "--format", "table"],
            opener=fake_opener,
            env={"GEMINI_API_KEY": "dummy-api-key"},
            stdin_text=json.dumps(items, ensure_ascii=False),
        )
        self.assertEqual(code, 0, msg=err)
        self.assertIn("| id | source | location | triage_bucket | confidence |", out)
        self.assertIn("TBL\\|1 line", out)
        self.assertIn("src/ui\\|view.py:77", out)
        self.assertIn("already_resolved", out)
        self.assertIn("false", out)
        self.assertIn("summary: total=1, prelabeled=1, deep_review=0", out)

        code_dry, out_dry, err_dry = _run_cli(
            ["--stdin", "--dry-run", "--format", "table"],
            stdin_text=json.dumps(items, ensure_ascii=False),
        )
        self.assertEqual(code_dry, 0, msg=err_dry)
        self.assertIn("| id | source | location | input_chars | model | questions |", out_dry)
        self.assertIn("dry_run: item_count=1", out_dry)

    def test_P3_08_parallel_execution_preserves_input_order(self) -> None:
        """P3-08: 並列実行で完了順が逆転しても出力配列が入力順序を厳密に保持する。"""
        items = [
            {"id": "ITEM_0", "source": "review_thread", "path": "f0.py", "line": 1, "comment_body": "zero"},
            {"id": "ITEM_1", "source": "review_thread", "path": "f1.py", "line": 2, "comment_body": "one"},
            {"id": "ITEM_2", "source": "review_thread", "path": "f2.py", "line": 3, "comment_body": "two"},
            {"id": "ITEM_3", "source": "review_body", "path": None, "line": None, "comment_body": "three"},
        ]
        done_events = {f"ITEM_{i}": threading.Event() for i in range(4)}
        wait_for = {"ITEM_0": "ITEM_1", "ITEM_1": "ITEM_2", "ITEM_2": "ITEM_3"}
        seen_keys: list[str] = []
        completion_order: list[str] = []
        lock = threading.Lock()

        def staggered_opener(req: object, timeout: float = 30.0) -> _FakeHTTPResponse:
            with lock:
                seen_keys.append(req.get_header("X-goog-api-key"))  # type: ignore[attr-defined]
            text = json.loads(req.data.decode("utf-8"))["input"][0]["text"]  # type: ignore[attr-defined]
            matched_id = next(item_id for item_id in done_events if f"Review Item ID: {item_id}\n" in text)
            dep_id = wait_for.get(matched_id)
            if dep_id is not None and not done_events[dep_id].wait(timeout=2.0):
                raise TimeoutError(f"{dep_id} did not complete concurrently within timeout")
            with lock:
                completion_order.append(matched_id)
            done_events[matched_id].set()
            return _FakeHTTPResponse(_make_decision_response("partial_followup", 0.86, 0.20, 1.0))

        code, out, err = _run_cli(
            ["--stdin", "--max-workers", "4"],
            opener=staggered_opener,
            env={"GEMINI_API_KEY": "parallel-test-key"},
            stdin_text=json.dumps(items),
        )
        self.assertEqual(code, 0, msg=err)
        report = json.loads(out)
        self.assertEqual(completion_order, ["ITEM_3", "ITEM_2", "ITEM_1", "ITEM_0"])
        self.assertEqual([entry["id"] for entry in report["items"]], ["ITEM_0", "ITEM_1", "ITEM_2", "ITEM_3"])
        self.assertEqual(seen_keys, ["parallel-test-key"] * 4)

    def test_P3_09_missing_key_and_api_errors_mask_api_key(self) -> None:
        """P3-09: API キー未設定、安全遮断、API 失敗で終了コード非ゼロとなり、キー実値をマスクする。"""
        items = [_make_sample_items()[0]]
        code_no_key, _, err_no_key = _run_cli(["--stdin"], env={}, stdin_text=json.dumps(items))
        self.assertEqual(code_no_key, 2)
        self.assertIn("GEMINI_API_KEY", err_no_key)

        secret_api_key = "AIza" + "MaskTestApiKey9876543210"

        def opener_safety(req: object, timeout: float = 30.0) -> _FakeHTTPResponse:
            return _FakeHTTPResponse(
                {
                    "answers": {},
                    "prompt_feedback": {
                        "block_reason": "SAFETY",
                        "block_reason_message": f"Blocked for key={secret_api_key}",
                    },
                }
            )

        code_safety, out_safety, err_safety = _run_cli(
            ["--stdin"],
            opener=opener_safety,
            env={"GEMINI_API_KEY": secret_api_key},
            stdin_text=json.dumps(items),
        )
        self.assertEqual(code_safety, 3)
        self.assertNotIn(secret_api_key, out_safety + err_safety)
        self.assertTrue(json.loads(err_safety)["blocked"])

        def opener_http_500(req: object, timeout: float = 30.0) -> object:
            raise urllib.error.HTTPError(
                url=td.DEFAULT_ENDPOINT,
                code=500,
                msg="Internal Server Error",
                hdrs={},  # type: ignore[arg-type]
                fp=io.BytesIO(f"error with {secret_api_key}".encode("utf-8")),
            )

        code_api, out_api, err_api = _run_cli(
            ["--stdin"],
            opener=opener_http_500,
            env={"GEMINI_API_KEY": secret_api_key},
            stdin_text=json.dumps(items),
        )
        self.assertEqual(code_api, 1)
        self.assertNotIn(secret_api_key, out_api + err_api)
        self.assertIn("[REDACTED]", err_api)

    def test_P3_10_dispatch_mode_extraction_compat_and_table(self) -> None:
        """P3-10: dispatch_mode の抽出、旧応答との後方互換、および dispatch 表出力を検証する。"""
        items = [
            {"id": "DM_FULL", "source": "review_thread", "path": "src/core.py", "line": 10, "comment_body": "Deep bug"},
            {"id": "DM_MODE_ONLY", "source": "review_thread", "path": "src/util.py", "line": 20, "comment_body": "Small typo"},
            {"id": "DM_MISSING", "source": "review_body", "path": None, "line": None, "comment_body": "Legacy mock"},
            {"id": "DM_LOW_DISPATCH_CONF", "source": "review_thread", "path": "src/ok.py", "line": 30, "comment_body": "Low dispatch conf"},
        ]
        responses = {
            "DM_FULL": _make_decision_response(
                "unfixed_reproduces",
                0.91,
                0.10,
                2.0,
                dispatch_mode="boost_deep",
                dispatch_conf=0.86,
            ),
            "DM_MODE_ONLY": _make_decision_response(
                "already_resolved",
                0.92,
                0.05,
                0.0,
                dispatch_mode="single_session",
                dispatch_conf=None,
            ),
            "DM_MISSING": _make_decision_response(
                "already_resolved",
                0.89,
                0.15,
                1.0,
            ),
            "DM_LOW_DISPATCH_CONF": _make_decision_response(
                "already_resolved",
                0.94,
                0.10,
                0.0,
                dispatch_mode="other",
                dispatch_conf=0.25,
            ),
        }

        def fake_opener(req: object, timeout: float = 30.0) -> _FakeHTTPResponse:
            text = json.loads(req.data.decode("utf-8"))["input"][0]["text"]  # type: ignore[attr-defined]
            for item_id, resp in responses.items():
                if f"Review Item ID: {item_id}\n" in text:
                    return _FakeHTTPResponse(resp)
            raise AssertionError(f"Unexpected request text: {text}")

        code_json, out_json, err_json = _run_cli(
            ["--stdin"],
            opener=fake_opener,
            env={"GEMINI_API_KEY": "dummy-api-key"},
            stdin_text=json.dumps(items),
        )
        self.assertEqual(code_json, 0, msg=err_json)
        report = json.loads(out_json)
        self.assertEqual(report["prelabeled_count"], 4)
        self.assertEqual(report["deep_review_count"], 0)

        by_id = {entry["id"]: entry for entry in report["items"]}
        self.assertEqual(by_id["DM_FULL"]["dispatch_mode"], "boost_deep")
        self.assertAlmostEqual(by_id["DM_FULL"]["dispatch_confidence"], 0.86)
        self.assertFalse(by_id["DM_FULL"]["needs_deep_review"])
        self.assertEqual(by_id["DM_FULL"]["escalation_reasons"], [])

        self.assertEqual(by_id["DM_MODE_ONLY"]["dispatch_mode"], "single_session")
        self.assertIsNone(by_id["DM_MODE_ONLY"]["dispatch_confidence"])

        self.assertIsNone(by_id["DM_MISSING"]["dispatch_mode"])
        self.assertIsNone(by_id["DM_MISSING"]["dispatch_confidence"])
        self.assertFalse(by_id["DM_MISSING"]["needs_deep_review"])
        self.assertEqual(by_id["DM_MISSING"]["escalation_reasons"], [])

        # dispatch_mode="other" や低信頼度でも needs_deep_review / escalation_reasons は変わらない
        self.assertEqual(by_id["DM_LOW_DISPATCH_CONF"]["dispatch_mode"], "other")
        self.assertAlmostEqual(by_id["DM_LOW_DISPATCH_CONF"]["dispatch_confidence"], 0.25)
        self.assertFalse(by_id["DM_LOW_DISPATCH_CONF"]["needs_deep_review"])
        self.assertEqual(by_id["DM_LOW_DISPATCH_CONF"]["escalation_reasons"], [])

        # 不正型（bool の confidence、非文字列の choice）への耐性確認
        malformed_eval = td.evaluate_item_response(
            {"id": "MAL", "source": "review_thread", "path": "m.py", "line": 1},
            {
                "answers": {
                    "triage_bucket": {"choice": "already_resolved", "confidence": 0.90},
                    "needs_human_confirmation": {"noul": 0.10},
                    "dispatch_mode": {"choice": 123, "confidence": True},
                }
            },
        )
        self.assertIsNone(malformed_eval["dispatch_mode"])
        self.assertIsNone(malformed_eval["dispatch_confidence"])
        self.assertFalse(malformed_eval["needs_deep_review"])

        # Markdown 表出力で dispatch 列の順序と値・欠落時 "-" を検証する
        code_tbl, out_tbl, err_tbl = _run_cli(
            ["--stdin", "--format", "table"],
            opener=fake_opener,
            env={"GEMINI_API_KEY": "dummy-api-key"},
            stdin_text=json.dumps(items),
        )
        self.assertEqual(code_tbl, 0, msg=err_tbl)
        lines = out_tbl.splitlines()
        self.assertEqual(
            lines[0],
            "| id | source | location | triage_bucket | confidence | human_confirm | severity | dispatch | needs_deep_review | reason |",
        )
        self.assertIn("| boost_deep (0.86) |", lines[2])
        self.assertIn("| single_session |", lines[3])
        self.assertIn("| - | false | - |", lines[4])
        self.assertIn("| other (0.25) |", lines[5])

    def test_P3_11_sk_boundary_and_multiline_pem_masking(self) -> None:
        """P3-11: flask-... 等の英単語内 sk- を誤検知せず、複数行 PEM ブロックと単独ヘッダを完全マスクする。"""
        items = [
            {
                "id": "SAFE_SK",
                "source": "review_thread",
                "path": "src/app.py",
                "line": 12,
                "comment_body": "Check flask-app-secret-config-1234567890 and task-executor-worker-pool-config.",
                "code_snippet": "config_name = 'flask-app-secret-config-1234567890'",
            }
        ]
        code, out, err = _run_cli(
            ["--stdin", "--dry-run"],
            env={},
            stdin_text=json.dumps(items),
        )
        self.assertEqual(code, 0, msg=err)
        self.assertEqual(json.loads(out)["item_count"], 1)

        pem_block = (
            "-----BEGIN "
            + "RSA PRIVATE KEY-----\n"
            + "MIIEpAIBAAKCAQEAKeyBodyLine123\n"
            + "-----END "
            + "RSA PRIVATE KEY-----"
        )
        raw_secret = "key+with/secret=chars&123"
        encoded_secret = urllib.parse.quote(raw_secret, safe="")
        masked = td.mask_secret(
            f"err key={encoded_secret}\n{pem_block}\n-----BEGIN " + "PRIVATE KEY-----\npartial",
            raw_secret,
        )
        self.assertNotIn(encoded_secret, masked)
        self.assertNotIn("MIIEpAIBAAKCAQEAKeyBodyLine123", masked)
        self.assertNotIn("-----BEGIN ", masked)
        self.assertIn("[REDACTED]", masked)

    def test_P3_12_input_env_block_and_invalid_encoding_classification(self) -> None:
        """P3-12: --input .env 系を secret_env_file (exit 2) で遮断しつつ item['path']=='.env' と雛形を許容し、非 UTF-8 入力を invalid_input_encoding (exit 2) に分類する。"""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            env_file = tmp_dir / ".env"
            env_file.write_text("[]", encoding="utf-8")
            env_local = tmp_dir / ".env.local"
            env_local.write_text("[]", encoding="utf-8")
            env_example = tmp_dir / ".env.local.example"
            env_example.write_text(json.dumps(_make_sample_items(), ensure_ascii=False), encoding="utf-8")
            bad_utf8 = tmp_dir / "bad_cp932.json"
            bad_utf8.write_bytes(b"\x82\xa0\xff\xfe")

            for blocked_path in (env_file, env_local):
                with self.subTest(blocked_path=blocked_path.name):
                    code, out, err = _run_cli(["--input", str(blocked_path), "--dry-run"], env={})
                    self.assertEqual(code, 2)
                    self.assertEqual(out, "")
                    self.assertIn("secret_env_file", err)

            # 雛形ファイルは許容
            code_ex, out_ex, err_ex = _run_cli(["--input", str(env_example), "--dry-run"], env={})
            self.assertEqual(code_ex, 0, msg=err_ex)
            self.assertEqual(json.loads(out_ex)["item_count"], 2)

            # Promoted Fix 1: UnicodeDecodeError -> invalid_input_encoding (exit 2, not unexpected_error)
            code_enc, out_enc, err_enc = _run_cli(["--input", str(bad_utf8), "--dry-run"], env={})
            self.assertEqual(code_enc, 2)
            self.assertEqual(out_enc, "")
            self.assertIn("invalid_input_encoding", err_enc)
            self.assertNotIn("予期しないエラー", err_enc)

        # Decision F: item["path"] == ".env" は遮断しない
        env_path_item = [
            {
                "id": "ENV_META",
                "source": "review_thread",
                "path": ".env",
                "line": 1,
                "comment_body": "Remove committed .env file from tracking.",
            }
        ]
        code_meta, out_meta, err_meta = _run_cli(
            ["--stdin", "--dry-run"],
            env={},
            stdin_text=json.dumps(env_path_item),
        )
        self.assertEqual(code_meta, 0, msg=err_meta)
        self.assertEqual(json.loads(out_meta)["items"][0]["path"], ".env")

    def test_P3_13_cp932_subprocess_outputs_japanese_utf8(self) -> None:
        """P3-13: PYTHONIOENCODING=cp932 下でも日本語と cp932 非対応文字を含む --dry-run が成功する。"""
        items = [
            {
                "id": "JP-1",
                "source": "review_thread",
                "path": "src/日本語.py",
                "line": 5,
                "comment_body": "日本語コメントと絵文字 \U0001f680 の確認",
            }
        ]
        with tempfile.TemporaryDirectory() as tmp:
            input_path = Path(tmp) / "reviews.json"
            input_path.write_text(json.dumps(items, ensure_ascii=False), encoding="utf-8")

            script_path = _SCRIPT_DIR / "triage_decision1.py"
            sub_env = os.environ.copy()
            sub_env.pop("PYTHONUTF8", None)
            sub_env["PYTHONIOENCODING"] = "cp932"
            proc = subprocess.run(
                [sys.executable, str(script_path), "--input", str(input_path), "--dry-run"],
                capture_output=True,
                env=sub_env,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
            parsed = json.loads(proc.stdout.decode("utf-8"))
            self.assertEqual(parsed["items"][0]["id"], "JP-1")

    def test_P3_14_from_pr_status_json_extracts_threads_snippets_and_commits(self) -> None:
        """P3-14: pr-status.json と --pr-json / --cwd / --output 連携で未 Resolve スレッド、総評、前後15行スニペット、直近コミットを抽出する。"""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            repo_dir = tmp_dir / "repo"
            (repo_dir / "src").mkdir(parents=True)
            app_file = repo_dir / "src" / "app.py"
            app_lines = [f"line_{i:02d} = {i}" for i in range(1, 51)]
            app_file.write_text("\n".join(app_lines) + "\n", encoding="utf-8", newline="\n")

            subprocess.run(["git", "init", str(repo_dir)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_dir), "config", "user.name", "Test"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_dir), "config", "user.email", "t@example.com"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_dir), "add", "src/app.py"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_dir), "commit", "-m", "feat: add app module"], check=True, capture_output=True)
            head_sha = subprocess.run(
                ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()

            status_payload = {
                "ok": True,
                "pr": {"headRefOid": head_sha},
                "review_threads": {
                    "total": 2,
                    "unresolved_count": 1,
                    "unresolved": [
                        {
                            "id": "PRRT_open_1",
                            "isResolved": False,
                            "path": "src/app.py",
                            "line": None,
                            "originalLine": 25,
                            "comments": [
                                {"author": {"login": "devin"}, "body": "First finding on line 25"},
                                {"author": {"login": "me"}, "body": "Middle discussion"},
                                {"author": {"login": "devin"}, "body": "Latest follow-up on line 25"},
                            ],
                        }
                    ],
                    "nodes": [
                        {
                            "id": "PRRT_open_1",
                            "isResolved": False,
                            "path": "src/app.py",
                            "line": None,
                            "originalLine": 25,
                            "comments": [{"author": {"login": "devin"}, "body": "First finding"}],
                        },
                        {
                            "id": "PRRT_closed_2",
                            "isResolved": True,
                            "path": "src/app.py",
                            "line": 5,
                            "originalLine": 5,
                            "comments": [{"author": {"login": "devin"}, "body": "Already resolved"}],
                        },
                    ],
                },
            }
            pr_payload = {
                "reviews": [
                    {
                        "id": "PRR_body_1",
                        "author": {"login": "reviewer"},
                        "state": "CHANGES_REQUESTED",
                        "body": "Please double-check retry limits across modules.",
                    },
                    {
                        "id": "PRR_guardrails_only",
                        "author": {"login": "bot"},
                        "state": "COMMENTED",
                        "body": (
                            "<!-- pr-review-triage:guardrails:v1 -->\n"
                            "- [PRG-001] (active) 対象: `src/**` | ルール: ガード維持\n"
                            "<!-- /pr-review-triage:guardrails:v1 -->\n"
                        ),
                    },
                    {
                        "id": "PRR_empty",
                        "author": {"login": "bot"},
                        "state": "APPROVED",
                        "body": "   \n",
                    },
                ]
            }

            status_path = tmp_dir / "pr-status.json"
            pr_path = tmp_dir / "pr.json"
            out_path = tmp_dir / "out" / "triage-dry.json"
            status_path.write_text(json.dumps(status_payload, ensure_ascii=False), encoding="utf-8")
            pr_path.write_text(json.dumps(pr_payload, ensure_ascii=False), encoding="utf-8")

            code, out, err = _run_cli(
                [
                    "--input",
                    str(status_path),
                    "--pr-json",
                    str(pr_path),
                    "--cwd",
                    str(repo_dir),
                    "--output",
                    str(out_path),
                    "--dry-run",
                ],
                env={},
            )
            self.assertEqual(code, 0, msg=err)
            report = json.loads(out)
            self.assertEqual(report["item_count"], 2)
            self.assertEqual([it["id"] for it in report["items"]], ["PRRT_open_1", "PRR_body_1"])

            thread_item = report["items"][0]
            self.assertEqual(thread_item["source"], "review_thread")
            self.assertEqual(thread_item["line"], 25)
            thread_text = thread_item["payload"]["input"][0]["text"]
            self.assertIn("First finding on line 25", thread_text)
            self.assertIn("Latest follow-up on line 25", thread_text)
            self.assertNotIn("Middle discussion", thread_text)
            self.assertIn("10: line_10 = 10", thread_text)
            self.assertIn("40: line_40 = 40", thread_text)
            self.assertNotIn("9: line_09 = 9", thread_text)
            self.assertNotIn("41: line_41 = 41", thread_text)
            self.assertIn("feat: add app module", thread_text)

            review_item = report["items"][1]
            self.assertEqual(review_item["source"], "review_body")
            self.assertIn("Please double-check retry limits across modules.", review_item["payload"]["input"][0]["text"])

            self.assertTrue(out_path.exists())
            raw_out_bytes = out_path.read_bytes()
            self.assertFalse(raw_out_bytes.startswith(b"\xef\xbb\xbf"))
            self.assertEqual(json.loads(raw_out_bytes.decode("utf-8")), report)

    def test_P3_15_from_pr_status_blocks_path_traversal_symlink_and_secret_files(self) -> None:
        """P3-15: 危険パス・リパースポイント・秘密ファイル・2MB 超・バイナリの読み取りを拒否し code_snippet=None とし、空辞書 {} は exit 2 とする。"""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            outside_file = tmp_dir / "outside.py"
            outside_file.write_text("SECRET_OUTSIDE = 1\n", encoding="utf-8")

            repo_dir = tmp_dir / "repo"
            (repo_dir / "src").mkdir(parents=True)
            (repo_dir / "keys").mkdir(parents=True)
            (repo_dir / "sub").mkdir(parents=True)
            (repo_dir / "nested" / ".env.local").mkdir(parents=True)
            (repo_dir / "src" / "control.py").write_text("CONTROL_SAFE_LINE = 42\n", encoding="utf-8")
            (repo_dir / ".env").write_text("API_KEY=plain_value\n", encoding="utf-8")
            (repo_dir / "nested" / ".env.local" / "secret.py").write_text("ENV_DIR_SECRET = 1\n", encoding="utf-8")
            (repo_dir / "keys" / "server.pem").write_text("PRIVATE DATA\n", encoding="utf-8")
            (repo_dir / "sub" / "linked.py").write_text("LINKED_SECRET_BODY = 1\n", encoding="utf-8")
            (repo_dir / "bin.dat").write_bytes(b"ELF\x00\x01\x02")
            (repo_dir / "huge.py").write_text("x = 1\n" * 400_000, encoding="utf-8")

            subprocess.run(["git", "init", str(repo_dir)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_dir), "config", "user.name", "Test"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_dir), "config", "user.email", "t@example.com"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_dir), "add", "-f", "."], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_dir), "commit", "-m", "init fixtures"], check=True, capture_output=True)
            head_sha = subprocess.run(
                ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()

            # 1. 空辞書 {} は --input / --stdin ともに exit 2
            empty_dict_path = tmp_dir / "empty.json"
            empty_dict_path.write_text("{}", encoding="utf-8")
            code_empty_file, _, err_empty_file = _run_cli(["--input", str(empty_dict_path), "--dry-run"], env={})
            self.assertEqual(code_empty_file, 2)
            self.assertIn("invalid_input_schema", err_empty_file)

            code_empty_stdin, _, err_empty_stdin = _run_cli(["--stdin", "--dry-run"], env={}, stdin_text="{}")
            self.assertEqual(code_empty_stdin, 2)
            self.assertIn("invalid_input_schema", err_empty_stdin)

            # 2. 危険パスのスレッド群は安全に code_snippet=None へフォールバックし、安全対照群のみ抽出される
            status_payload = {
                "pr": {"headRefOid": head_sha},
                "review_threads": {
                    "unresolved": [
                        {"id": "T_SAFE_CONTROL", "path": "src/control.py", "line": 1, "comments": [{"body": "safe control"}]},
                        {"id": "T_TRAVERSAL", "path": "../outside.py", "line": 1, "comments": [{"body": "check traversal"}]},
                        {"id": "T_ABS", "path": str(outside_file), "line": 1, "comments": [{"body": "check abs"}]},
                        {"id": "T_ENV", "path": ".env", "line": 1, "comments": [{"body": "check env"}]},
                        {"id": "T_ENV_DIR", "path": "nested/.env.local/secret.py", "line": 1, "comments": [{"body": "check env dir"}]},
                        {"id": "T_PEM", "path": "keys/server.pem", "line": 1, "comments": [{"body": "check pem"}]},
                        {"id": "T_SYMLINK", "path": "sub/linked.py", "line": 1, "comments": [{"body": "check link"}]},
                        {"id": "T_BIN", "path": "bin.dat", "line": 1, "comments": [{"body": "check binary"}]},
                        {"id": "T_HUGE", "path": "huge.py", "line": 1, "comments": [{"body": "check huge"}]},
                    ]
                },
            }
            status_path = tmp_dir / "pr-status.json"
            status_path.write_text(json.dumps(status_payload, ensure_ascii=False), encoding="utf-8")

            orig_is_reparse = td._is_reparse_or_symlink

            def fake_is_reparse(p: Path) -> bool:
                if p.name == "linked.py":
                    return True
                return orig_is_reparse(p)

            with mock.patch.object(td, "_is_reparse_or_symlink", side_effect=fake_is_reparse):
                code, out, err = _run_cli(
                    ["--input", str(status_path), "--cwd", str(repo_dir), "--dry-run"],
                    env={},
                )
            self.assertEqual(code, 0, msg=err)
            report = json.loads(out)
            self.assertEqual(report["item_count"], 9)
            by_id = {entry["id"]: entry["payload"]["input"][0]["text"] for entry in report["items"]}
            self.assertIn("Code Snippet:", by_id["T_SAFE_CONTROL"])
            self.assertIn("CONTROL_SAFE_LINE = 42", by_id["T_SAFE_CONTROL"])
            for blocked_id in ("T_TRAVERSAL", "T_ABS", "T_ENV", "T_ENV_DIR", "T_PEM", "T_SYMLINK", "T_BIN", "T_HUGE"):
                text = by_id[blocked_id]
                self.assertNotIn("Code Snippet:", text, msg=f"{blocked_id} leaked snippet")
                self.assertNotIn("SECRET_OUTSIDE", text)
                self.assertNotIn("API_KEY=plain_value", text)
                self.assertNotIn("ENV_DIR_SECRET", text)
                self.assertNotIn("LINKED_SECRET_BODY", text)

            # 3. 安全パスの code_snippet に秘密トークンが含まれる場合は送信前に exit 2 で遮断する
            fake_gh_token = "ghp_" + "Z" * 30
            (repo_dir / "src" / "leak.py").write_text(f'TOKEN = "{fake_gh_token}"\n', encoding="utf-8")
            subprocess.run(["git", "-C", str(repo_dir), "add", "src/leak.py"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_dir), "commit", "-m", "add leak file"], check=True, capture_output=True)
            leak_sha = subprocess.run(
                ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            leak_status = tmp_dir / "leak-status.json"
            leak_status.write_text(
                json.dumps(
                    {
                        "pr": {"headRefOid": leak_sha},
                        "review_threads": {
                            "unresolved": [
                                {"id": "T_LEAK", "path": "src/leak.py", "line": 1, "comments": [{"body": "check"}]}
                            ]
                        },
                    }
                ),
                encoding="utf-8",
            )
            code_leak, _, err_leak = _run_cli(
                ["--input", str(leak_status), "--cwd", str(repo_dir), "--dry-run"],
                env={},
            )
            self.assertEqual(code_leak, 2)
            self.assertIn("secret_detected", err_leak)
            self.assertNotIn(fake_gh_token, err_leak)

            # 4. --pr-json / --output の .env 指定および --pr-json リパースポイントは exit 2 で拒否する
            code_pr_env, _, err_pr_env = _run_cli(
                ["--input", str(status_path), "--pr-json", str(repo_dir / ".env"), "--dry-run"],
                env={},
            )
            self.assertEqual(code_pr_env, 2)
            self.assertIn("secret_env_file", err_pr_env)

            code_out_env, _, err_out_env = _run_cli(
                ["--input", str(status_path), "--output", str(repo_dir / ".env"), "--dry-run"],
                env={},
            )
            self.assertEqual(code_out_env, 2)
            self.assertIn("secret_env_file", err_out_env)

            pr_json_link = tmp_dir / "pr_link.json"
            pr_json_link.write_text('{"reviews": []}', encoding="utf-8")
            with mock.patch.object(td, "_is_reparse_or_symlink", side_effect=lambda p: p.name == "pr_link.json"):
                code_link, _, err_link = _run_cli(
                    ["--input", str(status_path), "--pr-json", str(pr_json_link), "--dry-run"],
                    env={},
                )
            self.assertEqual(code_link, 2)
            self.assertIn("symlink_rejected", err_link)

            # 5. 中間ディレクトリがリパースポイントの場合も --input / --pr-json / --output / --cwd を拒否する
            linked_dir = repo_dir / "linked_dir"
            (linked_dir / "subrepo").mkdir(parents=True)
            (linked_dir / "status.json").write_text('{"review_threads": {"unresolved": []}}', encoding="utf-8")
            (linked_dir / "pr.json").write_text('{"reviews": []}', encoding="utf-8")
            blocked_out = linked_dir / "out.json"

            def fake_dir_reparse(p: Path) -> bool:
                if p.name == "linked_dir":
                    return True
                return orig_is_reparse(p)

            with mock.patch.object(td, "_is_reparse_or_symlink", side_effect=fake_dir_reparse):
                for cli_args in (
                    ["--input", "linked_dir/status.json", "--cwd", str(repo_dir), "--dry-run"],
                    ["--input", str(status_path), "--pr-json", "linked_dir/pr.json", "--cwd", str(repo_dir), "--dry-run"],
                    ["--input", str(status_path), "--cwd", str(repo_dir), "--output", "linked_dir/out.json", "--dry-run"],
                ):
                    code_dir, _, err_dir = _run_cli(cli_args, env={})
                    self.assertEqual(code_dir, 2)
                    self.assertIn("symlink_rejected", err_dir)
                self.assertFalse(blocked_out.exists())

                prev_cwd = os.getcwd()
                try:
                    os.chdir(repo_dir)
                    code_cwd_link, _, err_cwd_link = _run_cli(
                        ["--input", str(status_path), "--cwd", "linked_dir/subrepo", "--dry-run"],
                        env={},
                    )
                finally:
                    os.chdir(prev_cwd)
                self.assertEqual(code_cwd_link, 2)
                self.assertIn("symlink_rejected", err_cwd_link)

            # Windows 環境では実 NTFS ジャンクション (mklink /J) でも遮断を検証する
            if os.name == "nt":
                real_outside = tmp_dir / "real_outside"
                real_outside.mkdir()
                (real_outside / "status.json").write_text('{"review_threads": {"unresolved": []}}', encoding="utf-8")
                junc_path = repo_dir / "real_junc"
                mk = subprocess.run(["cmd", "/c", "mklink", "/J", str(junc_path), str(real_outside)], capture_output=True, text=True)
                if mk.returncode == 0:
                    code_j_in, _, err_j_in = _run_cli(
                        ["--input", "real_junc/status.json", "--cwd", str(repo_dir), "--dry-run"],
                        env={},
                    )
                    self.assertEqual(code_j_in, 2)
                    self.assertIn("symlink_rejected", err_j_in)

                    code_j_out, _, err_j_out = _run_cli(
                        ["--input", str(status_path), "--cwd", str(repo_dir), "--output", "real_junc/out.json", "--dry-run"],
                        env={},
                    )
                    self.assertEqual(code_j_out, 2)
                    self.assertIn("symlink_rejected", err_j_out)
                    self.assertFalse((real_outside / "out.json").exists())

    def test_P3_16_blocks_windows_ads_reserved_devices_and_trailing_dots_spaces(self) -> None:
        """P3-16 (修正1): Windows ADS (::$DATA 等)・予約デバイス名・末尾空白/ドットを OS 非依存で snippet と CLI 双方で遮断する。"""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            repo_dir = tmp_dir / "repo"
            (repo_dir / "src").mkdir(parents=True)
            (repo_dir / "keys").mkdir(parents=True)
            (repo_dir / ".ssh").mkdir(parents=True)
            (repo_dir / "src" / "ok.py").write_text("OK_SAFE_LINE = 100\n", encoding="utf-8")
            (repo_dir / ".env").write_text("SECRET_ENV=1\n", encoding="utf-8")
            (repo_dir / ".ssh" / "id_rsa").write_text("RSA_BODY\n", encoding="utf-8")
            (repo_dir / "keys" / "server.pem").write_text("PEM_BODY\n", encoding="utf-8")

            subprocess.run(["git", "init", str(repo_dir)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_dir), "config", "user.name", "Test"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_dir), "config", "user.email", "t@example.com"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_dir), "add", "-f", "."], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_dir), "commit", "-m", "add ads fixtures"], check=True, capture_output=True)
            head_sha = subprocess.run(
                ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()

            # 1. code_snippet 経路: 有効対照 T_OK のみ抽出され、ADS / 予約デバイス / 末尾ドット・空白はすべて拒否
            bad_snippet_paths = [
                ("T_ADS_ENV", ".env::$DATA"),
                ("T_ADS_SSH", ".ssh/id_rsa::$DATA"),
                ("T_ADS_PEM", "keys/server.pem::$DATA"),
                ("T_ADS_OK", "src/ok.py::$DATA"),
                ("T_ADS_STREAM", "src/ok.py:altstream"),
                ("T_DEV_NUL", "NUL"),
                ("T_DEV_CON", "CON"),
                ("T_DEV_CONIN", "CONIN$"),
                ("T_DEV_CONOUT", "CONOUT$"),
                ("T_DEV_COM1", "src/COM1.py"),
                ("T_DEV_LPT9", "LPT9"),
                ("T_TRAIL_DOT", "src/ok.py."),
                ("T_TRAIL_SPACE", "src/ok.py "),
            ]
            threads = [{"id": "T_OK", "path": "src/ok.py", "line": 1, "comments": [{"body": "ok"}]}]
            for tid, bad_p in bad_snippet_paths:
                threads.append({"id": tid, "path": bad_p, "line": 1, "comments": [{"body": f"check {tid}"}]})

            status_path = tmp_dir / "status-ads.json"
            status_path.write_text(
                json.dumps({"pr": {"headRefOid": head_sha}, "review_threads": {"unresolved": threads}}),
                encoding="utf-8",
            )
            code, out, err = _run_cli(["--input", str(status_path), "--cwd", str(repo_dir), "--dry-run"], env={})
            self.assertEqual(code, 0, msg=err)
            by_id = {it["id"]: it["payload"]["input"][0]["text"] for it in json.loads(out)["items"]}
            self.assertIn("OK_SAFE_LINE = 100", by_id["T_OK"])
            for tid, _ in bad_snippet_paths:
                self.assertNotIn("Code Snippet:", by_id[tid], msg=f"{tid} should not load snippet")
                self.assertNotIn("OK_SAFE_LINE", by_id[tid])
                self.assertNotIn("SECRET_ENV", by_id[tid])

            # 2. CLI パス経路: --input / --pr-json / --output / --cwd の各オプションで拒否
            valid_reviews = tmp_dir / "reviews.json"
            valid_reviews.write_text("[]", encoding="utf-8")
            cli_secret_cases = [
                (".env::$DATA", "secret_env_file"),
                ("nested/.env.local::$DATA", "secret_env_file"),
                (".ssh/id_rsa::$DATA", "blocked_secret_path"),
                ("keys/server.pem::$DATA", "blocked_secret_path"),
            ]
            for bad_cli, expected_code in cli_secret_cases:
                for flag in ("--input", "--pr-json", "--output"):
                    argv = [flag, bad_cli, "--dry-run"] if flag == "--input" else ["--input", str(valid_reviews), flag, bad_cli, "--dry-run"]
                    with self.subTest(flag=flag, bad_cli=bad_cli):
                        c, _, e = _run_cli(argv, env={})
                        self.assertEqual(c, 2)
                        self.assertIn(expected_code, e)

            cli_hazard_cases = [
                "reviews.json::$DATA",
                "sub/file.json:hidden",
                "C:relative.json",
                "NUL",
                "CON",
                "CONIN$",
                "CONOUT$",
                "COM1",
                "LPT1",
                "reviews.json.",
                "reviews.json ",
            ]
            for bad_cli in cli_hazard_cases:
                for flag in ("--input", "--pr-json", "--output", "--cwd"):
                    if flag == "--input":
                        argv = ["--input", bad_cli, "--dry-run"]
                    else:
                        argv = ["--input", str(valid_reviews), flag, bad_cli, "--dry-run"]
                    with self.subTest(flag=flag, bad_cli=bad_cli):
                        c, _, e = _run_cli(argv, env={})
                        self.assertEqual(c, 2)
                        self.assertTrue("invalid_path" in e or "invalid_cwd" in e, msg=e)

    def test_P3_17_bearer_token_blocked_across_snippet_comment_and_commits_without_leaking(self) -> None:
        """P3-17 (修正2): Bearer トークンを code_snippet / comment_body / recent_commits の各経路で secret_detected (exit 2) 遮断し実値を漏らさない。"""
        raw_token_part = "Tok9A_-" * 4
        fake_bearer = "Bea" + "rer " + raw_token_part

        # mask_secret も Bearer 実値をマスクできること
        masked = td.mask_secret(f"Authorization: {fake_bearer}")
        self.assertNotIn(raw_token_part, masked)
        self.assertIn("[REDACTED]", masked)

        # (a) comment_body 経路 (--stdin)
        code_c, out_c, err_c = _run_cli(
            ["--stdin", "--dry-run"],
            env={},
            stdin_text=json.dumps(
                [{"id": "B_COMMENT", "source": "review_thread", "path": "a.py", "line": 1, "comment_body": f"Header {fake_bearer}"}]
            ),
        )
        self.assertEqual(code_c, 2)
        self.assertEqual(out_c, "")
        self.assertIn("secret_detected", err_c)
        self.assertNotIn(raw_token_part, err_c)

        # (b) recent_commits 配列入力経路 (--stdin)
        code_r, out_r, err_r = _run_cli(
            ["--stdin", "--dry-run"],
            env={},
            stdin_text=json.dumps(
                [
                    {
                        "id": "B_REC",
                        "source": "review_thread",
                        "path": "a.py",
                        "line": 1,
                        "comment_body": "Check commit log",
                        "recent_commits": [f"abc1234 test {fake_bearer}"],
                    }
                ]
            ),
        )
        self.assertEqual(code_r, 2)
        self.assertEqual(out_r, "")
        self.assertIn("secret_detected", err_r)
        self.assertNotIn(raw_token_part, err_r)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            # (c) code_snippet 経路 (pr-status.json + --cwd at headRefOid)
            repo_snip = tmp_dir / "repo_snip"
            (repo_snip / "src").mkdir(parents=True)
            (repo_snip / "src" / "auth.py").write_text(f'HDR = "{fake_bearer}"\n', encoding="utf-8")
            subprocess.run(["git", "init", str(repo_snip)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_snip), "config", "user.name", "Test"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_snip), "config", "user.email", "t@example.com"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_snip), "add", "src/auth.py"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_snip), "commit", "-m", "add auth snippet"], check=True, capture_output=True)
            sha_snip = subprocess.run(
                ["git", "-C", str(repo_snip), "rev-parse", "HEAD"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            status_snip = tmp_dir / "status_snip.json"
            status_snip.write_text(
                json.dumps(
                    {
                        "pr": {"headRefOid": sha_snip},
                        "review_threads": {
                            "unresolved": [{"id": "B_SNIP", "path": "src/auth.py", "line": 1, "comments": [{"body": "check"}]}]
                        },
                    }
                ),
                encoding="utf-8",
            )
            code_s, out_s, err_s = _run_cli(["--input", str(status_snip), "--cwd", str(repo_snip), "--dry-run"], env={})
            self.assertEqual(code_s, 2)
            self.assertEqual(out_s, "")
            self.assertIn("secret_detected", err_s)
            self.assertNotIn(raw_token_part, err_s)

            # (d) git log 経由 recent_commits 経路 (pr-status.json + --cwd)
            repo_log = tmp_dir / "repo_log"
            (repo_log / "src").mkdir(parents=True)
            (repo_log / "src" / "clean.py").write_text("SAFE = 1\n", encoding="utf-8")
            subprocess.run(["git", "init", str(repo_log)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_log), "config", "user.name", "Test"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_log), "config", "user.email", "t@example.com"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_log), "add", "src/clean.py"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_log), "commit", "-m", f"chore: {fake_bearer}"], check=True, capture_output=True)
            sha_log = subprocess.run(
                ["git", "-C", str(repo_log), "rev-parse", "HEAD"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            status_log = tmp_dir / "status_log.json"
            status_log.write_text(
                json.dumps(
                    {
                        "pr": {"headRefOid": sha_log},
                        "review_threads": {
                            "unresolved": [{"id": "B_LOG", "path": "src/clean.py", "line": 1, "comments": [{"body": "check"}]}]
                        },
                    }
                ),
                encoding="utf-8",
            )
            code_l, out_l, err_l = _run_cli(["--input", str(status_log), "--cwd", str(repo_log), "--dry-run"], env={})
            self.assertEqual(code_l, 2)
            self.assertEqual(out_l, "")
            self.assertIn("secret_detected", err_l)
            self.assertNotIn(raw_token_part, err_l)

    def test_P3_18_head_ref_oid_pins_snippet_and_commits_ignoring_dirty_worktree_and_other_head(self) -> None:
        """P3-18 (修正3): snippet と recent_commits が pr.headRefOid 基準で取得され、別 HEAD・dirty 作業ツリー・git symlink を混入させない。"""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            repo_dir = tmp_dir / "repo"
            (repo_dir / "src").mkdir(parents=True)
            mod_file = repo_dir / "src" / "mod.py"
            mod_file.write_text("VALUE = 'from_pr_head_v1'\n", encoding="utf-8")

            subprocess.run(["git", "init", str(repo_dir)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_dir), "config", "user.name", "Test"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_dir), "config", "user.email", "t@example.com"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_dir), "add", "src/mod.py"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_dir), "commit", "-m", "feat: v1 on pr"], check=True, capture_output=True)
            sha_v1 = subprocess.run(
                ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()

            # ローカル HEAD を先へ進め、さらに作業ツリーを dirty にする
            mod_file.write_text("VALUE = 'from_local_head_v2'\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo_dir), "add", "src/mod.py"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_dir), "commit", "-m", "feat: v2 local unpushed"], check=True, capture_output=True)
            mod_file.write_text("VALUE = 'from_dirty_worktree_v3'\n", encoding="utf-8")

            status_v1 = tmp_dir / "status_v1.json"
            status_v1.write_text(
                json.dumps(
                    {
                        "pr": {"headRefOid": sha_v1},
                        "review_threads": {
                            "unresolved": [{"id": "T_V1", "path": "src/mod.py", "line": 1, "comments": [{"body": "check v1"}]}]
                        },
                    }
                ),
                encoding="utf-8",
            )
            code, out, err = _run_cli(["--input", str(status_v1), "--cwd", str(repo_dir), "--dry-run"], env={})
            self.assertEqual(code, 0, msg=err)
            text_v1 = json.loads(out)["items"][0]["payload"]["input"][0]["text"]
            self.assertIn("from_pr_head_v1", text_v1)
            self.assertNotIn("from_local_head_v2", text_v1)
            self.assertNotIn("from_dirty_worktree_v3", text_v1)
            self.assertIn("feat: v1 on pr", text_v1)
            self.assertNotIn("feat: v2 local unpushed", text_v1)

            # headRefOid 欠落・不正形式・存在しない SHA は code_snippet=None にフォールバックし exit 0
            for bad_pr in ({}, {"headRefOid": "not-a-sha"}, {"headRefOid": "a" * 40}):
                bad_status = tmp_dir / "status_bad_head.json"
                bad_status.write_text(
                    json.dumps(
                        {
                            "pr": bad_pr,
                            "review_threads": {
                                "unresolved": [{"id": "T_FALLBACK", "path": "src/mod.py", "line": 1, "comments": [{"body": "fb"}]}]
                            },
                        }
                    ),
                    encoding="utf-8",
                )
                c_fb, o_fb, e_fb = _run_cli(["--input", str(bad_status), "--cwd", str(repo_dir), "--dry-run"], env={})
                self.assertEqual(c_fb, 0, msg=e_fb)
                fb_text = json.loads(o_fb)["items"][0]["payload"]["input"][0]["text"]
                self.assertNotIn("Code Snippet:", fb_text)
                self.assertNotIn("Recent Commits:", fb_text)

            # git symlink (mode 120000) は blob 取得対象外として code_snippet=None にフォールバックする
            blob_oid = subprocess.run(
                ["git", "-C", str(repo_dir), "hash-object", "-w", "--stdin"],
                input="../outside.py",
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            subprocess.run(
                ["git", "-C", str(repo_dir), "update-index", "--add", "--cacheinfo", f"120000,{blob_oid},src/sym.py"],
                check=True,
                capture_output=True,
            )
            subprocess.run(["git", "-C", str(repo_dir), "commit", "-m", "add git symlink"], check=True, capture_output=True)
            sha_sym = subprocess.run(
                ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            sym_status = tmp_dir / "status_sym.json"
            sym_status.write_text(
                json.dumps(
                    {
                        "pr": {"headRefOid": sha_sym},
                        "review_threads": {
                            "unresolved": [{"id": "T_GITSYM", "path": "src/sym.py", "line": 1, "comments": [{"body": "sym"}]}]
                        },
                    }
                ),
                encoding="utf-8",
            )
            c_sym, o_sym, e_sym = _run_cli(["--input", str(sym_status), "--cwd", str(repo_dir), "--dry-run"], env={})
            self.assertEqual(c_sym, 0, msg=e_sym)
            self.assertNotIn("Code Snippet:", json.loads(o_sym)["items"][0]["payload"]["input"][0]["text"])

    def test_P3_19_abs_path_outside_cwd_rejects_intermediate_reparse_or_symlink(self) -> None:
        """P3-19 (修正4): cwd 外の絶対パスでも中間ディレクトリにリパースポイント/シンボリックリンクがあれば symlink_rejected (exit 2) にする。"""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            work_dir = tmp_dir / "work"
            work_dir.mkdir()
            ext_dir = tmp_dir / "ext"
            mid_junc = ext_dir / "mid_junc"
            (mid_junc / "sub").mkdir(parents=True)
            (mid_junc / "status.json").write_text('{"review_threads": {"unresolved": []}}', encoding="utf-8")
            (mid_junc / "pr.json").write_text('{"reviews": []}', encoding="utf-8")
            (ext_dir / "escape.json").write_text('{"review_threads": {"unresolved": []}}', encoding="utf-8")
            valid_status = work_dir / "valid.json"
            valid_status.write_text('{"review_threads": {"unresolved": []}}', encoding="utf-8")
            blocked_out = mid_junc / "new_sub" / "out.json"

            orig_is_reparse = td._is_reparse_or_symlink

            def fake_mid_reparse(p: Path) -> bool:
                if p.name == "mid_junc":
                    return True
                return orig_is_reparse(p)

            with mock.patch.object(td, "_is_reparse_or_symlink", side_effect=fake_mid_reparse):
                abs_cases = [
                    ["--input", str((mid_junc / "status.json").resolve()), "--cwd", str(work_dir), "--dry-run"],
                    ["--input", str(valid_status), "--pr-json", str((mid_junc / "pr.json").resolve()), "--cwd", str(work_dir), "--dry-run"],
                    ["--input", str(valid_status), "--cwd", str(work_dir), "--output", str(blocked_out), "--dry-run"],
                    ["--input", str(valid_status), "--cwd", str((mid_junc / "sub").resolve()), "--dry-run"],
                    ["--input", str(mid_junc / ".." / "escape.json"), "--cwd", str(work_dir), "--dry-run"],
                ]
                for argv in abs_cases:
                    with self.subTest(argv=argv):
                        c, _, e = _run_cli(argv, env={})
                        self.assertEqual(c, 2)
                        self.assertIn("symlink_rejected", e)
                self.assertFalse(blocked_out.exists())

            # OS 実リンク（Windows: mklink /J、POSIX: os.symlink）による cwd 外絶対パス検証
            real_target = tmp_dir / "real_target"
            real_target.mkdir()
            (real_target / "sub").mkdir()
            (real_target / "status.json").write_text('{"review_threads": {"unresolved": []}}', encoding="utf-8")
            (real_target / "pr.json").write_text('{"reviews": []}', encoding="utf-8")
            real_link = ext_dir / "real_abs_link"
            created_real_link = False
            if os.name == "nt":
                mk = subprocess.run(["cmd", "/c", "mklink", "/J", str(real_link), str(real_target)], capture_output=True, text=True)
                created_real_link = mk.returncode == 0
            else:
                os.symlink(real_target, real_link)
                created_real_link = True

            if created_real_link:
                real_out = real_link / "nested_out" / "out.json"
                for argv in (
                    ["--input", str(real_link / "status.json"), "--cwd", str(work_dir), "--dry-run"],
                    ["--input", str(valid_status), "--pr-json", str(real_link / "pr.json"), "--cwd", str(work_dir), "--dry-run"],
                    ["--input", str(valid_status), "--cwd", str(work_dir), "--output", str(real_out), "--dry-run"],
                    ["--input", str(valid_status), "--cwd", str(real_link / "sub"), "--dry-run"],
                ):
                    with self.subTest(real_argv=argv):
                        c, _, e = _run_cli(argv, env={})
                        self.assertEqual(c, 2)
                        self.assertIn("symlink_rejected", e)
                self.assertFalse((real_target / "nested_out" / "out.json").exists())

    def test_P3_20_array_input_with_pr_json_appends_reviews_and_deduplicates_by_id(self) -> None:
        """P3-20 (修正5): 配列入力と --pr-json 併用時に review_body を補完し、ID 重複時は入力配列側を優先する。"""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            array_items = [
                {
                    "id": "PRRT_1",
                    "source": "review_thread",
                    "path": "a.py",
                    "line": 3,
                    "comment_body": "Thread comment",
                },
                {
                    "id": "PRR_dup",
                    "source": "review_body",
                    "path": None,
                    "line": None,
                    "comment_body": "Array body wins",
                },
            ]
            pr_payload = {
                "reviews": [
                    {
                        "id": "PRR_dup",
                        "author": {"login": "bot"},
                        "state": "COMMENTED",
                        "body": "PR json duplicate should be skipped",
                    },
                    {
                        "id": "PRR_new",
                        "author": {"login": "reviewer"},
                        "state": "CHANGES_REQUESTED",
                        "body": "Overall review body",
                    },
                    {
                        "id": "PRR_guardrails",
                        "author": {"login": "bot"},
                        "state": "COMMENTED",
                        "body": (
                            "<!-- pr-review-triage:guardrails:v1 -->\n"
                            "- [PRG-001] (active) 対象: `a.py` | ルール: テスト\n"
                            "<!-- /pr-review-triage:guardrails:v1 -->"
                        ),
                    },
                ]
            }
            reviews_path = tmp_dir / "reviews.json"
            pr_path = tmp_dir / "pr.json"
            reviews_path.write_text(json.dumps(array_items, ensure_ascii=False), encoding="utf-8")
            pr_path.write_text(json.dumps(pr_payload, ensure_ascii=False), encoding="utf-8")

            for mode_args, stdin_data in (
                (["--input", str(reviews_path), "--pr-json", str(pr_path), "--dry-run"], None),
                (["--stdin", "--pr-json", str(pr_path), "--dry-run"], json.dumps(array_items, ensure_ascii=False)),
            ):
                with self.subTest(mode_args=mode_args):
                    code, out, err = _run_cli(mode_args, env={}, stdin_text=stdin_data)
                    self.assertEqual(code, 0, msg=err)
                    report = json.loads(out)
                    self.assertEqual(report["item_count"], 3)
                    self.assertEqual([it["id"] for it in report["items"]], ["PRRT_1", "PRR_dup", "PRR_new"])
                    by_id = {it["id"]: it["payload"]["input"][0]["text"] for it in report["items"]}
                    self.assertIn("Array body wins", by_id["PRR_dup"])
                    self.assertNotIn("PR json duplicate should be skipped", by_id["PRR_dup"])
                    self.assertIn("@reviewer [CHANGES_REQUESTED]\nOverall review body", by_id["PRR_new"])

    def test_P3_21_blocks_secret_path_normalization_bypass_and_secret_cwd(self) -> None:
        """P3-21: .aws/./credentials 等の正規化回避、機密ディレクトリを cwd とした --cwd . / 相対出力、.. 経由合成、_write_utf8_file 直接防御を拒否する。"""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            aws_dir = tmp_dir / ".aws"
            (aws_dir / "sub").mkdir(parents=True)
            aws_creds = aws_dir / "credentials"
            aws_creds.write_text("AWS_ORIGINAL_CONTENT\n", encoding="utf-8")
            env_local_dir = tmp_dir / ".env.local"
            env_local_dir.mkdir(parents=True)
            safe_dir = tmp_dir / "safe_dir"
            safe_dir.mkdir(parents=True)

            reviews_path = tmp_dir / "reviews.json"
            reviews_path.write_text("[]", encoding="utf-8")

            # (a) . / .. を挟んだ正規化バイパスを拒否し、実在 .aws/credentials を上書きさせない
            for bypass_out in (
                ".aws/./credentials",
                ".aws/sub/../credentials",
                "safe_dir/../.aws/credentials",
            ):
                with self.subTest(bypass_out=bypass_out):
                    code, _, err = _run_cli(
                        ["--input", str(reviews_path), "--cwd", str(tmp_dir), "--output", bypass_out, "--dry-run"],
                        env={},
                    )
                    self.assertEqual(code, 2)
                    self.assertIn("blocked_secret_path", err)
            self.assertEqual(aws_creds.read_text(encoding="utf-8"), "AWS_ORIGINAL_CONTENT\n")

            # (b) _write_utf8_file 直接呼び出しでも正規化後の機密パスへの書き込みを遮断する
            with self.assertRaises(td.TriageError) as ctx:
                td._write_utf8_file(tmp_dir / ".aws" / "." / "credentials", "overwritten")
            self.assertEqual(ctx.exception.code, "blocked_secret_path")
            self.assertEqual(aws_creds.read_text(encoding="utf-8"), "AWS_ORIGINAL_CONTENT\n")

            # (c) .aws 配下をカレントディレクトリにした場合の --cwd . と相対パス読み書きを拒否する
            prev_cwd = os.getcwd()
            try:
                os.chdir(aws_dir)
                code_cwd, _, err_cwd = _run_cli(
                    ["--input", str(reviews_path), "--cwd", ".", "--dry-run"],
                    env={},
                )
                self.assertEqual(code_cwd, 2)
                self.assertIn("blocked_secret_path", err_cwd)

                for rel_out in ("credentials", "out.json"):
                    code_rel, _, err_rel = _run_cli(
                        ["--input", str(reviews_path), "--output", rel_out, "--dry-run"],
                        env={},
                    )
                    self.assertEqual(code_rel, 2)
                    self.assertIn("blocked_secret_path", err_rel)
                self.assertEqual(aws_creds.read_text(encoding="utf-8"), "AWS_ORIGINAL_CONTENT\n")
                self.assertFalse((aws_dir / "out.json").exists())

                # (d) .env.local 配下をカレントディレクトリにした場合の --cwd . と相対パス読み書きを拒否する
                os.chdir(env_local_dir)
                code_env_cwd, _, err_env_cwd = _run_cli(
                    ["--input", str(reviews_path), "--cwd", ".", "--dry-run"],
                    env={},
                )
                self.assertEqual(code_env_cwd, 2)
                self.assertIn("secret_env_file", err_env_cwd)

                code_env_out, _, err_env_out = _run_cli(
                    ["--input", str(reviews_path), "--output", "out.json", "--dry-run"],
                    env={},
                )
                self.assertEqual(code_env_out, 2)
                self.assertIn("secret_env_file", err_env_out)
                self.assertFalse((env_local_dir / "out.json").exists())

                code_env_in, _, err_env_in = _run_cli(
                    ["--input", "out.json", "--dry-run"],
                    env={},
                )
                self.assertEqual(code_env_in, 2)
                self.assertIn("secret_env_file", err_env_in)
            finally:
                os.chdir(prev_cwd)

            # (e) .. を介した結合後パスおよび機密配下サブディレクトリへの --cwd 指定を拒否する
            code_sub_cwd, _, err_sub_cwd = _run_cli(
                ["--input", str(reviews_path), "--cwd", str(aws_dir / "sub"), "--dry-run"],
                env={},
            )
            self.assertEqual(code_sub_cwd, 2)
            self.assertIn("blocked_secret_path", err_sub_cwd)

            code_dotdot_aws, _, err_dotdot_aws = _run_cli(
                ["--input", str(reviews_path), "--cwd", str(safe_dir), "--output", "../.aws/credentials", "--dry-run"],
                env={},
            )
            self.assertEqual(code_dotdot_aws, 2)
            self.assertIn("blocked_secret_path", err_dotdot_aws)
            self.assertEqual(aws_creds.read_text(encoding="utf-8"), "AWS_ORIGINAL_CONTENT\n")

            code_dotdot_env, _, err_dotdot_env = _run_cli(
                ["--input", str(reviews_path), "--cwd", str(safe_dir), "--output", "../.env.local/out.json", "--dry-run"],
                env={},
            )
            self.assertEqual(code_dotdot_env, 2)
            self.assertIn("secret_env_file", err_dotdot_env)

    def test_P3_22_rejects_output_colliding_with_input_or_pr_json(self) -> None:
        """P3-22: --output が --input または --pr-json と同一ファイル（相対表現含む）のとき書き込み前に exit 2 で拒否する。"""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            reviews_path = tmp_dir / "reviews.json"
            pr_path = tmp_dir / "pr.json"
            reviews_raw = json.dumps([_make_sample_items()[0]], ensure_ascii=False)
            pr_raw = json.dumps({"reviews": []}, ensure_ascii=False)
            reviews_path.write_text(reviews_raw, encoding="utf-8")
            pr_path.write_text(pr_raw, encoding="utf-8")

            for argv in (
                ["--input", str(reviews_path), "--output", str(reviews_path), "--dry-run"],
                ["--input", "reviews.json", "--cwd", str(tmp_dir), "--output", "./reviews.json", "--dry-run"],
                ["--input", str(reviews_path), "--pr-json", str(pr_path), "--output", str(pr_path), "--dry-run"],
                ["--input", "reviews.json", "--pr-json", "pr.json", "--cwd", str(tmp_dir), "--output", "./pr.json", "--dry-run"],
            ):
                with self.subTest(argv=argv):
                    code, out, err = _run_cli(argv, env={})
                    self.assertEqual(code, 2)
                    self.assertEqual(out, "")
                    self.assertIn("output_overwrites_input", err)

            self.assertEqual(reviews_path.read_text(encoding="utf-8"), reviews_raw)
            self.assertEqual(pr_path.read_text(encoding="utf-8"), pr_raw)

    def test_P3_23_outdated_thread_without_current_line_omits_head_snippet(self) -> None:
        """P3-23: isOutdated=True かつ line=None の古いスレッドでは現行 HEAD のコード抜粋を省略し、旧行番号を注記する。"""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            repo_dir = tmp_dir / "repo"
            (repo_dir / "src").mkdir(parents=True)
            app_lines = [f"curr_line_{i:02d} = {i}" for i in range(1, 41)]
            (repo_dir / "src" / "app.py").write_text("\n".join(app_lines) + "\n", encoding="utf-8")
            subprocess.run(["git", "init", str(repo_dir)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_dir), "config", "user.name", "Test"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_dir), "config", "user.email", "t@example.com"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_dir), "add", "src/app.py"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_dir), "commit", "-m", "init app"], check=True, capture_output=True)
            head_sha = subprocess.run(
                ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()

            status_path = tmp_dir / "status.json"
            status_path.write_text(
                json.dumps(
                    {
                        "pr": {"headRefOid": head_sha},
                        "review_threads": {
                            "unresolved": [
                                {
                                    "id": "T_OUTDATED_NULL",
                                    "isOutdated": True,
                                    "path": "src/app.py",
                                    "line": None,
                                    "originalLine": 25,
                                    "comments": [{"author": {"login": "bot"}, "body": "Old line 25 finding"}],
                                },
                                {
                                    "id": "T_ACTIVE_LINE",
                                    "isOutdated": False,
                                    "path": "src/app.py",
                                    "line": 10,
                                    "originalLine": 10,
                                    "comments": [{"author": {"login": "bot"}, "body": "Current line 10 finding"}],
                                },
                            ]
                        },
                    }
                ),
                encoding="utf-8",
            )

            code, out, err = _run_cli(["--input", str(status_path), "--cwd", str(repo_dir), "--dry-run"], env={})
            self.assertEqual(code, 0, msg=err)
            report = json.loads(out)
            by_id = {it["id"]: it for it in report["items"]}

            outdated_entry = by_id["T_OUTDATED_NULL"]
            self.assertIsNone(outdated_entry["line"])
            outdated_text = outdated_entry["payload"]["input"][0]["text"]
            self.assertNotIn("Code Snippet:", outdated_text)
            self.assertNotIn("curr_line_25", outdated_text)
            self.assertIn("[outdated: originalLine=25", outdated_text)

            active_entry = by_id["T_ACTIVE_LINE"]
            self.assertEqual(active_entry["line"], 10)
            active_text = active_entry["payload"]["input"][0]["text"]
            self.assertIn("Code Snippet:", active_text)
            self.assertIn("curr_line_10 = 10", active_text)

    def test_P3_24_long_auto_snippet_truncates_after_secret_scan_without_blocking_other_items(self) -> None:
        """P3-24: 長大コード行の自動スニペットは全文を秘密情報検査したうえで --max-chars へ収容し、他項目の処理を止めない。"""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            repo_dir = tmp_dir / "repo"
            (repo_dir / "src").mkdir(parents=True)
            minified_line = "var a=" + "+".join(["1"] * 30_000) + ";"
            (repo_dir / "src" / "bundle.min.js").write_text(minified_line + "\n", encoding="utf-8")
            (repo_dir / "src" / "normal.py").write_text("NORMAL_CODE = 1\n", encoding="utf-8")

            subprocess.run(["git", "init", str(repo_dir)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_dir), "config", "user.name", "Test"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_dir), "config", "user.email", "t@example.com"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_dir), "add", "src/bundle.min.js", "src/normal.py"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_dir), "commit", "-m", "add bundle and normal"], check=True, capture_output=True)
            sha_ok = subprocess.run(
                ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()

            status_ok = tmp_dir / "status_long.json"
            status_ok.write_text(
                json.dumps(
                    {
                        "pr": {"headRefOid": sha_ok},
                        "review_threads": {
                            "unresolved": [
                                {"id": "T_MINIFIED", "path": "src/bundle.min.js", "line": 1, "comments": [{"body": "Check minified line"}]},
                                {"id": "T_NORMAL", "path": "src/normal.py", "line": 1, "comments": [{"body": "Check normal file"}]},
                            ]
                        },
                    }
                ),
                encoding="utf-8",
            )
            code, out, err = _run_cli(["--input", str(status_ok), "--cwd", str(repo_dir), "--dry-run"], env={})
            self.assertEqual(code, 0, msg=err)
            report = json.loads(out)
            self.assertEqual(report["item_count"], 2)
            by_id = {it["id"]: it["payload"]["input"][0]["text"] for it in report["items"]}
            self.assertLessEqual(len(by_id["T_MINIFIED"]), td.DEFAULT_MAX_CHARS)
            self.assertIn("[truncated to fit --max-chars]", by_id["T_MINIFIED"])
            self.assertIn("NORMAL_CODE = 1", by_id["T_NORMAL"])

            # 切り詰め境界の後ろ（55,000 文字以降）に秘密トークンがある場合でも切り詰め前に secret_detected で遮断される
            late_secret = "ghp_" + ("Q" * 30)
            (repo_dir / "src" / "bundle_secret.min.js").write_text(
                ("x" * 55_000) + f'"{late_secret}"\n',
                encoding="utf-8",
            )
            subprocess.run(["git", "-C", str(repo_dir), "add", "src/bundle_secret.min.js"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_dir), "commit", "-m", "add late secret"], check=True, capture_output=True)
            sha_sec = subprocess.run(
                ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            status_sec = tmp_dir / "status_sec.json"
            status_sec.write_text(
                json.dumps(
                    {
                        "pr": {"headRefOid": sha_sec},
                        "review_threads": {
                            "unresolved": [
                                {"id": "T_LATE_SECRET", "path": "src/bundle_secret.min.js", "line": 1, "comments": [{"body": "Check"}]}
                            ]
                        },
                    }
                ),
                encoding="utf-8",
            )
            code_sec, out_sec, err_sec = _run_cli(["--input", str(status_sec), "--cwd", str(repo_dir), "--dry-run"], env={})
            self.assertEqual(code_sec, 2)
            self.assertEqual(out_sec, "")
            self.assertIn("secret_detected", err_sec)
            self.assertNotIn(late_secret, err_sec)

    def test_P3_25_long_preceding_line_preserves_target_line_in_snippet_budget(self) -> None:
        """P3-25: 対象行より前に長い行があっても対象行を優先保持し、切り詰め前に全文へ秘密情報検査を行う。"""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            repo_dir = tmp_dir / "repo"
            (repo_dir / "src").mkdir(parents=True)
            long_first_line = "const gen = '" + ("a" * 55_000) + "';"
            target_line_code = "def target_review_line(): return 42"
            after_line_code = "after_line = True"
            (repo_dir / "src" / "gen.js").write_text(
                f"{long_first_line}\n{target_line_code}\n{after_line_code}\n",
                encoding="utf-8",
            )

            subprocess.run(["git", "init", str(repo_dir)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_dir), "config", "user.name", "Test"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_dir), "config", "user.email", "t@example.com"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_dir), "add", "src/gen.js"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_dir), "commit", "-m", "add generated file"], check=True, capture_output=True)
            sha_ok = subprocess.run(
                ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()

            status_ok = tmp_dir / "status_p3_25.json"
            status_ok.write_text(
                json.dumps(
                    {
                        "pr": {"headRefOid": sha_ok},
                        "review_threads": {
                            "unresolved": [
                                {"id": "T_TARGET_LINE2", "path": "src/gen.js", "line": 2, "comments": [{"body": "Check line 2"}]}
                            ]
                        },
                    }
                ),
                encoding="utf-8",
            )
            code, out, err = _run_cli(["--input", str(status_ok), "--cwd", str(repo_dir), "--dry-run"], env={})
            self.assertEqual(code, 0, msg=err)
            report = json.loads(out)
            text = report["items"][0]["payload"]["input"][0]["text"]
            self.assertLessEqual(len(text), td.DEFAULT_MAX_CHARS)
            self.assertIn("2: def target_review_line(): return 42", text)
            self.assertIn("3: after_line = True", text)
            self.assertIn("... [truncated to fit --max-chars]", text)

            # 省略される前方巨大行の中に秘密トークンがあっても切り詰め前に secret_detected で遮断される
            hidden_secret = "ghp_" + ("K" * 30)
            (repo_dir / "src" / "gen_sec.js").write_text(
                f"const s = '{hidden_secret}' + '" + ("b" * 55_000) + "';\n" + f"{target_line_code}\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "-C", str(repo_dir), "add", "src/gen_sec.js"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_dir), "commit", "-m", "add secret in line 1"], check=True, capture_output=True)
            sha_sec = subprocess.run(
                ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            status_sec = tmp_dir / "status_p3_25_sec.json"
            status_sec.write_text(
                json.dumps(
                    {
                        "pr": {"headRefOid": sha_sec},
                        "review_threads": {
                            "unresolved": [
                                {"id": "T_LINE1_SEC", "path": "src/gen_sec.js", "line": 2, "comments": [{"body": "Check line 2"}]}
                            ]
                        },
                    }
                ),
                encoding="utf-8",
            )
            c_sec, o_sec, e_sec = _run_cli(["--input", str(status_sec), "--cwd", str(repo_dir), "--dry-run"], env={})
            self.assertEqual(c_sec, 2)
            self.assertEqual(o_sec, "")
            self.assertIn("secret_detected", e_sec)
            self.assertNotIn(hidden_secret, e_sec)


if __name__ == "__main__":
    unittest.main()
