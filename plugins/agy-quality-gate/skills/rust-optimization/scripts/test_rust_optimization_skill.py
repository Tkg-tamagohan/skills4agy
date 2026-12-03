"""rust-optimization スキル固有の契約を検証する単体テスト (RO-01〜RO-05)。"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parent.parent
SKILL_MD = SKILL_DIR / "SKILL.md"
REFERENCES_DIR = SKILL_DIR / "references"

REFERENCE_LINK_RE = re.compile(r"\[[^\]]+\]\((references/[a-z0-9-]+\.md)\)")
FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")


def parse_frontmatter(text: str) -> tuple[dict[str, str], str]:
    """先頭の --- 区切り frontmatter を解析し、単一行キーと本文を返す。"""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        raise AssertionError("SKILL.md must start with '---' frontmatter delimiter")

    end_index: int | None = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_index = idx
            break

    if end_index is None:
        raise AssertionError("SKILL.md frontmatter closing '---' delimiter is missing")

    frontmatter: dict[str, str] = {}
    for line in lines[1:end_index]:
        if not line.strip():
            continue
        if line[0].isspace():
            raise AssertionError(f"Unexpected multiline frontmatter continuation: {line!r}")
        if ":" not in line:
            raise AssertionError(f"Malformed frontmatter line: {line!r}")
        key, value = line.split(":", 1)
        key = key.strip()
        value = value.strip()
        if value in {"|", ">", "|-", ">-", "|+", ">+"}:
            raise AssertionError(f"Multiline YAML block scalar is not allowed for {key!r}")
        frontmatter[key] = value

    body = "\n".join(lines[end_index + 1 :])
    return frontmatter, body


def strip_fenced_code_blocks(text: str) -> str:
    """フェンスコードブロック内の行を除いた本文を返す。"""
    kept: list[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0

    for line in text.splitlines():
        match = FENCE_RE.match(line)
        if not in_fence:
            if match:
                token = match.group(1)
                in_fence = True
                fence_char = token[0]
                fence_len = len(token)
            else:
                kept.append(line)
        else:
            if match:
                token = match.group(1)
                if token[0] == fence_char and len(token) >= fence_len:
                    in_fence = False
                    fence_char = ""
                    fence_len = 0
    return "\n".join(kept)


class RustOptimizationSkillTest(unittest.TestCase):
    """rust-optimization スキルの契約テスト。"""

    @classmethod
    def setUpClass(cls) -> None:
        cls.skill_text = SKILL_MD.read_text(encoding="utf-8")
        cls.frontmatter, cls.body = parse_frontmatter(cls.skill_text)

    def test_ro_01_frontmatter_name_and_description_length(self) -> None:
        """RO-01: name 一致および単一行 description の文字数範囲 (1〜250) を検証する。"""
        self.assertEqual(self.frontmatter.get("name"), "rust-optimization")
        description = self.frontmatter.get("description", "").strip()
        self.assertTrue(description, "description must be non-empty")
        self.assertNotIn("\n", description)
        self.assertGreaterEqual(len(description), 1)
        self.assertLessEqual(len(description), 250)

    def test_ro_02_description_triggers_and_delegations(self) -> None:
        """RO-02: description に必須トリガー語と委譲先がすべて含まれることを検証する。"""
        description = self.frontmatter.get("description", "")
        required_tokens = [
            "Rust",
            "パフォーマンス",
            "clone",
            "unwrap",
            "clippy",
            "cargo build --timings",
            "criterion",
            "flamegraph",
            "rust-release-distribution",
            "systems-pre-pr-audit",
            "invariant-gate",
        ]
        for token in required_tokens:
            with self.subTest(token=token):
                self.assertIn(token, description)

    def test_ro_03_required_section_headings(self) -> None:
        """RO-03: SKILL.md 本文に必須見出しが存在することを検証する。"""
        body_without_fences = strip_fenced_code_blocks(self.body)
        headings = {line.strip() for line in body_without_fences.splitlines() if line.startswith("## ")}
        self.assertIn("## 責任範囲の境界", headings)
        self.assertIn("## 段階的参照", headings)

    def test_ro_04_reference_links_match_existing_non_empty_files(self) -> None:
        """RO-04: フェンス外リンク集合、期待 4 ファイル集合、実在 .md 集合の完全一致と非空を検証する。"""
        expected = {
            "references/memory-and-alloc.md",
            "references/build-and-profiles.md",
            "references/clippy-policy.md",
            "references/two-stage-verification.md",
        }
        body_without_fences = strip_fenced_code_blocks(self.body)
        extracted = set(REFERENCE_LINK_RE.findall(body_without_fences))
        self.assertEqual(extracted, expected)

        actual_files = {
            f"references/{path.name}"
            for path in REFERENCES_DIR.glob("*.md")
            if path.is_file()
        }
        self.assertEqual(actual_files, expected)

        for rel_path in sorted(expected):
            target = SKILL_DIR / rel_path
            with self.subTest(reference=rel_path):
                self.assertTrue(target.is_file(), f"Missing reference file: {rel_path}")
                content = target.read_text(encoding="utf-8").strip()
                self.assertTrue(content, f"Reference file must not be empty: {rel_path}")

    def test_ro_05_reference_files_contain_required_terms(self) -> None:
        """RO-05: 各リファレンスファイルが必須語をすべて含むことを検証する。"""
        required_by_file = {
            "memory-and-alloc.md": ["with_capacity", "Cow", "SmallVec", "mem::take"],
            "build-and-profiles.md": ["--timings", "codegen-units", "CARGO_TARGET_DIR"],
            "clippy-policy.md": ["unwrap_used", "#[expect", "// SAFETY:"],
            "two-stage-verification.md": [
                "opt_oracle",
                "opt-oracle:begin",
                "proptest",
                "llvm-mca",
                "kani::proof",
            ],
        }
        for filename, terms in required_by_file.items():
            content = (REFERENCES_DIR / filename).read_text(encoding="utf-8")
            for term in terms:
                with self.subTest(file=filename, term=term):
                    self.assertIn(term, content)


if __name__ == "__main__":
    unittest.main()
