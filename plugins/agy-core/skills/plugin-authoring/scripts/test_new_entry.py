"""new_entry.py の回帰テスト

テストケースの ID 採番と報告は rule `test-conventions` に従う。
ID は NE-<連番>。

fixture として一時ディレクトリにマルチプラグイン構成(plugins/agy-core、
plugins/agy-spec-writing、README.md)を作り、git タグ `base` を
バンプ判定の基準にする。

実行: `python3 test_new_entry.py`(同ディレクトリから)
"""

import contextlib
import io
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import new_entry

SKILL_DIR = Path(__file__).resolve().parents[1]

README_FIXTURE = """# test monorepo

## 収録内容

### agy-core

#### ルール

| ルール | 読み込まれる状況 |
| --- | --- |
| `aaa-rule` | 説明A |
| `bbb-rule` | 説明B(ファイルなし) |
| `zzz-rule` | 説明Z |

#### スキル

| スキル | 内容 |
| --- | --- |
| `aaa-skill` | 説明A |

### agy-spec-writing

#### スキル

| スキル | 内容 |
| --- | --- |
| `spec-skill` | 説明S |
"""


def make_fixture(*, init_git: bool = True) -> Path:
    """最小のマルチプラグイン構成を持つ一時リポジトリを作り、必要なら base タグを打つ"""
    root = Path(tempfile.mkdtemp(prefix="new-entry-test-"))
    core = root / "plugins" / "agy-core"
    (core / "rules").mkdir(parents=True)
    (core / "skills" / "aaa-skill").mkdir(parents=True)
    (core / "rules" / "aaa-rule.md").write_text("# fixture\n", encoding="utf-8")
    (core / "rules" / "zzz-rule.md").write_text("# fixture\n", encoding="utf-8")
    (core / "skills" / "aaa-skill" / "SKILL.md").write_text("# fixture\n", encoding="utf-8")
    (core / "plugin.json").write_text(
        json.dumps(
            {"name": "agy-core", "version": "1.2.3", "description": "test"},
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    spec = root / "plugins" / "agy-spec-writing"
    (spec / "skills" / "spec-skill").mkdir(parents=True)
    (spec / "skills" / "spec-skill" / "SKILL.md").write_text("# fixture\n", encoding="utf-8")
    (spec / "plugin.json").write_text(
        json.dumps(
            {"name": "agy-spec-writing", "version": "0.8.0", "description": "spec"},
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    (root / "README.md").write_text(README_FIXTURE, encoding="utf-8")
    if init_git:
        for args in (
            ["init", "-q"],
            ["config", "user.email", "test@example.com"],
            ["config", "user.name", "test"],
            ["add", "-A"],
            ["commit", "-qm", "init"],
            ["tag", "base"],
        ):
            subprocess.run(["git", *args], cwd=root, check=True, capture_output=True)
    return root


def read_version(root: Path, plugin: str = "agy-core") -> str:
    return json.loads(
        (root / "plugins" / plugin / "plugin.json").read_text(encoding="utf-8")
    )["version"]


class TestScaffoldRule(unittest.TestCase):
    """rule の scaffold(NE-01〜NE-05、NE-15、NE-16、NE-19)"""

    def setUp(self):
        self.root = make_fixture()
        self.addCleanup(shutil.rmtree, self.root, True)

    def test_ne_01_rule_ファイルと記帳が生成される(self):
        messages = new_entry.scaffold(self.root, "agy-core", "rule", "my-rule", "説明M", "base")
        dest = self.root / "plugins" / "agy-core" / "rules" / "my-rule.md"
        self.assertTrue(dest.is_file())
        self.assertIn("## 対象外", dest.read_text(encoding="utf-8"))
        self.assertEqual("1.2.4", read_version(self.root, "agy-core"))
        self.assertEqual("0.8.0", read_version(self.root, "agy-spec-writing"))
        self.assertTrue(any("my-rule" in m for m in messages))

    def test_ne_02_readme_行がアルファベット順に挿入される(self):
        new_entry.scaffold(self.root, "agy-core", "rule", "my-rule", "説明M", "base")
        lines = (self.root / "README.md").read_text(encoding="utf-8").splitlines()
        rows = [l for l in lines if l.startswith("| `")]
        rule_rows = [r for r in rows if "説明" in r]
        self.assertEqual(
            [
                "| `aaa-rule` | 説明A |",
                "| `bbb-rule` | 説明B(ファイルなし) |",
                "| `my-rule` | 説明M |",
                "| `zzz-rule` | 説明Z |",
            ],
            rule_rows[:4],
        )

    def test_ne_03_末尾への挿入(self):
        new_entry.scaffold(self.root, "agy-core", "rule", "zzzz-rule", "説明W", "base")
        lines = (self.root / "README.md").read_text(encoding="utf-8").splitlines()
        idx = lines.index("| `zzzz-rule` | 説明W |")
        self.assertEqual("| `zzz-rule` | 説明Z |", lines[idx - 1])

    def test_ne_04_命名規約違反はエラー(self):
        for bad in ("My-Rule", "my_rule", "my.rule", ""):
            with self.assertRaises(new_entry.EntryError):
                new_entry.scaffold(self.root, "agy-core", "rule", bad, "説明", "base")

    def test_ne_05_重複と別種同名はエラー(self):
        with self.assertRaises(new_entry.EntryError):
            new_entry.scaffold(self.root, "agy-core", "rule", "aaa-rule", "説明", "base")
        # rules/ 側の新規作成でも skills/aaa-skill と衝突する
        with self.assertRaises(new_entry.EntryError):
            new_entry.scaffold(self.root, "agy-core", "rule", "aaa-skill", "説明", "base")
        # 別プラグインの既存スキルとも衝突する
        with self.assertRaises(new_entry.EntryError):
            new_entry.scaffold(self.root, "agy-core", "rule", "spec-skill", "説明", "base")

    def test_ne_15_base未解決でも生成は行いversionは据え置く(self):
        messages = new_entry.scaffold(
            self.root, "agy-core", "rule", "nb-rule", "説明", "no-such-ref"
        )
        self.assertTrue((self.root / "plugins" / "agy-core" / "rules" / "nb-rule.md").is_file())
        self.assertEqual("1.2.3", read_version(self.root, "agy-core"))
        self.assertTrue(any("WARN" in m for m in messages))

    def test_ne_16_version不正なら変更を残さない(self):
        bad = {"name": "agy-core", "version": "0.2.x", "description": "t"}
        (self.root / "plugins" / "agy-core" / "plugin.json").write_text(
            json.dumps(bad, indent=2) + "\n", encoding="utf-8"
        )
        with self.assertRaises(new_entry.EntryError):
            new_entry.scaffold(self.root, "agy-core", "rule", "bad-ver", "説明", "base")
        self.assertFalse((self.root / "plugins" / "agy-core" / "rules" / "bad-ver.md").exists())
        self.assertNotIn(
            "bad-ver",
            (self.root / "README.md").read_text(encoding="utf-8"),
        )

    def test_ne_19_ルール節がないプラグインにもルールを追加できCLI必須pluginを検査する(self):
        # agy-spec-writing には #### ルール がないが自動作成して挿入できる
        new_entry.scaffold(
            self.root, "agy-spec-writing", "rule", "spec-rule", "仕様ルール", "base"
        )
        self.assertTrue(
            (self.root / "plugins" / "agy-spec-writing" / "rules" / "spec-rule.md").is_file()
        )
        readme = (self.root / "README.md").read_text(encoding="utf-8")
        self.assertIn("#### ルール", readme)
        self.assertIn("| `spec-rule` | 仕様ルール |", readme)
        self.assertEqual("0.8.1", read_version(self.root, "agy-spec-writing"))

        # CLI で --plugin 未指定は終了コード 2
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as cm:
                new_entry.main(["--root", str(self.root), "rule", "x", "--summary", "s"])
            self.assertEqual(2, cm.exception.code)


class TestScaffoldSkill(unittest.TestCase):
    """skill の scaffold(NE-06..NE-07)"""

    def setUp(self):
        self.root = make_fixture()
        self.addCleanup(shutil.rmtree, self.root, True)

    def test_ne_06_skill_の雛形に名前が入る(self):
        new_entry.scaffold(self.root, "agy-core", "skill", "my-skill", "説明M", "base")
        dest = self.root / "plugins" / "agy-core" / "skills" / "my-skill" / "SKILL.md"
        self.assertTrue(dest.is_file())
        text = dest.read_text(encoding="utf-8")
        self.assertIn("name: my-skill", text)
        self.assertNotIn("name: (ディレクトリ名", text)
        lines = (self.root / "README.md").read_text(encoding="utf-8").splitlines()
        self.assertIn("| `my-skill` | 説明M |", lines)
        self.assertEqual("1.2.4", read_version(self.root, "agy-core"))

    def test_ne_07_二度目のscaffoldでversionが二重に上がらない(self):
        new_entry.scaffold(self.root, "agy-core", "rule", "r-one", "1", "base")
        new_entry.scaffold(self.root, "agy-core", "rule", "r-two", "2", "base")
        self.assertEqual("1.2.4", read_version(self.root, "agy-core"))


class TestReadmeGuards(unittest.TestCase):
    """README・summary の入力検査(NE-08..NE-10)"""

    def setUp(self):
        self.root = make_fixture()
        self.addCleanup(shutil.rmtree, self.root, True)

    def test_ne_08_readme掲載済み名はエラー(self):
        # bbb-rule は一覧に載っているがファイルがない = README 側の重複検出を見る
        with self.assertRaises(new_entry.EntryError):
            new_entry.scaffold(self.root, "agy-core", "rule", "bbb-rule", "説明", "base")

    def test_ne_09_summaryに使えない文字はエラー(self):
        for bad in ("a|b", "a\nb", "  "):
            with self.assertRaises(new_entry.EntryError):
                new_entry.scaffold(self.root, "agy-core", "rule", "ng-rule", bad, "base")

    def test_ne_10_失敗時に中途半端な状態を残さない(self):
        with self.assertRaises(new_entry.EntryError):
            new_entry.scaffold(self.root, "agy-core", "rule", "bbb-rule", "説明", "base")
        self.assertFalse((self.root / "plugins" / "agy-core" / "rules" / "bbb-rule.md").exists())


class TestVersionBump(unittest.TestCase):
    """version バンプの差分判定(NE-11..NE-14)"""

    def setUp(self):
        self.root = make_fixture()
        self.addCleanup(shutil.rmtree, self.root, True)

    def git(self, *args):
        subprocess.run(["git", *args], cwd=self.root, check=True, capture_output=True)

    def test_ne_11_追加だけならパッチ(self):
        (self.root / "plugins" / "agy-core" / "rules" / "new-one.md").write_text(
            "# x\n", encoding="utf-8"
        )
        self.git("add", "-A")
        self.git("commit", "-qm", "add")
        msg, warn = new_entry.sync_version(self.root, "agy-core", "base")
        self.assertIsNone(warn)
        self.assertEqual("1.2.4", read_version(self.root, "agy-core"))

    def test_ne_12_削除を含むならマイナー(self):
        self.git("rm", "-q", "plugins/agy-core/rules/zzz-rule.md")
        self.git("commit", "-qm", "del")
        msg, warn = new_entry.sync_version(self.root, "agy-core", "base")
        self.assertIsNone(warn)
        self.assertEqual("1.3.0", read_version(self.root, "agy-core"))

    def test_ne_13_既に十分なバンプなら据え置く(self):
        path = self.root / "plugins" / "agy-core" / "plugin.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        data["version"] = "1.2.4"
        path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        msg, warn = new_entry.sync_version(self.root, "agy-core", "base")
        self.assertEqual("1.2.4", read_version(self.root, "agy-core"))
        self.assertIn("のまま", msg)

    def test_ne_14_base未解決はエラー(self):
        with self.assertRaises(new_entry.EntryError):
            new_entry.sync_version(self.root, "agy-core", "no-such-ref")
        self.assertEqual("1.2.3", read_version(self.root, "agy-core"))


class TestLocalNonGitPlugin(unittest.TestCase):
    """非 Git 環境(ローカルプラグイン直接編集)のバンプ動作(NE-17..NE-18)"""

    def setUp(self):
        self.root = make_fixture(init_git=False)
        self.addCleanup(shutil.rmtree, self.root, True)

    def test_ne_17_非git環境ではscaffoldでパッチバンプする(self):
        messages = new_entry.scaffold(
            self.root, "agy-core", "rule", "local-rule", "説明L", "origin/main"
        )
        self.assertTrue((self.root / "plugins" / "agy-core" / "rules" / "local-rule.md").is_file())
        self.assertEqual("1.2.4", read_version(self.root, "agy-core"))
        self.assertFalse(any("WARN" in m for m in messages))

    def test_ne_18_非git環境ではsync_versionが指定levelでバンプする(self):
        new_entry.sync_version(self.root, "agy-core", "origin/main", "patch")
        self.assertEqual("1.2.4", read_version(self.root, "agy-core"))
        new_entry.sync_version(self.root, "agy-core", "origin/main", "minor")
        self.assertEqual("1.3.0", read_version(self.root, "agy-core"))


if __name__ == "__main__":
    unittest.main()
