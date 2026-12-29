"""按当前分支检查课号、实验入口和仓库内的相对链接。"""
from pathlib import Path
import re
import unittest
from urllib.parse import unquote, urlsplit

from lesson import MINIOS_TEST_COURSE_LESSON_ID


class CourseDocs(unittest.TestCase):
    def test_workshop_matches_branch(self):
        root = Path(__file__).resolve().parents[1]
        lesson = f"第 {MINIOS_TEST_COURSE_LESSON_ID:02} 课"
        readme = (root / "README.md").read_text()
        workshop = (root / "docs/workshop.md").read_text()
        self.assertIn(lesson, readme.splitlines()[0])
        self.assertIn(lesson, workshop.splitlines()[0])
        self.assertIn("](docs/workshop.md)", readme)
        self.assertIn("](workshop.md)", (root / "docs/subsystems.md").read_text())
        self.assertIn("make ", workshop)

    def test_markdown_file_links(self):
        root = Path(__file__).resolve().parents[1]
        for page in [root / "README.md", *(root / "docs").rglob("*.md")]:
            for link in re.findall(r"\]\(([^)]+)\)", page.read_text()):
                url = urlsplit(link)
                if url.scheme or not url.path:
                    continue
                if url.path.startswith("/"):
                    continue
                with self.subTest(page=page.relative_to(root), link=link):
                    target = (page.parent / unquote(url.path)).resolve()
                    self.assertTrue(target.is_relative_to(root) and target.exists())
