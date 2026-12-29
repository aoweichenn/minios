import json
from pathlib import Path
import tempfile
import unittest

from gen_compdb import build_entries, publish


class CompilationDatabaseTests(unittest.TestCase):
    def test_relative_absolute_and_quoted_flags(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "user").mkdir()
            user = root / "user/app.cpp"
            user.touch()
            (root / "boot.cpp").touch()
            entries = build_entries(root, "clang++", '-I"kernel api" -MMD -MP', "-Iuser", ["boot.cpp", user])
            self.assertEqual(entries[0]["arguments"][1:-2], ["-Ikernel api"])
            self.assertEqual(entries[1]["arguments"][1:-2], ["-Iuser"])
            with self.assertRaises(ValueError):
                build_entries(root, "clang++", "", "", ["user/app.cpp", user])

    def test_failed_serialization_preserves_previous_database(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "compile_commands.json"
            publish(db, [{"file": "old.cpp"}])
            with self.assertRaises(TypeError):
                publish(db, [object()])
            self.assertEqual(json.loads(db.read_text()), [{"file": "old.cpp"}])
            self.assertEqual(list(db.parent.iterdir()), [db])
