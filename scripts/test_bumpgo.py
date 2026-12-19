import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import bumpgo


class BumpGoTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.alpine = ("3.25", "sha256:" + "c" * 64)
        self.go = ("1.27.5", "sha256:" + "b" * 64)
        (self.root / "go.mod").write_text("module example.test/app\n\ngo 1.27.4\n")
        (self.root / "go.sum").write_text("existing checksums\n")
        (self.root / "Dockerfile").write_text("FROM alpine:3.24 AS build\n\nFROM scratch\n")
        (self.root / "Dockerfile.local").write_text(
            "# Go 1.27.4; update with make bumpgo.\n"
            f"FROM golang:1.27.4-alpine@sha256:{'a' * 64} AS build\n\nFROM scratch\n"
        )
        self.current = bumpgo.current_versions(self.root)

    def test_update_both(self):
        with patch.object(subprocess, "run") as tidy:
            bumpgo.apply_update(self.root, self.current, self.go, self.alpine)
        tidy.assert_called_once_with(["go", "mod", "tidy"], cwd=self.root, check=True)
        self.assertEqual(bumpgo.current_versions(self.root), ("1.27.5", "1.27.5", self.alpine))
        self.assertNotIn("toolchain", (self.root / "go.mod").read_text())
        local = (self.root / "Dockerfile.local").read_text()
        self.assertIn("# Go 1.27.5; update with make bumpgo.", local)
        self.assertIn(f"FROM golang:1.27.5-alpine@{self.go[1]} AS build", local)
        self.assertIn("FROM scratch", local)

    def test_alpine_only(self):
        with patch.object(subprocess, "run") as tidy:
            bumpgo.apply_update(self.root, self.current, None, self.alpine)
        tidy.assert_not_called()
        self.assertEqual(bumpgo.current_versions(self.root), ("1.27.4", "1.27.4", self.alpine))

    def test_alpine_tags(self):
        tags = ["edge", "latest", "3.9", "3.24", "3.25", "3.25.1", "3.26-rc1", "3.26"]
        with patch.object(bumpgo, "fetch_json", side_effect=[{"token": "token"}, {"tags": tags}]):
            with patch.object(bumpgo, "image_digest", return_value=self.alpine[1]):
                updates = bumpgo.alpine_updates("3.24", self.alpine[1])
                self.assertEqual([tag for tag, _ in updates], ["3.26", "3.25"])

    def test_refresh_alpine_digest(self):
        tag, digest = self.alpine
        for pinned in (None, "sha256:" + "a" * 64, digest):
            with patch.object(bumpgo, "fetch_json", side_effect=[{"token": "token"}, {"tags": [tag]}]):
                with patch.object(bumpgo, "image_digest", return_value=digest) as lookup:
                    updates = bumpgo.alpine_updates(tag, pinned)
                    lookup.assert_called_once_with("alpine", tag, "token")
                    self.assertEqual(updates, [] if pinned == digest else [self.alpine])

    def test_sync_mismatched_versions_without_downgrade(self):
        releases = [{"stable": True, "version": "go" + v} for v in ("1.27.3", "1.27.4", "1.27.5")]
        with patch.object(bumpgo, "fetch_json", return_value=releases):
            for versions in [("1.27.4", "1.27.5"), ("1.27.5", "1.27.4")]:
                self.assertEqual(bumpgo.stable_versions(*versions), ["1.27.5"])
            self.assertEqual(bumpgo.stable_versions("1.27.5", "1.27.5"), [])

    def test_cancel_after_go_selection(self):
        with patch.object(bumpgo, "ROOT", self.root), \
             patch.object(bumpgo, "available_updates", return_value=[self.go]), \
             patch.object(bumpgo, "alpine_updates", return_value=[self.alpine]), \
             patch("builtins.input", side_effect=["", "q"]), \
             patch.object(bumpgo, "apply_update") as apply:
            self.assertEqual(bumpgo.main(), 0)
            apply.assert_not_called()

    def test_tidy_failure_restores_all_files(self):
        before = {path: path.read_bytes() for path in self.root.iterdir()}

        def failed_tidy(*args, **kwargs):
            (self.root / "go.sum").write_text("changed\n")
            raise subprocess.CalledProcessError(1, args[0])

        with patch.object(subprocess, "run", side_effect=failed_tidy):
            with self.assertRaises(subprocess.CalledProcessError):
                bumpgo.apply_update(self.root, self.current, self.go, self.alpine)
        self.assertEqual(before, {path: path.read_bytes() for path in self.root.iterdir()})


if __name__ == "__main__":
    unittest.main()
