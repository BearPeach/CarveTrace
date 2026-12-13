"""Verification tests use their own evidence, manifest and SHA-256 oracle."""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from pathlib import Path

import demo
import verify


class VerificationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.image = self.root / "evidence.raw"
        self.folder = self.root / "carved"
        self.folder.mkdir()
        self.manifest_file = self.folder / "manifest.json"
        png = demo.make_png(12)
        jpeg = demo.BASELINE
        content = b"123" + png + jpeg
        self.image.write_bytes(content)
        self.rows = []
        for start, data, fmt in ((3, png, "PNG"), (3 + len(png), jpeg, "JPEG")):
            name = f"{start:016x}" + (".png" if fmt == "PNG" else ".jpg")
            (self.folder / name).write_bytes(data)
            self.rows.append(dict(start=start, size=len(data), end_exclusive=start + len(data),
                                  file=name, format=fmt, sha256=sha256(data).hexdigest()))
        self.manifest = dict(tool="CarveTrace", version="1.0", recovered=self.rows, rejected=[],
                             evidence=dict(name=self.image.name, size=len(content),
                                           sha256=sha256(content).hexdigest()))
        self.save()

    def save(self):
        self.manifest_file.write_text(json.dumps(self.manifest), encoding="utf-8")

    def check(self):
        return verify.verify(self.image, self.folder)

    def test_v1_adjacent_ranges_and_extra_report(self):
        self.manifest["report_version"] = 2
        self.rows.reverse()
        self.save()
        (self.folder / "report.html").write_text("case report")
        (self.folder / "report-image.png").write_bytes(demo.make_png(80))
        self.assertEqual(self.check(), (self.manifest["evidence"]["sha256"], 2))

    def test_changed_image(self):
        original = self.image.read_bytes()
        self.image.write_bytes(b"X" + original[1:])
        with self.assertRaisesRegex(ValueError, "evidence SHA-256 mismatch"):
            self.check()
        self.image.write_bytes(original[:-1])
        with self.assertRaisesRegex(ValueError, "evidence size mismatch"):
            self.check()

    def test_changed_recovery_even_with_matching_manifest_digest(self):
        row = self.rows[0]
        path = self.folder / row["file"]
        changed = bytearray(path.read_bytes())
        changed[55] ^= 1
        row["sha256"] = sha256(changed).hexdigest()
        self.save()
        path.write_bytes(changed)
        with self.assertRaisesRegex(ValueError, "bytes differ"):
            self.check()

    def test_missing_file_and_unlisted_recovery(self):
        name = self.rows[0]["file"]
        path = self.folder / name
        data = path.read_bytes()
        path.unlink()
        with self.assertRaises(FileNotFoundError):
            self.check()
        path.write_bytes(data)
        del self.rows[0]
        self.save()
        with self.assertRaisesRegex(ValueError, "unlisted"):
            self.check()

    def test_range_metadata(self):
        row = self.rows[0]
        for key, value in (("size", False), ("size", -2), ("end_exclusive", self.image.stat().st_size + 1),
                           ("start", -1), ("sha256", "f" * 64), ("format", "JPEG")):
            with self.subTest(key=key, value=value):
                saved = row[key]
                row[key] = value
                self.save()
                with self.assertRaises(ValueError):
                    self.check()
                row[key] = saved

    def test_overlap(self):
        self.rows[0]["end_exclusive"] += 1
        self.rows[0]["size"] += 1
        self.save()
        with self.assertRaisesRegex(ValueError, "overlapping"):
            self.check()

    def test_extension_does_not_prove_format(self):
        row = self.rows[0]
        old = self.folder / row["file"]
        row.update(format="JPEG", file=f"{row['start']:016x}.jpg")
        old.rename(self.folder / row["file"])
        self.save()
        with self.assertRaisesRegex(ValueError, "format signature mismatch"):
            self.check()

    def test_path_escape(self):
        for name in ("../outside.png", r"..\outside.png", str(self.image.resolve()), "child/data.png"):
            with self.subTest(name=name):
                self.rows[0]["file"] = name
                self.save()
                with self.assertRaisesRegex(ValueError, "expected filename"):
                    self.check()

    def test_symlink_or_windows_junction(self):
        path = self.folder / self.rows[0]["file"]
        target = self.root / "outside.png"
        path.rename(target)
        try:
            path.symlink_to(target)
        except (NotImplementedError, OSError) as exc:
            if os.name != "nt":
                self.skipTest(f"symlink unavailable: {exc}")
            # Windows often restricts symlink creation. A real NTFS junction
            # exercises rejection of redirected paths without that privilege.
            import _winapi
            destination = self.root / "outside-directory"
            destination.mkdir()
            _winapi.CreateJunction(str(destination), str(path))
        with self.assertRaisesRegex(ValueError, "link"):
            self.check()

    def test_cli_status_and_read_only_behavior(self):
        before = {p.name: p.read_bytes() for p in self.folder.iterdir()}
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            self.assertEqual(verify.main([str(self.image), str(self.folder)]), 0)
        self.assertIn("Verified 2", stdout.getvalue())
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.folder.iterdir()})
        self.manifest_file.write_text("{", encoding="utf-8")
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            self.assertNotEqual(verify.main([str(self.image), str(self.folder)]), 0)
        self.assertIn("Verification failed", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
