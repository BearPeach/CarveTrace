"""Run from the source directory with 'python -m unittest -v'."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import demo


class CarvingTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = self.root / "input.raw"
        self.output = self.root / "run"

    def invoke(self, *options, success=True):
        result = subprocess.run(
            [sys.executable, str(Path(__file__).with_name("carvetrace.py")),
             str(self.source), str(self.output), *options],
            capture_output=True, text=True,
        )
        if not success:
            self.assertNotEqual(result.returncode, 0)
            return
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads((self.output / "manifest.json").read_text(encoding="utf-8"))

    def test_labeled_experiment(self):
        result = demo.run_demo(self.root / "demo")
        self.assertTrue(result["passed"])
        self.assertEqual(result["carvetrace"], dict(tp=4, fp=0, fn=0, precision=1.0, recall=1.0))
        baseline = result["first_footer_baseline"]
        self.assertEqual((baseline["tp"], baseline["fp"], baseline["fn"]), (3, 4, 1))

    def test_empty_input(self):
        self.source.write_bytes(b"")
        result = self.invoke()
        self.assertEqual(result["evidence"]["sha256"], demo.sha(b""))
        self.assertEqual(result["recovered"], [])
        self.assertEqual(result["rejected"], [])

    def test_rejected_outer_candidate_does_not_hide_valid_inner_png(self):
        prefix = demo.PNG + bytes.fromhex("7FFFFFFF") + b"IHDR"
        obj = demo.make_png(44)
        self.source.write_bytes(prefix + obj)
        result = self.invoke()
        self.assertEqual([r["start"] for r in result["rejected"]], [0])
        self.assertEqual([r["start"] for r in result["recovered"]], [len(prefix)])
        self.assertEqual((self.output / result["recovered"][0]["file"]).read_bytes(), obj)

    def test_preexisting_output_is_preserved(self):
        self.source.write_bytes(demo.BASELINE)
        self.output.mkdir()
        marker = self.output / "manifest.json"
        marker.write_bytes(b"prior examination")
        self.invoke(success=False)
        self.assertEqual(marker.read_bytes(), b"prior examination")
        self.assertEqual(list(self.output.iterdir()), [marker])

    def test_maximum_candidate_size(self):
        small = demo.make_png(16)
        metadata = demo.chunk(b"tEXt", b"Comment\x00" + b"a" * (1024 * 1024))
        large = small[:33] + metadata + small[33:]
        self.source.write_bytes(large + small)
        limited = self.invoke("--max-mib", "1")
        self.assertEqual([r["start"] for r in limited["rejected"]], [0])
        self.assertEqual([r["start"] for r in limited["recovered"]], [len(large)])
        self.output = self.root / "larger-limit"
        relaxed = self.invoke("--max-mib", "2")
        self.assertEqual([r["size"] for r in relaxed["recovered"]], [len(large), len(small)])

    def test_invalid_limit(self):
        self.source.write_bytes(demo.BASELINE)
        self.invoke("--max-mib", "0", success=False)
        self.assertFalse(self.output.exists())

    def test_jpeg_without_eoi(self):
        self.source.write_bytes(demo.BASELINE[:-2])
        result = self.invoke()
        self.assertEqual(result["recovered"], [])
        self.assertEqual([r["start"] for r in result["rejected"]], [0])

    def test_indexed_png_needs_a_palette(self):
        png = demo.make_png(25)
        header = bytearray(png[16:29])
        header[9] = 3  # indexed color
        self.source.write_bytes(demo.PNG + demo.chunk(b"IHDR", bytes(header)) + png[33:])
        result = self.invoke()
        self.assertEqual(result["recovered"], [])
        self.assertEqual([r["start"] for r in result["rejected"]], [0])


if __name__ == "__main__":
    unittest.main()
