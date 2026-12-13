"""Compare recovery against a labeled set of Pillow images and negative controls."""

import argparse
from collections import Counter
import io
import json
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import zlib

import PIL
from PIL import Image

import demo
import verify


def make_samples():
    """Generate independent object bytes before placing them in the evidence."""
    rng = random.Random(6107)
    samples = []
    for fmt, modes in (("JPEG", ("L", "RGB")), ("PNG", ("L", "RGB", "RGBA", "LA"))):
        for mode in modes:
            for index in range(24 if fmt == "JPEG" else 12):
                width, height = 37 + 9 * index, 29 + 5 * index
                pixels = rng.randbytes(width * height * len(mode))
                with Image.frombytes(mode, (width, height), pixels) as image:
                    buf = io.BytesIO()
                    if fmt == "JPEG":
                        image.save(buf, fmt, quality=72 + index, progressive=bool(index % 2))
                    else:
                        image.save(buf, fmt, compress_level=index % 10)
                samples.append((fmt, mode, buf.getvalue(), True))
    reference_hashes = []
    for index in (0, 24, 48, 72):
        fmt, mode, data, _ = samples[index]
        reference_hashes.append(demo.sha(data))
        samples.append((fmt, "copy-" + mode, data, True))

    for index in range(5):
        png = demo.make_png(44 + index)
        header = png[:33]
        raw = zlib.decompress(png[41:-16])
        # The first three defects have correct chunk CRCs.
        failures = [
            ("invalid-zlib", b"not a zlib stream" + bytes(index)),
            ("invalid-filter", zlib.compress(bytes([5 + index]) + raw[1:])),
            ("short-scanlines", zlib.compress(raw[:-1 - index])),
        ]
        for label, stream in failures:
            samples.append(("PNG", label, header + demo.chunk(b"IDAT", stream) + demo.PNG_END, False))
        damaged = bytearray(png)
        damaged[48 + index] ^= 1
        samples.append(("PNG", "bad-crc", bytes(damaged), False))
    return samples, reference_hashes


def build_corpus():
    samples, hashes = make_samples()
    data = bytearray()
    objects = []
    for index, (fmt, label, content, valid) in enumerate(samples):
        data.extend(b"\x55" * ((index * 37 + 7) % 257))
        start = len(data)
        data.extend(content)
        objects.append({"format": fmt, "label": label, "recoverable": valid,
                        "extents": [[start, len(data)]], "sha256": demo.sha(content)})
    return data, {"objects": objects, "image_sha256": demo.sha(data), "image_size": len(data)}, hashes


def measure(engine, image, folder, truth, known_file=None):
    cmd = [sys.executable, "-B", str(engine), str(image), str(folder)]
    if known_file:
        cmd += ["--known-hashes", str(known_file)]
    subprocess.run(cmd, check=True)
    verify.verify(image, folder)
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    rows = manifest["recovered"]
    by_start = {obj["extents"][0][0]: obj for obj in truth["objects"]}
    false_accepts = Counter()
    decoded = 0
    for row in rows:
        obj = by_start.get(row["start"])
        if obj and not obj["recoverable"]:
            false_accepts[obj["label"]] += 1
        try:
            with Image.open(folder / row["file"]) as img:
                img.load()
                decoded += 1
                if known_file and (img.size != (row["width"], row["height"]) or img.format != row["format"]):
                    raise ValueError("Incorrect image dimensions or format")
        except OSError:
            if obj and obj["recoverable"]:
                raise
    result = {"version": manifest["version"], "score": demo.score(rows, truth),
              "recovered": len(rows), "rejected": len(manifest["rejected"]),
              "false_accepts": dict(false_accepts), "pillow_decoded": decoded}
    if known_file:
        hashes = set(known_file.read_text(encoding="ascii").splitlines())
        first = {}
        for row in rows:
            digest = row["sha256"]
            if row["known_match"] != (digest in hashes) or row["duplicate_of"] != first.get(digest):
                raise ValueError("Known-file or duplicate annotation mismatch")
            first.setdefault(digest, row["file"])
        result["known_matches"] = sum(r["known_match"] for r in rows)
        result["duplicates"] = len(rows) - len(first)
        observed = {r["start"] for r in manifest["rejected"]}
        expected = {s for s, obj in by_start.items() if not obj["recoverable"]}
        result["passed"] = (observed == expected and len(observed) == len(manifest["rejected"])
                            and result["score"]["fn"] == result["score"]["fp"] == 0
                            and decoded == len(rows) and result["known_matches"] == 8
                            and result["duplicates"] == 4)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", type=Path, help="new output JSON file")
    parser.add_argument("--reference", type=Path, help="optional CarveTrace 1.0 script")
    args = parser.parse_args()
    if args.results.exists() or not args.results.parent.is_dir():
        parser.error("choose a new result filename in an existing directory")
    data, truth, hashes = build_corpus()
    report = {"pillow": PIL.__version__, "truth": truth, "known_hashes": hashes}
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        image = root / "corpus.raw"
        image.write_bytes(data)
        known_file = root / "known.txt"
        known_file.write_text("\n".join(hashes), encoding="ascii")
        if args.reference:
            report["reference"] = measure(args.reference, image, root / "old", truth)
        report["current"] = measure(Path(__file__).with_name("carvetrace.py"), image,
                                    root / "new", truth, known_file)
    with args.results.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    print(json.dumps(report["current"]))
    return 0 if report["current"]["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
