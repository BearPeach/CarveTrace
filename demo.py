"""Build a labeled raw image, run CarveTrace and score exact byte recoveries."""

import argparse
import base64
import hashlib
import json
import struct
import subprocess
import sys
import zlib
from pathlib import Path


PNG = b"\x89PNG\r\n\x1a\n"
JPEG = b"\xff\xd8\xff"
PNG_END = bytes.fromhex("0000000049454e44ae426082")
JPEG_END = b"\xff\xd9"

# Real 16 x 16 synthetic gradients encoded once with Pillow. Embedding the
# encoded bytes keeps the assignment runnable with a stock Python interpreter.
BASELINE = base64.b64decode(
    "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAYEBQYFBAYGBQYHBwYIChAKCgkJChQODwwQ"
    "FxQYGBcUFhYaHSUfGhsjHBYWICwgIyYnKSopGR8tMC0oMCUoKSj/2wBDAQcHBwoIChMK"
    "ChMoGhYaKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgo"
    "KCgoKCj/wAARCAAQABADASIAAhEBAxEB/8QAFQABAQAAAAAAAAAAAAAAAAAABgf/xAAaEAAB"
    "BQEAAAAAAAAAAAAAAAAABQYiMqEx/8QAFQEBAQAAAAAAAAAAAAAAAAAABAb/xAAaEQAC"
    "AgMAAAAAAAAAAAAAAAAABgQhBTEy/9oADAMBAAIRAxEAPwCQpDbrDBsjtvkMGiO26wwbJDbr"
    "DCNn53diFNl5s//Z"
)
PROGRESSIVE = base64.b64decode(
    "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAYEBQYFBAYGBQYHBwYIChAKCgkJChQODwwQ"
    "FxQYGBcUFhYaHSUfGhsjHBYWICwgIyYnKSopGR8tMC0oMCUoKSj/2wBDAQcHBwoIChMK"
    "ChMoGhYaKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgo"
    "KCj/wgARCAAQABADASIAAhEBAxEB/8QAFQABAQAAAAAAAAAAAAAAAAAABQb/xAAVAQEBAAAA"
    "AAAAAAAAAAAAAAADBv/aAAwDAQACEAMQAAABn22m6Ef/xAAWEAADAAAAAAAAAAAAAAAAAAAA"
    "AwT/2gAIAQEAAQUCVMJmFTCZj//EABYRAQEBAAAAAAAAAAAAAAAAAAUAMf/aAAgBAwEBPwEl"
    "LL//xAAWEQADAAAAAAAAAAAAAAAAAAAAAwT/2gAIAQIBAT8Bfcf/xAAUEAEAAAAAAAAAAAAA"
    "AAAAAAAg/9oACAEBAAY/Ah//xAAWEAADAAAAAAAAAAAAAAAAAAAAITH/2gAIAQEAAT8hkiCJ"
    "Igj/2gAMAwEAAgADAAAAEPf/xAAVEQEBAAAAAAAAAAAAAAAAAAAAUf/aAAgBAwEBPxCp/8Q"
    "AFhEAAwAAAAAAAAAAAAAAAAAAACEx/9oACAECAQE/ELs//8QAFRABAQAAAAAAAAAAAAAAAAAA"
    "APH/2gAIAQEAAT8QkoKSgv/Z"
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def chunk(kind, payload):
    crc = zlib.crc32(kind + payload)
    return struct.pack(">I", len(payload)) + kind + payload + struct.pack(">I", crc)


def make_png(seed, split=False):
    header = struct.pack(">IIBBBBB", 12, 8, 8, 2, 0, 0, 0)
    pixels = bytearray()
    for y in range(8):
        pixels.append(0)  # PNG filter type 0
        for x in range(12):
            pixels.extend((x * 20, y * 30, (seed + x * y) % 256))
    stream = zlib.compress(bytes(pixels), level=0)
    blocks = [stream[:31], stream[31:]] if split else [stream]
    return PNG + chunk(b"IHDR", header) + b"".join(chunk(b"IDAT", b) for b in blocks) + PNG_END


def make_jpeg_with_comment():
    # All signature-like bytes in this comment belong to the parent JPEG.
    comment = b"Binary comment " + PNG + JPEG + JPEG_END + b" inside COM"
    return BASELINE[:2] + b"\xff\xfe" + struct.pack(">H", len(comment) + 2) + comment + BASELINE[2:]


def build_image():
    size = 65536
    image = bytearray((i * 29 + 17) % 251 for i in range(size))
    objects = []

    def place(label, fmt, parts, recoverable):
        original = b""
        spans = []
        for start, part in parts:
            end = start + len(part)
            if not 0 <= start < end <= size:
                raise ValueError("Fixture extent outside image")
            image[start:end] = part
            spans.append([start, end])
            original += part
        objects.append({"label": label, "format": fmt, "recoverable": recoverable,
                        "extents": spans, "logical_size": len(original), "sha256": sha(original)})

    place("baseline JPEG with binary comment", "JPEG", [(509, make_jpeg_with_comment())], True)
    first_png = make_png(12)
    place("single-IDAT PNG", "PNG", [(3500, first_png)], True)
    place("adjacent split-IDAT PNG", "PNG", [(3500 + len(first_png), make_png(30, True))], True)
    place("progressive JPEG", "JPEG", [(8192, PROGRESSIVE)], True)
    place("invalid JPEG segment length", "JPEG", [(12037, JPEG + b"\xe1\x00\x01junk" + JPEG_END)], False)
    damaged = bytearray(make_png(73))
    damaged[48] ^= 1  # alter IDAT payload; preserve original stored CRC
    place("PNG with damaged IDAT", "PNG", [(18001, bytes(damaged))], False)
    fragmented = make_png(99)
    place("PNG split by 256 foreign bytes", "PNG",
          [(32003, fragmented[:60]), (32003 + 60 + 256, fragmented[60:])], False)
    tail = make_png(180)[:-6]
    place("PNG truncated at physical EOF", "PNG", [(size - len(tail), tail)], False)
    return bytes(image), {"image_size": size, "image_sha256": sha(image), "objects": objects}


def signature_baseline(data):
    """Scan forwards, taking the first matching footer after each header."""
    rows = []
    pos = 0
    while pos < len(data):
        hits = [(data.find(sig, pos), fmt, footer) for fmt, sig, footer in
                [("JPEG", JPEG, JPEG_END), ("PNG", PNG, PNG_END)]]
        hits = [hit for hit in hits if hit[0] >= 0]
        if not hits:
            break
        start, fmt, footer = min(hits)
        footer_pos = data.find(footer, start + 2)
        if footer_pos == -1:
            pos = start + 1
            continue
        end = footer_pos + len(footer)
        rows.append({"format": fmt, "start": start, "end_exclusive": end,
                     "sha256": sha(data[start:end])})
        pos = end
    return rows


def score(rows, truth):
    expected = {(item["format"], *item["extents"][0], item["sha256"])
                for item in truth["objects"] if item["recoverable"]}
    hits = set()
    for row in rows:
        key = (row["format"], row["start"], row["end_exclusive"], row["sha256"])
        if key in expected:
            hits.add(key)
    tp = len(hits)
    return {"tp": tp, "fp": len(rows) - tp, "fn": len(expected) - tp,
            "precision": tp / len(rows) if rows else 0.0, "recall": tp / len(expected)}


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def run_demo(directory):
    directory.mkdir(parents=True, exist_ok=False)
    image, truth = build_image()
    evidence = directory / "evidence.raw"
    evidence.write_bytes(image)
    write_json(directory / "ground_truth.json", truth)
    output = directory / "carved"
    subprocess.run([sys.executable, str(Path(__file__).with_name("carvetrace.py")),
                    str(evidence), str(output)], check=True)
    manifest = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
    rows = manifest["recovered"]
    integrity_ok = (manifest["evidence"]["sha256"] == truth["image_sha256"] == sha(evidence.read_bytes())
                    and manifest["evidence"]["size"] == truth["image_size"])
    for row in rows:
        contents = (output / row["file"]).read_bytes()
        integrity_ok &= (sha(contents) == row["sha256"] and len(contents) == row["size"]
                         and contents == image[row["start"]:row["end_exclusive"]])
    expected_rejected = sorted(item["extents"][0][0] for item in truth["objects"] if not item["recoverable"])
    rejected = sorted(item["start"] for item in manifest["rejected"])
    baseline = signature_baseline(image)
    result = {"carvetrace": score(rows, truth), "first_footer_baseline": score(baseline, truth),
              "first_footer_ranges": baseline, "integrity_ok": integrity_ok,
              "expected_rejected_offsets": expected_rejected, "observed_rejected_offsets": rejected}
    result["passed"] = (integrity_ok and rejected == expected_rejected and
                        result["carvetrace"]["fp"] == 0 and result["carvetrace"]["fn"] == 0)
    write_json(directory / "evaluation.json", result)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="new directory for the generated evidence and results")
    args = parser.parse_args()
    try:
        results = run_demo(args.directory)
    except (OSError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"Demo failed: {exc}\n")
    for method in ("carvetrace", "first_footer_baseline"):
        print(method, json.dumps(results[method]))
    sys.exit(0 if results["passed"] else 1)
