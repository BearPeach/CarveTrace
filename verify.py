"""Independently compare a CarveTrace manifest and its files with a raw image."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys


BLOCK = 1024 * 1024
FORMATS = {
    "JPEG": (".jpg", bytes.fromhex("ff d8 ff"), bytes.fromhex("ff d9")),
    "PNG": (".png", bytes.fromhex("89 50 4e 47 0d 0a 1a 0a"),
            bytes.fromhex("00 00 00 00 49 45 4e 44 ae 42 60 82")),
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unlinked_stat(path):
    info = path.lstat()
    redirected = (stat.S_ISLNK(info.st_mode) or
                  getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)
    require(not redirected, f"symbolic link or reparse point: {path}")
    return info


def open_regular(path):
    info = unlinked_stat(path)
    require(stat.S_ISREG(info.st_mode), f"expected a regular file: {path}")
    flags = (os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
             | getattr(os, "O_NONBLOCK", 0))
    stream = os.fdopen(os.open(path, flags), "rb")
    try:
        current = os.fstat(stream.fileno())
        require(stat.S_ISREG(current.st_mode) and os.path.samestat(info, current),
                f"file changed while opening: {path}")
    except BaseException:
        stream.close()
        raise
    return stream


def unique_keys(pairs):
    fields = {}
    for key, value in pairs:
        require(key not in fields, f"duplicate manifest key: {key}")
        fields[key] = value
    return fields


def check_ranges(rows, image_size):
    intervals = []
    names = set()
    for i, row in enumerate(rows):
        label = f"recovered[{i}]"
        require(isinstance(row, dict), f"{label}: expected an object")
        fmt = row.get("format")
        require(isinstance(fmt, str) and fmt in FORMATS, f"{label}: unknown format")
        start, end, size = (row.get(key) for key in ("start", "end_exclusive", "size"))
        require(all(type(n) is int for n in (start, end, size)),
                f"{label}: offsets and size must be integers")
        require(0 <= start < end <= image_size and end - start == size,
                f"{label}: invalid interval or size")
        name = f"{start:016x}{FORMATS[fmt][0]}"
        # Only a name derived from trusted formatting can enter a filesystem path.
        require(row.get("file") == name, f"{label}: expected filename {name}")
        require(name not in names, f"{label}: duplicate file {name}")
        names.add(name)
        digest = row.get("sha256")
        require(isinstance(digest, str) and re.fullmatch("[0-9a-f]{64}", digest),
                f"{label}: invalid SHA-256")
        intervals.append((start, end))
    previous_end = 0
    for start, end in sorted(intervals):
        require(start >= previous_end, f"overlapping recovered intervals at offset {start}")
        previous_end = end
    return names


def check_file(source, folder, row):
    name = row["file"]
    _, head, tail = FORMATS[row["format"]]
    digest = hashlib.sha256()
    with open_regular(folder / name) as recovered:
        require(os.fstat(recovered.fileno()).st_size == row["size"], f"{name}: size mismatch")
        require(row["size"] >= len(head) + len(tail) and recovered.read(len(head)) == head,
                f"{name}: format signature mismatch")
        recovered.seek(-len(tail), os.SEEK_END)
        require(recovered.read(len(tail)) == tail, f"{name}: format footer mismatch")
        recovered.seek(0)
        source.seek(row["start"])
        remaining = row["size"]
        while remaining:
            length = min(remaining, BLOCK)
            content = recovered.read(length)
            offset = row["end_exclusive"] - remaining
            require(len(content) == length and content == source.read(length),
                    f"{name}: bytes differ in evidence interval [{offset}, {offset + length})")
            digest.update(content)
            remaining -= length
        require(recovered.read(1) == b"", f"{name}: unexpected trailing data")
    require(digest.hexdigest() == row["sha256"], f"{name}: SHA-256 mismatch")


def verify(image, folder):
    """Return (image SHA-256, checked file count); raise on the first mismatch."""
    image, folder = Path(image), Path(folder)
    require(stat.S_ISDIR(unlinked_stat(folder).st_mode), "expected an output directory")
    with open_regular(folder / "manifest.json") as stream:
        manifest = json.loads(stream.read().decode("utf-8"), object_pairs_hook=unique_keys)
    require(isinstance(manifest, dict) and manifest.get("tool") == "CarveTrace",
            "expected a CarveTrace manifest")
    evidence = manifest.get("evidence")
    rows = manifest.get("recovered")
    require(isinstance(evidence, dict) and type(evidence.get("size")) is int,
            "missing or invalid evidence size")
    require(isinstance(rows, list) and isinstance(manifest.get("rejected"), list),
            "missing or invalid recovered/rejected arrays")
    with open_regular(image) as source:
        info = os.fstat(source.fileno())
        require(info.st_size == evidence["size"], "evidence size mismatch")
        digest = hashlib.file_digest(source, "sha256").hexdigest()
        require(digest == evidence.get("sha256"), "evidence SHA-256 mismatch")
        names = check_ranges(rows, info.st_size)
        for entry in folder.iterdir():
            if re.fullmatch(r"[0-9a-f]{16,}\.(?:jpg|png)", entry.name, re.IGNORECASE):
                require(entry.name in names, f"unlisted recovered file: {entry.name}")
        for row in rows:
            check_file(source, folder, row)
        after = os.fstat(source.fileno())
        require((info.st_size, info.st_mtime_ns) == (after.st_size, after.st_mtime_ns),
                "evidence changed during verification")
    return digest, len(rows)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path, help="stable raw evidence file")
    parser.add_argument("output", type=Path, help="recovery directory containing manifest.json")
    args = parser.parse_args(argv)
    try:
        digest, count = verify(args.image, args.output)
    except (OSError, ValueError, RecursionError) as exc:
        print(f"Verification failed: {exc}", file=sys.stderr)
        return 1
    print(f"Verified evidence SHA-256 {digest}")
    print(f"Verified {count} recovered file(s): ranges, bytes, sizes and SHA-256 match.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
