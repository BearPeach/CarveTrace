"""Recover contiguous PNG and JPEG byte ranges from a stable raw image."""

import argparse
import contextlib
import hashlib
import json
import mmap
import os
from pathlib import Path
import re
import stat
import struct
import sys
import zlib


VERSION = "1.0"
PNG = b"\x89PNG\r\n\x1a\n"
JPEG = b"\xff\xd8\xff"
SIGNATURE = re.compile(re.escape(PNG) + b"|" + re.escape(JPEG))
PNG_DEPTHS = {0: (1, 2, 4, 8, 16), 2: (8, 16), 3: (1, 2, 4, 8),
              4: (8, 16), 6: (8, 16)}
MIB = 1024 * 1024


class InvalidImage(ValueError):
    """The candidate fails a structural check or exceeds the analysis window."""


def require(test, message):
    if not test:
        raise InvalidImage(message)


def png_end(data, start, limit):
    pos = start + len(PNG)
    color = depth = None
    palette = idat = after_idat = False
    payload_bytes = 0
    while True:
        require(pos + 12 <= limit, "incomplete PNG chunk header or missing IEND")
        size = struct.unpack_from(">I", data, pos)[0]
        kind = data[pos + 4:pos + 8]
        body = pos + 8
        crc_pos = body + size
        end = crc_pos + 4
        require(size < 2**31 and end <= limit, "PNG chunk crosses analysis boundary")
        require(kind.isalpha(), "invalid PNG chunk type")
        with memoryview(data)[pos + 4:crc_pos] as protected:
            actual_crc = zlib.crc32(protected)
        expected_crc = struct.unpack_from(">I", data, crc_pos)[0]
        require(actual_crc == expected_crc, "PNG CRC mismatch in " + kind.decode("ascii"))

        if color is None:
            require(kind == b"IHDR" and size == 13, "invalid first PNG chunk")
            width, height, depth, color, comp, filt, interlace = struct.unpack_from(
                ">IIBBBBB", data, body)
            require(0 < width < 2**31 and 0 < height < 2**31, "invalid PNG dimensions")
            require(depth in PNG_DEPTHS.get(color, ()), "invalid PNG color type or depth")
            require((comp, filt) == (0, 0) and interlace in (0, 1), "invalid PNG IHDR method")
        elif kind == b"PLTE":
            require(not palette and not idat and color not in (0, 4), "unexpected PNG palette")
            require(0 < size <= 768 and size % 3 == 0, "invalid PNG palette size")
            require(color != 3 or size // 3 <= 2**depth, "PNG palette exceeds bit depth")
            palette = True
        elif kind == b"IDAT":
            require(not after_idat and (color != 3 or palette), "invalid PNG IDAT ordering")
            idat = True
            payload_bytes += size
        elif kind == b"IEND":
            require(size == 0 and payload_bytes > 0, "invalid IEND or missing PNG image data")
            return end
        else:
            require(97 <= kind[0] <= 122, "unexpected critical PNG chunk")
            after_idat = idat
        pos = end


def jpeg_frame(data, body, end, marker):
    require(end - body >= 6, "short JPEG frame")
    precision, height, width, count = struct.unpack_from(">BHHB", data, body)
    require(width and height and count, "unsupported empty JPEG frame dimensions or components")
    require(precision == 8 or (marker != 0xC0 and precision == 12), "invalid JPEG precision")
    require(end - body == 6 + 3 * count, "invalid JPEG frame length")
    components = {}
    for pos in range(body + 6, end, 3):
        ident, sampling, table = data[pos:pos + 3]
        require(ident not in components and table <= 3, "invalid JPEG frame component")
        require(1 <= sampling >> 4 <= 4 and 1 <= sampling & 15 <= 4, "invalid JPEG sampling")
        components[ident] = table
    return components


def jpeg_tables(data, body, end, marker, tables):
    require(body < end, "empty JPEG table segment")
    while body < end:
        info = data[body]
        body += 1
        kind, ident = info >> 4, info & 15
        require(kind <= 1 and ident <= 3, "invalid JPEG table identifier")
        if marker == 0xDB:  # Quantization table, 64 one- or two-byte entries
            body += 64 * (1 + kind)
            tables.add(ident)
        else:  # Huffman table, 16 counts followed by their symbol list
            require(body + 16 <= end, "short JPEG Huffman table")
            count = sum(data[body:body + 16])
            require(0 < count <= 256, "invalid JPEG Huffman symbol count")
            body += 16 + count
            tables.add(info)
        require(body <= end, "JPEG table exceeds segment")


def jpeg_scan(data, body, end, components, frame, quant, huffman):
    require(components and end - body >= 4, "missing JPEG frame or short scan header")
    count = data[body]
    require(1 <= count <= 4 and end - body == 4 + 2 * count, "invalid JPEG scan length")
    first, last, approx = data[end - 3:end]
    if frame == 0xC2:
        require(0 <= first <= last <= 63 and (last == 0 if first == 0 else count == 1),
                "invalid progressive JPEG spectral selection")
        high, low = approx >> 4, approx & 15
        require(low <= 13 and (high == 0 or high == low + 1), "invalid JPEG approximation")
    else:
        require((first, last, approx) == (0, 63, 0), "invalid sequential JPEG scan")
    selected = set()
    for pos in range(body + 1, end - 3, 2):
        ident, tables = data[pos:pos + 2]
        require(ident in components and ident not in selected, "invalid JPEG scan component")
        require(components[ident] in quant, "missing JPEG quantization table")
        if first == 0 and approx >> 4 == 0:
            require(tables >> 4 in huffman, "missing JPEG DC Huffman table")
        if last > 0:
            require((0x10 | (tables & 15)) in huffman, "missing JPEG AC Huffman table")
        selected.add(ident)
    return selected


def entropy_end(data, pos, limit):
    """Find the next real marker, respecting stuffing, fill, and restarts."""
    has_data = False
    while True:
        prefix = data.find(b"\xff", pos, limit)
        require(prefix >= 0, "JPEG scan ends without a marker")
        has_data |= prefix > pos
        pos = prefix + 1
        while pos < limit and data[pos] == 255:
            pos += 1
        require(pos < limit, "truncated JPEG scan marker")
        code = data[pos]
        if code == 0:
            has_data = True
        elif not 0xD0 <= code <= 0xD7:
            require(has_data, "empty JPEG entropy scan")
            return pos - 1
        pos += 1


def jpeg_end(data, start, limit):
    pos = start + 2  # Skip SOI
    frame = None
    components = {}
    scanned, quant, huffman = set(), set(), set()
    while True:
        require(pos < limit and data[pos] == 255, "missing JPEG marker prefix")
        while pos < limit and data[pos] == 255:
            pos += 1
        require(pos < limit, "truncated JPEG marker")
        marker = data[pos]
        pos += 1
        if marker == 0xD9:
            require(scanned and scanned == components.keys(), "incomplete JPEG scans at EOI")
            return pos
        require(pos + 2 <= limit, "missing JPEG segment length")
        length = struct.unpack_from(">H", data, pos)[0]
        body, end = pos + 2, pos + length
        require(length >= 2 and end <= limit, "invalid or truncated JPEG segment")
        if marker in (0xC0, 0xC1, 0xC2):
            require(frame is None, "multiple JPEG frames")
            components = jpeg_frame(data, body, end, marker)
            frame = marker
        elif marker == 0xDA:
            scanned.update(jpeg_scan(data, body, end, components, frame, quant, huffman))
            end = entropy_end(data, end, limit)
        elif marker in (0xDB, 0xC4):
            jpeg_tables(data, body, end, marker, quant if marker == 0xDB else huffman)
        elif marker == 0xDD:
            require(length == 4, "invalid JPEG restart interval length")
        else:
            require(marker == 0xFE or 0xE0 <= marker <= 0xEF,
                    f"unsupported or misplaced JPEG marker FF{marker:02X}")
        pos = end


def extract(data, output, max_bytes):
    recovered, rejected = [], []
    pos = 0
    while match := SIGNATURE.search(data, pos):
        start = match.start()
        limit = min(len(data), start + max_bytes)
        if match.group() == PNG:
            fmt, suffix, parser = "PNG", "png", png_end
        else:
            fmt, suffix, parser = "JPEG", "jpg", jpeg_end
        try:
            end = parser(data, start, limit)
        except InvalidImage as error:
            rejected.append({"format": fmt, "start": start, "reason": str(error)})
            pos = start + 1
            continue
        name = f"{start:016x}.{suffix}"
        with memoryview(data)[start:end] as content, (output / name).open("xb") as stream:
            stream.write(content)
            digest = hashlib.sha256(content).hexdigest()
        recovered.append({"format": fmt, "start": start, "end_exclusive": end,
                          "size": end - start, "sha256": digest, "file": name})
        pos = end
    return recovered, rejected


def carve(image, output, max_mib):
    with image.open("rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("the evidence must be a regular file")
        output.mkdir(parents=True, exist_ok=False)
        mapping = (mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ)
                   if info.st_size else contextlib.nullcontext(b""))
        with mapping as data:
            before = hashlib.sha256(data).hexdigest()
            recovered, rejected = extract(data, output, max_mib * MIB)
            after = hashlib.sha256(data).hexdigest()
            if before != after or os.fstat(source.fileno()).st_size != info.st_size:
                raise ValueError("evidence changed during recovery; discard this output")
    manifest = {
        "tool": "CarveTrace", "version": VERSION, "max_mib": max_mib,
        "evidence": {"name": image.name, "size": info.st_size, "sha256": before},
        "recovered": recovered, "rejected": rejected,
    }
    # Publish the completion record only after all bytes and both hashes are verified.
    draft = output / "manifest.partial"
    with draft.open("x", encoding="utf-8") as stream:
        json.dump(manifest, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
    draft.rename(output / "manifest.json")
    return manifest


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("image", type=Path, help="stable raw evidence file")
    cli.add_argument("output", type=Path, help="new output directory")
    cli.add_argument("--max-mib", type=int, default=64,
                     help="maximum bytes examined per candidate, in MiB (default 64)")
    cli.add_argument("--version", action="version", version=f"CarveTrace {VERSION}")
    args = cli.parse_args()
    if args.max_mib <= 0:
        cli.error("--max-mib must be positive")
    try:
        result = carve(args.image, args.output, args.max_mib)
    except (OSError, ValueError, OverflowError) as err:
        print(f"CarveTrace: {err}", file=sys.stderr)
        return 1
    print(f"Recovered {len(result['recovered'])}, rejected {len(result['rejected'])}.")
    print(args.output / "manifest.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
