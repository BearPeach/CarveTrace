"""Bounded validation of the zlib stream in a PNG image's consecutive IDATs."""

from collections import deque
import zlib


MAX_INFLATED_BYTES = 256 * 1024 * 1024
INPUT_BLOCK = 16 * 1024
OUTPUT_BLOCK = 64 * 1024
CHANNELS = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
# First pixel (x, y) and sampling step (dx, dy) for each interlace pass.
ADAM7 = ((0, 0, 8, 8), (4, 0, 8, 8), (0, 4, 4, 8), (2, 0, 4, 4),
         (0, 2, 2, 4), (1, 0, 2, 2), (0, 1, 1, 2))


class PNGValidationError(ValueError):
    """The IDAT stream is inconsistent with the IHDR or the recovery limits."""


class PNGValidator:
    """Accept a checked IHDR, then feed each IDAT payload and call finish().

    CarveTrace uses strict stream boundaries: trailing bytes after the zlib
    checksum are rejected, even though viewers may tolerate final IDAT padding.
    """

    def __init__(self, width, height, depth, color, interlace):
        bits_per_pixel = CHANNELS[color] * depth
        self._passes = deque()
        self._expected = 0
        for x, y, dx, dy in ADAM7 if interlace else ((0, 0, 1, 1),):
            columns = len(range(x, width, dx))
            rows = len(range(y, height, dy))
            if columns and rows:
                stride = 1 + (columns * bits_per_pixel + 7) // 8
                start = self._expected
                self._expected += stride * rows
                self._passes.append((start, self._expected, stride))
        if self._expected > MAX_INFLATED_BYTES:
            raise PNGValidationError("PNG filtered image exceeds 256 MiB limit")
        self._position = 0
        self._stream = zlib.decompressobj()

    def _check_rows(self, output):
        if self._position + len(output) > self._expected:
            raise PNGValidationError("PNG decompressed data exceeds expected scanline length")
        offset = 0
        while offset < len(output):
            start, end, stride = self._passes[0]
            count = min(len(output) - offset, end - self._position)
            # A block may begin midway through a row or span two Adam7 passes.
            first = offset + (start - self._position) % stride
            filters = output[first:offset + count:stride]
            if max(filters, default=0) > 4:
                raise PNGValidationError("invalid PNG scanline filter")
            self._position += count
            offset += count
            if self._position == end:
                self._passes.popleft()

    def feed(self, payload):
        # Limit input as well as output: zlib copies unconsumed input to a bytes object.
        for offset in range(0, len(payload), INPUT_BLOCK):
            if self._stream.eof:
                raise PNGValidationError("trailing data after PNG zlib stream")
            pending = bytes(payload[offset:offset + INPUT_BLOCK])
            while True:
                budget = min(OUTPUT_BLOCK, self._expected - self._position + 1)
                try:
                    output = self._stream.decompress(pending, budget)
                except zlib.error as error:
                    raise PNGValidationError("invalid PNG IDAT zlib stream") from error
                self._check_rows(output)
                if self._stream.unused_data:
                    raise PNGValidationError("trailing data after PNG zlib stream")
                pending = self._stream.unconsumed_tail
                if self._stream.eof or (not pending and len(output) < budget):
                    break

    def finish(self):
        if not self._stream.eof:
            raise PNGValidationError("incomplete PNG IDAT zlib stream")
        if self._position != self._expected:
            raise PNGValidationError("PNG decompressed data is shorter than expected scanlines")
