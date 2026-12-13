"""Exercise IDAT validation independently of the carver's signature scanner."""

import unittest
import zlib

import demo
from png_validation import MAX_INFLATED_BYTES, OUTPUT_BLOCK, PNGValidationError, PNGValidator


def check_stream(dimensions, compressed, block_size=None):
    validator = PNGValidator(*dimensions)
    data = memoryview(compressed)
    step = block_size or max(1, len(data))
    for start in range(0, len(data), step):
        validator.feed(data[start:start + step])
    validator.feed(data[:0])  # A zero-length IDAT is legal even after the trailer.
    validator.finish()


class PNGValidationTests(unittest.TestCase):
    def test_valid_crc_invalid_zlib_counterexample(self):
        candidate = demo.make_png(44)[:33] + demo.chunk(b"IDAT", b"not a zlib stream") + demo.PNG_END
        self.assertEqual(len(candidate), 74)
        self.assertEqual(zlib.crc32(candidate[37:58]), int.from_bytes(candidate[58:62], "big"))
        with self.assertRaisesRegex(PNGValidationError, "zlib"):
            check_stream((12, 8, 8, 2, 0), candidate[41:58])

    def test_packed_rows_multiple_idats(self):
        # Nine one-bit indices take two bytes per row. All five filter types are valid.
        raw = b"".join(bytes((kind, 255, 128)) for kind in range(5))
        check_stream((9, 5, 1, 3, 0), zlib.compress(raw), 1)

    def test_adam7_rounding_and_pass_transitions(self):
        # Independently enumerated pass sizes for a 9 x 9, 4-bit image.
        passes = ((2, 2), (1, 2), (3, 1), (2, 3), (5, 2), (4, 5), (9, 4))
        raw = bytearray()
        starts = []
        for width, height in passes:
            starts.append(len(raw))
            for row in range(height):
                raw.extend(bytes((row % 5,)) + b"\xff" * ((width + 1) // 2))
        header = (9, 9, 4, 0, 1)
        check_stream(header, zlib.compress(raw), 2)
        for offset in starts:
            with self.subTest(offset=offset):
                damaged = bytearray(raw)
                damaged[offset] = 5
                with self.assertRaisesRegex(PNGValidationError, "filter"):
                    check_stream(header, zlib.compress(damaged))

    def test_adam7_empty_passes(self):
        # Only passes 1 and 6 contain a pixel. Each pixel has four 16-bit channels.
        row = b"\x04" + b"\xff" * 8
        check_stream((2, 1, 16, 6, 1), zlib.compress(row * 2))

    def test_input_and_output_blocks_split_scanlines(self):
        width = OUTPUT_BLOCK + 10
        row = b"\x01" + b"\xff" * width
        for level in (0, 9):
            with self.subTest(level=level):
                check_stream((width, 8, 8, 0, 0), zlib.compress(row * 8, level))
        # Last byte of the first output block is the first byte of the second row.
        width = OUTPUT_BLOCK - 2
        raw = b"\x01" + b"\xff" * width + b"\x05" + b"\xff" * width
        with self.assertRaisesRegex(PNGValidationError, "filter"):
            check_stream((width, 2, 8, 0, 0), zlib.compress(raw))

    def test_lengths_checksum_and_trailer(self):
        full = zlib.compress(b"\x00\xff")
        for damaged in (zlib.compress(b"\x00"), zlib.compress(b"\x00\xff\x00"),
                        full[:-1], full[:-1] + bytes((full[-1] ^ 1,)), b""):
            with self.subTest(damaged=damaged), self.assertRaises(PNGValidationError):
                check_stream((1, 1, 8, 0, 0), damaged)
        for block in (None, len(full)):
            with self.subTest(block=block), self.assertRaisesRegex(PNGValidationError, "trailing"):
                check_stream((1, 1, 8, 0, 0), full + full, block)

    def test_decoded_size_limit_and_compression_expansion(self):
        # Exactly 256 MiB advertised: constructing the validator allocates only pass metadata.
        PNGValidator(MAX_INFLATED_BYTES - 1, 1, 8, 0, 0)
        with self.assertRaisesRegex(PNGValidationError, "256 MiB"):
            PNGValidator(MAX_INFLATED_BYTES, 1, 8, 0, 0)
        with self.assertRaisesRegex(PNGValidationError, "exceeds expected"):
            check_stream((1, 1, 8, 0, 0), zlib.compress(b"\x00" * (2 * 1024 * 1024)))


if __name__ == "__main__":
    unittest.main()
