#!/usr/bin/env python3
"""Exercise the Mac queue reader at boundaries absent from the F12 recording."""

import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "qemu-20h392"))
from host_hid import HostHID


@unittest.skipUnless(sys.platform == "darwin", "requires macOS IOKit")
class QueueTest(unittest.TestCase):
    def setUp(self):
        self.reader = HostHID(4096)

    def test_exact_end_and_wrap(self):
        full = b"x" * 4092
        queue = struct.pack("<4I", 4096, 0, 4096, len(full)) + full
        self.assertEqual(self.reader.dequeue(queue, full), full)
        empty = struct.pack("<3I", 4096, 4096, 4096) + queue[12:]
        self.assertEqual(self.reader.dequeue(empty, b""), b"")
        wrapped = struct.pack("<4I", 4096, 4096, 8, 4) + b"next" + bytes(4088)
        self.assertEqual(self.reader.dequeue(wrapped, b"next"), b"next")
        self.assertEqual((self.reader.cursor, self.reader.wraps), (8, 1))

    def test_mismatched_bytes_and_cursor(self):
        queue = struct.pack("<4I", 4096, 0, 8, 4) + b"test" + bytes(4088)
        with self.assertRaises(ValueError):
            self.reader.dequeue(queue, b"lost")
        self.assertEqual(self.reader.dequeue(queue, b"test"), b"test")
        with self.assertRaises(ValueError):
            self.reader.dequeue(queue, b"test")


if __name__ == "__main__":
    unittest.main()
