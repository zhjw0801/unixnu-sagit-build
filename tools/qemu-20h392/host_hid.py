"""Read an offline copy of a guest HID event queue with macOS IOKit."""

import ctypes as ct
import struct

from run import check


HEADER = struct.Struct("<III")
ENTRY = struct.Struct("<I")
DIGITIZER = 11
# IOHIDFamily-1915.140.3 IOHIDEventFieldDefs.h
BASE = DIGITIZER << 16
X, Y, INDEX, MASK, RANGE, TOUCH = BASE, BASE + 1, BASE + 5, BASE + 7, BASE + 8, BASE + 9


def bind(library, name, result, *arguments):
    function = getattr(library, name)
    function.argtypes = arguments
    function.restype = result


class HostHID:
    """One producer, one packet per active or lift frame, drained synchronously."""

    def __init__(self, capacity):
        check(capacity == 4096, "unexpected HID event queue capacity")
        self.snapshot_bytes = HEADER.size + capacity
        self.capacity = capacity
        self.cursor = 0
        self.wraps = 0
        self.packets = 0
        self.children = 0
        self.bytes_read = 0
        pointer, index, word = ct.c_void_p, ct.c_long, ct.c_uint32
        try:
            self.io = ct.CDLL("/System/Library/Frameworks/IOKit.framework/IOKit")
            self.cf = ct.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
            bind(self.io, "IODataQueueDataAvailable", ct.c_ubyte, pointer)
            bind(self.io, "IODataQueueDequeue", ct.c_int32, pointer, pointer, ct.POINTER(word))
            bind(self.io, "IOHIDEventCreateWithBytes", pointer, pointer, pointer, index)
            bind(self.io, "IOHIDEventGetType", word, pointer)
            bind(self.io, "IOHIDEventGetTimeStamp", ct.c_uint64, pointer)
            bind(self.io, "IOHIDEventGetSenderID", ct.c_uint64, pointer)
            bind(self.io, "IOHIDEventGetChildren", pointer, pointer)
            bind(self.io, "IOHIDEventGetIntegerValue", index, pointer, word)
            bind(self.io, "IOHIDEventGetDoubleValue", ct.c_double, pointer, word)
            bind(self.cf, "CFArrayGetCount", index, pointer)
            bind(self.cf, "CFArrayGetValueAtIndex", pointer, pointer, index)
            bind(self.cf, "CFRelease", None, pointer)
        except (AttributeError, OSError) as error:
            raise ValueError(f"macOS HID replay requires IOKit and CoreFoundation: {error}") from error

    def dequeue(self, snapshot, expected):
        check(len(snapshot) == self.snapshot_bytes, "unexpected queue snapshot length")
        size, head, tail = HEADER.unpack_from(snapshot)
        check(size == self.capacity and head == self.cursor and tail <= size, "unexpected queue cursor")
        # head == size is valid. Give the local copy room for a lookahead word.
        work = ct.create_string_buffer(snapshot, len(snapshot) + ENTRY.size)
        check(bool(self.io.IODataQueueDataAvailable(work)) == bool(expected), "queue availability mismatch")
        if not expected:
            check(head == tail, "nonempty queue on a neutral frame")
            return b""

        span = ENTRY.size + len(expected)
        check(span <= size and span % 4 == 0, "invalid digitizer entry size")
        wrapped = head + span > size
        start = 0 if wrapped else head
        check(tail == start + span and (not wrapped or tail < head), "unexpected queue tail")
        # On wrap the producer also leaves a length marker if a word still fits.
        if wrapped and head + ENTRY.size <= size:
            check(ENTRY.unpack_from(snapshot, HEADER.size + head)[0] == len(expected), "bad wrap marker")
        check(ENTRY.unpack_from(snapshot, HEADER.size + start)[0] == len(expected), "bad queue entry length")
        output = ct.create_string_buffer(len(expected))
        actual = ct.c_uint32(len(expected))
        status = self.io.IODataQueueDequeue(work, output, ct.byref(actual))
        check(status == 0 and actual.value == len(expected) and output.raw == expected,
              f"host and guest dequeues differ (IOReturn {status:#x})")
        check(HEADER.unpack_from(work) == (size, tail, tail) and not self.io.IODataQueueDataAvailable(work),
              "host did not drain the event queue")
        self.cursor = tail
        self.wraps += int(wrapped)
        self.bytes_read += len(expected)
        return output.raw

    def decode(self, payload, sender, timestamp, children):
        # The caller has already validated the full binary layout and every slot.
        event = self.io.IOHIDEventCreateWithBytes(None, payload, len(payload))
        check(event, "macOS could not decode the guest HID collection")
        try:
            check(self.io.IOHIDEventGetType(event) == DIGITIZER and
                  self.io.IOHIDEventGetTimeStamp(event) == timestamp and
                  self.io.IOHIDEventGetSenderID(event) == sender, "host event identity mismatch")
            array = self.io.IOHIDEventGetChildren(event)
            check(array and self.cf.CFArrayGetCount(array) == len(children), "host child count mismatch")
            for position, finger in enumerate(children):
                child = self.cf.CFArrayGetValueAtIndex(array, position)
                check(child and self.io.IOHIDEventGetType(child) == DIGITIZER, "host expected a digitizer child")
                values = tuple(self.io.IOHIDEventGetIntegerValue(child, field) for field in (INDEX, TOUCH, RANGE, MASK))
                wanted = (finger["slot"], finger["down"], finger["down"], finger["mask"])
                check(values == wanted, f"host finger {position} fields {values} differ from {wanted}")
                xy = tuple(self.io.IOHIDEventGetDoubleValue(child, field) for field in (X, Y))
                check(xy == tuple(value / 65536 for value in finger["xy"]), f"host finger {position} position {xy}")
        finally:
            self.cf.CFRelease(event)
        self.packets += 1
        self.children += len(children)

    def report(self):
        return {"capacity": self.capacity, "wraps": self.wraps, "final_cursor": self.cursor,
                "payload_bytes": self.bytes_read, "macos_iokit_collections": self.packets,
                "macos_iokit_children": self.children}
