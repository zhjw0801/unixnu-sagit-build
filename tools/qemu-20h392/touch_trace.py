"""Read the pinned S3330 console trace for offline replay through the HID stack."""

import json
import re

from run import HERE, check, checked_bytes


CAPTURE = HERE.parents[1] / "reports/m6c-source-iohid-20H392-run.json"
PARSED = re.compile(
    rb"sagit_input parsed\[(\d+)\]: tips=(0x[\da-fA-F]+|0) x0=(\d+) y0=(\d+) scan=(\d+)"
)
REPORT = re.compile(
    rb"sagit_input HID report\[(\d+)\]: sink=IOHIDInterface rc=0 len=94 contacts=(\d+) source_ready=1"
)
TOUCH = re.compile(
    rb"sagit_input touch: slot=(\d+) state=(down|move|up) x=(\d+) y=(\d+) wx=(\d+) wy=(\d+)"
)


def read_trace(path):
    """Return each original 16-bit scan and the most recently logged active slots."""
    source = json.loads(CAPTURE.read_text())
    data = checked_bytes(path, source["console_sha256"]).replace(b"\0", b"")
    records = list(PARSED.finditer(data))
    check(len(records) == source["parsed"] == source["receipt_checked"], "incomplete trace")
    active, frames = {}, []
    for number, record in enumerate(records, 1):
        index, tips, x0, y0, scan = (int(field, 0) for field in record.groups())
        check(index == number and scan <= 65535, "invalid sample order or scan")
        end = records[number].start() if number < len(records) else len(data)
        chunk = data[record.end():end]
        report, = REPORT.finditer(chunk)
        check(int(report[1]) == number and int(report[2]) == tips.bit_count(), "HID report mismatch")

        # The phone logger emits changes after publication. It suppresses
        # small moves with unchanged dimensions. Keep the last visible point.
        for update in TOUCH.finditer(chunk):
            slot, state, *fields = update.groups()
            slot = int(slot)
            x, y, width, height = map(int, fields)
            check(update.start() >= report.end() and slot < 10 and x <= 1079 and y <= 1919 and
                  width <= 255 and height <= 255, "invalid F12 slot change")
            check((state == b"down") == (slot not in active), "invalid contact transition")
            if state == b"up":
                del active[slot]
            else:
                active[slot] = (x, y, width, height)
        check(sum(1 << i for i in active) == tips, f"slot mask mismatch at frame {number}")
        if 0 in active:
            x, y, _, _ = active[0]
            check((x * 32767 // 1079, y * 32767 // 1919) == (x0, y0), "slot zero mismatch")
        frames.append((scan, active.copy()))
    check(not active, "held contact at end of trace")
    return frames


def write_header(frames, destination):
    """Generate only in the QEMU build directory. Keep panel samples out of Git."""
    with destination.open("x") as header:
        print("static const sagit_hid_digitizer_frame kCapturedFrames[] = {", file=header)
        for scan, contacts in frames:
            print(f"    {{1079, 1919, {scan * 100000}ULL, {{", file=header)
            for slot in range(10):
                if slot in contacts:
                    x, y, w, h = contacts[slot]
                    print(f"        {{true, {x}, {y}, {w}, {h}}},", file=header)
                else:
                    print("        {},", file=header)
            print("    }},", file=header)
        print("};", file=header)
