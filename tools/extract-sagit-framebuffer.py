#!/usr/bin/env python3
"""Decode the sparse SAGITFB1 readback attached to one mi6_unattended boot report."""

import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import tempfile

from PIL import Image


GRID = (108, 192)
CORNER = (64, 16)
ORIGIN = (1000, 16)
STEP = 10


def decode_samples(log):
    # Both corner samples are taken after drawing, on either side of the grid read.
    lines = iter(line for line in log.splitlines() if b"SAGITFB1" in line)
    samples = {}
    for label, (width, height) in (("before", CORNER), ("grid", GRID), ("after", CORNER)):
        rows = []
        for y in range(height):
            line = next(lines, b"")
            prefix = f"SAGITFB1 {label} {y} ".encode()
            pixels = line[len(prefix):]
            if not line.startswith(prefix) or len(pixels) != width * 8 or not re.fullmatch(b"[0-9a-f]+", pixels):
                raise ValueError(f"missing, malformed or out-of-order {label} row {y}")
            rows.append(bytes.fromhex(pixels.decode("ascii")))
        samples[label] = b"".join(rows)
    if next(lines, None) is not None:
        raise ValueError("unexpected extra SAGITFB1 records")
    return samples


def check_marker(samples):
    if samples["before"] != samples["after"]:
        raise ValueError("corner changed during grid sampling")
    black = bytes.fromhex("000000ff")
    green = bytes.fromhex("80ff00ff")
    width, height = CORNER
    border = black * width
    middle = black + green * (width - 2) + black
    if samples["before"] != border + middle * (height - 2) + border:
        raise ValueError("Regime A corner differs from the expected BGRA marker")

    # Every point common to the grid and corner must agree.
    left, top = ORIGIN
    overlap = 0
    for y in range(top, top + height):
        for x in range(left, left + width):
            if x % STEP or y % STEP:
                continue
            grid = 4 * (y // STEP * GRID[0] + x // STEP)
            corner = 4 * ((y - top) * width + x - left)
            if samples["grid"][grid:grid + 4] != samples["before"][corner:corner + 4]:
                raise ValueError(f"grid differs from marker at ({x}, {y})")
            overlap += 1
    return overlap


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def extract(path):
    report_bytes = path.read_bytes()
    report = json.loads(report_bytes)
    if not path.stem.startswith("boot-") or report["serial"] != "415f884" or report["product"] != "sagit":
        raise ValueError("expected a Mi 6 sagit boot report")
    if report["fastboot_boot"]["exit_code"] != 0 or report["outcome"] != "android":
        raise ValueError("RAM boot or Android return unconfirmed")
    entry, = [f for f in report["pstore"]["files"] if Path(f["path"]).name == "console-ramoops-0"]
    log = Path(entry["path"]).read_bytes()
    if len(log) != entry["bytes"] or sha256(log) != entry["sha256"]:
        raise ValueError("ramoops differs from the boot report")
    samples = decode_samples(log)
    overlap = check_marker(samples)
    result = {
        "run": path.stem.removeprefix("boot-"),
        "serial": report["serial"],
        "product": report["product"],
        "boot_sha256": report["image"]["sha256"],
        "boot_report_sha256": sha256(report_bytes),
        "ramoops_sha256": entry["sha256"],
        "source": "sparse framebuffer readback",
        "source_size": [1080, 1920],
        "grid_size": GRID,
        "spacing_pixels": STEP,
        "raw_format": "BGRA8888",
        "corner_origin": ORIGIN,
        "corner_size": CORNER,
        "corner_stable": True,
        "overlap_pixels": overlap,
        "sha256": {name: sha256(data) for name, data in samples.items()},
    }
    # The scanout's fourth byte may be padding. Keep all four bytes in the raw files.
    preview = Image.frombytes("RGB", GRID, samples["grid"], "raw", "BGRX")
    png = io.BytesIO()
    preview.save(png, format="PNG")
    result["sha256"]["preview"] = sha256(png.getvalue())
    stem = "framebuffer-" + result["run"]
    outputs = {
        f"{stem}.raw": samples["grid"],
        f"{stem}.png": png.getvalue(),
        f"{stem}-before.raw": samples["before"],
        f"{stem}-after.raw": samples["after"],
        f"{stem}.json": (json.dumps(result, indent=2) + "\n").encode(),
    }
    with tempfile.TemporaryDirectory(dir=path.parent) as directory:
        for name, data in outputs.items():
            (Path(directory) / name).write_bytes(data)
        for name in outputs:
            (Path(directory) / name).replace(path.parent / name)
    return path.parent / f"{stem}.json"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("boot_report", type=Path)
    args = parser.parse_args()
    try:
        print(extract(args.boot_report))
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"framebuffer extraction failed: {error}\n")
