#!/usr/bin/env python3
"""Audit the captured Mi 6 reserved-memory map and two Sagit DTS sources."""

import hashlib
import json
from pathlib import Path
import re
import struct


ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "reports/sagit-reserved-memory-audit-20270101.json"
INVENTORY = "../docs/mi6-device-inventory.txt"
DTS = (
    "../xiahaor-unixnu-sagit/dts/sagit.dts",
    "../ilertnost-unixnu-sagit/dts/sagit.dts",
)
M7F = "../worktree-ag-m7f-smp-ram/reports/"
READINESS = M7F + "m7f-real-device-readiness-20270101.json"
PLACEMENT = M7F + "m7f-high-ram-dma-audit.json"
INPUT_SHA256 = {
    INVENTORY: "fcaf3f4d011f7685f828f9e6930f76ddd8a608ef1411ee8b81afaf58a94ca7b9",
    DTS[0]: "c7f3f021296191e04d94cc75cf225d53110533be7f6eea89886ec88b77f14cc9",
    DTS[1]: "c7f3f021296191e04d94cc75cf225d53110533be7f6eea89886ec88b77f14cc9",
    READINESS: "76df9d6a2e00d87f9747a3adf8f2f37b4bb06953b99892809c9ecc68d40c129d",
    PLACEMENT: "cf49f35c6da6315aa36c6794f975a0f4027935d331cea4342f14b98b22bda22b",
}
SERIAL = "415f884"
SPLASH = "splash_region@9d600000"
MIB = 1024 ** 2


def require(condition, message):
    if not condition:
        raise ValueError(message)


def span(start, end):
    return {"base": hex(start), "end_exclusive": hex(end), "size_bytes": end - start}


def read_inputs():
    inputs, hashes = {}, {}
    for path, expected in INPUT_SHA256.items():
        raw = (ROOT / path).read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        require(digest == expected, f"{path}: SHA-256 {digest}, expected {expected}")
        inputs[path] = raw.decode("utf-8")
        hashes[path] = digest
    return inputs, hashes


def parse_inventory(source):
    require(f"androidboot.serialno={SERIAL}" in source.split(), "unexpected inventory serial")
    sections = source.split("=== DT RESERVED MEMORY ===\n")
    require(len(sections) == 2, "expected one captured reserved-memory section")
    section = sections[1].split("\n=== ", 1)[0]
    records = re.split(r"(?m)^NODE: /proc/device-tree/reserved-memory/", section)
    require(not records[0].strip(), "unexpected data before first inventory node")
    fixed, nodes = {}, {}
    for record in records[1:]:
        name, *lines = record.splitlines()
        require(name and name not in nodes, f"missing or repeated inventory node: {name}")
        words = lines[0].split() if lines else []
        require(len(words) in (2, 4) and all(re.fullmatch(r"[0-9a-fA-F]{8}", w) for w in words),
                f"{name}: expected two or four captured u32 words")
        # The capture printed native little-endian words from big-endian DT bytes.
        raw = b"".join(struct.pack("<I", int(word, 16)) for word in words)
        if len(raw) == 16:
            base, size = struct.unpack(">QQ", raw)
            fixed[name] = (base, base + size)
            node = {"property": "reg", **span(*fixed[name])}
        else:
            size, = struct.unpack(">Q", raw)
            node = {"property": "size", "base": None, "size_bytes": size}
        nodes[name] = {"captured_u32_words": words, "dt_bytes_hex": raw.hex(), **node}
    require(len(nodes) == 14 and len(fixed) == 9, "expected nine reg and five size nodes")
    return nodes, fixed


def parse_dts(source, path):
    # The audited files declare flat direct children here. The two-cell widths
    # and the node count below guard the source layout this parser supports.
    source = re.sub(r"/\*.*?\*/|//[^\n]*", "", source, flags=re.DOTALL)
    blocks = re.findall(r"(?m)^\s*reserved-memory\s*\{((?:[^{}]|\{[^{}]*\})*)\}\s*;", source)
    require(len(blocks) == 1, f"{path}: expected one flat reserved-memory block")
    block = blocks[0]
    for prop in ("#address-cells", "#size-cells"):
        require(re.search(rf"(?m)^\s*{prop}\s*=\s*<\s*2\s*>\s*;", block),
                f"{path}: expected {prop} = <2>")
    children = re.findall(r"([\w,.+@-]+)\s*\{([^{}]*)\}\s*;", block)
    regions = {}
    for name, properties in children:
        reg = re.findall(r"(?:^|;)\s*reg\s*=\s*([^;]+);", properties)
        if not reg:
            continue
        require(len(reg) == 1 and name not in regions, f"{path}: duplicate reg or node: {name}")
        cells = re.fullmatch(r"\s*<\s*(.*?)\s*>\s*", reg[0], re.DOTALL)
        require(cells is not None, f"{path}: invalid reg for {name}")
        words = [int(word, 0) for word in cells[1].split()]
        require(len(words) == 4 and all(0 <= word <= 0xffffffff for word in words),
                f"{path}: expected four u32 reg cells for {name}")
        base, size = struct.unpack(">QQ", struct.pack(">4I", *words))
        regions[name] = (base, base + size)
    require(len(regions) == 9, f"{path}: expected nine reserved-memory reg nodes")
    return regions


def coverage(window, regions):
    """Intersect the window with the union of fixed ranges, including any gaps."""
    start, end = window
    cursor = start
    covered, uncovered = [], []
    for base, limit in sorted(regions):
        left, right = max(start, base), min(end, limit)
        if right <= max(left, cursor):
            continue
        if left > cursor:
            uncovered.append(span(cursor, left))
        piece_start = max(left, cursor)
        if covered and left <= cursor:
            covered[-1] = span(int(covered[-1]["base"], 16), right)
        else:
            covered.append(span(piece_start, right))
        cursor = right
    if cursor < end:
        uncovered.append(span(cursor, end))
    return {
        "covered_bytes": sum(piece["size_bytes"] for piece in covered),
        "uncovered_bytes": sum(piece["size_bytes"] for piece in uncovered),
        "covered_ranges": covered,
        "uncovered_ranges": uncovered,
        "fully_covered": not uncovered,
    }


def compare_regions(real, port, path):
    # One captured name uses an optional "0x" in its unit-address spelling.
    names = {name.replace("@0x", "@", 1): name for name in real}
    require(set(port) == set(names), f"{path}: reserved-memory node sets differ")
    matches = [name for name in sorted(port) if real[names[name]] == port[name]]
    require(set(port) - set(matches) == {SPLASH} and len(matches) == 8,
            f"{path}: expected eight reg matches and only a splash mismatch")
    real_splash, dts_splash = real[SPLASH], port[SPLASH]
    require(real_splash == (0x9d400000, 0x9f800000)
            and dts_splash == (0x9d600000, 0x9fa00000),
            f"{path}: unexpected splash intervals")
    return {
        "fixed_region_count": len(port),
        "identical_reg_count": len(matches),
        "identical_reg_nodes": matches,
        "splash_discrepancy": {
            "captured_node": SPLASH,
            "real": span(*real_splash),
            "dts": span(*dts_splash),
            "dts_base_minus_real_bytes": dts_splash[0] - real_splash[0],
            "real_only": coverage(real_splash, port.values())["uncovered_ranges"],
            "dts_only": coverage(dts_splash, real.values())["uncovered_ranges"],
        },
    }


def assess_owned_memory(readiness, placement, splash):
    require(readiness["device_serial"] == SERIAL, "unexpected readiness report serial")
    candidates = readiness["candidates"]
    staged = {}
    for candidate in candidates:
        size = int(candidate["owned_memory_size"], 16)
        staged.setdefault(size, []).append(candidate["label"])
    require(set(staged) == {896 * MIB, 960 * MIB}, "unexpected staged owned-memory sizes")

    layout = placement["memory"]
    policy = layout["low_ram_policy"]
    example_base = int(policy["example_max_window_at_ilertnost_base"][0], 16)
    low_base, low_end = (int(n, 16) for n in layout["low_bank"]["range"])
    upper_base, upper_end = (int(n, 16) for n in layout["upper_bank"]["approximate_range"])
    max_opt_in = int(layout["opt_in_size_inclusive"][1], 16)
    require(example_base == 0x44c04000 and max_opt_in == 2048 * MIB,
            "unexpected example base or high-RAM ceiling")

    checks = []
    for size in [*sorted(staged), max_opt_in]:
        example = (example_base, example_base + size)
        overlap = coverage(example, [splash])
        checks.append({
            "owned_size_mib": size // MIB,
            "owned_size_bytes": size,
            "staged_candidates": sorted(staged.get(size, [])),
            "actual_base": None,
            "actual_splash_overlap_bytes": None,
            "example_at_0x44c04000": {
                "window": span(*example),
                "within_documented_low_bank_bounds": low_base <= example[0] and example[1] <= low_end,
                "splash_overlap_bytes": overlap["covered_bytes"],
                "splash_overlap_ranges": overlap["covered_ranges"],
            },
            "overlap_base_bounds_inclusive_before_allocation_constraints": {
                "minimum": hex(splash[0] - size + 1),
                "maximum": hex(splash[1] - 1),
            },
        })
    require([row["example_at_0x44c04000"]["splash_overlap_bytes"] for row in checks]
            == [0, 0, 36 * MIB], "unexpected example owned-window overlap")
    return {
        "candidate_source": READINESS,
        "placement_source": PLACEMENT,
        "placement_evidence": (
            "The readiness report supplies sizes without per-candidate bases. "
            "DarwinBoot placement depends on the available UEFI memory map. "
            "0x44c04000 is the documented ilertnost example base. "
            "2 GiB is the offline opt-in ceiling and is absent from the staged candidates."
        ),
        "documented_low_bank": span(low_base, low_end),
        "documented_approximate_upper_bank": span(upper_base, upper_end),
        "upper_bank_fits_2_gib_by_documented_bounds": upper_end - upper_base >= max_opt_in,
        "documented_banks_overlap_real_splash": {
            "low": bool(coverage((low_base, low_end), [splash])["covered_bytes"]),
            "upper": bool(coverage((upper_base, upper_end), [splash])["covered_bytes"]),
        },
        "checks": checks,
    }


def build_report():
    inputs, hashes = read_inputs()
    captured, real = parse_inventory(inputs[INVENTORY])
    width, height, bytes_per_pixel = 1080, 1920, 4
    base = 0x9d400000
    framebuffer = (base, base + width * height * bytes_per_pixel)
    real_coverage = coverage(framebuffer, real.values())
    require(real_coverage["covered_bytes"] == 8294400 and real_coverage["fully_covered"],
            "unexpected framebuffer coverage in the inventory")

    ports = {}
    for path in DTS:
        regions = parse_dts(inputs[path], path)
        comparison = compare_regions(real, regions, path)
        gop = coverage(framebuffer, regions.values())
        require(gop["covered_bytes"] == 6197248 and gop["uncovered_bytes"] == 2097152,
                f"{path}: unexpected framebuffer coverage")
        ports[path] = {
            "reserved_memory_reg": {name: span(*region) for name, region in regions.items()},
            "comparison": comparison,
            "framebuffer_coverage": gop,
        }
    return {
        "device_serial": SERIAL,
        "interval_convention": "All physical intervals are half-open except labeled base bounds.",
        "input_sha256": hashes,
        "real_device_reserved_memory": {
            "source": INVENTORY,
            "node_count": len(captured),
            "fixed_region_count": len(real),
            "size_only_node_count": len(captured) - len(real),
            "nodes": captured,
        },
        "dts_sources": ports,
        "gop_framebuffer": {
            **span(*framebuffer),
            "geometry_source": "Wave 33 task specification",
            "width": width,
            "height": height,
            "bytes_per_pixel": bytes_per_pixel,
            "real_device_coverage": real_coverage,
        },
        "m7f_owned_memory": assess_owned_memory(
            json.loads(inputs[READINESS]), json.loads(inputs[PLACEMENT]), real[SPLASH]),
        "recommended_dts_line": (
            "splash_region@9d400000 { reg = <0x0 0x9d400000 0x0 0x02400000>; no-map; };"
        ),
        "real_device_dts_verified": True,
        "external_dts_modified": False,
        "device_tested_with_fix": False,
    }


def report_bytes():
    return (json.dumps(build_report(), indent=2, sort_keys=True) + "\n").encode("utf-8")


if __name__ == "__main__":
    generated = report_bytes()
    REPORT.write_bytes(generated)
    print(f"{hashlib.sha256(generated).hexdigest()}  {REPORT.relative_to(ROOT)}")
