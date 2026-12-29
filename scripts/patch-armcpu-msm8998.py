#!/usr/bin/env python3
"""Patch UniXNU/ArmCpu (5f370269) for MSM8998 GIC-500 & EL1 virtual timer INTID 19.

Clean-room minimal edits against UniXNU's BSD-2-Clause-Patent ArmCpu.cpp:
1. Replace hardcoded PPI 27 mask with boot-arg `armcpu-timer-intid` (valid PPI 16..31,
   default 27; Mi 6 passes `armcpu-timer-intid=19`). Use relaxed atomics so concurrent
   ArmCpu::start() / interrupt() calls across secondary cores have no C++ data race.
2. Keep GICD_CTLR bits [1:0] untouched in initDistributor() when ARE_NS (0x10) is
   already active under Qualcomm QTEE, while preserving the RWP timeout guard.
3. Force the selected timer PPI level-sensitive in GICR_ICFGR1 (sgi + 0xc04).
4. Dispatch both gTimerIntid and kVirtualTimerPpi in interrupt() and sleep wait loop.
"""

from __future__ import annotations

from pathlib import Path
import sys

REPLACEMENTS: tuple[tuple[str, str, str], ...] = (
    (
        "kSgiPpiEnable declaration",
        "// Redistributor ISENABLER0: the kernel's SGI 0 and virtual timer PPI 27.\n"
        "static const uint32_t kSgiPpiEnable = 1U | (1U << 27);\n",
        "// Redistributor ISENABLER0: the kernel's SGI 0 and virtual timer PPI (default 27,\n"
        "// overridden by boot-arg armcpu-timer-intid=16..31, e.g. 19 on MSM8998).\n"
        "static uint32_t gTimerIntid = kVirtualTimerPpi;\n"
        "static uint32_t gSgiPpiEnable = 1U | (1U << kVirtualTimerPpi);\n",
    ),
    (
        "initDistributor QTEE guard",
        "bool ArmCpu::initDistributor (void)\n"
        "{\n"
        "  uint32_t ctl = read32 (dist, 0);\n"
        "  write32 (dist, 0, ctl & ~3U);\n"
        "  if (!waitClear (dist, 0, 1U << 31)) { return false; }\n"
        "  write32 (dist, 0, (ctl & ~3U) | 16U);\n"
        "  if (!waitClear (dist, 0, 1U << 31)) { return false; }\n",
        "bool ArmCpu::initDistributor (void)\n"
        "{\n"
        "  uint32_t ctl = read32 (dist, 0);\n"
        "  // Under Qualcomm QTEE, GICD_CTLR may already enable ARE_NS (or read RAZ/WI).\n"
        "  // Avoid clearing bits [1:0] when ARE_NS is already set; retain RWP timeouts.\n"
        "  if ((ctl & 0x10U) == 0U) {\n"
        "    write32 (dist, 0, ctl & ~3U);\n"
        "    if (!waitClear (dist, 0, 1U << 31)) { return false; }\n"
        "    write32 (dist, 0, (ctl & ~3U) | 16U);\n"
        "    if (!waitClear (dist, 0, 1U << 31)) { return false; }\n"
        "  }\n",
    ),
    (
        "wakeRedistributor ICFGR1 level-sensitive & gSgiPpiEnable",
        "  if (!local) { write32 (sgi, 0x100, kSgiPpiEnable); }\n",
        "  uint32_t timerIntid = __atomic_load_n (&gTimerIntid, __ATOMIC_RELAXED);\n"
        "  if (timerIntid >= 16U && timerIntid <= 31U) {\n"
        "    uint32_t cfgrShift = (timerIntid - 16U) * 2U;\n"
        "    write32 (sgi, 0xc04, read32 (sgi, 0xc04) & ~(3U << cfgrShift));\n"
        "  }\n"
        "  if (!local) { write32 (sgi, 0x100, __atomic_load_n (&gSgiPpiEnable, __ATOMIC_RELAXED)); }\n",
    ),
    (
        "enableGic gSgiPpiEnable",
        "    write32 (redist + 0x10000, 0x100, kSgiPpiEnable);\n",
        "    write32 (redist + 0x10000, 0x100, __atomic_load_n (&gSgiPpiEnable, __ATOMIC_RELAXED));\n",
    ),
    (
        "start() parse armcpu-timer-intid",
        "    armcpu_boot_mpidr = static_cast<uint32_t> (bootMpidr);\n"
        "    if ((!skipGic && !prepareGic ()) || !IOCPU::start (provider)) { return false; }\n",
        "    armcpu_boot_mpidr = static_cast<uint32_t> (bootMpidr);\n"
        "    unsigned timerIntid = kVirtualTimerPpi;\n"
        "    if (PE_parse_boot_argn (\"armcpu-timer-intid\", &timerIntid, sizeof (timerIntid)) &&\n"
        "        timerIntid >= 16U && timerIntid <= 31U) {\n"
        "      __atomic_store_n (&gTimerIntid, timerIntid, __ATOMIC_RELAXED);\n"
        "      __atomic_store_n (&gSgiPpiEnable, 1U | (1U << timerIntid), __ATOMIC_RELAXED);\n"
        "    }\n"
        "    if ((!skipGic && !prepareGic ()) || !IOCPU::start (provider)) { return false; }\n",
    ),
    (
        "interrupt() dispatch gTimerIntid",
        "    if ((id & 0xffffff) == 27) {\n",
        "    uint32_t timerIntid = __atomic_load_n (&gTimerIntid, __ATOMIC_RELAXED);\n"
        "    if ((id & 0xffffff) == timerIntid || (id & 0xffffff) == kVirtualTimerPpi) {\n",
    ),
    (
        "sgi selfprobe gSgiPpiEnable",
        "      if (!(kSgiPpiEnable & (1U << intid))) { continue; }\n",
        "      if (!(__atomic_load_n (&gSgiPpiEnable, __ATOMIC_RELAXED) & (1U << intid))) { continue; }\n",
    ),
    (
        "sleep loop gTimerIntid",
        "    if (intid == kVirtualTimerPpi) {\n",
        "    if (intid == __atomic_load_n (&gTimerIntid, __ATOMIC_RELAXED) || intid == kVirtualTimerPpi) {\n",
    ),
)


def patch_armcpu(text: str) -> str:
    if "armcpu-timer-intid" in text:
        for marker in (
            "gTimerIntid",
            "gSgiPpiEnable",
            "__atomic_load_n (&gTimerIntid, __ATOMIC_RELAXED)",
            "__atomic_store_n (&gSgiPpiEnable,",
            "if ((ctl & 0x10U) == 0U)",
            "write32 (sgi, 0xc04,",
        ):
            if marker not in text:
                raise SystemExit(f"ArmCpu.cpp: partial patch detected, missing {marker!r}")
        if "kSgiPpiEnable" in text:
            raise SystemExit("ArmCpu.cpp: stale kSgiPpiEnable reference remains")
        return text

    for label, old, new in REPLACEMENTS:
        count = text.count(old)
        if count != 1:
            raise SystemExit(f"ArmCpu.cpp: anchor {label!r} matched {count} times (expected 1)")
        text = text.replace(old, new, 1)

    if "kSgiPpiEnable" in text:
        raise SystemExit("ArmCpu.cpp: stale kSgiPpiEnable reference remains after patching")
    return text


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        raise SystemExit(f"usage: {sys.argv[0]} <path/to/ArmCpu.cpp>")
    path = Path(args[0])
    original = path.read_text()
    updated = patch_armcpu(original)
    if updated != original:
        path.write_text(updated)
        print(f"{path}: patched for MSM8998 armcpu-timer-intid and QTEE-safe initDistributor()")
    else:
        print(f"{path}: MSM8998 ArmCpu edits already applied")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
