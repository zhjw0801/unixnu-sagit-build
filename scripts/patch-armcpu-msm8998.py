#!/usr/bin/env python3
"""Patch UniXNU/ArmCpu (5f370269) for MSM8998 GIC-500 & EL1 virtual timer INTID 19.

Clean-room minimal edits against UniXNU's BSD-2-Clause-Patent ArmCpu.cpp:
1. Replace hardcoded PPI 27 mask with boot-arg `armcpu-timer-intid` (valid PPI 16..31,
   default 27; Mi 6 passes `armcpu-timer-intid=19`). Use relaxed atomics so concurrent
   ArmCpu::start() / interrupt() calls across secondary cores have no C++ data race.
2. Stage and verify GICD_CTLR.ARE_NS and EnableGrp1NS on the boot CPU.
3. Configure only SGI 0 and the selected timer PPI, with bounded GICR waits.
4. Dispatch both gTimerIntid and kVirtualTimerPpi in interrupt() and sleep wait loop.
5. Record secondary bring-up in ramoops and add a read-only PSCI probe mode.
"""

from __future__ import annotations

from pathlib import Path
import sys

LEGACY_DISTRIBUTOR = """bool ArmCpu::initDistributor (void)
{
  uint32_t ctl = read32 (dist, 0);
  // Under Qualcomm QTEE, GICD_CTLR may already enable ARE_NS (or read RAZ/WI).
  // Avoid clearing bits [1:0] when ARE_NS is already set; retain RWP timeouts.
  if ((ctl & 0x10U) == 0U) {
    write32 (dist, 0, ctl & ~3U);
    if (!waitClear (dist, 0, 1U << 31)) { return false; }
    write32 (dist, 0, (ctl & ~3U) | 16U);
    if (!waitClear (dist, 0, 1U << 31)) { return false; }
  }
"""

LEGACY_TIMER_CONFIG = """  uint32_t timerIntid = __atomic_load_n (&gTimerIntid, __ATOMIC_RELAXED);
  if (timerIntid >= 16U && timerIntid <= 31U) {
    uint32_t cfgrShift = (timerIntid - 16U) * 2U;
    write32 (sgi, 0xc04, read32 (sgi, 0xc04) & ~(3U << cfgrShift));
  }
  if (!local) { write32 (sgi, 0x100, __atomic_load_n (&gSgiPpiEnable, __ATOMIC_RELAXED)); }
"""

LEGACY_LOCAL_ENABLE = (
    "    write32 (redist + 0x10000, 0x100, __atomic_load_n (&gSgiPpiEnable, __ATOMIC_RELAXED));\n"
)

LEGACY_REPLACEMENTS: tuple[tuple[str, str, str], ...] = (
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
        LEGACY_DISTRIBUTOR,
    ),
    (
        "wakeRedistributor ICFGR1 level-sensitive & gSgiPpiEnable",
        "  if (!local) { write32 (sgi, 0x100, kSgiPpiEnable); }\n",
        LEGACY_TIMER_CONFIG,
    ),
    (
        "enableGic gSgiPpiEnable",
        "    write32 (redist + 0x10000, 0x100, kSgiPpiEnable);\n",
        LEGACY_LOCAL_ENABLE,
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

GIC_REPLACEMENTS: tuple[tuple[str, str, str], ...] = (
    (
        "staged distributor initialization",
        LEGACY_DISTRIBUTOR,
        r"""static const uint32_t kGicdRwp = 1U << 31;
static const uint32_t kGicdAreNs = 0x10U;
static const uint32_t kGicdGroup1Ns = 0x02U;
static const uint32_t kGicrRwp = 1U << 3;

static bool waitMsm8998Gic (uintptr_t base, unsigned offset, uint32_t mask, uint32_t expected,
    uint32_t cpu, const char *phase)
{
  __asm__ volatile ("dsb sy" ::: "memory");
  uint32_t value = 0;
  for (unsigned polls = 0; polls < 1000000; ++polls) {
    value = read32 (base, offset);
    if ((value & mask) == expected) { return true; }
  }
  printf ("ArmCpu: CPU %u %s: read 0x%x, expected 0x%x under mask 0x%x\n",
      cpu, phase, value, expected, mask);
  return false;
}

bool ArmCpu::initDistributor (void)
{
  if (!waitMsm8998Gic (dist, 0, kGicdRwp, 0, logicalId, "GICD_CTLR.RWP before init")) { return false; }
  uint32_t ctl = read32 (dist, 0);
  // QTEE can leave affinity routing enabled. Only disable groups to change ARE_NS.
  if ((ctl & kGicdAreNs) == 0) {
    write32 (dist, 0, ctl & ~3U);
    if (!waitMsm8998Gic (dist, 0, kGicdRwp | 3U, 0, logicalId, "GICD_CTLR group disable")) { return false; }
    write32 (dist, 0, read32 (dist, 0) | kGicdAreNs);
  }
  if (!waitMsm8998Gic (dist, 0, kGicdRwp | kGicdAreNs, kGicdAreNs,
      logicalId, "GICD_CTLR ARE_NS readback / RWP")) { return false; }
""",
    ),
    (
        "distributor SPI disable and SGI/PPI enable helper",
        """    write32 (dist, 0x180 + id / 8, 0xffffffff);
  }
  return true;
}
""",
        """    write32 (dist, 0x180 + id / 8, 0xffffffff);
  }
  return waitMsm8998Gic (dist, 0, kGicdRwp, 0, logicalId, "GICD_CTLR.RWP after SPI disable");
}

static bool enableLocalSgiPpi (uintptr_t redist, uint32_t cpu)
{
  uintptr_t sgi = redist + 0x10000;
  uint32_t mask = __atomic_load_n (&gSgiPpiEnable, __ATOMIC_RELAXED);
  write32 (sgi, 0x100, mask);
  // ISENABLER writes are not tracked by RWP. Check the enable bits as well.
  return waitMsm8998Gic (redist, 0, kGicrRwp, 0, cpu, "GICR_CTLR.RWP after SGI/PPI enable") &&
         waitMsm8998Gic (sgi, 0x100, mask, mask, cpu, "GICR_ISENABLER0 after enable");
}
""",
    ),
    (
        "redistributor wake and targeted local reconfiguration",
        """  if (redist == 0) { return false; }
  write32 (redist, 0x14, read32 (redist, 0x14) & ~2U);
  if (!waitClear (redist, 0x14, 4)) { return false; }
  uintptr_t sgi = redist + 0x10000;
  write32 (sgi, 0x180, 0xffffffff);
  write32 (sgi, 0x80, 0xffffffff);
  write32 (sgi, 0xd00, 0);
  write32 (sgi, 0x280, 0xffffffff);
  for (unsigned offset = 0x400; offset < 0x420; offset += 4) {
    write32 (sgi, offset, 0x80808080);
  }
"""
        + LEGACY_TIMER_CONFIG
        + '  __asm__ volatile ("dsb sy" ::: "memory");\n'
        "  return waitClear (redist, 0, 8);\n",
        r"""  if (redist == 0) {
    printf ("ArmCpu: CPU %u no GIC redistributor for affinity 0x%x\n", logicalId, target);
    return false;
  }
  write32 (redist, 0x14, read32 (redist, 0x14) & ~2U);
  if (!waitMsm8998Gic (redist, 0x14, 4U, 0, logicalId, "GICR_WAKER.ChildrenAsleep")) { return false; }
  uintptr_t sgi = redist + 0x10000;
  uint32_t mask = __atomic_load_n (&gSgiPpiEnable, __ATOMIC_RELAXED);
  write32 (sgi, 0x180, mask);
  if (!waitMsm8998Gic (redist, 0, kGicrRwp, 0, logicalId, "GICR_CTLR.RWP after SGI/PPI disable") ||
      !waitMsm8998Gic (sgi, 0x100, mask, 0, logicalId, "GICR_ISENABLER0 after disable")) { return false; }
  write32 (sgi, 0x280, mask);
  // With DS clear, QTEE owns the interrupt groups, as in the staged sagit GIC setup.
  if ((read32 (dist, 0) & 0x40U) != 0) {
    write32 (sgi, 0x80, read32 (sgi, 0x80) | mask);
    if (!waitMsm8998Gic (sgi, 0x80, mask, mask, logicalId, "GICR_IGROUPR0 readback")) { return false; }
  }
  uint32_t timerIntid = __atomic_load_n (&gTimerIntid, __ATOMIC_RELAXED);
  // Each IPRIORITYR word contains four independently configured interrupts.
  write32 (sgi, 0x400, (read32 (sgi, 0x400) & ~0xffU) | 0x80U); // SGI 0
  unsigned priority = 0x400 + (timerIntid / 4) * 4;
  unsigned shift = (timerIntid % 4) * 8;
  write32 (sgi, priority, (read32 (sgi, priority) & ~(0xffU << shift)) | (0x80U << shift));
  uint32_t cfgMask = 3U << ((timerIntid - 16U) * 2U);
  write32 (sgi, 0xc04, read32 (sgi, 0xc04) & ~cfgMask);
  if (!waitMsm8998Gic (sgi, 0xc04, cfgMask, 0, logicalId, "GICR_ICFGR1 timer level readback")) { return false; }
  return local || enableLocalSgiPpi (redist, logicalId);
""",
    ),
    (
        "boot-only distributor enable with local SGI/PPI readback",
        "  if (!secondary || !gRemoteGic) {\n"
        + LEGACY_LOCAL_ENABLE
        + "    write32 (dist, 0, read32 (dist, 0) | 0x12U);\n"
        "  }\n",
        """  if ((!secondary || !gRemoteGic) && !enableLocalSgiPpi (redist, logicalId)) {
    if (secondary) { armcpu_smp_fail[logicalId] = 5; parkCore (); }
    panic ("ArmCpu: boot CPU SGI/PPI enable failed");
  }
  // The boot CPU completes the shared distributor transition before starting secondaries.
  if (!secondary) {
    if (!waitMsm8998Gic (dist, 0, kGicdRwp | kGicdAreNs, kGicdAreNs,
        logicalId, "GICD_CTLR before Group1NS enable")) {
      panic ("ArmCpu: GIC distributor affinity routing unavailable");
    }
    write32 (dist, 0, read32 (dist, 0) | kGicdGroup1Ns);
    if (!waitMsm8998Gic (dist, 0, kGicdRwp | kGicdAreNs | kGicdGroup1Ns,
        kGicdAreNs | kGicdGroup1Ns, logicalId, "GICD_CTLR Group1NS readback / RWP")) {
      panic ("ArmCpu: GIC distributor Group1NS enable failed");
    }
  }
""",
    ),
)


RESET_ENTRY = (
    "  uint64_t entry = static_cast<uint64_t> (ml_static_vtop (reinterpret_cast<vm_offset_t> (LowResetVectorBase)));\n"
)

SMP_REPLACEMENTS: tuple[tuple[str, str, str], ...] = (
    (
        "optional SMP diagnostic symbols",
        'extern "C" kern_return_t thread_terminate (thread_t);\n\n',
        """extern "C" kern_return_t thread_terminate (thread_t);
extern "C" void sagit_ramoops_puts_raw (const char *) __attribute__ ((weak));
extern "C" char cpu_ttep[] __attribute__ ((weak));
extern "C" char sysreg_restore[] __attribute__ ((weak));

template <typename... Args>
static void sagitSmpLog (const char *format, Args... args)
{
  if (sagit_ramoops_puts_raw == nullptr) { return; }
  char line[160];
  snprintf (line, sizeof (line), format, args...);
  sagit_ramoops_puts_raw (line);
}

""",
    ),
    (
        "finishSecondary registration status",
        """  kern_return_t status = ml_processor_register (&info, &machProcessor, &ipi_handler, &pmi);
  if (status != KERN_SUCCESS) { armcpu_smp_fail[logicalId] = 4; return false; }
""",
        r"""  sagitSmpLog ("ArmCpu: CPU %u finishSecondary ml_processor_register enter\n", logicalId);
  kern_return_t status = ml_processor_register (&info, &machProcessor, &ipi_handler, &pmi);
  sagitSmpLog ("ArmCpu: CPU %u finishSecondary ml_processor_register status=%d\n", logicalId, status);
  if (status != KERN_SUCCESS) { armcpu_smp_fail[logicalId] = 4; return false; }
""",
    ),
    (
        "secondary initCPU entry and GIC",
        """    armcpu_smp_seen_mpidr[logicalId] = static_cast<uint32_t> (mpidr);
    // A failure is recorded and the core parked (rather than a panic that hides the other cores' state).
    if ((mpidr & 0xffff) != (affinity & 0xffff)) { armcpu_smp_fail[logicalId] = 1; parkCore (); }
    if (!gRemoteGic && !wakeRedistributor (true)) { armcpu_smp_fail[logicalId] = 2; parkCore (); }
    armcpu_smp_step[logicalId] = 6;
    enableGic ();
""",
        r"""    armcpu_smp_seen_mpidr[logicalId] = static_cast<uint32_t> (mpidr);
    sagitSmpLog ("ArmCpu: CPU %u initCPU mpidr=0x%llx\n", logicalId, static_cast<unsigned long long> (mpidr));
    // A failure is recorded and the core parked (rather than a panic that hides the other cores' state).
    if ((mpidr & 0xffff) != (affinity & 0xffff)) { armcpu_smp_fail[logicalId] = 1; parkCore (); }
    const bool woke = gRemoteGic || wakeRedistributor (true);
    sagitSmpLog ("ArmCpu: CPU %u initCPU wakeRedistributor result=%u remote=%u\n",
        logicalId, static_cast<unsigned> (woke), static_cast<unsigned> (gRemoteGic));
    if (!woke) { armcpu_smp_fail[logicalId] = 2; parkCore (); }
    armcpu_smp_step[logicalId] = 6;
    enableGic ();
    sagitSmpLog ("ArmCpu: CPU %u initCPU enableGic done\n", logicalId);
""",
    ),
    (
        "secondary initCPU running",
        "    armcpu_smp_step[logicalId] = 7;\n",
        r"""    armcpu_smp_step[logicalId] = 7;
    sagitSmpLog ("ArmCpu: CPU %u initCPU step 7 done\n", logicalId);
""",
    ),
    (
        "read-only PSCI probe before firmware diagnostics",
        """  armcpu_smp_conduit = hvc ? 2 : 1;
  static volatile uint32_t asked = 0;
""",
        "  armcpu_smp_conduit = hvc ? 2 : 1;\n"
        + RESET_ENTRY
        + r"""  const char *conduit = hvc ? "hvc" : "smc";
  unsigned probe = 0;
  if (PE_parse_boot_argn ("armcpu-psci-probe", &probe, sizeof (probe)) && probe == 1) {
    sagitSmpLog ("ArmCpu: CPU %u PSCI probe entry affinity=0x%llx entry_pa=0x%llx conduit=%s\n",
        logicalId, static_cast<unsigned long long> (affinity), static_cast<unsigned long long> (entry), conduit);
    const char *format = "ArmCpu: CPU %u %s rc=0x%08x (%d)\n";
    const int32_t version = static_cast<int32_t> (psciCall (hvc, 0x84000000ULL, 0, 0, 0));
    sagitSmpLog (format, logicalId, "PSCI_VERSION", static_cast<uint32_t> (version), version);
    const int32_t state = static_cast<int32_t> (psciCall (hvc, 0xc4000004ULL, affinity & 0xff00ffffffULL, 0, 0));
    sagitSmpLog (format, logicalId, "PSCI_AFFINITY_INFO", static_cast<uint32_t> (state), state);
    printf (format, logicalId, "PSCI_VERSION", static_cast<uint32_t> (version), version);
    printf (format, logicalId, "PSCI_AFFINITY_INFO", static_cast<uint32_t> (state), state);
    return KERN_NOT_SUPPORTED;
  }
  static volatile uint32_t asked = 0;
""",
    ),
    (
        "CPU_ON cache cleans and ramoops",
        RESET_ENTRY
        + """  cleanToMemory (LowResetVectorBase, 0x10000);   // reset vector, start_cpu and the code up to the MMU enable
  cleanToMemory (ResetHandlerData, 0x1000);
  cleanToMemory (const_boot_args, 0x1000);
  armcpu_smp_step[logicalId] = 4;
  int64_t result = psciCall (hvc, 0xc4000003ULL, affinity & 0xff00ffffffULL, entry, 0);
  armcpu_smp_psci_rc[logicalId] = static_cast<int32_t> (result);
""",
        r"""  cleanToMemory (LowResetVectorBase, 0x10000);   // reset vector, start_cpu and the code up to the MMU enable
  cleanToMemory (ResetHandlerData, 0x1000);
  cleanToMemory (const_boot_args, 0x1000);
  if (cpu_ttep != nullptr) { cleanToMemory (cpu_ttep, 64); }
  if (sysreg_restore != nullptr) { cleanToMemory (sysreg_restore, 0x1000); }
  armcpu_smp_step[logicalId] = 4;
  sagitSmpLog ("ArmCpu: CPU %u PSCI CPU_ON enter affinity=0x%llx entry_pa=0x%llx conduit=%s\n",
      logicalId, static_cast<unsigned long long> (affinity), static_cast<unsigned long long> (entry), conduit);
  int64_t result = psciCall (hvc, 0xc4000003ULL, affinity & 0xff00ffffffULL, entry, 0);
  sagitSmpLog ("ArmCpu: CPU %u PSCI CPU_ON returned rc=%lld\n", logicalId, static_cast<long long> (result));
  armcpu_smp_psci_rc[logicalId] = static_cast<int32_t> (result);
""",
    ),
)


def require_anchor(text: str, label: str, anchor: str) -> None:
    count = text.count(anchor)
    if count != 1:
        raise SystemExit(f"ArmCpu.cpp: anchor {label!r} matched {count} times (expected 1)")


def patch_armcpu(text: str) -> str:
    original = text
    hardened = "waitMsm8998Gic" in text
    if hardened:
        # Restore the previous anchors in memory to validate both sets of edits.
        for label, old, new in reversed(GIC_REPLACEMENTS):
            require_anchor(text, label, new)
            text = text.replace(new, old, 1)

    legacy = "armcpu-timer-intid" in text
    for label, old, new in LEGACY_REPLACEMENTS:
        require_anchor(text, label, new if legacy else old)
        if not legacy:
            text = text.replace(old, new, 1)

    if "kSgiPpiEnable" in text:
        raise SystemExit("ArmCpu.cpp: stale kSgiPpiEnable reference remains")
    if hardened:
        text = original
    else:
        for label, old, new in GIC_REPLACEMENTS:
            require_anchor(text, label, old)
            text = text.replace(old, new, 1)

    smp = "armcpu-psci-probe" in text
    for label, old, new in SMP_REPLACEMENTS:
        require_anchor(text, label, new if smp else old)
        if not smp:
            text = text.replace(old, new, 1)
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
        print(f"{path}: patched for MSM8998 staged GIC setup, armcpu-timer-intid and PSCI/SMP diagnostics")
    else:
        print(f"{path}: MSM8998 ArmCpu edits already applied")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
