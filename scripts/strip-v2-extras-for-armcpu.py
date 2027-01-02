#!/usr/bin/env python3
"""Strip single-CPU sdm835_gic.c hijack and thread pinning from a staged v2-extras.patch.

Leaves rebased/v2-extras.patch untouched in git so default single-CPU builds keep
exact Stage 2A compatibility, while ArmCpu INTID 19 / SMP builds drop:
- osfmk/arm64/sdm835_gic.c (entire file section)
- osfmk/arm64/sleh.c (sleh_irq hijack)
- osfmk/conf/files.arm64 (sdm835_gic.c entry)
- pexpert/arm/pe_fiq.c (pe_msm8998_init_interrupts call)
- bsd/kern/sagit_fb.c (0x00C1C1C1 pe_msm8998_gic_* magic sysctl block)
- osfmk/kern/thread_act.c (bound_processor = current_processor() pinning + spam printf)
"""

from __future__ import annotations

from pathlib import Path
import re
import sys

DROP_FILES = {
    "osfmk/arm64/sdm835_gic.c",
    "osfmk/arm64/sleh.c",
    "osfmk/conf/files.arm64",
    "pexpert/arm/pe_fiq.c",
}

DIFF_HEADER = re.compile(r"^diff --git a/(.+?) b/(.+?)\n$")
HUNK_HEADER = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)\n$")

SAGIT_FB_GIC_BLOCK = (
    "+\t/* Magic request from userspace: initialize the MSM8998 GIC and report. */\n"
    "+\tif (r.color == 0x00C1C1C1 && r.x == 0x5A617469) {\n"
    "+\t\textern int pe_msm8998_gic_force_init(void);\n"
    "+\t\textern void pe_msm8998_gic_report(void);\n"
    "+\t\tint gic_rc = pe_msm8998_gic_force_init();\n"
    "+\t\tprintf(\"sagit gic: force init rc=%d\\n\", gic_rc);\n"
    "+\t\tpe_msm8998_gic_report();\n"
    "+\t\treturn 0;\n"
    "+\t}\n"
    "+\n"
)

THREAD_ACT_PIN_BLOCK = (
    "+\t\t\t\t/* LOCAL (sagit): if the thread has never run, start it and\n"
    "+\t\t\t\t * pin it to the processor that is actually executing this\n"
    "+\t\t\t\t * call; on this bring-up only one CPU is available, and a\n"
    "+\t\t\t\t * run-queue that points at an offline processor leaves the\n"
    "+\t\t\t\t * new pthread永远不被调度. */\n"
    "+\t\t\t\tif (!thread->started) {\n"
    "+\t\t\t\t\tthread_start(thread);\n"
    "+\t\t\t\t}\n"
    "+\t\t\t\tif (thread->bound_processor == PROCESSOR_NULL) {\n"
    "+\t\t\t\t\tthread->bound_processor = current_processor();\n"
    "+\t\t\t\t}\n"
    "+\t\t\t\t{\n"
    "+\t\t\t\t\textern unsigned int ml_get_cpu_count(void);\n"
    "+\t\t\t\t\textern uint32_t processor_avail_count;\n"
    "+\t\t\t\t\tprintf(\"sagit resume: started=%d state=%x suspend=%d runq=%p bound=%p cur=%p pcpus=%u ncpu=%u\\n\",\n"
    "+\t\t\t\t\t    thread->started, thread->state, thread->suspend_count,\n"
    "+\t\t\t\t\t    (void *)thread->runq, (void *)thread->bound_processor,\n"
    "+\t\t\t\t\t    (void *)current_processor(), processor_avail_count,\n"
    "+\t\t\t\t\t    ml_get_cpu_count());\n"
    "+\t\t\t\t}\n"
)

THREAD_ACT_SMP_BLOCK = (
    "+\t\t\t\t/* LOCAL (sagit): start a never-started thread on resume without\n"
    "+\t\t\t\t * pinning it to one CPU so SMP scheduling can balance across cores. */\n"
    "+\t\t\t\tif (!thread->started) {\n"
    "+\t\t\t\t\tthread_start(thread);\n"
    "+\t\t\t\t}\n"
)


def rewrite_hunk_header(section: str, label: str) -> str:
    lines = section.splitlines(keepends=True)
    out: list[str] = []
    i = 0
    while i < len(lines):
        match = HUNK_HEADER.match(lines[i])
        if not match:
            out.append(lines[i])
            i += 1
            continue
        old_start = int(match.group(1))
        new_start = int(match.group(3))
        suffix = match.group(5)
        body: list[str] = []
        i += 1
        while i < len(lines) and not HUNK_HEADER.match(lines[i]) and not DIFF_HEADER.match(lines[i]):
            body.append(lines[i])
            i += 1
        old_count = sum(1 for ln in body if ln.startswith((" ", "-")))
        new_count = sum(1 for ln in body if ln.startswith((" ", "+")))
        old_spec = f"{old_start}" if old_count == 1 else f"{old_start},{old_count}"
        new_spec = f"{new_start}" if new_count == 1 else f"{new_start},{new_count}"
        out.append(f"@@ -{old_spec} +{new_spec} @@{suffix}\n")
        out.extend(body)
    result = "".join(out)
    if not result:
        raise ValueError(f"{label}: empty section after rewriting")
    return result


def validate_patch_hunks(text: str) -> int:
    lines = text.splitlines(keepends=True)
    hunks = 0
    i = 0
    while i < len(lines):
        match = HUNK_HEADER.match(lines[i])
        if not match:
            i += 1
            continue
        hunks += 1
        expected_old = int(match.group(2)) if match.group(2) is not None else 1
        expected_new = int(match.group(4)) if match.group(4) is not None else 1
        i += 1
        actual_old = 0
        actual_new = 0
        while i < len(lines) and not HUNK_HEADER.match(lines[i]) and not DIFF_HEADER.match(lines[i]):
            ln = lines[i]
            if ln.startswith(" "):
                actual_old += 1
                actual_new += 1
            elif ln.startswith("-"):
                actual_old += 1
            elif ln.startswith("+"):
                actual_new += 1
            elif ln.startswith("\\"):
                pass
            else:
                raise ValueError(f"Unexpected diff line at line {i + 1}: {ln!r}")
            i += 1
        if actual_old != expected_old or actual_new != expected_new:
            raise ValueError(
                f"Hunk #{hunks} count mismatch: header (-{expected_old}, +{expected_new}) "
                f"!= body (-{actual_old}, +{actual_new})"
            )
    return hunks


def split_sections(patch_text: str) -> list[tuple[str, str]]:
    lines = patch_text.splitlines(keepends=True)
    sections: list[tuple[str, str]] = []
    cur_path: str | None = None
    cur_lines: list[str] = []
    for line in lines:
        match = DIFF_HEADER.match(line)
        if match:
            if cur_path is not None:
                sections.append((cur_path, "".join(cur_lines)))
            cur_path = match.group(2)
            cur_lines = [line]
        else:
            if cur_path is None:
                raise ValueError(f"Unexpected content before first diff header: {line!r}")
            cur_lines.append(line)
    if cur_path is not None:
        sections.append((cur_path, "".join(cur_lines)))
    return sections


def strip_v2_extras(patch_text: str) -> tuple[str, int]:
    sections = split_sections(patch_text)
    seen_dropped: set[str] = set()
    seen_sagit_fb = False
    seen_thread_act = False
    kept: list[str] = []

    for path, section in sections:
        if path in DROP_FILES:
            seen_dropped.add(path)
            continue
        if path == "bsd/kern/sagit_fb.c":
            if section.count(SAGIT_FB_GIC_BLOCK) != 1:
                raise ValueError("bsd/kern/sagit_fb.c: expected exactly one GIC magic block")
            section = section.replace(SAGIT_FB_GIC_BLOCK, "", 1)
            section = rewrite_hunk_header(section, path)
            seen_sagit_fb = True
        elif path == "osfmk/kern/thread_act.c":
            if section.count(THREAD_ACT_PIN_BLOCK) != 1:
                raise ValueError("osfmk/kern/thread_act.c: expected exactly one pinning block")
            section = section.replace(THREAD_ACT_PIN_BLOCK, THREAD_ACT_SMP_BLOCK, 1)
            section = rewrite_hunk_header(section, path)
            seen_thread_act = True
        kept.append(section)

    missing = DROP_FILES - seen_dropped
    if missing:
        raise ValueError(f"Missing expected dropped sections: {sorted(missing)}")
    if not seen_sagit_fb or not seen_thread_act:
        raise ValueError("Missing expected sagit_fb.c or thread_act.c section")

    output = "".join(kept)
    for forbidden in ("pe_msm8998", "sdm835_gic", "bound_processor = current_processor()"):
        if forbidden in output:
            raise ValueError(f"Forbidden leftover reference after strip: {forbidden!r}")
    hunks = validate_patch_hunks(output)
    return output, hunks


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} <input-v2-extras.patch> <output.patch>")
    src, dst = Path(args[0]), Path(args[1])
    output, hunks = strip_v2_extras(src.read_text())
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(output)
    print(f"{dst}: stripped sdm835_gic/sleh/pe_fiq/pinning ({hunks} hunks validated)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
