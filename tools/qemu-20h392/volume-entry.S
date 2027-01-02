/* QEMU virt starts this ELF with a flat physical address space. */
.section .text.boot, "ax"
.global volume_entry
.global volume_failed
volume_entry:
    msr daifset, #15
    mov x0, #0x41000000
    mov sp, x0
    mov x1, #0x09000000
    mov w0, #0x301
    str w0, [x1, #0x30]  // PL011 UARTEN, TXE, RXE
    bl probe_volumes
    cbz w0, _start         // UniXNU entry.S, then the unmodified Mach-O entry
volume_failed:
    wfe
    b volume_failed
