# 20H392 dual-volume guest and XNU entry

This macOS probe starts a single Cortex-A710 CPU on QEMU virt under TCG. It
uses an ELF entry stub and the DarwinBoot memory layout to enter the pinned
Wave 2 kernel directly. The guest gets 2 GiB of memory, including the Sagit
ramoops region at 0xb0000000. The kernel owns a 1 GiB window. Its volatile
Data seed is a copy of the base 32 MiB APFS image.

## Reproduce

Use the [M7 offline build](../../docs/m7-20h392-offline-merge-plan.md) artifacts
with their original hashes. The loader uses a QEMU-specific device tree and the
existing Wave 2 ADT checks. It reads the original three-module trust cache.
The host needs Python 3.11+, clang, ld.lld, UniXNU 8542980d and Wave 2 010a66e3.
The tested external tool directory contains QEMU 9.2.4 and libfdt.dylib.1.

From the worktree root use a fresh report path.

```sh
D=/Volumes/BACKUP_A/sagit-20h392/offline-closure-20H392
Q="$D/qemu-9.2.4-host"
DYLD_LIBRARY_PATH="$Q" python3 -B tools/qemu-20h392/run.py \
  --qemu "$Q/qemu-system-aarch64" --closure-dir "$D" \
  --unixnu ../unixnu-src --wave2 ../worktree-stage3-wave2 \
  --report "$D/qemu-20H392-replay.json"
```

Exit 2 indicates a fixture or input failure. Exit 3 records a kernel stop
after successful guest reads. The observer stops on panic, a debugger trap
or entry into load_init_program. Reaching that function alone would still
require an independent check of the active process and executable.

## Measured boundary

QEMU maps the OS and SystemOS windows of the same SHNGROOT file as two
read-only raw devices. Each file node is also read-only. The freestanding
guest requests only reads and checks the RO and VERSION_1 features. The host
compares four 4 KiB samples per device byte for byte at XNU entry. This
includes the APFS container markers at OS sector 34 and SystemOS sector 0.
The probe resets the queues before handoff. The sample evidence belongs
to the guest probe. XNU IOMedia publication and APFS root mounting are open.

[The captured run](../../reports/m7-qemu-20h392.json) reached arm_init,
kernel_bootstrap and mac_policy_initmach. A read of boot-manifest-hash
returned a null object. AppleImage4 then raised a missing previous-stage
manifest hash panic with errno 2. The original kernel had yet to call
trust_cache_runtime_init, load_static_trust_cache, vfs_mountroot or
load_init_program. The direct entry fixture lacks an authenticated previous
stage providing that manifest identity. The owner boot-set metadata in
offline-owner-systemos-mount.patch is published only after authenticated
volume selection. Its timing cannot satisfy the earlier Image4 request.

The firmware archive's BuildManifest.plist identifies restore members.
The boot-stage identity and the original trust cache serve separate
purposes. Resuming that path requires an authenticated boot-stage handoff
with provenance for the matching manifest. The Wave 2 link map also lacks
the XNU NativeVirtioBlock driver, a separate dependency for root discovery.
