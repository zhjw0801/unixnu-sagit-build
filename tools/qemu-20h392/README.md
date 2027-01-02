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

## Original Wave 2 run

QEMU maps the OS and SystemOS windows of the same SHNGROOT file as two
read-only raw devices. Each file node is also read-only. The freestanding
guest requests only reads and checks the RO and VERSION_1 features. The host
compares four 4 KiB samples per device byte for byte at XNU entry. This
includes the APFS container markers at OS sector 34 and SystemOS sector 0.
The probe resets the queues before handoff. The sample evidence belongs
to the guest probe. See the independent native storage test below for IOMedia.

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
with provenance for the matching manifest. The original Wave 2 link map
lacks the XNU NativeVirtioBlock driver.

## Native storage publication on QEMU

The A2 storage fixture boots a dedicated version of the five-component
M6c development kernel. The probe ELF contains just the UniXNU entry stub.
XNU runs the original VirtioMmioBlock source at revision 4e1013eb and the
source IOStorageFamily. The VM build selects XNU's registered IRQ handler
for the QEMU GICv3. This avoids routing virtual timer interrupts into the
Sagit-specific MSM8998 handler.

The QEMU-only observer matches IOMediaBSDClient after BSD node creation. It
walks the actual service chain back through IOMedia, IOBlockStorageDriver
and NativeVirtioBlock. For each disk, the driver checks sector zero and the
client opens the whole medium for reading. It reads the container and one
volume superblock at the measured offsets in these exact 20H392 images.
Host checks compare both 4 KiB digests and the APSB UUID. BSD enumeration
order varies, so comparisons use the window, capacity and UUID.

The storage run requests an absent BSD root name (`rd=vmprobe`) to keep the
two volumes as data disks. The observer stops the VM after the second medium,
or fails if control reaches root mounting, init loading or a panic first.
QMP reads the per-disk counters while the vCPU is paused. In [the storage
run](../../reports/m7-qemu-native-storage-20h392.json) each backend recorded
three reads totaling 8,704 bytes and zero writes. This measures raw whole
media and APFS metadata. APFS filesystem mounts and PID 1 remain unverified.

The separate [Wave 2 run](../../reports/m7-qemu-virtio-wave2-20h392.json)
uses the same driver archive with the 17 original components, the original
storage bindings, the AMFI initializer and the startup trust-cache calls.
It retains the pre-XNU sample reader for comparison with the previous
Wave 2 run. In the direct-entry fixture AppleImage4 stops before
StartIOKitMatching; the A10 signed pre-stage below moves past that stop.
The storage observer is linked only in the five-component test kernel.

### A9 boot handoff

Both Wave 2 runs read the arm64 boot arguments through x0 at physical
kernel entry. Each 17,628-byte device tree matched the final staged bytes
and the first tree passed to `SecureDTInit` through the guest virtual
mapping. Compare the hashes within each report because each staging run
generates a fresh nonce and places the tree relative to the kernel.
The 68,368-byte TrustCache in guest memory matched the supplied bundle.
AppleImage4 queried `boot-manifest-hash` and received a null object before
`img4_interface_register` or trust-cache initialization ran.

The pinned 20H392 restore contains two DeviceTree IM4P templates. After
checking each member against its BuildIdentity SHA-384 and decoding the
LZFSE payload, both d20ap and d201ap had 48 zero bytes in that property.
The QEMU entry stub branches directly to XNU with a generated tree that
lacks the property. An authenticated prior stage must establish the
manifest identity for the payload it actually starts. The owner volume
policy executes later, after authenticated volume selection.

### A10 owner-signed pre-stage

The `--prestage` option adds a freestanding EL1 verifier between the QEMU
ELF entry and the original Wave 2 XNU. It embeds an RSA-3072 public modulus,
checks a PKCS#1 v1.5 SHA-384 signature over a fixed owner manifest, and
binds the final staged kernel region, boot arguments, device tree,
RAMDisk address/size/contents and TrustCache. The device tree is signed
with a reserved 48-byte zero
`/chosen/boot-manifest-hash` slot. Only after every digest and range check
passes does the verifier write SHA-384 of the complete signed manifest into
that slot and branch to the original XNU entry.

Manifest format v2 (`SBMAN002`, body 360 bytes, total 744 bytes) also binds
`boot_args_pa`, `ramdisk_pa` and `ramdisk_size`. The verifier rejects a
TrustCache or RAMDisk that overlaps the kernel region, boot arguments or
device tree (codes 30 and 31) before it hashes either region. The RAMDisk
digest failure is code 28. The serial line prints the code in two-digit
hexadecimal, so codes 28 and 31 appear as `1c` and `1f`.

The owner key is persistent and lives outside the repository at
`~/.config/mi6-owner-root/owner.pem` (override with `MI6_OWNER_ROOT_KEY`).
Only the public modulus (`owner_root_modulus.hex`) and the expected
pre-stage ELF digest (`owner_root.json`) are committed. The runner checks
the private key's modulus and the freshly compiled verifier against both
pins before it signs a manifest, so every run verifies with the same key
and the same verifier bytes. The QEMU host, loader and emulated RAM remain part of the
trusted computing base for this fixture. The pin proves stability of the
owner verifier across runs, not that a hardware root of trust measured it.
Apple personalization, an Apple-anchored trust chain and authentication of
a hardware boot remain unverified.

The [captured run](../../reports/m7-qemu-prestage-20h392.json) records
`manifest_lookup.object_found = true`, reaches `_img4_interface_register`,
`_trust_cache_runtime_init`, `_load_static_trust_cache`,
`_StartIOKitMatching`, `_IOKitBSDInit`, a native VirtIO read checkpoint
and `_vfs_mountroot`. It then stops at
`rootvp not authenticated after mounting`. The trace records function
entries and the presence of a property. Root authentication and execution
of the original launchd remain unverified.

The host test checks exact input lengths, rejects trailing bytes, verifies
the manifest magic/version and rejects signed manifests with zeroed
`boot_args_pa`, `ramdisk_pa` or `ramdisk_size`. The QEMU negative test
checks three serial rejection paths during a timeout: a tampered manifest
signature (code 05), a tampered RAMDisk byte (code 28) and a re-signed
manifest whose RAMDisk overlaps the TrustCache (code 31). It does not
measure the guest program counter.

```sh
python3 -B tools/test-20h392-prestage.py
DYLD_LIBRARY_PATH="$Q" python3 -B tools/test-20h392-prestage-qemu.py \
  --qemu "$Q/qemu-system-aarch64" --unixnu ../unixnu-src \
  --wave2 ../worktree-stage3-wave2 --closure-dir "$D"
```

Run the positive fixture with:

```sh
DYLD_LIBRARY_PATH="$Q" python3 -B tools/qemu-20h392/verify-storage.py \
  --qemu "$Q/qemu-system-aarch64" --unixnu ../unixnu-src \
  --wave2 ../worktree-stage3-wave2 --closure-dir "$D" \
  --baseline ../artifacts/sagit-source-hid-5b19aec654ac \
  --build "$D/qemu-native-storage-20H392" --target wave2 --prestage \
  --report "$D/qemu-prestage-20H392.json"
```

The standalone `run.py --prestage` path also requires
`--build "$D/qemu-native-storage-20H392"` so its observer uses the matching
kernel plan and link map.

### A13 owner-root volume authentication

The `--owner-root-policies` build option adds a VerifiedRoot policy bundle to
the Wave 2 prelink. `tools/qemu-20h392/owner_root_policies.py` signs one VROOT
v1 manifest for each original SHNGROOT window with the same persistent owner
key pinned in `owner_root_modulus.hex`: OS (5,488,281,088 bytes, 1,339,913
blocks, UUID `CA538815-24C1-4EB7-9295-4D7B0F5BB9EE`) and SystemOS
(2,743,074,816 bytes, 669,696 blocks, UUID
`50A2C063-4499-4960-A8ED-EEB276A2B550`). The script requires both window
digests to match the offline closure baseline and verifies the RSA-3072
SHA-256 signature and every block through the compiled C provider.

The build compiles `NativeVirtioBlock` with `NATIVE_VERIFIED_BLOCK=1` and
`NATIVE_VERIFIED_BLOCK_MULTI_POLICY=1`, adds `verified_root.c` and
`xnu_crypto.c`, and recompiles `bsd_init.o` from the M6c tree with
`XNU_OWNER_ROOT_AUDIT=1` and `XNU_OWNER_ROOT_TRUST=1`. A small stub reports
that no UFS window exists in the VirtIO fixture. `XNU_OWNER_BOOT_MANIFEST`
stays off so the pre-stage keeps publishing `/chosen/boot-manifest-hash`.

The [recorded run](../../reports/m7-qemu-owner-root-20h392.json) reaches
`_native_owner_root_checkpoint` with Apple's root-auth error 80 preserved,
`owner_decision = 1`, a read-only mount, `native_owner_root_accepted = 1`
and the OS media UUID. The verified driver reports two authenticated devices,
403 verified blocks and zero integrity failures. XNU no longer panics at
`rootvp not authenticated after mounting` and stops at
`_load_init_program`. This is an owner-signed root policy under the QEMU host
and loader TCB, not Apple personalization, an Apple root of trust or a
hardware boot.

Negative controls:

- `tools/test-20h392-owner-root-qemu.py` flips one byte in the original OS
  APFS container superblock block of a clone of the SHNGROOT image. The
  verified driver records an integrity failure and the kernel stops at a root
  mount panic.
- `tools/test-20h392-owner-root-wrong-uuid.py` re-signs the OS policy with a
  flipped volume UUID. The signature and every block remain valid, but the
  root gate refuses it (`owner_decision = 0`) and panics at
  `rootvp not authenticated after mounting`.

```sh
python3 -B tools/qemu-20h392/owner_root_policies.py \
  --closure-dir "$D" --unixnu ../unixnu-src \
  --output "$D/owner-root-policies-20H392"
DYLD_LIBRARY_PATH="$Q" python3 -B tools/qemu-20h392/verify-storage.py \
  --qemu "$Q/qemu-system-aarch64" --unixnu ../unixnu-src \
  --wave2 ../worktree-stage3-wave2 --closure-dir "$D" \
  --baseline ../artifacts/sagit-source-hid-5b19aec654ac \
  --build "$D/qemu-owner-root-20H392" --target wave2 --prestage \
  --report "$D/qemu-owner-root-20H392.json"
```

### Reproduce the two checks

Use the directories above. Set `TREE` to the original M6c macOS build
tree with its compiler records and `BASE` to the matching artifact directory
(`../artifacts/sagit-source-hid-5b19aec654ac`). Use a fresh build directory
and fresh report paths. The build reads the pinned restore kernelcache and
both prior kernel plans. Its intermediate files stay in the requested
output directory.

```sh
B="$D/qemu-native-storage-20H392"
python3 -B tools/qemu-20h392/build-storage.py \
  --tree "$TREE" --baseline "$BASE" --closure-dir "$D" \
  --kernelcache ../artifacts/local-mac-inputs/ipsw/20H392/kernelcache.decompressed \
  --unixnu ../unixnu-src --donor ../xiahaor-unixnu-sagit \
  --wave2 ../worktree-stage3-wave2 --output-dir "$B"

DYLD_LIBRARY_PATH="$Q" python3 -B tools/qemu-20h392/verify-storage.py \
  --qemu "$Q/qemu-system-aarch64" --unixnu ../unixnu-src \
  --wave2 ../worktree-stage3-wave2 --closure-dir "$D" --baseline "$BASE" \
  --build "$B" --target storage --report "$B/storage-result.json"

DYLD_LIBRARY_PATH="$Q" python3 -B tools/qemu-20h392/verify-storage.py \
  --qemu "$Q/qemu-system-aarch64" --unixnu ../unixnu-src \
  --wave2 ../worktree-stage3-wave2 --closure-dir "$D" --baseline "$BASE" \
  --build "$B" --target wave2 --report "$B/wave2-result.json"
```

The storage check returns 0 only for two distinct read-only publications.
The Wave 2 observer records its native stop and returns 3. Both commands
return 2 on fixture validation errors.

## Read files through IOMedia

For the file check, use a fresh build directory such as
`$D/qemu-native-files-20H392` and add `--files` to the build command above.
Run the same `--target storage` command against that build. The option
includes a read-only APFS client in the five-component test kernel.
The verifier detects the pinned file manifest from `build.json`. It needs
`$D/userspace-closure-report.json` from the mounted-volume audit. The
guest receives paths and UUIDs. File offsets, lengths and reference digests
stay on the host.

The reader targets the two original, unencrypted 20H392 windows. It starts
at their primary NXSBs and uses the container object map at each NXSB
transaction to find the corresponding volume. OS uses container block
21386 at transaction 257. SystemOS uses block 649990 at transaction 24.
The older storage sample at block 3553 belongs to transaction 21. The
reader checks metadata checksums and uses the SystemOS integrity object
and parent hashes for its headerless file-tree nodes. It follows directory
entries from inode 2, reads ordinary extents or the sealed extent tree,
and decodes type 4 zlib and type 14 LZBITMAP resource forks. It accepts
only the observed file layout, with up to four contiguous logical extents
and 64 KiB transfers. The kernel zlib needs an explicit allocator.

The host checks the full logical SHA-256 and size for six executables,
the launchd job cache and its detached signature, and all 44 dyld files.
It also compares the read counters against QMP at the second media stop.
The file probe uses QEMU instruction counting with idle sleep enabled so
host scheduling delays during the scan do not inflate guest CPU time.
The [captured readback](../../reports/m7-qemu-native-files-20h392.json)
covered 3,333,676,326 logical bytes in 52 files. The driver and QMP both
counted 43,219 reads, with zero failures and zero writes.
The fixture measures reads from the development kernel. Authenticated
root selection, a VFS mount, code-signing policy and PID 1 execution
require separate evidence from the full boot path.

## Exercise native touch events

Add `--event-source ../artifacts/local-mac-inputs/IOHIDFamily-1915.140.3`
to the build above. Run the storage check against the new directory.
Adding `--files` runs both probes in the same kernel. The event build
replaces the development kernel's source HID archive. The separate
17-component Wave 2 build keeps the base archive.

A kernel thread supplies ten synthetic frames to the original Sagit
report writer. Its 94-byte reports cross IOHIDDevice and IOHIDInterface.
The dedicated SagitTouchEventService retains the interface's single
interrupt action and dispatches finger collections via the public
IOHIDEventService. It inherits the interface's explicit
`HIDDefaultBehavior` opt-in before the service registers. This embedded
build omits desktop shims and private
vendor usages absent from the release. Only the normal event user-client
type is available. Its original permission checks apply.

The independent kernel client finds the registered `IOHIDEventService`
by Digitizer / Touch Screen usage (0x0d / 0x04). The query with
`HIDDefaultBehavior` must return that same service, and substituting Touch
Pad (0x05) must return no match. Status 20 means the filtered lookup lost
the screen. The [registration results](../../reports/m6c-hid-registry-20h392.json)
cover the previous driver, the fixed QEMU runs and the offline board build.

The client opens the registry result. It enqueues each
callback with IOHIDEventServiceQueue::enqueueEvent, then compares the
IOSharedDataQueue dequeue with IOHIDEvent::createBytes. The host checks the queue sender,
timestamps, contact index, coordinates, range, touch state, centroid,
transition masks and teardown. The [event run](../../reports/m6c-qemu-touch-events-20h392.json)
captured seven collections with 37 child events. It covers sparse slots,
separate lifts, repeated neutral reports, ten fingers, the panel edges
and forced release. Physical input and backboardd consumption need
separate runs.

New event builds record `event_queue_capacity` in `build.json`. On macOS
the host also reads a copy of the guest's 4096-byte ring and its three
header words before each dequeue. IOKit's `IODataQueueDequeue` consumes the
copy. The host compares the complete packet to the guest dequeue, then
uses `IOHIDEventCreateWithBytes` to check the sender, time, child count,
slot indices, positions, masks, range and touch state. Empty frames
must leave the cursor in place. The host reads only the queue copy in
the development probe. A guest HID user client and backboardd still need
separate evidence. Older builds use the original eight-word checkpoint.

The [queue results](../../reports/m6c-qemu-hid-queue-20h392.json) include
both the synthetic run and the captured trace below. To reproduce the
boundary tests on macOS run `python3 -B tools/test-20h392-hid-queue.py`.

## Replay the S3330 capture

For the 241-frame case add
`--touch-trace ../artifacts/sagit-source-hid-5b19aec654ac/console-ramoops-0`
to both the event build and its storage verification. The build requires
the console hash from the original [interface capture](../../reports/m6c-source-iohid-20H392-run.json).
The parser checks each scan, the active mask and contact count, and the
reported normalized position when slot zero is active. It carries the
last visible point forward between changes. The device logger suppresses
small movements with unchanged contact dimensions. The guest reuses
the captured scan values and assigns fresh event timestamps.

The [QEMU replay](../../reports/m6c-qemu-f12-replay-20h392.json) delivered
119 collections with 217 children and 34 lifts to a kernel client. The
[separate phone run](../../reports/m6c-touch-event-receiver-20h392.json)
opened the event receiver and recorded 335 completed neutral reports.
The log ended during the next frame. Physical contact delivery to this
receiver and backboardd consumption still need live evidence.

## Boot the development RAM init

Use a separate local copy of the three M6c build inputs. The final
`CONFIG_XNU_NATIVE_PAN` setting in its `unixnu-sagit/configs/sagit_defconfig`
must be `y` for the Cortex-A710 guest. The physical MSM8998 uses its own
board profile. Setting just the shell variable is insufficient because
UniXNU takes the last value from the combined configuration. With the
phone configuration the first user syscall repeatedly faults on the
first byte of the devfs name in `_bcopyinstr`.

Build the isolated copy with the same local inputs as the source HID
RAM root. Set `P` to the directory containing the three private copies
and use an empty output path for `B`. These commands run on macOS.

```sh
UNIXNU_SRC="$P/unixnu-src" UNIXNU_DEVICE="$P/unixnu-sagit" \
  UNIXNU_DONOR="$P/unixnu-sagit-donor" \
  UNIXNU_KERNELCACHE="$PWD/../artifacts/local-mac-inputs/ipsw/20H392/kernelcache.decompressed" \
  SAGIT_IOHID_SOURCE="$PWD/../artifacts/local-mac-inputs/IOHIDFamily-1915.140.3" \
  V140_VARIANT=extra STAGE1B_RAMROOT=1 SAGIT_INCLUDE_PROBES=1 \
  SAGIT_UFS_PROBE=1 SAGIT_INPUT_PROBE=1 SAGIT_DISP_PROBE=2 \
  SAGIT_HID_PUBLISH=1 SAGIT_UFS_MEDIA=1 SAGIT_FB_SAMPLE=1 \
  SAGIT_TOUCH_CONFIGURE=1 SAGIT_SOURCE_IOHID=1 SOURCE_DATE_EPOCH=1798543163 \
  bash build-v140.sh

TREE="$P/unixnu-src/out/sagit/ios-16.7.16-20H392/sagit/tree"
B="$D/qemu-dev-init-20H392"
python3 -B tools/qemu-20h392/build-storage.py --dev-init \
  --tree "$TREE" --baseline "$BASE" --closure-dir "$D" \
  --kernelcache ../artifacts/local-mac-inputs/ipsw/20H392/kernelcache.decompressed \
  --unixnu ../unixnu-src --donor ../xiahaor-unixnu-sagit \
  --wave2 ../worktree-stage3-wave2 --output-dir "$B"
DYLD_LIBRARY_PATH="$Q" python3 -B tools/qemu-20h392/verify-storage.py \
  --qemu "$Q/qemu-system-aarch64" --unixnu ../unixnu-src \
  --wave2 ../worktree-stage3-wave2 --closure-dir "$D" --baseline "$BASE" \
  --build "$B" --target dev-init --report "$B/dev-init-result.json"
```

The [development run](../../reports/m7-qemu-development-init-20h392.json)
mounted the 8 MiB HFS+ RAM disk on md0. Its freestanding test init
executed at EL0, returned PID 1, read its own Mach-O header, printed
the four bytes and successfully called posix_spawn for /sbin/hello.
The observer checks the copied buffers and syscall returns at kernel
entry and exit. The OS and SystemOS backends stay read-only.
This test uses the donor init from the RAM-root build. The original
Apple launchd and authenticated APFS root still require Wave 2 evidence.

## Read both data volumes from EL0

Use the PAN-enabled development tree from the preceding section, a new
output directory and `build-storage.py --dev-init --view`. Run
`verify-storage.py --target dev-init` against that directory. The
ordinary development root and the data-view root have separate digest
pins. The latter adds a freestanding file reader after /sbin/hello.

The QEMU-only sagitapfs filesystem registers with vfs_fsadd. XNU opens
the two read-only block vnodes through its normal local-volume mount
path. The mount requires the expected capacity, original UUID and
read-only, no-execute, no-device and no-suid flags. It supports path
lookup, attributes and ordinary reads for the audited paths only.
The underlying directory entries, inodes and fork data come from the
two APFS images. Disk numbering may change between boots.

The [captured data run](../../reports/m7-qemu-apfs-data-views-20h392.json)
mounted OS and SystemOS at /OS and /SystemOS. After permanently dropping
to UID 501 the client opened and read 52 files, hashed them in user mode
and checked EOF. It also checked an unaligned 16-byte pread across the
first 64 KiB boundary of every file large enough for the check. The host
compared receipts with the original mounted-volume audit and observed
the kernel's PID and UID results. A write-only open on each mount
returned EROFS. PID 1 unmounted both volumes. QMP reported zero writes.
The boot root in this run is the development HFS+ RAM image. The original
Apple boot path still requires an authenticated previous stage.

## Check read-only memory mappings

Add `--mapped` to the `--dev-init --view` build. Use a fresh output
directory and run the same `--target dev-init` verification. This build
includes the read-only vnode pager and uses a separate RAM root digest.
The guest walks the original files with PROT_READ and MAP_PRIVATE in
windows of up to 16 MiB, checks the zero-filled tail of each final page,
then calls munmap. Every logical digest must match the sequential read
and the original volume audit. The observer pairs mmap and munmap using
the process, returned address, length and file offset.

The mapped build also recompiles the development kernel's mbuf accounting
loop. The single-CPU configuration has an empty secondary CPU range.
Using XNU's integer base iterator checks that range before constructing
a per-CPU pointer. This avoids the invalid secondary slot access seen
during VM pressure with the pointer iterator. The master slot and
the ordinary mbuf drain still run.

The [captured result](../../reports/m7-qemu-mapped-files-20h392.json)
covers 52 files and 234 mapping windows. The two full scans produced
the same 3,333,676,326 logical bytes, with 17,114 bytes of zero-filled
page tails and no page-in errors. The number of page-in calls depends
on the ranges requested by the VM.

## Compare mapped pages with the original CodeDirectories

Add `--code-pages` to a fresh `--dev-init --view --mapped` build and
verify it with `--target dev-init`. The EL0 reader finds LC_CODE_SIGNATURE
in the Mach-O load commands and the signature range in each dyld cache
header. The launchd job cache uses its original detached .sig file. Its
SHA-256 CodeDirectory is in the alternate slot. For each directory the
reader hashes the actual mapped bytes of every code slot, including the
short final slot. The host checks each reported CDHash against the
mounted-volume audit and the original OS or SystemOS trust-cache module.

The [captured run](../../reports/m7-qemu-code-pages-20h392.json) checked
203,798 SHA-256 slots in 51 directories, covering 3,326,498,024 bytes.
All 52 input files, including the detached signature, also passed the
full-file read and mmap checks.

The result covers content integrity. The five-component development
kernel lacks the AMFI provider required by XNU's entitlement-processing
path. An earlier diagnostic stopped in accelerate_entitlement_queries
during an embedded-signature request. The current reader only inspects
file data. In the A10 QEMU run AppleImage4 found the development host's
manifest property and execution reached the root-volume authentication
check. AMFI execution authorization, original launchd and the SpringBoard
resource envelope remain unverified.

## Resolve the six dyld dependency graphs at EL0

Add `--dyld-closure` to a fresh `--dev-init --view --mapped --code-pages`
build. Use the same `--target dev-init` command to verify it. After the
code-page scan the reader reopens the original files and uses pread to
parse the six OS images, dyld index and split caches. The host counts
successful reads for this phase separately and checks each return size.

The reader binds the 42 subcaches and symbols file to the main header
by suffix and UUID. The symbols file contributes no runtime region.
For the pinned release the 51 regions are ordered and disjoint.
Each visited library must match its LC_ID_DYLIB. Executables name
/usr/lib/dyld as interpreter. Missing weak loads are recorded per root.
A missing required dependency stops the check.

For the layout digest, hash each SystemOS path with its terminating NUL,
the 16 UUID bytes and each mapping's three little-endian 64-bit fields
(address, size and file offset) in path order. Append each install name
with NUL and its 64-bit address in cache index order. For the graph digest,
hash the root path with NUL followed by the binary SHA-256 of its Mach-O
header and load commands. Append each visited install name with NUL and
its corresponding header digest in cache index order. The combined graph
uses each visited cache image once and omits the root records. The host
checks these SHA-256 values against independent parses of the original
volumes and compares the counts with the mounted-volume audit.

The [captured run](../../reports/m7-qemu-dyld-closure-20h392.json)
observed 1,157 pread calls covering 73,183,232 bytes. The six roots reached
1,102 distinct cache images. The launchd graph had 36 images and 355 edges.
The reader ran with UID 501 and treated every image as non-executable
data. The original loader and launchd still require a trusted boot path.
