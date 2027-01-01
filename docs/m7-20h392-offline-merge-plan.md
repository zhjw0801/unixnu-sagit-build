# M7 · 20H392 offline userspace and Wave 2 integration

The host built and read back two APFS disk images in a single SHNGROOT v1 file. It also built a separate Wave 2 FAT16 test payload. Its boot entry selects the existing HFS test root with `rd=md0`. Native APFS root selection, policy authorization, launchd as PID 1 and SpringBoard still require runtime evidence.

## Inputs and results

The source is the d20ap Customer Upgrade Install identity in iPhone10,1 build 20H392. The IPSW SHA-256 is `601cb23e740dacf8b61271fe02ffd5b3c146b518abb5a6e6b286e5f0475fe43b`. The device class, chip ID `0x8015` and board ID `0x02` come from BuildManifest.plist.

The extractor checks ten SHA-384 digests. OS and Cryptex1,SystemOS provide the two SHNGROOT disks. The separate Cryptex1,AppOS image supplies Safari and other launch services for host inspection. SystemVolume, Cryptex1,SystemVolume and Cryptex1,AppVolume supply their respective root-hash files. Ap,SystemVolumeCanonicalMetadata supplies the original 21,908,239-byte OS.mtree. The remaining members supply the static, System and App trust caches. The selected bundle matches those three modules byte for byte, in that order. It contains 2,754 + 61 + 30 entries. The two-module bundle is also validated.

| Window | Offset in bytes | Decoded bytes | APFS UUID |
| --- | ---: | ---: | --- |
| OS | 1,048,576 | 5,488,281,088 | CA538815-24C1-4EB7-9295-4D7B0F5BB9EE |
| SystemOS | 5,490,343,936 | 2,743,074,816 | 50A2C063-4499-4960-A8ED-EEB276A2B550 |

An independent rebuild reproduced the 8,233,418,752-byte image and its 4,096-byte header. The OS DMG digest covers the compressed file. The root policy needs the decoded window digest. Both hashes and the complete header SHA-256 appear in [the offline report](../reports/m7-20h392-offline-closure.json).

The SystemOS dyld cache has one index, 42 subcaches and one symbols file. The audit checks UUIDs, mappings, file signatures and original module membership. It walks ARM64 load commands for launchd, dyld, launchd_cache_loader, runningboardd, backboardd and SpringBoard. Of 2,705 indexed images, 1,102 distinct cache images were visited. All required load commands resolved. The launchd graph contains 36 cached libraries plus the executable and dyld. Its sole missing weak import is libobjc-env.dylib. Runtime lookups such as dlopen remain untested.

The detached launchd.plist signature passed host verification. The cache holds 532 launch daemons. The three selected jobs match their individual property lists and expected executable paths. Host codesign returned exit 1 for SpringBoard with `resource envelope is obsolete (custom omit rules)`. The binary CDHash occurs in the original static module. The complete host signature check stays open.

Both 32 MiB OwnerData variants were decoded and mounted read-only. The base DBR reconstructs the raw seed exactly and has no LastSystemVersion preference. The previously transformed seed reports 20H392. The FAT fixture uses rootfs.hfs.

## Reproduce on macOS

Use Python 3.11 or newer, Xcode command line tools and mtools. Run from this build worktree with sibling checkouts unixnu-src at 8542980d, xiahaor-unixnu-sagit at 2ae120f3, worktree-stage3-wave2 at 010a66e3 and worktree-stage3-sec at f44a22a2. Set `TREE` to the original tree directory of a successful source IOHID Stage 2 macOS build. Its compiler records and linker file list contain paths into that build. Set `BASE` to its artifact directory with manifest.json, payload.img, kernel.macho.adt and rootfs.hfs.

Use fresh output directories for each build. Set `OS_MOUNT` and `SYS_MOUNT` to the mount points reported by the two read-only attachments. Detach only the images attached for that run when finished.

```sh
EXT=/Volumes/BACKUP_A/sagit-20h392
D="$EXT/offline-closure-20H392"
W=../worktree-stage3-wave2
KC=../artifacts/local-mac-inputs/ipsw/20H392/kernelcache.decompressed
python3 -B tools/extract-20h392-ipsw-closure.py \
  --ipsw "$EXT/iPhone_4.7_P3_16.7.16_20H392_Restore.ipsw" \
  --destination "$D" --supplied-trustcache "$EXT/trustcache-20h392.bin"
hdiutil attach -readonly -nobrowse "$D/OS.dmg"
hdiutil attach -readonly -nobrowse "$D/Cryptex1,SystemOS.dmg"
python3 -B tools/audit-20h392-userspace-closure.py \
  --os-root "$OS_MOUNT" --system-cryptex-root "$SYS_MOUNT" \
  --trust-cache "$D/ValidTrustCaches-supplied.bin" --report "$D/userspace-closure-report.json"
python3 -B tools/stage-20h392-root.py --closure-dir "$D" --output-dir "$D/stage3-20H392"
python3 -B tools/stage-20h392-root.py --verify-only --output-dir "$D/stage3-20H392"
python3 -B tools/build-20h392-wave2-offline.py --tree "$TREE" --wave2 "$W" \
  --kernelcache "$KC" --output-dir "$D/wave2-static"
python3 -B tools/stage-20h392-wave2-payload.py --build "$D/wave2-static" \
  --baseline "$BASE" --closure-dir "$D" --unixnu ../unixnu-src \
  --donor ../xiahaor-unixnu-sagit --wave2 "$W" --output-dir "$D/wave2-20H392"
python3 -B "$W/scripts/test-stage3-tools.py"
python3 -B "$W/scripts/check-stage3-closure.py" --target-wave 2 --strict \
  --kernel "$D/wave2-static/kernel.macho" --adt "$D/wave2-20H392/kernel.macho.adt" \
  --manifest "$D/wave2-20H392/manifest.json"
```

The audit exits successfully when it can produce the report. Inspect `status` and the individual codesign results for acceptance. Complete file inventories stay on the external volume.

## Audit the signed launchd service list

Use the OS and SystemOS mounts above. Attach AppOS read-only and set
`APP_MOUNT` to its mount point. Run the audit with all three original trust
modules. The six-program results keep their original scope.

```sh
hdiutil attach -readonly -nobrowse "$D/Cryptex1,AppOS.dmg"
python3 -B tools/audit-20h392-userspace-closure.py \
  --os-root "$OS_MOUNT" --system-cryptex-root "$SYS_MOUNT" \
  --app-cryptex-root "$APP_MOUNT" --trust-cache "$D/ValidTrustCaches-supplied.bin" \
  --report "$D/launch-services.json"
python3 -B tools/test-20h392-launch-services.py
```

The [service inventory](../reports/m7-launch-services-20h392.json) keys
jobs by plist path because 532 records share 530 distinct labels. It checks
each original plist against the signed cache, resolves the two Cryptex
prefixes inside their own mounts, and inspects each unique executable once.
AppOS has eight universal service binaries. The reader selects ordinary
arm64 for both the CDHash and Mach-O dependencies. It also runs full
`codesign --verify` on the original program.

The three volumes supply 520 of 524 program paths. All 520 selected
CDHashes occur in their original trust modules. macOS rejected 38 resource
envelopes and one Info.plist. The shared cache lacks the required
FusionPluginKit dependency of fusiond. Three original plists differ from
cached entries in bundle metadata. The full audit counts 480 programs and
485 jobs passing every applicable check. Inspect
`launch_services.status.all_service_static_checks_passed` and
`launch_services.failures` for the overall result and per-path diagnostics.
These counts include disabled and hardware-dependent jobs. Runtime service
selection and PID 1 execution require separate evidence.

## What the Wave 2 build establishes

1. A first prelink against the pinned 20H392 kernelcache supplies measured storage bindings. The original Stage 2 native kernel contains 11 duplicate IOStorageFamily classes with the Wave 2 roots.
2. A second link substitutes one 16-symbol storage binding archive for libSourceStorage.a. It retains the source HID family and parser, the read-only Sagit UFS driver and the RAM block driver. A rebuilt startup object enables XNU_NATIVE_TRUST_CACHE. The final 17 components match all 14 roots and three expected dependencies. Both passes produce identical binding assembly.
3. The AMFI early initializer uses stock address `0xfffffff0056f8320` and slide `-0x1000000`. The plan records `0xfffffff0046f8320`. The packed kernel contains consecutive calls to trust_cache_runtime_init and load_static_trust_cache.
4. The host fixture adds the 16-byte TrustCache slot to the ADT, uses a fresh nonce for the structural check, injects the original bundle with the Wave 2 tool and reads back the four FAT files. The host compiles DarwinBoot AdtNode and ValidTrustCaches directly. The real bundle passes and a one-byte truncation fails. The loader checks structure. XNU and AMFI still decide which modules can load.
5. The adjacent profile.toml combines the local 20H392 profile with the tracked M7 overlay. UniXNU version_env reads both owner UUIDs, raw hashes and the iOS 16.0 target. A fresh nonce and debug Mach-O metadata can change artifact hashes between builds.

## Read-only APFS seal check

With both original DMGs attached read-only, run the macOS checker from the worktree using a fresh report path.

```sh
python3 -B tools/audit-20h392-volume-seals.py \
  --closure-dir "$D" --report "$D/volume-seals-20H392.json"
```

The checker verifies the two DMGs and three metadata files against their pinned digests. It checks each volume internally and then passes its original root-hash file to `apfs_checkseal -I`. Exit 0 requires all four checks to pass. Exit 3 records a completed audit with a failed check. Exit 2 indicates a problem with the inputs, environment or output.

The [recorded audit](../reports/m7-volume-seals-20h392.json) returned 3. The OS restore volume was unsealed. SystemOS passed its internal check, and the checker reported an IMG4 decoding error for the supplied SystemOS root-hash file. Both volumes had zero snapshots. These observations describe the restore images mounted on the Mac. The guest still needs an authenticated root before launching the original PID 1.

## Owner-root volume policy (A13)

Apple root authentication failed with error 80 in the recorded run.
The development kernel allowed the owner policy to override that failure.
The trace ended at the init loader entry. Execution of the original
launchd still requires separate evidence.

`tools/qemu-20h392/owner_root_policies.py` signs one VROOT v1 manifest per original window with the persistent owner key pinned in `owner_root_modulus.hex` and verifies every block through the compiled C provider. `tools/qemu-20h392/build-storage.py --owner-root-policies` rebuilds `bsd_init.o` with `XNU_OWNER_ROOT_AUDIT=1` and `XNU_OWNER_ROOT_TRUST=1`, links the verified `NativeVirtioBlock` driver and both policy manifests, and produces the owner-root Wave 2 candidate. The [recorded run](../reports/m7-qemu-owner-root-20h392.json) preserves Apple's root-auth error 80, records `owner_decision = 1` on a read-only mount, and stops at `_load_init_program` instead of panicking at `rootvp not authenticated after mounting`. The two negative controls and the exact commands are in `tools/qemu-20h392/README.md`; the policy summary is in [the policy report](../reports/m7-owner-root-policies-20h392.json).

## Remaining runtime dependencies

- The 896 MiB owned region has a 960 MiB configured ceiling. The 7.67 GiB SHNGROOT image needs a separate read-only backing store. The donor RootLayout.h parsed both real windows under a synthetic in-memory GPT entry named userdata. A synthetic unixnu-only entry returned `no userdata partition`. Changing a header byte produced manifest status 3. Current Sagit media exposes read-only LUN0. No physical geometry is specified by the overlay.
- The owner-signed VROOT policy now authenticates the original OS window in QEMU. Apple personalization is still absent and the QEMU host and loader remain the trusted computing base. The next gates are executing the original launchd as PID 1, the SystemOS cache mount and a separate writable volatile Data volume.
- The SystemOS mount has to precede the OS root's dependency on its shared cache. On 20H392 the OS link points to ../../private/preboot/Cryptexes/OS. The WebContentExtension.appex probe in zzyb-native-cryptex-os-view.patch is absent from these images. Use the versioned dyld cache and its UUIDs as the visibility check. The patch also assumes a Data mount and bindfs, and contains cache deletion operations outside this offline run.
- The static IOAESAccelerator extraction verifies 181 slots and 22 bindings. The original Wave 2 build additionally needs matching live class metadata for SoftwareAES, a qualified PMGR provider and live security initialization. The upstream audit script pins a different stock kernelcache. No live metadata was synthesized. The FAT fixture is for host inspection only.
