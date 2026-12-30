# Stage 3 Wave 2 Integration Runbook — Xiaomi Mi 6 (`sagit`, iOS 16.7.16 / `20H392`)

**Baseline:** `unixnu-src@8542980d` (BSD-2-Clause-Patent), prelink slide `-0x1000000`, `kernelcache_sha256 = ae36144edbd1aebce562b662ed0c19053c95026d0950eeab5c9e695fe72e2f71`.
**Security Posture:** Zero auth bypasses (`amfi_get_out_of_my_way`, `skip-cs`, `sirius-skip-cs`, `cs_enforcement_disable`, `amfi_allow_any_signature` are forbidden and rejected by our tools). `AppleImage4`, `AMFI`, `CoreTrust`, and `sandbox` stay unmodified.

> **Honesty boundary:** MSM8998 has no Apple SEP, so `AppleKeyStore` is **not** prelinked (`AppleKeyStoreState` supplies development state/selector queries only). All `20H392` hashes, `AMFI` `early_security_init`, `ApplePMGRNub` slot offsets, and `IOAESAccelerator` vtable/ABI bindings below were verified statically against `artifacts/stage1b-fulllog/ci-v140/kernel/kernel.macho` and `artifacts/stage2-v6/ci-v140/v140-kernel/kernel/kernel.macho` (never copied from `21H461`); runtime execution still awaits CI rebuild and Gate 3A hardware verification.

---

## 1. Verified `20H392` Wave 1–2 Kext Hashes & Extents

Measured directly from `artifacts/stage1b-fulllog/ci-v140/kernel/kernel.json` and `kernel.macho` (`slide = -0x1000000`):

| Kext (`CFBundleIdentifier`) | `original_executable_sha256` | Slid `__TEXT_EXEC` | Slid `__DATA_CONST` | Verified String Markers |
|---|---|---|---|---|
| `com.apple.iokit.IOStorageFamily` | `830f554645f75cb8dedf8236da6c6664fb011614c45c71fb8137eed849872cae` | `0xfffffff0045cb000+0x14808` | `0xfffffff005c6ec80+0x5c20` | `IOBlockStorageDevice` (`classSize = 0x90`, 190 slots) |
| `com.apple.iokit.IOCryptoAcceleratorFamily` | `03d2f6495e9429fe3ccd4cbba6e790026ed324b3a8e9a25bf4487a10064d7bf4` | `0xfffffff0046cd000+0x2a64` | `0xfffffff005ca4800+0x16f0` | `IOAESAccelerator` (`0xfffffff003e00f30`) |
| `com.apple.driver.ApplePMGR` | `6dc274f0b7b16cc1e73231fdcd206901dfb4ded4367ad4fb8400bcad2f5f09c4` | `0xfffffff00464b000+0x38bec` | `0xfffffff005c9b680+0x71d0` | `ApplePMGRNub` (`0xfffffff003de7acf`) |
| `com.apple.security.AppleImage4` | `5cc5a51dc849c107dbcc1d642c9fb8bcee7b63c1924304b2001b497501760e48` | `0xfffffff0046d8000+0x1619c` | `0xfffffff005ca77c0+0x9dc0` | `IOAESAccelerator` (`0xfffffff003e0dcfd`) |
| `com.apple.kext.CoreTrust` | `6aca3235583995bffc85a868cf403837cc0ed77509c7e1626eae4f103e66aed2` | `0xfffffff0046d0000+0x7bf8` | `0xfffffff005ca5f00+0x18b8` | — |
| `com.apple.driver.AppleMobileFileIntegrity` | `8af7bb686a4f7d3247a0e44e03bcbca58a87d99634d35976999238b082af9e89` | `0xfffffff0046ef000+0x1d788` | `0xfffffff005cb1580+0x54d8` | `ApplePMGRNub` (`0xfffffff003e1228a`) |
| `com.apple.security.sandbox` | `136ebb035175d77b3608507f6041c1a3e62fc273d604193efc26473874b981bb` | `0xfffffff0054f8000+0x2b640` | `0xfffffff005effd80+0x3818` | — |
| `com.apple.filesystems.apfs` | `23ccdad37cde69656096d890df56bc505fc886b5663d9eeca1a7884f1071c888` | `0xfffffff00516f000+0x100708` | `0xfffffff005eaca40+0xdb98` | — |

---

## 2. Dropping `libSourceStorage.a` & Linking `RamBlock` / `NativeUfs`

Stage 1B compiled `libSourceStorage.a` into `__kernel__`, creating **11 duplicate `IOStorageFamily` class vtables** (`IOAppleLabelScheme`, `IOApplePartitionScheme`, `IOBlockStorageDevice`, `IOBlockStorageDriver`, `IOFDiskPartitionScheme`, `IOFilterScheme`, `IOGUIDPartitionScheme`, `IOMedia`, `IOMediaBSDClient`, `IOPartitionScheme`, `IOStorage`). That triggered `0xdc008017` and blocked `AppleARMPlatform`, `ApplePMGR`, and `AMFI`.

### Verified `20H392` `IOBlockStorageDevice` Slid Bindings (`slide = -0x1000000`)

Confirmed identical across both `stage1b-fulllog` and `stage2a-dwc3`:
- **190 total vtable slots:** `162` inherited kernel exports + `14` `___cxa_pure_virtual` (`168..170, 172..181, 184`) + `14` owned (`0, 1, 7, 21, 33, 44, 171, 182, 183, 185..189`), zero sentinel at slot `190`.
- **Core 11 bindings (`--asm-subset core11`):**
  - `__ZTV20IOBlockStorageDevice = 0xfffffff005c6ff50`
  - `__ZN20IOBlockStorageDevice10gMetaClassE = 0xfffffff006a091d0` (`superClass = __ZN9IOService10gMetaClassE`, `classSize = 0x90`)
  - `__ZN20IOBlockStorageDeviceC2EPK11OSMetaClass = 0xfffffff0045cdd98`
  - `__ZN20IOBlockStorageDeviceD2Ev = 0xfffffff0045cddb8` (branches to `IOService::D2`)
  - 7 tail optional methods (`182, 183, 185, 186, 187, 188, 189`): `getWriteCacheState` (`0xfffffff0045ce038`), `setWriteCacheState` (`0xfffffff0045ce044`), `requestIdle` (`0xfffffff0045ce050`), `doUnmap` (`0xfffffff0045ce05c`), `doSetPriority` (`0xfffffff0045ce068`), `doSynchronize` (`0xfffffff0045ce080`, tail-calls slot `171`), `doGetProvisionStatus` (`0xfffffff0045ce08c`).
- **5 additional safe owned methods (`--asm-subset all16`):** `getMetaClass` (`0xfffffff0045cddc4`), `init` (`0xfffffff0045cde30`), `getProperty` (`0xfffffff0045cde88`), `setProperties` (`0xfffffff0045cdf38`), `doSynchronizeCache` (`0xfffffff0045ce074`).
- **NEVER bind:** `D1Ev` (`0xfffffff0045cddbc`) or `D0Ev` (`0xfffffff0045cddc0`) — both execute `brk #0x1`.

### Deduplication Rule (Critical for `-force_load`)

`unixnu-src/scripts/build-virtio-mmio-bindings.py` archives `original-bindings.o` directly inside `libRamBlock.a`. On `sagit` Stage 3, `build-xnu-4k-baseline.sh` passes `-Wl,-force_load,<archive>` for **each** storage archive. Therefore:
1. Set `XNU_SOURCE_STORAGE=0` and remove `build-source-storage-arm64.py` / `libSourceStorage.a`.
2. Compile `original-bindings.S` (generated by `scripts/build-stage3-storage-glue.py`) **once** into a single shared object/archive (e.g. `libSagitStorageBindings.a`) — do **not** embed `original-bindings.o` inside both `libRamBlock.a` and `libNativeUfs.a`.
3. Enable `XNU_NATIVE_AES=1` when `XNU_SOURCE_STORAGE=0` and `XNU_NATIVE_RAM_BLOCK=1` (`unixnu-src/scripts/build-xnu-4k-baseline.sh:222-228` enforces this dependency).
4. Run `scripts/build-stage3-storage-glue.py --check-object libRamBlock.a --check-object libNativeUfs.a` before linking to catch missing bindings, forbidden `D0`/`D1` imports, or duplicate definitions.

---

## 3. Minimal Stage 3 Wave 2 Wiring Checklist

1. **TrustCache bundle (`ValidTrustCaches`, NOT raw IM4P DER):**
   - Fetch `StaticTrustCache` + `Cryptex1,SystemTrustCache` from the `20H392` IPSW.
   - Repack into a `ValidTrustCaches`-accepted bundle (`unixnu-src/scripts/bundle-ipsw-trust.py` / `nuwa.toml:248` pattern — raw DER triggers `EFI_COMPROMISED_DATA` because `Count` reads `0x02018230 > 128`).
   - DarwinBoot auto-loads `Payloads/kernel.macho.trustcache` beside the kernel. Use `python3 tools/inject-trustcache.py --fat in.img --out out.img --trustcache bundle.bin` to validate the bundle and install the sidecar into a new FAT16 payload image.
   - Reserve `/chosen/memory-map/TrustCache`, pin SHA-256 in `[payload] trust_cache_sha256`, enable `CONFIG_XNU_TRUST_CACHE_RUNTIME=y` (`unixnu-src/patches/xnu/native-trust-cache-runtime.patch`) and `CONFIG_XNU_NATIVE_CS_HASH_CACHE=y`.
2. **`SoftwareAES` (`IOAESAccelerator`) — audited on `20H392` (do NOT reuse `21H461` absolute addresses!):**
   - Verified on `20H392` (`IOCryptoAcceleratorFamily` `03d2f649...`, `AppleImage4` `5cc5a51d...`, slide `-0x1000000`):
     - `IOAESAccelerator::gMetaClass` = slid `0xfffffff006a11050` / unslid `0xfffffff007a11050` (`classSize = 0x120`, superclass `IOCryptoAccelerator` `0xfffffff006a110d8` `classSize = 0x88`).
     - Vtable header = slid `0xfffffff005ca49f8`, object `vptr` / slot 0 = `0xfffffff005ca4a08`, **181 callable slots** (162 inherited + 19 `IOCryptoAcceleratorFamily`, zero terminator after slot 180 at `0xfffffff005ca4fb0`).
     - `performAES` (memory descriptors) = **slot `170` (`vptr + 0x550`, `0xfffffff0046cdc8c`)**; raw buffers = slot `169` (`0xfffffff0046cda24`); `getAlgorithmName` = slot `168` (`0xfffffff0046cd3e0`); `isKeySupported` = slot `171` (`0xfffffff0046ce110`); `getSupportedOptions` = slot `172` (`0xfffffff0046ce118`); `start` = slot `86`; `release` = slot `5`.
     - `AppleImage4` (`0xfffffff0046e2b40/4c/5c`, `0xfffffff0046e3510`, `0xfffffff0046e2c90`) matches slot `170` descriptor overload cleanly; note key-record `+0x28` word is supplied as zero (past 40-byte `IOAESKeyData`).
     - **Important**: `unixnu-src/scripts/build-software-aes-bindings.py` falls back to `21H461` absolute addresses if audit JSON is missing — always generate a digest-bound `20H392` binding set!
   - Enable `XNU_NATIVE_AES=1` / `CONFIG_XNU_NATIVE_AES=y` and link `libSoftwareAES.a` so `AppleImage4`'s `waitForMatchingService("IOAESAccelerator")` completes.
3. **Provider-less `ApplePMGRNub` (`rebased/0062-sagit-pmgr-nub.patch`, boot-arg `sagit_pmgr_nub=1`, default `0`):**
   - Verified directly on `20H392` (`ApplePMGR` `6dc274f0...`, `AMFI` `8af7bb68...`):
     - `ApplePMGRNub`: `superClass = IOService::gMetaClass`, `classSize = 0x740`.
     - `AMFI` calls `serviceMatching("ApplePMGRNub", NULL)` → `waitForMatchingService(dict, 30s)` → `safeMetaCast` → read → `orr w21, w0, #0x4` → write → `"AMFI: PMGRAON latched to: %x\n"`.
     - Read (`0xfffffff004679734`): `nub+0x88 == NULL` → `0xffffffff`; non-null dispatches provider vtable **`+0x9c0` (slot `312`)** — **NOT** `21H461`'s `+0xa00` (slot `320`).
     - Write (`0xfffffff004677dbc`): `nub+0x88 == NULL` → `ret`; non-null dispatches provider vtable **`+0x9c8` (slot `313`)** — **NOT** `21H461`'s `+0xa08` (slot `321`).
   - Enable `sagit_pmgr_nub=1` to publish a provider-less `ApplePMGRNub` (`nub+0x88 == NULL`) before `IOKitBSDInit()` without patching `AMFI` or `ApplePMGR`.
4. **`AMFI` `early_security_init` (statically resolved on `20H392`, pending CI pin):**
   - Currently empty in `stage1b-fulllog/ci-v140/kernel/kernel.json` (`early_security_initializers = {}`).
   - Statically verified in `20H392` `AMFI` `__TEXT_EXEC` (`0xfffffff0046ef000+0x1d788`, slide `-0x1000000`):
     - Core registration fn: slid `0xfffffff0046f7c54` / unslid **`0xfffffff0056f7c54`** (`IOLockAlloc` + `_OSCompareAndSwapPtr` idempotent guard + unique caller of `_mac_policy_register("Apple Mobile File Integrity")` at `0xfffffff0046f7fa4`).
     - `kern_return_t(void)` wrapper: slid `0xfffffff0046f8320` / unslid **`0xfffffff0056f8320`** (`bl 0xfffffff0046f7c54; mov w0, #0; ret`).
   - Pin `"early_security_init" = "com.apple.driver.AppleMobileFileIntegrity=0xfffffff0056f8320"` in `profiles/os/ios-16.7.16-20H392/profile.toml` and verify runtime in Gate 3A.
   - The device series applies `0062-sagit-pmgr-nub.patch` after `offline-owner-boot-manifest.patch` and `offline-legacy-start.patch`. Its two hunks use the resulting source context.
5. **ADT Security Alignment:**
   - Run `scripts/patch-sagit-adt-security.py` to populate 48-byte SHA-384 `/chosen/manifest-properties/BNCH`, remove the all-zero `/chosen/boot-manifest-hash` placeholder, and align `/chosen` (`osenvironment="main"`, `crypto-hash-method="sha2-384"`, `certificate-production-status=0`, `effective-production-status-ap=0`, `certificate-security-mode=1`, `effective-security-mode-sep=1`, `amfi-only-platform-code=1`, `mix-n-match-prevention-status=0`).
   - Enable `CONFIG_XNU_OWNER_BOOT_MANIFEST=y` (`unixnu-src/patches/xnu/offline-owner-boot-manifest.patch`) so `native_owner_publish_boot_manifest()` sets the genuine owner manifest hash after OS/SystemOS mount without hitting the `boot-manifest-hash` collision guard.
6. **`DBRDISK1` `OwnerData` Seed Sizing:**
   - **Important `20H392` caveat:** `unixnu-src/scripts/prepare-owner-data-fixture.py:22` rejects any OS mount whose `sbin/launchd` SHA-256 differs from `21H461` (`8cec9a3c44a443b08e977ccc5d577850316ad428c575dc01f09b018dbd5b6a25`). Build the `OwnerData` seed from the `20H392` OS volume instead, and pass `--build=20H392 --no-auto-dim` to `unixnu-src/scripts/seed-data-skip-setup.py`.
   - **Gate 3C (`launchd` early boot):** `32 MiB` `DBRDISK1` volatile RAM seed (`owned_memory_size >= 0x40000000`).
   - **Gate 3D (`SpringBoard` UI):** `1 GiB` sparse `DBRDISK1` volatile RAM seed OR `8 GiB` persistent `unixnu` UFS overlay window (prevents `containermanagerd` / `PosterBoard` `ENOSPC`).

---

## 4. Offline Verification Commands (Gate 3A Pre-Flight)

Run the opt-in v140 build with `STAGE3_WAVE2=1 STAGE1B_RAMROOT=1 bash build-v140.sh`. Supply the local restore with `STAGE3_WAVE2_IPSW` or place it at `iphone8.ipsw` in the build repo. The Wave 2 build uses cached UniXNU dependencies and preinstalled host tools.

Place the AES audit at `unixnu-src/build/image4-ignition/aes-interface-audit.json`. Put its matching 20H392 candidate and plan at `unixnu-src/build/xnu-prelink/native-defaults-candidate.macho` and `native-defaults-candidate.json`. After checking the audit, candidate, and plan digests, the Wave 2 preflight runs `scripts/extract-20h392-aes-bindings.py` on that candidate to verify the `IOAESAccelerator` ABI before the upstream SoftwareAES builder runs. The extractor can emit its own binding report with `--json-out`. The upstream builder consumes the interface audit. The storage glue uses the same candidate to generate `libSagitStorageBindings.a`.

Set `SAGIT_UFS_MEDIA=1 SAGIT_UFS_PROBE=1` to compile and enable read-only LUN0 media with `0060-sagit-ufs-readonly-media.patch`. This requires `SAGIT_INCLUDE_PROBES=1`, which is the default. The build adds `sagit_ufs_media=1` only when media is enabled.

The profile sets `[kernel.prelink] early_security_init` as a single `bundle=address` string. The build checks that the installed prelink kit accepts `--early-security-init` and that the emitted `kernel.json` records the expected slid address.

```bash
# 1. Patch ADT security properties (use real per-build --boot-nonce or --random-nonce for hardware)
python3 scripts/patch-sagit-adt-security.py in.adt -o out.adt --boot-nonce <HEX> --report-json adt-report.json

# 2. Extract & cross-check 20H392 IOBlockStorageDevice bindings + emit Wave 2 glue
python3 scripts/build-stage3-storage-glue.py --kernel kernel.macho --adt out.adt --out-dir build/stage3-glue \
  --fail-on-source-storage --fail-on-missing-early-init

# 3. Verify Wave 2 prelink closure, dependency graph, ADT, manifest boot-args, and zero duplicates
python3 scripts/check-stage3-closure.py --kernel kernel.macho --adt out.adt --manifest manifest.json \
  --target-wave 2 --strict

# 4. Run offline read-only tool test suite
python3 scripts/test-stage3-tools.py
```

### Gate 3A Hardware Acceptance Criteria
- `corecrypto` POST PASSED; zero `OSMetaClass` duplicate-class errors.
- `IOStorageFamily`, `AppleARMPlatform`, `ApplePMGR`, `AppleMobileFileIntegrity`, `AppleImage4`, `CoreTrust`, `sandbox`, and `apfs` all load cleanly.
- `AMFI registered: TrustCache`; no `failed to read boot nonce hash` (`BNCH`) panic; no `AMFI: No PMGR?` panic.
- Boot progresses past security init to `Failed to mount root device` / `IOKitBSDInit` (before Phase 3B/3C UFS & APFS root mount).
