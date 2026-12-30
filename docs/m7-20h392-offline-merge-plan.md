# M7 20H392 offline closure and stage3-wave2 merge

## Verified inputs

- Restore IPSW SHA-256 `601cb23e740dacf8b61271fe02ffd5b3c146b518abb5a6e6b286e5f0475fe43b`.
- `OS.dmg` extracted at `/Volumes/BACKUP_A/sagit-20h392/offline-closure-20H392/OS.dmg`, 4,601,371,757 bytes, manifest SHA-384 matched.
- `Cryptex1,SystemOS.dmg` extracted at `/Volumes/BACKUP_A/sagit-20h392/offline-closure-20H392/Cryptex1,SystemOS.dmg`, 2,743,074,816 bytes, manifest SHA-384 matched.
- `StaticTrustCache` and `Cryptex1,SystemTrustCache` were extracted and validated against `BuildManifest.plist`.
- The generated two-module bundle is `2313ee1a8714c1e6b25cef9214a251ede67fa6eb4db1c33455294403b4126537`.
- The supplied three-module bundle `/Volumes/BACKUP_A/sagit-20h392/trustcache-20h392.bin` passed `inject-trustcache.py --validate-only`, with SHA-256 `2e6540a14aaffc9e13f2103a57a1b078e1711da11629116e42f8183e0504021d`, 3 modules, and 2,845 entries. This supplied bundle is the selected merge input because it preserves the third 30-entry module already present on the external disk.

## Userspace closure result

The two images mount read-only as `/Volumes/SydneyUpdate20H392.D20D201OS` and `/Volumes/SydneyUpdate20H392.D20D201SystemCryptex`.

- `launchd` is arm64, 541,600 bytes, SHA-256 `12370e5ee35bf28ae479b6c4b4455f4f4693ab803e37c5eb3032537c18cac61c`, with 2 declared dependencies.
- `backboardd` is arm64, 1,184,848 bytes, SHA-256 `7aa6f8bf5ea2c3634fb8c8916a4e9c3c84508de78eccf57ca65c1ae4f676267c`, with 46 declared dependencies.
- `SpringBoard` is arm64, 112,960 bytes, SHA-256 `ea835980610a95591fb349bca077840fab7bdd663efaa11ef054d91bc2125475`, with 4 declared dependencies.
- The framework implementations are in the System Cryptex dyld shared cache. The cache directory contains 44 files totaling 3,329,294,336 bytes. The OS volume contains the framework layout and app binaries, while the executable framework implementations resolve from the Cryptex cache.

The host closure is verified. Native rootfs staging, `launchd` as PID 1, and SpringBoard runtime execution remain unverified until the offline payload is assembled and booted in the next stage.

## OwnerData seed

- `owner-data-20H392-32.cdr` was created from the verified 20H392 `private/var` tree after enforcing the measured `launchd` SHA-256.
- Raw seed SHA-256 `53a0eea6d51b4e214f98884002a7fbec1c07e2c6a1267b324fafd8c59b2856b4`.
- Packed `DBRDISK1` seed `/Volumes/BACKUP_A/sagit-20h392/offline-closure-20H392/owner-data-20H392-32.dbr` preserves the same logical SHA-256.
- `seed-data-skip-setup.py --build=20H392 --no-auto-dim` produced `owner-data-20H392-skip.dbr` with packed SHA-256 `2df862a8a7dd25b4052679143ecd71bb88832269d718bdd81cec7ef4f86b11b4` and `LastSystemVersion=20H392` in the generated preferences.

## stage3-wave2 merge order

Use the existing arm64 XNU series order and keep the closure artifacts external to the Git worktree. The relevant sequence is already:

1. `offline-owner-boot-manifest.patch`
2. `offline-owner-systemos-mount.patch`
3. `zzy-native-gpu-addon-mount.patch`
4. `zzy-staged-system-apps.patch`
5. `zzyb-native-cryptex-os-view.patch`

The payload merge should then perform these offline-only steps.

1. Reserve `/chosen/memory-map/TrustCache` and inject the supplied three-module `ValidTrustCaches` bundle as `EFI/UniXNU/Payloads/kernel.macho.trustcache`.
2. Stage the verified `OS.dmg`, `Cryptex1,SystemOS.dmg`, root hash, and `owner-data-20H392-skip.dbr` into the stage3 payload assembly directory.
3. Keep the dyld cache source in `Cryptex1,SystemOS`. Do not copy framework stubs into RAM-root as if they were executable framework implementations.
4. Apply the 20H392 profile values for `os_volume_uuid`, `systemos_volume_uuid`, `trust_cache_sha256`, and `LastSystemVersion`.
5. Run `patch-sagit-adt-security.py`, `build-stage3-storage-glue.py`, `check-stage3-closure.py --target-wave 2 --strict`, and `test-stage3-tools.py` before any device-facing action.
6. Build an offline candidate with `STAGE3_WAVE2=1 STAGE1B_RAMROOT=1`. The acceptance target is native `launchd` PID 1 evidence from the candidate payload. No partition write is part of this merge.

The extraction, trust-cache validation, userspace audit, and OwnerData preparation are recorded in `reports/m7-20h392-offline-closure.json`.
