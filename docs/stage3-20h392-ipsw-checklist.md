# Stage 3 Offline IPSW & Rootfs Staging Checklist (`ios-16.7.16-20H392`)

> **Do NOT run downloads or partition edits until Phase 3B/3C authorization.**
> Staging directory: `/Volumes/BACKUP_A/sagit-20h392/` (measured **6.1 TiB free** on host external disk).
> Internal SSD `/` (308 GiB free) holds only XNU builds, prelink outputs, and small packed `DBRDISK1` seeds (~20–40 MiB).

---

## 1. Mandatory Pre-Stage Device Backups (Phase 3B Step 0, Read-Only)

Archive full raw dumps with `sha256sum` **before** any GPT or `unixnu` write:

```bash
BACKUP=/Volumes/BACKUP_A/mi6-backup
mkdir -p "$BACKUP"
# In OrangeFox recovery (adb -s 415f884, confirm ro.product.device == sagit):
#   sde40 (boot, stock SHA-256 42a0710aa6108a75ac5828323067c0d64852d76b8b5d1c95473eec942b279ae0)
#   sda15 (recovery), sda14 (persist), sda9 (misc), sda17 (userdata), LUN0 primary/backup GPT
# Check filesystem type of /dev/block/sda17 (blkid) — dual_sys/partition.py rejects ext4.
sha256sum "$BACKUP"/*.img > "$BACKUP/SHA256SUMS"
```

---

## 2. Offline IPSW Staging on `/Volumes/BACKUP_A` (No Device Writes)

Pinned `20H392` restore image (from `build-v140.sh`):
- URL: `https://updates.cdn-apple.com/2025FallFCS/fullrestores/122-77002/0281BFC6-38ED-485A-A8BE-8871861174B1/iPhone_4.7_P3_16.7.16_20H392_Restore.ipsw`
- SHA-256: `601cb23e740dacf8b61271fe02ffd5b3c146b518abb5a6e6b286e5f0475fe43b`

```bash
STAGE=/Volumes/BACKUP_A/sagit-20h392
IPSW="$STAGE/iPhone_4.7_P3_16.7.16_20H392_Restore.ipsw"
mkdir -p "$STAGE"

# Download & verify (when authorized)
curl -fL -C - --retry 5 -o "$IPSW" \
  "https://updates.cdn-apple.com/2025FallFCS/fullrestores/122-77002/0281BFC6-38ED-485A-A8BE-8871861174B1/iPhone_4.7_P3_16.7.16_20H392_Restore.ipsw"
echo "601cb23e740dacf8b61271fe02ffd5b3c146b518abb5a6e6b286e5f0475fe43b  $IPSW" | shasum -a 256 -c -

# Extract IPSW TrustCaches & preview SHNGROOT layout (dry-run first!)
cd /path/to/unixnu-src
python3 ./unixnu ipsw fetch StaticTrustCache -D "$DEV" --ipsw "$IPSW"
python3 ./unixnu ipsw fetch Cryptex1,SystemTrustCache -D "$DEV" --ipsw "$IPSW"
python3 ./unixnu build userdata --ipsw "$IPSW" --dry-run
```

Confirm from `--dry-run`:
1. Whether `Cryptex1,SystemOS` is present in `20H392` (`Cryptex1,SystemTrustCache` is already listed in `profile.toml:23`).
2. Total 1 MiB-aligned `SHNGROOT` size fits cleanly inside the planned **20 GiB `unixnu` GPT partition** (never unshrunk Android `userdata`).
3. Record exact `os_volume_uuid`, `os_image_sha256`, `systemos_volume_uuid`, and `systemos_image_sha256` into `profiles/os/ios-16.7.16-20H392/profile.toml` `[root]`.

---

## 3. TrustCache Bundle Packaging (`ValidTrustCaches`, NOT Raw IM4P DER)

DarwinBoot's `ValidTrustCaches` parser rejects raw IM4P DER (`Count` reads `0x02018230 > 128` → `EFI_COMPROMISED_DATA`).
- Pack both unchanged `20H392` modules (`StaticTrustCache` + `Cryptex1,SystemTrustCache`) into a single `ValidTrustCaches` v2 bundle (mirroring `unixnu-src/scripts/bundle-ipsw-trust.py` / `nuwa.toml:248`).
- Reserve `/chosen/memory-map/TrustCache`, pin the bundle SHA-256 in `[payload] trust_cache_sha256`, and enable `CONFIG_XNU_TRUST_CACHE_RUNTIME=y` (`unixnu-src/patches/xnu/native-trust-cache-runtime.patch`).

---

## 4. `20H392` vs `21H461` `prepare-owner-data-fixture.py` Delta

Do **not** run `unixnu-src/scripts/prepare-owner-data-fixture.py` verbatim on `20H392` — it has two `21H461`-specific assumptions:

| Item | `unixnu-src/scripts/prepare-owner-data-fixture.py` (`21H461`) | Required `20H392` Adjustment |
|---|---|---|
| `source` path (`line 21`) | Hardcodes `.cache/firmware/target-volumes/os-mount` | Point to attached read-only `20H392` `OS` disk image mount on `/Volumes/BACKUP_A` |
| `sbin/launchd` SHA-256 guard (`line 22`) | Hardcodes `21H461` `8cec9a3c44a443b08e977ccc5d577850316ad428c575dc01f09b018dbd5b6a25` | Pin the measured `20H392` `sbin/launchd` SHA-256 from the verified IPSW `OS` mount (never disable the check!) |
| `seed-data-skip-setup.py` `--build` | Defaults to `BUILD = '21H461'` (`line 27`) | Always pass `--build=20H392 --no-auto-dim` so `com.apple.migration` `LastSystemVersion` equals `20H392` |
| Seed container size | `32m` (`owner-data-32.cdr`) | Gate 3C (`launchd`): `32 MiB` `DBRDISK1` RAM seed (`owned_memory_size >= 0x40000000`). Gate 3D (`SpringBoard`): `1 GiB` sparse `DBRDISK1` RAM seed or `8 GiB` persistent `unixnu` UFS overlay to avoid `containermanagerd`/`PosterBoard` `ENOSPC`. |

---

## 5. `20H392` OS Image Copy & `SHNGROOT` Build (When Authorized)

```bash
# Build userdata-root.img on /Volumes/BACKUP_A (never write directly to sda17!)
python3 ./unixnu build userdata --ipsw "$IPSW"
# Verify window offsets, SHA-256s, and capacity in userdata-root.json
# Verify sde40 stock backup intact; flash SHNGROOT ONLY to the carved `unixnu` partition.
```

Before moving to Gate 3C, also run the offline Gate 3A checks in `docs/stage3-wave2-integration.md` §4 (`patch-sagit-adt-security.py`, `build-stage3-storage-glue.py`, `check-stage3-closure.py`, `test-stage3-tools.py`).
