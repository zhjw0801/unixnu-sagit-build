#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$ROOT/unixnu-src"
DEV="$ROOT/unixnu-sagit"
DONOR="$ROOT/unixnu-sagit-donor"
PREFIX=/opt/unixnu-linux
export TMPDIR="${RUNNER_TEMP:-/tmp}"
export UNIXNU_TOOLCHAIN="$PREFIX"

echo "== shims =="
for shim in xcrun plutil codesign; do sudo install -m 0755 "$SRC/scripts/linux/$shim" "/usr/bin/$shim"; done

echo "== rebased driver edits for UniXNU 8542980d =="
if ! git -C "$SRC" apply --reverse --check "$ROOT/rebased/01-driver-edits.patch" 2>/dev/null; then
  git -C "$SRC" apply "$ROOT/rebased/01-driver-edits.patch"
fi

echo "== ArmCpu sleep hook (weak import unresolved on XNU 8796; same fix as BLA-J build.sh) =="
python3 - "$SRC/drivers/ArmCpu/ArmCpu.cpp" <<'PY'
import sys
path = sys.argv[1]
text = open(path).read()
old = 'extern "C" void (*arm64_platform_sleep_hook) (boolean_t boot_cpu) __attribute__((weak_import));'
new = 'extern "C" void (*arm64_platform_sleep_hook) (boolean_t boot_cpu) = nullptr;'
if old in text:
    text = text.replace(old, new)
if '&arm64_platform_sleep_hook && ' in text:
    text = text.replace('&arm64_platform_sleep_hook && ', '')
if '&arm64_platform_sleep_hook' in text:
    raise SystemExit('ArmCpu.cpp: remaining &arm64_platform_sleep_hook reference')
if new not in text:
    raise SystemExit('ArmCpu.cpp: sleep hook declaration not found')
open(path, 'w').write(text)
print('ArmCpu.cpp: arm64_platform_sleep_hook defined locally, guard dropped')
PY

echo "== 0027 guard =="
python3 - "$SRC/package/UniXNUPkg/Driver/UniXNURamDiskDxe/UniXNURamDiskDxe.c" <<'PY'
import sys
p = sys.argv[1]
t = open(p).read()
if 'ExpandLzmaPayload' not in t:
    t = '/* ExpandLzmaPayload: payload expansion is done by SagitPkg RamDiskDxe in this build. */\n' + t
    open(p, 'w').write(t)
    print('marked UniXNURamDiskDxe.c to skip 0027')
PY

echo "== OS profile fixes for 8542980d =="
PROF="$DEV/profiles/os/ios-16.7.16-20H392/profile.toml"
sed -i 's/"chip_id" = 32785/"chip_id" = 32789/' "$PROF"
grep -q '^"ios_version"' "$PROF" || sed -i 's/^"sdk" = "16.0"$/"sdk" = "16.0"\n"ios_version" = "16.0"/' "$PROF"
sed -i 's/^"target" = "arm64-apple-ios16.0"$/"target" = "ios"/' "$PROF"
grep -n 'chip_id\|ios_version\|"target"\|"sdk"' "$PROF" | head

mkdir -p "$SRC/profiles/os"
rm -rf "$SRC/profiles/os/ios-16.7.16-20H392"
cp -a "$DEV/profiles/os/ios-16.7.16-20H392" "$SRC/profiles/os/"

echo "== Stage 1A telemetry and ladder patches on ilertnost base =="
cp "$ROOT/rebased/0055-sagit-ramoops-wdt.patch" "$DEV/patches/"
sed -i '/0006-sagit-boot-ladder/d; /0033-sagit-log-to-reserved-page/d; /0055-sagit-ramoops-wdt/d; /v2-extras.patch/d' \
  "$DEV/patches/xnu/series"
printf '\n../0055-sagit-ramoops-wdt.patch\n' >> "$DEV/patches/xnu/series"
if [ "${V140_VARIANT:-}" = "extra" ]; then
  LADDER=v2-extras.patch
else
  LADDER=0006-sagit-boot-ladder.patch
fi
cp "$ROOT/rebased/$LADDER" "$DEV/patches/"
printf '../%s\n' "$LADDER" >> "$DEV/patches/xnu/series"
tail -8 "$DEV/patches/xnu/series"

echo "== IPSW =="
IPSW_URL="https://updates.cdn-apple.com/2025FallFCS/fullrestores/122-77002/0281BFC6-38ED-485A-A8BE-8871861174B1/iPhone_4.7_P3_16.7.16_20H392_Restore.ipsw"
IPSW_SHA256="601cb23e740dacf8b61271fe02ffd5b3c146b518abb5a6e6b286e5f0475fe43b"
curl -fL --retry 3 -o "$ROOT/iphone8.ipsw" "$IPSW_URL"
echo "$IPSW_SHA256  $ROOT/iphone8.ipsw" | sha256sum -c -

echo "== unixnu fetch =="
cd "$SRC"
python3 ./unixnu fetch -D "$DEV"

echo "== prelink 0026 guard: upstream 0025 is truncated, 0026 carries libm rows + span shrink =="
python3 - "$SRC/kits/XnuPrelink/emit_prelink.py" <<'PY'
import sys
p = sys.argv[1]
t = open(p).read()
key = "newer Libm whose tables"
if key not in t:
    t = "# newer Libm whose tables: emitted by 0026 (0025 is truncated upstream)\n" + t
    open(p, "w").write(t)
    print("sentinel inserted: 0025 skipped, 0026 will apply")
else:
    print("libm sentinel already present")
PY

echo "== kernelcache =="
KC="$(python3 ./unixnu ipsw fetch KernelCache -D "$DEV" --ipsw "$ROOT/iphone8.ipsw" | tail -1)"
echo "kernelcache: $KC"
export UNIXNU_KERNELCACHE="$KC"
rm -f "$ROOT/iphone8.ipsw"

echo "== XNU kernel (xiahaor build script on ilertnost base) =="
cd "$ROOT"
mkdir -p "$DEV/tools"
# - drop pre-created tree/patches/libpthread (8542980d resolver links it; mkdir makes _link fail)
# - drop XNU_SOURCE_STORAGE / XNU_EXTRA_LD_ARCHIVES (they belong to the absent HFS/storage archives)
# - keep the corrected OS profile installed above and select the device explicitly
sed -e '\|tree/patches/libpthread|d' \
    -e '/^export XNU_SOURCE_STORAGE=/d' -e '/^export XNU_EXTRA_LD_ARCHIVES=/d' \
    -e '\|^mkdir -p "$SRC/profiles/os"$|d' -e '\|^rm -rf "$SRC/profiles/os/|d' \
    -e '\|^cp -a "$DEVICE_DIR/profiles/os/|d' \
    -e 's|^./unixnu build kernel$|./unixnu build kernel -D "$DEVICE_DIR"|' \
    "$DONOR/tools/build-xnu-sagit.sh" > "$DEV/tools/build-xnu-sagit.ci.sh"
bash -n "$DEV/tools/build-xnu-sagit.ci.sh"
SRC="$SRC" TOOLCHAIN="$PREFIX" bash "$DEV/tools/build-xnu-sagit.ci.sh"

echo "== Stage 1A payload (no inner initrd) =="
if ! command -v mkfs.fat >/dev/null; then
  sudo apt-get update -qq
  sudo apt-get install -y --no-install-recommends dosfstools
fi

BUILD="$SRC/out/sagit/ios-16.7.16-20H392/sagit"
OUT="$BUILD/kernel"
KERNEL="$OUT/kernel.macho"
if [ ! -s "$KERNEL" ]; then
  KERNEL="$BUILD/tree/build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/mach.development.bcm2837.unstripped.noctf"
  echo "Prelinked kernel missing. Packaging the native .noctf fallback at $KERNEL." >&2
fi
[ -s "$KERNEL" ] || { echo "No kernel to package at $KERNEL" >&2; exit 1; }
STRIPPER="$DONOR/tools/strip-prelinked-kernel.py"
[ -f "$STRIPPER" ] || { echo "Kernel repacker missing at $STRIPPER" >&2; exit 1; }

mkdir -p "$OUT" "$DEV/out"
STAGE="$(mktemp -d "$DEV/out/.stage1a.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT
BOOT_ARGS="-v -enable_kprintf_spam debug=0x14e sagit_wdt=25"
python3 "$STRIPPER" "$KERNEL" "$STAGE/kernel.stripped.macho"
UNIXNU_SRC="$SRC" python3 "$DEV/tools/make-sagit-adt.py" \
  --output "$STAGE/kernel.macho.adt" --unique-chip-id 0x80150001A7FEC139
python3 "$ROOT/tools/mksagit-payload-lzma.py" \
  --packer "$DEV/tools/mksagit-payload.py" --image "$STAGE/payload.img" \
  --out "$STAGE/payload.img.lzma" -- \
  --kernel "$STAGE/kernel.stripped.macho" --adt "$STAGE/kernel.macho.adt" \
  --size-mib 56 --timeout 3 --args="$BOOT_ARGS"

python3 - "$STAGE" "$BOOT_ARGS" <<'PY'
import hashlib
import json
import sys
from pathlib import Path

stage = Path(sys.argv[1])
files = {}
for name in ('kernel.stripped.macho', 'kernel.macho.adt', 'payload.img', 'payload.img.lzma'):
    artifact = stage / name
    with artifact.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    files[name] = {'sha256': digest, 'bytes': artifact.stat().st_size}
manifest = {'boot_args': sys.argv[2], 'inner_initrd': False, 'files': files}
(stage / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
PY
mv "$STAGE/payload.img" "$DEV/out/payload.img"
mv "$STAGE"/{kernel.stripped.macho,kernel.macho.adt,payload.img.lzma,manifest.json} "$OUT/"
cat "$OUT/manifest.json"
