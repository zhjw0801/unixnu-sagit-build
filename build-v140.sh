#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
ROOT="$PWD"
SRC="$ROOT/unixnu-src"
DEV="$ROOT/unixnu-sagit"
DONOR="$ROOT/unixnu-sagit-donor"
PREFIX=/opt/unixnu-linux
export TMPDIR="${RUNNER_TEMP:-/tmp}"
export UNIXNU_TOOLCHAIN="$PREFIX"

echo "== shims =="
for shim in xcrun plutil codesign; do sudo install -m 0755 "$SRC/scripts/linux/$shim" "/usr/bin/$shim"; done

echo "== rebased driver edits for UniXNU 8542980d =="
git -C "$SRC" apply "$ROOT/rebased/01-driver-edits.patch"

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

echo "== donor patches: ladder 0006 + reserved-page log mirror 0033 on ilertnost base =="
cp "$ROOT/rebased/0006-sagit-boot-ladder.patch" "$DEV/patches/0006-sagit-boot-ladder.patch"
cp "$DONOR/patches/0033-sagit-log-to-reserved-page.patch" "$DEV/patches/"
sed -i '/0006-sagit-boot-ladder/d; /0033-sagit-log-to-reserved-page/d; /v2-extras.patch/d' "$DEV/patches/xnu/series"
printf '\n../0033-sagit-log-to-reserved-page.patch\n' >> "$DEV/patches/xnu/series"
if [ "${V140_VARIANT:-}" = "extra" ]; then
  cp "$ROOT/rebased/v2-extras.patch" "$DEV/patches/v2-extras.patch"
  printf '../v2-extras.patch\n' >> "$DEV/patches/xnu/series"
  echo "V140_VARIANT=extra: ladder + extras 0032 0041 0046 0049 0051 0052 0053 0054"
else
  printf '../0006-sagit-boot-ladder.patch\n' >> "$DEV/patches/xnu/series"
fi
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

echo "== XNU kernel (xiahaor script on ilertnost base + donor ladder/log patches) =="
cd "$ROOT"
mkdir -p "$DEV/tools"
cp "$DONOR/tools/build-xnu-sagit.sh" "$DEV/tools/build-xnu-sagit.sh"
# - drop pre-created tree/patches/libpthread (8542980d resolver links it; mkdir makes _link fail)
# - drop XNU_SOURCE_STORAGE / XNU_EXTRA_LD_ARCHIVES (they belong to the absent HFS/storage archives)
grep -v -e 'tree/patches/libpthread' -e 'XNU_SOURCE_STORAGE=1' -e 'XNU_EXTRA_LD_ARCHIVES=' "$DEV/tools/build-xnu-sagit.sh" > "$DEV/tools/build-xnu-sagit.ci.sh"
bash -n "$DEV/tools/build-xnu-sagit.ci.sh"
SRC="$SRC" TOOLCHAIN="$PREFIX" bash "$DEV/tools/build-xnu-sagit.ci.sh"