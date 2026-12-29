#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$ROOT/unixnu-src"
DEV="$ROOT/unixnu-sagit"
DONOR="$ROOT/unixnu-sagit-donor"
PREFIX=/opt/unixnu-linux
BUILD="$SRC/out/sagit/ios-16.7.16-20H392/sagit"
SAGIT_OWNED_MEMORY_SIZE="${SAGIT_OWNED_MEMORY_SIZE:-0x38000000}"
SAGIT_SMP_CPUS="${SAGIT_SMP_CPUS:-1}"
SAGIT_ARMCPU_GIC="${SAGIT_ARMCPU_GIC:-1}"
SAGIT_INCLUDE_PROBES="${SAGIT_INCLUDE_PROBES:-1}"
SAGIT_UFS_PROBE="${SAGIT_UFS_PROBE:-0}"
SAGIT_INPUT_PROBE="${SAGIT_INPUT_PROBE:-0}"
SAGIT_DISP_PROBE="${SAGIT_DISP_PROBE:-0}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --owned-memory-size)
      [ "$#" -ge 2 ] || { echo "--owned-memory-size requires a hex value" >&2; exit 2; }
      SAGIT_OWNED_MEMORY_SIZE="$2"
      shift 2
      ;;
    --owned-memory-size=*)
      SAGIT_OWNED_MEMORY_SIZE="${1#*=}"
      shift
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if [ "${V140_VARIANT:-}" = extra ]; then
  STAGE1B_RAMROOT="${STAGE1B_RAMROOT:-1}"
else
  STAGE1B_RAMROOT="${STAGE1B_RAMROOT:-0}"
fi
case "$STAGE1B_RAMROOT" in
  0|1) ;;
  *) echo "STAGE1B_RAMROOT must be 0 or 1" >&2; exit 2 ;;
esac
case "$SAGIT_SMP_CPUS" in
  1|2|4|8) ;;
  *) echo "SAGIT_SMP_CPUS must be 1, 2, 4, or 8" >&2; exit 2 ;;
esac
case "$SAGIT_ARMCPU_GIC" in
  0|1) ;;
  *) echo "SAGIT_ARMCPU_GIC must be 0 or 1" >&2; exit 2 ;;
esac
case "$SAGIT_INCLUDE_PROBES" in
  0|1) ;;
  *) echo "SAGIT_INCLUDE_PROBES must be 0 or 1" >&2; exit 2 ;;
esac
case "$SAGIT_UFS_PROBE" in
  0|1) ;;
  *) echo "SAGIT_UFS_PROBE must be 0 or 1" >&2; exit 2 ;;
esac
case "$SAGIT_INPUT_PROBE" in
  0|1) ;;
  *) echo "SAGIT_INPUT_PROBE must be 0 or 1" >&2; exit 2 ;;
esac
case "$SAGIT_DISP_PROBE" in
  0|1|2|3) ;;
  *) echo "SAGIT_DISP_PROBE must be 0, 1, 2, or 3" >&2; exit 2 ;;
esac
if [ "$SAGIT_INCLUDE_PROBES" = 0 ] &&
   { [ "$SAGIT_UFS_PROBE" != 0 ] || [ "$SAGIT_INPUT_PROBE" != 0 ] || [ "$SAGIT_DISP_PROBE" != 0 ]; }; then
  echo "SAGIT_UFS_PROBE/SAGIT_INPUT_PROBE/SAGIT_DISP_PROBE require SAGIT_INCLUDE_PROBES=1" >&2
  exit 2
fi
if [ "$SAGIT_SMP_CPUS" -gt 1 ]; then
  SAGIT_ARMCPU_GIC=1
fi
SAGIT_OWNED_MEMORY_SIZE="$(python3 "$ROOT/scripts/patch-sagit-adt-memory.py" --validate-size "$SAGIT_OWNED_MEMORY_SIZE")"
echo "Stage 2B config: STAGE1B_RAMROOT=$STAGE1B_RAMROOT SAGIT_OWNED_MEMORY_SIZE=$SAGIT_OWNED_MEMORY_SIZE SAGIT_ARMCPU_GIC=$SAGIT_ARMCPU_GIC SAGIT_SMP_CPUS=$SAGIT_SMP_CPUS SAGIT_INCLUDE_PROBES=$SAGIT_INCLUDE_PROBES SAGIT_UFS_PROBE=$SAGIT_UFS_PROBE SAGIT_INPUT_PROBE=$SAGIT_INPUT_PROBE SAGIT_DISP_PROBE=$SAGIT_DISP_PROBE"
export DONOR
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
if [ "$SAGIT_ARMCPU_GIC" = 1 ]; then
  python3 "$ROOT/scripts/patch-armcpu-msm8998.py" "$SRC/drivers/ArmCpu/ArmCpu.cpp"
fi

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
if [ "$STAGE1B_RAMROOT" = 1 ]; then
  python3 - "$PROF" <<'PY'
from pathlib import Path
import re
import sys

path = Path(sys.argv[1])
text = path.read_text()
roots = (
    '"roots" = ['
    '"com.apple.driver.AppleEffaceableStorage", '
    '"com.apple.kec.corecrypto", '
    '"com.apple.kec.Libm", '
    '"com.apple.AppleFSCompression.AppleFSCompressionTypeZlib", '
    '"com.apple.iokit.IOCryptoAcceleratorFamily"]'
)
updated, count = re.subn(r'^"roots"\s*=\s*\[[^\n]*\]$', roots, text, flags=re.M)
if count != 1:
    raise SystemExit(f'{path}: expected one roots entry, found {count}')
path.write_text(updated)
print(f'{path}: Stage 1B 5-root prelink closure configured')
PY
fi
grep -n 'chip_id\|ios_version\|"target"\|"sdk"\|"roots"' "$PROF" | head

mkdir -p "$SRC/profiles/os"
rm -rf "$SRC/profiles/os/ios-16.7.16-20H392"
cp -a "$DEV/profiles/os/ios-16.7.16-20H392" "$SRC/profiles/os/"

echo "== Sagit telemetry, DWC3 console and ladder patches on ilertnost base =="
cp "$ROOT/rebased/0055-sagit-ramoops-wdt.patch" "$DEV/patches/"
cp "$ROOT/rebased/0056-sagit-dwc3-console.patch" "$DEV/patches/"
sed -i '/0006-sagit-boot-ladder/d; /0033-sagit-log-to-reserved-page/d; /0055-sagit-ramoops-wdt/d; /0056-sagit-dwc3-console/d; /0057-sagit-ufs-ro-probe/d; /0058-sagit-spmi-touch-probe/d; /0059-sagit-mdss-display-probe/d; /v2-extras.patch/d; /sagit-v6-gic.patch/d' \
  "$DEV/patches/xnu/series"
printf '\n../0055-sagit-ramoops-wdt.patch\n../0056-sagit-dwc3-console.patch\n' >> "$DEV/patches/xnu/series"
if [ "$SAGIT_INCLUDE_PROBES" = 1 ]; then
  for probe_patch in \
    0057-sagit-ufs-ro-probe.patch \
    0058-sagit-spmi-touch-probe.patch \
    0059-sagit-mdss-display-probe.patch
  do
    cp "$ROOT/rebased/$probe_patch" "$DEV/patches/"
    printf '../%s\n' "$probe_patch" >> "$DEV/patches/xnu/series"
  done
fi
if [ "${V140_VARIANT:-}" = "extra" ]; then
  LADDER=v2-extras.patch
else
  LADDER=0006-sagit-boot-ladder.patch
fi
if [ "$LADDER" = "v2-extras.patch" ] && [ "$SAGIT_ARMCPU_GIC" = 1 ]; then
  python3 "$ROOT/scripts/strip-v2-extras-for-armcpu.py" \
    "$ROOT/rebased/$LADDER" "$DEV/patches/$LADDER"
else
  cp "$ROOT/rebased/$LADDER" "$DEV/patches/"
fi
if [ "$LADDER" != "v2-extras.patch" ] && [ "$SAGIT_ARMCPU_GIC" = 0 ]; then
  # ArmCpu skips GIC setup in this mode, so the plain ladder also needs the XNU GIC.
  awk '/^diff --git / {
    keep = $4 ~ /^b\/(osfmk\/arm64\/(sdm835_gic|sleh)\.c|osfmk\/conf\/files\.arm64|pexpert\/arm\/pe_fiq\.c)$/
  }
  keep' "$ROOT/rebased/v2-extras.patch" > "$DEV/patches/sagit-v6-gic.patch"
  printf "../sagit-v6-gic.patch\n" >> "$DEV/patches/xnu/series"
fi

RAMROOT_PATCHES=(
  0034-sagit-ramblock-personality.patch
  0035-sagit-hfs-register.patch
  0036-sagit-root-media-match.patch
  0040-sagit-no-mockfs-mountroot.patch
)
for patch in "${RAMROOT_PATCHES[@]}"; do
  sed -i "\|^../$patch$|d" "$DEV/patches/xnu/series"
done

python3 - "$DEV" "$STAGE1B_RAMROOT" <<'PY'
from pathlib import Path
import re
import sys
import tomllib

device = Path(sys.argv[1])
enabled = sys.argv[2] == "1"
builders = (
    "build-sagit-ramblock-stub.py",
    "build-source-storage-arm64.py",
    "build-sagit-hfs.py",
)
board = device / "board.toml"
text = board.read_text()
for script in builders:
    text = re.sub(rf'^[ \t]*"{re.escape(script)}",[ \t]*\n', "", text, flags=re.MULTILINE)
if enabled:
    anchor = '  "component:RamBlock",\n'
    if text.count(anchor) != 1:
        raise SystemExit(f"{board}: expected one component:RamBlock archive entry")
    text = text.replace(anchor, anchor + "".join(f'  "{script}",\n' for script in builders))
tomllib.loads(text)
board.write_text(text)

config = device / "configs/sagit_defconfig"
text = config.read_text()
text, count = re.subn(r"^CONFIG_XNU_NATIVE_RAM_BLOCK=[ny]$",
                      f"CONFIG_XNU_NATIVE_RAM_BLOCK={'y' if enabled else 'n'}",
                      text, flags=re.MULTILINE)
if count != 1 or "CONFIG_XNU_NATIVE_UFS=n" not in text.splitlines():
    raise SystemExit(f"{config}: expected one RAM block toggle and native UFS disabled")
config.write_text(text)
PY

if [ "$STAGE1B_RAMROOT" = 1 ]; then
  echo "== Stage 1B RAM-root archives and XNU patches =="
  install -d "$DEV/scripts" "$DEV/overlay"
  install -m 0644 "$ROOT/scripts/"*.py "$DEV/scripts/"
  cp -a "$ROOT/overlay/hfs-stub" "$DEV/overlay/"
  for patch in "${RAMROOT_PATCHES[@]}"; do
    cp "$ROOT/rebased/$patch" "$DEV/patches/"
    printf '../%s\n' "$patch" >> "$DEV/patches/xnu/series"
  done

  # 8542980d passes extra linker flags to LD_KERNEL_ARCHIVES. Feed the
  # same archive files into its XNU_EXTERNAL_KERNEL_ARCHIVES make argument.
  python3 - "$SRC/scripts/build-xnu-4k-baseline.sh" <<'PY'
from pathlib import Path
import sys

baseline = Path(sys.argv[1])
text = baseline.read_text()
anchor = '  EXTRA_MAKE_ARGS+=("XNU_EXTERNAL_KERNEL_ARCHIVES=$KERNEL_ARCHIVE_DEPENDENCIES")'
entry = '  KERNEL_ARCHIVE_DEPENDENCIES="$KERNEL_ARCHIVE_DEPENDENCIES ${XNU_EXTRA_ARCHIVE_DEPENDENCIES:-}"'
if text.count(anchor) != 1:
    raise SystemExit(f"{baseline}: expected the pinned XNU archive dependency argument")
if entry not in text:
    baseline.write_text(text.replace(anchor, entry + "\n" + anchor))
PY
  export XNU_SOURCE_STORAGE=1
  ARCHIVES=(
    "$BUILD/tree/build/source-storage-arm64/libSourceStorage.a"
    "$BUILD/tree/build/ram-block/libRamBlock.a"
    "$BUILD/tree/build/hfs-src-arm64/libHfsSource.a"
  )
  printf -v XNU_EXTRA_LD_ARCHIVES ' -Wl,-force_load,%s' "${ARCHIVES[@]}"
  printf -v XNU_EXTRA_ARCHIVE_DEPENDENCIES ' %s' "${ARCHIVES[@]}"
  export XNU_EXTRA_LD_ARCHIVES XNU_EXTRA_ARCHIVE_DEPENDENCIES
fi
printf '../%s\n' "$LADDER" >> "$DEV/patches/xnu/series"
tail -12 "$DEV/patches/xnu/series"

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
# - use the archive selection from this entry point
# - keep the corrected OS profile installed above and select the device explicitly
sed -e '\|tree/patches/libpthread|d' \
    -e '/^export XNU_SOURCE_STORAGE=/d' -e '/^export XNU_EXTRA_LD_ARCHIVES=/d' \
    -e '\|^mkdir -p "$SRC/profiles/os"$|d' -e '\|^rm -rf "$SRC/profiles/os/|d' \
    -e '\|^cp -a "$DEVICE_DIR/profiles/os/|d' \
    -e 's|^./unixnu build kernel$|./unixnu build kernel -D "$DEVICE_DIR"|' \
    "$DONOR/tools/build-xnu-sagit.sh" > "$DEV/tools/build-xnu-sagit.ci.sh"
bash -n "$DEV/tools/build-xnu-sagit.ci.sh"
if ! SRC="$SRC" TOOLCHAIN="$PREFIX" bash "$DEV/tools/build-xnu-sagit.ci.sh"; then
  echo "=== kernel-bootstrap.log error summary ===" >&2
  grep -n -C 3 -E ': (fatal )?error:' "$BUILD/logs/kernel-bootstrap.log" 2>/dev/null | tail -n 80 >&2 || true
  exit 1
fi

echo "== Sagit payload (STAGE1B_RAMROOT=$STAGE1B_RAMROOT) =="
packages=()
if ! command -v mkfs.fat >/dev/null; then
  packages+=(dosfstools)
fi
if [ "$STAGE1B_RAMROOT" = 1 ] &&
   { ! command -v mkfs.hfsplus >/dev/null || ! command -v fsck.hfsplus >/dev/null; }; then
  packages+=(hfsprogs)
fi
if [ "${#packages[@]}" -ne 0 ]; then
  sudo apt-get update -qq
  sudo apt-get install -y --no-install-recommends "${packages[@]}"
fi

OUT="$BUILD/kernel"
KERNEL="$OUT/kernel.macho"
if [ ! -s "$KERNEL" ]; then
  if [ "$STAGE1B_RAMROOT" = 1 ]; then
    echo "Stage 1B requires the completed prelinked kernel at $KERNEL" >&2
    exit 1
  fi
  KERNEL="$BUILD/tree/build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/mach.development.bcm2837.unstripped.noctf"
  echo "Prelinked kernel missing. Packaging the native .noctf fallback at $KERNEL." >&2
fi
[ -s "$KERNEL" ] || { echo "No kernel to package at $KERNEL" >&2; exit 1; }
STRIPPER="$DONOR/tools/strip-prelinked-kernel.py"
[ -f "$STRIPPER" ] || { echo "Kernel repacker missing at $STRIPPER" >&2; exit 1; }

mkdir -p "$OUT" "$DEV/out"
STAGE="$(mktemp -d "$OUT/.payload.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT
BOOT_ARGS="-v -enable_kprintf_spam debug=0x14e sagit_wdt=31"
ADT_GENERATOR="$DEV/tools/make-sagit-adt.py"
PACKER="$DEV/tools/mksagit-payload.py"
INITRD=()
if [ "$STAGE1B_RAMROOT" = 1 ]; then
  BOOT_ARGS="$BOOT_ARGS rd=md0"
  bash "$ROOT/tools/build-rootfs-hfs.sh" "$STAGE/rootfs.hfs"
  ADT_GENERATOR="$DONOR/tools/make-sagit-adt.py"
  PACKER="$DONOR/tools/mksagit-payload.py"
  INITRD=(--initrd "$STAGE/rootfs.hfs")
fi
if [ "$SAGIT_ARMCPU_GIC" = 1 ]; then
  BOOT_ARGS="$BOOT_ARGS armcpu-timer-intid=19"
else
  BOOT_ARGS="$BOOT_ARGS armcpu-skip-gic=1"
fi
if [ "$SAGIT_SMP_CPUS" -gt 1 ]; then
  BOOT_ARGS="$BOOT_ARGS smp=1 cpus=$SAGIT_SMP_CPUS"
elif [ "$SAGIT_ARMCPU_GIC" = 1 ]; then
  # XNU defaults to the full device-tree topology unless cpus= is explicit.
  BOOT_ARGS="$BOOT_ARGS cpus=1"
fi
if [ "$SAGIT_UFS_PROBE" = 1 ]; then
  BOOT_ARGS="$BOOT_ARGS sagit_ufs_probe=1"
fi
if [ "$SAGIT_INPUT_PROBE" = 1 ]; then
  BOOT_ARGS="$BOOT_ARGS sagit_input_probe=1"
fi
if [ "$SAGIT_DISP_PROBE" != 0 ]; then
  BOOT_ARGS="$BOOT_ARGS sagit_disp_probe=$SAGIT_DISP_PROBE"
fi
python3 "$STRIPPER" "$KERNEL" "$STAGE/kernel.stripped.macho"
UNIXNU_SRC="$SRC" python3 "$ADT_GENERATOR" \
  --output "$STAGE/kernel.macho.adt" --unique-chip-id 0x80150001A7FEC139
python3 "$ROOT/scripts/patch-sagit-adt-memory.py" \
  --input "$STAGE/kernel.macho.adt" \
  --owned-memory-size "$SAGIT_OWNED_MEMORY_SIZE"
python3 "$ROOT/tools/mksagit-payload-lzma.py" \
  --packer "$PACKER" --image "$STAGE/payload.img" \
  --out "$STAGE/payload.img.lzma" -- \
  --kernel "$STAGE/kernel.stripped.macho" --adt "$STAGE/kernel.macho.adt" \
  --size-mib 56 --timeout 3 --args="$BOOT_ARGS" "${INITRD[@]}"

python3 - "$STAGE" "$BOOT_ARGS" "$STAGE1B_RAMROOT" "$SAGIT_OWNED_MEMORY_SIZE" "$SAGIT_ARMCPU_GIC" "$SAGIT_SMP_CPUS" "$SAGIT_INCLUDE_PROBES" "$SAGIT_UFS_PROBE" "$SAGIT_INPUT_PROBE" "$SAGIT_DISP_PROBE" <<'PY'
import hashlib
import json
import sys
from pathlib import Path

stage = Path(sys.argv[1])
inner_initrd = sys.argv[3] == '1'
names = ['kernel.stripped.macho', 'kernel.macho.adt', 'payload.img', 'payload.img.lzma']
if inner_initrd:
    names.append('rootfs.hfs')
files = {}
for name in names:
    artifact = stage / name
    with artifact.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    files[name] = {'sha256': digest, 'bytes': artifact.stat().st_size}
manifest = {
    'boot_args': sys.argv[2],
    'inner_initrd': inner_initrd,
    'owned_memory_size': sys.argv[4],
    'armcpu_gic': sys.argv[5] == '1',
    'armcpu_skip_gic': 'armcpu-skip-gic=1' in sys.argv[2].split(),
    'smp_cpus': int(sys.argv[6]),
    'include_probes': sys.argv[7] == '1',
    'ufs_probe': int(sys.argv[8]),
    'input_probe': int(sys.argv[9]),
    'disp_probe': int(sys.argv[10]),
    'files': files,
}
(stage / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
PY
mv "$STAGE/payload.img" "$DEV/out/payload.img"
if [ "$STAGE1B_RAMROOT" = 1 ]; then
  mv "$STAGE/rootfs.hfs" "$OUT/"
else
  rm -f "$OUT/rootfs.hfs"
fi
mv "$STAGE"/{kernel.stripped.macho,kernel.macho.adt,payload.img.lzma,manifest.json} "$OUT/"
cat "$OUT/manifest.json"
