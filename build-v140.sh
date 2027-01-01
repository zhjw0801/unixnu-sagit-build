#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="${UNIXNU_SRC:-$ROOT/unixnu-src}"
DEV="${UNIXNU_DEVICE:-$ROOT/unixnu-sagit}"
DONOR="${UNIXNU_DONOR:-$ROOT/unixnu-sagit-donor}"
DEFAULT_LINUX_TOOLCHAIN=/opt/unixnu-linux
XCODE_TOOLCHAIN_BIN=/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin
XCODE_CLANG="$XCODE_TOOLCHAIN_BIN/clang"
XCODE_CLANGXX="$XCODE_TOOLCHAIN_BIN/clang++"
PREFIX="${UNIXNU_TOOLCHAIN:-/opt/unixnu-linux}"
BUILD="$SRC/out/sagit/ios-16.7.16-20H392/sagit"
SAGIT_OWNED_MEMORY_SIZE="${SAGIT_OWNED_MEMORY_SIZE:-0x38000000}"
SAGIT_SMP_CPUS="${SAGIT_SMP_CPUS:-1}"
SAGIT_ARMCPU_GIC="${SAGIT_ARMCPU_GIC:-0}"
SAGIT_INCLUDE_PROBES="${SAGIT_INCLUDE_PROBES:-1}"
SAGIT_UFS_PROBE="${SAGIT_UFS_PROBE:-0}"
SAGIT_INPUT_PROBE="${SAGIT_INPUT_PROBE:-0}"
SAGIT_DISP_PROBE="${SAGIT_DISP_PROBE:-0}"
SAGIT_HID_PUBLISH="${SAGIT_HID_PUBLISH:-0}"
SAGIT_UFS_MEDIA="${SAGIT_UFS_MEDIA:-0}"
SAGIT_FB_SAMPLE="${SAGIT_FB_SAMPLE:-0}"
SAGIT_TOUCH_CONFIGURE="${SAGIT_TOUCH_CONFIGURE:-0}"
SAGIT_IOHID_SOURCE="${SAGIT_IOHID_SOURCE:-}"
export SAGIT_SOURCE_IOHID="${SAGIT_SOURCE_IOHID:-0}"
export SAGIT_SOURCE_EVENTS="${SAGIT_SOURCE_EVENTS:-0}"
PINNED_STOCK_KERNELCACHE_SHA256=ae36144edbd1aebce562b662ed0c19053c95026d0950eeab5c9e695fe72e2f71
PINNED_20H392_IPSW_URL=https://updates.cdn-apple.com/2025FallFCS/fullrestores/122-77002/0281BFC6-38ED-485A-A8BE-8871861174B1/iPhone_4.7_P3_16.7.16_20H392_Restore.ipsw
PINNED_20H392_IPSW_SHA256=601cb23e740dacf8b61271fe02ffd5b3c146b518abb5a6e6b286e5f0475fe43b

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
case "$SAGIT_HID_PUBLISH" in
  0|1) ;;
  *) echo "SAGIT_HID_PUBLISH must be 0 or 1" >&2; exit 2 ;;
esac
case "$SAGIT_UFS_MEDIA" in
  0|1) ;;
  *) echo "SAGIT_UFS_MEDIA must be 0 or 1" >&2; exit 2 ;;
esac
if [ "$SAGIT_INCLUDE_PROBES" = 0 ] &&
   { [ "$SAGIT_UFS_PROBE" != 0 ] || [ "$SAGIT_INPUT_PROBE" != 0 ] ||
     [ "$SAGIT_DISP_PROBE" != 0 ] || [ "$SAGIT_HID_PUBLISH" != 0 ] ||
     [ "$SAGIT_UFS_MEDIA" != 0 ]; }; then
  echo "SAGIT_UFS_PROBE/SAGIT_INPUT_PROBE/SAGIT_DISP_PROBE/SAGIT_HID_PUBLISH/SAGIT_UFS_MEDIA require SAGIT_INCLUDE_PROBES=1" >&2
  exit 2
fi
if [ "$SAGIT_UFS_MEDIA" = 1 ] && [ "$STAGE1B_RAMROOT" != 1 ]; then
  echo "SAGIT_UFS_MEDIA=1 requires STAGE1B_RAMROOT=1" >&2
  exit 2
fi
if [ "$SAGIT_HID_PUBLISH" = 1 ] && [ "$SAGIT_INPUT_PROBE" != 1 ]; then
  echo "SAGIT_HID_PUBLISH=1 requires SAGIT_INPUT_PROBE=1" >&2
  exit 2
fi
if [[ ! "$SAGIT_FB_SAMPLE" =~ ^[01]$ || ! "$SAGIT_TOUCH_CONFIGURE" =~ ^[01]$ ]]; then
  echo "SAGIT_FB_SAMPLE and SAGIT_TOUCH_CONFIGURE must be 0 or 1" >&2
  exit 2
fi
if [ "$SAGIT_FB_SAMPLE" = 1 ] && [ "$SAGIT_DISP_PROBE" != 2 ]; then
  echo "SAGIT_FB_SAMPLE=1 requires SAGIT_DISP_PROBE=2" >&2
  exit 2
fi
if [ "$SAGIT_TOUCH_CONFIGURE" = 1 ] && [ "$SAGIT_INPUT_PROBE" != 1 ]; then
  echo "SAGIT_TOUCH_CONFIGURE=1 requires SAGIT_INPUT_PROBE=1" >&2
  exit 2
fi
case "$SAGIT_SOURCE_IOHID" in
  0) ;;
  1)
    if [ -z "$SAGIT_IOHID_SOURCE" ] || [ "$(uname -s)" != Darwin ]; then
      echo "SAGIT_SOURCE_IOHID=1 requires macOS and SAGIT_IOHID_SOURCE" >&2
      exit 2
    fi
    export SAGIT_IOHID_DRIVER="$ROOT/drivers/SagitDigitizer.cpp"
    ;;
  *) echo "SAGIT_SOURCE_IOHID must be 0 or 1" >&2; exit 2 ;;
esac
case "$SAGIT_SOURCE_EVENTS" in
  0) ;;
  1)
    if [ "$SAGIT_SOURCE_IOHID" != 1 ] || [ "$STAGE1B_RAMROOT" != 1 ]; then
      echo "SAGIT_SOURCE_EVENTS=1 requires SAGIT_SOURCE_IOHID=1 and STAGE1B_RAMROOT=1" >&2
      exit 2
    fi
    ;;
  *) echo "SAGIT_SOURCE_EVENTS must be 0 or 1" >&2; exit 2 ;;
esac
if [ -n "$SAGIT_IOHID_SOURCE" ]; then
  if [ "$STAGE1B_RAMROOT" != 1 ] || [ "$SAGIT_HID_PUBLISH" != 1 ]; then
    echo "SAGIT_IOHID_SOURCE requires STAGE1B_RAMROOT=1 and SAGIT_HID_PUBLISH=1" >&2
    exit 2
  fi
  SAGIT_IOHID_SOURCE="$(cd "$SAGIT_IOHID_SOURCE" && pwd -P)"
  export SAGIT_IOHID_SOURCE
fi
if [ "$SAGIT_SMP_CPUS" -gt 1 ]; then
  SAGIT_ARMCPU_GIC=1
fi
SAGIT_OWNED_MEMORY_SIZE="$(python3 "$ROOT/scripts/patch-sagit-adt-memory.py" --validate-size "$SAGIT_OWNED_MEMORY_SIZE")"
echo "Stage 2B config: STAGE1B_RAMROOT=$STAGE1B_RAMROOT SAGIT_OWNED_MEMORY_SIZE=$SAGIT_OWNED_MEMORY_SIZE SAGIT_ARMCPU_GIC=$SAGIT_ARMCPU_GIC SAGIT_SMP_CPUS=$SAGIT_SMP_CPUS SAGIT_INCLUDE_PROBES=$SAGIT_INCLUDE_PROBES SAGIT_UFS_PROBE=$SAGIT_UFS_PROBE SAGIT_INPUT_PROBE=$SAGIT_INPUT_PROBE SAGIT_DISP_PROBE=$SAGIT_DISP_PROBE SAGIT_HID_PUBLISH=$SAGIT_HID_PUBLISH SAGIT_UFS_MEDIA=$SAGIT_UFS_MEDIA"

validate_kernelcache_file() {
  local path="$1"
  local expected_sha256="$2"
  python3 - "$path" "$expected_sha256" <<'PY'
import hashlib
import pathlib
import struct
import sys

path = pathlib.Path(sys.argv[1])
expected = sys.argv[2].lower()
if path.is_symlink():
    raise SystemExit(f"kernelcache must be a regular file, not a symlink: {path}")
try:
    stat = path.stat()
except OSError as exc:
    raise SystemExit(f"cannot stat kernelcache {path}: {exc}")
if not path.is_file():
    raise SystemExit(f"kernelcache is not a regular file: {path}")
if stat.st_size < 32:
    raise SystemExit(f"kernelcache is too short to be a Mach-O: {path}")
with path.open("rb") as stream:
    header = stream.read(32)
if len(header) < 32:
    raise SystemExit(f"kernelcache is too short to be a Mach-O: {path}")
magic, cputype, _cpusubtype, filetype = struct.unpack_from("<IIII", header, 0)
if magic != 0xFEEDFACF:
    raise SystemExit(
        f"kernelcache is not a 64-bit Mach-O: {path} (magic=0x{magic:08x})"
    )
if cputype != 0x0100000C:
    raise SystemExit(
        f"kernelcache is not an ARM64 Mach-O: {path} "
        f"(cputype=0x{cputype:08x})"
    )
if filetype != 2:
    raise SystemExit(
        f"kernelcache is not an MH_EXECUTE Mach-O: {path} "
        f"(filetype=0x{filetype:08x})"
    )
digest = hashlib.sha256()
with path.open("rb") as stream:
    while True:
        chunk = stream.read(1024 * 1024)
        if not chunk:
            break
        digest.update(chunk)
actual = digest.hexdigest()
if actual != expected:
    raise SystemExit(
        f"kernelcache SHA-256 mismatch: got {actual}, expected {expected}"
    )
print(actual)
PY
}

validate_kernelcache_reuse_path() {
  local path="$1"
  local expected_sha256="$2"
  if [ -z "$path" ]; then
    echo "UNIXNU_KERNELCACHE is empty" >&2
    return 1
  fi
  if [ -L "$path" ]; then
    echo "UNIXNU_KERNELCACHE must be a regular file, not a symlink: $path" >&2
    return 1
  fi
  if [ ! -f "$path" ]; then
    echo "UNIXNU_KERNELCACHE is not an existing regular file: $path" >&2
    return 1
  fi
  validate_kernelcache_file "$path" "$expected_sha256"
}

# Explicit UNIXNU_TOOLCHAIN is authoritative. Without it, keep the Linux CI
# prefix when present and fall back to Xcode only on macOS when that prefix is
# absent and both Xcode compilers are executable.
TOOLCHAIN_KIND=linux
if [ -z "${UNIXNU_TOOLCHAIN:-}" ] &&
   [ ! -e "$DEFAULT_LINUX_TOOLCHAIN" ] && [ ! -L "$DEFAULT_LINUX_TOOLCHAIN" ]; then
  if [ "$(uname -s)" = Darwin ] &&
     [ -x "$XCODE_CLANG" ] && [ -x "$XCODE_CLANGXX" ]; then
    PREFIX="$XCODE_TOOLCHAIN_BIN"
    TOOLCHAIN_KIND=xcode
  else
    TOOLCHAIN_KIND=none
  fi
fi

export DONOR
export TMPDIR="${RUNNER_TEMP:-/tmp}"
export UNIXNU_TOOLCHAIN="$PREFIX"
if [ "$TOOLCHAIN_KIND" = xcode ]; then
  export PATH="$XCODE_TOOLCHAIN_BIN:$PATH"
fi
if [ -n "${SOURCE_DATE_EPOCH:-}" ]; then
  export TZ=UTC
  KERNEL_BUILD_DATE="$(python3 - "$SOURCE_DATE_EPOCH" <<'PY'
from datetime import datetime, timezone
import sys

epoch = int(sys.argv[1])
if not 0 <= epoch <= 0xffffffff - 2082844800:
    raise SystemExit("SOURCE_DATE_EPOCH is outside the supported HFS+ range")
print(datetime.fromtimestamp(epoch, timezone.utc).strftime("%a %b %d %H:%M:%S UTC %Y"))
PY
  )"
  export KERNEL_BUILD_DATE
  export KERNEL_BUILD_OBJROOT=sagit/DEVELOPMENT_ARM64_BCM2837
  export SAGIT_CPP_MAP="-ffile-prefix-map=$SRC=/unixnu-src -ffile-prefix-map=$DEV=/unixnu-sagit -ffile-prefix-map=$DONOR=/unixnu-donor"
  export SAGIT_XCODE_REBUILD=0
  if [ "$TOOLCHAIN_KIND" = xcode ]; then
    export SAGIT_XCODE_REBUILD=1
  fi
fi

check_preflight_dir() {
  local kind="$1"
  local variable="$2"
  local path="$3"
  if [ ! -d "$path" ]; then
    echo "Missing $kind directory ($variable): $path" >&2
    return 1
  fi
}
check_preflight_path() {
  local kind="$1"
  local variable="$2"
  local path="$3"
  if [ ! -e "$path" ]; then
    echo "Missing $kind ($variable): $path" >&2
    return 1
  fi
}
check_preflight_executable() {
  local kind="$1"
  local variable="$2"
  local path="$3"
  if [ ! -x "$path" ]; then
    echo "Missing executable $kind ($variable): $path" >&2
    return 1
  fi
}
check_linux_toolchain() {
  local prefix="$1"
  local relative
  # These are the Linux prefix paths scripts/unixnu/kernel.py requires.
  for relative in \
    llvm/bin/clang \
    CommandLineTools/usr/bin/ld \
    CommandLineTools/usr/bin/xnu-host-cc \
    CommandLineTools/usr/libexec/migcom \
    XcodeDefault.xctoolchain/usr/bin/iig \
    bin/lzfse
  do
    check_preflight_path "Linux toolchain component" UNIXNU_TOOLCHAIN "$prefix/$relative" || return 1
  done
  check_preflight_executable "Linux toolchain clang" UNIXNU_TOOLCHAIN "$prefix/llvm/bin/clang" || return 1
}
preflight_status=0
check_preflight_dir source UNIXNU_SRC "$SRC" || preflight_status=1
check_preflight_dir device UNIXNU_DEVICE "$DEV" || preflight_status=1
check_preflight_dir donor UNIXNU_DONOR "$DONOR" || preflight_status=1
if [ "$TOOLCHAIN_KIND" = xcode ]; then
  check_preflight_executable "Xcode clang" XCODE_CLANG "$XCODE_CLANG" || preflight_status=1
  check_preflight_executable "Xcode clang++" XCODE_CLANGXX "$XCODE_CLANGXX" || preflight_status=1
elif [ "$TOOLCHAIN_KIND" = linux ]; then
  check_preflight_dir toolchain UNIXNU_TOOLCHAIN "$PREFIX" || preflight_status=1
  if [ -d "$PREFIX" ]; then
    check_linux_toolchain "$PREFIX" || preflight_status=1
  fi
else
  echo "No usable toolchain: $DEFAULT_LINUX_TOOLCHAIN is absent and macOS Xcode clang/clang++ are unavailable at $XCODE_TOOLCHAIN_BIN; set UNIXNU_TOOLCHAIN to a complete Linux toolchain or install Xcode" >&2
  preflight_status=1
fi
if [ "$preflight_status" -ne 0 ]; then
  exit 1
fi

echo "== shims =="
if [ "$TOOLCHAIN_KIND" = xcode ]; then
  # The source shims provide xcrun/plutil/codesign on Linux; macOS uses the
  # equivalent Xcode tools already installed in /usr/bin.
  echo "Using macOS Xcode tools from $XCODE_TOOLCHAIN_BIN"
else
  for shim in xcrun plutil codesign; do sudo install -m 0755 "$SRC/scripts/linux/$shim" "/usr/bin/$shim"; done
fi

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
# BSD sed requires an argument for -i, while GNU sed accepts an omitted one.
# A disposable suffix keeps the in-place edits portable on both platforms.
sed_in_place() {
  local expression="$1"
  local path="$2"
  sed -i.bak "$expression" "$path"
  rm -f "${path}.bak"
}
sed_in_place 's/"chip_id" = 32785/"chip_id" = 32789/' "$PROF"
grep -q '^"ios_version"' "$PROF" || sed_in_place 's/^"sdk" = "16.0"$/"sdk" = "16.0"\n"ios_version" = "16.0"/' "$PROF"
sed_in_place 's/^"target" = "arm64-apple-ios16.0"$/"target" = "ios"/' "$PROF"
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
sed_in_place '/0006-sagit-boot-ladder/d; /0033-sagit-log-to-reserved-page/d; /0055-sagit-ramoops-wdt/d; /0056-sagit-dwc3-console/d; /0057-sagit-ufs-ro-probe/d; /0058-sagit-spmi-touch-probe/d; /0059-sagit-mdss-display-probe/d; /0060-sagit-ufs-readonly-media/d; /0061-sagit-hid-input-publication/d; /v2-extras.patch/d; /sagit-v6-gic.patch/d' \
  "$DEV/patches/xnu/series"
printf '\n../0055-sagit-ramoops-wdt.patch\n../0056-sagit-dwc3-console.patch\n' >> "$DEV/patches/xnu/series"
sed_in_place '/0062-sagit-hid-parser/d' "$DEV/patches/xnu/series"
sed_in_place '/0063-sagit-source-iohid/d' "$DEV/patches/xnu/series"
if [ "$SAGIT_INCLUDE_PROBES" = 1 ]; then
  for probe_patch in \
    0057-sagit-ufs-ro-probe.patch \
    0058-sagit-spmi-touch-probe.patch \
    0059-sagit-mdss-display-probe.patch \
    0061-sagit-hid-input-publication.patch
  do
    cp "$ROOT/rebased/$probe_patch" "$DEV/patches/"
    printf '../%s\n' "$probe_patch" >> "$DEV/patches/xnu/series"
  done
fi
if [ -n "$SAGIT_IOHID_SOURCE" ]; then
  cp "$ROOT/rebased/0062-sagit-hid-parser.patch" "$DEV/patches/"
  printf '../0062-sagit-hid-parser.patch\n' >> "$DEV/patches/xnu/series"
fi
if [ "$SAGIT_SOURCE_IOHID" = 1 ]; then
  cp "$ROOT/rebased/0063-sagit-source-iohid.patch" "$DEV/patches/"
  printf '../0063-sagit-source-iohid.patch\n' >> "$DEV/patches/xnu/series"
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
if [ "$STAGE1B_RAMROOT" = 1 ] && [ "$SAGIT_INCLUDE_PROBES" = 1 ]; then
  RAMROOT_PATCHES+=(0060-sagit-ufs-readonly-media.patch)
fi
# Remove every selected RAMROOT entry before re-appending.  0060 is also
# dropped by the unconditional cleanup above so toggling RAMROOT or probes off
# cannot leave a stale series entry behind.
for patch in "${RAMROOT_PATCHES[@]}"; do
  sed_in_place "\|^../$patch$|d" "$DEV/patches/xnu/series"
done

python3 - "$DEV" "$STAGE1B_RAMROOT" <<'PY'
import os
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
prelink_check = "verify-stage1b-archives.py"
hid_builder = "build-sagit-hid-arm64.py"
board = device / "board.toml"
text = board.read_text()
for script in (*builders, hid_builder, prelink_check):
    text = re.sub(rf'^[ \t]*"{re.escape(script)}",[ \t]*\n', "", text, flags=re.MULTILINE)
if enabled:
    if os.environ.get("SAGIT_IOHID_SOURCE"):
        builders += (hid_builder,)
    anchor = '  "component:RamBlock",\n'
    if text.count(anchor) != 1:
        raise SystemExit(f"{board}: expected one component:RamBlock archive entry")
    text = text.replace(anchor, anchor + "".join(f'  "{script}",\n' for script in builders))
    archives = re.search(r"(?ms)^archives = \[\n(?P<body>.*?)^\]\n", text)
    if archives is None:
        raise SystemExit(f"{board}: expected an archives array")
    archive_body = archives.group("body")
    mockfs_entry = '  "build-mockfs-fixture.py",\n'
    if not re.search(r'^[ \t]*"build-mockfs-fixture\.py",[ \t]*$', archive_body, flags=re.MULTILINE):
        archive_body += mockfs_entry
    # This archive recipe runs after HFS/mockfs and before the final XNU link.
    archive_body += f'  "{prelink_check}",\n'
    text = text[:archives.start("body")] + archive_body + text[archives.end("body"):]
tomllib.loads(text)
board.write_text(text)

config = device / "configs/sagit_defconfig"
text = config.read_text()
text, count = re.subn(r"^CONFIG_XNU_NATIVE_RAM_BLOCK=[ny]$",
                      f"CONFIG_XNU_NATIVE_RAM_BLOCK={'y' if enabled else 'n'}",
                      text, flags=re.MULTILINE)
text, mockfs_count = re.subn(r"^CONFIG_XNU_SOURCE_MOCKFS=[ny]$",
                             "CONFIG_XNU_SOURCE_MOCKFS=y",
                             text, flags=re.MULTILINE)
if count != 1 or mockfs_count != 1 or "CONFIG_XNU_NATIVE_UFS=n" not in text.splitlines():
    raise SystemExit(f"{config}: expected one RAM block toggle, one mockfs linkage toggle, and native UFS disabled")
config.write_text(text)
PY

export XNU_SAGIT_UFS_MEDIA_HEADERS=0
if [ "$STAGE1B_RAMROOT" = 1 ]; then
  echo "== Stage 1B RAM-root archives and XNU patches =="
  install -d "$DEV/scripts" "$DEV/overlay"
  install -m 0644 "$ROOT/scripts/"*.py "$DEV/scripts/"
  cat > "$DEV/scripts/verify-stage1b-archives.py" <<'PY_PRELINK'
#!/usr/bin/env python3
"""Verify the HFS and mockfs archives immediately before the final XNU link."""
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
CHECKS = (
    (
        ROOT / "build/hfs-src-arm64/libHfsSource.a",
        ("hfs_iokit.o", "hfs_vfsops.o", "hfs_vnops.o"),
        ("_sagit_hfs_register", "_hfs_vfsops", "_hfs_vnodeop_opv_desc"),
    ),
    (
        ROOT / "build/mockfs-fixture/libmockfs_fixture.a",
        ("mockfs_fsnode.o", "mockfs_vfsops.o", "mockfs_vnops.o"),
        ("_mockfs_vfsops", "_mockfs_vnodeop_opv_desc"),
    ),
)


def run_tool(*args):
    result = subprocess.run(["xcrun", *args], capture_output=True, text=True)
    if result.returncode:
        detail = result.stderr.strip() or result.stdout.strip()
        raise SystemExit(f"Stage 1B pre-link: {' '.join(args)} failed: {detail}")
    return result.stdout


for archive, members, symbols in CHECKS:
    if not archive.is_file() or archive.stat().st_size == 0:
        raise SystemExit(f"Stage 1B pre-link: missing archive {archive}")
    actual_members = set(run_tool("ar", "t", str(archive)).splitlines())
    missing_members = sorted(set(members) - actual_members)
    if missing_members:
        raise SystemExit(
            f"Stage 1B pre-link: {archive.name} missing members: "
            + ", ".join(missing_members)
        )
    actual_symbols = {
        line.strip()
        for line in run_tool("nm", "-gU", "-j", str(archive)).splitlines()
        if line.strip().startswith("_")
    }
    missing_symbols = sorted(set(symbols) - actual_symbols)
    if missing_symbols:
        raise SystemExit(
            f"Stage 1B pre-link: {archive.name} missing symbols: "
            + ", ".join(missing_symbols)
        )
    print(f"Stage 1B pre-link: {archive.name} members and symbols verified")
PY_PRELINK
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
    text = text.replace(anchor, entry + "\n" + anchor)

# UniXNU prepares the storage headers after bootstrapping its compile records.
# The XNU-owned UFS media object needs them during that first pass as well.
make_flags = 'EXTRA_CFLAGS="$EXTRA_CFLAGS -DXNU_BOOT_PROGRESS=$BOOT_PROGRESS"'
media_headers = '''if [ "${XNU_SAGIT_UFS_MEDIA_HEADERS:-0}" = 1 ]; then
  if [ "$BOOTSTRAP" = 1 ]; then
    python3 scripts/prepare-storage-headers.py
  fi
  EXTRA_MAKE_ARGS+=("SagitUFSReadOnly.cpo_INCFLAGS=-I$ROOT/build/storage-abi/include -I$ROOT/.cache/xnu-work/osfmk")
fi
if [ -n "${SOURCE_DATE_EPOCH:-}" ]; then
  EXTRA_CFLAGS="$EXTRA_CFLAGS ${SAGIT_CPP_MAP:-}"
  if [ "${SAGIT_XCODE_REBUILD:-0}" = 1 ]; then
    # Clang emits absolute diagnostic locations independently of __FILE__.
    parts="$(python3 -c 'from pathlib import Path; print(len(Path.cwd().parts))')"
    EXTRA_CFLAGS="$EXTRA_CFLAGS -fsanitize-undefined-strip-path-components=$parts"
    EXTRA_MAKE_ARGS+=("DSYMUTIL_FLAGS_ARM64=--oso-prepend-path $ROOT")
  fi
fi
'''
if text.count(make_flags) != 1:
    raise SystemExit(f"{baseline}: expected the pinned XNU make flags")
if media_headers not in text:
    text = text.replace(make_flags, media_headers + make_flags)
baseline.write_text(text)

# libfirehose_kernel is built in a separate Xcode project. On macOS the
# debug source directory may be recorded under either /private/tmp or /tmp.
firehose = baseline.with_name("build-firehose.sh")
source = firehose.read_text()
target = "    -target libfirehose_kernel -configuration Release"
option = r'OTHER_CFLAGS="\$(inherited) ${SAGIT_FIREHOSE_FLAGS:-}"'
if option not in source:
    if source.count(target) != 1:
        raise SystemExit(f"{firehose}: expected the pinned Xcode firehose target")
    firehose.write_text(source.replace(target, target + " " + option))
PY
  export XNU_SAGIT_UFS_MEDIA_HEADERS="$SAGIT_INCLUDE_PROBES"
  export XNU_SOURCE_STORAGE=1
  export XNU_SOURCE_MOCKFS=1
  ARCHIVES=(
    "$BUILD/tree/build/source-storage-arm64/libSourceStorage.a"
    "$BUILD/tree/build/ram-block/libRamBlock.a"
    "$BUILD/tree/build/hfs-src-arm64/libHfsSource.a"
  )
  if [ -n "$SAGIT_IOHID_SOURCE" ]; then
    ARCHIVES+=("$BUILD/tree/build/sagit-hid/libSagitHIDParser.a")
  fi
  if [ "$SAGIT_SOURCE_IOHID" = 1 ]; then
    ARCHIVES+=("$BUILD/tree/build/sagit-hid/libSagitIOHID.a")
  fi
  printf -v XNU_EXTRA_LD_ARCHIVES ' -Wl,-force_load,%s' "${ARCHIVES[@]}"
  if [ "$TOOLCHAIN_KIND" = xcode ] && [ -n "${SOURCE_DATE_EPOCH:-}" ]; then
    export SAGIT_FIREHOSE_FLAGS="-ffile-prefix-map=$BUILD/tree=/sagit -ffile-prefix-map=${BUILD#/private}/tree=/sagit"
    XNU_EXTRA_LD_ARCHIVES+=" -Wl,-oso_prefix,$BUILD/tree/ -Wl,-map,$BUILD/kernel-link.map"
  fi
  printf -v XNU_EXTRA_ARCHIVE_DEPENDENCIES ' %s' "${ARCHIVES[@]}"
  export XNU_EXTRA_LD_ARCHIVES XNU_EXTRA_ARCHIVE_DEPENDENCIES
fi
printf '../%s\n' "$LADDER" >> "$DEV/patches/xnu/series"
tail -12 "$DEV/patches/xnu/series"

KERNELCACHE_REUSE_PATH=""
KERNELCACHE_REUSED=0
KERNELCACHE_SOURCE="pinned-20H392-IPSW"
KERNELCACHE_SHA256=""
KERNELCACHE_PROVENANCE="pinned 20H392 IPSW ${PINNED_20H392_IPSW_SHA256}; extracted 64-bit ARM64 Mach-O; SHA-256 matched pinned 20H392 kernelcache"
if [ -n "${UNIXNU_KERNELCACHE:-}" ]; then
  if ! KERNELCACHE_SHA256="$(validate_kernelcache_reuse_path "$UNIXNU_KERNELCACHE" "$PINNED_STOCK_KERNELCACHE_SHA256")"; then
    echo "Refusing invalid UNIXNU_KERNELCACHE: $UNIXNU_KERNELCACHE" >&2
    exit 1
  fi
  case "$UNIXNU_KERNELCACHE" in
    /*) KERNELCACHE_REUSE_PATH="$UNIXNU_KERNELCACHE" ;;
    *)
      KERNELCACHE_REUSE_PATH="$(cd -- "$(dirname -- "$UNIXNU_KERNELCACHE")" && pwd)/$(basename -- "$UNIXNU_KERNELCACHE")"
      ;;
  esac
  KERNELCACHE_REUSED=1
  KERNELCACHE_SOURCE="UNIXNU_KERNELCACHE"
  KERNELCACHE_PROVENANCE="user-provided UNIXNU_KERNELCACHE; regular 64-bit ARM64 Mach-O; SHA-256 matched pinned 20H392 kernelcache"
  echo "Reusing existing kernelcache from UNIXNU_KERNELCACHE: $KERNELCACHE_REUSE_PATH (sha256=$KERNELCACHE_SHA256)"
fi

if [ -z "$KERNELCACHE_REUSE_PATH" ]; then
  echo "== IPSW =="
  IPSW_URL="$PINNED_20H392_IPSW_URL"
  IPSW_SHA256="$PINNED_20H392_IPSW_SHA256"
  curl -fL --retry 3 -o "$ROOT/iphone8.ipsw" "$IPSW_URL"
  echo "$IPSW_SHA256  $ROOT/iphone8.ipsw" | sha256sum -c -
fi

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
if [ -n "$KERNELCACHE_REUSE_PATH" ]; then
  KC="$KERNELCACHE_REUSE_PATH"
  echo "kernelcache: $KC (reused; user-provided file retained)"
else
  KC="$(python3 ./unixnu ipsw fetch KernelCache -D "$DEV" --ipsw "$ROOT/iphone8.ipsw" | tail -1)"
  if ! KERNELCACHE_SHA256="$(validate_kernelcache_file "$KC" "$PINNED_STOCK_KERNELCACHE_SHA256")"; then
    echo "Fetched kernelcache failed pinned 20H392 validation: $KC" >&2
    exit 1
  fi
  echo "kernelcache: $KC (extracted from verified 20H392 IPSW; sha256=$KERNELCACHE_SHA256)"
  rm -f "$ROOT/iphone8.ipsw"
fi
export UNIXNU_KERNELCACHE="$KC"

echo "== XNU kernel (xiahaor build script on ilertnost base) =="
cd "$ROOT"
mkdir -p "$DEV/tools"
# - drop pre-created tree/patches/libpthread (8542980d resolver links it; mkdir makes _link fail)
# - use the archive selection from this entry point
# - keep the corrected OS profile installed above and select the device explicitly
sed_args=(
  -e '\|tree/patches/libpthread|d'
  -e '/^export XNU_SOURCE_STORAGE=/d'
  -e '/^export XNU_EXTRA_LD_ARCHIVES=/d'
  -e '\|^mkdir -p "$SRC/profiles/os"$|d'
  -e '\|^rm -rf "$SRC/profiles/os/|d'
  -e '\|^cp -a "$DEVICE_DIR/profiles/os/|d'
  -e 's|^./unixnu build kernel$|./unixnu build kernel -D "$DEVICE_DIR"|'
)
if [ "$TOOLCHAIN_KIND" = xcode ]; then
  # Keep the donor script's toolchain gate, but check the verified Xcode
  # clang and clang++ paths instead of the Linux prefix layout.
  sed_args+=(
    -e "s|^test -x \"\\\$TOOLCHAIN/llvm/bin/clang\"|test -x \"$XCODE_CLANG\" \&\& test -x \"$XCODE_CLANGXX\"|"
    -e "s|^  echo \"toolchain missing at .*|  echo \"Xcode clang/clang++ missing at $XCODE_TOOLCHAIN_BIN\" >\&2|"
  )
fi
sed "${sed_args[@]}" "$DONOR/tools/build-xnu-sagit.sh" > "$DEV/tools/build-xnu-sagit.ci.sh"
bash -n "$DEV/tools/build-xnu-sagit.ci.sh"
if ! SRC="$SRC" TOOLCHAIN="$PREFIX" bash "$DEV/tools/build-xnu-sagit.ci.sh"; then
  echo "=== kernel-bootstrap.log error summary ===" >&2
  grep -n -C 3 -E ': (fatal )?error:' "$BUILD/logs/kernel-bootstrap.log" 2>/dev/null | tail -n 80 >&2 || true
  exit 1
fi

echo "== Sagit payload (STAGE1B_RAMROOT=$STAGE1B_RAMROOT) =="
if [ "$TOOLCHAIN_KIND" = xcode ]; then
  for tool in mformat mcopy mdir; do
    command -v "$tool" >/dev/null || { echo "Missing macOS payload tool: $tool" >&2; exit 1; }
  done
else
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
if [ "$TOOLCHAIN_KIND" = xcode ]; then
  # The pinned Sagit packers call mkfs.fat with a fixed FAT16 layout.
  # Use the installed mtools only for this invocation in our private staging area.
  cat > "$STAGE/mkfs.fat" <<'SH'
#!/usr/bin/env bash
set -eu
if [[ $# != 9 || "$1 $2 $3 $4 $5 $6 $7" != "-C -F 16 -n ADRENOLINE -i 0xad123456" ||
      "$9" != 57344 || -e "$8" ]]; then
  echo "Unexpected Sagit FAT16 format arguments" >&2
  exit 2
fi
truncate -s "$(($9 * 1024))" "$8"
exec mformat -i "$8" -v "$5" -N "$7" ::
SH
  chmod +x "$STAGE/mkfs.fat"
  export PATH="$STAGE:$PATH"
fi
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
if [ "$SAGIT_HID_PUBLISH" = 1 ]; then
  BOOT_ARGS="$BOOT_ARGS sagit_hid_publish=1"
fi
if [ "$SAGIT_UFS_MEDIA" = 1 ]; then
  BOOT_ARGS="$BOOT_ARGS sagit_ufs_media=1"
fi
if [ "$SAGIT_FB_SAMPLE" = 1 ]; then
  BOOT_ARGS="$BOOT_ARGS sagit_fb_sample=1"
fi
if [ "$SAGIT_TOUCH_CONFIGURE" = 1 ]; then
  BOOT_ARGS="$BOOT_ARGS sagit_qup5_clk_enable=1 sagit_touch_release_reset=1 sagit_touch_configure=1"
fi
python3 "$STRIPPER" "$KERNEL" "$STAGE/kernel.stripped.macho"
python3 "$ROOT/tools/rebase-sagit-sections.py" "$KERNEL" "$STAGE/kernel.stripped.macho"
UNIXNU_SRC="$SRC" python3 "$ADT_GENERATOR" \
  --output "$STAGE/kernel.macho.adt" --unique-chip-id 0x80150001A7FEC139
ADT_OPTIONS=()
if [ -n "${SAGIT_REBUILD_ADT:-}" ]; then
  [ -n "${SOURCE_DATE_EPOCH:-}" ] || { echo "Offline ADT replay requires SOURCE_DATE_EPOCH" >&2; exit 2; }
  ADT_OPTIONS+=(--rebuild-against "$SAGIT_REBUILD_ADT")
fi
python3 "$ROOT/scripts/patch-sagit-adt-memory.py" \
  --input "$STAGE/kernel.macho.adt" \
  --owned-memory-size "$SAGIT_OWNED_MEMORY_SIZE" ${ADT_OPTIONS[@]+"${ADT_OPTIONS[@]}"}
python3 "$ROOT/tools/mksagit-payload-lzma.py" \
  --packer "$PACKER" --image "$STAGE/payload.img" \
  --out "$STAGE/payload.img.lzma" -- \
  --kernel "$STAGE/kernel.stripped.macho" --adt "$STAGE/kernel.macho.adt" \
  --size-mib 56 --timeout 3 --args="$BOOT_ARGS" "${INITRD[@]}"

python3 - "$STAGE" "$BOOT_ARGS" "$STAGE1B_RAMROOT" "$SAGIT_OWNED_MEMORY_SIZE" "$SAGIT_ARMCPU_GIC" "$SAGIT_SMP_CPUS" "$SAGIT_INCLUDE_PROBES" "$SAGIT_UFS_PROBE" "$SAGIT_INPUT_PROBE" "$SAGIT_DISP_PROBE" "$SAGIT_HID_PUBLISH" "$SAGIT_UFS_MEDIA" "$ROOT" "$DEV/patches/xnu/series" "$KERNELCACHE_REUSED" "$KERNELCACHE_SOURCE" "$KERNELCACHE_SHA256" "$KERNELCACHE_PROVENANCE" "$PINNED_STOCK_KERNELCACHE_SHA256" <<'PY'
import hashlib
import json
import os
import sys
from pathlib import Path

stage = Path(sys.argv[1])
boot_args = sys.argv[2]
inner_initrd = sys.argv[3] == '1'
include_probes = sys.argv[7] == '1'
root = Path(sys.argv[13])
series = Path(sys.argv[14])
kernelcache_reused = sys.argv[15] == '1'
kernelcache_source = sys.argv[16]
kernelcache_sha256 = sys.argv[17]
kernelcache_provenance = sys.argv[18]
pinned_kernelcache_sha256 = sys.argv[19]
names = ['kernel.stripped.macho', 'kernel.macho.adt', 'payload.img', 'payload.img.lzma']
if inner_initrd:
    names.append('rootfs.hfs')
files = {}
for name in names:
    artifact = stage / name
    with artifact.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    files[name] = {'sha256': digest, 'bytes': artifact.stat().st_size}

def sha256_file(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()

def patch_provenance(name, included):
    return {
        'path': f'rebased/{name}',
        'sha256': sha256_file(root / 'rebased' / name),
        'included': included,
    }

hid_abi_tool = root / 'tools' / 'audit-20h392-hid-abi.py'
patches = {
    '0060-sagit-ufs-readonly-media.patch': patch_provenance(
        '0060-sagit-ufs-readonly-media.patch', inner_initrd and include_probes),
    '0061-sagit-hid-input-publication.patch': patch_provenance(
        '0061-sagit-hid-input-publication.patch', include_probes),
}
if os.environ.get("SAGIT_IOHID_SOURCE"):
    patches['0062-sagit-hid-parser.patch'] = patch_provenance('0062-sagit-hid-parser.patch', True)
if os.environ.get("SAGIT_SOURCE_IOHID") == "1":
    patches['0063-sagit-source-iohid.patch'] = patch_provenance('0063-sagit-source-iohid.patch', True)
manifest = {
    'source_date_epoch': int(os.environ['SOURCE_DATE_EPOCH']) if os.getenv('SOURCE_DATE_EPOCH') else None,
    'adt_entropy': 'offline_replay' if os.getenv('SAGIT_REBUILD_ADT') else 'fresh',
    'boot_args': boot_args,
    'inner_initrd': inner_initrd,
    'owned_memory_size': sys.argv[4],
    'armcpu_gic': sys.argv[5] == '1',
    'armcpu_skip_gic': 'armcpu-skip-gic=1' in boot_args.split(),
    'smp_cpus': int(sys.argv[6]),
    'include_probes': include_probes,
    'ufs_probe': int(sys.argv[8]),
    'input_probe': int(sys.argv[9]),
    'disp_probe': int(sys.argv[10]),
    'fb_sample': int('sagit_fb_sample=1' in boot_args.split()),
    'touch_configure': int('sagit_touch_configure=1' in boot_args.split()),
    'hid_publish': int(sys.argv[11]),
    'ufs_media': int(sys.argv[12]),
    'native_hid_abi': 'UNQUALIFIED',
    'kernelcache': {
        'reused': kernelcache_reused,
        'source': kernelcache_source,
        'sha256': kernelcache_sha256,
        'provenance': kernelcache_provenance,
        'pinned_stock_kernelcache_sha256': pinned_kernelcache_sha256,
    },
    'hid_abi_audit': {
        'tool_path': 'tools/audit-20h392-hid-abi.py',
        'tool_sha256': sha256_file(hid_abi_tool),
        'pinned_stock_kernelcache_sha256': pinned_kernelcache_sha256,
        'native_abi': 'UNQUALIFIED',
        'live_audit': 'not_run_by_build',
    },
    'patch_provenance': patches,
    'series_provenance': {
        'path': 'unixnu-sagit/patches/xnu/series',
        'sha256': sha256_file(series) if series.is_file() else None,
    },
    'files': files,
}
(stage / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
PY
if [ "$STAGE1B_RAMROOT" = 1 ]; then
  if [ "$SAGIT_SOURCE_IOHID" = 1 ]; then
    HID_OUT="$BUILD/tree/build/sagit-hid"
    python3 -B "$ROOT/tools/recover-20h392-hid-device-abi.py" \
      --kernelcache "$UNIXNU_KERNELCACHE" --object "$HID_OUT/SagitHID.partial.o" \
      --base-object "$HID_OUT/IOHIDDevice.o" > "$HID_OUT/source-abi.json"
  fi
  python3 "$ROOT/tools/record-sagit-link.py" "$BUILD" "$STAGE/manifest.json" "$DEV/patches/xnu/series"
fi
mv "$STAGE/payload.img" "$DEV/out/payload.img"
if [ "$STAGE1B_RAMROOT" = 1 ]; then
  mv "$STAGE/rootfs.hfs" "$OUT/"
else
  rm -f "$OUT/rootfs.hfs"
fi
mv "$STAGE"/{kernel.stripped.macho,kernel.macho.adt,payload.img.lzma,manifest.json} "$OUT/"
cat "$OUT/manifest.json"
