#!/usr/bin/env bash
# Build an unjournaled HFS+ RAM root using the donor's freestanding programs.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

case "$#:${2:-}" in
  1:|3:--qemu-view|3:--qemu-mapped|3:--qemu-code-pages|3:--qemu-dyld) ;;
  *)
    echo "Usage: DONOR=/path/to/donor $0 /path/to/rootfs.hfs [--qemu-view|--qemu-mapped|--qemu-code-pages|--qemu-dyld HEADER_DIR]" >&2
    exit 2
    ;;
esac
VIEW_HEADERS="${3:-}"
: "${DONOR:?Set DONOR to the Sagit donor checkout}"
OS="$(uname -s)"
case "$OS" in
  Linux)
    TOOLCHAIN="${UNIXNU_TOOLCHAIN:-/opt/unixnu-linux}"
    CLANG="$TOOLCHAIN/llvm/bin/clang"
    LD="$TOOLCHAIN/CommandLineTools/usr/bin/ld"
    REQUIRED_TOOLS=(
      "$CLANG" "$LD" mkfs.hfsplus fsck.hfsplus
      sudo mount umount mountpoint python3
    )
    ;;
  Darwin)
    if [[ -n "${UNIXNU_TOOLCHAIN:-}" ]]; then
      CLANG="$UNIXNU_TOOLCHAIN/clang"
      LD="$UNIXNU_TOOLCHAIN/ld"
    else
      command -v xcrun >/dev/null || {
        echo "Required tool missing: xcrun" >&2
        exit 1
      }
      CLANG="$(xcrun --find clang)"
      LD="$(xcrun --find ld)"
    fi
    REQUIRED_TOOLS=("$CLANG" "$LD" hdiutil fsck_hfs python3)
    ;;
  *)
    echo "build-rootfs-hfs.sh requires Linux or macOS" >&2
    exit 1
    ;;
esac
SOURCE="$DONOR/rootfs"
ROOTFS_SOURCE="$ROOT/rootfs"
for tool in "${REQUIRED_TOOLS[@]}"; do
  command -v "$tool" >/dev/null || { echo "Required tool missing: $tool" >&2; exit 1; }
done
[ -f "$ROOTFS_SOURCE/ufsbsd_main.c" ] || {
  echo "Missing tracked UFS BSD probe source: $ROOTFS_SOURCE/ufsbsd_main.c" >&2
  exit 1
}

mkdir -p "$(dirname "$1")"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/sagit-rootfs.XXXXXX")"
MOUNT="$WORK/mount"
OUTPUT_TEMP=
ATTACHED_DEVICE=
cleanup() {
  local status=$?
  local cleanup_failed=0
  trap - EXIT INT TERM
  if [[ -n "$OUTPUT_TEMP" ]] && ! rm -f "$OUTPUT_TEMP"; then
    echo "Failed to remove temporary output $OUTPUT_TEMP." >&2
    cleanup_failed=1
  fi
  if [[ "$OS" == Darwin && -n "$ATTACHED_DEVICE" ]]; then
    if hdiutil detach "$ATTACHED_DEVICE" >/dev/null; then
      ATTACHED_DEVICE=
    else
      echo "Failed to detach $ATTACHED_DEVICE. Preserved $WORK for cleanup." >&2
      cleanup_failed=1
    fi
  elif [[ "$OS" == Linux ]] && mountpoint -q "$MOUNT"; then
    if sudo -n umount "$MOUNT"; then
      :
    else
      echo "Failed to unmount $MOUNT. Preserved $WORK for cleanup." >&2
      cleanup_failed=1
    fi
  fi
  if (( ! cleanup_failed )) && [[ -d "$WORK" ]]; then
    rm -rf "$WORK" || cleanup_failed=1
  fi
  if (( cleanup_failed && status == 0 )); then
    status=1
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

mkdir "$MOUNT" "$WORK/sbin"
"$CLANG" -target arm64-apple-ios16.0 -c "$SOURCE/launchd_entry.s" -o "$WORK/launchd_entry.o"
"$CLANG" -target arm64-apple-ios16.0 -c "$SOURCE/thread_entry.s" -o "$WORK/thread_entry.o"
# Keep the donor checkout immutable.  The tracked launchd source is extended
# in the temporary workspace so the bounded UFS/GPT read-only diagnostic runs
# after the regular RAM-root smoke services.
python3 - "$SOURCE" "$WORK" "$VIEW_HEADERS" <<'PY'
from pathlib import Path
import sys

donor, work = map(Path, sys.argv[1:3])
source = (donor / "launchd_main.c").read_text()
if sys.argv[3]:
    first = '"/sbin/hello", "/sbin/svc2"'
    run = 'run_service(services[i], services[i]);'
    if source.count(first) != 1 or source.count(run) != 1:
        raise SystemExit("launchd_main.c: unexpected development service sequence")
    source = source.replace(first, '"/sbin/hello", "/sbin/sagitview", "/sbin/svc2"')
    source = source.replace(run, run + """
        if (i == 1) {
            svc3(159, (long)"/SystemOS", 0, 0);
            svc3(159, (long)"/OS", 0, 0);
        }""")
needle = '"/sbin/fbinfo" };'
replacement = '"/sbin/fbinfo", "/sbin/ufsbsd" };'
if source.count(needle) != 1:
    raise SystemExit("launchd_main.c: expected one service-list anchor")
# Darwin returns two values in x0 and x1 and sets the carry flag. An input-only
# x1 lets clang reuse a stale buffer address for the next write syscall.
for path in donor.glob("*_main.c"):
    text = source.replace(needle, replacement) if path.name == "launchd_main.c" else path.read_text()
    text = text.replace(': "+r"(x0) : "r"(x1), ', ': "+r"(x0), "+r"(x1) : ')
    text = text.replace('"r"(x16) : "memory"', '"r"(x16) : "cc", "memory"')
    (work / path.name).write_text(text)
PY
for program in launchd hello svc2 heartbeat wtest dtest ltest looper stest crasher mtest ipcchild ipctest fbtest fbinfo ttest ufsbsd; do
  source_name="$program"
  [[ "$program" != svc2 ]] || source_name=svc
  source_path="$WORK/${source_name}_main.c"
  [[ "$program" != ufsbsd ]] || source_path="$ROOTFS_SOURCE/ufsbsd_main.c"
  extra_objects=()
  if [[ "$program" == ttest ]]; then
    extra_objects+=("$WORK/thread_entry.o")
  fi
  "$CLANG" -target arm64-apple-ios16.0 -ffreestanding -fno-builtin -fno-stack-protector -O2 \
    -c "$source_path" -o "$WORK/$program.o"
  "$LD" -arch arm64 -static -platform_version ios 16.0 16.0 -e _start \
    -o "$WORK/sbin/$program" "$WORK/launchd_entry.o" "$WORK/$program.o" "${extra_objects[@]}"
done

if [[ -n "$VIEW_HEADERS" ]]; then
  [[ "$OS" == Darwin && -f "$VIEW_HEADERS/FileTargets.hpp" ]] || exit 2
  view_flags=()
  [[ "$2" == --qemu-view ]] || view_flags+=(-DSAGIT_MAPPED_FILES=1)
  case "$2" in
    --qemu-code-pages|--qemu-dyld) view_flags+=(-DSAGIT_CODE_PAGES=1) ;;
  esac
  [[ "$2" != --qemu-dyld ]] || view_flags+=(-DSAGIT_DYLD_CLOSURE=1)
  "$CLANG" -target arm64-apple-ios16.0 -march=armv8.2-a+crypto -ffreestanding \
    -fno-builtin -fno-stack-protector -O2 -I"$VIEW_HEADERS" \
    ${view_flags[@]+"${view_flags[@]}"} \
    -c "$ROOT/tools/qemu-20h392/ViewClient.c" -o "$WORK/sagitview.o"
  "$LD" -arch arm64 -static -platform_version ios 16.0 16.0 -e _start \
    -o "$WORK/sbin/sagitview" "$WORK/launchd_entry.o" "$WORK/sagitview.o"
fi

if [[ "$OS" == Linux ]]; then
  IMAGE="$WORK/rootfs.hfs"
  truncate -s 8M "$IMAGE"
  mkfs.hfsplus -v sagitroot "$IMAGE"
  sudo -n mount -t hfsplus -o loop "$IMAGE" "$MOUNT"
  sudo -n mkdir -m 0755 "$MOUNT/sbin" "$MOUNT/dev"
  sudo -n install -m 0755 "$WORK/sbin/"* "$MOUNT/sbin/"
  sudo -n umount "$MOUNT"
  if [[ -n "${SOURCE_DATE_EPOCH:-}" ]]; then
    python3 "$ROOT/tools/normalize-sagit-rootfs.py" "$IMAGE" "$SOURCE_DATE_EPOCH"
  fi
  fsck.hfsplus -n "$IMAGE"
else
  STAGE="$WORK/stage"
  IMAGE="$WORK/rootfs.dmg"
  mkdir -p "$STAGE/sbin" "$STAGE/dev"
  if [[ -n "$VIEW_HEADERS" ]]; then
    mkdir "$STAGE/OS" "$STAGE/SystemOS"
  fi
  install -m 0755 "$WORK/sbin/"* "$STAGE/sbin/"
  hdiutil create -size 8m -layout NONE -fs HFS+ -volname sagitroot \
    -srcfolder "$STAGE" -format UDRW "$IMAGE"
  if [[ -n "${SOURCE_DATE_EPOCH:-}" ]]; then
    python3 "$ROOT/tools/normalize-sagit-rootfs.py" "$IMAGE" "$SOURCE_DATE_EPOCH"
  fi
  python3 - "$IMAGE" <<'PY'
from pathlib import Path
import struct
import sys

image = Path(sys.argv[1])
expected_size = 8 * 1024 * 1024
size = image.stat().st_size
if size != expected_size:
    raise SystemExit(f"{image}: expected {expected_size} bytes, got {size}")
with image.open("rb") as stream:
    stream.seek(1024)
    header = stream.read(512)
if len(header) != 512:
    raise SystemExit(f"{image}: truncated HFS+ volume header")
signature, version, attributes = struct.unpack_from(">2sHI", header)
block_size, total_blocks = struct.unpack_from(">II", header, 40)
if signature != b"H+" or version != 4:
    raise SystemExit(f"{image}: invalid HFS+ volume header")
if attributes & (1 << 13):
    raise SystemExit(f"{image}: HFS+ volume is journaled")
if block_size * total_blocks != size:
    raise SystemExit(f"{image}: HFS+ allocation map does not cover the image")
PY
  ATTACH_PLIST="$WORK/attach.plist"
  hdiutil attach -readonly -nomount -plist "$IMAGE" > "$ATTACH_PLIST"
  ATTACHED_DEVICE="$(
    python3 - "$ATTACH_PLIST" <<'PY'
import plistlib
import re
import sys

with open(sys.argv[1], "rb") as stream:
    attached = plistlib.load(stream)
entities = attached.get("system-entities")
if not isinstance(entities, list):
    raise SystemExit("hdiutil attach: missing system-entities")
devices = []
for entity in entities:
    if not isinstance(entity, dict):
        raise SystemExit("hdiutil attach: invalid system entity")
    device = entity.get("dev-entry")
    if isinstance(device, str) and re.fullmatch(r"/dev/disk[0-9]+", device):
        devices.append(device)
if len(devices) != 1:
    raise SystemExit(f"hdiutil attach: expected one whole disk, got {devices!r}")
print(devices[0])
PY
  )"
  fsck_hfs -fn "$ATTACHED_DEVICE"
  hdiutil detach "$ATTACHED_DEVICE"
  ATTACHED_DEVICE=
fi
OUTPUT_TEMP="$(mktemp "$(dirname "$1")/.rootfs.hfs.XXXXXX")"
install -m 0644 "$IMAGE" "$OUTPUT_TEMP"
mv -f "$OUTPUT_TEMP" "$1"
OUTPUT_TEMP=
echo "Verified 8 MiB HFS+ root: $1"
