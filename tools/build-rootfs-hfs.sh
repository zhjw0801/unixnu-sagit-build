#!/usr/bin/env bash
# Build an unjournaled HFS+ RAM root using the donor's freestanding programs.
set -euo pipefail

if [[ $# != 1 ]]; then
  echo "Usage: DONOR=/path/to/donor $0 /path/to/rootfs.hfs" >&2
  exit 2
fi
if [[ "$(uname -s)" != Linux ]]; then
  echo "build-rootfs-hfs.sh requires Linux with HFS+ loop-mount support" >&2
  exit 1
fi

: "${DONOR:?Set DONOR to the Sagit donor checkout}"
TOOLCHAIN="${UNIXNU_TOOLCHAIN:-/opt/unixnu-linux}"
CLANG="$TOOLCHAIN/llvm/bin/clang"
LD="$TOOLCHAIN/CommandLineTools/usr/bin/ld"
SOURCE="$DONOR/rootfs"
for tool in "$CLANG" "$LD" mkfs.hfsplus fsck.hfsplus sudo mount umount mountpoint; do
  command -v "$tool" >/dev/null || { echo "Required tool missing: $tool" >&2; exit 1; }
done

mkdir -p "$(dirname "$1")"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/sagit-rootfs.XXXXXX")"
MOUNT="$WORK/mount"
OUTPUT_TEMP=
cleanup() {
  if [[ -n "$OUTPUT_TEMP" ]]; then
    rm -f "$OUTPUT_TEMP"
  fi
  if mountpoint -q "$MOUNT"; then
    sudo -n umount "$MOUNT" || {
      echo "Failed to unmount $MOUNT. Preserved $WORK for cleanup." >&2
      return 1
    }
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

mkdir "$MOUNT" "$WORK/sbin"
"$CLANG" -target arm64-apple-ios16.0 -c "$SOURCE/launchd_entry.s" -o "$WORK/launchd_entry.o"
"$CLANG" -target arm64-apple-ios16.0 -c "$SOURCE/thread_entry.s" -o "$WORK/thread_entry.o"
for program in launchd hello svc2 heartbeat wtest dtest ltest looper stest crasher mtest ipcchild ipctest fbtest fbinfo ttest; do
  source_name="$program"
  [[ "$program" != svc2 ]] || source_name=svc
  extra_objects=()
  if [[ "$program" == ttest ]]; then
    extra_objects+=("$WORK/thread_entry.o")
  fi
  "$CLANG" -target arm64-apple-ios16.0 -ffreestanding -fno-builtin -fno-stack-protector -O2 \
    -c "$SOURCE/${source_name}_main.c" -o "$WORK/$program.o"
  "$LD" -arch arm64 -static -platform_version ios 16.0 16.0 -e _start \
    -o "$WORK/sbin/$program" "$WORK/launchd_entry.o" "$WORK/$program.o" "${extra_objects[@]}"
done

IMAGE="$WORK/rootfs.hfs"
truncate -s 8M "$IMAGE"
mkfs.hfsplus -v sagitroot "$IMAGE"
sudo -n mount -t hfsplus -o loop "$IMAGE" "$MOUNT"
sudo -n mkdir -m 0755 "$MOUNT/sbin" "$MOUNT/dev"
sudo -n install -m 0755 "$WORK/sbin/"* "$MOUNT/sbin/"
sudo -n umount "$MOUNT"
fsck.hfsplus -n "$IMAGE"
OUTPUT_TEMP="$(mktemp "$(dirname "$1")/.rootfs.hfs.XXXXXX")"
install -m 0644 "$IMAGE" "$OUTPUT_TEMP"
mv -f "$OUTPUT_TEMP" "$1"
echo "Verified 8 MiB HFS+ root: $1"
