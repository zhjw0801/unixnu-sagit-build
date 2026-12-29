#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$ROOT/unixnu-src"
DEV="$ROOT/unixnu-sagit"
DONOR="$ROOT/unixnu-sagit-donor"
PREFIX=/opt/unixnu-linux
BUILD="$SRC/out/sagit/ios-16.7.16-20H392/sagit"
IPSW_SHA256="601cb23e740dacf8b61271fe02ffd5b3c146b518abb5a6e6b286e5f0475fe43b"
if [ "${V140_VARIANT:-}" = extra ]; then
  STAGE1B_RAMROOT="${STAGE1B_RAMROOT:-1}"
else
  STAGE1B_RAMROOT="${STAGE1B_RAMROOT:-0}"
fi
case "$STAGE1B_RAMROOT" in
  0|1) ;;
  *) echo "STAGE1B_RAMROOT must be 0 or 1" >&2; exit 2 ;;
esac
STAGE3_WAVE2="${STAGE3_WAVE2:-0}"
case "$STAGE3_WAVE2" in
  0|1) ;;
  *) echo "STAGE3_WAVE2 must be 0 or 1" >&2; exit 2 ;;
esac
if [ "$STAGE3_WAVE2" = 1 ]; then
  if [ "$STAGE1B_RAMROOT" != 1 ]; then
    echo "STAGE3_WAVE2=1 requires STAGE1B_RAMROOT=1" >&2
    exit 2
  fi
  STAGE3_PROFILE="$ROOT/docs/stage3-20h392-waves.toml"
  BOOT_ARGS="${BOOT_ARGS:--v -enable_kprintf_spam debug=0x14e sagit_wdt=31} rd=md0"
  STAGE3_AES_AUDIT="$SRC/build/image4-ignition/aes-interface-audit.json"
  STAGE3_CANDIDATE="$SRC/build/xnu-prelink/native-defaults-candidate"
  python3 - "$STAGE3_PROFILE" "$BOOT_ARGS" "$STAGE3_AES_AUDIT" "$STAGE3_CANDIDATE" <<'PY'
import hashlib
import json
from pathlib import Path
import sys
import tomllib

waves = tomllib.loads(Path(sys.argv[1]).read_text())
hits = [arg for arg in waves["security"]["forbidden_boot_args"] if arg in sys.argv[2].lower()]
if hits:
    print(f"STAGE3_WAVE2 forbids boot arguments matching: {', '.join(hits)}", file=sys.stderr)
    raise SystemExit(2)

audit_path = Path(sys.argv[3])
candidate = Path(sys.argv[4])
bundle = "com.apple.iokit.IOCryptoAcceleratorFamily"
expected = "03d2f6495e9429fe3ccd4cbba6e790026ed324b3a8e9a25bf4487a10064d7bf4"
try:
    audit = json.loads(audit_path.read_text())
    audit_digests = audit.get("original_executable_sha256", {})
    if bundle in audit_digests and audit_digests[bundle] != expected:
        raise ValueError(f"expected 20H392 {bundle} SHA-256 {expected}")
    if audit["original_sha256"] != waves["meta"]["kernelcache_sha256"]:
        raise ValueError("audit does not identify the 20H392 kernelcache")
    # The upstream audit records the candidate hash. Its matching prelink plan records per-kext hashes.
    plan = json.loads(candidate.with_suffix(".json").read_text())
    if plan["original_executable_sha256"][bundle] != expected:
        raise ValueError(f"expected 20H392 {bundle} SHA-256 {expected} in the matching prelink plan")
    if (plan["original_sha256"] != audit["original_sha256"]
            or plan["candidate_sha256"] != audit["candidate_sha256"]):
        raise ValueError("prelink plan does not match the pinned AES audit")
    with candidate.with_suffix(".macho").open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != audit["candidate_sha256"]:
            raise ValueError("prelinked candidate does not match the pinned AES audit")
except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
    raise SystemExit(f"STAGE3_WAVE2 requires a matching 20H392 AES interface audit at {audit_path}: {error}")
PY
  IPSW="${STAGE3_WAVE2_IPSW:-$ROOT/iphone8.ipsw}"
  if [ ! -f "$IPSW" ]; then
    echo "STAGE3_WAVE2 requires a local 20H392 IPSW at $IPSW" >&2
    exit 1
  fi
  IPSW="$(cd "$(dirname "$IPSW")" && pwd)/$(basename "$IPSW")"
  echo "$IPSW_SHA256  $IPSW" | sha256sum -c -
  export GIT_ALLOW_PROTOCOL=file
fi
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
if [ "$STAGE3_WAVE2" = 1 ]; then
  # Restore the device inputs on exit so a later v140 build starts with its usual recipes.
  STAGE3_DEVICE_FILES=("$PROF" "$DEV/board.toml" "$DEV/configs/sagit_defconfig" "$DEV/patches/xnu/series")
  STAGE3_SAVED="$(mktemp -d "$ROOT/.stage3-wave2.XXXXXX")"
  restore_stage3_device_files() {
    local file
    for file in "${STAGE3_DEVICE_FILES[@]}"; do
      if [ -f "$STAGE3_SAVED/${file##*/}" ]; then
        mv -f "$STAGE3_SAVED/${file##*/}" "$file" || return
      fi
    done
    rmdir "$STAGE3_SAVED"
  }
  trap 'restore_stage3_device_files' EXIT
  cp -p "${STAGE3_DEVICE_FILES[@]}" "$STAGE3_SAVED/"
fi
sed -i 's/"chip_id" = 32785/"chip_id" = 32789/' "$PROF"
grep -q '^"ios_version"' "$PROF" || sed -i 's/^"sdk" = "16.0"$/"sdk" = "16.0"\n"ios_version" = "16.0"/' "$PROF"
sed -i 's/^"target" = "arm64-apple-ios16.0"$/"target" = "ios"/' "$PROF"
if [ "$STAGE3_WAVE2" = 1 ]; then
  python3 - "$PROF" "$STAGE3_PROFILE" <<'PY'
import json
from pathlib import Path
import re
import sys
import tomllib

path = Path(sys.argv[1])
text = path.read_text()
contract = tomllib.loads(Path(sys.argv[2]).read_text())
roots = contract["waves"]["wave1"]["required_roots"] + contract["waves"]["wave2"]["required_roots"]
security = contract["security"]
bundle = security["early_security_init_bundle"]
address = security["early_security_init_candidate_unslid"]
if len(roots) != 14 or len(set(roots)) != 14 or bundle not in roots or not re.fullmatch(r"0x[0-9a-f]{16}", address):
    raise SystemExit("Stage 3 Wave 2 requires 14 unique roots and a valid early security initializer")

# The UniXNU driver forwards [kernel.prelink] early_security_init as --early-security-init.
pin = f"{bundle}={address}"
text = re.sub(r'^\s*"?early_security_init"?[ \t]*=.*\n', '', text, flags=re.M)
entries = f'"roots" = {json.dumps(roots)}\n"early_security_init" = {json.dumps(pin)}'
text, count = re.subn(r'^"roots"\s*=\s*\[[^\n]*\]$', entries, text, flags=re.M)
prelink = tomllib.loads(text)["kernel"]["prelink"]
if count != 1 or prelink.get("roots") != roots or prelink.get("early_security_init") != pin:
    raise SystemExit(f"{path}: expected Wave 2 roots and early_security_init under [kernel.prelink]")
path.write_text(text)
PY
elif [ "$STAGE1B_RAMROOT" = 1 ]; then
  python3 - "$PROF" <<'PY'
from pathlib import Path
import re
import sys

path = Path(sys.argv[1])
text = path.read_text()
roots = (
    '"roots" = ['
    '"com.apple.driver.AppleARMPlatform", '
    '"com.apple.driver.ApplePMGR", '
    '"com.apple.driver.AppleEffaceableStorage", '
    '"com.apple.kec.corecrypto", '
    '"com.apple.kec.Libm", '
    '"com.apple.AppleFSCompression.AppleFSCompressionTypeZlib", '
    '"com.apple.iokit.IOStorageFamily", '
    '"com.apple.iokit.IOCryptoAcceleratorFamily"]'
)
updated, count = re.subn(r'^"roots"\s*=\s*\[[^\n]*\]$', roots, text, flags=re.M)
if count != 1:
    raise SystemExit(f'{path}: expected one roots entry, found {count}')
path.write_text(updated)
print(f'{path}: Stage 1B 8-root prelink closure configured')
PY
fi
grep -n 'chip_id\|ios_version\|"target"\|"sdk"\|"roots"' "$PROF" | head

mkdir -p "$SRC/profiles/os"
rm -rf "$SRC/profiles/os/ios-16.7.16-20H392"
cp -a "$DEV/profiles/os/ios-16.7.16-20H392" "$SRC/profiles/os/"

echo "== Sagit telemetry, DWC3 console and ladder patches on ilertnost base =="
cp "$ROOT/rebased/0055-sagit-ramoops-wdt.patch" "$DEV/patches/"
cp "$ROOT/rebased/0056-sagit-dwc3-console.patch" "$DEV/patches/"
sed -i '/0006-sagit-boot-ladder/d; /0033-sagit-log-to-reserved-page/d; /0055-sagit-ramoops-wdt/d; /0056-sagit-dwc3-console/d; /v2-extras.patch/d' \
  "$DEV/patches/xnu/series"
printf '\n../0055-sagit-ramoops-wdt.patch\n../0056-sagit-dwc3-console.patch\n' >> "$DEV/patches/xnu/series"
if [ "${V140_VARIANT:-}" = "extra" ]; then
  LADDER=v2-extras.patch
else
  LADDER=0006-sagit-boot-ladder.patch
fi
cp "$ROOT/rebased/$LADDER" "$DEV/patches/"

RAMROOT_PATCHES=(
  0034-sagit-ramblock-personality.patch
  0035-sagit-hfs-register.patch
  0036-sagit-root-media-match.patch
  0040-sagit-no-mockfs-mountroot.patch
)
for patch in "${RAMROOT_PATCHES[@]}"; do
  sed -i "\|^../$patch$|d" "$DEV/patches/xnu/series"
done

python3 - "$DEV" "$STAGE1B_RAMROOT" "$STAGE3_WAVE2" <<'PY'
from pathlib import Path
import re
import sys
import tomllib

device = Path(sys.argv[1])
enabled = sys.argv[2] == "1"
wave2 = sys.argv[3] == "1"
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
    selected = builders if not wave2 else (builders[0], builders[2])
    text = text.replace(anchor, anchor + "".join(f'  "{script}",\n' for script in selected))
if wave2:
    include = tomllib.loads(text)["components"]["include"]
    if "SoftwareAES" not in include:
        text, count = re.subn(r'^include[ \t]*=[ \t]*\[[^\n]*\]$',
                              'include = [' + ', '.join(f'"{name}"' for name in [*include, "SoftwareAES"]) + ']',
                              text, flags=re.MULTILINE)
        if count != 1:
            raise SystemExit(f"{board}: expected one components.include entry")
    storage_recipe = (
        "build-stage3-storage-glue.py --build-archive --asm-subset all16"
        " --kernel build/xnu-prelink/native-defaults-candidate.macho"
        " --out-dir build/stage3-storage-bindings --check-object build/ram-block/libRamBlock.a"
    )
    wave2_recipes = ("component:SoftwareAES", "build-software-aes-bindings.py", storage_recipe)
    for recipe in wave2_recipes:
        text = re.sub(rf'^[ \t]*"{re.escape(recipe)}",[ \t]*\n', '', text, flags=re.MULTILINE)
    anchor = '  "build-sagit-hfs.py",\n'
    text = text.replace(anchor, anchor + "".join(f'  "{recipe}",\n' for recipe in wave2_recipes))
tomllib.loads(text)
board.write_text(text)

config = device / "configs/sagit_defconfig"
text = config.read_text()
text, count = re.subn(r"^CONFIG_XNU_NATIVE_RAM_BLOCK=[ny]$",
                      f"CONFIG_XNU_NATIVE_RAM_BLOCK={'y' if enabled else 'n'}",
                      text, flags=re.MULTILINE)
if count != 1 or "CONFIG_XNU_NATIVE_UFS=n" not in text.splitlines():
    raise SystemExit(f"{config}: expected one RAM block toggle and native UFS disabled")
if wave2:
    for name in ("XNU_SOURCE_STORAGE", "XNU_NATIVE_AES", "XNU_TRUST_CACHE_RUNTIME", "XNU_NATIVE_CS_HASH_CACHE"):
        pattern = rf"^(?:CONFIG_{name}=.*|# CONFIG_{name} is not set)\n"
        text = re.sub(pattern, "", text, flags=re.MULTILINE)
        text = text.rstrip() + f"\nCONFIG_{name}={'n' if name == 'XNU_SOURCE_STORAGE' else 'y'}\n"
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
  if [ "$STAGE3_WAVE2" = 1 ]; then
    sed -i -E '/^[[:space:]]*([^#[:space:]]*\/)?006[01]-sagit-pmgr-nub\.patch[[:space:]]*$/d' "$DEV/patches/xnu/series"
    cp "$ROOT/rebased/0061-sagit-pmgr-nub.patch" "$DEV/patches/"
    printf '../0061-sagit-pmgr-nub.patch\n' >> "$DEV/patches/xnu/series"
    export XNU_SOURCE_STORAGE=0 XNU_NATIVE_AES=1 XNU_TRUST_CACHE_RUNTIME=1 XNU_NATIVE_CS_HASH_CACHE=1
    # The baseline force-loads libRamBlock.a and libSoftwareAES.a itself in this mode.
    ARCHIVES=(
      "$BUILD/tree/build/stage3-storage-bindings/libSagitStorageBindings.a"
      "$BUILD/tree/build/hfs-src-arm64/libHfsSource.a"
    )
    install -D -m 0644 "$STAGE3_AES_AUDIT" "$BUILD/tree/build/image4-ignition/aes-interface-audit.json"
    for extension in macho json; do
      install -D -m 0644 "$STAGE3_CANDIDATE.$extension" "$BUILD/tree/build/xnu-prelink/native-defaults-candidate.$extension"
    done
  else
    export XNU_SOURCE_STORAGE=1
    ARCHIVES=(
      "$BUILD/tree/build/source-storage-arm64/libSourceStorage.a"
      "$BUILD/tree/build/ram-block/libRamBlock.a"
      "$BUILD/tree/build/hfs-src-arm64/libHfsSource.a"
    )
  fi
  printf -v XNU_EXTRA_LD_ARCHIVES ' -Wl,-force_load,%s' "${ARCHIVES[@]}"
  printf -v XNU_EXTRA_ARCHIVE_DEPENDENCIES ' %s' "${ARCHIVES[@]}"
  export XNU_EXTRA_LD_ARCHIVES XNU_EXTRA_ARCHIVE_DEPENDENCIES
fi
printf '../%s\n' "$LADDER" >> "$DEV/patches/xnu/series"
tail -8 "$DEV/patches/xnu/series"

echo "== IPSW =="
IPSW_URL="https://updates.cdn-apple.com/2025FallFCS/fullrestores/122-77002/0281BFC6-38ED-485A-A8BE-8871861174B1/iPhone_4.7_P3_16.7.16_20H392_Restore.ipsw"
if [ "$STAGE3_WAVE2" = 0 ]; then
  IPSW="$ROOT/iphone8.ipsw"
  curl -fL --retry 3 -o "$IPSW" "$IPSW_URL"
  echo "$IPSW_SHA256  $IPSW" | sha256sum -c -
fi

echo "== unixnu fetch =="
cd "$SRC"
python3 ./unixnu fetch -D "$DEV"
if [ "$STAGE3_WAVE2" = 1 ] &&
   ! grep -Fq -- '--early-security-init' "$SRC/kits/XnuPrelink/emit_prelink.py"; then
  echo "STAGE3_WAVE2 requires XnuPrelink emit_prelink.py with --early-security-init support" >&2
  exit 1
fi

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
KC="$(python3 ./unixnu ipsw fetch KernelCache -D "$DEV" --ipsw "$IPSW" | tail -1)"
echo "kernelcache: $KC"
export UNIXNU_KERNELCACHE="$KC"
if [ "$STAGE3_WAVE2" = 0 ]; then
  rm -f "$IPSW"
fi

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
  if [ "$STAGE3_WAVE2" = 1 ]; then
    echo "STAGE3_WAVE2 requires these host packages to be installed offline: ${packages[*]}" >&2
    exit 1
  fi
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
if [ "$STAGE3_WAVE2" = 1 ]; then
  trap 'restore_stage3_device_files; rm -rf "$STAGE"' EXIT
  python3 - "$OUT/kernel.json" "$STAGE3_PROFILE" <<'PY'
import json
from pathlib import Path
import sys
import tomllib

try:
    contract = tomllib.loads(Path(sys.argv[2]).read_text())
    security = contract["security"]
    expected = int(security["early_security_init_candidate_unslid"], 16) + contract["meta"]["slide"]
    record = json.loads(Path(sys.argv[1]).read_text())
    value = record["early_security_initializers"][security["early_security_init_bundle"]]
    actual = int(value, 16) if isinstance(value, str) else value
    if actual != expected:
        raise ValueError(f"expected initializer {expected:#x}, found {value!r}")
except (OSError, ValueError, KeyError, TypeError) as error:
    raise SystemExit(f"STAGE3_WAVE2 prelink did not record the pinned early_security_init: {error}")
PY
else
  trap 'rm -rf "$STAGE"' EXIT
  BOOT_ARGS="-v -enable_kprintf_spam debug=0x14e sagit_wdt=31"
fi
ADT_GENERATOR="$DEV/tools/make-sagit-adt.py"
PACKER="$DEV/tools/mksagit-payload.py"
INITRD=()
if [ "$STAGE1B_RAMROOT" = 1 ]; then
  if [ "$STAGE3_WAVE2" = 0 ]; then
    BOOT_ARGS="$BOOT_ARGS rd=md0"
  fi
  bash "$ROOT/tools/build-rootfs-hfs.sh" "$STAGE/rootfs.hfs"
  ADT_GENERATOR="$DONOR/tools/make-sagit-adt.py"
  PACKER="$DONOR/tools/mksagit-payload.py"
  INITRD=(--initrd "$STAGE/rootfs.hfs")
fi
python3 "$STRIPPER" "$KERNEL" "$STAGE/kernel.stripped.macho"
UNIXNU_SRC="$SRC" python3 "$ADT_GENERATOR" \
  --output "$STAGE/kernel.macho.adt" --unique-chip-id 0x80150001A7FEC139
if [ "$STAGE3_WAVE2" = 1 ]; then
  if [ -n "${STAGE3_BOOT_NONCE:-}" ]; then
    ADT_NONCE_ARGS=(--boot-nonce "$STAGE3_BOOT_NONCE")
  else
    ADT_NONCE_ARGS=(--random-nonce)
  fi
  python3 "$ROOT/scripts/patch-sagit-adt-security.py" \
    "$STAGE/kernel.macho.adt" -o "$STAGE/kernel.macho.adt.patched" \
    "${ADT_NONCE_ARGS[@]}" --report-json "$STAGE/adt-security-report.json"
  mv "$STAGE/kernel.macho.adt.patched" "$STAGE/kernel.macho.adt"
fi
python3 "$ROOT/tools/mksagit-payload-lzma.py" \
  --packer "$PACKER" --image "$STAGE/payload.img" \
  --out "$STAGE/payload.img.lzma" -- \
  --kernel "$STAGE/kernel.stripped.macho" --adt "$STAGE/kernel.macho.adt" \
  --size-mib 56 --timeout 3 --args="$BOOT_ARGS" "${INITRD[@]}"

python3 - "$STAGE" "$BOOT_ARGS" "$STAGE1B_RAMROOT" <<'PY'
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
manifest = {'boot_args': sys.argv[2], 'inner_initrd': inner_initrd, 'files': files}
(stage / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
PY
if [ "$STAGE3_WAVE2" = 1 ]; then
  python3 "$ROOT/scripts/check-stage3-closure.py" \
    --kernel "$KERNEL" --adt "$STAGE/kernel.macho.adt" \
    --manifest "$STAGE/manifest.json" --target-wave 2 --strict
fi
mv "$STAGE/payload.img" "$DEV/out/payload.img"
if [ "$STAGE1B_RAMROOT" = 1 ]; then
  mv "$STAGE/rootfs.hfs" "$OUT/"
else
  rm -f "$OUT/rootfs.hfs"
fi
mv "$STAGE"/{kernel.stripped.macho,kernel.macho.adt,payload.img.lzma,manifest.json} "$OUT/"
cat "$OUT/manifest.json"
