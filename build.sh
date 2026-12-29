#!/usr/bin/env bash
# Build the Xiaomi Mi 6 (sagit) UniXNU boot image on an Ubuntu runner.
# Produces: edk2-msm8998/workspace/out/boot-sagit.img
#
# Expected next to this script (checked out by the workflow):
#   unixnu-src/        UniXNU/UniXNU with submodules
#   unixnu-sagit/      ilertnost/unixnu-sagit
#   edk2-msm8998/      edk2-porting/edk2-msm8998 (branch "new")
set -euo pipefail
export LC_ALL=C

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
JOBS="$(nproc)"
PREFIX=/opt/unixnu-linux
export TMPDIR="${RUNNER_TEMP:-/tmp}"

IPSW_URL="https://updates.cdn-apple.com/2025FallFCS/fullrestores/122-77002/0281BFC6-38ED-485A-A8BE-8871861174B1/iPhone_4.7_P3_16.7.16_20H392_Restore.ipsw"
IPSW_SHA256="601cb23e740dacf8b61271fe02ffd5b3c146b518abb5a6e6b286e5f0475fe43b"
GCC_VER="13.2.Rel1"
GCC_TAR="arm-gnu-toolchain-${GCC_VER}-x86_64-aarch64-none-linux-gnu"
GCC_URL="https://developer.arm.com/-/media/Files/downloads/gnu/13.2.rel1/binrel/${GCC_TAR}.tar.xz"
CHIP_ID="0x8015"                  # Apple A11 (mirrored identity)
UNIQUE_CHIP="0x80150001A7FEC139"  # stable per-device platform seed (serial a7fec139)
DRAM="0xf0000000"                 # matches dts/sagit.dts memory window

echo "== host packages =="
export DEBIAN_FRONTEND=noninteractive
APT_OK=0
for attempt in 1 2 3 4 5; do
  sudo apt-get update -qq &&
  sudo apt-get install -y --no-install-recommends \
    git patch flex bison bzip2 cpio rsync curl wget ca-certificates tcsh unifdef \
    cmake clang lld dosfstools mtools gettext \
    build-essential pkg-config ninja-build python3 python3-dev xz-utils \
    libssl-dev zlib1g-dev libbsd-dev uuid-dev llvm-dev libclang-dev device-tree-compiler && APT_OK=1 && break
  echo "apt attempt $attempt failed (mirror error); retrying in 20s"
  sleep 20
done
[ "$APT_OK" = 1 ] || { echo "apt install failed after 5 attempts" >&2; exit 1; }

echo "== install toolchain shims into /usr/bin =="
# setup-toolchain.py runs in the separate toolchain job on another runner; its
# /usr/bin shims are outside the cached prefix, so install them here again.
for shim in xcrun plutil codesign; do
  sudo install -m 0755 "$ROOT/unixnu-src/scripts/linux/$shim" "/usr/bin/$shim"
done

echo "== install OS profile into UniXNU =="
mkdir -p "$ROOT/unixnu-src/profiles/os"
rm -rf "$ROOT/unixnu-src/profiles/os/ios-16.7.16-20H392"
cp -a "$ROOT/unixnu-sagit/profiles/os/ios-16.7.16-20H392" "$ROOT/unixnu-src/profiles/os/"
# Upstream profile typo: chip_id 32785 (0x8011) is not A11. The 20H392
# BuildManifest carries ApChipID 0x8015 = 32789; without the fix the IPSW
# identity lookup fails with "no Erase build identity for d20ap".
sed -i 's/"chip_id" = 32785/"chip_id" = 32789/' \
  "$ROOT/unixnu-src/profiles/os/ios-16.7.16-20H392/profile.toml"
# The upstream kernel build takes the deployment target from the profile's
# ios_version; the device profile predates that key (it carries sdk/target).
sed -i 's/^"sdk" = "16.0"$/"sdk" = "16.0"\n"ios_version" = "16.0"/' \
  "$ROOT/unixnu-src/profiles/os/ios-16.7.16-20H392/profile.toml"
# [os] target now names the OS family (ios/macosx) for UNIXNU_XNU_TARGET; the
# device profile still carries the old triple value there, which the baseline
# script rejects.
sed -i 's/^"target" = "arm64-apple-ios16.0"$/"target" = "ios"/' \
  "$ROOT/unixnu-src/profiles/os/ios-16.7.16-20H392/profile.toml"

echo "== rebased driver patches for pinned UniXNU =="
if git -C "$ROOT/unixnu-src" apply --reverse --check "$ROOT/rebased/01-driver-edits.patch" 2>/dev/null; then
  echo "01-driver-edits.patch already present"
else
  git -C "$ROOT/unixnu-src" apply "$ROOT/rebased/01-driver-edits.patch"
  echo "applied 01-driver-edits.patch"
fi
if ! grep -q 'occupied coalesced span' "$ROOT/unixnu-src/kits/XnuPrelink/emit_prelink.py"; then
  git -C "$ROOT/unixnu-src/kits/XnuPrelink" apply \
    "$ROOT/unixnu-sagit/patches/0026-unixnu-prelink-span-shrink.patch"
  echo "applied 0026 span shrink"
else
  echo "0026 span shrink already present"
fi
# ArmCpu.cpp references arm64_platform_sleep_hook as a weak import: the board
# kernel patch is expected to define the variable in ml_arm_sleep. XNU 8796 has
# no such definition and the kernel link rejects the unresolved weak data
# reference. Platform sleep is not needed for bring-up, so the driver defines
# the hook itself (null unless platform-sleep=1, which we never pass) and the
# now-always-true "&hook" guard goes away (it trips -Werror).
python3 - "$ROOT/unixnu-src/drivers/ArmCpu/ArmCpu.cpp" <<'PY'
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
# The device build script still carries two driver patches that upstream has
# superseded: 0018 (the archive builders now take the deployment target from
# kernel_target.py) and 0027 (the RamDiskDxe now expands UNXNFAT1 chunks, not
# LZMA-alone). Its own guards cannot see that, so drop the two blocks here.
# It also re-copies the stock OS profile over the corrected one just before the
# kernel step, which would undo the chip_id/ios_version/target fixes above; the
# profile is already installed, so its copy block goes away too.
python3 - "$ROOT/unixnu-sagit/tools/build-xnu-sagit.sh" <<'PY'
import sys
path = sys.argv[1]
text = open(path).read()
for marker, replacement in (
    ('''if ! grep -q "DEPLOYMENT_TARGET = os.environ" "$SRC/scripts/build-libpthread-kernel.py"; then
  git -C "$SRC" apply "$PATCHES/0018-unixnu-archive-deployment.patch"
fi''', '# 0018 superseded: upstream kernel_target.py takes the deployment target from the profile.'),
    ('''if ! grep -q "ExpandLzmaPayload" "$SRC/package/UniXNUPkg/Driver/UniXNURamDiskDxe/UniXNURamDiskDxe.c"; then
  git -C "$SRC" apply "$PATCHES/0027-unixnu-ramdisk-lzma.patch"
fi''', '# 0027 superseded: the upstream RamDiskDxe expands UNXNFAT1 chunks.'),
    ('''mkdir -p "$SRC/profiles/os"
rm -rf "$SRC/profiles/os/ios-16.7.16-20H392"
cp -a "$DEVICE_DIR/profiles/os/ios-16.7.16-20H392" "$SRC/profiles/os/"''',
     '# The corrected OS profile is installed by the driver script; not re-copied here.'),
):
    if marker in text:
        text = text.replace(marker, replacement)
    else:
        raise SystemExit(f'block not found for: {replacement}')
open(path, 'w').write(text)
print('build-xnu-sagit.sh: obsolete patches and profile overwrite dropped')
PY

echo "== UniXNU Linux toolchain (cached across runs) =="
if [ ! -x "$PREFIX/llvm/bin/clang" ]; then
  sudo env TMPDIR="$TMPDIR" python3 "$ROOT/unixnu-src/scripts/linux/setup-toolchain.py" "$PREFIX" -j "$JOBS"
fi
sudo env TMPDIR="$TMPDIR" python3 "$ROOT/unixnu-src/scripts/linux/setup-toolchain.py" --check
# The GitHub cache action packs the prefix as the runner user.
sudo chown -R "$(id -u):$(id -g)" "$PREFIX"

echo "== arm gnu toolchain 13.2 =="
if [ ! -d "$ROOT/$GCC_TAR" ]; then
  curl -fL --retry 3 -o "$TMPDIR/gcc.tar.xz" "$GCC_URL"
  tar -C "$ROOT" -xf "$TMPDIR/gcc.tar.xz"
fi
export PATH="$ROOT/$GCC_TAR/bin:$PATH"
aarch64-none-linux-gnu-gcc --version | head -1

echo "== iPhone10,1 20H392 IPSW =="
if [ ! -f "$ROOT/iphone8.ipsw" ]; then
  curl -fL --retry 3 -o "$ROOT/iphone8.ipsw" "$IPSW_URL"
fi
echo "$IPSW_SHA256  $ROOT/iphone8.ipsw" | sha256sum -c -

echo "== unixnu fetch =="
cd "$ROOT/unixnu-src"
python3 ./unixnu fetch -D "$ROOT/unixnu-sagit"

echo "== kernelcache (decompressed, pin-checked) =="
KC="$(python3 ./unixnu ipsw fetch KernelCache -D "$ROOT/unixnu-sagit" --ipsw "$ROOT/iphone8.ipsw" | tail -1)"
export UNIXNU_KERNELCACHE="$KC"
echo "kernelcache: $KC"
# The 14 GB runner disk is tight during the toolchain phase: drop the 6 GB
# IPSW as soon as the kernelcache is extracted.
rm -f "$ROOT/iphone8.ipsw"

echo "== XNU kernel =="
SRC="$ROOT/unixnu-src" TOOLCHAIN="$PREFIX" "$ROOT/unixnu-sagit/tools/build-xnu-sagit.sh"

echo "== Apple device tree =="
cd "$ROOT/unixnu-sagit"
mkdir -p out/adt out
UNIXNU_SRC="$ROOT/unixnu-src" python3 tools/make-sagit-adt.py \
  --output out/adt/kernel.macho.adt \
  --chip-id "$CHIP_ID" \
  --unique-chip-id "$UNIQUE_CHIP" --dram-size "$DRAM"

echo "== payload volume =="
# The canonical payload kernel is the PRELINKED kernel (Apple kext closure from
# the 20H392 kernelcache merged into the native build), repacked by the device's
# stripper to fit the Mi 6 boot-image limit. Fall back to the native .noctf when
# the board runs without prelink.
PK="$ROOT/unixnu-src/out/sagit/ios-16.7.16-20H392/sagit/kernel/kernel.macho"
K="$ROOT/unixnu-src/out/sagit/ios-16.7.16-20H392/sagit/tree/build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/mach.development.bcm2837.unstripped.noctf"
if [ -f "$PK" ]; then
  python3 tools/strip-prelinked-kernel.py "$PK" out/kernel.macho
  echo "payload kernel: prelinked -> stripped"
else
  [ -f "$K" ] || { echo "kernel missing: $K" >&2; exit 1; }
  cp "$K" out/kernel.macho
  echo "payload kernel: native .noctf (prelink skipped)"
fi
ls -l out/kernel.macho
python3 tools/mksagit-payload.py \
  --kernel out/kernel.macho --adt out/adt/kernel.macho.adt \
  --output out/sagit-payload-volume.img \
  --size-mib 44 --timeout 3 \
  --args="-v -enable_kprintf_spam debug=0x14e"
PAYLOAD="$ROOT/unixnu-sagit/out/sagit-payload-volume.ramdisk"
# The packer checks both CRCs and the bootloader's strict 36 MiB limit.
python3 "$ROOT/tools/mksagit-payload-lzma.py" \
  --compress-only out/sagit-payload-volume.img --out "$PAYLOAD"
ls -l out/sagit-payload-volume.img "$PAYLOAD"

echo "== EDK2 firmware + boot-sagit.img =="
# GCC 13 enables -Wdangling-pointer by default; the platform deliberately stores
# the address of a local memory-map array in a static (ArmPlatformLibMem.c), and
# RELEASE builds treat warnings as errors. This is the maintainer's 0001 fix.
python3 - "$ROOT/edk2-msm8998/Platforms/Msm8998Pkg/Msm8998.dsc" <<'PY'
import sys
path = sys.argv[1]
text = open(path).read()
if '-Wno-dangling-pointer' in text:
    print('Msm8998.dsc: dangling-pointer already suppressed')
else:
    anchor = '  GCC:RELEASE_*_*_CC_FLAGS  = -DMDEPKG_NDEBUG\n'
    if anchor not in text:
        raise SystemExit('Msm8998.dsc: GCC build-options anchor not found')
    text = text.replace(anchor, anchor + '  GCC:*_*_*_CC_FLAGS = -Wno-dangling-pointer\n', 1)
    open(path, 'w').write(text)
    print('Msm8998.dsc: added -Wno-dangling-pointer for GCC 13')
PY
# The platform has no flash NVRAM region, so VariableRuntimeDxe cannot persist
# Boot####/BootOrder; without them BDS has no UniXNU option and starts the shell.
# RAM-emulated variables are enough: UniXNUDxe re-registers its option on every
# boot (the driver says so explicitly), and the shell is not needed at all.
python3 - "$ROOT/edk2-msm8998/Platforms/Msm8998Pkg/Msm8998.dsc" <<'PY'
import sys
path = sys.argv[1]
text = open(path).read()
if 'PcdEmuVariableNvModeEnable' in text:
    print('Msm8998.dsc: emulated variables already enabled')
else:
    anchor = '  gArmTokenSpaceGuid.PcdSystemMemorySize|0xF0000000        # System Memory (4GB)\n'
    if anchor not in text:
        raise SystemExit('Msm8998.dsc: system-memory PCD anchor not found')
    text = text.replace(
        anchor,
        anchor + '  gEfiMdeModulePkgTokenSpaceGuid.PcdEmuVariableNvModeEnable|TRUE\n'
                 '  gEfiMdeModulePkgTokenSpaceGuid.PcdVariableStoreSize|0x00010000\n',
        1,
    )
    open(path, 'w').write(text)
    print('Msm8998.dsc: RAM-emulated variable store enabled for BDS boot options')
PY
# The device overlay patches the DSC expecting SagitPkg/Drivers/RamDiskDxe and
# the UniXNU module block to be there already (its own anchor check runs before
# it appends them). Wire the platform DSC here first; the overlay then only adds
# ArmPkg.dec visibility and stays idempotent.
DSC="$ROOT/edk2-msm8998/Platforms/Msm8998Pkg/Device/xiaomi/sagit/sagit.dsc"
# build-sagit-edk2.sh applies the EDK2 overlay using this device checkout.
install -m 0644 "$ROOT"/overlay/RamDiskDxe/RamDiskDxe.{c,inf} \
  "$ROOT/unixnu-sagit/firmware/SagitPkg/Drivers/RamDiskDxe/"
FDF="${DSC%.dsc}.fdf"
# Minimal dispatch probe. Console output alone is not conclusive: DXE drivers run
# before BDS connects ConOut, so a banner can vanish into a null console. Writing
# a variable is a hard marker the UEFI shell can read back with dmpstore.
HELLO_DIR="$ROOT/unixnu-src/package/UniXNUPkg/Driver/HelloDxe"
mkdir -p "$HELLO_DIR"
cat > "$HELLO_DIR/HelloDxe.c" <<'C'
#include <Uefi.h>
#include <Guid/GlobalVariable.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiDriverEntryPoint.h>
#include <Library/UefiRuntimeServicesTableLib.h>

EFI_STATUS
EFIAPI
HelloDxeEntry (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  UINT8  Marker;

  SystemTable->ConOut->OutputString (SystemTable->ConOut,
                                     L"\r\nHELLO-DXE: dispatcher reached our module\r\n");
  Marker = 1;
  gRT->SetVariable (
         L"HelloProbe",
         &gEfiGlobalVariableGuid,
         EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
         sizeof (Marker),
         &Marker
         );
  return EFI_SUCCESS;
}
C
cat > "$HELLO_DIR/HelloDxe.inf" <<'INF'
[Defines]
  INF_VERSION    = 0x00010019
  BASE_NAME      = HelloDxe
  FILE_GUID      = 0B1E9A31-7C2D-4F0A-9C55-6D3E2A8F1B47
  MODULE_TYPE    = DXE_DRIVER
  VERSION_STRING = 0.1
  ENTRY_POINT    = HelloDxeEntry

[Sources]
  HelloDxe.c

[Packages]
  MdePkg/MdePkg.dec

[LibraryClasses]
  UefiBootServicesTableLib
  UefiDriverEntryPoint
  UefiRuntimeServicesTableLib

[Guids]
  gEfiGlobalVariableGuid

[Depex]
  TRUE
INF
# Stage diagnostics for the UniXNU registrar. RELEASE drops DEBUG output and DXE
# drivers run before BDS connects ConOut, so record the stage in a variable:
# 10/20 app lookup, 11 not found, 12 option build failed, 30 option built,
# 40|status Boot#### write failed, 50 written, 60|status BootOrder failed, 70 done.
python3 - "$ROOT/unixnu-src/package/UniXNUPkg/Driver/UniXNUDxe/UniXNUDxe.c" <<'PY'
import sys
path = sys.argv[1]
text = open(path).read()
if 'UniXNUDiag' in text:
    print('UniXNUDxe: diagnostics already instrumented')
    sys.exit(0)

helper = '''
STATIC
VOID
DiagStage (
  IN UINT32  Stage
  )
{
  gRT->SetVariable (
         L"UniXNUDiag",
         &gEfiGlobalVariableGuid,
         EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
         sizeof (Stage),
         &Stage
         );
}
'''
anchor = 'STATIC CONST CHAR16  mDescription[]    = L"UniXNU";\n'
if anchor not in text:
    sys.exit('UniXNUDxe.c: description anchor not found')
text = text.replace(anchor, anchor + helper, 1)

pairs = [
    ('  Path = FindApplication (ImageHandle);\n',
     '  Path = FindApplication (ImageHandle);\n  DiagStage (Path == NULL ? 10 : 20);\n'),
    ('    return EFI_NOT_FOUND;\n',
     '    DiagStage (11);\n    return EFI_NOT_FOUND;\n'),
    ('  Option = BuildLoadOption (Path, &OptionSize);\n',
     '  Option = BuildLoadOption (Path, &OptionSize);\n  DiagStage (Option == NULL ? 12 : 30);\n'),
    ('    Status = gRT->SetVariable (Name, &gEfiGlobalVariableGuid, OPTION_ATTRIBUTES, OptionSize, Option);\n',
     '    Status = gRT->SetVariable (Name, &gEfiGlobalVariableGuid, OPTION_ATTRIBUTES, OptionSize, Option);\n'
     '    DiagStage (EFI_ERROR (Status) ? (40 | ((UINT32)Status & 0x3F)) : 50);\n'),
    ('  Status = gRT->SetVariable (EFI_BOOT_ORDER_VARIABLE_NAME, &gEfiGlobalVariableGuid, OPTION_ATTRIBUTES, Out * sizeof (UINT16), NewOrder);\n',
     '  Status = gRT->SetVariable (EFI_BOOT_ORDER_VARIABLE_NAME, &gEfiGlobalVariableGuid, OPTION_ATTRIBUTES, Out * sizeof (UINT16), NewOrder);\n'
     '  DiagStage (EFI_ERROR (Status) ? (60 | ((UINT32)Status & 0x3F)) : 70);\n'),
]
for old, new in pairs:
    if old not in text:
        sys.exit('UniXNUDxe.c: anchor missing: ' + old.strip())
    text = text.replace(old, new, 1)
open(path, 'w').write(text)
print('UniXNUDxe: stage diagnostics instrumented')
PY
# Same idea for the application itself: BDS does start it (the registrar reaches
# stage 70), yet the shell follows, so the app must be exiting early. Record how
# far UniXNURun gets: 1 entered, 2 storage connected, 3|count<<8 config loaded,
# 4 drivers injected, 5 UI up (menu about to run).
python3 - "$ROOT/unixnu-src/package/UniXNUPkg/Library/UniXNULib/Main.c" <<'PY'
import sys
path = sys.argv[1]
text = open(path).read()
if 'SagitConfigurePm8998WarmReset (' in text:
    print('Main.c: diagnostics already instrumented')
    sys.exit(0)

helper = r'''
STATIC CONST EFI_GUID  mDiagGuid = {
  0x8beadf61, 0x93ca, 0x11d2, { 0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c }
};

STATIC CONST EFI_GUID  mSagitRamDiskStatusGuid = {
  0xC0A1F5D4, 0x7E3B, 0x4C21, { 0x8F, 0x62, 0x1A, 0x55, 0x9D, 0x3E, 0x70, 0x11 }
};

// Linux 4.4 persistent_ram_buffer for the 2 MiB Android console zone.
typedef struct {
  UINT32  Signature;
  UINT32  Start;
  UINT32  Size;
  UINT8   Data[0x200000U - 12U];
} SAGIT_RAMOOPS_BUFFER;

STATIC BOOLEAN  mRamoopsInit = FALSE;

STATIC
VOID
SagitArmWatchdog (
  IN UINT32  Seconds
  )
{
  CONST UINTN  Wdt = 0x17817000UL;

  if (Seconds < 1U) {
    Seconds = 1U;
  } else if (Seconds > 31U) {
    Seconds = 31U;
  }

  *(volatile UINT32 *)(Wdt + 0x08) = 0;
  __asm__ volatile ("dsb sy" ::: "memory");
  *(volatile UINT32 *)(Wdt + 0x04) = 1;
  __asm__ volatile ("dsb sy" ::: "memory");
  *(volatile UINT32 *)(Wdt + 0x10) = 0xFFFFFU;
  __asm__ volatile ("dsb sy" ::: "memory");
  *(volatile UINT32 *)(Wdt + 0x14) = 32765U * Seconds;
  __asm__ volatile ("dsb sy" ::: "memory");
  *(volatile UINT32 *)(Wdt + 0x08) = 3;
  __asm__ volatile ("dsb sy" ::: "memory");
  *(volatile UINT32 *)(Wdt + 0x04) = 1;
  __asm__ volatile ("dsb sy" ::: "memory");
}

STATIC
VOID
SagitRamoopsClean (
  IN CONST VOID  *Addr
  )
{
  __asm__ volatile ("dc cvac, %0" :: "r"(Addr) : "memory");
  __asm__ volatile ("dsb sy" ::: "memory");
}

VOID SagitRamoopsReserveAndLog (CONST CHAR8 *Text);

VOID
SagitRamoopsReserveAndLog (
  IN CONST CHAR8  *Text
  )
{
  EFI_PHYSICAL_ADDRESS          Base = 0xB0000000ULL;
  volatile SAGIT_RAMOOPS_BUFFER *Ramoops = (volatile SAGIT_RAMOOPS_BUFFER *)(UINTN)Base;
  CONST UINT32                  Capacity = sizeof (Ramoops->Data);
  UINT32                        Start;
  UINT32                        Size;

  if (!mRamoopsInit) {
    // The range may already be reserved by the platform.
    (VOID)gST->BootServices->AllocatePages (AllocateAddress, EfiReservedMemoryType, 0x200, &Base);
    Start = Ramoops->Start;
    Size  = Ramoops->Size;
    if ((Ramoops->Signature != 0x43474244U) || (Start > Capacity) ||
        (Size > Capacity) || ((Size < Capacity) && (Start != Size)))
    {
      Ramoops->Start     = 0;
      Ramoops->Size      = 0;
      Ramoops->Signature = 0x43474244U;
    } else if (Start == Capacity) {
      Ramoops->Start = 0;
    }

    SagitRamoopsClean ((CONST VOID *)(UINTN)Ramoops);
    mRamoopsInit = TRUE;
  }

  Start = Ramoops->Start;
  Size  = Ramoops->Size;
  while (*Text != '\0') {
    Ramoops->Data[Start] = (UINT8)*Text++;
    SagitRamoopsClean ((CONST VOID *)(UINTN)&Ramoops->Data[Start]);
    Start = (Start + 1U == Capacity) ? 0U : Start + 1U;
    Ramoops->Start = Start;
    if (Size < Capacity) {
      ++Size;
      Ramoops->Size = Size;
    }
  }

  SagitRamoopsClean ((CONST VOID *)(UINTN)Ramoops);
}

STATIC
VOID
SagitFormatHex32 (
  OUT CHAR8   *Hex,
  IN  UINT32  Value
  )
{
  STATIC CONST CHAR8  Digits[] = "0123456789abcdef";
  UINT32              Shift;

  for (Shift = 32; Shift != 0; Shift -= 4) {
    *Hex++ = Digits[(Value >> (Shift - 4U)) & 0xFU];
  }
}

VOID SagitLogHex32 (CONST CHAR8 *Prefix, UINT32 Value);

VOID
SagitLogHex32 (
  IN CONST CHAR8  *Prefix,
  IN UINT32       Value
  )
{
  CHAR8  Line[] = "00000000\n";

  SagitFormatHex32 (Line, Value);
  SagitRamoopsReserveAndLog (Prefix);
  SagitRamoopsReserveAndLog (Line);
}

STATIC
UINT32
SpmiWriteByte (
  IN UINT32  Apid,
  IN UINT8   RegOff,
  IN UINT8   Val
  )
{
  CONST UINTN  SpmiChnls = 0x08400000UL;
  CONST UINTN  ChBase = SpmiChnls + 0x8000UL * Apid;
  UINT32       Status;
  UINT32       Poll;

  *(volatile UINT32 *)(ChBase + 0x10UL) = (UINT32)Val;
  __asm__ volatile ("dsb sy" ::: "memory");
  // EXT_WRITEL (opcode 0), priority 0, one byte (count minus one = 0).
  *(volatile UINT32 *)(ChBase + 0x00UL) = ((UINT32)RegOff << 4);
  __asm__ volatile ("dsb sy" ::: "memory");

  for (Poll = 0; Poll < 100000U; ++Poll) {
    Status = *(volatile UINT32 *)(ChBase + 0x08UL);
    if ((Status & 1U) != 0U) {
      return ((Status & 0x0EU) == 0U) ? 0U : Status;
    }
  }

  return 0xFFFFFFFFU;
}

STATIC
VOID
SagitConfigurePm8998WarmReset (
  VOID
  )
{
  CONST UINTN  SpmiCore = 0x0800F000UL;
  CONST UINTN  SpmiCnfg = 0x0800A000UL;
  UINT32       Apid;
  UINT32       Entry;
  UINT32       Status;
  UINT32       EnableStatus;
  CHAR8        Error[] = "EDK2: spmi_warm=err status=0x00000000 apid=0x";

  for (Apid = 0; Apid < 512U; ++Apid) {
    Entry = *(volatile UINT32 *)(SpmiCore + 0x800UL + 4UL * Apid);
    // PM8998 PON is SID 0, peripheral 0x08. APPS owns EE 0.
    if ((((Entry >> 8) & 0xFFFU) == 0x008U) &&
        ((*(volatile UINT32 *)(SpmiCnfg + 0x700UL + 4UL * Apid) & 7U) == 0U))
    {
      break;
    }
  }

  Status = 0xFFFFFFFEU; // No APPS-owned PON channel.
  if (Apid < 512U) {
    Status = SpmiWriteByte (Apid, 0x5BU, 0x00U); // Disable S2_RESET_EN.
    if (Status == 0U) {
      gST->BootServices->Stall (200);
      Status = SpmiWriteByte (Apid, 0x5AU, 0x01U); // Select WARM_RESET.
      // Restore S2_RESET_EN even after a completed write reports an error.
      // A timeout leaves the channel's command in an unknown state.
      if (Status != 0xFFFFFFFFU) {
        EnableStatus = SpmiWriteByte (Apid, 0x5BU, 0x80U);
        if (Status == 0U) {
          Status = EnableStatus;
        }
      }
    }
  }

  if (Status == 0U) {
    SagitLogHex32 ("EDK2: spmi_warm=ok apid=0x", Apid);
  } else {
    SagitFormatHex32 (Error + sizeof ("EDK2: spmi_warm=err status=0x") - 1U, Status);
    SagitLogHex32 (Error, Apid);
  }
}

STATIC
VOID
SagitLogRamDiskStatus (
  VOID
  )
{
  CHAR8       Line[194];
  UINT8       Buffer[384];
  UINTN       Size = sizeof (Buffer);
  UINTN       Index;
  UINTN       Length;
  UINTN       Step;
  UINT32      Code;
  BOOLEAN     Wide;
  EFI_STATUS  Status;

  Status = gST->RuntimeServices->GetVariable (
                                   L"SagitRamDisk",
                                   (EFI_GUID *)&mSagitRamDiskStatusGuid,
                                   NULL,
                                   &Size,
                                   Buffer
                                   );
  SagitRamoopsReserveAndLog ("EDK2: SagitRamDisk=");
  if (EFI_ERROR (Status)) {
    CHAR8  Missing[] = "missing(0x0000000000000000)\n";

    SagitFormatHex32 (Missing + sizeof ("missing(0x") - 1, (UINT32)(Status >> 32));
    SagitFormatHex32 (Missing + sizeof ("missing(0x") - 1 + 8, (UINT32)Status);
    SagitRamoopsReserveAndLog (Missing);
    return;
  }

  if (Size > sizeof (Buffer)) {
    Size = sizeof (Buffer);
  }

  // The driver publishes CHAR8. Also accept little-endian CHAR16 status.
  Wide = (Size >= 2U) && ((Size & 1U) == 0U) &&
         ((Buffer[1] == 0U) || ((Buffer[Size - 2U] == 0U) && (Buffer[Size - 1U] == 0U)));
  Step = Wide ? 2U : 1U;
  Length = 0;
  for (Index = 0; (Index + Step <= Size) && (Length < sizeof (Line) - 2U); Index += Step) {
    Code = Buffer[Index];
    if (Wide) {
      Code |= (UINT32)Buffer[Index + 1U] << 8;
    }

    if (Code == 0U) {
      break;
    }

    Line[Length++] = ((Code >= 0x20U) && (Code <= 0x7EU)) ? (CHAR8)Code : '?';
  }

  Line[Length++] = '\n';
  Line[Length]   = '\0';
  SagitRamoopsReserveAndLog (Line);
}

STATIC
VOID
DiagStage (
  IN UINT32  Stage
  )
{
  if (Stage == 1U) {
    SagitRamoopsReserveAndLog ("\n=== SAGIT-EDK2-UNIXNU-START ===\n");
    SagitConfigurePm8998WarmReset ();
    SagitArmWatchdog (30);
  } else if (Stage == 5U) {
    SagitArmWatchdog (30);
  }

  SagitLogHex32 ("EDK2: stage=0x", Stage);
  gST->RuntimeServices->SetVariable (
                              L"UniXNUAppDiag",
                              (EFI_GUID *)&mDiagGuid,
                              0x07,
                              sizeof (Stage),
                              &Stage
                              );
  if ((Stage & 0xFFU) == 2U) {
    SagitLogRamDiskStatus ();
  }
}
'''
anchor = 'STATIC EFI_SERIAL_IO_PROTOCOL  *mSerial;\n'
if anchor not in text:
    sys.exit('Main.c: mSerial anchor not found')

if 'UniXNUAppDiag' in text:
    start = text.find(anchor + '\nSTATIC CONST EFI_GUID  mDiagGuid = {\n')
    end = text.find('\n\nVOID\nUniXNULogInit (\n', start + len(anchor))
    if start < 0 or end < 0 or 'UniXNUAppDiag' not in text[start:end]:
        sys.exit('Main.c: existing diagnostics helper not found')
    text = text[:start + len(anchor)] + helper.rstrip('\n') + text[end:]
    open(path, 'w').write(text)
    print('Main.c: stage diagnostics upgraded')
    sys.exit(0)

text = text.replace(anchor, anchor + helper, 1)

pairs = [
    ('  UniXNUConnectAll ();\n',
     '  DiagStage (1);\n  UniXNUConnectAll ();\n  DiagStage (2);\n'),
    ('  UniXNUPublishSlices (&Config);\n',
     '  DiagStage (3 | ((UINT32)Config.EntryCount << 8));\n  UniXNUPublishSlices (&Config);\n'),
    ('  UniXNUUiInit (&Config, &Ui);\n',
     '  DiagStage (4);\n  UniXNUUiInit (&Config, &Ui);\n  DiagStage (5);\n'),
]
for old, new in pairs:
    if old not in text:
        sys.exit('Main.c: anchor missing: ' + old.strip())
    text = text.replace(old, new, 1)
open(path, 'w').write(text)
print('Main.c: stage diagnostics instrumented')
PY
python3 - "$ROOT/unixnu-src/package/UniXNUPkg/Library/UniXNULib/Boot.c" <<'PY'
import sys
path = sys.argv[1]
text = open(path).read()
if 'SagitRamoopsReserveAndLog' not in text:
    include = '#include <Protocol/UniXNULoader.h>\n'
    call = '    Status = RunXnu (Config, Entry, Fdt, FdtSize, Initrd, InitrdSize);\n'
    for anchor in (include, call):
        if text.count(anchor) != 1:
            sys.exit('Boot.c: expected one anchor: ' + anchor.strip())

    text = text.replace(include, include + '''
extern VOID SagitRamoopsReserveAndLog (CONST CHAR8 *Text);
extern VOID SagitLogHex32 (CONST CHAR8 *Prefix, UINT32 Value);
''', 1)
    text = text.replace(call, r'''    CHAR8  StatusPrefix[sizeof ("EDK2: RunXnu status=0x00000000")];

    SagitRamoopsReserveAndLog ("EDK2: RunXnu enter\n");
    Status = RunXnu (Config, Entry, Fdt, FdtSize, Initrd, InitrdSize);
    AsciiSPrint (StatusPrefix, sizeof (StatusPrefix), "EDK2: RunXnu status=0x%08x", (UINT32)((UINT64)Status >> 32));
    SagitLogHex32 (StatusPrefix, (UINT32)Status);
''', 1)
    open(path, 'w').write(text)
    print('Boot.c: RunXnu diagnostics instrumented')
else:
    print('Boot.c: RunXnu diagnostics already instrumented')
PY
python3 - "$DSC" "$FDF" <<'PY'
import re
import sys
from pathlib import Path

dsc, fdf = map(Path, sys.argv[1:])
logdump = re.compile(r'^\s*(?:INF\s+)?SagitPkg/Drivers/LogDumpDxe/LogDumpDxe\.inf[^\n]*\n?', re.M)
text = logdump.sub('', dsc.read_text())
if 'UniXNUPkg/Driver/UniXNUDxe' in text:
    print('DSC: UniXNU modules already wired')
else:
    if not text.endswith('\n'):
        text += '\n'
    text += '''
#
# UniXNU boot manager + DarwinBoot XNU loader. Both packages live outside this
# tree and are resolved through PACKAGES_PATH (see build-sagit-edk2.sh).
#
[LibraryClasses.common]
  UniXNULib|UniXNUPkg/Library/UniXNULib/UniXNULib.inf

# "common" is a valid tag for LibraryClasses but not for Components: a
# [Components.common] heading is silently skipped, so these modules would never
# be compiled and the firmware would fall through to the shell.
[Components]
  UniXNUPkg/Driver/UniXNUDxe/UniXNUDxe.inf
  # UniXNURamDiskDxe reads a Mu-Silicium SEC HOB this EDK2 port does not
  # create; SagitRamDiskDxe publishes the ramdisk from the device tree instead.
  SagitPkg/Drivers/RamDiskDxe/RamDiskDxe.inf
  SagitPkg/Drivers/ReportDxe/ReportDxe.inf
  UniXNUPkg/Application/UniXNU/UniXNU.inf {
    <LibraryClasses>
      FdtLib|MdePkg/Library/BaseFdtLib/BaseFdtLib.inf
  }
  DarwinBootPkg/Driver/DarwinBoot.inf
  # Debug aid for bring-up: FvSimpleFileSystem exposes firmware-volume files as
  # fsN: so the UniXNU application can be started by hand when BDS does not pick
  # it up. UsbKbDxe is already a prebuilt binary in the platform, not added here.
  MdeModulePkg/Universal/FvSimpleFileSystemDxe/FvSimpleFileSystemDxe.inf
  UniXNUPkg/Driver/HelloDxe/HelloDxe.inf
'''
    print('DSC: UniXNU/DarwinBoot/Sagit modules appended')
if not re.search(r'^\s*LzmaCustomDecompressLib\s*\|', text, re.M):
    section = '[LibraryClasses.common]\n'
    library = '  LzmaCustomDecompressLib|MdeModulePkg/Library/LzmaCustomDecompressLib/LzmaCustomDecompressLib.inf\n'
    if section in text:
        text = text.replace(section, section + library, 1)
    else:
        text += '\n' + section + library
dsc.write_text(text)
fdf.write_text(logdump.sub('', fdf.read_text()))
PY
# Same debug modules have to be packed into the main firmware volume; the FDF
# anchor is the commented-out KernelFdtDxe line the device overlay uses.
python3 - "$ROOT/edk2-msm8998/Platforms/Msm8998Pkg/Device/xiaomi/sagit/sagit.fdf" <<'PY'
import sys
path = sys.argv[1]
text = open(path).read()
if 'FvSimpleFileSystemDxe' in text:
    print('FDF: file-system module already present')
else:
    anchor = '  # INF src/kernelfdt/KernelFdtDxe.inf\n'
    if anchor not in text:
        raise SystemExit('FDF: anchor not found')
    text = text.replace(
        anchor,
        anchor
        + '  INF MdeModulePkg/Universal/FvSimpleFileSystemDxe/FvSimpleFileSystemDxe.inf\n'
        + '  INF UniXNUPkg/Driver/HelloDxe/HelloDxe.inf\n',
        1,
    )
    open(path, 'w').write(text)
    print('FDF: added FvSimpleFileSystemDxe and HelloDxe')
PY
# bash expands assignments in order, so capture the paths first: assigning ROOT
# inside the call would make the following "$ROOT/..." expansions point into
# edk2-msm8998 (which is how MU_BASECORE ended up under the EDK2 tree).
EDK2_ROOT="$ROOT/edk2-msm8998"
GCC_DIR="$ROOT/$GCC_TAR"
UNIXNU_DIR="$ROOT/unixnu-src"
# The fetch feed directory carries the source hash of this checkout, not the
# revision the device script was written against (mu_basecore-8f10084c here).
MU_BASECORE_DIR="$(ls -d "$UNIXNU_DIR"/out/feeds/mu_basecore-* 2>/dev/null | head -1)"
[ -d "$MU_BASECORE_DIR/MdePkg" ] || { echo "Mu basecore feed missing under $UNIXNU_DIR/out/feeds" >&2; exit 1; }
echo "Mu basecore: $MU_BASECORE_DIR"
PAYLOAD="$PAYLOAD" \
ROOT="$EDK2_ROOT" \
TOOLCHAIN="$GCC_DIR" \
UNIXNU_SRC="$UNIXNU_DIR" \
MU_BASECORE="$MU_BASECORE_DIR" \
  "$ROOT/unixnu-sagit/tools/build-sagit-edk2.sh"

echo "== artifact =="
OUT="$EDK2_ROOT/workspace/out"
python3 "$ROOT/tools/repack-bootimg.py" --verify "$OUT/boot-sagit.img" \
  --firmware-gz "$OUT/uefi-sagit.img.gz" --ramdisk "$PAYLOAD" \
  --dtb "$EDK2_ROOT/Platforms/Msm8998Pkg/Device/xiaomi/sagit/DeviceTreeBlob/Android/Android-sagit.dtb"
ls -la "$OUT/boot-sagit.img"
sha256sum "$OUT/boot-sagit.img"
