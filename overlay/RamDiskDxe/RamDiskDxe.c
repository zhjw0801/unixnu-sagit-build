/** @file
  Publish the payload volume that the Android bootloader placed in RAM as a
  read-only block device, so that FatDxe can mount it and UniXNU can read its
  configuration and kernel.

  The boot image this firmware ships in is packed with a ramdisk; ABL copies it
  to the address in the header. Where that address is learned from depends on
  what the bootloader left behind, tried in this order:

  1. `linux,initrd-start`/`-end` in the device tree ABL handed over. edk2-msm8998
     stores the incoming tree pointer in the cell at PcdFdtStoreAddress
     (ArmPlatformPeiBootAction, the "oh my fdt" store), and that tree is the
     only one that describes this boot.
  2. The FDT configuration table, as a last resort. It normally holds the DTB
     DtPlatformDxe copied out of the firmware volume -- a tree that looks real
     but never carries this boot's initrd -- so the stashed pointer wins.
  3. Probe PcdPayloadProbeAddress (the address declared in the Android header).
  4. Scan conventional memory if ABL placed the payload elsewhere.

  Whichever way it resolves, the outcome is recorded in the boot-service
  variable "SagitRamDisk" so a UEFI Shell on the phone can answer what
  happened (dmpstore SagitRamDisk) -- there is no serial console.

  Adapted from the ilertnost and xiahaor Sagit RamDiskDxe (GPL-3.0-or-later).
  Copyright (c) 2026 ilertnost
  SPDX-License-Identifier: GPL-3.0-or-later
**/

#include <Uefi.h>

#include <Guid/Fdt.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/PcdLib.h>
#include <Library/PrintLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>

#include <Protocol/BlockIo.h>
#include <Protocol/DevicePath.h>
#include <Protocol/DiskIo.h>

//
// The payload volume may travel LZMA-compressed: a self-describing header and
// an LZMA-alone stream that expands to the FAT volume the loader reads.  The
// Mi 6 bootloader refuses boot images whose ramdisk section exceeds roughly
// 36 MiB, so the 40+ MiB prelinked-kernel volume travels packed and is
// expanded here, before the block device is published.
// (Ported from UniXNURamDiskDxe, patch 0027-unixnu-ramdisk-lzma.)
//
#define LZMA_PAYLOAD_MAGIC  SIGNATURE_64 ('U', 'N', 'X', 'L', 'Z', 'M', 'A', '1')

#pragma pack(1)
typedef struct {
  UINT64    Magic;
  UINT32    Version;
  UINT32    HeaderSize;
  UINT64    StoredSize;
  UINT64    ExpandedSize;
  UINT32    StreamCrc;
  UINT32    RawCrc;
  UINT8     Reserved[32];
} LZMA_PAYLOAD_HEADER;
#pragma pack()

// Raw entry points of MdeModulePkg/Library/LzmaCustomDecompressLib.
EFI_STATUS
EFIAPI
LzmaUefiDecompressGetInfo (
  IN  CONST VOID  *Source,
  IN  UINT32      SourceSize,
  OUT UINT32      *DestinationSize,
  OUT UINT32      *ScratchSize
  );

EFI_STATUS
EFIAPI
LzmaUefiDecompress (
  IN  CONST VOID  *Source,
  IN  UINTN       SourceSize,
  IN  VOID        *Destination,
  IN  VOID        *Scratch
  );

#define FDT_MAGIC          0xd00dfeedU
#define FDT_BEGIN_NODE     1U
#define FDT_END_NODE       2U
#define FDT_PROP           3U
#define FDT_NOP            4U
#define FDT_END            9U

#define RAMDISK_BLOCK_SIZE  512U
#define RAMDISK_MIN_RAW     (1U << 20)
#define RAMDISK_MAX_RAW     (64U << 20)
#define RAMDISK_MAX_STORED  (36U << 20)
#define LZMA_ALONE_HEADER   13U

// Boot-service only: it lives in memory for this boot, so the Shell can read
// it after a boot that went wrong, and nothing is ever written to flash.
#define PAYLOAD_STATUS_VARIABLE  (CHAR16 *)L"SagitRamDisk"

STATIC CONST EFI_GUID  mStatusGuid = {
  0xC0A1F5D4, 0x7E3B, 0x4C21,
  { 0x8F, 0x62, 0x1A, 0x55, 0x9D, 0x3E, 0x70, 0x11 }
};

#pragma pack(1)
typedef struct {
  VENDOR_DEVICE_PATH          Vendor;
  EFI_DEVICE_PATH_PROTOCOL    End;
} RAMDISK_DEVICE_PATH;
#pragma pack()

STATIC RAMDISK_DEVICE_PATH  mDevicePath = {
  {
    { HARDWARE_DEVICE_PATH, HW_VENDOR_DP, { (UINT8)sizeof (VENDOR_DEVICE_PATH), (UINT8)(sizeof (VENDOR_DEVICE_PATH) >> 8) } },
    { 0x5E6A1D42, 0x1C3B, 0x4A87, { 0x9F, 0x2E, 0x6B, 0x51, 0xC4, 0x0D, 0x77, 0xA8 } }
  },
  { END_DEVICE_PATH_TYPE, END_ENTIRE_DEVICE_PATH_SUBTYPE, { sizeof (EFI_DEVICE_PATH_PROTOCOL), 0 } }
};

STATIC UINT8                    *mRamBase;
STATIC EFI_BLOCK_IO_MEDIA       mMedia;

STATIC
EFI_STATUS
EFIAPI
RamDiskReset (
  IN EFI_BLOCK_IO_PROTOCOL  *This,
  IN BOOLEAN                ExtendedVerification
  );

STATIC
EFI_STATUS
EFIAPI
RamDiskReadBlocks (
  IN  EFI_BLOCK_IO_PROTOCOL  *This,
  IN  UINT32                 MediaId,
  IN  EFI_LBA                Lba,
  IN  UINTN                  BufferSize,
  OUT VOID                   *Buffer
  );

STATIC
EFI_STATUS
EFIAPI
RamDiskWriteBlocks (
  IN EFI_BLOCK_IO_PROTOCOL  *This,
  IN UINT32                 MediaId,
  IN UINT64                 Lba,
  IN UINTN                  BufferSize,
  IN VOID                   *Buffer
  );

STATIC
EFI_STATUS
EFIAPI
RamDiskFlushBlocks (
  IN EFI_BLOCK_IO_PROTOCOL  *This
  );

STATIC EFI_BLOCK_IO_PROTOCOL  mBlockIo = {
  EFI_BLOCK_IO_PROTOCOL_REVISION,
  &mMedia,
  RamDiskReset,
  RamDiskReadBlocks,
  RamDiskWriteBlocks,
  RamDiskFlushBlocks
};

/**
  FatDriverBindingSupported() refuses a handle that carries BlockIo but no
  DiskIo, so the block device alone would never mount. The payload is one
  contiguous RAM buffer, so DiskIo is a bounds-checked copy.
**/
STATIC
EFI_STATUS
EFIAPI
RamDiskReadDisk (
  IN  EFI_DISK_IO_PROTOCOL  *This,
  IN  UINT32                MediaId,
  IN  UINT64                Offset,
  IN  UINTN                 BufferSize,
  OUT VOID                  *Buffer
  )
{
  UINT64  Length;

  if (MediaId != mMedia.MediaId) {
    return EFI_MEDIA_CHANGED;
  }

  Length = (mMedia.LastBlock + 1) * RAMDISK_BLOCK_SIZE;
  if ((Buffer == NULL) || (Offset > Length) || (BufferSize > Length - Offset)) {
    return EFI_INVALID_PARAMETER;
  }

  CopyMem (Buffer, mRamBase + Offset, BufferSize);
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
EFIAPI
RamDiskWriteDisk (
  IN EFI_DISK_IO_PROTOCOL  *This,
  IN UINT32                MediaId,
  IN UINT64                Offset,
  IN UINTN                 BufferSize,
  IN VOID                  *Buffer
  )
{
  return EFI_WRITE_PROTECTED;
}

STATIC EFI_DISK_IO_PROTOCOL  mDiskIo = {
  EFI_DISK_IO_PROTOCOL_REVISION,
  RamDiskReadDisk,
  RamDiskWriteDisk
};

/**
  Big-endian readers. A device tree is big-endian regardless of the host.
**/
STATIC
UINT32
Fdt32 (
  IN CONST UINT8  *P
  )
{
  return ((UINT32)P[0] << 24) | ((UINT32)P[1] << 16) | ((UINT32)P[2] << 8) | (UINT32)P[3];
}

STATIC
UINT64
Fdt64 (
  IN CONST UINT8  *P
  )
{
  return ((UINT64)Fdt32 (P) << 32) | (UINT64)Fdt32 (P + 4);
}

/**
  Read an address property whose width depends on the tree: two cells or one.
**/
STATIC
UINT64
FdtAddress (
  IN CONST UINT8  *Data,
  IN UINT32       Length
  )
{
  if (Length >= 8) {
    return Fdt64 (Data);
  }

  if (Length >= 4) {
    return Fdt32 (Data);
  }

  return 0;
}

/**
  Find linux,initrd-start and linux,initrd-end in /chosen.

  A hand-written walk, because this must work before any library that owns a
  device tree object is initialised, and because it only ever needs one node.

  @param[in]  Fdt    Pointer to a flattened device tree.
  @param[out] Start  First byte of the initrd.
  @param[out] End    One past the last byte of the initrd.

  @retval EFI_SUCCESS            Both properties were found.
  @retval EFI_NOT_FOUND          The tree has no /chosen node with an initrd.
  @retval EFI_INVALID_PARAMETER  The blob is not a device tree.
**/
STATIC
EFI_STATUS
FindInitrd (
  IN  CONST UINT8  *Fdt,
  OUT UINT64       *Start,
  OUT UINT64       *End
  )
{
  UINT32        TotalSize;
  UINT32        StructOffset;
  UINT32        StringsOffset;
  UINT32        StringsSize;
  UINT32        StructSize;
  CONST UINT8   *Cursor;
  CONST UINT8   *StructEnd;
  CONST UINT8   *Strings;
  CONST CHAR8   *Name;
  UINT32        Depth;
  BOOLEAN       InChosen;
  UINT64        FoundStart;
  UINT64        FoundEnd;

  if ((Fdt == NULL) || (((UINTN)Fdt & 7) != 0)) {
    return EFI_INVALID_PARAMETER;
  }

  if (Fdt32 (Fdt) != FDT_MAGIC) {
    return EFI_INVALID_PARAMETER;
  }

  TotalSize     = Fdt32 (Fdt + 4);
  StructOffset  = Fdt32 (Fdt + 8);
  StringsOffset = Fdt32 (Fdt + 12);
  StringsSize   = Fdt32 (Fdt + 32);
  StructSize    = Fdt32 (Fdt + 36);
  if ((TotalSize < 40) || (StructOffset < 40) || (StringsOffset < 40) ||
      (StructOffset > TotalSize) || (StructSize > TotalSize - StructOffset) ||
      (StringsOffset > TotalSize) || (StringsSize > TotalSize - StringsOffset))
  {
    return EFI_INVALID_PARAMETER;
  }

  Cursor    = Fdt + StructOffset;
  StructEnd = Cursor + StructSize;
  Strings   = Fdt + StringsOffset;
  Depth     = 0;
  InChosen  = FALSE;
  FoundStart = 0;
  FoundEnd   = 0;

  while ((UINTN)(StructEnd - Cursor) >= 4) {
    UINT32  Token = Fdt32 (Cursor);

    Cursor += 4;

    if (Token == FDT_BEGIN_NODE) {
      Name = (CONST CHAR8 *)Cursor;
      // The name is NUL-terminated and padded to four bytes.
      while ((Cursor < StructEnd) && (*Cursor != 0)) {
        Cursor++;
      }

      if (Cursor == StructEnd) {
        return EFI_INVALID_PARAMETER;
      }

      // Consume the terminator even for an empty root node name.
      Cursor++;
      while ((Cursor < StructEnd) && (((UINTN)Cursor & 3) != 0)) {
        Cursor++;
      }

      Depth++;
      // The root node is itself a BEGIN_NODE, so /chosen (a child of the
      // root) sits at depth 2, not 1.
      if (Depth == 2) {
        InChosen = (BOOLEAN)(AsciiStrCmp (Name, "chosen") == 0);
      }
      continue;
    }

    if (Token == FDT_END_NODE) {
      if (Depth == 0) {
        return EFI_INVALID_PARAMETER;
      }

      if (Depth == 2) {
        InChosen = FALSE;
      }

      Depth--;
      continue;
    }

    if (Token == FDT_PROP) {
      UINT32       Length;
      UINT32       NameOffset;
      CONST UINT8  *Value;
      CONST CHAR8  *PropName;

      if ((UINTN)(StructEnd - Cursor) < 8) {
        return EFI_INVALID_PARAMETER;
      }

      Length     = Fdt32 (Cursor);
      NameOffset = Fdt32 (Cursor + 4);
      Cursor    += 8;
      Value      = Cursor;
      if ((NameOffset >= StringsSize) ||
          (ALIGN_VALUE ((UINT64)Length, 4) > (UINTN)(StructEnd - Value)))
      {
        return EFI_INVALID_PARAMETER;
      }

      PropName = (CONST CHAR8 *)(Strings + NameOffset);
      if (ScanMem8 (PropName, StringsSize - NameOffset, 0) == NULL) {
        return EFI_INVALID_PARAMETER;
      }

      if (InChosen && (Depth == 2)) {
        if (AsciiStrCmp (PropName, "linux,initrd-start") == 0) {
          FoundStart = FdtAddress (Value, Length);
        } else if (AsciiStrCmp (PropName, "linux,initrd-end") == 0) {
          FoundEnd = FdtAddress (Value, Length);
        }
      }

      Cursor = Value + ALIGN_VALUE ((UINT64)Length, 4);
      continue;
    }

    if (Token == FDT_NOP) {
      continue;
    }

    if (Token == FDT_END) {
      break;
    }

    // An unknown token means the offsets are wrong; stop rather than wander.
    return EFI_INVALID_PARAMETER;
  }

  if ((FoundStart == 0) || (FoundEnd <= FoundStart)) {
    return EFI_NOT_FOUND;
  }

  *Start = FoundStart;
  *End   = FoundEnd;
  return EFI_SUCCESS;
}

/**
  Return the device tree that describes this boot.

  The cell the platform stashed the incoming pointer in is tried first; see
  the file header for why the FDT configuration table is only a fallback.
**/
STATIC
CONST UINT8 *
PlatformFdt (
  VOID
  )
{
  VOID        *Table;
  UINT64      Store;
  UINT64      Fdt;
  UINTN       Index;

  Store = PcdGet64 (PcdFdtStoreAddress);
  if (Store != 0) {
    CopyMem (&Fdt, (CONST VOID *)(UINTN)Store, sizeof (Fdt));
    if ((Fdt != 0) && ((Fdt & 7) == 0) &&
        (Fdt32 ((CONST UINT8 *)(UINTN)Fdt) == FDT_MAGIC))
    {
      return (CONST UINT8 *)(UINTN)Fdt;
    }

    DEBUG ((DEBUG_WARN, "SAGIT-RAMDISK: no valid tree at 0x%lx\n", Store));
  }

  Table = NULL;
  // There is no lookup helper in this EDK2 generation; walk the table.
  for (Index = 0; Index < gST->NumberOfTableEntries; Index++) {
    if (CompareGuid (&gST->ConfigurationTable[Index].VendorGuid, &gFdtTableGuid)) {
      Table = gST->ConfigurationTable[Index].VendorTable;
      break;
    }
  }

  if ((Table != NULL) && (Fdt32 ((CONST UINT8 *)Table) == FDT_MAGIC)) {
    DEBUG ((DEBUG_WARN, "SAGIT-RAMDISK: using the FDT configuration table\n"));
    return (CONST UINT8 *)Table;
  }

  return NULL;
}

STATIC
BOOLEAN
HasLzmaMagic (
  IN CONST UINT8  *Source,
  IN UINT64       Extent
  )
{
  return (Extent >= sizeof (UINT64)) && (CompareMem (Source, "UNXLZMA1", 8) == 0);
}

/** Check the labelled FAT16 boot sector and bound its declared size. **/
STATIC
BOOLEAN
FatVolumeAt (
  IN  CONST UINT8  *Br,
  IN  UINT64       Extent,
  OUT UINT64       *Size
  )
{
  UINT32  Sectors;

  if ((Extent < RAMDISK_BLOCK_SIZE) || (Br[510] != 0x55) || (Br[511] != 0xAA) ||
      ((Br[11] | (Br[12] << 8)) != RAMDISK_BLOCK_SIZE) ||
      (CompareMem (Br + 43, "ADRENOLINE ", 11) != 0) ||
      (CompareMem (Br + 54, "FAT16   ", 8) != 0))
  {
    return FALSE;
  }

  Sectors = Br[19] | (Br[20] << 8);
  if (Sectors == 0) {
    Sectors = Br[32] | (Br[33] << 8) | ((UINT32)Br[34] << 16) | ((UINT32)Br[35] << 24);
  }

  *Size = (UINT64)Sectors * RAMDISK_BLOCK_SIZE;
  return (*Size >= RAMDISK_MIN_RAW) && (*Size <= RAMDISK_MAX_RAW) && (*Size <= Extent);
}

STATIC
VOID
ReportStatus (
  IN CONST CHAR8  *Text
  )
{
  gRT->SetVariable (
         PAYLOAD_STATUS_VARIABLE,
         (EFI_GUID *)&mStatusGuid,
         EFI_VARIABLE_BOOTSERVICE_ACCESS,
         AsciiStrSize (Text),
         (VOID *)Text
         );
}

/**
  Same, but formatted, so the screen (via SagitReportDxe) says which step
  failed and with what status instead of a generic "no payload".
**/
STATIC
VOID
ReportStatusFmt (
  IN CONST CHAR8  *Format,
  ...
  )
{
  CHAR8    Buffer[192];
  VA_LIST  Marker;

  VA_START (Marker, Format);
  AsciiVSPrint (Buffer, sizeof (Buffer), Format, Marker);
  VA_END (Marker);

  ReportStatus (Buffer);
}

/**
  Publish [Start, Start + Length) as a read-only block device.
**/
STATIC
EFI_STATUS
PublishPayload (
  IN EFI_PHYSICAL_ADDRESS  Start,
  IN UINT64                Length
  )
{
  EFI_STATUS  Status;
  EFI_HANDLE  Handle;

  mRamBase                = (UINT8 *)(UINTN)Start;
  mMedia.MediaId          = 1;
  mMedia.RemovableMedia   = FALSE;
  mMedia.MediaPresent     = TRUE;
  mMedia.LogicalPartition = FALSE;
  mMedia.ReadOnly         = TRUE;
  mMedia.WriteCaching     = FALSE;
  mMedia.BlockSize        = RAMDISK_BLOCK_SIZE;
  mMedia.IoAlign          = 1;
  mMedia.LastBlock        = (EFI_LBA)(Length / RAMDISK_BLOCK_SIZE) - 1;

  Handle = NULL;
  Status = gBS->InstallMultipleProtocolInterfaces (
                  &Handle,
                  &gEfiDevicePathProtocolGuid,
                  &mDevicePath,
                  &gEfiBlockIoProtocolGuid,
                  &mBlockIo,
                  &gEfiDiskIoProtocolGuid,
                  &mDiskIo,
                  NULL
                  );
  DEBUG ((
    DEBUG_ERROR,
    "SAGIT-RAMDISK: payload at 0x%lx, %lu bytes, block device %r\n",
    (UINT64)Start,
    Length,
    Status
    ));
  return Status;
}

STATIC
EFI_STATUS
EFIAPI
RamDiskReset (
  IN EFI_BLOCK_IO_PROTOCOL  *This,
  IN BOOLEAN                ExtendedVerification
  )
{
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
EFIAPI
RamDiskReadBlocks (
  IN  EFI_BLOCK_IO_PROTOCOL  *This,
  IN  UINT32                 MediaId,
  IN  EFI_LBA                Lba,
  IN  UINTN                  BufferSize,
  OUT VOID                   *Buffer
  )
{
  if (Buffer == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  if (MediaId != mMedia.MediaId) {
    return EFI_MEDIA_CHANGED;
  }

  if ((BufferSize % RAMDISK_BLOCK_SIZE) != 0) {
    return EFI_BAD_BUFFER_SIZE;
  }

  if ((Lba > mMedia.LastBlock) || ((BufferSize / RAMDISK_BLOCK_SIZE) > (mMedia.LastBlock + 1 - Lba))) {
    return EFI_INVALID_PARAMETER;
  }

  CopyMem (Buffer, mRamBase + (UINTN)Lba * RAMDISK_BLOCK_SIZE, BufferSize);
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
EFIAPI
RamDiskWriteBlocks (
  IN EFI_BLOCK_IO_PROTOCOL  *This,
  IN UINT32                 MediaId,
  IN UINT64                 Lba,
  IN UINTN                  BufferSize,
  IN VOID                   *Buffer
  )
{
  return EFI_WRITE_PROTECTED;
}

STATIC
EFI_STATUS
EFIAPI
RamDiskFlushBlocks (
  IN EFI_BLOCK_IO_PROTOCOL  *This
  )
{
  return EFI_SUCCESS;
}

/** IEEE CRC32, using a nibble table to keep the firmware footprint small. **/
STATIC
UINT32
PayloadCrc32 (
  IN CONST UINT8  *Data,
  IN UINTN        Size
  )
{
  STATIC CONST UINT32  Table[16] = {
    0x00000000U, 0x1DB71064U, 0x3B6E20C8U, 0x26D930ACU,
    0x76DC4190U, 0x6B6B51F4U, 0x4DB26158U, 0x5005713CU,
    0xEDB88320U, 0xF00F9344U, 0xD6D6A3E8U, 0xCB61B38CU,
    0x9B64C2B0U, 0x86D3D2D4U, 0xA00AE278U, 0xBDBDF21CU
  };
  UINT32  Crc;

  Crc = MAX_UINT32;
  while (Size-- != 0) {
    Crc ^= *Data++;
    Crc = (Crc >> 4) ^ Table[Crc & 15];
    Crc = (Crc >> 4) ^ Table[Crc & 15];
  }

  return ~Crc;
}

STATIC
EFI_STATUS
ExpandPayload (
  IN CONST UINT8                *Stream,
  IN CONST LZMA_PAYLOAD_HEADER  *Header
  )
{
  EFI_STATUS  Status;
  UINT32      DestinationSize;
  UINT32      ScratchSize;
  UINT64      FatSize;
  UINT8       *Expanded;
  VOID        *Scratch;
  UINTN       Pages;

  if (PayloadCrc32 (Stream, (UINTN)Header->StoredSize) != Header->StreamCrc) {
    ReportStatus ("lzma: stream CRC mismatch");
    return EFI_CRC_ERROR;
  }

  if (ReadUnaligned64 ((CONST UINT64 *)(Stream + 5)) != Header->ExpandedSize) {
    ReportStatus ("lzma: LZMA-alone size disagrees with wrapper");
    return EFI_COMPROMISED_DATA;
  }

  DestinationSize = 0;
  Status = LzmaUefiDecompressGetInfo (
             Stream, (UINT32)Header->StoredSize, &DestinationSize, &ScratchSize
             );
  if (EFI_ERROR (Status) || (DestinationSize != Header->ExpandedSize)) {
    ReportStatusFmt ("lzma: info %r, decoded size %u", Status, DestinationSize);
    return EFI_COMPROMISED_DATA;
  }

  Pages = EFI_SIZE_TO_PAGES (DestinationSize);
  Expanded = AllocatePages (Pages);
  if (Expanded == NULL) {
    ReportStatus ("lzma: no room for expanded volume");
    return EFI_OUT_OF_RESOURCES;
  }

  Scratch = AllocatePool (ScratchSize);
  if (Scratch == NULL) {
    FreePages (Expanded, Pages);
    ReportStatus ("lzma: no decoder scratch space");
    return EFI_OUT_OF_RESOURCES;
  }

  Status = LzmaUefiDecompress (Stream, (UINTN)Header->StoredSize, Expanded, Scratch);
  FreePool (Scratch);
  if (EFI_ERROR (Status)) {
    ReportStatusFmt ("lzma: decode failed %r", Status);
  } else if (PayloadCrc32 (Expanded, DestinationSize) != Header->RawCrc) {
    ReportStatus ("lzma: expanded FAT CRC mismatch");
    Status = EFI_CRC_ERROR;
  } else if (!FatVolumeAt (Expanded, DestinationSize, &FatSize) || (FatSize != DestinationSize)) {
    ReportStatus ("lzma: invalid ADRENOLINE FAT16 volume");
    Status = EFI_VOLUME_CORRUPTED;
  } else {
    Status = PublishPayload ((EFI_PHYSICAL_ADDRESS)(UINTN)Expanded, DestinationSize);
    ReportStatusFmt ("lzma: publish %r, expanded size 0x%x", Status, DestinationSize);
  }

  if (EFI_ERROR (Status)) {
    FreePages (Expanded, Pages);
  }

  return Status;
}

/**
  Dispatch every candidate using the enclosing FDT or memory-map extent.
  Conventional memory is pinned before the decoder can allocate over it.
**/
STATIC
EFI_STATUS
TryPayload (
  IN EFI_PHYSICAL_ADDRESS  Address,
  IN UINT64                Extent,
  IN BOOLEAN               Claim
  )
{
  CONST UINT8          *Source;
  BOOLEAN              Compressed;
  LZMA_PAYLOAD_HEADER  Header;
  UINT64               Length;
  EFI_PHYSICAL_ADDRESS  PageBase;
  UINTN                Pages;
  EFI_STATUS           Status;

  if (Address == 0) {
    return EFI_NOT_FOUND;
  }

  Source = (CONST UINT8 *)(UINTN)Address;
  Compressed = HasLzmaMagic (Source, Extent);
  if (Compressed) {
    if (Extent < sizeof (Header)) {
      ReportStatus ("lzma: truncated header");
      return EFI_COMPROMISED_DATA;
    }

    CopyMem (&Header, Source, sizeof (Header));
    if ((Header.Version != 1) || (Header.HeaderSize != sizeof (Header)) ||
        (Header.StoredSize <= LZMA_ALONE_HEADER) ||
        (Header.StoredSize > Extent - sizeof (Header)) ||
        (Header.StoredSize >= RAMDISK_MAX_STORED - sizeof (Header)) ||
        (Header.ExpandedSize < RAMDISK_MIN_RAW) || (Header.ExpandedSize > RAMDISK_MAX_RAW) ||
        ((Header.ExpandedSize % RAMDISK_BLOCK_SIZE) != 0))
    {
      ReportStatus ("lzma: invalid header or payload extent");
      return EFI_COMPROMISED_DATA;
    }

    Length = sizeof (Header) + Header.StoredSize;
  } else if (!FatVolumeAt (Source, Extent, &Length)) {
    return EFI_NOT_FOUND;
  }

  PageBase = Address & ~((EFI_PHYSICAL_ADDRESS)EFI_PAGE_MASK);
  Pages = EFI_SIZE_TO_PAGES (Address - PageBase + Length);
  if (Claim) {
    Status = gBS->AllocatePages (AllocateAddress, EfiLoaderData, Pages, &PageBase);
    if (EFI_ERROR (Status)) {
      ReportStatusFmt ("payload 0x%lx: cannot reserve source pages (%r)", Address, Status);
      return Status;
    }
  }

  if (Compressed) {
    Status = ExpandPayload (Source + sizeof (Header), &Header);
  } else {
    Status = PublishPayload (Address, Length);
    ReportStatusFmt ("raw FAT 0x%lx+0x%lx: publish %r", Address, Length, Status);
  }

  if (Claim && (Compressed || EFI_ERROR (Status))) {
    gBS->FreePages (PageBase, Pages);
  }

  return Status;
}

STATIC
UINT64
DescriptorExtent (
  IN CONST EFI_MEMORY_DESCRIPTOR  *Desc,
  IN EFI_PHYSICAL_ADDRESS         Address
  )
{
  UINT64  Region;
  UINT64  Offset;

  if ((Address < Desc->PhysicalStart) ||
      (Desc->NumberOfPages > (MAX_UINTN - Desc->PhysicalStart) / EFI_PAGE_SIZE))
  {
    return 0;
  }

  Region = Desc->NumberOfPages * EFI_PAGE_SIZE;
  Offset = Address - Desc->PhysicalStart;
  return (Offset < Region) ? Region - Offset : 0;
}

STATIC
EFI_STATUS
TryDeclaredPayload (
  IN CONST UINT8       *Map,
  IN UINTN             MapSize,
  IN UINTN             DescSize,
  IN UINT64            Address,
  IN UINT64            Limit
  )
{
  CONST EFI_MEMORY_DESCRIPTOR  *Desc;
  UINT64                       Extent;

  if ((Address == 0) || ((Address & (RAMDISK_BLOCK_SIZE - 1)) != 0)) {
    return EFI_INVALID_PARAMETER;
  }

  for (UINTN Offset = 0; Offset < MapSize; Offset += DescSize) {
    Desc = (CONST EFI_MEMORY_DESCRIPTOR *)(Map + Offset);
    if ((Desc->Type != EfiConventionalMemory) && (Desc->Type != EfiLoaderData) &&
        (Desc->Type != EfiBootServicesData))
    {
      continue;
    }

    Extent = DescriptorExtent (Desc, Address);
    if (Extent != 0) {
      return TryPayload (Address, MIN (Extent, Limit), Desc->Type == EfiConventionalMemory);
    }
  }

  return EFI_NOT_FOUND;
}

STATIC
EFI_STATUS
FindPayload (
  IN CONST UINT8  *Map,
  IN UINTN        MapSize,
  IN UINTN        DescSize
  )
{
  CONST UINT8                  *Fdt;
  CONST EFI_MEMORY_DESCRIPTOR  *Desc;
  EFI_STATUS                   Status;
  UINT64                       Start;
  UINT64                       End;
  UINT64                       Extent;

  Fdt = PlatformFdt ();
  if ((Fdt != NULL) && !EFI_ERROR (FindInitrd (Fdt, &Start, &End))) {
    Status = TryDeclaredPayload (Map, MapSize, DescSize, Start, End - Start);
    if (Status != EFI_NOT_FOUND) {
      if (Status == EFI_INVALID_PARAMETER) {
        ReportStatusFmt ("initrd 0x%lx-0x%lx: invalid range", Start, End);
      }
      return Status;
    }
  }

  Status = TryDeclaredPayload (Map, MapSize, DescSize, PcdGet64 (PcdPayloadProbeAddress), MAX_UINT64);
  if (Status != EFI_NOT_FOUND) {
    return Status;
  }

  // ABL can place the payload at a different sector-aligned address. Only
  // scan conventional DRAM. The candidate must fit within its descriptor.
  for (UINTN Index = 0; Index < MapSize; Index += DescSize) {
    Desc = (CONST EFI_MEMORY_DESCRIPTOR *)(Map + Index);
    if (Desc->Type != EfiConventionalMemory) {
      continue;
    }

    Extent = DescriptorExtent (Desc, Desc->PhysicalStart);
    for (UINT64 Offset = 0; Extent - Offset >= RAMDISK_BLOCK_SIZE; Offset += RAMDISK_BLOCK_SIZE) {
      Status = TryPayload (Desc->PhysicalStart + Offset, Extent - Offset, TRUE);
      if (Status != EFI_NOT_FOUND) {
        return Status;
      }
    }
  }

  return EFI_NOT_FOUND;
}

EFI_STATUS
EFIAPI
SagitRamDiskDxeEntry (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_STATUS  Status;
  UINTN       Size;
  UINTN       MapKey;
  UINTN       DescSize;
  UINT32      DescVersion;
  UINT8       *Map;

  Size = 0;
  Status = gBS->GetMemoryMap (&Size, NULL, &MapKey, &DescSize, &DescVersion);
  if (Status != EFI_BUFFER_TOO_SMALL) {
    ReportStatusFmt ("payload: cannot size memory map (%r)", Status);
    return EFI_SUCCESS;
  }

  Size += 8 * DescSize;
  Map = AllocatePool (Size);
  if (Map == NULL) {
    ReportStatus ("payload: no memory for descriptor map");
    return EFI_SUCCESS;
  }

  Status = gBS->GetMemoryMap (&Size, (EFI_MEMORY_DESCRIPTOR *)Map, &MapKey, &DescSize, &DescVersion);
  if (EFI_ERROR (Status)) {
    ReportStatusFmt ("payload: cannot read memory map (%r)", Status);
  } else if (FindPayload (Map, Size, DescSize) == EFI_NOT_FOUND) {
    ReportStatus ("payload: no ADRENOLINE FAT16 or UNXLZMA1 source in memory");
  }

  FreePool (Map);
  return EFI_SUCCESS;
}
