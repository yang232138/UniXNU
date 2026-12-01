// SPDX-License-Identifier: BSD-2-Clause-Patent
// Read-only RAM block device. Bounds follow the captured houji Kernel reservation.
// The optional UNXNFAT1 transport keeps a large recovery FAT compressed in that
// reservation; BlockIo still exposes its exact, sector-addressable logical bytes.
#include <Uefi.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/PrintLib.h>
#include <Library/UefiDecompressLib.h>
#include <Library/DebugLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/MemoryMapHelperLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Protocol/BlockIo.h>
#include <Protocol/DevicePath.h>
#include "PayloadIdentity.h"

// The loader may run before a serial console exists, so every decision that can
// refuse the payload is also written to the graphical console.
STATIC
VOID
RamPrint (
  IN CONST CHAR16  *Format,
  ...
  )
{
  CHAR16   Buffer[180];
  VA_LIST  Marker;

  VA_START (Marker, Format);
  UnicodeVSPrint (Buffer, sizeof (Buffer), Format, Marker);
  VA_END (Marker);
  if ((gST != NULL) && (gST->ConOut != NULL)) {
    gST->ConOut->OutputString (gST->ConOut, Buffer);
  }
}

// Retain an identity in the actual PE/firmware for the host packer to inspect.
// Volatile reads keep the final linked identity authoritative under LTO.
typedef struct {
  UINT8 Magic[8];
  UINT32 Bytes;
  UINT32 Crc32;
} HOUJI_RAM_IDENTITY;
STATIC CONST volatile HOUJI_RAM_IDENTITY mPayloadIdentity = {
  {'H','J','R','A','M','I','D','1'}, HOUJI_PAYLOAD_BYTES, HOUJI_PAYLOAD_CRC32
};
STATIC_ASSERT (sizeof (HOUJI_RAM_IDENTITY) == 16, "RAM payload identity layout");

#define RAM_BLOCK_SIZE     512U
#define PACKED_HEADER_SIZE 24U
#define PACKED_CHUNK_SIZE  (1024U * 1024U)
#define PACKED_MAX_LOGICAL (1024ULL * 1024ULL * 1024ULL)

STATIC UINT8 *mRamBase;
STATIC UINTN mSourceBytes;
STATIC UINT64 mLogicalBytes;
STATIC EFI_BLOCK_IO_MEDIA mMedia;
STATIC UINT32 mChunkCount;
STATIC UINT8 *mChunkCache;
STATIC VOID *mScratch;
STATIC UINT32 mScratchBytes;
STATIC UINT32 mCachedChunk = MAX_UINT32;

#pragma pack(1)
typedef struct {
  VENDOR_DEVICE_PATH Vendor;
  EFI_DEVICE_PATH_PROTOCOL End;
} RAM_DEVICE_PATH;
#pragma pack()

STATIC RAM_DEVICE_PATH mPath = {
  {{HARDWARE_DEVICE_PATH, HW_VENDOR_DP, {sizeof (VENDOR_DEVICE_PATH), 0}},
   {0x28930256, 0xC7FA, 0x5628, {0x9C,0x1A,0x82,0xDC,0x45,0xDB,0x70,0x05}}},
  {END_DEVICE_PATH_TYPE, END_ENTIRE_DEVICE_PATH_SUBTYPE, {sizeof (EFI_DEVICE_PATH_PROTOCOL), 0}}
};

STATIC
BOOLEAN
ValidFatGeometry (
  IN CONST UINT8 *Sector,
  IN UINT64 Bytes
  )
{
  return (Sector[510] == 0x55) && (Sector[511] == 0xAA) &&
         (ReadUnaligned16 ((CONST UINT16 *)(Sector + 11)) == RAM_BLOCK_SIZE) &&
         (CompareMem (Sector + 82, "FAT32   ", 8) == 0) &&
         (CompareMem (Sector + 71, "HOUJIESP   ", 11) == 0) &&
         ((UINT64)ReadUnaligned32 ((CONST UINT32 *)(Sector + 32)) * RAM_BLOCK_SIZE == Bytes);
}

STATIC
BOOLEAN
PackedGeometry (
  IN CONST UINT8 *Source,
  IN UINTN SourceBytes,
  OUT UINT64 *LogicalBytes,
  OUT UINT32 *ChunkCount
  )
{
  UINT64 Logical;
  UINT32 Count;

  if (CompareMem (Source, "UNXNFAT1", 8) != 0) {
    return FALSE;
  }
  Logical = ReadUnaligned64 ((CONST UINT64 *)(Source + 8));
  Count = ReadUnaligned32 ((CONST UINT32 *)(Source + 20));
  if ((ReadUnaligned32 ((CONST UINT32 *)(Source + 16)) != PACKED_CHUNK_SIZE) ||
      (Logical == 0) || (Logical > PACKED_MAX_LOGICAL) ||
      ((Logical % RAM_BLOCK_SIZE) != 0) ||
      (Count != (Logical + PACKED_CHUNK_SIZE - 1) / PACKED_CHUNK_SIZE) ||
      ((UINT64)PACKED_HEADER_SIZE + (UINT64)Count * 8 > SourceBytes)) {
    return FALSE;
  }
  *LogicalBytes = Logical;
  *ChunkCount = Count;
  return TRUE;
}

STATIC
EFI_STATUS
ReadPackedChunk (
  IN UINT32 Index
  )
{
  UINT32 Offset;
  UINT32 Length;
  UINT32 DestinationBytes;
  UINT32 ScratchBytes;
  UINT32 Expected;

  if (Index == mCachedChunk) {
    return EFI_SUCCESS;
  }
  if (Index >= mChunkCount) {
    return EFI_INVALID_PARAMETER;
  }
  Offset = ReadUnaligned32 ((CONST UINT32 *)(mRamBase + PACKED_HEADER_SIZE + Index * 8));
  Length = ReadUnaligned32 ((CONST UINT32 *)(mRamBase + PACKED_HEADER_SIZE + Index * 8 + 4));
  if ((Offset < PACKED_HEADER_SIZE + mChunkCount * 8) || (Length < 8) ||
      ((UINT64)Offset + Length > mSourceBytes)) {
    return EFI_COMPROMISED_DATA;
  }
  if (UefiDecompressGetInfo (mRamBase + Offset, Length, &DestinationBytes, &ScratchBytes) != RETURN_SUCCESS) {
    return EFI_COMPROMISED_DATA;
  }
  Expected = (UINT32)MIN ((UINT64)PACKED_CHUNK_SIZE,
                          mLogicalBytes - (UINT64)Index * PACKED_CHUNK_SIZE);
  if (DestinationBytes != Expected) {
    return EFI_COMPROMISED_DATA;
  }
  if (ScratchBytes > mScratchBytes) {
    if (mScratch != NULL) {
      FreePool (mScratch);
    }
    mScratch = AllocatePool (ScratchBytes);
    mScratchBytes = mScratch == NULL ? 0 : ScratchBytes;
    if (mScratch == NULL) {
      return EFI_OUT_OF_RESOURCES;
    }
  }
  // This UefiDecompressLib takes the size from the stream itself; the expected
  // decoded size was already checked through UefiDecompressGetInfo above.
  if (UefiDecompress (mRamBase + Offset, mChunkCache, mScratch) != RETURN_SUCCESS) {
    return EFI_COMPROMISED_DATA;
  }
  mCachedChunk = Index;
  return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI
RamReset (IN EFI_BLOCK_IO_PROTOCOL *This, IN BOOLEAN ExtendedVerification)
{
  return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI
RamRead (IN EFI_BLOCK_IO_PROTOCOL *This, IN UINT32 MediaId, IN EFI_LBA Lba,
         IN UINTN BufferSize, OUT VOID *Buffer)
{
  if (Buffer == NULL) {
    return EFI_INVALID_PARAMETER;
  }
  if (MediaId != mMedia.MediaId) {
    return EFI_MEDIA_CHANGED;
  }
  if ((BufferSize % RAM_BLOCK_SIZE) != 0) {
    return EFI_BAD_BUFFER_SIZE;
  }
  if ((Lba > mMedia.LastBlock) ||
      (BufferSize / RAM_BLOCK_SIZE > mMedia.LastBlock + 1 - Lba)) {
    return EFI_INVALID_PARAMETER;
  }
  if (mChunkCount != 0) {
    UINT64 Position = Lba * RAM_BLOCK_SIZE;
    UINTN Copied = 0;
    EFI_STATUS Status;
    while (Copied < BufferSize) {
      UINT32 Index = (UINT32)(Position / PACKED_CHUNK_SIZE);
      UINTN Offset = (UINTN)(Position % PACKED_CHUNK_SIZE);
      UINTN Bytes = MIN (BufferSize - Copied, PACKED_CHUNK_SIZE - Offset);
      Status = ReadPackedChunk (Index);
      if (EFI_ERROR (Status)) {
        return Status;
      }
      CopyMem ((UINT8 *)Buffer + Copied, mChunkCache + Offset, Bytes);
      Copied += Bytes;
      Position += Bytes;
    }
  } else {
    CopyMem (Buffer, mRamBase + Lba * RAM_BLOCK_SIZE, BufferSize);
  }
  return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI
RamWrite (IN EFI_BLOCK_IO_PROTOCOL *This, IN UINT32 MediaId, IN EFI_LBA Lba,
          IN UINTN BufferSize, IN VOID *Buffer)
{
  return EFI_WRITE_PROTECTED;
}

STATIC EFI_STATUS EFIAPI
RamFlush (IN EFI_BLOCK_IO_PROTOCOL *This)
{
  return EFI_SUCCESS;
}

STATIC EFI_BLOCK_IO_PROTOCOL mBlock = {
  EFI_BLOCK_IO_PROTOCOL_REVISION, &mMedia, RamReset, RamRead, RamWrite, RamFlush
};

EFI_STATUS EFIAPI
HoujiRamDiskEntry (IN EFI_HANDLE ImageHandle, IN EFI_SYSTEM_TABLE *SystemTable)
{
  EFI_MEMORY_REGION_DESCRIPTOR Region = {0};
  EFI_STATUS Status;
  EFI_HANDLE Handle = NULL;
  UINT64 At;
  UINT8 *Sector;
  UINT32 Crc;
  UINT32 PayloadBytes = mPayloadIdentity.Bytes;
  UINT32 PayloadCrc = mPayloadIdentity.Crc32;

  Status = LocateMemoryRegionByName ("Kernel", &Region);
  RamPrint (L"HOUJI RAM: window %r base=%lx len=%lx payload=%u crc=%08x\r\n",
            Status, (UINT64)Region.Address, (UINT64)Region.Length, PayloadBytes, PayloadCrc);
  if (EFI_ERROR (Status) || Region.Address != 0xA8000000 || Region.Length != 0x10000000 ||
      PayloadBytes == 0 || (PayloadBytes & (RAM_BLOCK_SIZE - 1)) != 0 ||
      PayloadBytes > Region.Length) {
    DEBUG ((DEBUG_ERROR, "HOUJI RAM: unqualified memory window or payload size\n"));
    RamPrint (L"HOUJI RAM: REFUSED window or payload size\r\n");
    gBS->Stall (20000000);
    return EFI_UNSUPPORTED;
  }
  DEBUG ((DEBUG_WARN, "HOUJI RAM: search reserved Kernel window A8000000-B8000000 for %u source bytes, CRC %08x\n", PayloadBytes, PayloadCrc));
  for (At = Region.Address; At <= Region.Address + Region.Length - PayloadBytes; At += RAM_BLOCK_SIZE) {
    UINT64 LogicalBytes;
    UINT32 ChunkCount = 0;
    BOOLEAN Packed;

    Sector = (UINT8 *)(UINTN)At;
    Packed = PackedGeometry (Sector, PayloadBytes, &LogicalBytes, &ChunkCount);
    if (!Packed) {
      LogicalBytes = PayloadBytes;
      if (!ValidFatGeometry (Sector, LogicalBytes)) {
        continue;
      }
    } else {
      RamPrint (L"HOUJI RAM: packed at %lx logical=%lu chunks=%u\r\n",
                At, LogicalBytes, ChunkCount);
    }
    Status = gBS->CalculateCrc32 (Sector, PayloadBytes, &Crc);
    if (EFI_ERROR (Status) || Crc != PayloadCrc) {
      RamPrint (L"HOUJI RAM: crc at %lx is %08x, want %08x\r\n", At, Crc, PayloadCrc);
      continue;
    }

    mRamBase = Sector;
    mSourceBytes = PayloadBytes;
    mLogicalBytes = LogicalBytes;
    mChunkCount = ChunkCount;
    if (Packed) {
      // BaseUefiDecompressLib is linked in: this firmware has no Decompress
      // protocol, so the driver cannot rely on one being published.
      mChunkCache = AllocatePool (PACKED_CHUNK_SIZE);
      if (mChunkCache == NULL) {
        return EFI_OUT_OF_RESOURCES;
      }
      Status = ReadPackedChunk (0);
      if (EFI_ERROR (Status) || !ValidFatGeometry (mChunkCache, mLogicalBytes)) {
        DEBUG ((DEBUG_ERROR, "HOUJI RAM: first packed chunk or FAT geometry failed %r\n", Status));
        RamPrint (L"HOUJI RAM: first chunk %r, FAT geometry %u\r\n",
                  Status, (UINT32)ValidFatGeometry (mChunkCache, mLogicalBytes));
        gBS->Stall (20000000);
        return EFI_ERROR (Status) ? Status : EFI_COMPROMISED_DATA;
      }
      RamPrint (L"HOUJI RAM: packed %lu -> %lu bytes, %u chunks\r\n",
                (UINT64)mSourceBytes, mLogicalBytes, mChunkCount);
    }

    mMedia.MediaId = 1;
    mMedia.RemovableMedia = FALSE;
    mMedia.MediaPresent = TRUE;
    mMedia.LogicalPartition = FALSE;
    mMedia.ReadOnly = TRUE;
    mMedia.WriteCaching = FALSE;
    mMedia.BlockSize = RAM_BLOCK_SIZE;
    mMedia.IoAlign = 1;
    mMedia.LastBlock = mLogicalBytes / RAM_BLOCK_SIZE - 1;
    Status = gBS->InstallMultipleProtocolInterfaces (
      &Handle, &gEfiDevicePathProtocolGuid, &mPath, &gEfiBlockIoProtocolGuid, &mBlock, NULL);
    RamPrint (L"HOUJI RAM: block device at %lx, %lu bytes, %r\r\n",
              At, mLogicalBytes, Status);
    return Status;
  }
  DEBUG ((DEBUG_ERROR, "HOUJI RAM: payload not found in qualified reserved memory\n"));
  RamPrint (L"HOUJI RAM: NO PAYLOAD in %lx-%lx\r\n",
            (UINT64)Region.Address, (UINT64)(Region.Address + Region.Length));
  // Keep the failure visible before UniXNU clears the framebuffer for its menu.
  gBS->Stall (20000000);
  return EFI_NOT_FOUND;
}
