#!/usr/bin/env python3
"""Bind HoujiRamDiskDxe to the exact packed recovery FAT source, without device access."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import zlib


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--payload', type=Path, required=True)
    parser.add_argument('--uefi', type=Path, required=True)
    args = parser.parse_args()
    data = args.payload.read_bytes()
    report = json.loads(args.payload.with_suffix('.json').read_text())
    digest = hashlib.sha256(data).hexdigest()
    if len(data) != report['bytes'] or digest != report['sha256'] or zlib.crc32(data) != int(report['crc32'], 16):
        raise ValueError(
            'Packed payload differs from its build receipt: '
            f"size {len(data)} vs {report['bytes']}, "
            f"sha256 {digest} vs {report['sha256']}, "
            f"crc32 {zlib.crc32(data):08x} vs {report['crc32']}")
    if report.get('hardware_tested') or report.get('apfs_runtime_mount_verified') or report.get('stock_launchd_runtime_verified'):
        raise ValueError('Host payload must not claim runtime qualification')
    if len(data) == 0 or len(data) % 512 or len(data) > 256 * 1024 * 1024:
        raise ValueError('Packed source exceeds the qualified transport bounds')
    if data[:8] == b'UNXNFAT1':
        if len(data) < 24:
            raise ValueError('Truncated packed payload')
        magic, logical, chunk, count = struct.unpack_from('<8sQII', data)
        if (logical != report['logical_bytes'] or chunk != 1024 * 1024 or
                logical == 0 or logical > 1024**3 or logical % 512 or
                count != (logical + chunk - 1) // chunk or count != report['chunk_count'] or
                24 + count * 8 > len(data)):
            raise ValueError('Packed payload geometry differs from its build receipt')
        previous = 24 + count * 8
        for index in range(count):
            offset, length = struct.unpack_from('<II', data, 24 + index * 8)
            if offset < previous or length < 8 or offset + length > len(data):
                raise ValueError(f'Invalid packed chunk {index}')
            previous = offset + length
    else:
        # A plain FAT volume: the driver validates its BPB directly.
        if data[510:512] != b'\x55\xaa' or data[82:90] != b'FAT32   ':
            raise ValueError('Uncompressed payload is not a FAT32 volume')
        if struct.unpack_from('<H', data, 11)[0] != 512:
            raise ValueError('Uncompressed payload has an unexpected sector size')
        if struct.unpack_from('<I', data, 32)[0] * 512 != len(data):
            raise ValueError('Uncompressed payload length differs from its BPB')
        logical = len(data)
    header = args.uefi / 'Platforms/Xiaomi/houjiPkg/Drivers/HoujiRamDiskDxe/PayloadIdentity.h'
    header.parent.mkdir(parents=True, exist_ok=True)
    header.write_text('// Generated from recovery source SHA256 ' + digest + '\n'
                      f'#define HOUJI_PAYLOAD_BYTES 0x{len(data):x}U\n'
                      f'#define HOUJI_PAYLOAD_CRC32 0x{zlib.crc32(data):08x}U\n')
    print(f'Recovery RAM driver bound to {len(data)} source bytes, {logical} logical bytes, '
          f'CRC32 {zlib.crc32(data):08x}, SHA256 {digest}')


if __name__ == '__main__':
    main()
