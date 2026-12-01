#!/usr/bin/env python3
"""Build the minimal MH_FILESET probe payload (no APFS, no trust cache).

This image only proves that DarwinBoot accepts the strict prelink output and
that XNU reaches BSD initialisation. It never claims an APFS mount or a
launchd execution.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import tempfile
import time
import tomllib
import zlib

from ios26_adt import Node, parse, serialize

SECTOR = 512
CLUSTER_SECTORS = 8
CLUSTER = SECTOR * CLUSTER_SECTORS
RESERVED_SECTORS = 32
FAT_COUNT = 2
CHUNK = 1024 * 1024
HEADER = struct.Struct('<8sQII')
ENTRY = struct.Struct('<II')
BOOT_ARGS = ('-v serial=0 debug=0x14e keepsyms=1 cpus=1 rd=md0 '
             'houji_native_root=0 houji_return_recovery=1 houji_trial_seconds=300 sweetiolog=-')


def require(value, message):
    if not value:
        raise ValueError(message)


def fat_capacity(files):
    required = 5 + sum(max(1, (path.stat().st_size + CLUSTER - 1) // CLUSTER) for path in files)
    total = RESERVED_SECTORS + required * CLUSTER_SECTORS
    while True:
        upper_clusters = (total - RESERVED_SECTORS) // CLUSTER_SECTORS
        fat_sectors = ((upper_clusters + 2) * 4 + SECTOR - 1) // SECTOR
        revised = RESERVED_SECTORS + required * CLUSTER_SECTORS + FAT_COUNT * fat_sectors
        if revised == total:
            break
        total = revised
    total = (total + 2047) & ~2047
    upper_clusters = (total - RESERVED_SECTORS) // CLUSTER_SECTORS
    fat_sectors = ((upper_clusters + 2) * 4 + SECTOR - 1) // SECTOR
    data_clusters = (total - RESERVED_SECTORS - FAT_COUNT * fat_sectors) // CLUSTER_SECTORS
    require(data_clusters >= required, 'Computed FAT cannot hold its files')
    return total * SECTOR, {'required_clusters': required, 'total_sectors': total,
                            'fat_sectors_each': fat_sectors, 'usable_data_clusters': data_clusters,
                            'sector_bytes': SECTOR, 'sectors_per_cluster': CLUSTER_SECTORS,
                            'reserved_sectors': RESERVED_SECTORS, 'fat_count': FAT_COUNT}


def prepare_adt(source, output, window):
    raw = source.read_bytes()
    tree = parse(raw)
    require(serialize(tree) == raw and b'xiaomi,houji\0' in (tree.get('compatible') or b''),
            'Expected a round-tripping houji ADT')
    armio = tree.child('arm-io')
    hardware = serialize(armio)
    require(armio.get('ranges') == struct.pack('<QQQ', 0, 0x1000000, 0xff000000), 'Unexpected houji SoC ranges')
    cpus = tree.child('cpus')
    boot = cpus.child('cpu0')
    require(boot.get('reg') == bytes(4), 'Unexpected boot CPU affinity')
    cpus.children = [boot]
    boot.properties = [item for item in boot.properties if item[0] not in
                       ('cluster-id', 'cluster-type', 'cluster-core-id', 'small-core')]
    boot.set('state', b'running\0')
    chosen = tree.child('chosen')
    chosen.properties = [item for item in chosen.properties
                         if not item[0].startswith(('houji,gpu-', 'mac-address-'))
                         and item[0] not in ('unique-chip-id', 'houji,platform-uuid')]
    chosen.set('dram-base', bytes(8))
    chosen.set('dram-size', bytes(8))
    chosen.set('darwinboot-memory-size', struct.pack('<Q', window))
    chosen.set('hakios,secondary-entry', bytes(8))
    chosen.set('firmware-version', b'houji-ios26-arm64e-probe\0')
    chosen.set('osenvironment', b'darwinos-ramdisk\0')
    chosen.set('boot-epoch', struct.pack('<Q', int(time.time())))
    chosen.set('random-seed', os.urandom(256))
    chosen.set('houji,pac-entropy', os.urandom(80))
    maps = [item for item in chosen.children if item.name == 'memory-map']
    require(len(maps) <= 1, 'Duplicate memory-map node')
    memory = maps[0] if maps else Node([('name', 0, b'memory-map\0')])
    if not maps:
        chosen.children.append(memory)
    # No trust cache is supplied, so the property must not claim one.
    memory.properties = [item for item in memory.properties
                         if item[0] not in ('RAMDisk', 'PackedRAMDisk', 'TrustCache')]
    memory.set('RAMDisk', bytes(16))
    result = serialize(tree)
    require(serialize(parse(result)) == result and serialize(armio) == hardware, 'ADT changed hardware')
    output.write_bytes(result)
    return result


def packed_encode(source, output, tool):
    size = source.stat().st_size
    require(size and size % SECTOR == 0 and size <= 1024**3, 'Invalid logical FAT size')
    count = (size + CHUNK - 1) // CHUNK
    entries = []
    with source.open('rb') as incoming, output.open('xb') as result, \
            tempfile.TemporaryDirectory(prefix='probe-pack-') as temporary:
        work = Path(temporary)
        result.write(HEADER.pack(b'UNXNFAT1', size, CHUNK, count))
        result.write(bytes(ENTRY.size * count))
        for index in range(count):
            data = incoming.read(CHUNK)
            require(data, 'Unexpected FAT EOF')
            (work / 'chunk').write_bytes(data)
            subprocess_run([tool, '-e', '--uefi', '-q', '-o', work / 'compressed', work / 'chunk'])
            compressed = (work / 'compressed').read_bytes()
            require(compressed, 'Empty compressed chunk')
            entries.append((result.tell(), len(compressed)))
            result.write(compressed)
            result.write(bytes(-result.tell() % 8))
        result.seek(HEADER.size)
        for entry in entries:
            result.write(ENTRY.pack(*entry))
        result.seek(0, 2)
        result.write(bytes(-result.tell() % SECTOR))
        for index, (offset, length) in enumerate(entries):
            with output.open('rb') as encoded:
                encoded.seek(offset)
                (work / 'compressed').write_bytes(encoded.read(length))
            subprocess_run([tool, '-d', '--uefi', '-q', '-o', work / 'decoded', work / 'compressed'])
            expected = min(CHUNK, size - index * CHUNK)
            require((work / 'decoded').stat().st_size == expected, 'Decoded chunk length differs')
            incoming.seek(index * CHUNK)
            require((work / 'decoded').read_bytes() == incoming.read(expected), 'Packed round-trip differs')
    return entries


def subprocess_run(arguments):
    import subprocess
    subprocess.run([str(a) for a in arguments], check=True, capture_output=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel', type=Path, required=True)
    parser.add_argument('--prelink-report', type=Path)
    parser.add_argument('--kernel-sha256')
    parser.add_argument('--base-adt', type=Path, required=True)
    parser.add_argument('--darwinboot', type=Path, required=True)
    parser.add_argument('--tiano-compress', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--window-bytes', type=lambda value: int(value, 0), default=0x10000000)
    parser.add_argument('--raw-fat', action='store_true',
                        help='Embed the FAT volume uncompressed, as the proven houji images do')
    args = parser.parse_args()
    require(not args.output.exists(), 'Output directory already exists')
    require(shutil.which('mformat') and shutil.which('mmd') and shutil.which('mcopy'), 'mtools are required')
    kernel = args.kernel.read_bytes()
    kernel_digest = hashlib.sha256(kernel).hexdigest()
    filetype = struct.unpack_from('<I', kernel, 12)[0]
    if args.prelink_report is not None:
        prelink = json.loads(args.prelink_report.read_text())
        require(prelink.get('mapping_complete') is True and prelink.get('candidate_written') is True and
                prelink.get('candidate_sha256') == kernel_digest,
                'Kernel differs from its strict prelink receipt')
        require(filetype == 12, 'Prelinked probe kernel must be an MH_FILESET')
        closure = prelink.get('closure')
    else:
        # A plain MH_EXECUTE kernel: the smallest payload that still proves the
        # RAM block device and the XNU entry path. It carries no APFS kext.
        require(args.kernel_sha256 and args.kernel_sha256 == kernel_digest,
                'Probe kernel differs from the pinned digest')
        require(filetype == 2, 'Pinned probe kernel must be an MH_EXECUTE')
        closure = None
    window = args.window_bytes
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.probe-build-', dir=args.output.parent) as temporary:
        work = Path(temporary)
        adt = prepare_adt(args.base_adt, work / 'probe.adt', window)
        config = f'''version = 1
[boot]
default = "probe"
timeout = 3
fallback_timeout = 5
on_return = "reset"
return_timeout = 10
rotate = 0
[ui]
title = "Xiaomi 14 iOS 26.6.2 fileset probe"
[[driver]]
path = "/Drivers/DarwinBoot.efi"
connect = true
[[entry]]
id = "probe"
title = "23G90 MH_FILESET kernel probe (no APFS)"
type = "xnu"
path = "/Payloads/kernel.macho"
args = {json.dumps(BOOT_ARGS)}
'''
        parsed = tomllib.loads(config)
        entry = parsed['entry'][0]
        require(entry['type'] == 'xnu' and 'initrd' not in entry, 'Probe entry must not claim an initrd')
        (work / 'unixnu.toml').write_text(config)
        inputs = {
            'Payloads/kernel.macho': args.kernel,
            'Payloads/kernel.macho.adt': work / 'probe.adt',
            'Drivers/DarwinBoot.efi': args.darwinboot,
            'EFI/UniXNU/unixnu.toml': work / 'unixnu.toml',
        }
        fat_bytes, geometry = fat_capacity(list(inputs.values()))
        raw = work / 'payload.img'
        with raw.open('xb') as stream:
            stream.truncate(fat_bytes)

        def run(tool, *arguments):
            subprocess_run([tool, '-i', raw, *map(str, arguments)])

        run('mformat', '-F', '-c', str(CLUSTER_SECTORS), '-v', 'HOUJIESP', '-N', '0x484f554a', '::')
        run('mmd', '::/EFI', '::/EFI/UniXNU', '::/Payloads', '::/Drivers')
        hashes = {}
        for name, source in inputs.items():
            run('mcopy', '-o', source, '::/' + name)
            destination = work / ('roundtrip-' + Path(name).name)
            run('mcopy', '-o', '::/' + name, destination)
            require(source.read_bytes() == destination.read_bytes(), 'FAT round-trip failed: ' + name)
            hashes[name] = hashlib.sha256(destination.read_bytes()).hexdigest()
        raw_data = raw.read_bytes()
        require(raw_data[71:90] == b'HOUJIESP   FAT32   ', 'Unexpected FAT identity')
        if args.raw_fat:
            # The proven houji images carry a plain FAT volume; the driver then
            # needs no decompressor at all.
            args.output.mkdir()
            raw.replace(args.output / 'payload.img')
            (args.output / 'payload.img.json').write_text(json.dumps({
                'bytes': len(raw_data), 'sha256': hashlib.sha256(raw_data).hexdigest(),
                'crc32': f'{zlib.crc32(raw_data):08x}', 'transport': 'raw FAT',
                'hardware_tested': False}, indent=2) + '\n')
            report = {
                'profile': 'houji-ios26-23G90-fileset-probe', 'format': 'raw FAT',
                'bytes': len(raw_data), 'sha256': hashlib.sha256(raw_data).hexdigest(),
                'crc32': f'{zlib.crc32(raw_data):08x}', 'logical_bytes': len(raw_data),
                'chunk_bytes': CHUNK, 'chunk_count': 0, 'fat_geometry': geometry,
                'files': hashes, 'boot_args': BOOT_ARGS, 'contains_apfs': False,
                'contains_trustcache': False, 'contains_hello_macho': False,
                'kernel': {'bytes': len(kernel), 'sha256': hashlib.sha256(kernel).hexdigest()},
                'owned_window_bytes': window, 'hardware_tested': False,
                'apfs_mount_verified': False, 'launchd_runtime_verified': False,
                'scope': 'Proves houji RAM payload discovery and XNU entry only',
            }
            (args.output / 'payload.json').write_text(json.dumps(report, indent=2) + '\n')
            print(json.dumps(report, indent=2))
            return
        packed = work / 'payload.packed'
        chunks = packed_encode(raw, packed, str(args.tiano_compress))
        packed_data = packed.read_bytes()
        require(len(packed_data) <= 256 * 1024 * 1024, 'Packed source exceeds the reserved Kernel window')
        args.output.mkdir()
        raw.replace(args.output / 'payload.img')
        packed.replace(args.output / 'payload.packed')
        (args.output / 'probe.adt').write_bytes(adt)
        (args.output / 'unixnu.toml').write_text(config)
        report = {
            'profile': 'houji-ios26-23G90-fileset-probe', 'format': 'UNXNFAT1',
            'bytes': len(packed_data), 'sha256': hashlib.sha256(packed_data).hexdigest(),
            'crc32': f'{zlib.crc32(packed_data):08x}', 'logical_bytes': fat_bytes,
            'logical_sha256': hashlib.sha256(raw_data).hexdigest(),
            'chunk_bytes': CHUNK, 'chunk_count': len(chunks), 'fat_geometry': geometry,
            'files': hashes, 'boot_args': BOOT_ARGS, 'contains_apfs': False,
            'contains_trustcache': False, 'contains_hello_macho': False,
            'kernel': {'bytes': len(kernel), 'sha256': hashlib.sha256(kernel).hexdigest(),
                       'closure': closure},
            'owned_window_bytes': window, 'hardware_tested': False,
            'apfs_mount_verified': False, 'launchd_runtime_verified': False,
            'scope': 'Proves DarwinBoot MH_FILESET loading and XNU BSD initialisation only',
        }
        (args.output / 'payload.packed').with_suffix('.json').write_text(json.dumps(report, indent=2) + '\n')
        print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
