#!/usr/bin/env python3
"""Build an independent, packed FAT transport for the real 23G90 APFS restore root."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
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


def digest(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def der(data, at):
    require(at + 2 <= len(data), 'Truncated DER tag')
    tag, length = data[at], data[at + 1]
    at += 2
    if length & 0x80:
        count = length & 0x7f
        require(0 < count <= 8 and at + count <= len(data), 'Invalid DER length')
        length = int.from_bytes(data[at:at + count], 'big')
        at += count
    require(length <= len(data) - at, 'DER value exceeds input')
    return tag, at, length


def im4p_payload(data):
    tag, start, length = der(data, 0)
    require(tag == 0x30 and start + length == len(data), 'Expected one complete IM4P sequence')
    at, items = start, []
    while at < start + length:
        _, body, size = der(data, at)
        items.append(data[body:body + size])
        at = body + size
    require(len(items) >= 4 and items[0] == b'IM4P', 'Not an IM4P')
    return items[1], items[3]


def validate_apfs(path):
    size = path.stat().st_size
    require(size >= 4096 and size % 4096 == 0, 'APFS input is not 4 KiB aligned')
    with path.open('rb') as stream:
        block = stream.read(4096)
    require(block[32:36] == b'NXSB', 'Restore payload does not start with an APFS container superblock')
    block_size, block_count = struct.unpack_from('<II', block, 36)
    require(block_size == 4096 and block_count * block_size == size,
            'APFS block geometry differs from the actual payload length')
    return {'bytes': size, 'sha256': digest(path), 'crc32': f'{zlib.crc32(path.read_bytes()):08x}',
            'format': 'raw APFS container (IM4P removed)', 'container_offset': 0,
            'block_size': block_size, 'block_count': block_count,
            'nxsb_oid': struct.unpack_from('<Q', block, 8)[0],
            'nxsb_xid': struct.unpack_from('<Q', block, 16)[0]}


def validate_trustcache(data):
    # Restore trust caches are a single IMG4 module: version, UUID, count, then
    # 22-byte entries (20-byte cdhash, hash type, flags). macOS module lists use
    # a different layout, so both are recognised explicitly.
    if len(data) >= 24 and struct.unpack_from('<I', data)[0] == 1:
        count = struct.unpack_from('<I', data, 20)[0]
        require(count > 0 and len(data) == 24 + count * 22, 'Invalid version 1 trustcache length')
        previous = None
        for index in range(count):
            item = data[24 + index * 22:24 + (index + 1) * 22]
            require(1 <= item[20] <= 4 and (previous is None or previous < item[:20]),
                    'Unsorted or invalid version 1 trustcache entry')
            previous = item[:20]
        return [{'offset': 0, 'bytes': len(data), 'entries': count, 'format': 'trust_cache_module1'}]
    count, = struct.unpack_from('<I', data)
    require(0 < count <= 128 and count <= (len(data) - 4) // 4, 'Invalid trustcache count')
    modules = []
    for index in range(count):
        start, = struct.unpack_from('<I', data, 4 + index * 4)
        end = struct.unpack_from('<I', data, 8 + index * 4)[0] if index + 1 < count else len(data)
        require(start >= 4 + count * 4 and start % 4 == 0 and end >= start + 24 and end <= len(data),
                'Invalid trustcache module range')
        require(struct.unpack_from('<I', data, start)[0] == 2, 'Unsupported trustcache version')
        entries = struct.unpack_from('<I', data, start + 20)[0]
        require(end - start == 24 + entries * 24, 'Invalid trustcache entry table')
        previous = None
        for entry in range(entries):
            item = data[start + 24 + entry * 24:start + 24 + (entry + 1) * 24]
            require(1 <= item[20] <= 4 and (previous is None or previous < item[:20]),
                    'Unsorted or invalid trustcache hashes')
            previous = item[:20]
        modules.append({'offset': start, 'bytes': end - start, 'entries': entries,
                        'format': 'trust_cache_module2'})
    return modules


def macho_layout(data):
    require(len(data) >= 32, 'Truncated Mach-O')
    magic, cpu, subtype, kind, commands, command_bytes = struct.unpack_from('<6I', data)
    require((magic, cpu, subtype & 0xffffff, kind) == (0xfeedfacf, 0x100000c, 2, 12),
            'Recovery requires the strict arm64e MH_FILESET output')
    require(command_bytes <= len(data) - 32, 'Mach-O commands exceed input')
    segments = []
    names = []
    end = 32 + command_bytes
    offset = 32
    for _ in range(commands):
        require(offset + 8 <= end, 'Truncated Mach-O command')
        command, length = struct.unpack_from('<II', data, offset)
        require(length >= 8 and length % 8 == 0 and length <= end - offset, 'Invalid Mach-O command length')
        if command == 0x19:
            require(length >= 72, 'Truncated segment command')
            address, size, file_offset, file_size = struct.unpack_from('<QQQQ', data, offset + 24)
            require(file_size <= size and file_offset <= len(data) and file_size <= len(data) - file_offset,
                    'Invalid Mach-O segment file range')
            if size:
                require(address <= 0xffffffffffffffff - size, 'Mach-O segment address overflow')
                segments.append((address, size))
                names.append(data[offset + 8:offset + 24].split(b'\0')[0].decode('ascii'))
        elif command == 0x80000035:
            require(length >= 40, 'Truncated fileset entry')
        offset += length
    require(offset == end and segments, 'Mach-O has no loadable segments')
    low = min(address for address, _ in segments) & ~((32 * 1024 * 1024) - 1)
    high = max(address + size for address, size in segments)
    require(high - low <= 256 * 1024 * 1024 - 2 * 1024 * 1024, 'Kernel exceeds the DarwinBoot parser bound')
    return low, high, names


def fat_capacity(files):
    # One cluster for the FAT32 root and each of EFI, EFI/UniXNU, Payloads, Drivers.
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
    require(data_clusters >= required and fat_sectors * SECTOR >= (data_clusters + 2) * 4,
            'Computed FAT cannot hold its files')
    return total * SECTOR, {'required_clusters': required, 'total_sectors': total,
                            'fat_sectors_each': fat_sectors, 'usable_data_clusters': data_clusters,
                            'alignment_bytes': 1024 * 1024, 'sector_bytes': SECTOR,
                            'sectors_per_cluster': CLUSTER_SECTORS, 'reserved_sectors': RESERVED_SECTORS,
                            'fat_count': FAT_COUNT}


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
    chosen.properties = [item for item in chosen.properties if not item[0].startswith(('houji,gpu-', 'mac-address-'))
                         and item[0] not in ('unique-chip-id', 'houji,platform-uuid')]
    chosen.set('dram-base', bytes(8))
    chosen.set('dram-size', bytes(8))
    chosen.set('darwinboot-memory-size', struct.pack('<Q', window))
    chosen.set('hakios,secondary-entry', bytes(8))
    chosen.set('firmware-version', b'houji-ios26-arm64e-recovery\0')
    chosen.set('osenvironment', b'darwinos-ramdisk\0')
    chosen.set('boot-epoch', struct.pack('<Q', int(time.time())))
    chosen.set('random-seed', os.urandom(256))
    chosen.set('houji,pac-entropy', os.urandom(80))
    maps = [item for item in chosen.children if item.name == 'memory-map']
    require(len(maps) <= 1, 'Duplicate memory-map node')
    if maps:
        memory = maps[0]
    else:
        memory = Node([('name', 0, b'memory-map\0')])
        chosen.children.append(memory)
    memory.properties = [item for item in memory.properties if item[0] not in
                         ('RAMDisk', 'PackedRAMDisk', 'TrustCache')]
    memory.set('RAMDisk', bytes(16))
    memory.set('TrustCache', bytes(16))
    result = serialize(tree)
    require(serialize(parse(result)) == result and serialize(armio) == hardware, 'ADT round-trip changed hardware')
    output.write_bytes(result)
    return result


def packed_encode(source, output, tool):
    size = source.stat().st_size
    require(size and size % SECTOR == 0 and size <= 1024**3, 'Invalid logical FAT size')
    count = (size + CHUNK - 1) // CHUNK
    entries = []
    with source.open('rb') as incoming, output.open('xb') as result, tempfile.TemporaryDirectory(prefix='recovery-pack-') as temporary:
        work = Path(temporary)
        result.write(HEADER.pack(b'UNXNFAT1', size, CHUNK, count))
        result.write(bytes(ENTRY.size * count))
        for index in range(count):
            data = incoming.read(CHUNK)
            require(data, 'Unexpected FAT EOF')
            (work / 'chunk').write_bytes(data)
            subprocess.run([tool, '-e', '--uefi', '-q', '-o', work / 'compressed', work / 'chunk'],
                           check=True, capture_output=True)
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
        # Decode every real chunk and compare it to the FAT before publishing.
        for index, (offset, length) in enumerate(entries):
            require(offset >= HEADER.size + count * ENTRY.size and offset + length <= result.tell(),
                    'Packed chunk exceeds its source')
            with output.open('rb') as encoded:
                encoded.seek(offset)
                (work / 'compressed').write_bytes(encoded.read(length))
            subprocess.run([tool, '-d', '--uefi', '-q', '-o', work / 'decoded', work / 'compressed'],
                           check=True, capture_output=True)
            expected = min(CHUNK, size - index * CHUNK)
            require((work / 'decoded').stat().st_size == expected, 'Decoded chunk has wrong length')
            incoming.seek(index * CHUNK)
            require((work / 'decoded').read_bytes() == incoming.read(expected), 'Packed FAT round-trip differs')
    return entries


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel', type=Path, required=True)
    parser.add_argument('--prelink-report', type=Path, required=True)
    parser.add_argument('--restore-apfs', type=Path, required=True)
    parser.add_argument('--restore-trustcache', type=Path, required=True)
    parser.add_argument('--base-adt', type=Path, required=True)
    parser.add_argument('--darwinboot', type=Path, required=True)
    parser.add_argument('--tiano-compress', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True, help='NEW output directory')
    parser.add_argument('--window-bytes', type=lambda value: int(value, 0), default=0x18000000)
    args = parser.parse_args()
    require(not args.output.exists(), 'Output directory already exists')
    require(shutil.which('mformat') and shutil.which('mmd') and shutil.which('mcopy'), 'mtools are required')
    require(args.tiano_compress.is_file(), 'TianoCompress is missing')
    kernel = args.kernel.read_bytes()
    low, high, segment_names = macho_layout(kernel)
    prelink = json.loads(args.prelink_report.read_text())
    require(prelink.get('mapping_complete') is True and prelink.get('candidate_written') is True and
            prelink.get('allow_missing') is False and not prelink.get('missing') and not prelink.get('stubbed') and
            prelink.get('candidate_sha256') == hashlib.sha256(kernel).hexdigest() and
            prelink.get('candidate_bytes') == len(kernel), 'Kernel differs from its strict prelink receipt')
    required_closure = {'com.apple.filesystems.apfs', 'com.apple.iokit.IOStorageFamily', 'com.apple.security.AppleImage4'}
    require(required_closure <= set(prelink.get('closure', [])), 'Prelink closure lacks APFS/storage/Image4')
    apfs = validate_apfs(args.restore_apfs)
    require(apfs['bytes'] == 232783872 and
            apfs['sha256'] == '70913e4ef10239c2dda67432f08665d27aadebe95d7898698b314edc7d849baf',
            'Restore payload differs from the audited 23G90 APFS image')
    trust_container = args.restore_trustcache.read_bytes()
    require(hashlib.sha256(trust_container).hexdigest() ==
            '3a0638918f7863c236f909f099b75cf6771506f86859babf76e18c0fe03fde67',
            'Restore trustcache differs from the audited 23G90 member')
    trust_kind, trust = im4p_payload(trust_container)
    require(trust_kind == b'rtsc', 'Unexpected restore trustcache IM4P type')
    trust_modules = validate_trustcache(trust)
    window = args.window_bytes
    require(window > 0 and window % 16384 == 0, 'Owned window must be 16 KiB aligned')

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.recovery-build-', dir=args.output.parent) as temporary:
        work = Path(temporary)
        adt = prepare_adt(args.base_adt, work / 'recovery.adt', window)
        args_address = (high - low + 16383) & ~16383
        tree_address = args_address + 16384
        ramdisk_address = (tree_address + len(adt) + 16383) & ~16383
        ramdisk_bytes = (apfs['bytes'] + 16383) & ~16383
        trust_address = ramdisk_address + ramdisk_bytes
        used = (trust_address + len(trust) + 16383) & ~16383
        require(used <= window - 2 * 1024 * 1024, 'Owned XNU window is too small for kernel/ADT/APFS/trustcache')
        config = f'''version = 1
[boot]
default = "recovery"
timeout = 3
fallback_timeout = 5
on_return = "reset"
return_timeout = 10
rotate = 0
[ui]
title = "Xiaomi 14 iOS 26.6.2 APFS recovery"
[[driver]]
path = "/Drivers/DarwinBoot.efi"
connect = true
[[entry]]
id = "recovery"
title = "23G90 real APFS restore root / launchd"
type = "xnu"
path = "/Payloads/kernel.macho"
args = {json.dumps(BOOT_ARGS)}
initrd = "/Payloads/recovery.apfs"
'''
        parsed = tomllib.loads(config)
        entry = parsed['entry'][0]
        require(entry['initrd'] == '/Payloads/recovery.apfs' and 'hello.macho' not in config and
                {'cpus=1', 'rd=md0', 'houji_native_root=0'} <= set(entry['args'].split()), 'Unsafe recovery config')
        (work / 'unixnu.toml').write_text(config)
        (work / 'kernel.macho.trustcache').write_bytes(trust)
        inputs = {
            'Payloads/kernel.macho': args.kernel,
            'Payloads/kernel.macho.adt': work / 'recovery.adt',
            'Payloads/kernel.macho.trustcache': work / 'kernel.macho.trustcache',
            'Payloads/recovery.apfs': args.restore_apfs,
            'Drivers/DarwinBoot.efi': args.darwinboot,
            'EFI/UniXNU/unixnu.toml': work / 'unixnu.toml',
        }
        fat_bytes, geometry = fat_capacity(list(inputs.values()))
        raw = work / 'payload.img'
        with raw.open('xb') as stream:
            stream.truncate(fat_bytes)
        def run(tool, *arguments):
            subprocess.run([tool, '-i', raw, *map(str, arguments)], check=True)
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
        require(struct.unpack_from('<H', raw_data, 11)[0] == SECTOR and raw_data[13] == CLUSTER_SECTORS and
                struct.unpack_from('<H', raw_data, 14)[0] == RESERVED_SECTORS and raw_data[16] == FAT_COUNT and
                struct.unpack_from('<I', raw_data, 32)[0] * SECTOR == fat_bytes,
                'mtools changed the computed FAT geometry')
        geometry['actual_fat_sectors_each'] = struct.unpack_from('<I', raw_data, 36)[0]
        require(geometry['actual_fat_sectors_each'] > 0, 'mtools wrote no FAT')
        geometry['actual_data_clusters'] = (
            fat_bytes // SECTOR - RESERVED_SECTORS
            - FAT_COUNT * geometry['actual_fat_sectors_each']) // CLUSTER_SECTORS
        require(geometry['actual_data_clusters'] >= geometry['required_clusters'],
                'mtools wrote fewer usable clusters than the files need')
        packed = work / 'payload.packed'
        chunks = packed_encode(raw, packed, str(args.tiano_compress))
        packed_data = packed.read_bytes()
        require(len(packed_data) <= 256 * 1024 * 1024, 'Packed source exceeds the reserved Kernel window')
        raw_fat = args.output / 'payload.img'
        transport = args.output / 'payload.packed'
        args.output.mkdir()
        raw.replace(raw_fat)
        packed.replace(transport)
        # Re-read the published file so the receipt describes exactly what a
        # downstream consumer opens, not an in-memory copy of it.
        published = transport.read_bytes()
        require(published == packed_data, 'Published payload differs from the encoded bytes')
        (args.output / 'kernel.macho.adt').write_bytes(adt)
        (args.output / 'unixnu.toml').write_text(config)
        report = {
            'profile': 'houji-ios26-23G90-apfs-recovery', 'format': 'UNXNFAT1',
            'bytes': len(packed_data), 'sha256': hashlib.sha256(packed_data).hexdigest(),
            'crc32': f'{zlib.crc32(packed_data):08x}', 'logical_bytes': fat_bytes,
            'logical_sha256': hashlib.sha256(raw_data).hexdigest(), 'logical_crc32': f'{zlib.crc32(raw_data):08x}',
            'chunk_bytes': CHUNK, 'chunk_count': len(chunks), 'fat_geometry': geometry,
            'files': hashes, 'boot_args': BOOT_ARGS, 'initrd': entry['initrd'], 'contains_hello_macho': False,
            'apfs': apfs, 'restore_trustcache': {
                'container_bytes': len(trust_container), 'container_sha256': hashlib.sha256(trust_container).hexdigest(),
                'kind': trust_kind.decode(), 'payload_bytes': len(trust),
                'payload_sha256': hashlib.sha256(trust).hexdigest(), 'modules': trust_modules},
            'kernel': {'bytes': len(kernel), 'sha256': hashlib.sha256(kernel).hexdigest(),
                       'prelink_report_sha256': digest(args.prelink_report), 'closure': prelink['closure'],
                       'segments': segment_names, 'load_base': hex(low), 'load_end': hex(high)},
            'memory_layout': {'owned_window_bytes': window, 'args_offset': args_address,
                              'tree_offset': tree_address, 'ramdisk_offset': ramdisk_address,
                              'ramdisk_bytes': ramdisk_bytes, 'trustcache_offset': trust_address,
                              'trustcache_bytes': len(trust), 'used_bytes': used,
                              'loader_reserved_bytes': 2 * 1024 * 1024,
                              'remaining_after_loader_reserve': window - used - 2 * 1024 * 1024},
            'source_memory_limit_bytes': 256 * 1024 * 1024,
            'strict_prelink_unresolved': 0, 'strict_prelink_stubbed': 0,
            'hardware_tested': False, 'apfs_runtime_mount_verified': False, 'stock_launchd_runtime_verified': False,
            'physical_storage': False, 'single_boot_only': True,
            'storage_write_policy': 'No UFS access; APFS root is read-only; no partition or userdata writes',
        }
        (transport.with_suffix('.json')).write_text(json.dumps(report, indent=2) + '\n')
        # payload.img and payload.packed share the '.json' suffix, so the FAT
        # receipt must not reuse 'payload.json' and overwrite the transport one.
        (args.output / 'payload.img.json').write_text(json.dumps({'bytes': fat_bytes,
            'sha256': report['logical_sha256'], 'crc32': report['logical_crc32'],
            'transport': transport.name, 'hardware_tested': False}, indent=2) + '\n')
        print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
