#!/usr/bin/env bash
# Build the houji UEFI firmware (with the packed-FAT recovery driver), the real
# 23G90 APFS recovery payload, and the final firmware volume. Ubuntu runner only.
set -euo pipefail

ws="$GITHUB_WORKSPACE"
root="$RUNNER_TEMP"
out="$ws/out/recovery-build"
mkdir -p "$out"

fetch_pin() {
    git init -q "$1"
    git -C "$1" fetch --depth 1 "$2" "$3"
    git -C "$1" checkout -q --detach FETCH_HEAD
    test "$(git -C "$1" rev-parse HEAD)" = "$3"
}

uefi_revision=$(python3 -c 'import json; print(json.load(open("sources.lock.json"))["components"]["uefi"]["revision"])')
core_revision=$(python3 -c 'import json; print(json.load(open("sources.lock.json"))["iphone_ios26"]["unixnu_revision"])')

fetch_pin "$root/mu" https://github.com/Project-Silicium/Mu-Silicium.git "$uefi_revision"
git -C "$root/mu" submodule update --init --depth 1 --jobs 4 -- \
    Common/Mu Common/Mu_OEM_Sample Mu_Basecore Silicium-ACPI \
    Silicon/Silicium/OpensslPkg/Library/OpensslLib/openssl
git -C "$root/mu/Mu_Basecore" submodule update --init --depth 1 --jobs 4 -- \
    MdePkg/Library/BaseFdtLib/libfdt MdePkg/Library/MipiSysTLib/mipisyst \
    MdeModulePkg/Library/BrotliCustomDecompressLib/brotli \
    SecurityPkg/DeviceSecurity/SpdmLib/libspdm
python3 tools/prepare-sources.py uefi --upstream "$root/mu" --output "$root/uefi"
python3 - "$root" <<'PY'
import json, os, shutil, subprocess, sys
from pathlib import Path
root = Path(sys.argv[1])
pins = json.loads(Path("sources.lock.json").read_text())["uefi_submodules"]
for name, pin in pins.items():
    if name == "Binaries":
        continue
    source = root / "mu" / name
    revision = subprocess.check_output(["git", "-C", source, "rev-parse", "HEAD"], text=True).strip()
    if revision != pin:
        raise SystemExit(f"{name}: expected {pin}, got {revision}")
    shutil.copytree(source, root / "uefi" / name, dirs_exist_ok=True, ignore=shutil.ignore_patterns(".git"))
PY

# DarwinBoot comes from its own pin: the patch stack is written against this
# revision, not against the submodule pointer of the UniXNU checkout.
fetch_pin "$root/unixnu" https://github.com/UniXNU/UniXNU.git "$core_revision"
darwinboot_revision=$(python3 -c 'import json; print(json.load(open("sources.lock.json"))["components"]["bootloader"]["revision"])')
fetch_pin "$root/darwinboot-src" https://github.com/UniXNU/DarwinBoot.git "$darwinboot_revision"
python3 tools/prepare-sources.py bootloader --upstream "$root/darwinboot-src" --output "$root/darwinboot"
grep -q 'ParseKernelHeader' "$root/darwinboot/DarwinBootPkg/Driver/DarwinBoot.c"
grep -q '0x80000035' "$root/darwinboot/DarwinBootPkg/Driver/DarwinBoot.c"

curl -fsSL --retry 3 \
    https://github.com/microsoft/mu_basecore/releases/download/v2026080000.0.1/basetools-v2026080000.0.1.tar.gz \
    -o "$root/basetools.tgz"
echo "a866e053855511985d1d73987024948c04add218530015b8e3c7af5b0996f6f4  $root/basetools.tgz" | sha256sum -c
tar -xf "$root/basetools.tgz" -C "$root" basetools/Linux-x86
test -x "$root/basetools/Linux-x86/GenSec"
test -x "$root/basetools/Linux-x86/TianoCompress"

# OEM module bundle: the exact bytes of the local houji 305 firmware. It is
# either supplied as a base64 secret or downloaded from the build-input release.
vendor_zip="$root/vendor-bundle.zip"
if [[ -n "${HOUJI_VENDOR_BUNDLE:-}" ]]; then
    python3 - "$vendor_zip" <<'PY'
import base64, os, sys
from pathlib import Path
Path(sys.argv[1]).write_bytes(base64.b64decode(os.environ["HOUJI_VENDOR_BUNDLE"], validate=True))
PY
else
    : "${HOUJI_VENDOR_RELEASE:?a vendor release tag or the base64 secret is required}"
    gh release download "$HOUJI_VENDOR_RELEASE" --repo "$GITHUB_REPOSITORY" \
        --pattern 'vendor-bundle.zip' --dir "$root"
    test -s "$vendor_zip"
fi
python3 - "$root" "$vendor_zip" <<'PY'
import hashlib, zipfile
from pathlib import Path
import sys
root, archive = Path(sys.argv[1]), Path(sys.argv[2])
data = archive.read_bytes()
if hashlib.sha256(data).hexdigest() != '38d6c2f44f4876cc58272a4fcfbcc116bb8d644eab7a03abed83434732280787':
    raise SystemExit('vendor bundle differs from the verified houji 305 package')
module = 'HoujiVendorPkg/EnvDxeEnhanced/EnvDxeEnhanced.efi'
with zipfile.ZipFile(archive) as bundle:
    for name in bundle.namelist():
        target = root / 'vendor' / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(bundle.read(name))
    if hashlib.sha256(bundle.read(module)).hexdigest() != \
            'deda772aa76039d625f81d5e989652cd18a6e31187f0925acd82959f70fcace4':
        raise SystemExit('OEM EnvDxeEnhanced differs from the local houji 305 firmware')
(root / 'vendor/HoujiVendorPkg/HoujiVendorPkg.dec').write_text(
    "[Defines]\n"
    "  DEC_SPECIFICATION = 0x00010005\n"
    "  PACKAGE_NAME      = HoujiVendorPkg\n"
    "  PACKAGE_GUID      = 5B0F3D2A-6C1E-4A7B-9D8C-2F4E6A1B7C30\n"
    "  PACKAGE_VERSION   = 1.0\n")
PY

export WORKSPACE="$root/uefi"
export EDK_TOOLS_PATH="$WORKSPACE/Mu_Basecore/BaseTools"
export CLANG_BIN=/usr/bin/
export PYTHON_COMMAND=python3
export PACKAGES_PATH="$WORKSPACE/Platforms/Xiaomi:$WORKSPACE/Common/Mu:$WORKSPACE/Common/Mu_OEM_Sample:$WORKSPACE/Mu_Basecore:$WORKSPACE/Silicon/Qualcomm:$WORKSPACE/Silicon/Silicium:$root/unixnu/package:$root/vendor:$root/darwinboot"
export CONF_PATH="$WORKSPACE/Conf"
mkdir -p "$CONF_PATH"
for template in build_rule tools_def target; do
    cp "$EDK_TOOLS_PATH/Conf/$template.template" "$CONF_PATH/$template.txt"
done
tools_link="$EDK_TOOLS_PATH/Source/C/bin"
if [[ -L "$tools_link" ]]; then
    ln -sfn "$root/basetools/Linux-x86" "$tools_link"
elif [[ ! -e "$tools_link" ]]; then
    ln -s "$root/basetools/Linux-x86" "$tools_link"
fi
export PATH="$EDK_TOOLS_PATH/BinWrappers/PosixLike:$root/basetools/Linux-x86:$PATH"

edk2_build() {
    build -p Platforms/Xiaomi/houjiPkg/houji.dsc -a AARCH64 -b DEBUG -t CLANGPDB -n 4 \
        -D DEVICE_MODEL=0 -D ENABLE_SECUREBOOT=0 -D FD_BASE=0xA7100000 \
        -D FD_SIZE=0x300000 -D FD_BLOCKS=0x300 "$@"
}

cd "$WORKSPACE"

# The board MMU policy header is included by the pinned Mu_Basecore patch and is
# not part of the upstream tree.
cp "$ws/archive/native/gpu/uefi/HoujiCpDeviceNgNrePolicy.h" \
   "$WORKSPACE/Mu_Basecore/UefiCpuPkg/Library/ArmMmuLib/HoujiCpDeviceNgNrePolicy.h"
test -f "$WORKSPACE/Mu_Basecore/UefiCpuPkg/Library/ArmMmuLib/HoujiCpDeviceNgNrePolicy.h"
(cd "$WORKSPACE/Mu_Basecore" && patch -p1 --forward --batch -i "$ws/uefi/patches/Mu_Basecore.patch" > "$out/mu-basecore-patch.log" 2>&1)
grep -q 'HoujiCpDeviceNgNrePolicy' "$WORKSPACE/Mu_Basecore/UefiCpuPkg/Library/ArmMmuLib/AArch64/ArmMmuLibCore.c"

edk2_build -D WITH_DARWINBOOT=1 2>&1 | tee "$out/pass1.log"
darwinboot="$WORKSPACE/Build/houjiPkg/DEBUG_CLANGPDB/AARCH64/DarwinBoot.efi"
test -s "$darwinboot"
sha256sum "$darwinboot"
cp "$darwinboot" "$out/DarwinBoot.efi"

# Real 23G90 restore volume and its trust cache, fetched by range only.
mkdir -p "$out/restore"
ipsw='https://updates.cdn-apple.com/2026SummerFCS/f768ecdf-e037-44e6-bfa6-949b6d127c4f/iPhone18,1_26.6.2_23G90_Restore.ipsw'
python3 "$ws/ci/houji-recovery/fetch-ipsw-member.py" "$ipsw" 094-95379-094.dmg \
    "$out/restore/094-95379-094.dmg" \
    --sha256 6a5901b489b3d95ba73cf6408c0999089a4a6029fe8d5ea27d360c976f0b4e0f \
    --crc32 c58b2bc3
python3 "$ws/ci/houji-recovery/fetch-ipsw-member.py" "$ipsw" Firmware/094-95379-094.dmg.trustcache \
    "$out/restore/094-95379-094.dmg.trustcache" \
    --sha256 3a0638918f7863c236f909f099b75cf6771506f86859babf76e18c0fe03fde67 \
    --crc32 65e7a7bf
python3 "$ws/ci/houji-recovery/im4p.py" "$out/restore/094-95379-094.dmg" \
    "$out/restore/094-95379-094.payload.apfs" --type rdsk
python3 - "$out/restore/094-95379-094.payload.apfs" <<'PY'
import hashlib, struct, sys
from pathlib import Path
path = Path(sys.argv[1])
data = path.read_bytes()
digest = hashlib.sha256(data).hexdigest()
if digest != '70913e4ef10239c2dda67432f08665d27aadebe95d7898698b314edc7d849baf':
    raise SystemExit(f'APFS payload {digest} differs from the audited 23G90 container')
if data[32:36] != b'NXSB':
    raise SystemExit('APFS payload has no NXSB container superblock')
block_size, block_count = struct.unpack_from('<II', data, 36)
if block_size != 4096 or block_count * block_size != len(data):
    raise SystemExit('APFS block geometry mismatch')
print(f'APFS payload: {len(data)} bytes, {block_count} x {block_size}, NXSB OK')
PY

# The houji hardware tree stays outside the repository as base64 text.
mkdir -p "$out/adt"
python3 - "$ws/ci/houji-recovery/houji-base.adt.b64" "$out/adt/houji-base.adt" <<'PY'
import base64, hashlib, sys
from pathlib import Path
source, target = Path(sys.argv[1]), Path(sys.argv[2])
data = base64.b64decode(source.read_text(), validate=False)
if hashlib.sha256(data).hexdigest() != '9dbc4786354797a7a8819027a10301b59f9aba14c023ddbb11314868527a5e35':
    raise SystemExit('houji base ADT differs from the verified local handoff')
Path(target).write_bytes(data)
print(f'base ADT: {len(data)} bytes')
PY

kernel="$ws/out/kernel-dependency/recovery/kernel.macho"
prelink_report="$ws/out/kernel-dependency/recovery/kernel.json"
test -s "$kernel"
test -s "$prelink_report"
python3 "$ws/tools/make-ios26-recovery.py" \
    --kernel "$kernel" \
    --prelink-report "$prelink_report" \
    --restore-apfs "$out/restore/094-95379-094.payload.apfs" \
    --restore-trustcache "$out/restore/094-95379-094.dmg.trustcache" \
    --base-adt "$out/adt/houji-base.adt" \
    --darwinboot "$darwinboot" \
    --tiano-compress "$root/basetools/Linux-x86/TianoCompress" \
    --output "$out/payload" \
    --window-bytes 0x18000000 2>&1 | tee "$out/payload.log"

python3 "$ws/tools/stage-ios26-recovery.py" \
    --payload "$out/payload/payload.packed" --uefi "$WORKSPACE"

cd "$WORKSPACE"
edk2_build -D WITH_DARWINBOOT=1 -D WITH_PAYLOAD=1 2>&1 | tee "$out/pass2.log"

fd="$WORKSPACE/Build/houjiPkg/DEBUG_CLANGPDB/FV/SILICIUM_UEFI.fd"
driver="$WORKSPACE/Build/houjiPkg/DEBUG_CLANGPDB/AARCH64/HoujiRamDiskDxe.efi"
test -s "$fd"
test -s "$driver"
cp "$fd" "$out/SILICIUM_UEFI.fd"
cp "$driver" "$out/HoujiRamDiskDxe.efi"

python3 - "$fd" "$driver" "$out/payload/payload.packed" "$out" <<'PY'
import hashlib, json, lzma, struct, sys, uuid, zlib
from pathlib import Path
fd, driver, payload, out = map(Path, sys.argv[1:])
data = fd.read_bytes()
if len(data) != 0x300000 or b"_FVH" not in data:
    raise SystemExit('unexpected houji firmware volume geometry')
payload_bytes = payload.read_bytes()
guided = uuid.UUID('ee4e5898-3914-4259-9d6e-dc7bd79403cf').bytes_le
found = []
position = 0
while (position := data.find(guided, position)) >= 0:
    start = position - 4
    if start >= 0 and data[start + 3] == 2 and start + 24 <= len(data):
        size = int.from_bytes(data[start:start + 3], 'little')
        offset, attributes = struct.unpack_from('<HH', data, start + 20)
        if 24 <= offset < size and start + size <= len(data) and attributes & 1:
            found.append((start, size, offset))
    position += len(guided)
if len(found) != 1:
    raise SystemExit('expected one bounded LZMA-guided firmware section')
start, size, offset = found[0]
decoder = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
expanded = decoder.decompress(data[start + offset:start + size], max_length=16 * 1024**2)
if not decoder.eof or decoder.unused_data:
    raise SystemExit('incomplete firmware LZMA section')
expected = struct.pack('<8sII', b'HJRAMID1', len(payload_bytes), zlib.crc32(payload_bytes))
for name, blob in (('driver', driver.read_bytes()), ('expanded firmware', expanded)):
    if blob.count(b'HJRAMID1') != 1 or expected not in blob:
        raise SystemExit(f'{name} does not carry the staged payload size/CRC')
receipt = {'fd': {'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()},
           'driver': {'bytes': len(driver.read_bytes()), 'sha256': hashlib.sha256(driver.read_bytes()).hexdigest()},
           'payload': {'bytes': len(payload_bytes), 'sha256': hashlib.sha256(payload_bytes).hexdigest(),
                       'crc32': f'{zlib.crc32(payload_bytes):08x}'},
           'expanded_firmware_sha256': hashlib.sha256(expanded).hexdigest(),
           'payload_identity_bound': True, 'device_tested': False}
(out / 'firmware.json').write_text(json.dumps(receipt, indent=2) + '\n')
print(json.dumps(receipt, indent=2))
PY

# A second, independent image: the MH_FILESET kernel probe. It carries no APFS
# and no trust cache, and is small enough for one fastboot boot.
python3 "$ws/tools/make-ios26-probe.py" \
    --kernel "$kernel" \
    --prelink-report "$prelink_report" \
    --base-adt "$out/adt/houji-base.adt" \
    --darwinboot "$darwinboot" \
    --tiano-compress "$root/basetools/Linux-x86/TianoCompress" \
    --raw-fat \
    --output "$out/probe-payload" \
    --window-bytes 0x10000000 2>&1 | tee "$out/probe-payload.log"
python3 "$ws/tools/stage-ios26-recovery.py" \
    --payload "$out/probe-payload/payload.img" --uefi "$WORKSPACE"
cd "$WORKSPACE"
edk2_build -D WITH_DARWINBOOT=1 -D WITH_PAYLOAD=1 2>&1 | tee "$out/pass3-probe.log"
mkdir -p "$out/probe"
cp "$WORKSPACE/Build/houjiPkg/DEBUG_CLANGPDB/FV/SILICIUM_UEFI.fd" "$out/probe/SILICIUM_UEFI.fd"
cp "$WORKSPACE/Build/houjiPkg/DEBUG_CLANGPDB/AARCH64/HoujiRamDiskDxe.efi" "$out/probe/HoujiRamDiskDxe.efi"
cp "$out/probe-payload/payload.img" "$out/probe/payload.img"
cp "$out/probe-payload/payload.json" "$out/probe/payload.json"
python3 - "$out/probe/SILICIUM_UEFI.fd" "$out/probe/HoujiRamDiskDxe.efi" "$out/probe/payload.img" <<'PY'
import hashlib, json, lzma, struct, sys, uuid, zlib
from pathlib import Path
fd, driver, payload = map(Path, sys.argv[1:4])
data, driver_data, payload_bytes = fd.read_bytes(), driver.read_bytes(), payload.read_bytes()
if len(data) != 0x300000 or b"_FVH" not in data:
    raise SystemExit('unexpected probe firmware volume geometry')
guided = uuid.UUID('ee4e5898-3914-4259-9d6e-dc7bd79403cf').bytes_le
found, position = [], 0
while (position := data.find(guided, position)) >= 0:
    start = position - 4
    if start >= 0 and data[start + 3] == 2 and start + 24 <= len(data):
        size = int.from_bytes(data[start:start + 3], 'little')
        offset, attributes = struct.unpack_from('<HH', data, start + 20)
        if 24 <= offset < size and start + size <= len(data) and attributes & 1:
            found.append((start, size, offset))
    position += len(guided)
if len(found) != 1:
    raise SystemExit('expected one bounded LZMA-guided probe section')
start, size, offset = found[0]
decoder = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
expanded = decoder.decompress(data[start + offset:start + size], max_length=16 * 1024**2)
expected = struct.pack('<8sII', b'HJRAMID1', len(payload_bytes), zlib.crc32(payload_bytes))
for name, blob in (('driver', driver_data), ('expanded firmware', expanded)):
    if blob.count(b'HJRAMID1') != 1 or expected not in blob:
        raise SystemExit(f'{name} does not carry the probe payload size/CRC')
report = json.loads(payload.with_suffix('.json').read_text())
if report['bytes'] != len(payload_bytes) or report['sha256'] != hashlib.sha256(payload_bytes).hexdigest():
    raise SystemExit('probe payload differs from its receipt')
print(json.dumps({'probe_fd_sha256': hashlib.sha256(data).hexdigest(),
                  'probe_payload_bytes': len(payload_bytes),
                  'probe_payload_crc32': f'{zlib.crc32(payload_bytes):08x}'}, indent=2))
PY

# Smallest probe: the native MH_EXECUTE kernel, no APFS kext. It only proves the
# RAM block device and the XNU entry path, and keeps the image around 10 MiB.
mkdir -p "$out/native"
gh release download "$HOUJI_VENDOR_RELEASE" --repo "$GITHUB_REPOSITORY" \
    --pattern 'native-kernel.macho.gz' --dir "$out/native"
gunzip -f "$out/native/native-kernel.macho.gz"
python3 - "$out/native/native-kernel.macho" <<'PY'
import hashlib, struct, sys
from pathlib import Path
data = Path(sys.argv[1]).read_bytes()
if hashlib.sha256(data).hexdigest() != 'cd794dab21f807999d5cc6adf939ed5519781d24c4eea07db9226ad4f48b07ef':
    raise SystemExit('native probe kernel differs from the verified build')
if struct.unpack_from('<I', data, 12)[0] != 2:
    raise SystemExit('native probe kernel is not an MH_EXECUTE')
print(f'native probe kernel {len(data)} bytes')
PY
python3 "$ws/tools/make-ios26-probe.py" \
    --kernel "$out/native/native-kernel.macho" \
    --kernel-sha256 cd794dab21f807999d5cc6adf939ed5519781d24c4eea07db9226ad4f48b07ef \
    --base-adt "$out/adt/houji-base.adt" \
    --darwinboot "$darwinboot" \
    --tiano-compress "$root/basetools/Linux-x86/TianoCompress" \
    --raw-fat \
    --output "$out/probe-small-payload" \
    --window-bytes 0x10000000 2>&1 | tee "$out/probe-small-payload.log"
python3 "$ws/tools/stage-ios26-recovery.py" \
    --payload "$out/probe-small-payload/payload.img" --uefi "$WORKSPACE"
cd "$WORKSPACE"
edk2_build -D WITH_DARWINBOOT=1 -D WITH_PAYLOAD=1 2>&1 | tee "$out/pass4-probe-small.log"
mkdir -p "$out/probe-small"
cp "$WORKSPACE/Build/houjiPkg/DEBUG_CLANGPDB/FV/SILICIUM_UEFI.fd" "$out/probe-small/SILICIUM_UEFI.fd"
cp "$WORKSPACE/Build/houjiPkg/DEBUG_CLANGPDB/AARCH64/HoujiRamDiskDxe.efi" "$out/probe-small/HoujiRamDiskDxe.efi"
cp "$out/probe-small-payload/payload.img" "$out/probe-small/payload.img"
cp "$out/probe-small-payload/payload.json" "$out/probe-small/payload.json"
python3 - "$out/probe-small/SILICIUM_UEFI.fd" "$out/probe-small/HoujiRamDiskDxe.efi" "$out/probe-small/payload.img" <<'PY'
import hashlib, lzma, struct, sys, uuid, zlib
from pathlib import Path
fd, driver, payload = map(Path, sys.argv[1:4])
data, driver_data, payload_bytes = fd.read_bytes(), driver.read_bytes(), payload.read_bytes()
if len(data) != 0x300000 or b"_FVH" not in data:
    raise SystemExit('unexpected small probe firmware volume geometry')
guided = uuid.UUID('ee4e5898-3914-4259-9d6e-dc7bd79403cf').bytes_le
found, position = [], 0
while (position := data.find(guided, position)) >= 0:
    start = position - 4
    if start >= 0 and data[start + 3] == 2 and start + 24 <= len(data):
        size = int.from_bytes(data[start:start + 3], 'little')
        offset, attributes = struct.unpack_from('<HH', data, start + 20)
        if 24 <= offset < size and start + size <= len(data) and attributes & 1:
            found.append((start, size, offset))
    position += len(guided)
if len(found) != 1:
    raise SystemExit('expected one bounded LZMA-guided small probe section')
start, size, offset = found[0]
decoder = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
expanded = decoder.decompress(data[start + offset:start + size], max_length=16 * 1024**2)
expected = struct.pack('<8sII', b'HJRAMID1', len(payload_bytes), zlib.crc32(payload_bytes))
for name, blob in (('driver', driver_data), ('expanded firmware', expanded)):
    if blob.count(b'HJRAMID1') != 1 or expected not in blob:
        raise SystemExit(f'{name} does not carry the small probe payload size/CRC')
print(json.dumps if False else f'small probe bounded: {len(payload_bytes)} bytes, '
      f'CRC32 {zlib.crc32(payload_bytes):08x}')
PY
