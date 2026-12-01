#!/usr/bin/env bash
# Build the arm64e XNU for iOS 26.6.2 (23G90) and produce the strict
# APFS/IOStorageFamily/AppleImage4 MH_FILESET prelink. macOS runner only.
set -euo pipefail

ws="$GITHUB_WORKSPACE"
out="$ws/out/iphone26"
cd "$ws"
mkdir -p "$out/evidence"

revision=$(python3 -c 'import json; print(json.load(open("sources.lock.json"))["iphone_ios26"]["unixnu_revision"])')
git init -q "$RUNNER_TEMP/UniXNU"
git -C "$RUNNER_TEMP/UniXNU" fetch --depth 1 https://github.com/UniXNU/UniXNU.git "$revision"
git -C "$RUNNER_TEMP/UniXNU" checkout -q --detach FETCH_HEAD
test "$(git -C "$RUNNER_TEMP/UniXNU" rev-parse HEAD)" = "$revision"

python3 tools/check-source-tree.py
python3 tools/build-iphone-ios26.py --unixnu "$RUNNER_TEMP/UniXNU" --output "$out" --check

# Enable the strict prelink series and the native fileset build entry point.
git apply --check ci/houji-armcpu-ipi/board-mode.patch ci/houji-armcpu-ipi/build-mode.patch
git apply ci/houji-armcpu-ipi/board-mode.patch ci/houji-armcpu-ipi/build-mode.patch

python3 - "$out" <<'PY'
import json
from pathlib import Path
import sys
out = Path(sys.argv[1])
state = json.loads((out / 'resolved-profile.json').read_bytes()) if (out / 'resolved-profile.json').is_file() else None
print('profile resolved' if state else 'profile pending')
PY

python3 -u tools/build-iphone-ios26.py --unixnu "$RUNNER_TEMP/UniXNU" --output "$out" \
    --armcpu-native-kernel 2>&1 | tee "$out/evidence/compile.txt"

kernel=$(find "$out" -path '*/kernel/kernel.macho' -type f | head -n1)
test -s "$kernel"
echo "native kernel: $kernel"
sha256sum "$kernel"
cp "$kernel" "$out/evidence/native-kernel.macho"

# The pinned 23G90 donor: only the ZIP metadata and this member are fetched.
mkdir -p "$ws/out/donor"
ipsw='https://updates.cdn-apple.com/2026SummerFCS/f768ecdf-e037-44e6-bfa6-949b6d127c4f/iPhone18,1_26.6.2_23G90_Restore.ipsw'
python3 ci/houji-recovery/fetch-ipsw-member.py "$ipsw" kernelcache.release.v53 \
    "$ws/out/donor/kernelcache.im4p" \
    --sha256 ca27ef86c6153f2dc1639fbdb7713ae3fef66b90f8466ac73fa4f6c6a4ce1da7
python3 ci/houji-recovery/im4p.py "$ws/out/donor/kernelcache.im4p" \
    "$ws/out/donor/kernelcache.lzfse" --type krnl

/usr/bin/compression_tool -decode -a lzfse \
    -i "$ws/out/donor/kernelcache.lzfse" -o "$ws/out/donor/kernelcache.macho"

python3 - "$ws/out/donor/kernelcache.macho" <<'PY'
import hashlib, struct, sys
from pathlib import Path
data = Path(sys.argv[1]).read_bytes()
digest = hashlib.sha256(data).hexdigest()
if digest != 'a17cd978b8c20c5a1099d2bbd5a142e5cbc80f36fc85a6676d4b7fa9ea7d6165':
    raise SystemExit(f'donor kernelcache {digest} differs from the pinned 23G90 fileset')
if struct.unpack_from('<I', data, 12)[0] != 12:
    raise SystemExit('donor is not an MH_FILESET collection')
print(f'donor kernelcache: {len(data)} bytes, MH_FILESET, {digest}')
PY

mkdir -p "$ws/out/recovery"

# The strict pairing needs a symbol-bearing same-profile reference kernel: without
# it the matcher cannot resolve the donor kexts and refuses the collection.
profile="$out/resolved-profile.json"
work=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["output"])' "$profile")
tree="$work/tree"
test -d "$tree"
python3 - "$profile" "$tree" "$RUNNER_TEMP/UniXNU" <<'PY' 2>&1 | tee "$out/evidence/reference.log"
import hashlib, json, os, subprocess, sys
profile, tree, unixnu = sys.argv[1:4]
os_profile = json.load(open(profile))['board']['os']
env = dict(os.environ,
           UNIXNU_XNU_TARGET=os_profile['target'],
           UNIXNU_IOS_VERSION=os_profile['ios_version'],
           UNIXNU_XNU_DARWIN=os_profile['darwin'],
           UNIXNU_XNU_VERSION=os_profile['xnu_version'],
           XNU_KERNEL_CHAINED_FIXUPS='1')
subprocess.run([sys.executable, os.path.join(unixnu, 'scripts/build-fileset-release-reference.py'),
                '--tree', tree, '--lto'], cwd=tree, env=env, check=True)
reference = os.path.join(tree, 'build/xnu/fileset-reference/mach.release.bcm2837.unstripped.noctf')
receipt = json.load(open(os.path.join(os.path.dirname(reference),
                                     os.path.basename(reference)[:-len('.noctf')] + '.json')))
digest = hashlib.sha256(open(reference, 'rb').read()).hexdigest()
if receipt['sha256'] != digest or receipt['inputs']['mode'] != 'lto':
    raise SystemExit('reference kernel differs from its RELEASE LTO receipt')
print(f'reference kernel: {os.path.getsize(reference)} bytes, LTO, {digest}')
PY
reference="$tree/build/xnu/fileset-reference/mach.release.bcm2837.unstripped.noctf"
test -s "$reference"
sha256sum "$reference"

python3 ci/houji-xnu-prelink/emit_prelink.py \
    --kernel "$kernel" \
    --prelinked "$ws/out/donor/kernelcache.macho" \
    --root com.apple.filesystems.apfs \
    --root com.apple.iokit.IOStorageFamily \
    --root com.apple.security.AppleImage4 \
    --fileset-reference "$reference" \
    --slide 0 \
    --output "$ws/out/recovery/kernel.macho" 2>&1 | tee "$out/evidence/prelink.log"

python3 - "$ws/out/recovery/kernel.macho" <<'PY'
import hashlib, json, struct, sys
from pathlib import Path
image = Path(sys.argv[1])
report = json.loads(image.with_suffix('.json').read_bytes())
data = image.read_bytes()
if not report.get('candidate_written') or report.get('allow_missing'):
    raise SystemExit('strict prelink did not publish a candidate')
if not report.get('mapping_complete') or report.get('missing') or report.get('stubbed'):
    raise SystemExit('strict prelink incomplete: ' + json.dumps(report.get('missing'))[:600])
if report['candidate_bytes'] != len(data) or report['candidate_sha256'] != hashlib.sha256(data).hexdigest():
    raise SystemExit('prelink report does not describe the written image')
if struct.unpack_from('<I', data, 12)[0] != 12:
    raise SystemExit('prelink output is not an MH_FILESET')
required = {'com.apple.filesystems.apfs', 'com.apple.iokit.IOStorageFamily', 'com.apple.security.AppleImage4'}
if not required <= set(report.get('closure', [])):
    raise SystemExit('closure lacks APFS/storage/Image4')
print(json.dumps({'bytes': len(data), 'sha256': report['candidate_sha256'],
                  'closure': len(report['closure']), 'unresolved': 0, 'stubbed': 0}, indent=2))
PY
