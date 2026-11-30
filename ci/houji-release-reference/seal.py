"""Upload only authenticated ciphertext and the nonbinary build receipts."""

import base64
import hashlib
import json
import os
from pathlib import Path
import struct
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


root = Path(sys.argv[1]).resolve()
profile = json.loads((root / 'resolved-profile.json').read_text(encoding='utf-8'))
work = Path(profile['output']).resolve()
if not work.is_relative_to(root):
    raise SystemExit('Unexpected build output path')
sources = json.loads(Path('sources.lock.json').read_text(encoding='utf-8'))
evidence = root / 'evidence'
reference_receipt = json.loads((evidence / 'apfs-release-reference.json').read_text(encoding='utf-8'))
native_receipt = json.loads((work / 'kernel/kernel.json').read_text(encoding='utf-8'))
if reference_receipt['inputs']['mode'] != 'lto' or native_receipt['mode'] != 'native-only':
    raise SystemExit('Unexpected kernel build modes')
packages = {
    'release-reference.macho': (work / 'tree/build/xnu/fileset-reference/mach.release.bcm2837.unstripped.noctf', reference_receipt['sha256']),
    'historical-native.macho': (work / 'kernel/kernel.macho', native_receipt['candidate_sha256']),
}
key = base64.b64decode(os.environ['HOUJI_ARTIFACT_KEY'], validate=True)
if len(key) != 32:
    raise SystemExit('Unexpected artifact key length')
cipher = AESGCM(key)
commit = os.environ['GITHUB_SHA']
receipt = {'run_id': int(os.environ['GITHUB_RUN_ID']), 'workflow_commit': commit,
           'unixnu_revision': sources['iphone_ios26']['unixnu_revision'], 'images': {}}
for name, (source, expected) in packages.items():
    data = source.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    magic, cpu, subtype, kind = struct.unpack_from('<IIII', data)
    if digest != expected or (magic, cpu, subtype & 0xffffff, kind) != (0xfeedfacf, 0x100000c, 2, 2):
        raise SystemExit(f'{name} differs from its arm64e build receipt')
    nonce = os.urandom(12)
    binding = f'houji-23g90-reference-v1:{commit}:{name}'.encode('ascii')
    sealed = nonce + cipher.encrypt(nonce, data, binding)
    (evidence / (name + '.aesgcm')).write_bytes(sealed)
    receipt['images'][name] = {'sha256': digest, 'size': len(data), 'sealed_sha256': hashlib.sha256(sealed).hexdigest()}
(evidence / 'sealed-build.json').write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf-8')
