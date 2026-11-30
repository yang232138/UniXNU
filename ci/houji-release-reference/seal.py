"""Upload only authenticated ciphertext and the nonbinary build receipts."""

import hashlib
import json
import os
from pathlib import Path
import struct
import sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


root = Path(sys.argv[1]).resolve()
profile = json.loads((root / 'resolved-profile.json').read_text(encoding='utf-8'))
work = Path(profile['output']).resolve()
if not work.is_relative_to(root):
    raise SystemExit('Unexpected build output path')
sources = json.loads(Path('sources.lock.json').read_text(encoding='utf-8'))
evidence = root / 'evidence'
native_receipt = json.loads((work / 'kernel/kernel.json').read_text(encoding='utf-8'))
if native_receipt['mode'] != 'native-only':
    raise SystemExit('Unexpected native kernel build mode')
packages = {'historical-native.macho': (work / 'kernel/kernel.macho', native_receipt['candidate_sha256'])}
if sys.argv[2:] == ['--native-only']:
    provenance = json.loads((work / 'xnu-inputs.json').read_bytes())
    patch, = [p for p in provenance['patches'] if Path(p['path']).name == 'armcpu-ipi.patch']
    if patch['sha256'] != 'fd04371f23ed0dda42958d51e42a10785819d2661215d4e38d8d09216aec71d0':
        raise SystemExit('Native build used a different ArmCpu IPI patch')
    watchdog, = [p for p in provenance['patches'] if Path(p['path']).name == 'watchdog-route.patch']
    if watchdog['sha256'] != '11ebfcbcbd3c2b0e54da67d0a557445debe5c52f5480b07e526ca3923785eab4':
        raise SystemExit('Native build used a different watchdog callback patch')
    import_patch, = [p for p in provenance['patches'] if Path(p['path']).name == 'security-imports.patch']
    if import_patch['sha256'] != 'e0fa44a7d98deaf8323ec1d069b228e2121516dc71a9e06e82073d04ac290aa2':
        raise SystemExit('Native build used a different security import patch')
    (evidence / 'xnu-inputs.json').write_text(json.dumps(provenance, indent=2) + '\n', encoding='utf-8')
elif not sys.argv[2:]:
    reference = json.loads((evidence / 'apfs-release-reference.json').read_bytes())
    if reference['inputs']['mode'] != 'lto':
        raise SystemExit('Unexpected RELEASE build mode')
    packages['release-reference.macho'] = (
        work / 'tree/build/xnu/fileset-reference/mach.release.bcm2837.unstripped.noctf', reference['sha256'])
else:
    raise SystemExit('Expected only the optional --native-only argument')
recipient = serialization.load_pem_public_key(Path(__file__).with_name('recipient.pem').read_bytes())
if not isinstance(recipient, rsa.RSAPublicKey) or recipient.key_size < 3072:
    raise SystemExit('Unexpected artifact recipient key')
key = AESGCM.generate_key(bit_length=256)
wrapped = recipient.encrypt(key, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
cipher = AESGCM(key)
commit = os.environ['GITHUB_SHA']
receipt = {'run_id': int(os.environ['GITHUB_RUN_ID']), 'workflow_commit': commit,
           'unixnu_revision': sources['iphone_ios26']['unixnu_revision'],
           'wrapped_key_sha256': hashlib.sha256(wrapped).hexdigest(), 'images': {}}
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
(evidence / 'wrapped-key.bin').write_bytes(wrapped)
(evidence / 'sealed-build.json').write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf-8')
