"""Seal build outputs with the repository recipient key; uploads only ciphertext.

Usage: seal.py EVIDENCE_DIR FILE [FILE...]

Every input is validated as a regular non-empty file, encrypted with a fresh
AES-256-GCM key that is wrapped to the RSA recipient, and recorded by SHA-256.
The recipient private key is never present in this repository.
"""
import hashlib
import json
import os
from pathlib import Path
import sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

RECIPIENT = Path(__file__).resolve().parents[1] / 'houji-release-reference' / 'recipient.pem'


def main():
    if len(sys.argv) < 3:
        raise SystemExit(__doc__)
    evidence = Path(sys.argv[1]).resolve()
    inputs = [Path(name).resolve() for name in sys.argv[2:]]
    evidence.mkdir(parents=True, exist_ok=True)
    recipient = serialization.load_pem_public_key(RECIPIENT.read_bytes())
    if not isinstance(recipient, rsa.RSAPublicKey) or recipient.key_size < 3072:
        raise SystemExit('Unexpected artifact recipient key')
    key = AESGCM.generate_key(bit_length=256)
    wrapped = recipient.encrypt(key, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                                                 algorithm=hashes.SHA256(), label=None))
    cipher = AESGCM(key)
    commit = os.environ.get('GITHUB_SHA', 'local')
    receipt = {'workflow_commit': commit, 'wrapped_key_sha256': hashlib.sha256(wrapped).hexdigest(),
               'images': {}}
    for source in inputs:
        if not source.is_file() or source.stat().st_size == 0:
            raise SystemExit(f'Not a non-empty regular file: {source}')
        data = source.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        nonce = os.urandom(12)
        sealed = nonce + cipher.encrypt(nonce, data, source.name.encode('ascii'))
        (evidence / (source.name + '.aesgcm')).write_bytes(sealed)
        receipt['images'][source.name] = {'sha256': digest, 'size': len(data),
                                          'sealed_sha256': hashlib.sha256(sealed).hexdigest()}
    (evidence / 'wrapped-key.bin').write_bytes(wrapped)
    (evidence / 'sealed.json').write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(receipt, indent=2))


if __name__ == '__main__':
    main()
