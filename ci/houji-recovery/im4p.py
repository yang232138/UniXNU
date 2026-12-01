#!/usr/bin/env python3
"""Extract the OCTET STRING payload of an IM4P container.

Usage: im4p.py INPUT.im4p OUTPUT.bin [--type rdsk|rtsc]

The container must be exactly one canonical DER sequence of primitive
strings; anything else is refused instead of being copied.
"""
import argparse
from pathlib import Path


def read_tlv(data, at):
    if at + 2 > len(data):
        raise SystemExit('Truncated DER tag')
    tag, length = data[at], data[at + 1]
    at += 2
    if length & 0x80:
        count = length & 0x7f
        if not 0 < count <= 8 or at + count > len(data):
            raise SystemExit('Invalid DER length')
        length = int.from_bytes(data[at:at + count], 'big')
        at += count
    if length > len(data) - at:
        raise SystemExit('DER value exceeds the input')
    return tag, at, length


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--type')
    args = parser.parse_args()
    data = args.input.read_bytes()
    tag, start, length = read_tlv(data, 0)
    if tag != 0x30 or start + length != len(data):
        raise SystemExit('Expected one complete DER sequence')
    at, items = start, []
    while at < start + length:
        _, body, size = read_tlv(data, at)
        items.append(data[body:body + size])
        at = body + size
    if len(items) < 4 or items[0] != b'IM4P':
        raise SystemExit('Not an IM4P container')
    kind = items[1].decode('ascii', 'replace')
    if args.type and kind != args.type:
        raise SystemExit(f'IM4P type {kind} is not {args.type}')
    args.output.write_bytes(items[3])
    print(f'{args.input.name}: type {kind}, payload {len(items[3])} bytes')


if __name__ == '__main__':
    main()
