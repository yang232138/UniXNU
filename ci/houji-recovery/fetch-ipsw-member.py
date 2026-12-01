#!/usr/bin/env python3
"""Fetch one member of the pinned IPSW through HTTP range requests.

Usage: fetch-ipsw-member.py URL MEMBER OUT [--sha256 HEX] [--crc32 HEX]

Only ZIP metadata and the selected member are read; the 11 GiB archive is
never downloaded. The member CRC-32 from the central directory and the
caller's SHA-256 are both required to match.
"""
import argparse
import hashlib
import io
import time
import urllib.error
import urllib.request
import zipfile
import zlib


class RangeFile(io.RawIOBase):
    def __init__(self, url, block=1 << 20, retries=4):
        self.url = url
        self.block = block
        self.retries = retries
        self.position = 0
        request = urllib.request.Request(url, method='HEAD')
        with urllib.request.urlopen(request, timeout=60) as response:
            length = response.headers.get('Content-Length')
        if not length:
            raise SystemExit('Server did not report a length')
        self.size = int(length)

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.position

    def seek(self, offset, whence=io.SEEK_SET):
        if whence == io.SEEK_SET:
            target = offset
        elif whence == io.SEEK_CUR:
            target = self.position + offset
        elif whence == io.SEEK_END:
            target = self.size + offset
        else:
            raise ValueError('bad whence')
        if target < 0 or target > self.size:
            raise ValueError('seek outside the archive')
        self.position = target
        return self.position

    def read(self, size=-1):
        if size is None or size < 0:
            size = self.size - self.position
        size = min(size, self.size - self.position)
        if size == 0:
            return b''
        end = self.position + size - 1
        for attempt in range(self.retries):
            request = urllib.request.Request(self.url, headers={'Range': f'bytes={self.position}-{end}'})
            try:
                with urllib.request.urlopen(request, timeout=60) as response:
                    if response.status != 206:
                        raise SystemExit('Server ignored the range request')
                    data = response.read()
                if len(data) != size:
                    raise OSError('short range read')
                self.position += size
                return data
            except (OSError, urllib.error.URLError):
                if attempt == self.retries - 1:
                    raise
                time.sleep(2 ** attempt)
        raise OSError('range read failed')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('url')
    parser.add_argument('member')
    parser.add_argument('out')
    parser.add_argument('--sha256')
    parser.add_argument('--crc32')
    args = parser.parse_args()
    archive = RangeFile(args.url)
    print(f'archive length {archive.size}', flush=True)
    with zipfile.ZipFile(archive) as bundle, open(args.out, 'wb') as destination:
        info = bundle.getinfo(args.member)
        digest = hashlib.sha256()
        checksum = 0
        written = 0
        with bundle.open(info) as source:
            while True:
                block = source.read(1 << 20)
                if not block:
                    break
                destination.write(block)
                digest.update(block)
                checksum = zlib.crc32(block, checksum)
                written += len(block)
        if written != info.file_size:
            raise SystemExit('member length differs from the central directory')
        if checksum != info.CRC:
            raise SystemExit('member CRC-32 differs from the central directory')
        if args.crc32 and int(args.crc32, 16) != info.CRC:
            raise SystemExit('member CRC-32 differs from the pinned value')
        actual = digest.hexdigest()
        if args.sha256 and actual != args.sha256:
            raise SystemExit(f'member SHA-256 {actual} differs from the pinned value')
        print(f'{args.member}: {written} bytes, CRC32 {info.CRC:08x}, SHA256 {actual}', flush=True)


if __name__ == '__main__':
    main()
