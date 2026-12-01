#!/usr/bin/env python3
# Distributed under the MIT software license, see COPYING.
"""Check framing, identity and linkage of an ordered legacy Maza block export. Not consensus validation."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
from tempfile import NamedTemporaryFile


NETWORKS = {
    'main': (bytes.fromhex('f8b503df'), '00000c7c73d8ce604178dae13f0fc6ec0be3275614366d44b1b4b5c6e238c60c'),
    'test': (bytes.fromhex('05fea901'), '000003ae7f631de18a457fa4fa078e6fa8aff38e258458f8189810de5d62cede'),
}


def digest_arg(text):
    if not re.fullmatch('[0-9a-f]{64}', text):
        raise argparse.ArgumentTypeError('expected exactly 64 lowercase hexadecimal digits')
    return text


def check(stream, network, height, tip, sha256, *, _staged_headers=None):
    magic, genesis = NETWORKS[network]
    digest = hashlib.sha256()
    previous = bytes(32)
    offset = 0
    for index in range(height + 1):
        frame = stream.read(8)
        if len(frame) != 8 or frame[:4] != magic:
            raise ValueError(f'block {index} at byte {offset}: missing or incorrect network frame')
        length, = struct.unpack_from('<I', frame, 4)
        if not 80 < length <= 4_000_000:
            raise ValueError(f'block {index} at byte {offset}: invalid record length {length}')
        block = stream.read(length)
        if len(block) != length:
            raise ValueError(f'block {index} at byte {offset}: truncated record')
        if block[4:36] != previous:
            raise ValueError(f'block {index} at byte {offset}: predecessor mismatch')
        previous = hashlib.sha256(hashlib.sha256(block[:80]).digest()).digest()
        if index == 0 and previous[::-1].hex() != genesis:
            raise ValueError('incorrect genesis header')
        digest.update(frame)
        digest.update(block)
        if _staged_headers is not None:
            _staged_headers.write(block[:80])
        offset += len(frame) + length
    if stream.read(1):
        raise ValueError('trailing bytes after expected terminal height')
    if previous[::-1].hex() != tip:
        raise ValueError('terminal block ID mismatch')
    if digest.hexdigest() != sha256:
        raise ValueError('whole-export SHA-256 mismatch')
    return {'check': 'framing-and-header-linkage-only', 'network': network, 'height': height,
            'tip': tip, 'bytes': offset, 'sha256': sha256}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', type=Path, help='one ordered, unpadded, network-framed file from genesis')
    parser.add_argument('--network', required=True, choices=NETWORKS)
    parser.add_argument('--height', required=True, type=int, help='independently expected terminal height (genesis = 0)')
    parser.add_argument('--tip', required=True, type=digest_arg, help='expected terminal block ID in display order')
    parser.add_argument('--sha256', required=True, type=digest_arg, help='independently supplied digest of the complete file')
    parser.add_argument('--headers-out', type=Path, help='create a new file of 80-byte headers only after all intake checks pass')
    args = parser.parse_args()
    if args.height < 0 or not args.archive.is_file():
        parser.error('a nonnegative height and a regular input file are required')
    try:
        with args.archive.open('rb') as stream:
            if args.headers_out is None:
                result = check(stream, args.network, args.height, args.tip, args.sha256)
            else:
                # One pass over the input: do not reopen a potentially changed
                # archive after checking it. link() publishes without overwrite.
                with NamedTemporaryFile(dir=args.headers_out.parent) as staged:
                    result = check(stream, args.network, args.height, args.tip, args.sha256, _staged_headers=staged)
                    staged.flush()
                    os.link(staged.name, args.headers_out)
    except (OSError, ValueError) as exc:
        parser.exit(1, f'{parser.prog}: {exc}\n')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
