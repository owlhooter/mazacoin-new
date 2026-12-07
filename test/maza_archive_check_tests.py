#!/usr/bin/env python3
# Distributed under the MIT software license, see COPYING.
"""Exercise export intake, not block validity."""
import hashlib
import importlib.util
from io import BytesIO
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('maza_archive_check', Path(__file__).resolve().parents[1] / 'contrib/devtools/maza_archive_check.py')
assert spec is not None and spec.loader is not None
archive = importlib.util.module_from_spec(spec)
spec.loader.exec_module(archive)


# CDataStream(SER_DISK, 160400) serialization from pinned Maza 0.16.4.
BODY = bytes.fromhex('010100000001' + '00' * 32 + 'ffffffff4d04ffff001d010445'
                     '466562727561727920352c20323031343a2054686520426c61636b2048696c6c732061726520'
                     '6e6f7420666f722073616c65202d203138363820497320546865204c415721ffffffff010088'
                     '526a74000000434104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea'
                     '1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000')
MERKLE = bytes.fromhex('4f9f58d1d1c7dd6c2818dabb394af876bb8d16fc4c59d99d9834588e3796d462')


def record(test=False):
    magic, time, nonce = ('05fea901', 1411587941, 2091634749) if test else ('f8b503df', 1390747675, 2091390249)
    block = struct.pack('<I', 1) + bytes(32) + MERKLE + struct.pack('<III', time, 0x1e0ffff0, nonce) + BODY
    return bytes.fromhex(magic) + struct.pack('<I', len(block)) + block


class ArchiveTest(unittest.TestCase):
    def test_publish_checked_headers_only(self):
        data = record()
        with tempfile.TemporaryDirectory() as directory:
            source, target = (Path(directory) / name for name in ('blocks.dat', 'headers.bin'))
            source.write_bytes(data)
            command = [sys.executable, archive.__file__, source, '--network', 'main', '--height', '0',
                       '--tip', archive.NETWORKS['main'][1], '--headers-out', target, '--sha256']
            digest = hashlib.sha256(data).hexdigest()
            def extract(expected):
                return subprocess.run([*command, expected], capture_output=True, timeout=10).returncode
            self.assertNotEqual(extract('0' * 64), 0)
            self.assertEqual(set(source.parent.iterdir()), {source})
            self.assertEqual(extract(digest), 0)
            self.assertEqual(target.read_bytes(), data[8:88])
            target.write_bytes(b'keep')
            self.assertNotEqual(extract(digest), 0)
            self.assertEqual(target.read_bytes(), b'keep')
            self.assertEqual(source.read_bytes(), data)
            self.assertEqual(set(source.parent.iterdir()), {source, target})

    def test_pinned_serialization(self):
        for net, expected in [('main', '9980d7af68f97d479af41add153b4d7c7b3c1368dd034cc5110ebc7c6ca81be7'),
                              ('test', 'aa4b12ad444232f0df487b5d6aee7808b64259c863a1615025d008249a294d6a')]:
            result = archive.check(BytesIO(record(net == 'test')), net, 0, archive.NETWORKS[net][1], expected)
            self.assertEqual(result['bytes'], 293)

    def test_ordered_records(self):
        first = record()
        child = bytearray(first)
        child[12:44] = bytes.fromhex(archive.NETWORKS['main'][1])[::-1]
        tip = hashlib.sha256(hashlib.sha256(child[8:88]).digest()).digest()[::-1].hex()
        stream = first + child
        digest = hashlib.sha256(stream).hexdigest()
        self.assertEqual(archive.check(BytesIO(stream), 'main', 1, tip, digest)['height'], 1)
        wrong_magic = bytes(4) + first[4:]
        bad_length = first[:4] + struct.pack('<I', 4_000_001) + first[8:]
        wrong_genesis = first[:76] + bytes(4) + first[80:]
        for data, height, error in [(first + first, 1, 'predecessor'), (first[:-1], 0, 'truncated'),
                                    (wrong_magic, 0, 'network frame'), (bad_length, 0, 'length'),
                                    (wrong_genesis, 0, 'genesis'), (stream, 0, 'trailing'),
                                    (first, 0, 'terminal'), (stream[:-1] + b'X', 1, 'SHA-256')]:
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                archive.check(BytesIO(data), 'main', height, tip, digest)


if __name__ == '__main__':
    unittest.main()
