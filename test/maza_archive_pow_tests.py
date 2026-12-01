#!/usr/bin/env python3
# Distributed under the MIT software license, see COPYING.
"""Exercise checked genesis input and fail-closed paths; not historical replay."""
from hashlib import sha256
from pathlib import Path
import struct
import subprocess
import sys
import unittest

from maza_archive_check_tests import record


class ArchivePoW(unittest.TestCase):
    def test_headers(self):
        for testnet in (False, True):
            net = 'testnet' if testnet else 'mainnet'
            genesis = record(testnet)[8:88]
            block_id = sha256(sha256(genesis).digest()).digest()
            def run(data):
                return subprocess.run([BINARY, '--network', net], input=data, capture_output=True, timeout=10)
            result = run(genesis)
            self.assertEqual((result.returncode, result.stdout), (0, f'genesis-and-pow-only\theight=0\ttip={block_id[::-1].hex()}\n'.encode()))
            child = bytearray(genesis)
            child[4:36] = block_id
            def candidate(bits, nonce):
                return child[:72] + struct.pack('<II', bits, nonce)
            for data, error in ((b'', b'height 0'), (record(not testnet)[8:88], b'wrong genesis'),
                                (genesis + b'x', b'height 1'), (genesis + genesis, b'wrong predecessor'),
                                (genesis + candidate(0, 192), b'Hive proof requires block and BCT context'),
                                (genesis + candidate(0x207fffff, 0), b'incorrect difficulty'),
                                (genesis + candidate(0x1d03ffff, 0), b'insufficient proof')):
                with self.subTest(net=net, error=error):
                    result = run(data)
                    self.assertEqual((result.returncode, result.stdout), (1, b''))
                    self.assertIn(error, result.stderr)


if __name__ == '__main__':
    BINARY = Path(sys.argv.pop()).resolve()
    unittest.main()
