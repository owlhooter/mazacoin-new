#!/usr/bin/env python3
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

import os
from pathlib import Path
import struct
import subprocess
import sys
import unittest


def headers(count, start):
    # Distinct surrounding bytes guard against reading the wrong header fields.
    return b"".join(struct.pack("<I32s32sIII", 0x80000083, b"\x11" * 32, b"\x22" * 32,
                                start + i, 0x44556677, 0x8899AABB) for i in range(count))


def run(data, *args):
    return subprocess.run([BINARY, *args], input=data, capture_output=True, timeout=10)


def expect_rows(*rows):
    return b"".join(("\t".join(map(str, row)) + "\n").encode("ascii") for row in rows)


class ReportTests(unittest.TestCase):
    def assert_report(self, network, data, expected):
        result = run(data, "--network", network)
        self.assertEqual((result.returncode, result.stderr, result.stdout), (0, b"", expected))

    def test_mainnet_all_deployments(self):
        self.assert_report("mainnet", headers(3 * 8064 + 1, 1644645601), expect_rows(*(
            (height, deployment, state, height)
            for height, state in ((8064, "STARTED"), (16128, "LOCKED_IN"), (24192, "ACTIVE"))
            for deployment in ("CSV", "SEGWIT", "MINOTAURX")
        )))

    def test_testnet_independent_transitions(self):
        self.assert_report("testnet", headers(20, 1639090010) + headers(60, 1639094401), expect_rows(
            (20, "CSV", "STARTED", 20),
            (40, "CSV", "LOCKED_IN", 40),
            (40, "SEGWIT", "STARTED", 40),
            (40, "MINOTAURX", "STARTED", 40),
            (60, "CSV", "ACTIVE", 60),
            (60, "SEGWIT", "LOCKED_IN", 60),
            (60, "MINOTAURX", "LOCKED_IN", 60),
            (80, "SEGWIT", "ACTIVE", 80),
            (80, "MINOTAURX", "ACTIVE", 80),
        ))

    def test_unchanged_state_is_not_printed(self):
        self.assert_report("testnet", headers(19, 1639094401), b"")

    def test_failed_is_reported_once(self):
        self.assert_report("testnet", headers(60, 1670630400), expect_rows(*(
            (20, name, "FAILED", 20) for name in ("CSV", "SEGWIT", "MINOTAURX")
        )))

    @unittest.skipUnless(sys.platform.startswith("linux"), "directory read error is Linux-specific")
    def test_stdin_read_error(self):
        fd = os.open(BINARY.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            result = subprocess.run([BINARY, "--network", "testnet"], stdin=fd,
                                    capture_output=True, timeout=10)
        finally:
            os.close(fd)
        self.assertEqual((result.returncode, result.stdout), (1, b""))
        self.assertIn(b"stdin read error at height 0", result.stderr)

    def test_empty_input_has_no_genesis(self):
        result = run(b"", "--network", "testnet")
        self.assertEqual((result.returncode, result.stdout), (1, b""))
        self.assertIn(b"no genesis", result.stderr)

    def test_partial_record(self):
        for size in (1, 79):
            with self.subTest(size=size):
                result = run(headers(19, 1639094401) + b"\x00" * size, "--network", "testnet")
                self.assertEqual((result.returncode, result.stdout), (1, b""))
                self.assertIn(f"height 19: got {size} of 80 bytes".encode(), result.stderr)
        result = run(headers(20, 1639094401) + b"\x00", "--network", "testnet")
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"height 20: got 1 of 80 bytes", result.stderr)
        self.assertEqual(result.stdout, b"")

    def test_requires_explicit_public_network(self):
        for args in ((), ("--network",), ("--network", "regtest"), ("testnet",),
                     ("--network", "mainnet", "testnet")):
            with self.subTest(args=args):
                result = run(b"", *args)
                self.assertEqual((result.returncode, result.stdout), (2, b""))
                self.assertIn(b"usage:", result.stderr)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(f"usage: {sys.argv[0]} REPORTER_BINARY")
    BINARY = Path(sys.argv.pop()).resolve()
    if not BINARY.is_file():
        sys.exit(f"reporter binary not found: {BINARY}")
    unittest.main()
