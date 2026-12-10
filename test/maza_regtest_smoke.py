#!/usr/bin/env python3
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the Maza port against a fresh, isolated data directory (no wallet required).

Usage: python3 test/maza_regtest_smoke.py <mazad> <maza-cli>
"""

import json
from pathlib import Path
import select
import socket
import subprocess
import sys
import tempfile
import time
import unittest

GENESIS = "57939ce0a96bf42965fee5956528a456d0edfb879b8bd699bcbb4786d27b979d"
MERKLE_ROOT = "62d496378e5834989dd9594cfc168dbb76f84a39bbda18286cddc7d1d1589f4f"


class MazaRegtestSmoke(unittest.TestCase):
    def test_public_chains_start_by_default(self):
        # Operator directive 2026-12-07: launching mazad with no chain argument
        # runs Maza mainnet; Maza testnet is the explicit -chain=test selection.
        for chain in ("main", "test"):
            with self.subTest(chain=chain), tempfile.TemporaryDirectory() as directory:
                with open(Path(directory) / "console.log", "w+", encoding="utf-8") as log:
                    process = subprocess.Popen(
                        [DAEMON, f"-datadir={directory}", f"-chain={chain}", "-networkactive=0", "-listen=0",
                         "-dnsseed=0", "-connect=0", "-natpmp=0", "-listenonion=0",
                         # -server=0: the launch probe needs no RPC, and binding the
                         # default RPC port would clash with any concurrently running
                         # Maza node on this host (e.g. a long-lived acceptance sync).
                         "-server=0", "-printtoconsole"],
                        stdout=log, stderr=log,
                    )
                    try:
                        time.sleep(6)
                        self.assertIsNone(process.poll(),
                                          f"-chain={chain} must start (Maza mainnet/testnet are the default params)")
                    finally:
                        process.terminate()
                        process.wait(timeout=30)

    def test_mazaregtest_flag_is_retired(self):
        # Operator directive 2026-12-09: -regtest IS the Maza regression chain;
        # the opt-in flag fails closed so stale scripts surface loudly.
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                [DAEMON, f"-datadir={directory}", "-regtest", "-mazaregtest", "-networkactive=0", "-listen=0", "-dnsseed=0"],
                capture_output=True, text=True, timeout=10,
            )
        self.assertNotEqual(result.returncode, 0)
        # -mazaregtest is retired (regtest IS Maza) and no longer registered,
        # so argument parsing itself fails closed before any init work.
        self.assertIn("Invalid parameter -mazaregtest", result.stderr)

    def test_genesis_and_regtest_subsidy(self):
        with tempfile.TemporaryDirectory() as directory, socket.socket() as tor_control:
            tor_control.bind(("127.0.0.1", 0))
            tor_control.listen()
            tor_port = tor_control.getsockname()[1]
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            args = ["-regtest", f"-datadir={directory}", f"-rpcport={port}"]
            with open(Path(directory) / "console.log", "w+", encoding="utf-8") as log:
                process = subprocess.Popen(
                    [DAEMON, *args, "-networkactive=0", "-natpmp=0", f"-torcontrol=127.0.0.1:{tor_port}", "-printtoconsole"],
                    stdout=log, stderr=log,
                )
                try:
                    def rpc(*params):
                        result = subprocess.run([CLI, *args, *map(str, params)], capture_output=True, text=True, check=True, timeout=30)
                        return json.loads(result.stdout)

                    deadline = time.monotonic() + 10
                    while time.monotonic() < deadline and process.poll() is None:
                        try:
                            self.assertEqual(rpc("getblockcount"), 0)
                        except subprocess.CalledProcessError:
                            time.sleep(0.1)
                        else:
                            break
                    else:
                        log.seek(0)
                        self.fail(f"Maza regtest did not start:\n{log.read()}")
                    header = rpc("getblockheader", GENESIS)
                    self.assertEqual(header["hash"], GENESIS)
                    self.assertEqual(header["merkleroot"], MERKLE_ROOT)
                    self.assertEqual(header["height"], 0)
                    # Regtest is the Maza regression chain: blocks live under
                    # the regtest datadir with Maza genesis/prefixes.
                    self.assertTrue((Path(directory) / "regtest" / "blocks").is_dir())
                    self.assertFalse(rpc("getnetworkinfo")["networkactive"])
                    help_text = subprocess.run([CLI, *args, "help", "getblock"], capture_output=True, text=True, check=True, timeout=30).stdout
                    self.assertIn("> maza-cli getblock ", help_text)
                    self.assertNotIn("> bitcoin-cli ", help_text)
                    wait_help = subprocess.run([CLI, *args, "help", "waitforblock"], capture_output=True, text=True, check=True, timeout=30).stdout
                    self.assertIn("(maza-cli -rpcclienttimeout=0)", wait_help)
                    with self.assertRaises(subprocess.CalledProcessError) as rejected:
                        rpc("setnetworkactive", "true")
                    self.assertIn("Networking is disabled in experimental Maza regtest", rejected.exception.stderr)
                    with self.subTest("No Tor control connection"):
                        self.assertFalse(select.select([tor_control], [], [], 0.5)[0])
                    with self.subTest("No UTXO snapshot activation"):
                        snapshot = Path(directory) / "bitcoin-regtest-utxo.dat"
                        # Version 2, Bitcoin regtest network magic, zero base hash and coin count.
                        snapshot.write_bytes(b"utxo\xff\x02\x00" + bytes.fromhex("fabfb5da") + bytes(40))
                        with self.assertRaises(subprocess.CalledProcessError) as rejected:
                            rpc("loadtxoutset", str(snapshot))
                        self.assertIn("Snapshot loading is disabled in experimental Maza regtest", rejected.exception.stderr)
                    blocks = rpc("generatetodescriptor", 160, "raw(51)")
                    self.assertEqual(len(blocks), 160)
                    for height, reward in [(1, 5000), (9, 5000), (10, 1000), (159, 1000), (160, 500)]:
                        with self.subTest(height=height):
                            block = rpc("getblock", blocks[height - 1], 2)
                            self.assertEqual(block["tx"][0]["vout"][0]["value"], reward)
                finally:
                    if process.poll() is None:
                        process.terminate()
                        process.wait(timeout=15)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    DAEMON, CLI = (str(Path(binary).resolve()) for binary in sys.argv[1:])
    unittest.main(argv=sys.argv[:1])
