#!/usr/bin/env python3
# Distributed under the MIT software license, see COPYING.
"""Check a disposable Maza regtest's PoW fork, restart and rebuilds. No wallet or peers."""
from contextlib import contextmanager
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest


class MazaRegtestReindex(unittest.TestCase):
    def test_rebuild(self):
        with tempfile.TemporaryDirectory() as directory:
            with socket.socket() as sock:
                sock.bind(('127.0.0.1', 0))
                port = sock.getsockname()[1]
            args = ['-regtest', '-mazaregtest', f'-datadir={directory}', f'-rpcport={port}']

            def rpc(*params):
                return subprocess.run([CLI, *args, *map(str, params)], check=True, capture_output=True, text=True, timeout=30).stdout.strip()

            @contextmanager
            def node(height, *extra):
                with (Path(directory) / 'console.log').open('a', encoding='utf-8') as log:
                    process = subprocess.Popen([DAEMON, *args, '-networkactive=0', '-listen=0', '-dnsseed=0',
                                                '-listenonion=0', '-natpmp=0', '-connect=0', *extra], stdout=log, stderr=log)
                    try:
                        deadline = time.monotonic() + 60
                        while time.monotonic() < deadline and process.poll() is None:
                            try:
                                if int(rpc('getblockcount')) == height:
                                    break
                            except subprocess.CalledProcessError:
                                pass  # RPC not ready, or reindex still in progress.
                            time.sleep(0.1)
                        else:
                            self.fail(f'node did not reach height {height}: ' + (Path(directory) / 'console.log').read_text()[-3000:])
                        self.assertFalse(json.loads(rpc('getnetworkinfo'))['networkactive'])
                        self.assertEqual(json.loads(rpc('getpeerinfo')), [])
                        yield
                        rpc('stop')
                        self.assertEqual(process.wait(timeout=30), 0)
                    finally:
                        if process.poll() is None:
                            process.terminate()
                            process.wait(timeout=30)

            def state():
                chain = json.loads(rpc('getblockchaininfo'))
                utxo = json.loads(rpc('gettxoutsetinfo', 'hash_serialized_3'))
                self.assertEqual(utxo['bestblock'], chain['bestblockhash'])
                self.assertEqual(utxo['height'], chain['blocks'])
                return (utxo['bestblock'], utxo['height'], chain['chainwork'], utxo['txouts'], utxo['hash_serialized_3'])

            def check_coin_digest(snapshot):
                # This fixture mines only coinbases with short payout scripts.
                # Enumerate every output on the selected branch independently
                # of the gettxoutsetinfo database cursor. Genesis is not spendable.
                rows = []
                for height in range(1, snapshot[1] + 1):
                    block = json.loads(rpc('getblock', rpc('getblockhash', height), 2), parse_float=Decimal)
                    coinbase, = block['tx']
                    for index, out in enumerate(coinbase['vout']):
                        script = bytes.fromhex(out['scriptPubKey']['hex'])
                        if script.startswith(b'\x6a'):
                            continue
                        self.assertLess(len(script), 253)
                        amount = out['value'] * 100_000_000
                        self.assertEqual(amount, int(amount))
                        rows.append((bytes.fromhex(coinbase['txid'])[::-1], index, height, int(amount), script))
                self.assertEqual(len(rows), snapshot[3])
                digest = hashlib.sha256()
                for txid, index, height, amount, script in sorted(rows):
                    digest.update(txid + struct.pack('<IIqB', index, (height << 1) | 1, amount, len(script)) + script)
                self.assertEqual(hashlib.sha256(digest.digest()).digest()[::-1].hex(), snapshot[4])

            with node(0):
                old = json.loads(rpc('generatetodescriptor', 12, 'raw(51)'))
                before = state()
                check_coin_digest(before)
                self.assertEqual(before[0], old[-1])
                rpc('invalidateblock', old[8])  # Fork at height 8, crossing the height-10 subsidy change twice.
                self.assertEqual(rpc('getbestblockhash'), old[7])
                alt = json.loads(rpc('generatetodescriptor', 6, 'raw(52)'))
                rpc('reconsiderblock', old[8])
                expected = state()
                check_coin_digest(expected)
                self.assertEqual(expected[:2], (alt[-1], 14))
                self.assertNotEqual(expected[-1], before[-1])
                self.assertGreater(int(expected[2], 16), int(before[2], 16))
            for mode in [(), ('-reindex-chainstate',), ('-reindex',)]:
                with self.subTest(mode=mode), node(14, *mode):
                    self.assertEqual(state(), expected)
                    self.assertEqual(json.loads(rpc('getblockheader', old[-1]))['confirmations'], -1)
                    self.assertEqual(json.loads(rpc('verifychain', 4, 0)), True)

            # Same disposable root, different chain directories: upstream
            # regtest must neither reuse the Maza tip nor inherit its subsidy.
            args.remove('-mazaregtest')
            with node(0):
                self.assertEqual(rpc('getbestblockhash'), '0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206')
                standard = json.loads(rpc('generatetodescriptor', 150, 'raw(51)'))
                for height, subsidy in ((1, 50), (10, 50), (149, 50), (150, 25)):
                    block = json.loads(rpc('getblock', standard[height - 1], 2))
                    self.assertEqual(block['tx'][0]['vout'][0]['value'], subsidy)
            args.append('-mazaregtest')
            with node(14):
                self.assertEqual(state(), expected)


if __name__ == '__main__':
    DAEMON, CLI = (str(Path(binary).resolve()) for binary in sys.argv[1:])
    unittest.main(argv=sys.argv[:1])
