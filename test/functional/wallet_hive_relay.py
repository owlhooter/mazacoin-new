#!/usr/bin/env python3
"""Verify wallet-created Hive blocks are announced and served over P2P."""

from test_framework.messages import CInv, MSG_BLOCK, msg_getdata, msg_sendheaders
from test_framework.p2p import P2PInterface, p2p_lock
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, wait_until


class HiveRelayPeer(P2PInterface):
    def __init__(self):
        super().__init__()
        self.announced_hashes = set()
        self.received_hashes = set()

    def on_headers(self, message):
        with p2p_lock:
            self.announced_hashes.update(header.hash_int for header in message.headers)

    def on_inv(self, message):
        with p2p_lock:
            self.announced_hashes.update(
                item.hash for item in message.inv if item.type == MSG_BLOCK
            )

    def on_cmpctblock(self, message):
        with p2p_lock:
            self.announced_hashes.add(
                message.header_and_shortids.header.hash_int
            )

    def on_block(self, message):
        with p2p_lock:
            self.received_hashes.add(message.block.hash_int)

    def wait_for_announcement(self, block_hash):
        self.wait_until(
            lambda: block_hash in self.announced_hashes,
            timeout=60,
        )

    def request_block(self, block_hash):
        message = msg_getdata()
        message.inv.append(CInv(MSG_BLOCK, block_hash))
        self.send_and_ping(message)

    def wait_for_block(self, block_hash):
        self.wait_until(
            lambda: block_hash in self.received_hashes,
            timeout=60,
        )


class WalletHiveRelayTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.uses_wallet = True
        self.wallet_names = ["bees"]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        wallet = node.get_wallet_rpc("bees")
        peer = node.add_p2p_connection(HiveRelayPeer())
        peer.send_and_ping(msg_sendheaders())

        miner_address = wallet.getnewaddress()
        wallet.generatetoaddress(1500, miner_address)
        wallet.sethiveparams(1000, 1, True)

        honey_address = wallet.getnewaddress("", "legacy")
        change_address = wallet.getnewaddress("", "legacy")
        bct_txid = wallet.createbees(128, False, honey_address, change_address)
        wallet.generatetoaddress(41, miner_address)
        bct_info = wallet.getbctinfo(bct_txid)
        assert_equal(bct_info["bee_status"], "mature")

        txid_hex = bct_txid.lower().encode().hex()
        hive_block_hash = None

        def hive_block_is_tip():
            nonlocal hive_block_hash
            block_hash = node.getbestblockhash()
            block = node.getblock(block_hash, 2)
            if any(
                output["scriptPubKey"].get("hex", "").startswith("6abe")
                and txid_hex in output["scriptPubKey"].get("hex", "")
                for output in block["tx"][0]["vout"]
            ):
                hive_block_hash = block_hash
                return True
            return False

        wait_until(hive_block_is_tip, timeout=60)
        block_hash_int = int(hive_block_hash, 16)
        peer.wait_for_announcement(block_hash_int)
        peer.request_block(block_hash_int)
        peer.wait_for_block(block_hash_int)

        assert_equal(node.getblock(hive_block_hash, 1)["hash"], hive_block_hash)


if __name__ == "__main__":
    WalletHiveRelayTest(__file__).main()
