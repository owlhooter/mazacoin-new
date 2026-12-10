#!/usr/bin/env python3
# Copyright (c) 2026 The Maza Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Maza relay accepts a v2 package but refuses its v3 equivalent."""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet, MiniWalletMode


class MazaMempoolTxVersionTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def run_test(self):
        node = self.nodes[0]
        wallet = MiniWallet(node, mode=MiniWalletMode.P2WSH_OP_TRUE)
        self.generate(wallet, 101)
        coin = wallet.get_utxo(confirmed_only=True)

        def submit(version):
            parent = wallet.create_self_transfer(utxo_to_spend=coin, version=version)
            child = wallet.create_self_transfer(utxo_to_spend=parent["new_utxo"], version=version)
            result = node.submitpackage([parent["hex"], child["hex"]])
            assert_equal(set(result["tx-results"]), {parent["wtxid"], child["wtxid"]})
            return result, {parent["txid"], child["txid"]}

        self.log.info("Reject both v3 package transactions without admitting either")
        result, _ = submit(3)
        assert_equal(result["package_msg"], "transaction failed")
        for entry in result["tx-results"].values():
            assert_equal(entry["error"], "version")
        assert_equal(node.getrawmempool(), [])

        self.log.info("Accept the equivalent v2 package spending the same outpoint")
        result, txids = submit(2)
        assert_equal(result["package_msg"], "success")
        assert_equal(set(node.getrawmempool()), txids)


if __name__ == "__main__":
    MazaMempoolTxVersionTest(__file__).main()
