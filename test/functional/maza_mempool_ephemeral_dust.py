#!/usr/bin/env python3
# Copyright (c) 2026 The Maza Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Maza relay accepts a v2 ephemeral-dust package but refuses its v3 equivalent.

Upstream Bitcoin Core allows ephemeral (zero-value) dust inside TRUC (v3)
packages.  Maza caps standardness at v2 (src/policy/policy.h), so any v3
transaction is refused with the "version" error without admitting either
package transaction.  The v2 equivalent of the same 1P1C ephemeral-dust
package is accepted, matching upstream behaviour for non-TRUC versions.
"""

from decimal import Decimal

from test_framework.messages import COIN, CTxOut
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet, MiniWalletMode


class MazaMempoolEphemeralDustTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def add_output_to_create_multi_result(self, result, output_value=0):
        """Add a dust output without changing the absolute tx fee."""
        assert len(result["tx"].vout) > 0
        assert result["tx"].vout[0].nValue >= output_value
        result["tx"].vout.append(CTxOut(output_value, result["tx"].vout[0].scriptPubKey))
        result["tx"].vout[0].nValue -= output_value
        result["new_utxos"][0]["value"] = Decimal(result["tx"].vout[0].nValue) / COIN
        new_txid = result["tx"].txid_hex
        result["txid"] = new_txid
        result["wtxid"] = result["tx"].wtxid_hex
        result["hex"] = result["tx"].serialize().hex()
        for new_utxo in result["new_utxos"]:
            new_utxo["txid"] = new_txid
            new_utxo["wtxid"] = result["tx"].wtxid_hex
        result["new_utxos"].append({
            "txid": new_txid,
            "vout": len(result["tx"].vout) - 1,
            "value": Decimal(output_value) / COIN,
            "height": 0,
            "coinbase": False,
            "confirmations": 0,
        })

    def create_ephemeral_dust_package(self, *, tx_version):
        """Create a 1P1C package: zero-fee parent with a zero-value dust
        output, and a child spending all of the parent's outputs."""
        dusty_tx = self.wallet.create_self_transfer_multi(
            fee_per_output=0, version=tx_version)
        self.add_output_to_create_multi_result(dusty_tx, 0)
        sweep_tx = self.wallet.create_self_transfer_multi(
            utxos_to_spend=dusty_tx["new_utxos"], version=tx_version)
        return dusty_tx, sweep_tx

    def run_test(self):
        node = self.nodes[0]
        self.wallet = MiniWallet(node, mode=MiniWalletMode.P2WSH_OP_TRUE)
        self.generate(self.wallet, 101)

        self.log.info("Refuse the v3 (TRUC) ephemeral-dust package with 'version'")
        dusty_tx, sweep_tx = self.create_ephemeral_dust_package(tx_version=3)
        res = node.submitpackage([dusty_tx["hex"], sweep_tx["hex"]])
        assert_equal(res["package_msg"], "transaction failed")
        assert_equal(set(res["tx-results"]), {dusty_tx["wtxid"], sweep_tx["wtxid"]})
        for entry in res["tx-results"].values():
            assert_equal(entry["error"], "version")
        assert_equal(node.getrawmempool(), [])

        self.log.info("Accept the equivalent v2 ephemeral-dust package")
        dusty_tx, sweep_tx = self.create_ephemeral_dust_package(tx_version=2)
        res = node.submitpackage([dusty_tx["hex"], sweep_tx["hex"]])
        assert_equal(res["package_msg"], "success")
        assert_equal(set(node.getrawmempool()), {dusty_tx["txid"], sweep_tx["txid"]})


if __name__ == "__main__":
    MazaMempoolEphemeralDustTest(__file__).main()
