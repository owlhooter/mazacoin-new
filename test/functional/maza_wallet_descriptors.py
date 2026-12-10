#!/usr/bin/env python3
# Copyright (c) 2026-present The Maza developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Maza wallet descriptor/migration-surface functional test (offline regtest).

Exercises the Maza-specific wallet RPC surface end to end:
  - descriptor wallets with funds, listdescriptors(private) round trip
  - importdescriptors into a watch-only wallet (xpub) and a private wallet (xprv)
  - balance/history equivalence, spending from imported keys
  - state survival across a node restart (reload)
  - Maza divergence pins: dumpwallet/dumpdescriptors/createfromdump are absent
    (-32601) and legacy wallet creation is refused (-4)
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

ABSENT_METHODS = ["dumpwallet", "dumpdescriptors"]


class MazaWalletDescriptorsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_funded_donor(self):
        donor = self.nodes[0].get_wallet_rpc("donor")
        a1 = donor.getnewaddress("primary")
        self.generatetoaddress(self.nodes[0], 220, a1)
        fuel = donor.getnewaddress("fuel")
        self.generatetoaddress(self.nodes[0], 1, fuel)
        a2 = donor.getnewaddress("watched", "bech32")
        txid2 = donor.sendtoaddress(a2, 3.5, None, None, True, True)
        self.generatetoaddress(self.nodes[0], 1, fuel)
        return a2, txid2, donor.getbalances()["mine"]["trusted"]

    def import_descriptors(self, wallet, descs, active=True):
        reqs = []
        for d in descs:
            r = {"desc": d["desc"], "timestamp": 0, "active": d.get("active", False) and active}
            if d.get("internal"):
                r["internal"] = True
            if d.get("range") is not None:
                r["range"] = d["range"]
            reqs.append(r)
        assert any(r["desc"].startswith("tr(") for r in reqs), reqs
        assert any(not r["desc"].startswith("tr(") for r in reqs), reqs
        results = wallet.importdescriptors(reqs)
        assert_equal(len(results), len(reqs))
        for request, result in zip(reqs, results):
            if request["desc"].startswith("tr("):
                assert_equal(result, {"success": False, "error": {
                    "code": -8,
                    "message": "Taproot (bech32m) descriptors are not available on Maza chains until taproot activates.",
                }})
            else:
                assert result["success"], result

    def run_test(self):
        node = self.nodes[0]
        self.log.info("Create donor wallet and fund it")
        node.createwallet("donor")
        donor = node.get_wallet_rpc("donor")
        # The framework cache node ships a default wallet; unload it so all
        # wallet RPCs route unambiguously.
        try:
            node.unloadwallet("")
        except Exception:
            pass
        a2, txid2, bal_donor = self.setup_funded_donor()
        assert bal_donor > 1000, bal_donor

        self.log.info("listdescriptors(private) round trip")
        descs_priv = donor.listdescriptors(True)["descriptors"]
        descs_pub = donor.listdescriptors(False)["descriptors"]
        assert len(descs_priv) > 0 and len(descs_pub) > 0
        assert any("prv" in d["desc"] for d in descs_priv)
        assert all("prv" not in d["desc"] for d in descs_pub)

        self.log.info("Watch-only wallet sees the donor coins via xpub descriptors")
        node.createwallet("watchonly", disable_private_keys=True)
        watchonly = node.get_wallet_rpc("watchonly")
        self.import_descriptors(watchonly, descs_pub)
        bal_wo = watchonly.getbalances()["mine"]["trusted"]
        assert bal_wo >= 3.5
        assert txid2 in {t["txid"] for t in watchonly.listtransactions("*", 1000, 0, True)
                         if t.get("category") == "receive"}

        self.log.info("Private wallet with imported xprv descriptors can spend")
        node.createwallet("disposable")
        disposable = node.get_wallet_rpc("disposable")
        self.import_descriptors(disposable, descs_priv)
        assert_equal(disposable.getbalances()["mine"]["trusted"], bal_donor)
        self.generatetoaddress(node, 1, donor.getnewaddress("fuel"))
        spend_txid = disposable.sendtoaddress(disposable.getnewaddress("crossed"), 1.0)
        self.generatetoaddress(node, 1, donor.getnewaddress("fuel"))
        assert disposable.gettransaction(spend_txid)["confirmations"] >= 1

        self.log.info("Maza divergence: upstream dump/createfromdump RPCs are absent")
        for method in ABSENT_METHODS:
            assert_raises_rpc_error(-32601, "Method not found", donor.call, method, "x")
        assert_raises_rpc_error(-32601, "Method not found", node.call, "createfromdump", "x", "y")

        self.log.info("Maza divergence: legacy wallet creation is refused")
        assert_raises_rpc_error(-4, "no longer possible to create a legacy wallet",
                                node.createwallet, "legacy", False, False, "", False, False)

        self.log.info("State survives a restart and reload")
        # capture the views immediately before the restart; no blocks are
        # generated from here on, so pre/post values must match exactly
        bal_wo_pre = self.nodes[0].get_wallet_rpc("watchonly").getbalances()["mine"]["trusted"]
        bal_dis_pre = disposable.getbalances()["mine"]["trusted"]
        self.restart_node(0, ["-wallet=donor", "-wallet=watchonly", "-wallet=disposable"])
        assert_equal(self.nodes[0].get_wallet_rpc("watchonly").getbalances()["mine"]["trusted"], bal_wo_pre)
        assert_equal(self.nodes[0].get_wallet_rpc("disposable").getbalances()["mine"]["trusted"],
                     bal_dis_pre)
        assert self.nodes[0].get_wallet_rpc("donor").gettransaction(txid2)["confirmations"] >= 1


if __name__ == "__main__":
    MazaWalletDescriptorsTest(__file__).main()
