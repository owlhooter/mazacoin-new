#!/usr/bin/env python3
"""Exercise the public wallet-owned createbees RPC contract."""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class CreateBeesRpcTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.uses_wallet = True
        self.extra_args = [["-listen=0"]]
        self.wallet_names = ["bees"]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        wallet = node.get_wallet_rpc("bees")

        # Keep the public positional contract visible in functional coverage:
        # the funded path accepts wallet-selected honey and change destinations
        # after the contribution flag.  The fresh chain below deliberately
        # stops at the activation gate, so no wallet mutation is attempted.
        help_text = wallet.help("createbees")
        assert "honey_address" in help_text
        assert "change_address" in help_text
        assert "wallet-owned-honey-address" in help_text
        assert '"hex"    (string) The committed BCT transaction id' in help_text
        # Keep the complete positional contract pinned: the optional
        # contribution flag precedes both wallet-selected destinations.
        assert "createbees 12 true <wallet-owned-honey-address> <wallet-owned-change-address>" in help_text

        assert "community_contrib" in help_text
        assert help_text.index("community_contrib") < help_text.index("honey_address")
        assert help_text.index("honey_address") < help_text.index("change_address")

        # These checks execute before funding or address selection and pin the
        # public argument contract directly. Maza regtest activates Hive at
        # height zero, so a positive request reaches wallet funding here.
        assert_raises_rpc_error(-8, "bee_count must be positive", wallet.createbees, 0)
        assert_raises_rpc_error(-8, "bee_count must be positive", wallet.createbees, -1)
        assert_raises_rpc_error(-8, "bee_count must be positive", wallet.createbees, 0, False)

        # This Maza-only regtest is already Hive-enabled at genesis. A positive
        # request therefore reaches the wallet's funding check on the fresh
        # chain rather than being rejected by a pre-activation gate.
        assert_raises_rpc_error(-6, "Insufficient funds", wallet.createbees, 1)

        # Exercise the wallet-enabled node registration path for the
        # chain-backed network Hive summary.  A fresh chain has no BCTs, but
        # the response must still expose the legacy population shape.
        network_hive = wallet.getnetworkhiveinfo(True)
        assert_equal(network_hive["immature_bee_count"], 0)
        assert_equal(network_hive["mature_bee_count"], 0)
        assert network_hive["honey_pot"] != "0.00000000"
        assert_equal(len(network_hive["immature_bee_pop_graph"]), 40 + 48 * 24 * 14 - 1)
        assert_equal(len(network_hive["mature_bee_pop_graph"]), 40 + 48 * 24 * 14 - 1)
        compact_network_hive = wallet.getnetworkhiveinfo(False)
        assert_equal(wallet.getnetworkhiveinfo(), compact_network_hive)
        assert "immature_bee_pop_graph" not in compact_network_hive
        assert "mature_bee_pop_graph" not in compact_network_hive
        assert_raises_rpc_error(-1, "getnetworkhiveinfo", wallet.getnetworkhiveinfo, False, True)

        # Regtest activates Hive at height zero.  Mature coinbase funding,
        # commit one wallet-owned BCT, and verify the chain-backed population
        # changes from zero to immature and then mature.
        wallet.generatetoaddress(1500, wallet.getnewaddress())
        honey_address = wallet.getnewaddress("", "legacy")
        change_address = wallet.getnewaddress("", "legacy")
        bct_txid = wallet.createbees(1, True, honey_address, change_address)
        # The bee count is derived from the confirmed creation height.
        wallet.generatetoaddress(1, wallet.getnewaddress())
        hive_params = wallet.gethiveparams()
        assert_equal(sorted(hive_params.keys()), ["hivecheckdelay", "hivecheckthreads", "hiveearlyout"])
        wallet.sethiveparams(60001, 1, True)
        configured_hive = wallet.gethiveparams()
        assert_equal(configured_hive["hivecheckdelay"], 60001)
        assert_equal(configured_hive["hivecheckthreads"], 1)
        assert_equal(configured_hive["hiveearlyout"], True)
        wallet.sethiveparams(hive_params["hivecheckdelay"], hive_params["hivecheckthreads"], hive_params["hiveearlyout"])
        bct_info = wallet.getbctinfo(bct_txid)
        assert_equal(bct_info["txid"], bct_txid)
        assert_equal(bct_info["honey_address"], honey_address)
        assert_equal(bct_info["bee_count"], 1)
        assert_equal(bct_info["community_contrib"], True)
        wallet_tx = wallet.gettransaction(bct_txid)
        created_tx = node.decoderawtransaction(wallet_tx["hex"])
        # Pin the actual funded RPC transaction layout, not only the helper's
        # requested insertion position: consensus outputs precede wallet
        # change in both the contributed and non-contributed forms below.
        assert_equal(len(created_tx["vout"]), 3)
        assert_equal(created_tx["vout"][0]["n"], 0)
        assert_equal(created_tx["vout"][1]["n"], 1)
        assert_equal(created_tx["vout"][1]["value"], bct_info["contribution_value"])
        assert_equal(created_tx["vout"][2]["n"], 2)
        change_outputs = [
            output["scriptPubKey"]["address"]
            for output in created_tx["vout"]
            if output["scriptPubKey"].get("address") == change_address
        ]
        assert_equal(change_outputs, [change_address])

        def assert_legacy_contribution(outputs):
            bct_value = int(Decimal(str(outputs[0]["value"])) * 100_000_000)
            donation = int(Decimal(str(outputs[1]["value"])) * 100_000_000)
            gross = bct_value + donation
            quotient = gross // 10  # Regtest consensus contribution factor.
            assert_equal(donation, quotient + (quotient >> 1))
            return bct_value, donation, gross

        created_values = assert_legacy_contribution(created_tx["vout"])
        assert_equal(created_values[0], int(Decimal(str(bct_info["bct_value"])) * 100_000_000))
        assert_equal(created_values[1], int(Decimal(str(bct_info["contribution_value"])) * 100_000_000))
        raw_bct = node.createrawbct(
            [{"txid": "00" * 32, "vout": 0}], 1, honey_address, True
        )
        raw_values = assert_legacy_contribution(node.decoderawtransaction(raw_bct)["vout"])
        assert_equal(raw_values, created_values)
        assert_equal(bct_info["bee_status"], "immature")
        assert bct_info["blocks_left"] > 0
        assert_raises_rpc_error(-8, "Invalid or non-wallet transaction id", wallet.getbctinfo, "00" * 32)
        hive_info = wallet.gethiveinfo()
        assert_equal(hive_info["bct_count"], 1)
        assert_equal(hive_info["immature_bct_count"], 1)
        assert_equal(hive_info["mature_bct_count"], 0)
        assert_equal(hive_info["dead_bct_count"], 0)
        assert_raises_rpc_error(-8, "min_honey_confirms must not be negative", wallet.gethiveinfo, False, -1)
        high_confirm_info = wallet.gethiveinfo(False, 100000)
        assert_equal(high_confirm_info["bct_count"], 1)
        assert_equal(high_confirm_info["mature_bct_count"], 0)
        wallet.generatetoaddress(1, wallet.getnewaddress())
        immature = wallet.getnetworkhiveinfo(True)
        assert immature["immature_bee_count"] > 0
        assert_equal(immature["mature_bee_count"], 0)
        # Legacy CWallet::GetBCT uses a strict depth > gestation threshold:
        # at depth 40 the BCT is still immature, and at depth 41 it is mature.
        # One confirmation was added while exercising the high-confirmation
        # query, so depth is already 2 before this boundary window.
        wallet.generatetoaddress(38, wallet.getnewaddress())
        threshold = wallet.getnetworkhiveinfo(True)
        assert threshold["immature_bee_count"] > 0
        assert_equal(threshold["mature_bee_count"], 0)
        at_threshold = wallet.getbctinfo(bct_txid)
        assert_equal(at_threshold["bee_status"], "immature")
        assert_equal(at_threshold["blocks_left"], at_threshold["lifespan_blocks"] + 1)
        wallet.generatetoaddress(1, wallet.getnewaddress())
        mature = wallet.getnetworkhiveinfo(True)
        assert_equal(mature["immature_bee_count"], 0)
        assert mature["mature_bee_count"] > 0
        first_mature = wallet.getbctinfo(bct_txid)
        assert_equal(first_mature["bee_status"], "mature")
        assert_equal(first_mature["blocks_left"], first_mature["lifespan_blocks"])

        # Use a larger funded BCT for bounded population/projection coverage;
        # this is distinct from the one-bee smoke artifact above.
        large_honey = wallet.getnewaddress("", "legacy")
        large_change = wallet.getnewaddress("", "legacy")
        large_bct_txid = wallet.createbees(16, False, large_honey, large_change)
        large_bct_info = wallet.getbctinfo(large_bct_txid)
        assert_equal(large_bct_info["honey_address"], large_honey)
        large_tx = node.decoderawtransaction(wallet.gettransaction(large_bct_txid)["hex"])
        assert_equal(len(large_tx["vout"]), 2)
        assert_equal(large_tx["vout"][0]["n"], 0)
        assert_equal(large_tx["vout"][1]["n"], 1)
        large_change_outputs = [
            output["scriptPubKey"]["address"]
            for output in large_tx["vout"]
            if output["scriptPubKey"].get("address") == large_change
        ]
        assert_equal(large_change_outputs, [large_change])
        wallet.generatetoaddress(1, wallet.getnewaddress())
        large_immature = wallet.getnetworkhiveinfo(True)
        assert large_immature["immature_bee_count"] >= 16
        assert large_immature["mature_bee_count"] > 0
        self.log.info("bounded 16-bee BCT population: immature=%d mature=%d", large_immature["immature_bee_count"], large_immature["mature_bee_count"])
        wallet.generatetoaddress(40, wallet.getnewaddress())
        large_mature = wallet.getnetworkhiveinfo(True)
        assert_equal(large_mature["immature_bee_count"], 0)
        assert_equal(large_mature["mature_bee_count"], 17)
        graph_offset = 40
        assert_equal(large_mature["mature_bee_pop_graph"][graph_offset], 17)
        mature_hive_info = wallet.gethiveinfo()
        assert_equal(mature_hive_info["bct_count"], 2)
        assert_equal(mature_hive_info["immature_bct_count"], 0)
        assert_equal(mature_hive_info["mature_bct_count"], 2)
        high_confirm_mature = wallet.gethiveinfo(False, 100000)
        assert_equal(high_confirm_mature["bct_count"], 2)
        assert_equal(high_confirm_mature["mature_bct_count"], 0)

        # Omitting change_address still lets the generic wallet choose a
        # change destination, but that output must remain after the canonical
        # BCT output. This exercises CreateTransaction's explicit Hive change
        # position rather than only the caller-supplied destination path.
        default_honey = wallet.getnewaddress("", "legacy")
        default_change_txid = wallet.createbees(2, False, default_honey)
        default_change_info = wallet.getbctinfo(default_change_txid)
        assert_equal(default_change_info["honey_address"], default_honey)
        default_change_tx = node.decoderawtransaction(
            wallet.gettransaction(default_change_txid)["hex"]
        )
        assert_equal(len(default_change_tx["vout"]), 2)
        assert_equal(default_change_tx["vout"][0]["n"], 0)
        assert_equal(default_change_tx["vout"][1]["n"], 1)
        default_change_address = default_change_tx["vout"][1]["scriptPubKey"]["address"]
        assert default_change_address != default_honey
        assert wallet.getaddressinfo(default_change_address)["ismine"]

        default_contribution_honey = wallet.getnewaddress("", "legacy")
        default_contribution_txid = wallet.createbees(2, True, default_contribution_honey)
        default_contribution_info = wallet.getbctinfo(default_contribution_txid)
        assert_equal(default_contribution_info["honey_address"], default_contribution_honey)
        assert_equal(default_contribution_info["community_contrib"], True)
        default_contribution_tx = node.decoderawtransaction(
            wallet.gettransaction(default_contribution_txid)["hex"]
        )
        assert_equal(len(default_contribution_tx["vout"]), 3)
        assert_equal(default_contribution_tx["vout"][0]["n"], 0)
        assert_equal(default_contribution_tx["vout"][1]["n"], 1)
        assert_equal(default_contribution_tx["vout"][1]["value"], default_contribution_info["contribution_value"])
        assert_equal(default_contribution_tx["vout"][2]["n"], 2)
        default_contribution_change = default_contribution_tx["vout"][2]["scriptPubKey"]["address"]
        assert default_contribution_change != default_contribution_honey
        assert wallet.getaddressinfo(default_contribution_change)["ismine"]

        self.log.info("createbees rejects invalid bee counts through the public RPC path")


if __name__ == "__main__":
    CreateBeesRpcTest(__file__).main()
