#!/usr/bin/env python3
"""Exercise the public wallet-owned createbees RPC contract."""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_raises_rpc_error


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

        # These checks execute before chain activation, funding, or address
        # selection and therefore pin the public argument contract directly.
        assert_raises_rpc_error(-8, "bee_count must be positive", wallet.createbees, 0)
        assert_raises_rpc_error(-8, "bee_count must be positive", wallet.createbees, -1)
        assert_raises_rpc_error(-8, "bee_count must be positive", wallet.createbees, 0, False)

        # A positive request must reach the chain-state gate before attempting
        # wallet funding or address selection on a fresh, pre-Hive chain.
        assert_raises_rpc_error(-8, "createbees is not available before Hive activation", wallet.createbees, 1)

        self.log.info("createbees rejects invalid bee counts through the public RPC path")


if __name__ == "__main__":
    CreateBeesRpcTest(__file__).main()
