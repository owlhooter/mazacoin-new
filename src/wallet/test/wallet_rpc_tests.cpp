// Copyright (c) 2025-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <rpc/request.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <wallet/rpc/util.h>
#include <wallet/hive_bct_cost.h>
#include <consensus/params.h>

#include <boost/test/unit_test.hpp>

#include <optional>
#include <string>

namespace wallet {
static std::string TestWalletName(const std::string& endpoint, std::optional<std::string> parameter = std::nullopt)
{
    JSONRPCRequest req;
    req.URI = endpoint;
    return EnsureUniqueWalletName(req, parameter);
}

BOOST_FIXTURE_TEST_SUITE(wallet_rpc_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(ensure_unique_wallet_name)
{
    // EnsureUniqueWalletName should only return if exactly one unique wallet name is provided
    BOOST_CHECK_EQUAL(TestWalletName("/wallet/foo"), "foo");
    BOOST_CHECK_EQUAL(TestWalletName("/wallet/foo", "foo"), "foo");
    BOOST_CHECK_EQUAL(TestWalletName("/", "foo"), "foo");
    BOOST_CHECK_EQUAL(TestWalletName("/bar", "foo"), "foo");

    BOOST_CHECK_THROW(TestWalletName("/"), UniValue);
    BOOST_CHECK_THROW(TestWalletName("/foo"), UniValue);
    BOOST_CHECK_THROW(TestWalletName("/wallet/foo", "bar"), UniValue);
    BOOST_CHECK_THROW(TestWalletName("/wallet/foo", "foobar"), UniValue);
    BOOST_CHECK_THROW(TestWalletName("/wallet/foobar", "foo"), UniValue);
}

BOOST_AUTO_TEST_CASE(createbees_cost_includes_contribution_floor)
{
    Consensus::Params::Maza::HiveGate hive;
    hive.bee_min_difficulty = true;
    hive.bee_halving_interval = 210000;
    hive.bee_cost_factor = 100000000;
    hive.bee_min_cost = 10000;
    hive.contribution_factor = 10;

    const auto contributed = CalculateHiveBctCost(hive, 100, 1, true);
    BOOST_REQUIRE(contributed);
    BOOST_CHECK_GE(*contributed, hive.bee_min_cost);
    BOOST_CHECK_EQUAL(*contributed, 11112);

    const auto no_contribution = CalculateHiveBctCost(hive, 100, 1, false);
    BOOST_REQUIRE(no_contribution);
    BOOST_CHECK_EQUAL(*no_contribution, 10000);
    BOOST_CHECK(!CalculateHiveBctCost(hive, 100, 0, true));
    BOOST_CHECK(!CalculateHiveBctCost(hive, -1, 1, true));

    hive.bee_halving_interval = 0;
    BOOST_CHECK(!CalculateHiveBctCost(hive, 100, 1, true));

    hive.contribution_factor = MAX_MONEY / hive.bee_min_cost + 1;
    BOOST_CHECK(!CalculateHiveBctCost(hive, 100, 1, true));
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet
