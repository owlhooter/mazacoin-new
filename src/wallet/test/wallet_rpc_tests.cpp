// Copyright (c) 2025-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <rpc/request.h>
#include <chainparams.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <wallet/rpc/util.h>
#include <wallet/hive_bct_cost.h>
#include <consensus/params.h>

#include <boost/test/unit_test.hpp>

#include <limits>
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

BOOST_AUTO_TEST_CASE(balance_change_checked_add_is_failure_atomic)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    CAmount cumulative{0};
    BOOST_CHECK(wallet::AddBalanceChange(cumulative, max_money));
    BOOST_CHECK(wallet::AddBalanceChange(cumulative, max_money));
    BOOST_CHECK_EQUAL(cumulative, 2 * max_money);

    CAmount positive{std::numeric_limits<CAmount>::max() - 1};
    BOOST_CHECK(wallet::AddBalanceChange(positive, 1));
    BOOST_CHECK_EQUAL(positive, std::numeric_limits<CAmount>::max());
    BOOST_CHECK(!wallet::AddBalanceChange(positive, 1));
    BOOST_CHECK_EQUAL(positive, std::numeric_limits<CAmount>::max());

    CAmount negative{std::numeric_limits<CAmount>::min() + 1};
    BOOST_CHECK(wallet::AddBalanceChange(negative, -1));
    BOOST_CHECK_EQUAL(negative, std::numeric_limits<CAmount>::min());
    BOOST_CHECK(!wallet::AddBalanceChange(negative, -1));
    BOOST_CHECK_EQUAL(negative, std::numeric_limits<CAmount>::min());
}

BOOST_AUTO_TEST_CASE(wallet_output_credit_uses_active_money_range)
{
    auto& consensus{const_cast<Consensus::Params&>(Params().GetConsensus())};
    struct RestoreMaxMoney {
        Consensus::Params& params;
        CAmount original;
        ~RestoreMaxMoney() { params.max_money = original; }
    } restore{consensus, consensus.max_money};
    consensus.max_money = 2 * COIN;
    const CAmount max_money{consensus.max_money};
    CAmount change{-COIN};
    BOOST_CHECK(wallet::AddWalletOutputCredit(change, COIN));
    BOOST_CHECK_EQUAL(change, 0);
    BOOST_CHECK(!wallet::AddWalletOutputCredit(change, -1));
    BOOST_CHECK_EQUAL(change, 0);
    BOOST_CHECK(!wallet::AddWalletOutputCredit(change, max_money + 1));
    BOOST_CHECK_EQUAL(change, 0);
    BOOST_CHECK(wallet::AddWalletOutputCredit(change, max_money));
    BOOST_CHECK_EQUAL(change, max_money);
}

BOOST_AUTO_TEST_CASE(gettransaction_amount_and_fee_use_checked_balance_deltas)
{
    auto& consensus{const_cast<Consensus::Params&>(Params().GetConsensus())};
    struct RestoreMaxMoney {
        Consensus::Params& params;
        CAmount original;
        ~RestoreMaxMoney() { params.max_money = original; }
    } restore{consensus, consensus.max_money};
    consensus.max_money = 2 * COIN;
    const CAmount max_money{consensus.max_money};
    BOOST_CHECK(wallet::BalanceChangeInMoneyRange(max_money));
    BOOST_CHECK(wallet::BalanceChangeInMoneyRange(-max_money));
    BOOST_CHECK(!wallet::BalanceChangeInMoneyRange(max_money + 1));
    BOOST_CHECK(!wallet::BalanceChangeInMoneyRange(-max_money - 1));
    CAmount net{max_money};
    BOOST_CHECK(wallet::AddBalanceChange(net, -max_money));
    BOOST_CHECK_EQUAL(net, 0);

    CAmount fee{0};
    BOOST_CHECK(wallet::AddBalanceChange(fee, -max_money)); // Preserve legacy negative-fee cases.
    CAmount amount{net};
    BOOST_CHECK(wallet::AddBalanceChange(amount, -fee));
    BOOST_CHECK_EQUAL(amount, max_money);
}

BOOST_AUTO_TEST_CASE(createbees_cost_preserves_legacy_gross_bee_cost)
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
    BOOST_CHECK_EQUAL(*contributed, 10000);
    BOOST_CHECK_EQUAL(maza::LegacyHiveContribution(*contributed, hive.contribution_factor), 1500);
    BOOST_CHECK_EQUAL(*contributed - maza::LegacyHiveContribution(*contributed, hive.contribution_factor), 8500);

    // Legacy createbees uses beeCost*bee_count as gross and splits the
    // quotient-plus-half contribution from that same value.
    hive.bee_min_cost = 12345;
    const auto rounded_contribution = CalculateHiveBctCost(hive, 100, 1, true);
    BOOST_REQUIRE(rounded_contribution);
    BOOST_CHECK_EQUAL(*rounded_contribution, 12345);
    BOOST_CHECK_EQUAL(maza::LegacyHiveContribution(*rounded_contribution, hive.contribution_factor), 1851);
    BOOST_CHECK_EQUAL(*rounded_contribution - maza::LegacyHiveContribution(*rounded_contribution, hive.contribution_factor), 10494);

    hive.bee_min_cost = 10000;
    const auto no_contribution = CalculateHiveBctCost(hive, 100, 1, false);
    BOOST_REQUIRE(no_contribution);
    BOOST_CHECK_EQUAL(*no_contribution, 10000);
    BOOST_CHECK(!CalculateHiveBctCost(hive, 100, 0, true));
    BOOST_CHECK(!CalculateHiveBctCost(hive, -1, 1, true));
    // The RPC height snapshot must remain representable before the consensus
    // cost helper is called; an overflow could turn a mature tip negative.
    BOOST_CHECK(!CalculateHiveBctCost(hive, -1, 1, false));

    hive.bee_halving_interval = 0;
    BOOST_CHECK(!CalculateHiveBctCost(hive, 100, 1, true));

    hive.contribution_factor = 10;
    hive.bee_min_cost = 10000;
    hive.bee_cost_factor = 1;
    BOOST_CHECK(!CalculateHiveBctCost(hive, 100, MAX_MONEY / (1000 * COIN), true));

    // A valid positive divisor can still round the per-bee cost to zero at a
    // high halving count when the minimum cost is zero; reject before dividing
    // MAX_MONEY by that cost.
    hive.bee_halving_interval = 1;
    hive.bee_cost_factor = 2000000000;
    hive.bee_min_cost = 0;
    BOOST_CHECK(!CalculateHiveBctCost(hive, 72, 1, true));

    hive.bee_halving_interval = 210000;
    hive.bee_cost_factor = 100000000;
    BOOST_CHECK(!CalculateHiveBctCost(hive, 100, 1, false));
    hive.bee_min_cost = 10000;
    const int height_at_maximum_defined_shift{10 + 63 * hive.bee_halving_interval};
    const auto maximum_defined_shift{CalculateHiveBctCost(hive, height_at_maximum_defined_shift, 1, false)};
    BOOST_REQUIRE(maximum_defined_shift);
    BOOST_CHECK_EQUAL(*maximum_defined_shift, hive.bee_min_cost);
}

BOOST_AUTO_TEST_CASE(createbees_cost_preserves_high_maza_money_range)
{
    Consensus::Params::Maza::HiveGate hive;
    hive.bee_min_difficulty = true;
    hive.bee_halving_interval = 210000;
    hive.bee_cost_factor = 100000000;
    hive.bee_min_cost = 30000000 * COIN;
    hive.contribution_factor = 10;

    const auto gross{CalculateHiveBctCost(hive, 100, 1, true)};
    BOOST_REQUIRE(gross);
    BOOST_CHECK_GT(*gross, MAX_MONEY);
    BOOST_CHECK_LE(*gross, maza::MAX_OUTPUT_TOTAL);

    const auto outputs{HiveBctOutputsForCost(*gross, true, hive.contribution_factor)};
    BOOST_REQUIRE(outputs);
    BOOST_CHECK_EQUAL(outputs->Total(), *gross);
    BOOST_CHECK_GT(outputs->bct + outputs->contribution, MAX_MONEY);
    BOOST_CHECK(HiveBctRequiredFunding(*gross, COIN));
}

BOOST_AUTO_TEST_CASE(createbees_cost_uses_parent_height_at_subsidy_boundary)
{
    Consensus::Params::Maza::HiveGate hive;
    hive.bee_min_difficulty = true;
    hive.bee_halving_interval = 1;
    hive.bee_cost_factor = 2500;
    hive.bee_min_cost = 1;

    constexpr int inclusion_height{11};
    const auto cost_height{LegacyHiveBctCostHeight(inclusion_height)};
    BOOST_REQUIRE(cost_height);
    BOOST_CHECK_EQUAL(*cost_height, inclusion_height - 1);
    const auto legacy_cost{CalculateHiveBctCost(hive, *cost_height, 1, false)};
    const auto inclusion_height_cost{CalculateHiveBctCost(hive, inclusion_height, 1, false)};
    BOOST_REQUIRE(legacy_cost);
    BOOST_REQUIRE(inclusion_height_cost);
    BOOST_CHECK_NE(*legacy_cost, *inclusion_height_cost);
    BOOST_CHECK(!LegacyHiveBctCostHeight(0));
}

BOOST_AUTO_TEST_CASE(network_hive_minotaurx_state_is_after_bct_block)
{
    const auto genesis_query_height{LegacyHiveNetworkMinotaurXStateHeight(0)};
    BOOST_REQUIRE(genesis_query_height);
    BOOST_CHECK_EQUAL(*genesis_query_height, 1);
    const auto query_height{LegacyHiveNetworkMinotaurXStateHeight(1234)};
    BOOST_REQUIRE(query_height);
    BOOST_CHECK_EQUAL(*query_height, 1235);
    BOOST_CHECK(!LegacyHiveNetworkMinotaurXStateHeight(-1));
    BOOST_CHECK(!LegacyHiveNetworkMinotaurXStateHeight(std::numeric_limits<int>::max()));
}

BOOST_AUTO_TEST_CASE(network_hive_honey_pot_preserves_full_amount_range)
{
    constexpr int lifespan_blocks{1000};
    constexpr CAmount hive_reward{30'000'000 * COIN};
    constexpr int typical_spacing{10};

    const CAmount honey_pot{CalculateHiveHoneyPot(lifespan_blocks, hive_reward, typical_spacing)};
    BOOST_CHECK_EQUAL(honey_pot, 3'000'000'000LL * COIN);
    BOOST_CHECK_GT(honey_pot, MAX_MONEY);

    BOOST_CHECK_EQUAL(CalculateHiveHoneyPot(0, hive_reward, typical_spacing), 0);
    BOOST_CHECK_EQUAL(CalculateHiveHoneyPot(lifespan_blocks, 0, typical_spacing), 0);
    BOOST_CHECK_EQUAL(CalculateHiveHoneyPot(lifespan_blocks, hive_reward, 0), 0);
    BOOST_CHECK_EQUAL(CalculateHiveHoneyPot(2, std::numeric_limits<CAmount>::max() / 2 + 1,
                                            typical_spacing), 0);
}

BOOST_AUTO_TEST_CASE(createbees_change_follows_consensus_outputs)
{
    // The BCT is vout 0 and the optional contribution is vout 1.  Change must
    // never be randomized before the consensus outputs, including a malformed
    // caller that reports zero recipients.
    BOOST_CHECK_EQUAL(HIVE_BCT_OUTPUT_INDEX, 0U);
    BOOST_CHECK_EQUAL(HIVE_CONTRIBUTION_OUTPUT_INDEX, 1U);
    BOOST_CHECK_EQUAL(HiveBctChangePosition(false), 1U);
    BOOST_CHECK_EQUAL(HiveBctChangePosition(true), 2U);
    BOOST_CHECK_EQUAL(HiveBctConsensusOutputCount(false), 1U);
    BOOST_CHECK_EQUAL(HiveBctConsensusOutputCount(true), 2U);

    // These are the positions CreateTransaction must reserve before it is
    // allowed to append wallet change.  Keep the assertion in the RPC suite
    // so a future recipient-vector change cannot silently move either output.
    const auto no_contribution_change = HiveBctChangePosition(false);
    const auto contribution_change = HiveBctChangePosition(true);
    BOOST_CHECK_EQUAL(no_contribution_change, HiveBctConsensusOutputCount(false));
    BOOST_CHECK_EQUAL(contribution_change, HiveBctConsensusOutputCount(true));
    BOOST_CHECK_LT(HIVE_BCT_OUTPUT_INDEX, no_contribution_change);
    BOOST_CHECK_LT(HIVE_BCT_OUTPUT_INDEX, contribution_change);
    BOOST_CHECK_LT(HIVE_CONTRIBUTION_OUTPUT_INDEX, contribution_change);
}

BOOST_AUTO_TEST_CASE(createbees_requires_funded_cost_plus_fee)
{
    BOOST_CHECK_EQUAL(*HiveBctRequiredFunding(1000, 25), 1025);
    BOOST_CHECK(!HiveBctRequiredFunding(-1, 25));
    BOOST_CHECK(!HiveBctRequiredFunding(1000, -1));
    BOOST_CHECK(!HiveBctRequiredFunding(maza::MAX_OUTPUT_TOTAL, 1));

    const auto values = HiveBctOutputsForCost(10000, true, 10);
    BOOST_REQUIRE(values);
    BOOST_CHECK_EQUAL(values->bct, 8500);
    BOOST_CHECK_EQUAL(values->contribution, 1500);
    BOOST_CHECK_EQUAL(values->Total(), 10000);
    BOOST_CHECK(!HiveBctOutputsForCost(100, true, 0));


    const auto no_contribution_values = HiveBctOutputsForCost(11111, false, 10);
    BOOST_REQUIRE(no_contribution_values);
    BOOST_CHECK_EQUAL(no_contribution_values->bct, 11111);
    BOOST_CHECK_EQUAL(no_contribution_values->contribution, 0);
    BOOST_CHECK_EQUAL(no_contribution_values->Total(), 11111);
}

BOOST_AUTO_TEST_CASE(createbees_assembled_output_values_and_scripts)
{
    const CScript bct{OP_1};
    CScript contribution{OP_RETURN};
    contribution << std::vector<unsigned char>{0x01};
    const CScript change{OP_2};

    const std::vector<CTxOut> with_contribution{
        CTxOut{900, bct}, CTxOut{100, contribution}, CTxOut{50, change}};
    BOOST_CHECK(HiveBctOutputLayoutMatches(with_contribution, bct, 900, true, contribution, 100));

    auto wrong_order = with_contribution;
    std::swap(wrong_order[0], wrong_order[2]);
    BOOST_CHECK(!HiveBctOutputLayoutMatches(wrong_order, bct, 900, true, contribution, 100));

    auto wrong_contribution = with_contribution;
    wrong_contribution[1].nValue = 99;
    BOOST_CHECK(!HiveBctOutputLayoutMatches(wrong_contribution, bct, 900, true, contribution, 100));

    BOOST_CHECK(HiveBctChangeOutputMatches(with_contribution, true, change));
    BOOST_CHECK(!HiveBctChangeOutputMatches(with_contribution, false, change));
    auto moved_change = with_contribution;
    std::swap(moved_change[1], moved_change[2]);
    BOOST_CHECK(!HiveBctChangeOutputMatches(moved_change, true, change));

    BOOST_CHECK(HiveBctTransactionLayoutMatches(with_contribution, bct, 900, true,
                                                contribution, 100, change));
    BOOST_CHECK(!HiveBctTransactionLayoutMatches(moved_change, bct, 900, true,
                                                 contribution, 100, change));
    BOOST_CHECK(HiveBctTransactionLayoutMatches(with_contribution, bct, 900, true,
                                                contribution, 100, std::nullopt));

    // createbees must preserve both wallet-selected destinations: the honey
    // script embedded in the BCT is vout 0 and the requested change follows
    // the consensus outputs.
    BOOST_CHECK(HiveBctSelectedOutputScriptsMatch(with_contribution, bct, true, change));
    BOOST_CHECK(!HiveBctSelectedOutputScriptsMatch(with_contribution, CScript{OP_2}, true, change));
    BOOST_CHECK(!HiveBctSelectedOutputScriptsMatch(with_contribution, bct, true, CScript{OP_3}));


    const auto built{BuildHiveBctConsensusOutputs(1000, true, 10, bct, contribution)};
    BOOST_REQUIRE(built);
    BOOST_REQUIRE_EQUAL(built->size(), 2U);
    BOOST_CHECK_EQUAL(built->at(0).value, 850);
    BOOST_CHECK(built->at(0).script == bct);
    BOOST_CHECK_EQUAL(built->at(1).value, 150);
    BOOST_CHECK(built->at(1).script == contribution);
    BOOST_CHECK(!BuildHiveBctConsensusOutputs(0, false, 10, bct, CScript{}));
    BOOST_CHECK(!BuildHiveBctConsensusOutputs(-1, false, 10, bct, CScript{}));
    BOOST_CHECK(!BuildHiveBctConsensusOutputs(1000, false, 0, bct, CScript{}));
    BOOST_CHECK(!BuildHiveBctConsensusOutputs(1000, false, 10, CScript{}, CScript{}));
    BOOST_CHECK(!BuildHiveBctConsensusOutputs(1000, true, 10, bct, CScript{}));
    const auto no_contribution{BuildHiveBctConsensusOutputs(1000, false, 10, bct, CScript{})};
    BOOST_REQUIRE(no_contribution);
    BOOST_REQUIRE_EQUAL(no_contribution->size(), 1U);
    BOOST_CHECK_EQUAL(no_contribution->front().value, 1000);
}

BOOST_AUTO_TEST_CASE(createbees_legacy_age_boundaries)
{
    const auto conflicted_depth{CalculateHiveBctAge(-1, 40, 100)};
    BOOST_CHECK(conflicted_depth.status == HiveBctAgeStatus::IMMATURE);
    BOOST_CHECK_EQUAL(conflicted_depth.blocks_left, 142);
    const auto testnet_at_threshold{CalculateHiveBctAge(40, 40, 100)};
    BOOST_CHECK(testnet_at_threshold.status == HiveBctAgeStatus::IMMATURE);
    BOOST_CHECK_EQUAL(testnet_at_threshold.blocks_left, 101);
    const auto testnet_first_mature{CalculateHiveBctAge(41, 40, 100)};
    BOOST_CHECK(testnet_first_mature.status == HiveBctAgeStatus::MATURE);
    BOOST_CHECK_EQUAL(testnet_first_mature.blocks_left, 100);
    const auto final_live{CalculateHiveBctAge(140, 40, 100)};
    BOOST_CHECK(final_live.status == HiveBctAgeStatus::MATURE);
    BOOST_CHECK_EQUAL(final_live.blocks_left, 1);
    const auto expired{CalculateHiveBctAge(141, 40, 100)};
    BOOST_CHECK(expired.status == HiveBctAgeStatus::EXPIRED);
    BOOST_CHECK_EQUAL(expired.blocks_left, 0);

    const auto zero_lifespan_boundary{CalculateHiveBctAge(1, 1, 0)};
    BOOST_CHECK(zero_lifespan_boundary.status == HiveBctAgeStatus::IMMATURE);
    BOOST_CHECK_EQUAL(zero_lifespan_boundary.blocks_left, 1);
    const auto zero_lifespan_expired{CalculateHiveBctAge(2, 1, 0)};
    BOOST_CHECK(zero_lifespan_expired.status == HiveBctAgeStatus::EXPIRED);
    BOOST_CHECK_EQUAL(zero_lifespan_expired.blocks_left, 0);

    const auto mainnet_at_threshold{CalculateHiveBctAge(720, 720, 10080)};
    BOOST_CHECK(mainnet_at_threshold.status == HiveBctAgeStatus::IMMATURE);
    BOOST_CHECK_EQUAL(mainnet_at_threshold.blocks_left, 10081);
    const auto mainnet_first_mature{CalculateHiveBctAge(721, 720, 10080)};
    BOOST_CHECK(mainnet_first_mature.status == HiveBctAgeStatus::MATURE);
    BOOST_CHECK_EQUAL(mainnet_first_mature.blocks_left, 10080);
    const auto mainnet_final_live{CalculateHiveBctAge(10800, 720, 10080)};
    BOOST_CHECK(mainnet_final_live.status == HiveBctAgeStatus::MATURE);
    BOOST_CHECK_EQUAL(mainnet_final_live.blocks_left, 1);
    const auto mainnet_expired{CalculateHiveBctAge(10801, 720, 10080)};
    BOOST_CHECK(mainnet_expired.status == HiveBctAgeStatus::EXPIRED);
    BOOST_CHECK_EQUAL(mainnet_expired.blocks_left, 0);
}

BOOST_AUTO_TEST_CASE(createbees_funded_wallet_selected_destinations)
{
    // Model the funded createbees boundary: the wallet must have enough input
    // value for the gross BCT cost plus fee, while preserving the selected
    // honey and change destinations in consensus order.
    constexpr CAmount gross_cost{11111};
    constexpr CAmount fee{25};
    const auto required = HiveBctRequiredFunding(gross_cost, fee);
    BOOST_REQUIRE(required);
    BOOST_CHECK_EQUAL(*required, gross_cost + fee);
    BOOST_CHECK(!HiveBctRequiredFunding(gross_cost, -1));
    BOOST_CHECK(!HiveBctRequiredFunding(maza::MAX_OUTPUT_TOTAL, 1));

    const CScript honey{OP_1};
    const CScript contribution{OP_RETURN};
    const CScript change{OP_2};
    const std::vector<CTxOut> funded_outputs{
        CTxOut{10000, honey}, CTxOut{1111, contribution}, CTxOut{250, change}};

    // The RPC result's committed BCT is vout 0; assert the concrete funded
    // transaction shape before the broader layout predicate is exercised.
    BOOST_CHECK_EQUAL(funded_outputs.front().nValue, 10000);
    BOOST_CHECK(funded_outputs.front().scriptPubKey == honey);
    BOOST_CHECK_EQUAL(funded_outputs.at(1).nValue, 1111);
    BOOST_CHECK(funded_outputs.at(1).scriptPubKey == contribution);

    BOOST_CHECK(HiveBctTransactionLayoutMatches(
        funded_outputs, honey, 10000, true, contribution, 1111, change));
    BOOST_CHECK(HiveBctSelectedOutputScriptsMatch(funded_outputs, honey, true, change));

    // Preserving the output positions is not sufficient if the contribution
    // value or script is altered.  The wallet boundary must reject a funded
    // transaction whose vout ordering looks correct but no longer matches the
    // consensus contribution contract.
    auto wrong_contribution_script = funded_outputs;
    wrong_contribution_script[1].scriptPubKey = CScript{OP_1};
    BOOST_CHECK(!HiveBctTransactionLayoutMatches(
        wrong_contribution_script, honey, 10000, true, contribution, 1111, change));
    auto wrong_contribution_value = funded_outputs;
    wrong_contribution_value[1].nValue += 1;
    BOOST_CHECK(!HiveBctTransactionLayoutMatches(
        wrong_contribution_value, honey, 10000, true, contribution, 1111, change));

    // A wallet-selected destination must not be allowed to move ahead of the
    // consensus outputs, even when the transaction is otherwise funded.
    const std::vector<CTxOut> moved_change{
        CTxOut{250, change}, CTxOut{10000, honey}, CTxOut{1111, contribution}};
    BOOST_CHECK(!HiveBctTransactionLayoutMatches(
        moved_change, honey, 10000, true, contribution, 1111, change));

    // The no-contribution form still has a positional BCT output and must
    // reject a transaction that only contains a wallet-selected change output.
    const std::vector<CTxOut> no_contribution{
        CTxOut{11111, honey}, CTxOut{250, change}};
    BOOST_CHECK(HiveBctTransactionLayoutMatches(
        no_contribution, honey, 11111, false, contribution, 0, change));
    const std::vector<CTxOut> change_only{CTxOut{250, change}};
    BOOST_CHECK(!HiveBctSelectedOutputScriptsMatch(change_only, honey, false, change));

    // The fee is funded by inputs, not by silently changing either consensus
    // output.  A transaction that preserves the scripts but changes the
    // contribution amount must still fail the complete production boundary.
    auto fee_paid_from_contribution = funded_outputs;
    fee_paid_from_contribution[1].nValue -= fee;
    BOOST_CHECK(!HiveBctTransactionLayoutMatches(
        fee_paid_from_contribution, honey, 10000, true, contribution, 1111, change));
}

BOOST_AUTO_TEST_CASE(getbctinfo_accounting_fixture)
{
    const CScript honey{OP_1};
    const CScript donation{OP_RETURN};
    const std::vector<CTxOut> outputs{
        CTxOut{9000, honey}, CTxOut{1000, donation}, CTxOut{250, CScript{OP_2}}};
    BOOST_CHECK(HiveBctOutputLayoutMatches(outputs, honey, 9000, true, donation, 1000));
    BOOST_CHECK_EQUAL(outputs[HIVE_BCT_OUTPUT_INDEX].nValue, 9000);
    BOOST_CHECK_EQUAL(outputs[HIVE_CONTRIBUTION_OUTPUT_INDEX].nValue, 1000);
    BOOST_CHECK(outputs[HIVE_CONTRIBUTION_OUTPUT_INDEX].scriptPubKey == donation);
    BOOST_CHECK(HiveBctChangeOutputMatches(outputs, true, CScript{OP_2}));
}

BOOST_AUTO_TEST_CASE(add_amount_in_money_range_uses_active_consensus_limit)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    BOOST_CHECK_EQUAL(max_money, maza::MAX_OUTPUT_TOTAL);

    CAmount total{max_money - 1};
    BOOST_CHECK(AddAmountInMoneyRange(total, 1));
    BOOST_CHECK_EQUAL(total, max_money);

    BOOST_CHECK(!AddAmountInMoneyRange(total, 1));
    BOOST_CHECK_EQUAL(total, max_money);

    CAmount invalid_total{0};
    BOOST_CHECK(!AddAmountInMoneyRange(invalid_total, -1));
    BOOST_CHECK_EQUAL(invalid_total, 0);

    CAmount negative_total{-1};
    BOOST_CHECK(!AddAmountInMoneyRange(negative_total, 1));
    BOOST_CHECK_EQUAL(negative_total, -1);
    CAmount over_range_total{max_money + 1};
    BOOST_CHECK(!AddAmountInMoneyRange(over_range_total, 0));
    BOOST_CHECK_EQUAL(over_range_total, max_money + 1);
}

BOOST_AUTO_TEST_CASE(simulated_transaction_output_total_uses_active_money_range)
{
    auto& consensus{const_cast<Consensus::Params&>(Params().GetConsensus())};
    struct RestoreMaxMoney {
        Consensus::Params& params;
        CAmount original;
        ~RestoreMaxMoney() { params.max_money = original; }
    } restore{consensus, consensus.max_money};
    consensus.max_money = 1'000'000;
    const CAmount max_money{consensus.max_money};
    CAmount output_total{0};
    BOOST_CHECK(AddAmountInMoneyRange(output_total, max_money));
    BOOST_CHECK_EQUAL(output_total, max_money);
    BOOST_CHECK(!AddAmountInMoneyRange(output_total, 1));
    BOOST_CHECK_EQUAL(output_total, max_money);

    CAmount output_total_with_invalid_value{0};
    BOOST_CHECK(AddAmountInMoneyRange(output_total_with_invalid_value, max_money - 1));
    BOOST_CHECK(!AddAmountInMoneyRange(output_total_with_invalid_value, 2));
    BOOST_CHECK_EQUAL(output_total_with_invalid_value, max_money - 1);
}

BOOST_AUTO_TEST_CASE(simulated_transaction_input_total_uses_active_money_range)
{
    auto& consensus{const_cast<Consensus::Params&>(Params().GetConsensus())};
    struct RestoreMaxMoney {
        Consensus::Params& params;
        CAmount original;
        ~RestoreMaxMoney() { params.max_money = original; }
    } restore{consensus, consensus.max_money};
    consensus.max_money = 1'000'000;
    const CAmount max_money{consensus.max_money};
    CAmount input_total{0};
    BOOST_CHECK(AddAmountInMoneyRange(input_total, max_money - 1));
    BOOST_CHECK(!AddAmountInMoneyRange(input_total, 2));
    BOOST_CHECK_EQUAL(input_total, max_money - 1);
}

BOOST_AUTO_TEST_CASE(simulated_transaction_input_tracks_raw_value_separately_from_wallet_debit)
{
    CAmount input_total{0};
    CAmount balance_change{0};
    BOOST_CHECK(wallet::AddSimulatedTransactionInput(input_total, balance_change, 2 * COIN, 0));
    BOOST_CHECK_EQUAL(input_total, 2 * COIN);
    BOOST_CHECK_EQUAL(balance_change, 0);

    const CAmount original_input_total{input_total};
    const CAmount original_balance_change{balance_change};
    BOOST_CHECK(!wallet::AddSimulatedTransactionInput(input_total, balance_change,
                                                      Params().GetConsensus().max_money + 1, 0));
    BOOST_CHECK_EQUAL(input_total, original_input_total);
    BOOST_CHECK_EQUAL(balance_change, original_balance_change);
}

BOOST_AUTO_TEST_CASE(add_hive_population_count_checks_integer_bounds)
{
    int total{std::numeric_limits<int>::max() - 2};
    BOOST_CHECK(AddHivePopulationCount(total, 2));
    BOOST_CHECK_EQUAL(total, std::numeric_limits<int>::max());
    BOOST_CHECK(!AddHivePopulationCount(total, 1));
    BOOST_CHECK_EQUAL(total, std::numeric_limits<int>::max());

    int invalid{-1};
    BOOST_CHECK(!AddHivePopulationCount(invalid, 1));
    BOOST_CHECK_EQUAL(invalid, -1);
    BOOST_CHECK(!AddHivePopulationCount(total, -1));
    BOOST_CHECK_EQUAL(total, std::numeric_limits<int>::max());
}

BOOST_AUTO_TEST_CASE(getbctinfo_reward_totals_use_active_money_range)
{
    auto& consensus{const_cast<Consensus::Params&>(Params().GetConsensus())};
    struct RestoreMaxMoney {
        Consensus::Params& params;
        CAmount original;
        ~RestoreMaxMoney() { params.max_money = original; }
    } restore{consensus, consensus.max_money};
    consensus.max_money = 1'000'000;
    const CAmount max_money{consensus.max_money};
    CAmount one_block_reward{0};
    BOOST_CHECK(AddAmountInMoneyRange(one_block_reward, max_money / 2));
    BOOST_CHECK(AddAmountInMoneyRange(one_block_reward, max_money - max_money / 2));
    BOOST_CHECK_EQUAL(one_block_reward, max_money);
    BOOST_CHECK(!AddAmountInMoneyRange(one_block_reward, 1));
    BOOST_CHECK_EQUAL(one_block_reward, max_money);

    CAmount lifetime_rewards{max_money - one_block_reward};
    BOOST_CHECK(AddAmountInMoneyRange(lifetime_rewards, one_block_reward));
    BOOST_CHECK_EQUAL(lifetime_rewards, max_money);
    BOOST_CHECK(!AddAmountInMoneyRange(lifetime_rewards, 1));
    BOOST_CHECK_EQUAL(lifetime_rewards, max_money);
}

BOOST_AUTO_TEST_CASE(getbctinfo_gross_bct_value_uses_active_money_range)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    CAmount gross{max_money - 1};
    BOOST_CHECK(AddAmountInMoneyRange(gross, 1));
    BOOST_CHECK_EQUAL(gross, max_money);
    BOOST_CHECK(!AddAmountInMoneyRange(gross, 1));
    BOOST_CHECK_EQUAL(gross, max_money);
}

BOOST_AUTO_TEST_CASE(getbctinfo_infers_exact_hive_bee_count)
{
    int bee_count{0};
    BOOST_CHECK(wallet::InferHiveBeeCount(420, 42, bee_count));
    BOOST_CHECK_EQUAL(bee_count, 10);
    BOOST_CHECK(wallet::InferHiveBeeCount(42'000'042, 42, bee_count));
    BOOST_CHECK_EQUAL(bee_count, 1'000'001);

    // Legacy 0.16.4 reports the integer quotient for an existing BCT rather
    // than requiring its gross amount to be an exact multiple of bee cost.
    BOOST_CHECK(wallet::InferHiveBeeCount(421, 42, bee_count));
    BOOST_CHECK_EQUAL(bee_count, 10);
    BOOST_CHECK(!wallet::InferHiveBeeCount(0, 42, bee_count));
    BOOST_CHECK(!wallet::InferHiveBeeCount(42, 0, bee_count));
    BOOST_CHECK(!wallet::InferHiveBeeCount(CAmount{std::numeric_limits<int>::max()} + 1, 1, bee_count));
    const CAmount max_money{Params().GetConsensus().max_money};
    BOOST_CHECK(!wallet::InferHiveBeeCount(max_money + 1, 1, bee_count));
    BOOST_CHECK(!wallet::InferHiveBeeCount(max_money, max_money + 1, bee_count));
    BOOST_CHECK_EQUAL(bee_count, 10);
    BOOST_CHECK(wallet::InferHiveBeeCount(max_money, max_money, bee_count));
    BOOST_CHECK_EQUAL(bee_count, 1);
}

BOOST_AUTO_TEST_CASE(sendall_fee_boundary_uses_active_money_range)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    CAmount effective{123};

    BOOST_CHECK(CalculateSendAllEffectiveValue(max_money, max_money - 10, 1, effective));
    BOOST_CHECK_EQUAL(effective, 9);
    BOOST_CHECK(CalculateSendAllEffectiveValue(max_money, max_money, 0, effective));
    BOOST_CHECK_EQUAL(effective, 0);
    BOOST_CHECK(CalculateSendAllEffectiveValue(max_money - 1, max_money, 0, effective));
    BOOST_CHECK_EQUAL(effective, 0);
    BOOST_CHECK(!CalculateSendAllEffectiveValue(max_money, max_money, 1, effective));
    BOOST_CHECK_EQUAL(effective, 0);
    BOOST_CHECK(CalculateSendAllEffectiveValue(max_money, max_money - 1, 1, effective));
    BOOST_CHECK_EQUAL(effective, 0);
    BOOST_CHECK(!CalculateSendAllEffectiveValue(max_money, max_money, 1, effective));
    BOOST_CHECK_EQUAL(effective, 0);
    CAmount unchanged{77};
    BOOST_CHECK(!CalculateSendAllEffectiveValue(max_money, -1, 0, unchanged));
    BOOST_CHECK_EQUAL(unchanged, 77);
    BOOST_CHECK(!CalculateSendAllEffectiveValue(max_money, 0, -1, unchanged));
    BOOST_CHECK_EQUAL(unchanged, 77);
}

BOOST_AUTO_TEST_CASE(sendall_remainder_shares_sum_to_active_money_cap)
{
    auto& consensus{const_cast<Consensus::Params&>(Params().GetConsensus())};
    struct RestoreMaxMoney {
        Consensus::Params& params;
        CAmount original;
        ~RestoreMaxMoney() { params.max_money = original; }
    } restore{consensus, consensus.max_money};
    consensus.max_money = 1'000'000;
    const CAmount max_money{consensus.max_money};
    CAmount total{0};
    for (size_t index{0}; index < 3; ++index) {
        CAmount share{0};
        BOOST_CHECK(CalculateSendAllRemainderShare(max_money, 3, index, share));
        BOOST_CHECK(AddAmountInMoneyRange(total, share));
    }
    BOOST_CHECK_EQUAL(total, max_money);

    CAmount explicit_and_dynamic_outputs{5};
    for (size_t index{0}; index < 3; ++index) {
        CAmount share{0};
        BOOST_CHECK(CalculateSendAllRemainderShare(max_money - 5, 3, index, share));
        BOOST_CHECK(AddAmountInMoneyRange(explicit_and_dynamic_outputs, share));
    }
    BOOST_CHECK_EQUAL(explicit_and_dynamic_outputs, max_money);
    BOOST_CHECK(!AddAmountInMoneyRange(explicit_and_dynamic_outputs, 1));
    BOOST_CHECK_EQUAL(explicit_and_dynamic_outputs, max_money);

    CAmount unchanged{17};
    BOOST_CHECK(!CalculateSendAllRemainderShare(max_money, 0, 0, unchanged));
    BOOST_CHECK_EQUAL(unchanged, 17);
    BOOST_CHECK(!CalculateSendAllRemainderShare(max_money, 3, 3, unchanged));
    BOOST_CHECK_EQUAL(unchanged, 17);
    // The RPC accepts a size_t count, but the helper divides in CAmount.
    // Reject counts that cannot be represented as an in-range Maza amount
    // before narrowing; the caller's output must remain unchanged.
    BOOST_CHECK(!CalculateSendAllRemainderShare(max_money, std::numeric_limits<size_t>::max(), 0, unchanged));
    BOOST_CHECK_EQUAL(unchanged, 17);
    BOOST_CHECK(!CalculateSendAllRemainderShare(max_money + 1, 3, 0, unchanged));
    BOOST_CHECK_EQUAL(unchanged, 17);
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet
