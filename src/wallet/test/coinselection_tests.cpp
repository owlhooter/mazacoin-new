// Copyright (c) 2024-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/amount.h>
#include <policy/policy.h>
#include <wallet/coinselection.h>
#include <wallet/test/wallet_test_fixture.h>

#include <boost/test/unit_test.hpp>

#include <memory>
#include <stdexcept>

namespace wallet {
BOOST_FIXTURE_TEST_SUITE(coinselection_tests, TestingSetup)

static int next_lock_time = 0;
static FastRandomContext default_rand;

static const int P2WPKH_INPUT_VSIZE = 68;
static const int P2WPKH_OUTPUT_VSIZE = 31;

/**
 * This set of feerates is used in the tests to test edge cases around the
 * default minimum feerate and other potential special cases:
 * - zero: 0 s/kvB
 * - minimum non-zero s/kvB: 1 s/kvB
 * - just below the new default minimum feerate: 99 s/kvB
 * - new default minimum feerate: 100 s/kvB
 * - old default minimum feerate: 1000 s/kvB
 * - a few non-round realistic feerates around default minimum feerate,
 * dust feerate, and default LTFRE: 315 s/kvB, 2345 s/kvB, and
 * 10'292 s/kvB
 * - a high feerate that has been exceeded occasionally: 59'764 s/kvB
 * - a huge feerate that is extremely uncommon: 1'500'000 s/kvB */
static const std::vector<int> FEERATES = {0, 1, 99, 100, 315, 1'000, 2'345, 10'292, 59'764, 1'500'000};

/** Default coin selection parameters allow us to only explicitly set
 * parameters when a diverging value is relevant in the context of a test,
 * without reiterating the defaults in every test. We use P2WPKH input and
 * output weights for the change weights. */
static CoinSelectionParams init_cs_params(int eff_feerate = 5000)
{
    CoinSelectionParams csp{
        /*rng_fast=*/default_rand,
        /*change_output_size=*/P2WPKH_OUTPUT_VSIZE,
        /*change_spend_size=*/P2WPKH_INPUT_VSIZE,
        /*min_change_target=*/50'000,
        /*effective_feerate=*/CFeeRate(eff_feerate),
        /*long_term_feerate=*/CFeeRate(10'000),
        /*discard_feerate=*/CFeeRate(3000),
        /*tx_noinputs_size=*/11 + P2WPKH_OUTPUT_VSIZE, //static header size + output size
        /*avoid_partial=*/false,
    };
    csp.m_change_fee = csp.m_effective_feerate.GetFee(csp.change_output_size); // 155 sats for default feerate of 5000 s/kvB
    csp.min_viable_change = /*204 sats=*/csp.m_discard_feerate.GetFee(csp.change_spend_size);
    csp.m_cost_of_change = csp.min_viable_change + csp.m_change_fee; // 204 + 155 sats for default feerate of 5000 s/kvB
    csp.m_subtract_fee_outputs = false;
    return csp;
}

static const CoinSelectionParams default_cs_params = init_cs_params();

/** Make one OutputGroup with a single UTXO that either has a given effective value (default) or a given amount (`is_eff_value = false`). */
static OutputGroup MakeCoin(const CAmount& amount, bool is_eff_value = true, CoinSelectionParams cs_params = default_cs_params, int custom_spending_vsize = P2WPKH_INPUT_VSIZE)
{
    // Always assume that we only have one input
    CMutableTransaction tx;
    tx.vout.resize(1);
    CAmount fees = cs_params.m_effective_feerate.GetFee(custom_spending_vsize);
    tx.vout[0].nValue = amount + int(is_eff_value) * fees;
    tx.nLockTime = next_lock_time++;        // so all transactions get different hashes
    OutputGroup group(cs_params);
    group.Insert(std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout.at(0), /*depth=*/1, /*input_bytes=*/custom_spending_vsize, /*solvable=*/true, /*safe=*/true, /*time=*/0, /*from_me=*/false, /*fees=*/fees), /*ancestors=*/0, /*cluster_count=*/0);
    return group;
}

/** Make multiple OutputGroups with the given values as their effective value */
static void AddCoins(std::vector<OutputGroup>& utxo_pool, std::vector<CAmount> coins, CoinSelectionParams cs_params = default_cs_params)
{
    for (CAmount c : coins) {
        utxo_pool.push_back(MakeCoin(c, true, cs_params));
    }
}

/** Make multiple coins that share the same effective value */
static void AddDuplicateCoins(std::vector<OutputGroup>& utxo_pool, int count, int amount, CoinSelectionParams cs_params = default_cs_params) {
    for (int i = 0 ; i < count; ++i) {
        utxo_pool.push_back(MakeCoin(amount, true, cs_params));
    }
}

/** Check if SelectionResult a is equivalent to SelectionResult b.
 * Two results are equivalent if they are composed of the same input values, even if they have different inputs (i.e., same value, different prevout) */
static bool HaveEquivalentValues(const SelectionResult& a, const SelectionResult& b)
{
    std::vector<CAmount> a_amts;
    std::vector<CAmount> b_amts;
    for (const auto& coin : a.GetInputSet()) {
        a_amts.push_back(coin->txout.nValue);
    }
    for (const auto& coin : b.GetInputSet()) {
        b_amts.push_back(coin->txout.nValue);
    }
    std::sort(a_amts.begin(), a_amts.end());
    std::sort(b_amts.begin(), b_amts.end());

    auto ret = std::mismatch(a_amts.begin(), a_amts.end(), b_amts.begin());
    return ret.first == a_amts.end() && ret.second == b_amts.end();
}

static std::string InputAmountsToString(const SelectionResult& selection)
{
    return "[" + util::Join(selection.GetInputSet(), " ", [](const auto& input){ return util::ToString(input->txout.nValue);}) + "]";
}

static void TestBnBSuccess(std::string test_title, std::vector<OutputGroup>& utxo_pool, const CAmount& selection_target, const std::vector<CAmount>& expected_input_amounts, size_t expected_attempts, const CoinSelectionParams& cs_params = default_cs_params, const int custom_spending_vsize = P2WPKH_INPUT_VSIZE, const int max_selection_weight = MAX_STANDARD_TX_WEIGHT)
{
    SelectionResult expected_result(CAmount(0), SelectionAlgorithm::BNB);
    CAmount expected_amount = 0;
    for (CAmount input_amount : expected_input_amounts) {
        OutputGroup group = MakeCoin(input_amount, true, cs_params, custom_spending_vsize);
        expected_amount += group.m_value;
        expected_result.AddInput(group);
    }

    const auto result = SelectCoinsBnB(utxo_pool, selection_target, /*cost_of_change=*/cs_params.m_cost_of_change, max_selection_weight);
    BOOST_CHECK_MESSAGE(result, "Falsy result in BnB-Success: " + test_title);
    BOOST_CHECK_MESSAGE(HaveEquivalentValues(expected_result, *result), strprintf("Result mismatch in BnB-Success: %s. Expected %s, but got %s", test_title, InputAmountsToString(expected_result), InputAmountsToString(*result)));
    BOOST_CHECK_MESSAGE(result->GetSelectedValue() == expected_amount, strprintf("Selected amount mismatch in BnB-Success: %s. Expected %d, but got %d", test_title, expected_amount, result->GetSelectedValue()));
    BOOST_CHECK_MESSAGE(result->GetWeight() <= max_selection_weight, strprintf("Selected weight is higher than permitted in BnB-Success: %s. Expected %d, but got %d", test_title, max_selection_weight, result->GetWeight()));
    BOOST_CHECK_MESSAGE(result->GetSelectionsEvaluated() == expected_attempts, strprintf("Unexpected number of attempts in BnB-Success: %s. Expected %i attempts, but got %i", test_title, expected_attempts, result->GetSelectionsEvaluated()));
}

static void TestBnBFail(std::string test_title, std::vector<OutputGroup>& utxo_pool, const CAmount& selection_target, const CoinSelectionParams& cs_params = default_cs_params, int max_selection_weight = MAX_STANDARD_TX_WEIGHT, const bool expect_max_weight_exceeded = false)
{
    const auto result = SelectCoinsBnB(utxo_pool, selection_target, /*cost_of_change=*/cs_params.m_cost_of_change, max_selection_weight);
    BOOST_CHECK_MESSAGE(!result, "BnB-Fail: " + test_title);
    bool max_weight_exceeded = util::ErrorString(result).original.find("The inputs size exceeds the maximum weight") != std::string::npos;
    BOOST_CHECK(expect_max_weight_exceeded == max_weight_exceeded);
}

BOOST_AUTO_TEST_CASE(bnb_test)
{
    for (int feerate : FEERATES) {
        std::vector<OutputGroup> utxo_pool;

        const CoinSelectionParams cs_params = init_cs_params(feerate);

        TestBnBFail("Empty UTXO pool", utxo_pool, /*selection_target=*/1 * CENT, cs_params);

        AddCoins(utxo_pool, {1 * CENT, 3 * CENT, 5 * CENT}, cs_params);

        // Simple success cases
        TestBnBSuccess("Select smallest UTXO", utxo_pool, /*selection_target=*/1 * CENT, /*expected_input_amounts=*/{1 * CENT}, /*expected_attempts=*/3, cs_params);
        TestBnBSuccess("Select middle UTXO", utxo_pool, /*selection_target=*/3 * CENT, /*expected_input_amounts=*/{3 * CENT}, /*expected_attempts=*/3, cs_params);
        TestBnBSuccess("Select biggest UTXO", utxo_pool, /*selection_target=*/5 * CENT, /*expected_input_amounts=*/{5 * CENT}, /*expected_attempts=*/2, cs_params);
        TestBnBSuccess("Select two UTXOs", utxo_pool, /*selection_target=*/4 * CENT, /*expected_input_amounts=*/{1 * CENT, 3 * CENT}, /*expected_attempts=*/4, cs_params);
        TestBnBSuccess("Select all UTXOs", utxo_pool, /*selection_target=*/9 * CENT, /*expected_input_amounts=*/{1 * CENT, 3 * CENT, 5 * CENT}, /*expected_attempts=*/5, cs_params);

        // BnB finds changeless solution while overshooting by up to cost_of_change
        TestBnBSuccess("Select upper bound", utxo_pool, /*selection_target=*/4 * CENT - cs_params.m_cost_of_change, /*expected_input_amounts=*/{1 * CENT, 3 * CENT}, /*expected_attempts=*/4, cs_params);

        // BnB fails to find changeless solution when overshooting by cost_of_change + 1 sat
        TestBnBFail("Overshoot upper bound", utxo_pool, /*selection_target=*/4 * CENT - cs_params.m_cost_of_change - 1, cs_params);

        TestBnBSuccess("Select max weight", utxo_pool, /*selection_target=*/4 * CENT, /*expected_input_amounts=*/{1 * CENT, 3 * CENT}, /*expected_attempts=*/4, cs_params, /*custom_spending_vsize=*/P2WPKH_INPUT_VSIZE, /*max_selection_weight=*/4 * 2 * P2WPKH_INPUT_VSIZE);

        TestBnBFail("Exceed max weight", utxo_pool, /*selection_target=*/4 * CENT, cs_params, /*max_selection_weight=*/4 * 2 * P2WPKH_INPUT_VSIZE - 1, /*expect_max_weight_exceeded=*/true);

        // Simple cases without BnB solution
        TestBnBFail("Smallest combination too big", utxo_pool, /*selection_target=*/0.5 * CENT, cs_params);
        TestBnBFail("No UTXO combination in target window", utxo_pool, /*selection_target=*/7 * CENT, cs_params);
        TestBnBFail("Select more than available", utxo_pool, /*selection_target=*/10 * CENT, cs_params);

        // Test skipping of equivalent input sets
        std::vector<OutputGroup> clone_pool;
        AddCoins(clone_pool, {2 * CENT, 7 * CENT, 7 * CENT}, cs_params);
        AddDuplicateCoins(clone_pool, /*count=*/50'000, /*amount=*/5 * CENT, cs_params);
        TestBnBSuccess("Skip equivalent input sets", clone_pool, /*selection_target=*/16 * CENT, /*expected_input_amounts=*/{2 * CENT, 7 * CENT, 7 * CENT}, /*expected_attempts=*/16, cs_params);

        /* Test BnB attempt limit (`TOTAL_TRIES`)
         *
         * Generally, on a diverse UTXO pool BnB will quickly pass over UTXOs bigger than the target and then start
         * combining small counts of UTXOs that in sum remain under the selection_target+cost_of_change. When there are
         * multiple UTXOs that have matching amount and cost, combinations with equivalent input sets are skipped. The
         * UTXO pool for this test is specifically crafted to create as much branching as possible. The selection target
         * is 8 CENT while all UTXOs are slightly bigger than 1 CENT. The smallest eight are 100,000…100,007 sats, while
         * the larger nine are 100,368…100,375 (i.e., 100,008…100,016 sats plus cost_of_change (359 sats)).
         *
         * Because BnB will only select input sets that fall between selection_target and selection_target +
         * cost_of_change, and the search traverses the UTXO pool from large to small amounts, the search will visit
         * every single combination of eight inputs. All except the last combination will overshoot by more than
         * cost_of_change on the eighth input, because the larger nine inputs each exceed 1 CENT by more than
         * cost_of_change. Only the last combination consisting of the eight smallest UTXOs falls into the target
         * window.
         */
        std::vector<OutputGroup> doppelganger_pool;
        std::vector<CAmount> doppelgangers;
        std::vector<CAmount> expected_inputs;
        for (int i = 0; i < 17; ++i) {
            if (i < 8) {
                // The eight smallest UTXOs can be combined to create expected_result
                doppelgangers.push_back(1 * CENT + i);
                expected_inputs.push_back(doppelgangers[i]);
            } else {
                // Any eight UTXOs including at least one UTXO with the added cost_of_change will exceed target window
                doppelgangers.push_back(1 * CENT + cs_params.m_cost_of_change + i);
            }
        }
        AddCoins(doppelganger_pool, doppelgangers, cs_params);
        // Among 17 unique UTXOs of similar effective value we will find a solution composed of the eight smallest UTXOs
        TestBnBSuccess("Combine smallest 8 of 17 unique UTXOs", doppelganger_pool, /*selection_target=*/8 * CENT, /*expected_input_amounts=*/expected_inputs, /*expected_attempts=*/51'765, cs_params);

        // Among up to 18 unique UTXOs of similar effective value we will find a solution composed of the eight smallest UTXOs
        AddCoins(doppelganger_pool, {1 * CENT + cs_params.m_cost_of_change + 17}, cs_params);
        TestBnBSuccess("Combine smallest 8 of 18 unique UTXOs", doppelganger_pool, /*selection_target=*/8 * CENT, /*expected_input_amounts=*/expected_inputs, /*expected_attempts=*/87'957, cs_params);

        // Starting with 19 unique UTXOs of similar effective value we will not find the solution due to exceeding the attempt limit
        AddCoins(doppelganger_pool, {1 * CENT + cs_params.m_cost_of_change + 18}, cs_params);
        TestBnBFail("Exhaust looking for smallest 8 of 19 unique UTXOs", doppelganger_pool, /*selection_target=*/8 * CENT, cs_params);
    }
}

BOOST_AUTO_TEST_CASE(bnb_exhaustion_with_solution_test)
{
    std::vector<OutputGroup> utxo_pool;
    utxo_pool.reserve(19);

    CAmount selection_target{800'000};
    // A hard case with no exact-match solution: BnB must still report that the algorithm did not complete once the
    // search is pushed into the attempt limit, even though it finds a solution within cost_of_change of the target.
    for (size_t i = 0; i < 19; ++i) {
        utxo_pool.push_back(MakeCoin(100'000 + i, /*is_eff_value=*/true, default_cs_params));
    }

    const auto result{SelectCoinsBnB(utxo_pool, selection_target, /*cost_of_change=*/default_cs_params.m_cost_of_change, MAX_STANDARD_TX_WEIGHT)};
    BOOST_CHECK_MESSAGE(result, "Falsy result in BnB-Success: Exhaust with early solution");
    BOOST_CHECK(result->GetSelectedEffectiveValue() > selection_target + 28);
    BOOST_CHECK_EQUAL(result->GetInputSet().size(), 8U);
    BOOST_CHECK_EQUAL(result->GetSelectionsEvaluated(), 100'000U);
    BOOST_CHECK(!result->GetAlgoCompleted());
}

BOOST_AUTO_TEST_CASE(maza_high_value_coin_selection_sentinels)
{
    constexpr CAmount high_value{30'000'000 * COIN};
    const CAmount effective{high_value - default_cs_params.m_effective_feerate.GetFee(P2WPKH_INPUT_VSIZE)};

    std::vector<OutputGroup> bnb_pool;
    AddCoins(bnb_pool, {effective});
    const auto bnb{SelectCoinsBnB(bnb_pool, effective, /*cost_of_change=*/0, MAX_STANDARD_TX_WEIGHT)};
    BOOST_REQUIRE_MESSAGE(bnb, "BnB must select a valid Maza UTXO above Bitcoin MAX_MONEY");
    BOOST_CHECK_EQUAL(bnb->GetSelectedEffectiveValue(), effective);

    std::vector<OutputGroup> grinder_pool;
    AddCoins(grinder_pool, {effective});
    const auto grinder{CoinGrinder(grinder_pool, effective - 1, /*change_target=*/1, MAX_STANDARD_TX_WEIGHT)};
    BOOST_REQUIRE_MESSAGE(grinder, "CoinGrinder must select a valid Maza UTXO above Bitcoin MAX_MONEY");
    BOOST_CHECK_EQUAL(grinder->GetSelectedEffectiveValue(), effective);
}

BOOST_AUTO_TEST_CASE(maza_bnb_total_wallet_value_can_exceed_money_range)
{
    constexpr CAmount high_value{30'000'000 * COIN};
    const CAmount effective{high_value - default_cs_params.m_effective_feerate.GetFee(P2WPKH_INPUT_VSIZE)};
    std::vector<OutputGroup> utxo_pool;
    AddCoins(utxo_pool, std::vector<CAmount>(81, effective)); // 2.43B MAZA effective total, above the 2.4B Maza money range.

    const auto result{SelectCoinsBnB(utxo_pool, effective, /*cost_of_change=*/0, MAX_STANDARD_TX_WEIGHT)};
    BOOST_REQUIRE_MESSAGE(result, "BnB should select an in-range UTXO even when total wallet value exceeds max_money");
    BOOST_CHECK_EQUAL(result->GetSelectedEffectiveValue(), effective);
    BOOST_CHECK_EQUAL(result->GetInputSet().size(), 1U);

    std::vector<OutputGroup> insufficient_pool;
    AddCoins(insufficient_pool, std::vector<CAmount>(80, effective));
    const auto insufficient{SelectCoinsBnB(insufficient_pool, Params().GetConsensus().max_money, /*cost_of_change=*/0, MAX_STANDARD_TX_WEIGHT)};
    BOOST_CHECK_MESSAGE(!insufficient, "Saturating lookahead must not claim funds when the capped total remains below target");
}

BOOST_AUTO_TEST_CASE(maza_bnb_over_max_pool_finds_exact_money_cap_subset)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    constexpr CAmount twenty_million{20'000'000 * COIN};
    constexpr CAmount thirty_million{30'000'000 * COIN};
    auto make_pool = [&] {
        return std::vector<OutputGroup>{MakeCoin(max_money - twenty_million, /*is_eff_value=*/false),
                                        MakeCoin(thirty_million, /*is_eff_value=*/false),
                                        MakeCoin(twenty_million, /*is_eff_value=*/false)};
    };
    auto utxo_pool{make_pool()};
    const CAmount exact_target{utxo_pool[0].GetSelectionAmount() + utxo_pool[2].GetSelectionAmount()};
    const int exact_subset_weight{utxo_pool[0].m_weight + utxo_pool[2].m_weight};

    const auto result{SelectCoinsBnB(utxo_pool, exact_target, /*cost_of_change=*/0, exact_subset_weight)};
    BOOST_REQUIRE_MESSAGE(result, "BnB should retain an exact-cap subset when another branch overshoots max_money");
    BOOST_CHECK_EQUAL(result->GetSelectedEffectiveValue(), exact_target);
    BOOST_CHECK_EQUAL(result->GetInputSet().size(), 2U);
    CAmount selected_value{0};
    for (const auto& coin : result->GetInputSet()) selected_value += coin->txout.nValue;
    BOOST_CHECK_EQUAL(selected_value, max_money);

    auto overweight_pool{make_pool()};
    const auto overweight{SelectCoinsBnB(overweight_pool, exact_target, /*cost_of_change=*/0,
                                          exact_subset_weight - 1)};
    BOOST_CHECK_MESSAGE(!overweight, "BnB must reject the exact-cap subset when its weight exceeds the limit by one");
}

BOOST_AUTO_TEST_CASE(maza_output_group_insert_enforces_money_cap_atomically)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    constexpr CAmount twenty_million{20'000'000 * COIN};
    auto lower{MakeCoin(max_money - twenty_million, /*is_eff_value=*/false)};
    auto cap_coin{MakeCoin(twenty_million, /*is_eff_value=*/false)};

    OutputGroup exact_cap{default_cs_params};
    exact_cap.Insert(lower.m_outputs.front(), /*ancestors=*/0, /*cluster_count=*/0);
    exact_cap.Insert(cap_coin.m_outputs.front(), /*ancestors=*/0, /*cluster_count=*/0);
    BOOST_CHECK_EQUAL(exact_cap.m_value, max_money);
    BOOST_CHECK_EQUAL(exact_cap.m_outputs.size(), 2U);

    auto over_cap_coin{MakeCoin(twenty_million + 1, /*is_eff_value=*/false)};
    OutputGroup rejected{default_cs_params};
    rejected.Insert(lower.m_outputs.front(), /*ancestors=*/0, /*cluster_count=*/0);
    const CAmount prior_effective_value{rejected.effective_value};
    const CAmount prior_fee{rejected.fee};
    const int prior_weight{rejected.m_weight};
    BOOST_CHECK_THROW(rejected.Insert(over_cap_coin.m_outputs.front(), /*ancestors=*/0, /*cluster_count=*/0), std::overflow_error);
    BOOST_CHECK_EQUAL(rejected.m_outputs.size(), 1U);
    BOOST_CHECK_EQUAL(rejected.m_value, max_money - twenty_million);
    BOOST_CHECK_EQUAL(rejected.effective_value, prior_effective_value);
    BOOST_CHECK_EQUAL(rejected.fee, prior_fee);
    BOOST_CHECK_EQUAL(rejected.m_weight, prior_weight);

    for (const CAmount invalid_output_value : {CAmount{-1}, max_money + 1}) {
        auto invalid_coin{MakeCoin(1, /*is_eff_value=*/false)};
        auto invalid_output{invalid_coin.m_outputs.front()};
        invalid_output->txout.nValue = invalid_output_value;
        OutputGroup invalid_group{default_cs_params};
        BOOST_CHECK_THROW(invalid_group.Insert(invalid_output, /*ancestors=*/0, /*cluster_count=*/0), std::overflow_error);
        BOOST_CHECK(invalid_group.m_outputs.empty());
        BOOST_CHECK_EQUAL(invalid_group.m_value, 0);
        BOOST_CHECK_EQUAL(invalid_group.effective_value, 0);
        BOOST_CHECK_EQUAL(invalid_group.fee, 0);
        BOOST_CHECK_EQUAL(invalid_group.m_weight, 0);
    }
}

BOOST_AUTO_TEST_CASE(maza_output_group_insert_enforces_fee_cap_atomically)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    const auto make_output = [](CAmount value, CAmount fee) {
        CMutableTransaction tx;
        tx.vout.resize(1);
        tx.vout.front().nValue = value;
        tx.nLockTime = next_lock_time++;
        return std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout.front(),
                                         /*depth=*/1, /*input_bytes=*/P2WPKH_INPUT_VSIZE,
                                         /*solvable=*/true, /*safe=*/true, /*time=*/0,
                                         /*from_me=*/false, fee);
    };
    constexpr CAmount each_value{500'000'000 * COIN};
    const CAmount each_fee{max_money / 3};
    OutputGroup group{default_cs_params};
    for (int i{0}; i < 3; ++i) group.Insert(make_output(each_value, each_fee), /*ancestors=*/0, /*cluster_count=*/0);
    BOOST_CHECK_EQUAL(group.fee, each_fee * 3);

    const size_t prior_output_count{group.m_outputs.size()};
    const CAmount prior_value{group.m_value};
    const CAmount prior_effective_value{group.effective_value};
    const CAmount prior_fee{group.fee};
    const int prior_weight{group.m_weight};
    BOOST_CHECK_THROW(group.Insert(make_output(0, max_money - each_fee * 3 + 1),
                                   /*ancestors=*/0, /*cluster_count=*/0), std::overflow_error);
    BOOST_CHECK_EQUAL(group.m_outputs.size(), prior_output_count);
    BOOST_CHECK_EQUAL(group.m_value, prior_value);
    BOOST_CHECK_EQUAL(group.effective_value, prior_effective_value);
    BOOST_CHECK_EQUAL(group.fee, prior_fee);
    BOOST_CHECK_EQUAL(group.m_weight, prior_weight);
}

BOOST_AUTO_TEST_CASE(maza_output_group_insert_enforces_long_term_fee_cap_atomically)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    const CAmount each_long_term_fee{max_money / 3};
    CoinSelectionParams cs_params{default_cs_params};
    cs_params.m_long_term_feerate = CFeeRate{each_long_term_fee};
    const auto make_output = [](CAmount value) {
        CMutableTransaction tx;
        tx.vout.resize(1);
        tx.vout.front().nValue = value;
        tx.nLockTime = next_lock_time++;
        return std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout.front(),
                                         /*depth=*/1, /*input_bytes=*/1000,
                                         /*solvable=*/true, /*safe=*/true, /*time=*/0,
                                         /*from_me=*/false, /*fees=*/0);
    };

    OutputGroup group{cs_params};
    for (int i{0}; i < 3; ++i) group.Insert(make_output(COIN), /*ancestors=*/0, /*cluster_count=*/0);
    BOOST_CHECK_EQUAL(group.long_term_fee, max_money);

    const size_t prior_output_count{group.m_outputs.size()};
    const CAmount prior_value{group.m_value};
    const CAmount prior_fee{group.long_term_fee};
    const int prior_weight{group.m_weight};
    BOOST_CHECK_THROW(group.Insert(make_output(0), /*ancestors=*/0, /*cluster_count=*/0), std::overflow_error);
    BOOST_CHECK_EQUAL(group.m_outputs.size(), prior_output_count);
    BOOST_CHECK_EQUAL(group.m_value, prior_value);
    BOOST_CHECK_EQUAL(group.long_term_fee, prior_fee);
    BOOST_CHECK_EQUAL(group.m_weight, prior_weight);
}

BOOST_AUTO_TEST_CASE(maza_output_group_insert_enforces_ancestor_bump_fee_cap_atomically)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    const CAmount each_fee{max_money / 6};
    const CAmount each_bump{max_money / 6};
    const auto make_output = [](CAmount value, CAmount fee, CAmount bump_fee) {
        CMutableTransaction tx;
        tx.vout.resize(1);
        tx.vout.front().nValue = value;
        tx.nLockTime = next_lock_time++;
        auto output{std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout.front(),
                                              /*depth=*/1, /*input_bytes=*/P2WPKH_INPUT_VSIZE,
                                              /*solvable=*/true, /*safe=*/true, /*time=*/0,
                                              /*from_me=*/false, fee)};
        output->ApplyBumpFee(bump_fee);
        return output;
    };

    OutputGroup group{default_cs_params};
    for (int i{0}; i < 3; ++i) {
        group.Insert(make_output(500'000'000 * COIN, each_fee, each_bump),
                     /*ancestors=*/0, /*cluster_count=*/0);
    }
    BOOST_CHECK_EQUAL(group.fee, max_money);

    const size_t prior_output_count{group.m_outputs.size()};
    const CAmount prior_value{group.m_value};
    const CAmount prior_effective_value{group.effective_value};
    const CAmount prior_fee{group.fee};
    const int prior_weight{group.m_weight};
    BOOST_CHECK_THROW(group.Insert(make_output(0, 1, 0), /*ancestors=*/0, /*cluster_count=*/0), std::overflow_error);
    BOOST_CHECK_EQUAL(group.m_outputs.size(), prior_output_count);
    BOOST_CHECK_EQUAL(group.m_value, prior_value);
    BOOST_CHECK_EQUAL(group.effective_value, prior_effective_value);
    BOOST_CHECK_EQUAL(group.fee, prior_fee);
    BOOST_CHECK_EQUAL(group.m_weight, prior_weight);
}

BOOST_AUTO_TEST_CASE(maza_coin_grinder_total_wallet_value_can_exceed_money_range)
{
    constexpr CAmount high_value{30'000'000 * COIN};
    const CAmount effective{high_value - default_cs_params.m_effective_feerate.GetFee(P2WPKH_INPUT_VSIZE)};
    std::vector<OutputGroup> utxo_pool;
    AddCoins(utxo_pool, std::vector<CAmount>(81, effective)); // 2.43B MAZA effective total.

    const auto result{CoinGrinder(utxo_pool, effective - 1, /*change_target=*/1, MAX_STANDARD_TX_WEIGHT)};
    BOOST_REQUIRE_MESSAGE(result, "CoinGrinder should select an in-range UTXO when total wallet value exceeds max_money");
    BOOST_CHECK_EQUAL(result->GetSelectedEffectiveValue(), effective);
    BOOST_CHECK_EQUAL(result->GetInputSet().size(), 1U);
}

BOOST_AUTO_TEST_CASE(maza_knapsack_total_wallet_value_can_exceed_money_range)
{
    constexpr CAmount high_value{30'000'000 * COIN};
    const CAmount effective{high_value - default_cs_params.m_effective_feerate.GetFee(P2WPKH_INPUT_VSIZE)};
    std::vector<OutputGroup> utxo_pool;
    AddCoins(utxo_pool, std::vector<CAmount>(81, effective)); // 2.43B MAZA effective total.

    const auto result{KnapsackSolver(utxo_pool, effective - 1, /*change_target=*/1,
                                     default_cs_params.rng_fast, MAX_STANDARD_TX_WEIGHT)};
    BOOST_REQUIRE_MESSAGE(result, "Knapsack should select an in-range UTXO when total wallet value exceeds max_money");
    BOOST_CHECK_EQUAL(result->GetSelectedEffectiveValue(), effective);
    BOOST_CHECK_EQUAL(result->GetInputSet().size(), 1U);
}

BOOST_AUTO_TEST_CASE(maza_knapsack_candidate_pool_over_max_keeps_valid_subset)
{
    constexpr CAmount high_value{30'000'000 * COIN};
    const CAmount effective{high_value - default_cs_params.m_effective_feerate.GetFee(P2WPKH_INPUT_VSIZE)};
    std::vector<OutputGroup> utxo_pool;
    AddCoins(utxo_pool, std::vector<CAmount>(81, effective));
    constexpr CAmount target{2'320'000'000LL * COIN};
    constexpr CAmount change_target{80'000'000LL * COIN};

    for (int attempt{0}; attempt < 5; ++attempt) {
        auto candidate_pool{utxo_pool};
        const auto result{KnapsackSolver(candidate_pool, target, change_target,
                                         default_cs_params.rng_fast, MAX_STANDARD_TX_WEIGHT)};
        BOOST_REQUIRE_MESSAGE(result, "Knapsack should find a valid sub-max subset in an over-max candidate pool");
        BOOST_CHECK_GE(result->GetSelectedEffectiveValue(), target);
        BOOST_CHECK_LE(result->GetSelectedEffectiveValue(), Params().GetConsensus().max_money);
    }

    std::vector<OutputGroup> insufficient_pool;
    AddCoins(insufficient_pool, std::vector<CAmount>(77, effective));
    const auto insufficient{KnapsackSolver(insufficient_pool, target, change_target,
                                           default_cs_params.rng_fast, MAX_STANDARD_TX_WEIGHT)};
    BOOST_CHECK_MESSAGE(!insufficient, "Saturated aggregate accounting must not invent funds below the target");
}

BOOST_AUTO_TEST_CASE(maza_srd_over_max_candidate_combination_keeps_valid_single_coin)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    constexpr CAmount small_coin{30'000'000 * COIN};
    const CAmount minimum_change_cost{CHANGE_LOWER + default_cs_params.m_change_fee};
    const CAmount target{max_money - small_coin + 10'000'000 * COIN - minimum_change_cost};
    const CAmount large_coin{max_money - small_coin + 10'000'000 * COIN};

    for (uint64_t seed{0}; seed < 20; ++seed) {
        std::vector<OutputGroup> utxo_pool;
        AddCoins(utxo_pool, {large_coin, small_coin});
        FastRandomContext rng{uint256{static_cast<unsigned char>(seed)}};
        const auto result{SelectCoinsSRD(utxo_pool, target, default_cs_params.m_change_fee,
                                         rng, MAX_STANDARD_TX_WEIGHT)};
        BOOST_REQUIRE_MESSAGE(result, "SRD must keep the valid large coin when another candidate would push the pair over max_money");
        BOOST_CHECK_EQUAL(result->GetInputSet().size(), 1U);
        BOOST_CHECK_EQUAL(result->GetSelectedEffectiveValue(), large_coin);
    }

    std::vector<OutputGroup> below_target_pool;
    AddCoins(below_target_pool, {30'000'000 * COIN, 40'000'000 * COIN});
    const CAmount below_target{80'000'000 * COIN - minimum_change_cost};
    FastRandomContext below_target_rng{uint256{0}};
    const auto below_target_result{SelectCoinsSRD(below_target_pool, below_target,
                                                  default_cs_params.m_change_fee,
                                                  below_target_rng, MAX_STANDARD_TX_WEIGHT)};
    BOOST_CHECK_MESSAGE(!below_target_result, "SRD must not invent value when the complete pool is below target");

    std::vector<OutputGroup> overweight_pool;
    AddCoins(overweight_pool, {large_coin});
    FastRandomContext overweight_rng{uint256{0}};
    const auto overweight_result{SelectCoinsSRD(overweight_pool, target,
                                                default_cs_params.m_change_fee,
                                                overweight_rng, 1)};
    BOOST_CHECK_MESSAGE(!overweight_result, "SRD must reject a target-reaching group above the weight limit");
}

BOOST_AUTO_TEST_CASE(bnb_feerate_sensitivity_test)
{
    // Create sets of UTXOs with the same effective amounts at different feerates (but different absolute amounts)
    std::vector<OutputGroup> low_feerate_pool; // 5 sat/vB (default, and lower than long_term_feerate of 10 sat/vB)
    AddCoins(low_feerate_pool, {2 * CENT, 3 * CENT, 5 * CENT, 10 * CENT});
    TestBnBSuccess("Select many inputs at low feerates", low_feerate_pool, /*selection_target=*/10 * CENT, /*expected_input_amounts=*/{2 * CENT, 3 * CENT, 5 * CENT}, /*expected_attempts=*/6);

    const CoinSelectionParams high_feerate_params = init_cs_params(/*eff_feerate=*/25'000);
    std::vector<OutputGroup> high_feerate_pool; // 25 sat/vB (greater than long_term_feerate of 10 sat/vB)
    AddCoins(high_feerate_pool, {2 * CENT, 3 * CENT, 5 * CENT, 10 * CENT}, high_feerate_params);
    TestBnBSuccess("Select one input at high feerates", high_feerate_pool, /*selection_target=*/10 * CENT, /*expected_input_amounts=*/{10 * CENT}, /*expected_attempts=*/5, high_feerate_params);

    // Add heavy inputs {6, 7} to existing {2, 3, 5, 10}
    low_feerate_pool.push_back(MakeCoin(6 * CENT, true, default_cs_params, /*custom_spending_vsize=*/500));
    low_feerate_pool.push_back(MakeCoin(7 * CENT, true, default_cs_params, /*custom_spending_vsize=*/500));
    TestBnBSuccess("Prefer two heavy inputs over two light inputs at low feerates", low_feerate_pool, /*selection_target=*/13 * CENT, /*expected_input_amounts=*/{6 * CENT, 7 * CENT}, /*expected_attempts=*/18, default_cs_params, /*custom_spending_vsize=*/500);

    high_feerate_pool.push_back(MakeCoin(6 * CENT, true, high_feerate_params, /*custom_spending_vsize=*/500));
    high_feerate_pool.push_back(MakeCoin(7 * CENT, true, high_feerate_params, /*custom_spending_vsize=*/500));
    TestBnBSuccess("Prefer two light inputs over two heavy inputs at high feerates", high_feerate_pool, /*selection_target=*/13 * CENT, /*expected_input_amounts=*/{3 * CENT, 10 * CENT}, /*expected_attempts=*/9, high_feerate_params);
}

static void TestSRDSuccess(std::string test_title, std::vector<OutputGroup>& utxo_pool, const CAmount& selection_target, const CoinSelectionParams& cs_params = default_cs_params, const int max_selection_weight = MAX_STANDARD_TX_WEIGHT)
{
    CAmount expected_min_amount = selection_target + cs_params.m_change_fee + CHANGE_LOWER;

    const auto result = SelectCoinsSRD(utxo_pool, selection_target, cs_params.m_change_fee, cs_params.rng_fast, max_selection_weight);
    BOOST_CHECK_MESSAGE(result, "Falsy result in SRD-Success: " + test_title);
    const CAmount selected_effective_value = result->GetSelectedEffectiveValue();
    BOOST_CHECK_MESSAGE(selected_effective_value >= expected_min_amount, strprintf("Selected effective value is lower than expected in SRD-Success: %s. Expected %d, but got %d", test_title, expected_min_amount, selected_effective_value));
    BOOST_CHECK_MESSAGE(result->GetWeight() <= max_selection_weight, strprintf("Selected weight is higher than permitted in SRD-Success: %s. Expected %d, but got %d", test_title, max_selection_weight, result->GetWeight()));
}

static void TestSRDFail(std::string test_title, std::vector<OutputGroup>& utxo_pool, const CAmount& selection_target, const CoinSelectionParams& cs_params = default_cs_params, int max_selection_weight = MAX_STANDARD_TX_WEIGHT, const bool expect_max_weight_exceeded = false)
{
    const auto result = SelectCoinsSRD(utxo_pool, selection_target, cs_params.m_change_fee, cs_params.rng_fast, max_selection_weight);
    BOOST_CHECK_MESSAGE(!result, "SRD-Fail: " + test_title);
    bool max_weight_exceeded = util::ErrorString(result).original.find("The inputs size exceeds the maximum weight") != std::string::npos;
    BOOST_CHECK(expect_max_weight_exceeded == max_weight_exceeded);
}

BOOST_AUTO_TEST_CASE(srd_test)
{
    for (int feerate : FEERATES) {
        std::vector<OutputGroup> utxo_pool;

        const CoinSelectionParams cs_params = init_cs_params(feerate);

        TestSRDFail("Empty UTXO pool", utxo_pool, /*selection_target=*/1 * CENT, cs_params);

        AddCoins(utxo_pool, {1 * CENT, 3 * CENT, 5 * CENT}, cs_params);

        TestSRDSuccess("Select 21k sats", utxo_pool, /*selection_target=*/21'000, cs_params);
        TestSRDSuccess("Select 1 CENT", utxo_pool, /*selection_target=*/1 * CENT, cs_params);
        TestSRDSuccess("Select 3.125 CENT", utxo_pool, /*selection_target=*/3'125'000, cs_params);
        TestSRDSuccess("Select 4 CENT", utxo_pool, /*selection_target=*/4 * CENT, cs_params);
        TestSRDSuccess("Select 7 CENT", utxo_pool, /*selection_target=*/7 * CENT, cs_params);

        // The minimum change amount for SRD is the feerate dependent `change_fee` plus CHANGE_LOWER
        TestSRDSuccess("Create minimum change", utxo_pool, /*selection_target=*/9 * CENT - cs_params.m_change_fee - CHANGE_LOWER, cs_params);
        TestSRDFail("Undershoot minimum change by one sat", utxo_pool, /*selection_target=*/9 * CENT - cs_params.m_change_fee - CHANGE_LOWER + 1, cs_params);
        TestSRDFail("Spend more than available", utxo_pool, /*selection_target=*/9 * CENT + 1, cs_params);
        TestSRDFail("Spend everything", utxo_pool, /*selection_target=*/9 * CENT, cs_params);

        AddDuplicateCoins(utxo_pool, /*count=*/100, /*amount=*/5 * CENT, cs_params);
        AddDuplicateCoins(utxo_pool, /*count=*/3, /*amount=*/7 * CENT, cs_params);
        TestSRDSuccess("Select most valuable UTXOs for acceptable weight", utxo_pool, /*selection_target=*/20 * CENT, cs_params, /*max_selection_weight=*/4 * 4 * (P2WPKH_INPUT_VSIZE - 1 ));
        TestSRDFail("No acceptable weight possible", utxo_pool, /*selection_target=*/25 * CENT, cs_params, /*max_selection_weight=*/4 * 3 * P2WPKH_INPUT_VSIZE, /*expect_max_weight_exceeded=*/true);

        // Create UTXO pool with UTXOs of same effective value but different weights
        std::vector<OutputGroup> mixed_weight_pool;
        AddDuplicateCoins(mixed_weight_pool, /*count=*/100, /*amount=*/5 * CENT, cs_params);
        mixed_weight_pool.push_back(MakeCoin(5 * CENT, true, cs_params, /*custom_spending_vsize=*/P2WPKH_INPUT_VSIZE - 1));
        TestSRDSuccess("Tie-break same effective value with lower weight", utxo_pool, /*selection_target=*/9 * CENT, cs_params,
        /*max_selection_weight=*/4 * 3 * (P2WPKH_INPUT_VSIZE - 1));
    }
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet
