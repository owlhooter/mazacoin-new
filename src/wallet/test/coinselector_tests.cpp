// Copyright (c) 2017-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/amount.h>
#include <kernel/mempool_removal_reason.h>
#include <node/context.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <random.h>
#include <test/util/common.h>
#include <test/util/setup_common.h>
#include <test/util/txmempool.h>
#include <util/translation.h>
#include <wallet/coincontrol.h>
#include <wallet/coinselection.h>
#include <wallet/spend.h>
#include <wallet/test/util.h>
#include <wallet/test/wallet_test_fixture.h>
#include <wallet/wallet.h>

#include <algorithm>
#include <boost/test/unit_test.hpp>
#include <limits>
#include <random>

namespace wallet {
BOOST_FIXTURE_TEST_SUITE(coinselector_tests, WalletTestingSetup)

BOOST_AUTO_TEST_CASE(generate_change_target_stays_in_active_money_range)
{
    auto& consensus{const_cast<Consensus::Params&>(Params().GetConsensus())};
    struct RestoreMaxMoney {
        Consensus::Params& params;
        CAmount original;
        ~RestoreMaxMoney() { params.max_money = original; }
    } restore{consensus, consensus.max_money};
    consensus.max_money = 1'000'000;
    const CAmount max_money{consensus.max_money};
    FastRandomContext rng;
    const auto large_payment_target{GenerateChangeTarget(max_money, 0, rng)};
    BOOST_REQUIRE(large_payment_target);
    BOOST_CHECK_GE(*large_payment_target, CHANGE_LOWER);
    BOOST_CHECK_LT(*large_payment_target, CHANGE_UPPER);
    BOOST_CHECK(!GenerateChangeTarget(CHANGE_LOWER, max_money, rng));
    BOOST_CHECK(!GenerateChangeTarget(max_money + 1, 0, rng));
}

// how many times to run all the tests to have a chance to catch errors that only show up with particular random shuffles
#define RUN_TESTS 100

// some tests fail 1% of the time due to bad luck.
// we repeat those tests this many times and only complain if all iterations of the test fail
#define RANDOM_REPEATS 5

static const CoinEligibilityFilter filter_standard(1, 6, 0);
static const CoinEligibilityFilter filter_confirmed(1, 1, 0);
static const CoinEligibilityFilter filter_standard_extra(6, 6, 0);
static int nextLockTime = 0;

static void add_coin(const CAmount& nValue, int nInput, SelectionResult& result)
{
    CMutableTransaction tx;
    tx.vout.resize(nInput + 1);
    tx.vout[nInput].nValue = nValue;
    tx.nLockTime = nextLockTime++;        // so all transactions get different hashes
    COutput output(COutPoint(tx.GetHash(), nInput), tx.vout.at(nInput), /*depth=*/1, /*input_bytes=*/-1, /*solvable=*/true, /*safe=*/true, /*time=*/0, /*from_me=*/false, /*fees=*/ 0);
    OutputGroup group;
    group.Insert(std::make_shared<COutput>(output), /*ancestors=*/ 0, /*cluster_count=*/ 0);
    result.AddInput(group);
}

static void add_coin(const CAmount& nValue, int nInput, SelectionResult& result, CAmount fee, CAmount long_term_fee)
{
    CMutableTransaction tx;
    tx.vout.resize(nInput + 1);
    tx.vout[nInput].nValue = nValue;
    tx.nLockTime = nextLockTime++;        // so all transactions get different hashes
    std::shared_ptr<COutput> coin = std::make_shared<COutput>(COutPoint(tx.GetHash(), nInput), tx.vout.at(nInput), /*depth=*/1, /*input_bytes=*/148, /*solvable=*/true, /*safe=*/true, /*time=*/0, /*from_me=*/false, fee);
    OutputGroup group;
    group.Insert(coin, /*ancestors=*/ 0, /*cluster_count=*/ 0);
    coin->long_term_fee = long_term_fee; // group.Insert() will modify long_term_fee, so we need to set it afterwards
    result.AddInput(group);
}

static void add_coin(CoinsResult& available_coins, CWallet& wallet, const CAmount& nValue, CFeeRate feerate = CFeeRate(0), int nAge = 6*24, bool fIsFromMe = false, int nInput =0, bool spendable = false, int custom_size = 0)
{
    CMutableTransaction tx;
    tx.nLockTime = nextLockTime++;        // so all transactions get different hashes
    tx.vout.resize(nInput + 1);
    tx.vout[nInput].nValue = nValue;
    if (spendable) {
        tx.vout[nInput].scriptPubKey = GetScriptForDestination(*Assert(wallet.GetNewDestination(OutputType::BECH32, "")));
    }
    Txid txid = tx.GetHash();

    LOCK(wallet.cs_wallet);
    auto ret = wallet.mapWallet.emplace(std::piecewise_construct, std::forward_as_tuple(txid), std::forward_as_tuple(MakeTransactionRef(std::move(tx)), TxStateInactive{}));
    assert(ret.second);
    CWalletTx& wtx = (*ret.first).second;
    const auto& txout = wtx.GetTx()->vout.at(nInput);
    available_coins.Add(OutputType::BECH32, {COutPoint(wtx.GetHash(), nInput), txout, nAge, custom_size == 0 ? CalculateMaximumSignedInputSize(txout, &wallet, /*coin_control=*/nullptr) : custom_size, /*solvable=*/true, /*safe=*/true, wtx.GetTxTime(), fIsFromMe, feerate});
}

// Helpers
std::optional<SelectionResult> KnapsackSolver(std::vector<OutputGroup>& groups, const CAmount& nTargetValue,
                                              CAmount change_target, FastRandomContext& rng)
{
    auto res{KnapsackSolver(groups, nTargetValue, change_target, rng, MAX_STANDARD_TX_WEIGHT)};
    return res ? std::optional<SelectionResult>(*res) : std::nullopt;
}

std::optional<SelectionResult> SelectCoinsBnB(std::vector<OutputGroup>& utxo_pool, const CAmount& selection_target, const CAmount& cost_of_change)
{
    auto res{SelectCoinsBnB(utxo_pool, selection_target, cost_of_change, MAX_STANDARD_TX_WEIGHT)};
    return res ? std::optional<SelectionResult>(*res) : std::nullopt;
}

/** Check if SelectionResult a is equivalent to SelectionResult b.
 * Equivalent means same input values, but maybe different inputs (i.e. same value, different prevout) */
static bool EquivalentResult(const SelectionResult& a, const SelectionResult& b)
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

    std::pair<std::vector<CAmount>::iterator, std::vector<CAmount>::iterator> ret = std::mismatch(a_amts.begin(), a_amts.end(), b_amts.begin());
    return ret.first == a_amts.end() && ret.second == b_amts.end();
}

/** Check if this selection is equal to another one. Equal means same inputs (i.e same value and prevout) */
static bool EqualResult(const SelectionResult& a, const SelectionResult& b)
{
    std::pair<OutputSet::iterator, OutputSet::iterator> ret = std::mismatch(a.GetInputSet().begin(), a.GetInputSet().end(), b.GetInputSet().begin(),
        [](const std::shared_ptr<COutput>& a, const std::shared_ptr<COutput>& b) {
            return a->outpoint == b->outpoint;
        });
    return ret.first == a.GetInputSet().end() && ret.second == b.GetInputSet().end();
}

inline std::vector<OutputGroup>& GroupCoins(const std::vector<COutput>& available_coins, bool subtract_fee_outputs = false)
{
    static std::vector<OutputGroup> static_groups;
    static_groups.clear();
    for (auto& coin : available_coins) {
        static_groups.emplace_back();
        OutputGroup& group = static_groups.back();
        group.Insert(std::make_shared<COutput>(coin), /*ancestors=*/ 0, /*cluster_count=*/ 0);
        group.m_subtract_fee_outputs = subtract_fee_outputs;
    }
    return static_groups;
}

inline std::vector<OutputGroup>& KnapsackGroupOutputs(const CoinsResult& available_coins, CWallet& wallet, const CoinEligibilityFilter& filter)
{
    FastRandomContext rand{};
    CoinSelectionParams coin_selection_params{
        rand,
        /*change_output_size=*/ 0,
        /*change_spend_size=*/ 0,
        /*min_change_target=*/ CENT,
        /*effective_feerate=*/ CFeeRate(0),
        /*long_term_feerate=*/ CFeeRate(0),
        /*discard_feerate=*/ CFeeRate(0),
        /*tx_noinputs_size=*/ 0,
        /*avoid_partial=*/ false,
    };
    static OutputGroupTypeMap static_groups;
    static_groups = GroupOutputs(wallet, available_coins, coin_selection_params, {{filter}})[filter];
    return static_groups.all_groups.mixed_group;
}

static std::unique_ptr<CWallet> NewWallet(const node::NodeContext& m_node, const std::string& wallet_name = "")
{
    std::unique_ptr<CWallet> wallet = std::make_unique<CWallet>(m_node.chain.get(), wallet_name, CreateMockableWalletDatabase());
    LOCK(wallet->cs_wallet);
    wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    wallet->SetupDescriptorScriptPubKeyMans();
    return wallet;
}

// Branch and bound coin selection tests
BOOST_AUTO_TEST_CASE(bnb_search_test)
{
    FastRandomContext rand{};
    // Setup
    SelectionResult expected_result(CAmount(0), SelectionAlgorithm::BNB);
    size_t expected_attempts;

    ////////////////////
    // Behavior tests //
    ////////////////////

    // Make sure that effective value is working in AttemptSelection when BnB is used
    CoinSelectionParams coin_selection_params_bnb{
        rand,
        /*change_output_size=*/ 31,
        /*change_spend_size=*/ 68,
        /*min_change_target=*/ 0,
        /*effective_feerate=*/ CFeeRate(3000),
        /*long_term_feerate=*/ CFeeRate(1000),
        /*discard_feerate=*/ CFeeRate(1000),
        /*tx_noinputs_size=*/ 0,
        /*avoid_partial=*/ false,
    };
    coin_selection_params_bnb.m_change_fee = coin_selection_params_bnb.m_effective_feerate.GetFee(coin_selection_params_bnb.change_output_size);
    coin_selection_params_bnb.m_cost_of_change = coin_selection_params_bnb.m_effective_feerate.GetFee(coin_selection_params_bnb.change_spend_size) + coin_selection_params_bnb.m_change_fee;
    coin_selection_params_bnb.min_viable_change = coin_selection_params_bnb.m_effective_feerate.GetFee(coin_selection_params_bnb.change_spend_size);

    {
        std::unique_ptr<CWallet> wallet = NewWallet(m_node);

        CoinsResult available_coins;

        add_coin(available_coins, *wallet, 1, coin_selection_params_bnb.m_effective_feerate);
        available_coins.All().at(0).input_bytes = 40; // Make sure that it has a negative effective value. The next check should assert if this somehow got through. Otherwise it will fail
        BOOST_CHECK(!SelectCoinsBnB(GroupCoins(available_coins.All()), 1 * CENT, coin_selection_params_bnb.m_cost_of_change));

        // Test fees subtracted from output:
        available_coins = {};
        add_coin(available_coins, *wallet, 1 * CENT, coin_selection_params_bnb.m_effective_feerate);
        available_coins.All().at(0).input_bytes = 40;
        const auto result9 = SelectCoinsBnB(GroupCoins(available_coins.All()), 1 * CENT, coin_selection_params_bnb.m_cost_of_change);
        BOOST_CHECK(result9);
        BOOST_CHECK_EQUAL(result9->GetSelectedValue(), 1 * CENT);
        expected_attempts = 1;
        BOOST_CHECK_MESSAGE(result9->GetSelectionsEvaluated() == expected_attempts, strprintf("Expected %i attempts, but got %i", expected_attempts, result9->GetSelectionsEvaluated()));
    }

    {
        std::unique_ptr<CWallet> wallet = NewWallet(m_node);

        CoinsResult available_coins;

        coin_selection_params_bnb.m_effective_feerate = CFeeRate(0);
        add_coin(available_coins, *wallet, 5 * CENT, coin_selection_params_bnb.m_effective_feerate, 6 * 24, false, 0, true);
        add_coin(available_coins, *wallet, 3 * CENT, coin_selection_params_bnb.m_effective_feerate, 6 * 24, false, 0, true);
        add_coin(available_coins, *wallet, 2 * CENT, coin_selection_params_bnb.m_effective_feerate, 6 * 24, false, 0, true);
        CCoinControl coin_control;
        coin_control.m_allow_other_inputs = true;
        COutput select_coin = available_coins.All().at(0);
        coin_control.Select(select_coin.outpoint);
        CoinsResult selected_input;
        selected_input.Add(OutputType::BECH32, select_coin);
        available_coins.Erase({available_coins.coins[OutputType::BECH32].begin()->outpoint});

        LOCK(wallet->cs_wallet);
        const auto result10 = SelectCoins(*wallet, available_coins, selected_input, 10 * CENT, coin_control, coin_selection_params_bnb);
        BOOST_CHECK(result10);
        expected_attempts = 3;
        BOOST_CHECK_MESSAGE(result10->GetSelectionsEvaluated() == expected_attempts, strprintf("Expected %i attempts, but got %i", expected_attempts, result10->GetSelectionsEvaluated()));
    }
    {
        std::unique_ptr<CWallet> wallet = NewWallet(m_node);
        LOCK(wallet->cs_wallet); // Every 'SelectCoins' call requires it

        CoinsResult available_coins;

        // pre selected coin should be selected even if disadvantageous
        coin_selection_params_bnb.m_effective_feerate = CFeeRate(5000);
        coin_selection_params_bnb.m_long_term_feerate = CFeeRate(3000);

        // Add selectable outputs, increasing their raw amounts by their input fee to make the effective value equal to the raw amount
        CAmount input_fee = coin_selection_params_bnb.m_effective_feerate.GetFee(/*virtual_bytes=*/68); // bech32 input size (default test output type)
        add_coin(available_coins, *wallet, 10 * CENT + input_fee, coin_selection_params_bnb.m_effective_feerate, 6 * 24, false, 0, true);
        add_coin(available_coins, *wallet, 9 * CENT + input_fee, coin_selection_params_bnb.m_effective_feerate, 6 * 24, false, 0, true);
        add_coin(available_coins, *wallet, 1 * CENT + input_fee, coin_selection_params_bnb.m_effective_feerate, 6 * 24, false, 0, true);

        expected_result.Clear();
        add_coin(9 * CENT + input_fee, 2, expected_result);
        add_coin(1 * CENT + input_fee, 2, expected_result);
        CCoinControl coin_control;
        coin_control.m_allow_other_inputs = true;
        COutput select_coin = available_coins.All().at(1); // pre select 9 coin
        coin_control.Select(select_coin.outpoint);
        CoinsResult selected_input;
        selected_input.Add(OutputType::BECH32, select_coin);
        available_coins.Erase({(++available_coins.coins[OutputType::BECH32].begin())->outpoint});
        const auto result13 = SelectCoins(*wallet, available_coins, selected_input, 10 * CENT, coin_control, coin_selection_params_bnb);
        BOOST_CHECK(EquivalentResult(expected_result, *result13));
        expected_attempts = 2;
        BOOST_CHECK_MESSAGE(result13->GetSelectionsEvaluated() == expected_attempts, strprintf("Expected %i attempts, but got %i", expected_attempts, result13->GetSelectionsEvaluated()));
    }

    {
        // Test bnb max weight exceeded
        // Inputs set [10, 9, 8, 5, 3, 1], Selection Target = 16 and coin 5 exceeding the max weight.

        std::unique_ptr<CWallet> wallet = NewWallet(m_node);

        CoinsResult available_coins;
        add_coin(available_coins, *wallet, 10 * CENT, coin_selection_params_bnb.m_effective_feerate, 6 * 24, false, 0, true);
        add_coin(available_coins, *wallet, 9 * CENT, coin_selection_params_bnb.m_effective_feerate, 6 * 24, false, 0, true);
        add_coin(available_coins, *wallet, 8 * CENT, coin_selection_params_bnb.m_effective_feerate, 6 * 24, false, 0, true);
        add_coin(available_coins, *wallet, 5 * CENT, coin_selection_params_bnb.m_effective_feerate, 6 * 24, false, 0, true, /*custom_size=*/MAX_STANDARD_TX_WEIGHT);
        add_coin(available_coins, *wallet, 3 * CENT, coin_selection_params_bnb.m_effective_feerate, 6 * 24, false, 0, true);
        add_coin(available_coins, *wallet, 1 * CENT, coin_selection_params_bnb.m_effective_feerate, 6 * 24, false, 0, true);

        CAmount selection_target = 16 * CENT;
        const auto& no_res = SelectCoinsBnB(GroupCoins(available_coins.All(), /*subtract_fee_outputs=*/true),
                                            selection_target, /*cost_of_change=*/0, MAX_STANDARD_TX_WEIGHT);
        BOOST_REQUIRE(!no_res);
        BOOST_CHECK(util::ErrorString(no_res).original.find("The inputs size exceeds the maximum weight") != std::string::npos);

        // Now add same coin value with a good size and check that it gets selected
        add_coin(available_coins, *wallet, 5 * CENT, coin_selection_params_bnb.m_effective_feerate, 6 * 24, false, 0, true);
        const auto& res = SelectCoinsBnB(GroupCoins(available_coins.All(), /*subtract_fee_outputs=*/true), selection_target, /*cost_of_change=*/0);

        expected_result.Clear();
        add_coin(8 * CENT, 2, expected_result);
        add_coin(5 * CENT, 2, expected_result);
        add_coin(3 * CENT, 2, expected_result);
        BOOST_CHECK(EquivalentResult(expected_result, *res));
        expected_attempts = 22;
        BOOST_CHECK_MESSAGE(res->GetSelectionsEvaluated() == expected_attempts, strprintf("Expected %i attempts, but got %i", expected_attempts, res->GetSelectionsEvaluated()));
    }
}

BOOST_AUTO_TEST_CASE(coins_result_enforces_active_money_range)
{
    auto wallet = NewWallet(m_node);
    CoinsResult available_coins;
    const CAmount max_money{Params().GetConsensus().max_money};

    add_coin(available_coins, *wallet, max_money);
    BOOST_CHECK_EQUAL(available_coins.GetTotalAmount(), max_money);
    BOOST_CHECK_THROW(add_coin(available_coins, *wallet, 1), std::overflow_error);
    BOOST_CHECK_EQUAL(available_coins.GetTotalAmount(), max_money);
    BOOST_CHECK_EQUAL(available_coins.Size(), 1U);
}

BOOST_AUTO_TEST_CASE(coins_result_rejects_out_of_range_effective_total)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    auto make_output = [](int locktime, CAmount value, CAmount fee) {
        CMutableTransaction tx;
        tx.nLockTime = locktime;
        tx.vout.emplace_back(value, CScript{});
        return COutput{COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, fee};
    };

    CoinsResult coins;
    coins.Add(OutputType::BECH32, make_output(1701, 0, max_money));
    BOOST_CHECK_EQUAL(coins.GetEffectiveTotalAmount().value(), -max_money);
    BOOST_CHECK_THROW(coins.Add(OutputType::BECH32, make_output(1702, 0, 1)), std::overflow_error);
    BOOST_CHECK_EQUAL(coins.Size(), 1U);
    BOOST_CHECK_EQUAL(coins.GetTotalAmount(), 0);
    BOOST_CHECK_EQUAL(coins.GetEffectiveTotalAmount().value(), -max_money);
}

BOOST_AUTO_TEST_CASE(coutput_bump_fee_rejects_over_range_without_mutation)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    CMutableTransaction tx;
    tx.nLockTime = 1703;
    tx.vout.emplace_back(1, CScript{});
    COutput coin{COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, max_money - 1};

    coin.ApplyBumpFee(1);
    BOOST_CHECK_EQUAL(coin.GetFee(), max_money);
    BOOST_CHECK_EQUAL(coin.GetEffectiveValue(), 1 - max_money);
    BOOST_CHECK_EQUAL(coin.ancestor_bump_fees, 1);

    BOOST_CHECK_THROW(coin.ApplyBumpFee(1), std::overflow_error);
    BOOST_CHECK_EQUAL(coin.GetFee(), max_money);
    BOOST_CHECK_EQUAL(coin.GetEffectiveValue(), 1 - max_money);
    BOOST_CHECK_EQUAL(coin.ancestor_bump_fees, 1);

    BOOST_CHECK_THROW((COutput{COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, max_money + 1}), std::overflow_error);
    CTxOut over_range_output{max_money + 1, CScript{}};
    BOOST_CHECK_THROW((COutput{COutPoint(tx.GetHash(), 0), over_range_output, 1, 1, true, true, 0, false, CAmount{0}}), std::overflow_error);
}

BOOST_AUTO_TEST_CASE(coutput_bump_fee_accumulates_repeated_updates)
{
    CMutableTransaction tx;
    tx.nLockTime = 1704;
    tx.vout.emplace_back(1000, CScript{});
    COutput coin{COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, 100};

    coin.ApplyBumpFee(10);
    coin.ApplyBumpFee(20);

    BOOST_CHECK_EQUAL(coin.GetFee(), 130);
    BOOST_CHECK_EQUAL(coin.GetEffectiveValue(), 870);
    BOOST_CHECK_EQUAL(coin.ancestor_bump_fees, 30);
}

BOOST_AUTO_TEST_CASE(coutput_bump_fee_rejects_stale_public_ancestor_accounting)
{
    CMutableTransaction tx;
    tx.nLockTime = 1713;
    tx.vout.emplace_back(1000, CScript{});
    COutput coin{COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, CAmount{100}};
    coin.ApplyBumpFee(20);
    const CAmount fee_before{coin.GetFee()};
    const CAmount value_before{coin.GetEffectiveValue()};

    coin.ancestor_bump_fees = fee_before + 1;
    BOOST_CHECK_THROW(coin.ApplyBumpFee(1), std::invalid_argument);
    BOOST_CHECK_EQUAL(coin.GetFee(), fee_before);
    BOOST_CHECK_EQUAL(coin.GetEffectiveValue(), value_before);

    coin.ancestor_bump_fees = 20;
    coin.txout.nValue += 1;
    BOOST_CHECK_THROW(coin.ApplyBumpFee(1), std::invalid_argument);
    BOOST_CHECK_EQUAL(coin.GetFee(), fee_before);
    BOOST_CHECK_EQUAL(coin.GetEffectiveValue(), value_before);
}

BOOST_AUTO_TEST_CASE(coutput_rejects_input_size_below_unknown_sentinel)
{
    CMutableTransaction tx;
    tx.nLockTime = 1705;
    tx.vout.emplace_back(1000, CScript{});
    const COutPoint outpoint{tx.GetHash(), 0};

    COutput unknown_size{outpoint, tx.vout[0], 1, -1, true, true, 0, false, CAmount{0}};
    BOOST_CHECK_EQUAL(unknown_size.GetEffectiveValue(), 1000);
    BOOST_CHECK_THROW((COutput{outpoint, tx.vout[0], 1, -2, true, true, 0, false, CAmount{0}}), std::invalid_argument);
    BOOST_CHECK_THROW((COutput{outpoint, tx.vout[0], 1, -2, true, true, 0, false, CFeeRate{1000}}), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(selection_rejects_mutated_input_size_below_unknown_sentinel)
{
    const auto make_coin = [](int locktime) {
        CMutableTransaction tx;
        tx.nLockTime = locktime;
        tx.vout.emplace_back(1000, CScript{});
        return std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, CAmount{0});
    };

    auto invalid_for_group_insert = make_coin(1706);
    invalid_for_group_insert->input_bytes = -2;
    OutputGroup inserted_group;
    BOOST_CHECK_THROW(inserted_group.Insert(invalid_for_group_insert, 0, 0), std::invalid_argument);
    BOOST_CHECK(inserted_group.m_outputs.empty());
    BOOST_CHECK_EQUAL(inserted_group.m_weight, 0);

    auto invalid_for_add_inputs = make_coin(1707);
    invalid_for_add_inputs->input_bytes = -2;
    SelectionResult add_inputs_result{1, SelectionAlgorithm::MANUAL};
    BOOST_CHECK_THROW(add_inputs_result.AddInputs(OutputSet{invalid_for_add_inputs}, /*subtract_fee_outputs=*/false), std::invalid_argument);
    BOOST_CHECK(add_inputs_result.GetInputSet().empty());
    BOOST_CHECK_EQUAL(add_inputs_result.GetWeight(), 0);

    auto invalid_for_add_input = make_coin(1708);
    OutputGroup already_built_group;
    already_built_group.Insert(invalid_for_add_input, 0, 0);
    invalid_for_add_input->input_bytes = -2;
    SelectionResult add_input_result{1, SelectionAlgorithm::MANUAL};
    BOOST_CHECK_THROW(add_input_result.AddInput(already_built_group), std::invalid_argument);
    BOOST_CHECK(add_input_result.GetInputSet().empty());
    BOOST_CHECK_EQUAL(add_input_result.GetWeight(), 0);
}

BOOST_AUTO_TEST_CASE(selection_rejects_output_group_value_stale_after_coin_mutation)
{
    CMutableTransaction tx;
    tx.nLockTime = 1709;
    tx.vout.emplace_back(1000, CScript{});
    auto coin = std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, CAmount{0});

    OutputGroup group;
    group.Insert(coin, 0, 0);
    coin->txout.nValue = 1200;

    SelectionResult result{1, SelectionAlgorithm::MANUAL};
    BOOST_CHECK_THROW(result.AddInput(group), std::invalid_argument);
    BOOST_CHECK(result.GetInputSet().empty());
    BOOST_CHECK_EQUAL(result.GetWeight(), 0);
}

BOOST_AUTO_TEST_CASE(selection_rejects_output_group_weight_stale_after_coin_mutation)
{
    CMutableTransaction tx;
    tx.nLockTime = 1710;
    tx.vout.emplace_back(1000, CScript{});
    auto coin = std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, CAmount{0});

    OutputGroup group;
    group.Insert(coin, 0, 0);
    coin->input_bytes = 2;

    SelectionResult result{1, SelectionAlgorithm::MANUAL};
    BOOST_CHECK_THROW(result.AddInput(group), std::invalid_argument);
    BOOST_CHECK(result.GetInputSet().empty());
    BOOST_CHECK_EQUAL(result.GetWeight(), 0);
}

BOOST_AUTO_TEST_CASE(selection_rejects_mutated_output_value_with_stale_effective_value)
{
    CMutableTransaction tx;
    tx.nLockTime = 1711;
    tx.vout.emplace_back(1000, CScript{});
    auto coin = std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, CAmount{100});
    coin->txout.nValue = 1100;

    OutputGroup group;
    BOOST_CHECK_THROW(group.Insert(coin, 0, 0), std::invalid_argument);
    BOOST_CHECK(group.m_outputs.empty());

    SelectionResult result{1, SelectionAlgorithm::MANUAL};
    BOOST_CHECK_THROW(result.AddInputs(OutputSet{coin}, /*subtract_fee_outputs=*/false), std::invalid_argument);
    BOOST_CHECK(result.GetInputSet().empty());
    BOOST_CHECK_EQUAL(result.GetWeight(), 0);
}

BOOST_AUTO_TEST_CASE(selection_rejects_mutated_ancestor_bump_fee_accounting)
{
    CMutableTransaction tx;
    tx.nLockTime = 1712;
    tx.vout.emplace_back(1000, CScript{});
    auto coin = std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, CAmount{100});
    coin->ancestor_bump_fees = 101;

    OutputGroup group;
    BOOST_CHECK_THROW(group.Insert(coin, 0, 0), std::overflow_error);
    BOOST_CHECK(group.m_outputs.empty());

    SelectionResult add_inputs_result{1, SelectionAlgorithm::MANUAL};
    BOOST_CHECK_THROW(add_inputs_result.AddInputs(OutputSet{coin}, /*subtract_fee_outputs=*/false), std::overflow_error);
    BOOST_CHECK(add_inputs_result.GetInputSet().empty());
    BOOST_CHECK_EQUAL(add_inputs_result.GetWeight(), 0);

    coin->ancestor_bump_fees = 0;
    group.Insert(coin, 0, 0);
    coin->ancestor_bump_fees = 101;
    SelectionResult add_input_result{1, SelectionAlgorithm::MANUAL};
    BOOST_CHECK_THROW(add_input_result.AddInput(group), std::overflow_error);
    BOOST_CHECK(add_input_result.GetInputSet().empty());
    BOOST_CHECK_EQUAL(add_input_result.GetWeight(), 0);
}

BOOST_AUTO_TEST_CASE(selection_rejects_mutated_long_term_fee_outside_active_money_range)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    CMutableTransaction tx;
    tx.nLockTime = 1714;
    tx.vout.emplace_back(1000, CScript{});
    auto coin = std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, CAmount{100});
    coin->long_term_fee = max_money + 1;

    OutputGroup group;
    BOOST_CHECK_THROW(group.Insert(coin, 0, 0), std::overflow_error);
    BOOST_CHECK(group.m_outputs.empty());

    SelectionResult result{1, SelectionAlgorithm::MANUAL};
    BOOST_CHECK_THROW(result.AddInputs(OutputSet{coin}, /*subtract_fee_outputs=*/false), std::overflow_error);
    BOOST_CHECK(result.GetInputSet().empty());
    BOOST_CHECK_EQUAL(result.GetWeight(), 0);
}

BOOST_AUTO_TEST_CASE(output_group_eligibility_rejects_stale_depth_and_ownership)
{
    CMutableTransaction tx;
    tx.nLockTime = 1715;
    tx.vout.emplace_back(1000, CScript{});
    auto coin = std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout[0], 12, 1, true, true, 0, true, CAmount{100});
    OutputGroup group;
    group.Insert(coin, 0, 0);
    const CoinEligibilityFilter filter{6, 1, 25};
    BOOST_CHECK(group.EligibleForSpending(filter));

    coin->depth = 0;
    BOOST_CHECK(!group.EligibleForSpending(filter));
    coin->depth = 12;
    coin->from_me = false;
    BOOST_CHECK(!group.EligibleForSpending(filter));
}

BOOST_AUTO_TEST_CASE(output_group_eligibility_rejects_stale_safety_and_solvability)
{
    CMutableTransaction tx;
    tx.nLockTime = 1716;
    tx.vout.emplace_back(1000, CScript{});
    auto coin = std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout[0], 12, 1, true, true, 0, true, CAmount{100});
    OutputGroup group;
    group.Insert(coin, 0, 0);
    const CoinEligibilityFilter filter{6, 1, 25};
    BOOST_CHECK(group.EligibleForSpending(filter));

    coin->safe = false;
    BOOST_CHECK(!group.EligibleForSpending(filter));
    coin->safe = true;
    coin->solvable = false;
    BOOST_CHECK(!group.EligibleForSpending(filter));
}

BOOST_AUTO_TEST_CASE(selection_total_bump_fees_rejects_stale_coin_accounting)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    CMutableTransaction tx;
    tx.nLockTime = 1717;
    tx.vout.emplace_back(1000, CScript{});
    auto coin = std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, CAmount{100});
    coin->ApplyBumpFee(20);
    SelectionResult result{1, SelectionAlgorithm::MANUAL};
    result.AddInputs(OutputSet{coin}, /*subtract_fee_outputs=*/false);
    BOOST_CHECK_EQUAL(result.GetTotalBumpFees().value(), 20);

    coin->long_term_fee = max_money + 1;
    BOOST_CHECK(!result.GetTotalBumpFees());
}

BOOST_AUTO_TEST_CASE(selection_target_getter_enforces_active_money_range)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    SelectionResult exact{max_money, SelectionAlgorithm::MANUAL};
    BOOST_CHECK_EQUAL(exact.GetTarget(), max_money);

    SelectionResult negative{-1, SelectionAlgorithm::MANUAL};
    BOOST_CHECK_THROW(negative.GetTarget(), std::overflow_error);
    SelectionResult over_range{max_money + 1, SelectionAlgorithm::MANUAL};
    BOOST_CHECK_THROW(over_range.GetTarget(), std::overflow_error);
}

BOOST_AUTO_TEST_CASE(bnb_sffo_restriction)
{
    // Verify the coin selection process does not produce a BnB solution when SFFO is enabled.
    // This is currently problematic because it could require a change output. And BnB is specialized on changeless solutions.
    std::unique_ptr<CWallet> wallet = NewWallet(m_node);
    WITH_LOCK(wallet->cs_wallet, wallet->SetLastBlockProcessed(300, uint256{})); // set a high block so internal UTXOs are selectable

    FastRandomContext rand{};
    CoinSelectionParams params{
            rand,
            /*change_output_size=*/ 31,  // unused value, p2wpkh output size (wallet default change type)
            /*change_spend_size=*/ 68,   // unused value, p2wpkh input size (high-r signature)
            /*min_change_target=*/ 0,    // dummy, set later
            /*effective_feerate=*/ CFeeRate(3000),
            /*long_term_feerate=*/ CFeeRate(1000),
            /*discard_feerate=*/ CFeeRate(1000),
            /*tx_noinputs_size=*/ 0,
            /*avoid_partial=*/ false,
    };
    params.m_subtract_fee_outputs = true;
    params.m_change_fee = params.m_effective_feerate.GetFee(params.change_output_size);
    params.m_cost_of_change = params.m_discard_feerate.GetFee(params.change_spend_size) + params.m_change_fee;
    params.m_min_change_target = params.m_cost_of_change + 1;
    // Add spendable coin at the BnB selection upper bound
    CoinsResult available_coins;
    add_coin(available_coins, *wallet, COIN + params.m_cost_of_change, /*feerate=*/params.m_effective_feerate, /*nAge=*/6, /*fIsFromMe=*/true, /*nInput=*/0, /*spendable=*/true);
    add_coin(available_coins, *wallet, 0.5 * COIN + params.m_cost_of_change, /*feerate=*/params.m_effective_feerate, /*nAge=*/6, /*fIsFromMe=*/true, /*nInput=*/0, /*spendable=*/true);
    add_coin(available_coins, *wallet, 0.5 * COIN, /*feerate=*/params.m_effective_feerate, /*nAge=*/6, /*fIsFromMe=*/true, /*nInput=*/0, /*spendable=*/true);
    // Knapsack will only find a changeless solution on an exact match to the satoshi, SRD doesn’t look for changeless
    // If BnB were run, it would produce a single input solution with the best waste score
    auto result = WITH_LOCK(wallet->cs_wallet, return SelectCoins(*wallet, available_coins, /*pre_set_inputs=*/{}, COIN, /*coin_control=*/{}, params));
    BOOST_CHECK(result.has_value());
    BOOST_CHECK_NE(result->GetAlgo(), SelectionAlgorithm::BNB);
    BOOST_CHECK(result->GetInputSet().size() == 2);
    // We have only considered BnB, SRD, and Knapsack. Test needs to be reevaluated if new algo is added
    BOOST_CHECK(result->GetAlgo() == SelectionAlgorithm::SRD || result->GetAlgo() == SelectionAlgorithm::KNAPSACK);
}

BOOST_AUTO_TEST_CASE(knapsack_solver_test)
{
    FastRandomContext rand{};
    const auto temp1{[&rand](std::vector<OutputGroup>& g, const CAmount& v, CAmount c) { return KnapsackSolver(g, v, c, rand); }};
    const auto KnapsackSolver{temp1};
    std::unique_ptr<CWallet> wallet = NewWallet(m_node);

    CoinsResult available_coins;

    // test multiple times to allow for differences in the shuffle order
    for (int i = 0; i < RUN_TESTS; i++)
    {
        available_coins = {};

        // with an empty wallet we can't even pay one cent
        BOOST_CHECK(!KnapsackSolver(KnapsackGroupOutputs(available_coins, *wallet, filter_standard), 1 * CENT, CENT));

        add_coin(available_coins, *wallet, 1*CENT, CFeeRate(0), 4);        // add a new 1 cent coin

        // with a new 1 cent coin, we still can't find a mature 1 cent
        BOOST_CHECK(!KnapsackSolver(KnapsackGroupOutputs(available_coins, *wallet, filter_standard), 1 * CENT, CENT));

        // but we can find a new 1 cent
        const auto result1 = KnapsackSolver(KnapsackGroupOutputs(available_coins, *wallet, filter_confirmed), 1 * CENT, CENT);
        BOOST_CHECK(result1);
        BOOST_CHECK_EQUAL(result1->GetSelectedValue(), 1 * CENT);

        add_coin(available_coins, *wallet, 2*CENT);           // add a mature 2 cent coin

        // we can't make 3 cents of mature coins
        BOOST_CHECK(!KnapsackSolver(KnapsackGroupOutputs(available_coins, *wallet, filter_standard), 3 * CENT, CENT));

        // we can make 3 cents of new coins
        const auto result2 = KnapsackSolver(KnapsackGroupOutputs(available_coins, *wallet, filter_confirmed), 3 * CENT, CENT);
        BOOST_CHECK(result2);
        BOOST_CHECK_EQUAL(result2->GetSelectedValue(), 3 * CENT);

        add_coin(available_coins, *wallet, 5*CENT);           // add a mature 5 cent coin,
        add_coin(available_coins, *wallet, 10*CENT, CFeeRate(0), 3, true); // a new 10 cent coin sent from one of our own addresses
        add_coin(available_coins, *wallet, 20*CENT);          // and a mature 20 cent coin

        // now we have new: 1+10=11 (of which 10 was self-sent), and mature: 2+5+20=27.  total = 38

        // we can't make 38 cents only if we disallow new coins:
        BOOST_CHECK(!KnapsackSolver(KnapsackGroupOutputs(available_coins, *wallet, filter_standard), 38 * CENT, CENT));
        // we can't even make 37 cents if we don't allow new coins even if they're from us
        BOOST_CHECK(!KnapsackSolver(KnapsackGroupOutputs(available_coins, *wallet, filter_standard_extra), 38 * CENT, CENT));
        // but we can make 37 cents if we accept new coins from ourself
        const auto result3 = KnapsackSolver(KnapsackGroupOutputs(available_coins, *wallet, filter_standard), 37 * CENT, CENT);
        BOOST_CHECK(result3);
        BOOST_CHECK_EQUAL(result3->GetSelectedValue(), 37 * CENT);
        // and we can make 38 cents if we accept all new coins
        const auto result4 = KnapsackSolver(KnapsackGroupOutputs(available_coins, *wallet, filter_confirmed), 38 * CENT, CENT);
        BOOST_CHECK(result4);
        BOOST_CHECK_EQUAL(result4->GetSelectedValue(), 38 * CENT);

        // try making 34 cents from 1,2,5,10,20 - we can't do it exactly
        const auto result5 = KnapsackSolver(KnapsackGroupOutputs(available_coins, *wallet, filter_confirmed), 34 * CENT, CENT);
        BOOST_CHECK(result5);
        BOOST_CHECK_EQUAL(result5->GetSelectedValue(), 35 * CENT);       // but 35 cents is closest
        BOOST_CHECK_EQUAL(result5->GetInputSet().size(), 3U);     // the best should be 20+10+5.  it's incredibly unlikely the 1 or 2 got included (but possible)

        // when we try making 7 cents, the smaller coins (1,2,5) are enough.  We should see just 2+5
        const auto result6 = KnapsackSolver(KnapsackGroupOutputs(available_coins, *wallet, filter_confirmed), 7 * CENT, CENT);
        BOOST_CHECK(result6);
        BOOST_CHECK_EQUAL(result6->GetSelectedValue(), 7 * CENT);
        BOOST_CHECK_EQUAL(result6->GetInputSet().size(), 2U);

        // when we try making 8 cents, the smaller coins (1,2,5) are exactly enough.
        const auto result7 = KnapsackSolver(KnapsackGroupOutputs(available_coins, *wallet, filter_confirmed), 8 * CENT, CENT);
        BOOST_CHECK(result7);
        BOOST_CHECK(result7->GetSelectedValue() == 8 * CENT);
        BOOST_CHECK_EQUAL(result7->GetInputSet().size(), 3U);

        // when we try making 9 cents, no subset of smaller coins is enough, and we get the next bigger coin (10)
        const auto result8 = KnapsackSolver(KnapsackGroupOutputs(available_coins, *wallet, filter_confirmed), 9 * CENT, CENT);
        BOOST_CHECK(result8);
        BOOST_CHECK_EQUAL(result8->GetSelectedValue(), 10 * CENT);
        BOOST_CHECK_EQUAL(result8->GetInputSet().size(), 1U);

        // now clear out the wallet and start again to test choosing between subsets of smaller coins and the next biggest coin
        available_coins = {};

        add_coin(available_coins, *wallet,  6*CENT);
        add_coin(available_coins, *wallet,  7*CENT);
        add_coin(available_coins, *wallet,  8*CENT);
        add_coin(available_coins, *wallet, 20*CENT);
        add_coin(available_coins, *wallet, 30*CENT); // now we have 6+7+8+20+30 = 71 cents total

        // check that we have 71 and not 72
        const auto result9 = KnapsackSolver(KnapsackGroupOutputs(available_coins, *wallet, filter_confirmed), 71 * CENT, CENT);
        BOOST_CHECK(result9);
        BOOST_CHECK(!KnapsackSolver(KnapsackGroupOutputs(available_coins, *wallet, filter_confirmed), 72 * CENT, CENT));

        // now try making 16 cents.  the best smaller coins can do is 6+7+8 = 21; not as good at the next biggest coin, 20
        const auto result10 = KnapsackSolver(KnapsackGroupOutputs(available_coins, *wallet, filter_confirmed), 16 * CENT, CENT);
        BOOST_CHECK(result10);
        BOOST_CHECK_EQUAL(result10->GetSelectedValue(), 20 * CENT); // we should get 20 in one coin
        BOOST_CHECK_EQUAL(result10->GetInputSet().size(), 1U);

        add_coin(available_coins, *wallet,  5*CENT); // now we have 5+6+7+8+20+30 = 75 cents total

        // now if we try making 16 cents again, the smaller coins can make 5+6+7 = 18 cents, better than the next biggest coin, 20
        const auto result11 = KnapsackSolver(KnapsackGroupOutputs(available_coins, *wallet, filter_confirmed), 16 * CENT, CENT);
        BOOST_CHECK(result11);
        BOOST_CHECK_EQUAL(result11->GetSelectedValue(), 18 * CENT); // we should get 18 in 3 coins
        BOOST_CHECK_EQUAL(result11->GetInputSet().size(), 3U);

        add_coin(available_coins, *wallet,  18*CENT); // now we have 5+6+7+8+18+20+30

        // and now if we try making 16 cents again, the smaller coins can make 5+6+7 = 18 cents, the same as the next biggest coin, 18
        const auto result12 = KnapsackSolver(KnapsackGroupOutputs(available_coins, *wallet, filter_confirmed), 16 * CENT, CENT);
        BOOST_CHECK(result12);
        BOOST_CHECK_EQUAL(result12->GetSelectedValue(), 18 * CENT);  // we should get 18 in 1 coin
        BOOST_CHECK_EQUAL(result12->GetInputSet().size(), 1U); // because in the event of a tie, the biggest coin wins

        // now try making 11 cents.  we should get 5+6
        const auto result13 = KnapsackSolver(KnapsackGroupOutputs(available_coins, *wallet, filter_confirmed), 11 * CENT, CENT);
        BOOST_CHECK(result13);
        BOOST_CHECK_EQUAL(result13->GetSelectedValue(), 11 * CENT);
        BOOST_CHECK_EQUAL(result13->GetInputSet().size(), 2U);

        // check that the smallest bigger coin is used
        add_coin(available_coins, *wallet,  1*COIN);
        add_coin(available_coins, *wallet,  2*COIN);
        add_coin(available_coins, *wallet,  3*COIN);
        add_coin(available_coins, *wallet,  4*COIN); // now we have 5+6+7+8+18+20+30+100+200+300+400 = 1094 cents
        const auto result14 = KnapsackSolver(KnapsackGroupOutputs(available_coins, *wallet, filter_confirmed), 95 * CENT, CENT);
        BOOST_CHECK(result14);
        BOOST_CHECK_EQUAL(result14->GetSelectedValue(), 1 * COIN);  // we should get 1 BTC in 1 coin
        BOOST_CHECK_EQUAL(result14->GetInputSet().size(), 1U);

        const auto result15 = KnapsackSolver(KnapsackGroupOutputs(available_coins, *wallet, filter_confirmed), 195 * CENT, CENT);
        BOOST_CHECK(result15);
        BOOST_CHECK_EQUAL(result15->GetSelectedValue(), 2 * COIN);  // we should get 2 BTC in 1 coin
        BOOST_CHECK_EQUAL(result15->GetInputSet().size(), 1U);

        // empty the wallet and start again, now with fractions of a cent, to test small change avoidance

        available_coins = {};
        add_coin(available_coins, *wallet, CENT * 1 / 10);
        add_coin(available_coins, *wallet, CENT * 2 / 10);
        add_coin(available_coins, *wallet, CENT * 3 / 10);
        add_coin(available_coins, *wallet, CENT * 4 / 10);
        add_coin(available_coins, *wallet, CENT * 5 / 10);

        // try making 1 * CENT from the 1.5 * CENT
        // we'll get change smaller than CENT whatever happens, so can expect CENT exactly
        const auto result16 = KnapsackSolver(KnapsackGroupOutputs(available_coins, *wallet, filter_confirmed), CENT, CENT);
        BOOST_CHECK(result16);
        BOOST_CHECK_EQUAL(result16->GetSelectedValue(), CENT);

        // but if we add a bigger coin, small change is avoided
        add_coin(available_coins, *wallet, 1111*CENT);

        // try making 1 from 0.1 + 0.2 + 0.3 + 0.4 + 0.5 + 1111 = 1112.5
        const auto result17 = KnapsackSolver(KnapsackGroupOutputs(available_coins, *wallet, filter_confirmed), 1 * CENT, CENT);
        BOOST_CHECK(result17);
        BOOST_CHECK_EQUAL(result17->GetSelectedValue(), 1 * CENT); // we should get the exact amount

        // if we add more small coins:
        add_coin(available_coins, *wallet, CENT * 6 / 10);
        add_coin(available_coins, *wallet, CENT * 7 / 10);

        // and try again to make 1.0 * CENT
        const auto result18 = KnapsackSolver(KnapsackGroupOutputs(available_coins, *wallet, filter_confirmed), 1 * CENT, CENT);
        BOOST_CHECK(result18);
        BOOST_CHECK_EQUAL(result18->GetSelectedValue(), 1 * CENT); // we should get the exact amount

        // run the 'mtgox' test (see https://blockexplorer.com/tx/29a3efd3ef04f9153d47a990bd7b048a4b2d213daaa5fb8ed670fb85f13bdbcf)
        // they tried to consolidate 10 50k coins into one 500k coin, and ended up with 50k in change
        available_coins = {};
        for (int j = 0; j < 20; j++)
            add_coin(available_coins, *wallet, 50000 * COIN);

        const auto result19 = KnapsackSolver(KnapsackGroupOutputs(available_coins, *wallet, filter_confirmed), 500000 * COIN, CENT);
        BOOST_CHECK(result19);
        BOOST_CHECK_EQUAL(result19->GetSelectedValue(), 500000 * COIN); // we should get the exact amount
        BOOST_CHECK_EQUAL(result19->GetInputSet().size(), 10U); // in ten coins

        // if there's not enough in the smaller coins to make at least 1 * CENT change (0.5+0.6+0.7 < 1.0+1.0),
        // we need to try finding an exact subset anyway

        // sometimes it will fail, and so we use the next biggest coin:
        available_coins = {};
        add_coin(available_coins, *wallet, CENT * 5 / 10);
        add_coin(available_coins, *wallet, CENT * 6 / 10);
        add_coin(available_coins, *wallet, CENT * 7 / 10);
        add_coin(available_coins, *wallet, 1111 * CENT);
        const auto result20 = KnapsackSolver(KnapsackGroupOutputs(available_coins, *wallet, filter_confirmed), 1 * CENT, CENT);
        BOOST_CHECK(result20);
        BOOST_CHECK_EQUAL(result20->GetSelectedValue(), 1111 * CENT); // we get the bigger coin
        BOOST_CHECK_EQUAL(result20->GetInputSet().size(), 1U);

        // but sometimes it's possible, and we use an exact subset (0.4 + 0.6 = 1.0)
        available_coins = {};
        add_coin(available_coins, *wallet, CENT * 4 / 10);
        add_coin(available_coins, *wallet, CENT * 6 / 10);
        add_coin(available_coins, *wallet, CENT * 8 / 10);
        add_coin(available_coins, *wallet, 1111 * CENT);
        const auto result21 = KnapsackSolver(KnapsackGroupOutputs(available_coins, *wallet, filter_confirmed), CENT, CENT);
        BOOST_CHECK(result21);
        BOOST_CHECK_EQUAL(result21->GetSelectedValue(), CENT);   // we should get the exact amount
        BOOST_CHECK_EQUAL(result21->GetInputSet().size(), 2U); // in two coins 0.4+0.6

        // test avoiding small change
        available_coins = {};
        add_coin(available_coins, *wallet, CENT * 5 / 100);
        add_coin(available_coins, *wallet, CENT * 1);
        add_coin(available_coins, *wallet, CENT * 100);

        // trying to make 100.01 from these three coins
        const auto result22 = KnapsackSolver(KnapsackGroupOutputs(available_coins, *wallet, filter_confirmed), CENT * 10001 / 100, CENT);
        BOOST_CHECK(result22);
        BOOST_CHECK_EQUAL(result22->GetSelectedValue(), CENT * 10105 / 100); // we should get all coins
        BOOST_CHECK_EQUAL(result22->GetInputSet().size(), 3U);

        // but if we try to make 99.9, we should take the bigger of the two small coins to avoid small change
        const auto result23 = KnapsackSolver(KnapsackGroupOutputs(available_coins, *wallet, filter_confirmed), CENT * 9990 / 100, CENT);
        BOOST_CHECK(result23);
        BOOST_CHECK_EQUAL(result23->GetSelectedValue(), 101 * CENT);
        BOOST_CHECK_EQUAL(result23->GetInputSet().size(), 2U);
    }

    // test with many inputs
    for (CAmount amt=1500; amt < COIN; amt*=10) {
        available_coins = {};
        // Create 676 inputs (=  (old MAX_STANDARD_TX_SIZE == 100000)  / 148 bytes per input)
        for (uint16_t j = 0; j < 676; j++)
            add_coin(available_coins, *wallet, amt);

        // We only create the wallet once to save time, but we still run the coin selection RUN_TESTS times.
        for (int i = 0; i < RUN_TESTS; i++) {
            const auto result24 = KnapsackSolver(KnapsackGroupOutputs(available_coins, *wallet, filter_confirmed), 2000, CENT);
            BOOST_CHECK(result24);

            if (amt - 2000 < CENT) {
                // needs more than one input:
                uint16_t returnSize = std::ceil((2000.0 + CENT)/amt);
                CAmount returnValue = amt * returnSize;
                BOOST_CHECK_EQUAL(result24->GetSelectedValue(), returnValue);
                BOOST_CHECK_EQUAL(result24->GetInputSet().size(), returnSize);
            } else {
                // one input is sufficient:
                BOOST_CHECK_EQUAL(result24->GetSelectedValue(), amt);
                BOOST_CHECK_EQUAL(result24->GetInputSet().size(), 1U);
            }
        }
    }

    // test randomness
    {
        available_coins = {};
        for (int i2 = 0; i2 < 100; i2++)
            add_coin(available_coins, *wallet, COIN);

        // Again, we only create the wallet once to save time, but we still run the coin selection RUN_TESTS times.
        for (int i = 0; i < RUN_TESTS; i++) {
            // picking 50 from 100 coins doesn't depend on the shuffle,
            // but does depend on randomness in the stochastic approximation code
            const auto result25 = KnapsackSolver(GroupCoins(available_coins.All()), 50 * COIN, CENT);
            BOOST_CHECK(result25);
            const auto result26 = KnapsackSolver(GroupCoins(available_coins.All()), 50 * COIN, CENT);
            BOOST_CHECK(result26);
            BOOST_CHECK(!EqualResult(*result25, *result26));

            int fails = 0;
            for (int j = 0; j < RANDOM_REPEATS; j++)
            {
                // Test that the KnapsackSolver selects randomly from equivalent coins (same value and same input size).
                // When choosing 1 from 100 identical coins, 1% of the time, this test will choose the same coin twice
                // which will cause it to fail.
                // To avoid that issue, run the test RANDOM_REPEATS times and only complain if all of them fail
                const auto result27 = KnapsackSolver(GroupCoins(available_coins.All()), COIN, CENT);
                BOOST_CHECK(result27);
                const auto result28 = KnapsackSolver(GroupCoins(available_coins.All()), COIN, CENT);
                BOOST_CHECK(result28);
                if (EqualResult(*result27, *result28))
                    fails++;
            }
            BOOST_CHECK_NE(fails, RANDOM_REPEATS);
        }

        // add 75 cents in small change.  not enough to make 90 cents,
        // then try making 90 cents.  there are multiple competing "smallest bigger" coins,
        // one of which should be picked at random
        add_coin(available_coins, *wallet, 5 * CENT);
        add_coin(available_coins, *wallet, 10 * CENT);
        add_coin(available_coins, *wallet, 15 * CENT);
        add_coin(available_coins, *wallet, 20 * CENT);
        add_coin(available_coins, *wallet, 25 * CENT);

        for (int i = 0; i < RUN_TESTS; i++) {
            int fails = 0;
            for (int j = 0; j < RANDOM_REPEATS; j++)
            {
                const auto result29 = KnapsackSolver(GroupCoins(available_coins.All()), 90 * CENT, CENT);
                BOOST_CHECK(result29);
                const auto result30 = KnapsackSolver(GroupCoins(available_coins.All()), 90 * CENT, CENT);
                BOOST_CHECK(result30);
                if (EqualResult(*result29, *result30))
                    fails++;
            }
            BOOST_CHECK_NE(fails, RANDOM_REPEATS);
        }
    }
}

BOOST_AUTO_TEST_CASE(ApproximateBestSubset)
{
    FastRandomContext rand{};
    std::unique_ptr<CWallet> wallet = NewWallet(m_node);

    CoinsResult available_coins;

    // Test vValue sort order
    for (int i = 0; i < 1000; i++)
        add_coin(available_coins, *wallet, 1000 * COIN);
    add_coin(available_coins, *wallet, 3 * COIN);

    const auto result = KnapsackSolver(KnapsackGroupOutputs(available_coins, *wallet, filter_standard), 1003 * COIN, CENT, rand);
    BOOST_CHECK(result);
    BOOST_CHECK_EQUAL(result->GetSelectedValue(), 1003 * COIN);
    BOOST_CHECK_EQUAL(result->GetInputSet().size(), 2U);
}

// Tests that with the ideal conditions, the coin selector will always be able to find a solution that can pay the target value
BOOST_AUTO_TEST_CASE(SelectCoins_test)
{
    std::unique_ptr<CWallet> wallet = NewWallet(m_node);
    LOCK(wallet->cs_wallet); // Every 'SelectCoins' call requires it

    // Random generator stuff
    std::default_random_engine generator;
    std::exponential_distribution<double> distribution (100);
    FastRandomContext rand;

    // Run this test 100 times
    for (int i = 0; i < 100; ++i)
    {
        CoinsResult available_coins;
        CAmount balance{0};

        // Make a wallet with 1000 exponentially distributed random inputs
        for (int j = 0; j < 1000; ++j)
        {
            CAmount val = distribution(generator)*10000000;
            add_coin(available_coins, *wallet, val);
            balance += val;
        }

        // Generate a random fee rate in the range of 100 - 400
        CFeeRate rate(rand.randrange(300) + 100);

        // Generate a random target value between 1000 and wallet balance
        CAmount target = rand.randrange(balance - 1000) + 1000;

        // Perform selection
        CoinSelectionParams cs_params{
            rand,
            /*change_output_size=*/ 34,
            /*change_spend_size=*/ 148,
            /*min_change_target=*/ CENT,
            /*effective_feerate=*/ CFeeRate(0),
            /*long_term_feerate=*/ CFeeRate(0),
            /*discard_feerate=*/ CFeeRate(0),
            /*tx_noinputs_size=*/ 0,
            /*avoid_partial=*/ false,
        };
        cs_params.m_cost_of_change = 1;
        cs_params.min_viable_change = 1;
        CCoinControl cc;
        const auto result = SelectCoins(*wallet, available_coins, /*pre_set_inputs=*/{}, target, cc, cs_params);
        BOOST_CHECK(result);
        BOOST_CHECK_GE(result->GetSelectedValue(), target);
    }
}

BOOST_AUTO_TEST_CASE(waste_test)
{
    const CAmount fee{100};
    const CAmount min_viable_change{300};
    const CAmount change_cost{125};
    const CAmount change_fee{30};
    const CAmount fee_diff{40};
    const CAmount in_amt{3 * COIN};
    const CAmount target{2 * COIN};
    const CAmount excess{80};
    const CAmount exact_target{in_amt - fee * 2}; // Maximum spendable amount after fees: no change, no excess

    // In the following, we test that the waste is calculated correctly in various scenarios.
    // Usually, RecalculateWaste would compute change_fee and change_cost on basis of the
    // change output type, current feerate, and discard_feerate, but we use fixed values
    // across this test to make the test easier to understand.
    {
        // Waste with change is the change cost and difference between fee and long term fee
        SelectionResult selection1{target, SelectionAlgorithm::MANUAL};
        add_coin(1 * COIN, 1, selection1, /*fee=*/fee, /*long_term_fee=*/fee - fee_diff);
        add_coin(2 * COIN, 2, selection1, fee, fee - fee_diff);
        selection1.RecalculateWaste(min_viable_change, change_cost, change_fee);
        BOOST_CHECK_EQUAL(fee_diff * 2 + change_cost, selection1.GetWaste());

        // Waste will be greater when fee is greater, but long term fee is the same
        SelectionResult selection2{target, SelectionAlgorithm::MANUAL};
        add_coin(1 * COIN, 1, selection2, fee * 2, fee - fee_diff);
        add_coin(2 * COIN, 2, selection2, fee * 2, fee - fee_diff);
        selection2.RecalculateWaste(min_viable_change, change_cost, change_fee);
        BOOST_CHECK_GT(selection2.GetWaste(), selection1.GetWaste());

        // Waste with change is the change cost and difference between fee and long term fee
        // With long term fee greater than fee, waste should be less than when long term fee is less than fee
        SelectionResult selection3{target, SelectionAlgorithm::MANUAL};
        add_coin(1 * COIN, 1, selection3, fee, fee + fee_diff);
        add_coin(2 * COIN, 2, selection3, fee, fee + fee_diff);
        selection3.RecalculateWaste(min_viable_change, change_cost, change_fee);
        BOOST_CHECK_EQUAL(fee_diff * -2 + change_cost, selection3.GetWaste());
        BOOST_CHECK_LT(selection3.GetWaste(), selection1.GetWaste());
    }

    {
        // Waste without change is the excess and difference between fee and long term fee
        SelectionResult selection_nochange1{exact_target - excess, SelectionAlgorithm::MANUAL};
        add_coin(1 * COIN, 1, selection_nochange1, fee, fee - fee_diff);
        add_coin(2 * COIN, 2, selection_nochange1, fee, fee - fee_diff);
        selection_nochange1.RecalculateWaste(min_viable_change, change_cost, change_fee);
        BOOST_CHECK_EQUAL(fee_diff * 2 + excess, selection_nochange1.GetWaste());

        // Waste without change is the excess and difference between fee and long term fee
        // With long term fee greater than fee, waste should be less than when long term fee is less than fee
        SelectionResult selection_nochange2{exact_target - excess, SelectionAlgorithm::MANUAL};
        add_coin(1 * COIN, 1, selection_nochange2, fee, fee + fee_diff);
        add_coin(2 * COIN, 2, selection_nochange2, fee, fee + fee_diff);
        selection_nochange2.RecalculateWaste(min_viable_change, change_cost, change_fee);
        BOOST_CHECK_EQUAL(fee_diff * -2 + excess, selection_nochange2.GetWaste());
        BOOST_CHECK_LT(selection_nochange2.GetWaste(), selection_nochange1.GetWaste());
    }

    {
        // Waste with change and fee == long term fee is just cost of change
        SelectionResult selection{target, SelectionAlgorithm::MANUAL};
        add_coin(1 * COIN, 1, selection, fee, fee);
        add_coin(2 * COIN, 2, selection, fee, fee);
        selection.RecalculateWaste(min_viable_change, change_cost, change_fee);
        BOOST_CHECK_EQUAL(change_cost, selection.GetWaste());
    }

    {
        // Waste without change and fee == long term fee is just the excess
        SelectionResult selection{exact_target - excess, SelectionAlgorithm::MANUAL};
        add_coin(1 * COIN, 1, selection, fee, fee);
        add_coin(2 * COIN, 2, selection, fee, fee);
        selection.RecalculateWaste(min_viable_change, change_cost, change_fee);
        BOOST_CHECK_EQUAL(excess, selection.GetWaste());
    }

    {
        // Waste is 0 when fee == long_term_fee, no change, and no excess
        SelectionResult selection{exact_target, SelectionAlgorithm::MANUAL};
        add_coin(1 * COIN, 1, selection, fee, fee);
        add_coin(2 * COIN, 2, selection, fee, fee);
        selection.RecalculateWaste(min_viable_change, change_cost , change_fee);
        BOOST_CHECK_EQUAL(0, selection.GetWaste());
    }

    {
        // Waste is 0 when (fee - long_term_fee) == (-cost_of_change), and no excess
        SelectionResult selection{target, SelectionAlgorithm::MANUAL};
        add_coin(1 * COIN, 1, selection, fee, fee + fee_diff);
        add_coin(2 * COIN, 2, selection, fee, fee + fee_diff);
        selection.RecalculateWaste(min_viable_change, /*change_cost=*/fee_diff * 2, change_fee);
        BOOST_CHECK_EQUAL(0, selection.GetWaste());
    }

    {
        // Waste is 0 when (fee - long_term_fee) == (-excess), no change cost
        const CAmount new_target{exact_target - /*excess=*/fee_diff * 2};
        SelectionResult selection{new_target, SelectionAlgorithm::MANUAL};
        add_coin(1 * COIN, 1, selection, fee, fee + fee_diff);
        add_coin(2 * COIN, 2, selection, fee, fee + fee_diff);
        selection.RecalculateWaste(min_viable_change, change_cost, change_fee);
        BOOST_CHECK_EQUAL(0, selection.GetWaste());
    }

    {
        // Negative waste when the long term fee is greater than the current fee and the selected value == target
        SelectionResult selection{exact_target, SelectionAlgorithm::MANUAL};
        const CAmount target_waste1{-2 * fee_diff}; // = (2 * fee) - (2 * (fee + fee_diff))
        add_coin(1 * COIN, 1, selection, fee, fee + fee_diff);
        add_coin(2 * COIN, 2, selection, fee, fee + fee_diff);
        selection.RecalculateWaste(min_viable_change, change_cost, change_fee);
        BOOST_CHECK_EQUAL(target_waste1, selection.GetWaste());
    }

    {
        // Negative waste when the long term fee is greater than the current fee and change_cost < - (inputs * (fee - long_term_fee))
        SelectionResult selection{target, SelectionAlgorithm::MANUAL};
        const CAmount large_fee_diff{90};
        const CAmount target_waste2{-2 * large_fee_diff + change_cost};
        // = (2 * fee) - (2 * (fee + large_fee_diff)) + change_cost
        // = (2 * 100) - (2 * (100 + 90)) + 125
        // = 200 - 380 + 125 = -55
        assert(target_waste2 == -55);
        add_coin(1 * COIN, 1, selection, fee, fee + large_fee_diff);
        add_coin(2 * COIN, 2, selection, fee, fee + large_fee_diff);
        selection.RecalculateWaste(min_viable_change, change_cost, change_fee);
        BOOST_CHECK_EQUAL(target_waste2, selection.GetWaste());
    }
}


BOOST_AUTO_TEST_CASE(bump_fee_test)
{
    const CAmount fee{100};
    const CAmount min_viable_change{200};
    const CAmount change_cost{125};
    const CAmount change_fee{35};
    const CAmount fee_diff{40};
    const CAmount target{2 * COIN};

    {
        SelectionResult selection{target, SelectionAlgorithm::MANUAL};
        add_coin(1 * COIN, 1, selection, /*fee=*/fee, /*long_term_fee=*/fee + fee_diff);
        add_coin(2 * COIN, 2, selection, fee, fee + fee_diff);
        const std::vector<std::shared_ptr<COutput>> inputs = selection.GetShuffledInputVector();

        for (size_t i = 0; i < inputs.size(); ++i) {
            inputs[i]->ApplyBumpFee(20*(i+1));
        }

        selection.RecalculateWaste(min_viable_change, change_cost, change_fee);
        CAmount expected_waste = fee_diff * -2 + change_cost + /*bump_fees=*/60;
        BOOST_CHECK_EQUAL(expected_waste, selection.GetWaste());

        selection.SetBumpFeeDiscount(30);
        selection.RecalculateWaste(min_viable_change, change_cost, change_fee);
        expected_waste = fee_diff * -2 + change_cost + /*bump_fees=*/60 - /*group_discount=*/30;
        BOOST_CHECK_EQUAL(expected_waste, selection.GetWaste());
    }

    {
        // Test with changeless transaction
        //
        // Bump fees and excess both contribute fully to the waste score,
        // therefore, a bump fee group discount will not change the waste
        // score as long as we do not create change in both instances.
        CAmount changeless_target = 3 * COIN - 2 * fee - 100;
        SelectionResult selection{changeless_target, SelectionAlgorithm::MANUAL};
        add_coin(1 * COIN, 1, selection, /*fee=*/fee, /*long_term_fee=*/fee + fee_diff);
        add_coin(2 * COIN, 2, selection, fee, fee + fee_diff);
        const std::vector<std::shared_ptr<COutput>> inputs = selection.GetShuffledInputVector();

        for (size_t i = 0; i < inputs.size(); ++i) {
            inputs[i]->ApplyBumpFee(20*(i+1));
        }

        selection.RecalculateWaste(min_viable_change, change_cost, change_fee);
        CAmount expected_waste = fee_diff * -2 + /*bump_fees=*/60 + /*excess = 100 - bump_fees*/40;
        BOOST_CHECK_EQUAL(expected_waste, selection.GetWaste());

        selection.SetBumpFeeDiscount(30);
        selection.RecalculateWaste(min_viable_change, change_cost, change_fee);
        expected_waste = fee_diff * -2 + /*bump_fees=*/60 - /*group_discount=*/30 + /*excess = 100 - bump_fees + group_discount*/70;
        BOOST_CHECK_EQUAL(expected_waste, selection.GetWaste());
    }
}

BOOST_AUTO_TEST_CASE(effective_value_test)
{
    const int input_bytes = 148;
    const CFeeRate feerate(1000);
    const CAmount nValue = 10000;
    const int nInput = 0;

    CMutableTransaction tx;
    tx.vout.resize(1);
    tx.vout[nInput].nValue = nValue;

    // standard case, pass feerate in constructor
    COutput output1(COutPoint(tx.GetHash(), nInput), tx.vout.at(nInput), /*depth=*/1, input_bytes, /*solvable=*/true, /*safe=*/true, /*time=*/0, /*from_me=*/false, feerate);
    const CAmount expected_ev1 = 9852; // 10000 - 148
    BOOST_CHECK_EQUAL(output1.GetEffectiveValue(), expected_ev1);

    // input bytes unknown (input_bytes = -1), pass feerate in constructor
    COutput output2(COutPoint(tx.GetHash(), nInput), tx.vout.at(nInput), /*depth=*/1, /*input_bytes=*/-1, /*solvable=*/true, /*safe=*/true, /*time=*/0, /*from_me=*/ false, feerate);
    BOOST_CHECK_EQUAL(output2.GetEffectiveValue(), nValue); // The effective value should be equal to the absolute value if input_bytes is -1

    // negative effective value, pass feerate in constructor
    COutput output3(COutPoint(tx.GetHash(), nInput), tx.vout.at(nInput), /*depth=*/1, input_bytes, /*solvable=*/true, /*safe=*/true, /*time=*/0, /*from_me=*/false, CFeeRate(100000));
    const CAmount expected_ev3 = -4800; // 10000 - 14800
    BOOST_CHECK_EQUAL(output3.GetEffectiveValue(), expected_ev3);

    // standard case, pass fees in constructor
    const CAmount fees = 148;
    COutput output4(COutPoint(tx.GetHash(), nInput), tx.vout.at(nInput), /*depth=*/1, input_bytes, /*solvable=*/true, /*safe=*/true, /*time=*/0, /*from_me=*/false, fees);
    BOOST_CHECK_EQUAL(output4.GetEffectiveValue(), expected_ev1);

    // input bytes unknown (input_bytes = -1), pass fees in constructor
    COutput output5(COutPoint(tx.GetHash(), nInput), tx.vout.at(nInput), /*depth=*/1, /*input_bytes=*/-1, /*solvable=*/true, /*safe=*/true, /*time=*/0, /*from_me=*/false, /*fees=*/0);
    BOOST_CHECK_EQUAL(output5.GetEffectiveValue(), nValue); // The effective value should be equal to the absolute value if input_bytes is -1
}

static util::Result<SelectionResult> CoinGrinder(const CAmount& target,
                                                    const CoinSelectionParams& cs_params,
                                                    const node::NodeContext& m_node,
                                                    int max_selection_weight,
                                                    std::function<CoinsResult(CWallet&)> coin_setup)
{
    std::unique_ptr<CWallet> wallet = NewWallet(m_node);
    CoinEligibilityFilter filter(0, 0, 0); // accept all coins without ancestors
    Groups group = GroupOutputs(*wallet, coin_setup(*wallet), cs_params, {{filter}})[filter].all_groups;
    return CoinGrinder(group.positive_group, target, cs_params.m_min_change_target, max_selection_weight);
}

BOOST_AUTO_TEST_CASE(coin_grinder_tests)
{
    // Test Coin Grinder:
    // 1) Insufficient funds, select all provided coins and fail.
    // 2) Exceeded max weight, coin selection always surpasses the max allowed weight.
    // 3) Select coins without surpassing the max weight (some coins surpasses the max allowed weight, some others not)
    // 4) Test that two less valuable UTXOs with a combined lower weight are preferred over a more valuable heavier UTXO
    // 5) Test finding a solution in a UTXO pool with mixed weights
    // 6) Test that the lightest solution among many clones is found
    // 7) Test that lots of tiny UTXOs can be skipped if they are too heavy while there are enough funds in lookahead

    FastRandomContext rand;
    CoinSelectionParams dummy_params{ // Only used to provide the 'avoid_partial' flag.
            rand,
            /*change_output_size=*/34,
            /*change_spend_size=*/68,
            /*min_change_target=*/CENT,
            /*effective_feerate=*/CFeeRate(5000),
            /*long_term_feerate=*/CFeeRate(2000),
            /*discard_feerate=*/CFeeRate(1000),
            /*tx_noinputs_size=*/10 + 34, // static header size + output size
            /*avoid_partial=*/false,
    };

    {
        // #########################################################
        // 1) Insufficient funds, select all provided coins and fail
        // #########################################################
        CAmount target = 49.5L * COIN;
        int max_selection_weight = 10'000; // high enough to not fail for this reason.
        const auto& res = CoinGrinder(target, dummy_params, m_node, max_selection_weight, [&](CWallet& wallet) {
            CoinsResult available_coins;
            for (int j = 0; j < 10; ++j) {
                add_coin(available_coins, wallet, CAmount(1 * COIN));
                add_coin(available_coins, wallet, CAmount(2 * COIN));
            }
            return available_coins;
        });
        BOOST_CHECK(!res);
        BOOST_CHECK(util::ErrorString(res).empty()); // empty means "insufficient funds"
    }

    {
        // ###########################
        // 2) Test max weight exceeded
        // ###########################
        CAmount target = 29.5L * COIN;
        int max_selection_weight = 3000;
        const auto& res = CoinGrinder(target, dummy_params, m_node, max_selection_weight, [&](CWallet& wallet) {
            CoinsResult available_coins;
            for (int j = 0; j < 10; ++j) {
                add_coin(available_coins, wallet, CAmount(1 * COIN), CFeeRate(5000), 144, false, 0, true);
                add_coin(available_coins, wallet, CAmount(2 * COIN), CFeeRate(5000), 144, false, 0, true);
            }
            return available_coins;
        });
        BOOST_CHECK(!res);
        BOOST_CHECK(util::ErrorString(res).original.find("The inputs size exceeds the maximum weight") != std::string::npos);
    }

    {
        // ###############################################################################################################
        // 3) Test that the lowest-weight solution is found when some combinations would exceed the allowed weight
        // ################################################################################################################
        CAmount target = 25.33L * COIN;
        int max_selection_weight = 10'000; // WU
        const auto& res = CoinGrinder(target, dummy_params, m_node, max_selection_weight, [&](CWallet& wallet) {
            CoinsResult available_coins;
            for (int j = 0; j < 60; ++j) { // 60 UTXO --> 19,8 BTC total --> 60 × 272 WU = 16320 WU
                add_coin(available_coins, wallet, CAmount(0.33 * COIN), CFeeRate(5000), 144, false, 0, true);
            }
            for (int i = 0; i < 10; i++) { // 10 UTXO --> 20 BTC total --> 10 × 272 WU = 2720 WU
                add_coin(available_coins, wallet, CAmount(2 * COIN), CFeeRate(5000), 144, false, 0, true);
            }
            return available_coins;
        });
        SelectionResult expected_result(CAmount(0), SelectionAlgorithm::CG);
        for (int i = 0; i < 10; ++i) {
            add_coin(2 * COIN, i, expected_result);
        }
        for (int j = 0; j < 17; ++j) {
            add_coin(0.33 * COIN, j + 10, expected_result);
        }
        BOOST_CHECK(EquivalentResult(expected_result, *res));
        // Demonstrate how following improvements reduce iteration count and catch any regressions in the future.
        size_t expected_attempts = 37;
        BOOST_CHECK_MESSAGE(res->GetSelectionsEvaluated() == expected_attempts, strprintf("Expected %i attempts, but got %i", expected_attempts, res->GetSelectionsEvaluated()));
    }

    {
        // #################################################################################################################
        // 4) Test that two less valuable UTXOs with a combined lower weight are preferred over a more valuable heavier UTXO
        // #################################################################################################################
        CAmount target =  1.9L * COIN;
        int max_selection_weight = 400'000; // WU
        const auto& res = CoinGrinder(target, dummy_params, m_node, max_selection_weight, [&](CWallet& wallet) {
            CoinsResult available_coins;
            add_coin(available_coins, wallet, CAmount(2 * COIN), CFeeRate(5000), 144, false, 0, true, 148);
            add_coin(available_coins, wallet, CAmount(1 * COIN), CFeeRate(5000), 144, false, 0, true, 68);
            add_coin(available_coins, wallet, CAmount(1 * COIN), CFeeRate(5000), 144, false, 0, true, 68);
            return available_coins;
        });
        SelectionResult expected_result(CAmount(0), SelectionAlgorithm::CG);
        add_coin(1 * COIN, 1, expected_result);
        add_coin(1 * COIN, 2, expected_result);
        BOOST_CHECK(EquivalentResult(expected_result, *res));
        // Demonstrate how following improvements reduce iteration count and catch any regressions in the future.
        size_t expected_attempts = 3;
        BOOST_CHECK_MESSAGE(res->GetSelectionsEvaluated() == expected_attempts, strprintf("Expected %i attempts, but got %i", expected_attempts, res->GetSelectionsEvaluated()));
    }

    {
        // ###############################################################################################################
        // 5) Test finding a solution in a UTXO pool with mixed weights
        // ################################################################################################################
        CAmount target = 30L * COIN;
        int max_selection_weight = 400'000; // WU
        const auto& res = CoinGrinder(target, dummy_params, m_node, max_selection_weight, [&](CWallet& wallet) {
            CoinsResult available_coins;
            for (int j = 0; j < 5; ++j) {
                // Add heavy coins {3, 6, 9, 12, 15}
                add_coin(available_coins, wallet, CAmount((3 + 3 * j) * COIN), CFeeRate(5000), 144, false, 0, true, 350);
                // Add medium coins {2, 5, 8, 11, 14}
                add_coin(available_coins, wallet, CAmount((2 + 3 * j) * COIN), CFeeRate(5000), 144, false, 0, true, 250);
                // Add light coins {1, 4, 7, 10, 13}
                add_coin(available_coins, wallet, CAmount((1 + 3 * j) * COIN), CFeeRate(5000), 144, false, 0, true, 150);
            }
            return available_coins;
        });
        BOOST_CHECK(res);
        SelectionResult expected_result(CAmount(0), SelectionAlgorithm::CG);
        add_coin(14 * COIN, 1, expected_result);
        add_coin(13 * COIN, 2, expected_result);
        add_coin(4 * COIN, 3, expected_result);
        BOOST_CHECK(EquivalentResult(expected_result, *res));
        // Demonstrate how following improvements reduce iteration count and catch any regressions in the future.
        size_t expected_attempts = 92;
        BOOST_CHECK_MESSAGE(res->GetSelectionsEvaluated() == expected_attempts, strprintf("Expected %i attempts, but got %i", expected_attempts, res->GetSelectionsEvaluated()));
    }

    {
        // #################################################################################################################
        // 6) Test that the lightest solution among many clones is found
        // #################################################################################################################
        CAmount target =  9.9L * COIN;
        int max_selection_weight = 400'000; // WU
        const auto& res = CoinGrinder(target, dummy_params, m_node, max_selection_weight, [&](CWallet& wallet) {
            CoinsResult available_coins;
            // Expected Result: 4 + 3 + 2 + 1 = 10 BTC at 400 vB
            add_coin(available_coins, wallet, CAmount(4 * COIN), CFeeRate(5000), 144, false, 0, true, 100);
            add_coin(available_coins, wallet, CAmount(3 * COIN), CFeeRate(5000), 144, false, 0, true, 100);
            add_coin(available_coins, wallet, CAmount(2 * COIN), CFeeRate(5000), 144, false, 0, true, 100);
            add_coin(available_coins, wallet, CAmount(1 * COIN), CFeeRate(5000), 144, false, 0, true, 100);
            // Distracting clones:
            for (int j = 0; j < 100; ++j) {
                add_coin(available_coins, wallet, CAmount(8 * COIN), CFeeRate(5000), 144, false, 0, true, 1000);
            }
            for (int j = 0; j < 100; ++j) {
                add_coin(available_coins, wallet, CAmount(7 * COIN), CFeeRate(5000), 144, false, 0, true, 800);
            }
            for (int j = 0; j < 100; ++j) {
                add_coin(available_coins, wallet, CAmount(6 * COIN), CFeeRate(5000), 144, false, 0, true, 600);
            }
            for (int j = 0; j < 100; ++j) {
                add_coin(available_coins, wallet, CAmount(5 * COIN), CFeeRate(5000), 144, false, 0, true, 400);
            }
            return available_coins;
        });
        SelectionResult expected_result(CAmount(0), SelectionAlgorithm::CG);
        add_coin(4 * COIN, 0, expected_result);
        add_coin(3 * COIN, 0, expected_result);
        add_coin(2 * COIN, 0, expected_result);
        add_coin(1 * COIN, 0, expected_result);
        BOOST_CHECK(EquivalentResult(expected_result, *res));
        // Demonstrate how following improvements reduce iteration count and catch any regressions in the future.
        size_t expected_attempts = 38;
        BOOST_CHECK_MESSAGE(res->GetSelectionsEvaluated() == expected_attempts, strprintf("Expected %i attempts, but got %i", expected_attempts, res->GetSelectionsEvaluated()));
    }

    {
        // #################################################################################################################
        // 7) Test that lots of tiny UTXOs can be skipped if they are too heavy while there are enough funds in lookahead
        // #################################################################################################################
        CAmount target =  1.9L * COIN;
        int max_selection_weight = 40000; // WU
        const auto& res = CoinGrinder(target, dummy_params, m_node, max_selection_weight, [&](CWallet& wallet) {
            CoinsResult available_coins;
            add_coin(available_coins, wallet, CAmount(1.8 * COIN), CFeeRate(5000), 144, false, 0, true, 2500);
            add_coin(available_coins, wallet, CAmount(1 * COIN), CFeeRate(5000), 144, false, 0, true, 1000);
            add_coin(available_coins, wallet, CAmount(1 * COIN), CFeeRate(5000), 144, false, 0, true, 1000);
            for (int j = 0; j < 100; ++j) {
                // make a 100 unique coins only differing by one sat
                add_coin(available_coins, wallet, CAmount(0.01 * COIN + j), CFeeRate(5000), 144, false, 0, true, 110);
            }
            return available_coins;
        });
        SelectionResult expected_result(CAmount(0), SelectionAlgorithm::CG);
        add_coin(1 * COIN, 1, expected_result);
        add_coin(1 * COIN, 2, expected_result);
        BOOST_CHECK(EquivalentResult(expected_result, *res));
        // Demonstrate how following improvements reduce iteration count and catch any regressions in the future.
        size_t expected_attempts = 7;
        BOOST_CHECK_MESSAGE(res->GetSelectionsEvaluated() == expected_attempts, strprintf("Expected %i attempts, but got %i", expected_attempts, res->GetSelectionsEvaluated()));
    }

    {
        // #################################################################################################################
        // 8) Test input set that has a solution will not find a solution before reaching the attempt limit
        // #################################################################################################################
        CAmount target = 8 * COIN;
        int max_selection_weight = 3200; // WU
        dummy_params.m_min_change_target = 0;
        const auto& result_a = CoinGrinder(target, dummy_params, m_node, max_selection_weight, [&](CWallet& wallet) {
            CoinsResult doppelgangers;
            for (int i = 0; i < 18; ++i) {
                add_coin(doppelgangers, wallet, CAmount(1 * COIN + i), CFeeRate(0), 144, false, 0, true, 96 + i);
            }
            return doppelgangers;
        });
        BOOST_CHECK(result_a);
        SelectionResult expected_result(CAmount(0), SelectionAlgorithm::CG);
        for (int i = 0; i < 8; ++i) {
          add_coin(1 * COIN + i, 0, expected_result);
        }
        BOOST_CHECK(EquivalentResult(expected_result, *result_a));
        // Demonstrate a solution is found before the attempts limit is reached.
        size_t expected_attempts = 87'525;
        BOOST_CHECK_MESSAGE(result_a->GetSelectionsEvaluated() == expected_attempts, strprintf("Expected %i attempts, but got %i", expected_attempts, result_a->GetSelectionsEvaluated()));

        // Adding one more doppelganger causes the attempt limit to be reached before finding a solution.
        const auto& result_b = CoinGrinder(target, dummy_params, m_node, max_selection_weight, [&](CWallet& wallet) {
            CoinsResult doppelgangers;
            for (int i = 0; i < 19; ++i) {
                add_coin(doppelgangers, wallet, CAmount(1 * COIN + i), CFeeRate(0), 144, false, 0, true, 96 + i);
            }
            return doppelgangers;
        });
        BOOST_CHECK(!result_b);
    }
}

static util::Result<SelectionResult> select_coins(const CAmount& target, const CoinSelectionParams& cs_params, const CCoinControl& cc, std::function<CoinsResult(CWallet&)> coin_setup, const node::NodeContext& m_node)
{
    std::unique_ptr<CWallet> wallet = NewWallet(m_node);
    auto available_coins = coin_setup(*wallet);

    LOCK(wallet->cs_wallet);
    auto result = SelectCoins(*wallet, available_coins, /*pre_set_inputs=*/ {}, target, cc, cs_params);
    if (result) {
        const auto signedTxSize = 10 + 34 + 68 * result->GetInputSet().size(); // static header size + output size + inputs size (P2WPKH)
        BOOST_CHECK_LE(signedTxSize * WITNESS_SCALE_FACTOR, MAX_STANDARD_TX_WEIGHT);

        BOOST_CHECK_GE(result->GetSelectedValue(), target);
    }
    return result;
}

static bool has_coin(const OutputSet& set, CAmount amount)
{
    return std::any_of(set.begin(), set.end(), [&](const auto& coin) { return coin->GetEffectiveValue() == amount; });
}

BOOST_AUTO_TEST_CASE(check_max_selection_weight)
{
    const CAmount target = 49.5L * COIN;
    CCoinControl cc;

    FastRandomContext rand;
    CoinSelectionParams cs_params{
        rand,
        /*change_output_size=*/34,
        /*change_spend_size=*/68,
        /*min_change_target=*/CENT,
        /*effective_feerate=*/CFeeRate(0),
        /*long_term_feerate=*/CFeeRate(0),
        /*discard_feerate=*/CFeeRate(0),
        /*tx_noinputs_size=*/10 + 34, // static header size + output size
        /*avoid_partial=*/false,
    };

    int max_weight = MAX_STANDARD_TX_WEIGHT - WITNESS_SCALE_FACTOR * (cs_params.tx_noinputs_size + cs_params.change_output_size);
    {
        // Scenario 1:
        // The actor starts with 1x 50.0 BTC and 1515x 0.033 BTC (~100.0 BTC total) unspent outputs
        // Then tries to spend 49.5 BTC
        // The 50.0 BTC output should be selected, because the transaction would otherwise be too large

        // Perform selection

        const auto result = select_coins(
            target, cs_params, cc, [&](CWallet& wallet) {
                CoinsResult available_coins;
                for (int j = 0; j < 1515; ++j) {
                    add_coin(available_coins, wallet, CAmount(0.033 * COIN), CFeeRate(0), 144, false, 0, true);
                }

                add_coin(available_coins, wallet, CAmount(50 * COIN), CFeeRate(0), 144, false, 0, true);
                return available_coins;
            },
            m_node);

        BOOST_CHECK(result);
        // Verify that the 50 BTC UTXO was selected, and result is below max_weight
        BOOST_CHECK(has_coin(result->GetInputSet(), CAmount(50 * COIN)));
        BOOST_CHECK_LE(result->GetWeight(), max_weight);
    }

    {
        // Scenario 2:

        // The actor starts with 400x 0.0625 BTC and 2000x 0.025 BTC (75.0 BTC total) unspent outputs
        // Then tries to spend 49.5 BTC
        // A combination of coins should be selected, such that the created transaction is not too large

        // Perform selection
        const auto result = select_coins(
            target, cs_params, cc, [&](CWallet& wallet) {
                CoinsResult available_coins;
                for (int j = 0; j < 400; ++j) {
                    add_coin(available_coins, wallet, CAmount(0.0625 * COIN), CFeeRate(0), 144, false, 0, true);
                }
                for (int j = 0; j < 2000; ++j) {
                    add_coin(available_coins, wallet, CAmount(0.025 * COIN), CFeeRate(0), 144, false, 0, true);
                }
                return available_coins;
            },
            m_node);

        BOOST_CHECK(has_coin(result->GetInputSet(), CAmount(0.0625 * COIN)));
        BOOST_CHECK(has_coin(result->GetInputSet(), CAmount(0.025 * COIN)));
        BOOST_CHECK_LE(result->GetWeight(), max_weight);
    }

    {
        // Scenario 3:

        // The actor starts with 1515x 0.033 BTC (49.995 BTC total) unspent outputs
        // No results should be returned, because the transaction would be too large

        // Perform selection
        const auto result = select_coins(
            target, cs_params, cc, [&](CWallet& wallet) {
                CoinsResult available_coins;
                for (int j = 0; j < 1515; ++j) {
                    add_coin(available_coins, wallet, CAmount(0.033 * COIN), CFeeRate(0), 144, false, 0, true);
                }
                return available_coins;
            },
            m_node);

        // No results
        // 1515 inputs * 68 bytes = 103,020 bytes
        // 103,020 bytes * 4 = 412,080 weight, which is above the MAX_STANDARD_TX_WEIGHT of 400,000
        BOOST_CHECK(!result);
    }
}

BOOST_AUTO_TEST_CASE(SelectCoins_effective_value_test)
{
    // Test that the effective value is used to check whether preset inputs provide sufficient funds when subtract_fee_outputs is not used.
    // This test creates a coin whose value is higher than the target but whose effective value is lower than the target.
    // The coin is selected using coin control, with m_allow_other_inputs = false. SelectCoins should fail due to insufficient funds.

    std::unique_ptr<CWallet> wallet = NewWallet(m_node);

    CoinsResult available_coins;
    {
        std::unique_ptr<CWallet> dummyWallet = NewWallet(m_node, /*wallet_name=*/"dummy");
        add_coin(available_coins, *dummyWallet, 100000); // 0.001 BTC
    }

    CAmount target{99900}; // 0.000999 BTC

    FastRandomContext rand;
    CoinSelectionParams cs_params{
        rand,
        /*change_output_size=*/34,
        /*change_spend_size=*/148,
        /*min_change_target=*/1000,
        /*effective_feerate=*/CFeeRate(3000),
        /*long_term_feerate=*/CFeeRate(1000),
        /*discard_feerate=*/CFeeRate(1000),
        /*tx_noinputs_size=*/0,
        /*avoid_partial=*/false,
    };
    CCoinControl cc;
    cc.m_allow_other_inputs = false;
    COutput output = available_coins.All().at(0);
    cc.SetInputWeight(output.outpoint, 148);
    cc.Select(output.outpoint).SetTxOut(output.txout);

    LOCK(wallet->cs_wallet);
    const auto preset_inputs = *Assert(FetchSelectedInputs(*wallet, cc, cs_params));
    available_coins.Erase({available_coins.coins[OutputType::BECH32].begin()->outpoint});

    const auto result = SelectCoins(*wallet, available_coins, preset_inputs, target, cc, cs_params);
    BOOST_CHECK(!result);
}

BOOST_AUTO_TEST_CASE(SelectCoins_rejects_overrange_preset_and_automatic_inputs)
{
    std::unique_ptr<CWallet> wallet = NewWallet(m_node);
    std::unique_ptr<CWallet> dummy_wallet = NewWallet(m_node, /*wallet_name=*/"merge_range_dummy");
    CoinsResult available_coins;
    add_coin(available_coins, *dummy_wallet, 1, CFeeRate(0));

    const CAmount max_money{Params().GetConsensus().max_money};
    CMutableTransaction preset_tx;
    preset_tx.nLockTime = nextLockTime++;
    preset_tx.vout.emplace_back(max_money, CScript{});
    CoinsResult preset_inputs;
    preset_inputs.Add(OutputType::BECH32, COutput(COutPoint(preset_tx.GetHash(), 0), preset_tx.vout[0], 1, 1, true, true, 0, false, 1));

    FastRandomContext rand{true};
    CoinSelectionParams params{
        rand,
        /*change_output_size=*/34,
        /*change_spend_size=*/148,
        /*min_change_target=*/1,
        /*effective_feerate=*/CFeeRate(0),
        /*long_term_feerate=*/CFeeRate(0),
        /*discard_feerate=*/CFeeRate(0),
        /*tx_noinputs_size=*/0,
        /*avoid_partial=*/false,
    };
    CCoinControl coin_control;
    coin_control.m_allow_other_inputs = true;

    LOCK(wallet->cs_wallet);
    CoinsResult automatic_available{available_coins};
    const auto automatic_result = SelectCoins(*wallet, automatic_available, CoinsResult{}, 1, coin_control, params);
    BOOST_REQUIRE(automatic_result);
    const auto result = SelectCoins(*wallet, available_coins, preset_inputs, max_money, coin_control, params);
    BOOST_CHECK(!result);
}

BOOST_AUTO_TEST_CASE(FetchSelectedInputs_rejects_individually_out_of_range_outputs)
{
    std::unique_ptr<CWallet> wallet = NewWallet(m_node);
    CMutableTransaction tx;
    tx.nLockTime = nextLockTime++;
    tx.vout.emplace_back(2 * COIN, CScript{});
    tx.vout.emplace_back(-COIN, CScript{});
    const CTransactionRef tx_ref{MakeTransactionRef(tx)};

    CCoinControl coin_control;
    coin_control.Select(COutPoint{tx_ref->GetHash(), 0}).SetTxOut(tx_ref->vout[0]);
    coin_control.Select(COutPoint{tx_ref->GetHash(), 1}).SetTxOut(tx_ref->vout[1]);
    coin_control.SetInputWeight(COutPoint{tx_ref->GetHash(), 0}, 148);
    coin_control.SetInputWeight(COutPoint{tx_ref->GetHash(), 1}, 148);

    FastRandomContext rand{true};
    CoinSelectionParams params{
        rand,
        /*change_output_size=*/34,
        /*change_spend_size=*/148,
        /*min_change_target=*/1,
        /*effective_feerate=*/CFeeRate(0),
        /*long_term_feerate=*/CFeeRate(0),
        /*discard_feerate=*/CFeeRate(0),
        /*tx_noinputs_size=*/0,
        /*avoid_partial=*/false,
    };
    LOCK(wallet->cs_wallet);
    BOOST_CHECK(!FetchSelectedInputs(*wallet, coin_control, params));
}

BOOST_AUTO_TEST_CASE(coins_result_discarded_balance_uses_selection_amount_mode)
{
    auto make_coin = [](int locktime, CAmount value, CAmount fee) {
        CMutableTransaction tx;
        tx.nLockTime = locktime;
        tx.vout.emplace_back(value, CScript{});
        return COutput(COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, fee);
    };
    const COutput eligible{make_coin(1728, 70, 10)};
    const COutput discarded{make_coin(1729, 40, 30)};
    CoinsResult coins;
    coins.Add(OutputType::BECH32, eligible);
    coins.Add(OutputType::BECH32, discarded);

    OutputGroup discarded_group;
    discarded_group.Insert(std::make_shared<COutput>(discarded), 0, 0);
    std::vector<OutputGroup> discarded_groups{discarded_group};
    const auto effective_remaining{coins.GetAvailableAmountAfterDiscarding(discarded_groups, /*subtract_fee_outputs=*/false)};
    BOOST_REQUIRE(effective_remaining);
    BOOST_CHECK_EQUAL(*effective_remaining, 60);

    discarded_groups[0].m_subtract_fee_outputs = true;
    const auto raw_remaining{coins.GetAvailableAmountAfterDiscarding(discarded_groups, /*subtract_fee_outputs=*/true)};
    BOOST_REQUIRE(raw_remaining);
    BOOST_CHECK_EQUAL(*raw_remaining, 70);
}

BOOST_AUTO_TEST_CASE(coins_result_long_chain_discard_total_uses_inclusive_limits)
{
    auto make_group = [](int locktime, CAmount value, CAmount fee, size_t ancestors, size_t cluster_count) {
        CMutableTransaction tx;
        tx.nLockTime = locktime;
        tx.vout.emplace_back(value, CScript{});
        auto coin = std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, fee);
        OutputGroup group;
        group.Insert(coin, ancestors, cluster_count);
        return group;
    };
    CoinsResult coins;
    std::vector<OutputGroup> discarded_groups{
        make_group(1730, 100, 0, 0, 0),  // below both limits
        make_group(1731, 20, 10, 5, 0),  // ancestor limit is inclusive
        make_group(1732, 30, 10, 0, 5),  // cluster limit is inclusive
        make_group(1733, 40, 10, 4, 4),  // below both limits
    };
    const auto long_chain_total{coins.GetDiscardedLongChainAmount(discarded_groups, 5, 5)};
    BOOST_REQUIRE(long_chain_total);
    BOOST_CHECK_EQUAL(*long_chain_total, 30);
    for (auto& group : discarded_groups) group.m_subtract_fee_outputs = true;
    const auto raw_long_chain_total{coins.GetDiscardedLongChainAmount(discarded_groups, 5, 5)};
    BOOST_REQUIRE(raw_long_chain_total);
    BOOST_CHECK_EQUAL(*raw_long_chain_total, 50);
    const auto effective_classification{coins.HasLongChainFundsForTarget(0, *long_chain_total, 31)};
    BOOST_REQUIRE(effective_classification);
    BOOST_CHECK(!*effective_classification);
    const auto raw_classification{coins.HasLongChainFundsForTarget(0, *raw_long_chain_total, 31)};
    BOOST_REQUIRE(raw_classification);
    BOOST_CHECK(*raw_classification);

    const CAmount max_money{Params().GetConsensus().max_money};
    discarded_groups = {
        make_group(1734, max_money, 0, 5, 0),
        make_group(1735, max_money, 0, 0, 5),
    };
    BOOST_CHECK(!coins.GetDiscardedLongChainAmount(discarded_groups, 5, 5));
}

BOOST_AUTO_TEST_CASE(coins_result_long_chain_diagnostic_uses_strict_target_boundary)
{
    CoinsResult coins;
    const auto equal_total{coins.HasLongChainFundsForTarget(9, 1, 10)};
    BOOST_REQUIRE(equal_total);
    BOOST_CHECK(!*equal_total);

    const auto above_target{coins.HasLongChainFundsForTarget(9, 2, 10)};
    BOOST_REQUIRE(above_target);
    BOOST_CHECK(*above_target);

    const auto already_covered{coins.HasLongChainFundsForTarget(10, 2, 10)};
    BOOST_REQUIRE(already_covered);
    BOOST_CHECK(!*already_covered);

    const CAmount max_money{Params().GetConsensus().max_money};
    BOOST_CHECK(!coins.HasLongChainFundsForTarget(max_money - 1, 2, max_money));
    BOOST_CHECK(!coins.HasLongChainFundsForTarget(-1, 0, 1));
}

BOOST_AUTO_TEST_CASE(coins_result_long_chain_diagnostic_preserves_negative_effective_amount)
{
    CMutableTransaction tx;
    tx.nLockTime = 1736;
    tx.vout.emplace_back(10, CScript{});
    auto coin = std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, 20);
    OutputGroup group;
    group.Insert(coin, 5, 0);
    std::vector<OutputGroup> discarded_groups{group};
    CoinsResult coins;

    const auto effective_total{coins.GetDiscardedLongChainAmount(discarded_groups, 5, 5)};
    BOOST_REQUIRE(effective_total);
    BOOST_CHECK_EQUAL(*effective_total, -10);
    const auto effective_classification{coins.HasLongChainFundsForTarget(0, *effective_total, 1)};
    BOOST_REQUIRE(effective_classification);
    BOOST_CHECK(!*effective_classification);

    discarded_groups[0].m_subtract_fee_outputs = true;
    const auto raw_total{coins.GetDiscardedLongChainAmount(discarded_groups, 5, 5)};
    BOOST_REQUIRE(raw_total);
    BOOST_CHECK_EQUAL(*raw_total, 10);
    const auto raw_classification{coins.HasLongChainFundsForTarget(0, *raw_total, 1)};
    BOOST_REQUIRE(raw_classification);
    BOOST_CHECK(*raw_classification);
}

BOOST_AUTO_TEST_CASE(automatic_coin_selection_long_chain_diagnostic_selects_raw_or_effective_mode)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    std::unique_ptr<CWallet> wallet{NewWallet(m_node)};
    WITH_LOCK(wallet->cs_wallet, wallet->SetLastBlockProcessed(300, uint256{}));
    CoinsResult available_coins;
    CMutableTransaction available_tx;
    available_tx.nLockTime = 1740;
    available_tx.vout.emplace_back(60, CScript{});
    available_coins.Add(OutputType::BECH32,
                        COutput(COutPoint(available_tx.GetHash(), 0), available_tx.vout[0], 6, 148,
                                true, true, 0, false, 20));
    BOOST_CHECK(!CheckCoinSelectionFunds(available_coins, {}, 40, 5, 5, false));
    BOOST_CHECK(CheckCoinSelectionFunds(available_coins, {}, -1, 5, 5, false));
    BOOST_CHECK(CheckCoinSelectionFunds(available_coins, {}, max_money + 1, 5, 5, false));
    CoinsResult max_balance;
    CMutableTransaction max_tx;
    max_tx.nLockTime = 1743;
    max_tx.vout.emplace_back(max_money, CScript{});
    max_balance.Add(OutputType::BECH32,
                    COutput(COutPoint(max_tx.GetHash(), 0), max_tx.vout[0], 6, 148,
                            true, true, 0, false, 0));
    BOOST_CHECK(!CheckCoinSelectionFunds(max_balance, {}, max_money, 5, 5, false));
    BOOST_CHECK(CheckCoinSelectionFunds(max_balance, {}, max_money + 1, 5, 5, false));

    auto make_group = [](int locktime, CAmount value, CAmount fee) {
        CMutableTransaction tx;
        tx.nLockTime = locktime;
        tx.vout.emplace_back(value, CScript{});
        auto coin = std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, fee);
        OutputGroup group;
        group.Insert(coin, 5, 0);
        return group;
    };
    std::vector<OutputGroup> discarded_groups{make_group(1741, 20, 10), make_group(1742, 30, 10)};
    const auto effective_result{CheckCoinSelectionFunds(available_coins, discarded_groups, 41, 5, 5, false)};
    BOOST_REQUIRE(effective_result);
    BOOST_CHECK(effective_result->message.original.empty());

    for (auto& group : discarded_groups) group.m_subtract_fee_outputs = true;
    const auto raw_result{CheckCoinSelectionFunds(available_coins, discarded_groups, 41, 5, 5, true)};
    BOOST_REQUIRE(raw_result);
    BOOST_CHECK_EQUAL(raw_result->message.original,
                      "Unconfirmed UTXOs are available, but spending them creates a chain of transactions that will be rejected by the mempool");
}

BOOST_AUTO_TEST_CASE(automatic_coin_selection_long_chain_diagnostic_uses_node_mempool_ancestry)
{
    std::unique_ptr<CWallet> wallet{NewWallet(m_node)};
    WITH_LOCK(wallet->cs_wallet, wallet->SetLastBlockProcessed(300, uint256{}));
    wallet->m_spend_zero_conf_change = true;
    unsigned int max_ancestors{0};
    unsigned int max_descendants{0};
    wallet->chain().getPackageLimits(max_ancestors, max_descendants);
    BOOST_REQUIRE_GT(max_ancestors, 1U);
    BOOST_REQUIRE(m_node.mempool);

    std::vector<CTransactionRef> chain;
    Txid parent_hash{};
    TestMemPoolEntryHelper entry;
    for (unsigned int i = 0; i < max_ancestors; ++i) {
        CMutableTransaction tx;
        tx.nLockTime = 2000 + i;
        tx.vin.emplace_back(COutPoint(parent_hash, 0));
        tx.vout.emplace_back(60, CScript{});
        auto tx_ref{MakeTransactionRef(tx)};
        TryAddToMempool(*m_node.mempool, entry.Fee(1000).FromTx(tx_ref));
        if (!m_node.mempool->exists(tx_ref->GetHash())) break;
        chain.emplace_back(tx_ref);
        parent_hash = tx_ref->GetHash();
    }

    size_t ancestors{0};
    size_t cluster_count{0};
    if (!chain.empty()) wallet->chain().getTransactionAncestry(chain.back()->GetHash(), ancestors, cluster_count);

    CoinsResult available_coins;
    if (!chain.empty()) {
        available_coins.Add(OutputType::BECH32,
                            COutput(COutPoint(chain.back()->GetHash(), 0), chain.back()->vout[0], 0, 148,
                                    true, true, 0, true, 20));
    }
    FastRandomContext rng{};
    CoinSelectionParams params{rng, 31, 68, 0, CFeeRate(0), CFeeRate(0), CFeeRate(0), 0, false};
    bool effective_failed{false};
    std::string effective_message;
    bool raw_failed{false};
    std::string raw_message;
    if (!chain.empty()) {
        const auto effective_result{WITH_LOCK(wallet->cs_wallet, return AutomaticCoinSelection(*wallet, available_coins, 41, params))};
        effective_failed = !effective_result;
        effective_message = util::ErrorString(effective_result).original;
        params.m_subtract_fee_outputs = true;
        const auto raw_result{WITH_LOCK(wallet->cs_wallet, return AutomaticCoinSelection(*wallet, available_coins, 41, params))};
        raw_failed = !raw_result;
        raw_message = util::ErrorString(raw_result).original;
    }
    if (!chain.empty()) {
        LOCK(m_node.mempool->cs);
        m_node.mempool->removeRecursive(*chain.front(), MemPoolRemovalReason::EXPIRY);
    }

    BOOST_CHECK_EQUAL(chain.size(), max_ancestors);
    BOOST_CHECK_EQUAL(ancestors, max_ancestors);
    BOOST_CHECK_GE(cluster_count, max_ancestors);
    BOOST_CHECK(effective_failed);
    BOOST_CHECK(effective_message.empty());
    BOOST_CHECK(raw_failed);
    BOOST_CHECK_EQUAL(raw_message,
                      "Unconfirmed UTXOs are available, but spending them creates a chain of transactions that will be rejected by the mempool");
}

BOOST_FIXTURE_TEST_CASE(wallet_coinsresult_test, BasicTestingSetup)
{
    // Test case to verify CoinsResult object sanity.
    CoinsResult available_coins;
    {
        std::unique_ptr<CWallet> dummyWallet = NewWallet(m_node, /*wallet_name=*/"dummy");

        // Add some coins to 'available_coins'
        for (int i=0; i<10; i++) {
            add_coin(available_coins, *dummyWallet, 1 * COIN);
        }
    }

    {
        // First test case, check that 'CoinsResult::Erase' function works as expected.
        // By trying to erase two elements from the 'available_coins' object.
        std::unordered_set<COutPoint, SaltedOutpointHasher> outs_to_remove;
        const auto& coins = available_coins.All();
        for (int i = 0; i < 2; i++) {
            outs_to_remove.emplace(coins[i].outpoint);
        }
        available_coins.Erase(outs_to_remove);

        // Check that the elements were actually removed.
        const auto& updated_coins = available_coins.All();
        for (const auto& out: outs_to_remove) {
            auto it = std::find_if(updated_coins.begin(), updated_coins.end(), [&out](const COutput &coin) {
                return coin.outpoint == out;
            });
            BOOST_CHECK(it == updated_coins.end());
        }
        // And verify that no extra element were removed
        BOOST_CHECK_EQUAL(available_coins.Size(), 8);
    }
}

BOOST_AUTO_TEST_CASE(total_bump_fee_aggregation_obeys_active_money_range)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    auto add_bumped_coin = [max_money](SelectionResult& result, int locktime) {
        CMutableTransaction tx;
        tx.nLockTime = locktime;
        tx.vout.emplace_back(max_money, CScript{});
        auto coin = std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, CAmount{0});
        coin->ApplyBumpFee(max_money);
        OutputGroup group;
        group.Insert(coin, 0, 0);
        result.AddInput(group);
    };

    SelectionResult exact{0, SelectionAlgorithm::MANUAL};
    add_bumped_coin(exact, 1);
    BOOST_REQUIRE(exact.GetTotalBumpFees());
    BOOST_CHECK_EQUAL(*exact.GetTotalBumpFees(), max_money);
    exact.SetBumpFeeDiscount(1);
    BOOST_REQUIRE(exact.GetTotalBumpFees());
    BOOST_CHECK_EQUAL(*exact.GetTotalBumpFees(), max_money - 1);
    BOOST_CHECK_THROW(exact.SetBumpFeeDiscount(max_money + 1), std::overflow_error);
    BOOST_CHECK_THROW(exact.SetBumpFeeDiscount(-1), std::overflow_error);
    BOOST_REQUIRE(exact.GetTotalBumpFees());
    BOOST_CHECK_EQUAL(*exact.GetTotalBumpFees(), max_money - 1);

    SelectionResult over_range{0, SelectionAlgorithm::MANUAL};
    add_bumped_coin(over_range, 2);
    add_bumped_coin(over_range, 3);
    BOOST_CHECK(!over_range.GetTotalBumpFees());
}

BOOST_AUTO_TEST_CASE(total_bump_fee_aggregation_rejects_mutated_coin_accounting)
{
    CMutableTransaction tx;
    tx.nLockTime = 1713;
    tx.vout.emplace_back(1000, CScript{});
    auto coin = std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, CAmount{100});
    coin->ApplyBumpFee(20);
    OutputGroup group;
    group.Insert(coin, 0, 0);

    SelectionResult result{500, SelectionAlgorithm::MANUAL};
    result.AddInput(group);
    BOOST_REQUIRE(result.GetTotalBumpFees());
    BOOST_CHECK_EQUAL(*result.GetTotalBumpFees(), 20);

    coin->ancestor_bump_fees = coin->GetFee() + 1;
    BOOST_CHECK(!result.GetTotalBumpFees());
}

BOOST_AUTO_TEST_CASE(selected_value_getters_reject_mutated_coin_accounting)
{
    CMutableTransaction tx;
    tx.nLockTime = 1714;
    tx.vout.emplace_back(1000, CScript{});
    auto coin = std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, CAmount{100});
    OutputGroup group;
    group.Insert(coin, 0, 0);

    SelectionResult result{500, SelectionAlgorithm::MANUAL};
    result.AddInput(group);
    BOOST_CHECK_EQUAL(result.GetSelectedValue(), 1000);
    BOOST_CHECK_EQUAL(result.GetSelectedEffectiveValue(), 900);

    coin->txout.nValue = 1100;
    BOOST_CHECK_THROW((void)result.GetSelectedValue(), std::invalid_argument);
    BOOST_CHECK_THROW((void)result.GetSelectedEffectiveValue(), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(bump_fee_discount_setter_rejects_excess_discount_atomically)
{
    CMutableTransaction tx;
    tx.nLockTime = 1716;
    tx.vout.emplace_back(1000, CScript{});
    auto coin = std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, CAmount{100});
    OutputGroup group;
    group.Insert(coin, 0, 0);

    SelectionResult result{500, SelectionAlgorithm::MANUAL};
    result.AddInput(group);
    BOOST_CHECK_THROW(result.SetBumpFeeDiscount(1), std::overflow_error);
    BOOST_CHECK_EQUAL(result.GetSelectedEffectiveValue(), 900);
    BOOST_REQUIRE(result.GetTotalBumpFees());
    BOOST_CHECK_EQUAL(*result.GetTotalBumpFees(), 0);

    coin->ApplyBumpFee(20);
    result.SetBumpFeeDiscount(10);
    BOOST_REQUIRE(result.GetTotalBumpFees());
    BOOST_CHECK_EQUAL(*result.GetTotalBumpFees(), 10);
}

BOOST_AUTO_TEST_CASE(selection_result_merge_preserves_bump_fee_discounts)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    auto make_bumped_group = [](int locktime, CAmount bump_fee) {
        CMutableTransaction tx;
        tx.nLockTime = locktime;
        tx.vout.emplace_back(0, CScript{});
        auto coin = std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, CAmount{0});
        coin->ApplyBumpFee(bump_fee);
        OutputGroup group;
        group.Insert(coin, 0, 0);
        return group;
    };

    SelectionResult left{0, SelectionAlgorithm::MANUAL};
    left.AddInput(make_bumped_group(5, max_money / 2));
    left.SetBumpFeeDiscount(max_money / 8);
    SelectionResult right{0, SelectionAlgorithm::MANUAL};
    right.AddInput(make_bumped_group(6, max_money / 2));
    right.SetBumpFeeDiscount(max_money / 8);

    left.Merge(right);

    BOOST_REQUIRE(left.GetTotalBumpFees());
    BOOST_CHECK_EQUAL(*left.GetTotalBumpFees(), max_money * 3 / 4);
}

BOOST_AUTO_TEST_CASE(selection_result_merge_preserves_valid_discount_after_invalid_setter_rejection)
{
    auto make_bumped_group = [](int locktime, CAmount bump_fee) {
        CMutableTransaction tx;
        tx.nLockTime = locktime;
        tx.vout.emplace_back(0, CScript{});
        auto coin = std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, CAmount{0});
        coin->ApplyBumpFee(bump_fee);
        OutputGroup group;
        group.Insert(coin, 0, 0);
        return group;
    };

    SelectionResult left{1, SelectionAlgorithm::MANUAL};
    left.AddInput(make_bumped_group(7, 10));
    left.SetBumpFeeDiscount(10);
    SelectionResult right{2, SelectionAlgorithm::BNB};
    right.AddInput(make_bumped_group(8, 0));
    BOOST_CHECK_THROW(right.SetBumpFeeDiscount(1), std::overflow_error);
    BOOST_CHECK_EQUAL(right.GetSelectedEffectiveValue(), 0);

    const size_t prior_input_count{left.GetInputSet().size()};
    const CAmount prior_target{left.GetTarget()};
    const int prior_weight{left.GetWeight()};
    left.Merge(right);
    BOOST_CHECK_EQUAL(left.GetInputSet().size(), prior_input_count + 1);
    BOOST_CHECK_EQUAL(left.GetTarget(), prior_target + right.GetTarget());
    BOOST_CHECK_EQUAL(left.GetWeight(), prior_weight + right.GetWeight());
    BOOST_CHECK(left.GetAlgo() == SelectionAlgorithm::BNB);
    BOOST_CHECK(left.GetTotalBumpFees());
    BOOST_REQUIRE(left.GetTotalBumpFees());
    BOOST_CHECK_EQUAL(*left.GetTotalBumpFees(), 0);
}

BOOST_AUTO_TEST_CASE(selection_result_multi_merge_enforces_bump_fee_cap)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    auto make_bumped_group = [](int locktime, CAmount bump_fee) {
        CMutableTransaction tx;
        tx.nLockTime = locktime;
        tx.vout.emplace_back(0, CScript{});
        auto coin = std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, CAmount{0});
        coin->ApplyBumpFee(bump_fee);
        OutputGroup group;
        group.Insert(coin, 0, 0);
        return group;
    };

    SelectionResult exact{0, SelectionAlgorithm::MANUAL};
    exact.AddInput(make_bumped_group(9, max_money / 3));
    SelectionResult second{0, SelectionAlgorithm::MANUAL};
    second.AddInput(make_bumped_group(10, max_money / 3));
    SelectionResult third{0, SelectionAlgorithm::MANUAL};
    third.AddInput(make_bumped_group(11, max_money / 3));
    exact.Merge(second);
    exact.Merge(third);
    BOOST_REQUIRE(exact.GetTotalBumpFees());
    BOOST_CHECK_EQUAL(*exact.GetTotalBumpFees(), max_money);

    SelectionResult below_cap{0, SelectionAlgorithm::MANUAL};
    below_cap.AddInput(make_bumped_group(12, max_money / 2 + 1));
    SelectionResult over_cap{0, SelectionAlgorithm::MANUAL};
    over_cap.AddInput(make_bumped_group(13, max_money / 2));
    BOOST_CHECK_THROW(below_cap.Merge(over_cap), std::overflow_error);
    BOOST_CHECK_EQUAL(below_cap.GetInputSet().size(), 1U);
    BOOST_REQUIRE(below_cap.GetTotalBumpFees());
    BOOST_CHECK_EQUAL(*below_cap.GetTotalBumpFees(), max_money / 2 + 1);
}

BOOST_AUTO_TEST_CASE(selection_result_clear_resets_bump_fee_discount)
{
    CMutableTransaction tx;
    tx.nLockTime = 14;
    tx.vout.emplace_back(0, CScript{});
    auto coin = std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, CAmount{0});
    coin->ApplyBumpFee(10);
    OutputGroup group;
    group.Insert(coin, 0, 0);

    SelectionResult result{800, SelectionAlgorithm::MANUAL};
    result.AddInput(group);
    result.SetBumpFeeDiscount(5);
    result.Clear();

    BOOST_CHECK(result.GetInputSet().empty());
    BOOST_CHECK_EQUAL(result.GetWeight(), 0);
    BOOST_CHECK_EQUAL(result.GetTarget(), 800);
    BOOST_CHECK(result.GetAlgo() == SelectionAlgorithm::MANUAL);
    BOOST_REQUIRE(result.GetTotalBumpFees());
    BOOST_CHECK_EQUAL(*result.GetTotalBumpFees(), 0);

    CMutableTransaction next_tx;
    next_tx.nLockTime = 15;
    next_tx.vout.emplace_back(1000, CScript{});
    auto next_coin = std::make_shared<COutput>(COutPoint(next_tx.GetHash(), 0), next_tx.vout[0], 1, 1, true, true, 0, false, CAmount{100});
    next_coin->ApplyBumpFee(10);
    FastRandomContext rng;
    CoinSelectionParams subtract_fee_params{rng};
    subtract_fee_params.m_subtract_fee_outputs = true;
    OutputGroup next_group{subtract_fee_params};
    next_group.Insert(next_coin, 0, 0);
    result.AddInput(next_group);

    BOOST_CHECK_EQUAL(result.GetChange(0, 0), 200);
    BOOST_REQUIRE(result.GetTotalBumpFees());
    BOOST_CHECK_EQUAL(*result.GetTotalBumpFees(), 10);
}

BOOST_AUTO_TEST_CASE(selection_result_add_input_failures_preserve_state)
{
    const auto make_coin = [](int locktime, CAmount value, CAmount fee, CAmount bump_fee) {
        CMutableTransaction tx;
        tx.nLockTime = locktime;
        tx.vout.emplace_back(value, CScript{});
        auto coin = std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, fee);
        coin->ApplyBumpFee(bump_fee);
        return coin;
    };
    FastRandomContext rng;
    CoinSelectionParams regular_params{rng};
    CoinSelectionParams subtract_fee_params{rng};
    subtract_fee_params.m_subtract_fee_outputs = true;
    auto coin = make_coin(16, 1000, 100, 10);
    OutputGroup regular_group{regular_params};
    regular_group.Insert(coin, 0, 0);
    OutputGroup subtract_fee_duplicate{subtract_fee_params};
    subtract_fee_duplicate.Insert(coin, 0, 0);

    SelectionResult result{800, SelectionAlgorithm::MANUAL};
    result.AddInput(regular_group);
    result.SetBumpFeeDiscount(5);
    const size_t prior_input_count{result.GetInputSet().size()};
    const int prior_weight{result.GetWeight()};
    const CAmount prior_total_bump_fees{*result.GetTotalBumpFees()};

    BOOST_CHECK_THROW(result.AddInput(subtract_fee_duplicate), std::runtime_error);
    std::shared_ptr<COutput> fresh_coin;
    for (int locktime{17}; locktime < 1017; ++locktime) {
        fresh_coin = make_coin(locktime, 1000, 0, 0);
        if (OutputPtrComparator{}(fresh_coin, coin)) break;
    }
    BOOST_REQUIRE(fresh_coin);
    OutputSet mixed_inputs{fresh_coin, coin};
    BOOST_CHECK(*mixed_inputs.begin() == fresh_coin);
    BOOST_CHECK_THROW(result.AddInputs(mixed_inputs, /*subtract_fee_outputs=*/true), std::runtime_error);

    OutputGroup oversized_group{subtract_fee_params};
    oversized_group.Insert(make_coin(1018, 1000, 0, 0), 0, 0);
    oversized_group.m_weight = std::numeric_limits<int>::max();
    BOOST_CHECK_THROW(result.AddInput(oversized_group), std::overflow_error);

    BOOST_CHECK_EQUAL(result.GetInputSet().size(), prior_input_count);
    BOOST_CHECK_EQUAL(result.GetWeight(), prior_weight);
    BOOST_CHECK_EQUAL(result.GetTarget(), 800);
    BOOST_CHECK(result.GetAlgo() == SelectionAlgorithm::MANUAL);
    BOOST_CHECK_EQUAL(result.GetSelectedValue(), 1000);
    BOOST_CHECK_EQUAL(result.GetSelectedEffectiveValue(), 895);
    BOOST_REQUIRE(result.GetTotalBumpFees());
    BOOST_CHECK_EQUAL(*result.GetTotalBumpFees(), prior_total_bump_fees);
    BOOST_CHECK_EQUAL(result.GetChange(0, 0), 95);
}

BOOST_AUTO_TEST_CASE(selection_result_add_inputs_weight_preflight_is_atomic)
{
    const auto make_coin = [](int locktime, CAmount value, CAmount fee) {
        CMutableTransaction tx;
        tx.nLockTime = locktime;
        tx.vout.emplace_back(value, CScript{});
        return std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, fee);
    };
    auto existing_coin = make_coin(18, 1000, 100);
    existing_coin->ApplyBumpFee(10);
    OutputGroup existing_group;
    existing_group.Insert(existing_coin, 0, 0);
    SelectionResult result{800, SelectionAlgorithm::MANUAL};
    result.AddInput(existing_group);
    result.SetBumpFeeDiscount(5);

    auto first_new_coin = make_coin(19, 1000, 0);
    auto oversized_coin = make_coin(20, 1000, 0);
    OutputSet inputs{first_new_coin, oversized_coin};
    auto later_input{inputs.begin()};
    ++later_input;
    (*later_input)->input_bytes = std::numeric_limits<int>::max();

    const size_t prior_input_count{result.GetInputSet().size()};
    const int prior_weight{result.GetWeight()};
    const CAmount prior_total_bump_fees{*result.GetTotalBumpFees()};
    BOOST_CHECK_THROW(result.AddInputs(inputs, /*subtract_fee_outputs=*/true), std::overflow_error);

    BOOST_CHECK_EQUAL(result.GetInputSet().size(), prior_input_count);
    BOOST_CHECK_EQUAL(result.GetWeight(), prior_weight);
    BOOST_CHECK_EQUAL(result.GetTarget(), 800);
    BOOST_CHECK(result.GetAlgo() == SelectionAlgorithm::MANUAL);
    BOOST_CHECK_EQUAL(result.GetSelectedValue(), 1000);
    BOOST_CHECK_EQUAL(result.GetSelectedEffectiveValue(), 895);
    BOOST_REQUIRE(result.GetTotalBumpFees());
    BOOST_CHECK_EQUAL(*result.GetTotalBumpFees(), prior_total_bump_fees);
    BOOST_CHECK_EQUAL(result.GetChange(0, 0), 95);
}

BOOST_AUTO_TEST_CASE(selected_value_aggregations_obey_active_money_range)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    SelectionResult exact{0, SelectionAlgorithm::MANUAL};
    add_coin(max_money, 0, exact);
    BOOST_CHECK_EQUAL(exact.GetSelectedValue(), max_money);
    BOOST_CHECK_EQUAL(exact.GetSelectedEffectiveValue(), max_money);
    BOOST_CHECK_EQUAL(exact.GetChange(0, 0), max_money);

    SelectionResult over_range{0, SelectionAlgorithm::MANUAL};
    add_coin(max_money, 0, over_range);
    add_coin(1, 1, over_range);
    BOOST_CHECK_THROW(static_cast<void>(over_range.GetSelectedValue()), std::overflow_error);
    BOOST_CHECK_THROW(static_cast<void>(over_range.GetSelectedEffectiveValue()), std::overflow_error);

    BOOST_CHECK_THROW(exact.SetBumpFeeDiscount(1), std::overflow_error);
    BOOST_CHECK_EQUAL(exact.GetSelectedEffectiveValue(), max_money);
    BOOST_CHECK_THROW(static_cast<void>(exact.GetChange(max_money + 1, 0)), std::overflow_error);
}

BOOST_AUTO_TEST_CASE(waste_fee_aggregation_rejects_overflow)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    SelectionResult result{max_money, SelectionAlgorithm::MANUAL};
    for (int i = 0; i < 2; ++i) {
        CMutableTransaction tx;
        tx.nLockTime = nextLockTime++;
        tx.vout.emplace_back(max_money / 2, CScript{});
        auto coin = std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, max_money);
        OutputGroup group;
        group.Insert(coin, 0, 0);
        coin->long_term_fee = 0;
        group.m_subtract_fee_outputs = true;
        result.AddInput(group);
    }
    BOOST_CHECK_THROW(result.RecalculateWaste(0, 0, 0), std::overflow_error);
}

BOOST_AUTO_TEST_CASE(selection_merge_rejects_over_range_and_preserves_inputs)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    auto make_group = [](int locktime, CAmount value) {
        CMutableTransaction tx;
        tx.nLockTime = locktime;
        tx.vout.emplace_back(value, CScript{});
        auto coin = std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, CAmount{0});
        OutputGroup group;
        group.Insert(coin, 0, 0);
        return group;
    };

    const OutputGroup shared{make_group(1001, 10)};
    const OutputGroup additional{make_group(1002, 10)};
    SelectionResult left{1, SelectionAlgorithm::MANUAL};
    left.AddInput(shared);
    SelectionResult right{1, SelectionAlgorithm::MANUAL};
    right.AddInput(shared);
    right.AddInput(additional);
    BOOST_CHECK_THROW(left.Merge(right), std::runtime_error);
    BOOST_CHECK_EQUAL(left.GetInputSet().size(), 1U);

    SelectionResult max_target{max_money, SelectionAlgorithm::MANUAL};
    max_target.AddInput(make_group(1003, 1));
    SelectionResult excess_target{1, SelectionAlgorithm::MANUAL};
    excess_target.AddInput(make_group(1004, 1));
    BOOST_CHECK_THROW(max_target.Merge(excess_target), std::overflow_error);
    BOOST_CHECK_EQUAL(max_target.GetInputSet().size(), 1U);

    SelectionResult combined{10, SelectionAlgorithm::MANUAL};
    combined.AddInput(make_group(1005, 10));
    SelectionResult next{20, SelectionAlgorithm::MANUAL};
    next.AddInput(make_group(1006, 20));
    combined.Merge(next);
    BOOST_CHECK_EQUAL(combined.GetSelectedValue(), 30);
    BOOST_CHECK_EQUAL(combined.GetChange(0, 0), 0);
}

BOOST_AUTO_TEST_CASE(selection_merge_rejects_stale_coin_accounting_atomically)
{
    const auto make_coin = [](int locktime) {
        CMutableTransaction tx;
        tx.nLockTime = locktime;
        tx.vout.emplace_back(1000, CScript{});
        return std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, CAmount{100});
    };
    auto left_coin = make_coin(1717);
    auto right_coin = make_coin(1718);
    OutputGroup left_group;
    left_group.Insert(left_coin, 0, 0);
    OutputGroup right_group;
    right_group.Insert(right_coin, 0, 0);
    SelectionResult left{500, SelectionAlgorithm::MANUAL};
    left.AddInput(left_group);
    SelectionResult right{500, SelectionAlgorithm::BNB};
    right.AddInput(right_group);

    const auto check_left_unchanged = [&] {
        BOOST_CHECK_EQUAL(left.GetInputSet().size(), 1U);
        BOOST_CHECK_EQUAL(left.GetWeight(), WITNESS_SCALE_FACTOR);
        BOOST_CHECK_EQUAL(left.GetTarget(), 500);
        BOOST_CHECK_EQUAL(left.GetSelectedValue(), 1000);
        BOOST_CHECK_EQUAL(left.GetSelectedEffectiveValue(), 900);
    };

    right_coin->txout.nValue = 1100;
    BOOST_CHECK_THROW(left.Merge(right), std::invalid_argument);
    check_left_unchanged();

    right_coin->txout.nValue = 1000;
    right_coin->input_bytes = 2;
    BOOST_CHECK_THROW(left.Merge(right), std::invalid_argument);
    check_left_unchanged();
}

BOOST_AUTO_TEST_CASE(selection_merge_rejects_raw_overrange_total_atomically)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    auto make_group = [](int locktime, CAmount value, CAmount fee) {
        CMutableTransaction tx;
        tx.nLockTime = locktime;
        tx.vout.emplace_back(value, CScript{});
        auto coin = std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, fee);
        OutputGroup group;
        group.Insert(coin, 0, 0);
        return group;
    };
    SelectionResult left{1, SelectionAlgorithm::MANUAL};
    left.AddInput(make_group(1720, max_money, 1));
    SelectionResult right{1, SelectionAlgorithm::BNB};
    right.AddInput(make_group(1721, 1, 1));

    BOOST_CHECK_THROW(left.Merge(right), std::overflow_error);
    BOOST_CHECK_EQUAL(left.GetInputSet().size(), 1U);
    BOOST_CHECK_EQUAL(left.GetTarget(), 1);
    BOOST_CHECK_EQUAL(left.GetSelectedValue(), max_money);
    BOOST_CHECK_EQUAL(left.GetSelectedEffectiveValue(), max_money - 1);
}

BOOST_AUTO_TEST_CASE(selection_merge_rejects_out_of_range_combined_effective_value_atomically)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    auto make_group = [](int locktime, CAmount fee) {
        CMutableTransaction tx;
        tx.nLockTime = locktime;
        tx.vout.emplace_back(0, CScript{});
        auto coin = std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, fee);
        OutputGroup group;
        group.Insert(coin, 0, 0);
        return group;
    };
    SelectionResult left{0, SelectionAlgorithm::MANUAL};
    left.AddInput(make_group(1722, max_money));
    SelectionResult right{0, SelectionAlgorithm::BNB};
    right.AddInput(make_group(1723, max_money));

    BOOST_CHECK_THROW(left.Merge(right), std::overflow_error);
    BOOST_CHECK_EQUAL(left.GetInputSet().size(), 1U);
    BOOST_CHECK_EQUAL(left.GetSelectedValue(), 0);
    BOOST_CHECK_THROW(static_cast<void>(left.GetSelectedEffectiveValue()), std::overflow_error);
}

BOOST_AUTO_TEST_CASE(selection_waste_is_invalidated_by_accounting_changes)
{
    const auto make_group = [](int locktime, CAmount bump_fee) {
        CMutableTransaction tx;
        tx.nLockTime = locktime;
        tx.vout.emplace_back(1000, CScript{});
        auto coin = std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, CAmount{100});
        coin->ApplyBumpFee(bump_fee);
        OutputGroup group;
        group.Insert(coin, 0, 0);
        return std::pair{group, coin};
    };

    auto [first_group, first_coin] = make_group(1719, 20);
    SelectionResult result{500, SelectionAlgorithm::MANUAL};
    result.AddInput(first_group);
    result.RecalculateWaste(0, 0, 0);
    BOOST_CHECK_EQUAL(result.GetWaste(), 120);

    result.SetBumpFeeDiscount(10);
    BOOST_CHECK_THROW((void)result.GetWaste(), std::logic_error);
    result.RecalculateWaste(0, 0, 0);
    BOOST_CHECK_EQUAL(result.GetWaste(), 110);

    auto second_group = make_group(1720, 0).first;
    result.AddInput(second_group);
    BOOST_CHECK_THROW((void)result.GetWaste(), std::logic_error);
    result.RecalculateWaste(0, 0, 0);
    BOOST_CHECK_EQUAL(result.GetWaste(), 210);

    SelectionResult other{0, SelectionAlgorithm::BNB};
    auto third_group = make_group(1721, 0).first;
    other.AddInput(third_group);
    result.Merge(other);
    BOOST_CHECK_THROW((void)result.GetWaste(), std::logic_error);
    result.RecalculateWaste(0, 0, 0);
    BOOST_CHECK_EQUAL(result.GetWaste(), 310);

    first_coin->input_bytes = 2;
    BOOST_CHECK_THROW((void)result.GetWaste(), std::invalid_argument);
    BOOST_CHECK_THROW(result.RecalculateWaste(0, 0, 0), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(selection_waste_comparison_revalidates_cached_values)
{
    CMutableTransaction tx1;
    tx1.nLockTime = 1722;
    tx1.vout.emplace_back(1000, CScript{});
    auto coin1 = std::make_shared<COutput>(COutPoint(tx1.GetHash(), 0), tx1.vout[0], 1, 1, true, true, 0, false, CAmount{100});
    OutputGroup group1;
    group1.Insert(coin1, 0, 0);

    CMutableTransaction tx2;
    tx2.nLockTime = 1723;
    tx2.vout.emplace_back(1000, CScript{});
    auto coin2 = std::make_shared<COutput>(COutPoint(tx2.GetHash(), 0), tx2.vout[0], 1, 1, true, true, 0, false, CAmount{100});
    OutputGroup group2;
    group2.Insert(coin2, 0, 0);

    SelectionResult first{500, SelectionAlgorithm::MANUAL};
    SelectionResult second{500, SelectionAlgorithm::BNB};
    first.AddInput(group1);
    second.AddInput(group2);
    first.RecalculateWaste(0, 0, 0);
    second.RecalculateWaste(0, 0, 0);
    BOOST_CHECK(!(first < second));

    coin2->txout.nValue = 1100;
    BOOST_CHECK_THROW((void)(first < second), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(coins_result_erase_rejects_stale_amount_atomically)
{
    const auto make_coin = [](int locktime, CAmount amount) {
        CMutableTransaction tx;
        tx.nLockTime = locktime;
        tx.vout.emplace_back(amount, CScript{});
        return COutput(COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, CAmount{0});
    };
    CoinsResult coins;
    const COutput removed{make_coin(1724, 100)};
    const COutput retained{make_coin(1725, 50)};
    coins.Add(OutputType::BECH32, removed);
    coins.Add(OutputType::BECH32, retained);

    coins.coins.at(OutputType::BECH32).front().txout.nValue = 110;
    BOOST_CHECK_THROW(coins.Erase({removed.outpoint}), std::invalid_argument);
    BOOST_CHECK_EQUAL(coins.Size(), 2U);
    BOOST_CHECK_EQUAL(coins.GetTotalAmount(), 150);

    coins.coins.at(OutputType::BECH32).front().txout.nValue = 100;
    coins.Erase({removed.outpoint});
    BOOST_CHECK_EQUAL(coins.Size(), 1U);
    BOOST_CHECK_EQUAL(coins.GetTotalAmount(), 50);
}

BOOST_AUTO_TEST_CASE(coins_result_effective_total_stays_unknown_with_unpriced_inputs)
{
    CMutableTransaction unpriced_tx;
    unpriced_tx.nLockTime = 1726;
    unpriced_tx.vout.emplace_back(100, CScript{});
    const COutput unpriced{COutPoint(unpriced_tx.GetHash(), 0), unpriced_tx.vout[0], 1, 1, true, true, 0, false};

    CMutableTransaction priced_tx;
    priced_tx.nLockTime = 1727;
    priced_tx.vout.emplace_back(50, CScript{});
    const COutput priced{COutPoint(priced_tx.GetHash(), 0), priced_tx.vout[0], 1, 1, true, true, 0, false, CAmount{0}};

    CoinsResult coins;
    coins.Add(OutputType::BECH32, unpriced);
    coins.Add(OutputType::BECH32, priced);
    BOOST_CHECK_EQUAL(coins.GetTotalAmount(), 150);
    BOOST_CHECK(!coins.GetEffectiveTotalAmount());

    coins.Erase({unpriced.outpoint});
    BOOST_CHECK_EQUAL(coins.GetTotalAmount(), 50);
    BOOST_CHECK(!coins.GetEffectiveTotalAmount());
}

BOOST_AUTO_TEST_CASE(selection_weight_aggregation_rejects_overflow)
{
    auto make_coin = [](int locktime, int input_bytes) {
        CMutableTransaction tx;
        tx.nLockTime = locktime;
        tx.vout.emplace_back(1, CScript{});
        return std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout[0], 1, input_bytes, true, true, 0, false, CAmount{0});
    };

    OutputGroup oversized_group;
    BOOST_CHECK_THROW(oversized_group.Insert(make_coin(1101, std::numeric_limits<int>::max() / WITNESS_SCALE_FACTOR + 1), 0, 0), std::overflow_error);
    BOOST_CHECK(oversized_group.m_outputs.empty());

    OutputGroup large_group;
    large_group.Insert(make_coin(1102, std::numeric_limits<int>::max() / WITNESS_SCALE_FACTOR), 0, 0);
    SelectionResult result{0, SelectionAlgorithm::MANUAL};
    result.AddInput(large_group);
    const auto prior_size{result.GetInputSet().size()};
    OutputGroup small_group;
    small_group.Insert(make_coin(1103, 1), 0, 0);
    BOOST_CHECK_THROW(result.AddInput(small_group), std::overflow_error);
    BOOST_CHECK_EQUAL(result.GetInputSet().size(), prior_size);

    OutputSet inputs;
    inputs.insert(make_coin(1104, std::numeric_limits<int>::max() / WITNESS_SCALE_FACTOR));
    inputs.insert(make_coin(1105, std::numeric_limits<int>::max() / WITNESS_SCALE_FACTOR));
    SelectionResult bulk{0, SelectionAlgorithm::MANUAL};
    BOOST_CHECK_THROW(bulk.AddInputs(inputs, false), std::overflow_error);
    BOOST_CHECK(bulk.GetInputSet().empty());
}

BOOST_AUTO_TEST_CASE(selection_solvers_allow_overrange_wallet_total_with_in_range_selection)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    auto make_group = [](int locktime, CAmount value) {
        CMutableTransaction tx;
        tx.nLockTime = locktime;
        tx.vout.emplace_back(value, CScript{});
        auto coin = std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, CAmount{0});
        OutputGroup group;
        group.Insert(coin, 0, 0);
        return group;
    };

    std::vector<OutputGroup> bnb_pool{make_group(1201, max_money), make_group(1202, 1)};
    const auto bnb{SelectCoinsBnB(bnb_pool, max_money, 0)};
    BOOST_REQUIRE(bnb);
    BOOST_CHECK_EQUAL(bnb->GetSelectedValue(), max_money);

    std::vector<OutputGroup> grinder_pool{make_group(1203, max_money), make_group(1204, 1)};
    const auto grinder{CoinGrinder(grinder_pool, max_money, 0, MAX_STANDARD_TX_WEIGHT)};
    BOOST_REQUIRE(grinder);
    BOOST_CHECK_EQUAL(grinder->GetSelectedValue(), max_money);

    std::vector<OutputGroup> invalid_bnb_pool{make_group(1205, 1)};
    BOOST_CHECK(!SelectCoinsBnB(invalid_bnb_pool, 1, 0, -1));
    std::vector<OutputGroup> invalid_grinder_pool{make_group(1206, 1)};
    BOOST_CHECK(!CoinGrinder(invalid_grinder_pool, 1, 0, -1));

    std::vector<OutputGroup> empty_pool;
    FastRandomContext rng{};
    BOOST_CHECK(!SelectCoinsBnB(empty_pool, 0, 0));
    BOOST_CHECK(!CoinGrinder(empty_pool, 0, 0, MAX_STANDARD_TX_WEIGHT));
    BOOST_CHECK(!SelectCoinsSRD(empty_pool, 0, 0, rng, MAX_STANDARD_TX_WEIGHT));
    BOOST_CHECK(!KnapsackSolver(empty_pool, 0, 0, rng, MAX_STANDARD_TX_WEIGHT));

    std::vector<OutputGroup> exact_srd_pool{make_group(1207, max_money)};
    const auto exact_srd{SelectCoinsSRD(exact_srd_pool, max_money - CHANGE_LOWER, 0, rng, MAX_STANDARD_TX_WEIGHT)};
    BOOST_REQUIRE(exact_srd);
    BOOST_CHECK_EQUAL(exact_srd->GetSelectedValue(), max_money);
    std::vector<OutputGroup> over_range_srd_pool{make_group(1208, max_money)};
    BOOST_CHECK(!SelectCoinsSRD(over_range_srd_pool, max_money, 0, rng, MAX_STANDARD_TX_WEIGHT));

    std::vector<OutputGroup> exact_knapsack_pool{make_group(1209, max_money)};
    const auto exact_knapsack{KnapsackSolver(exact_knapsack_pool, max_money, 0, rng, MAX_STANDARD_TX_WEIGHT)};
    BOOST_REQUIRE(exact_knapsack);
    BOOST_CHECK_EQUAL(exact_knapsack->GetSelectedValue(), max_money);
    std::vector<OutputGroup> over_range_knapsack_pool{make_group(1210, max_money), make_group(1211, 1)};
    const auto over_range_knapsack{KnapsackSolver(over_range_knapsack_pool, max_money, 0, rng, MAX_STANDARD_TX_WEIGHT)};
    BOOST_REQUIRE(over_range_knapsack);
    BOOST_CHECK_EQUAL(over_range_knapsack->GetSelectedValue(), max_money);
    std::vector<OutputGroup> invalid_target_knapsack_pool{make_group(1212, max_money)};
    BOOST_CHECK(!KnapsackSolver(invalid_target_knapsack_pool, max_money, 1, rng, MAX_STANDARD_TX_WEIGHT));
}

BOOST_AUTO_TEST_CASE(bnb_rejects_raw_overrange_candidate_with_in_range_effective_value)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    auto make_fee_group = [](int locktime, CAmount value, CAmount fee) {
        CMutableTransaction tx;
        tx.nLockTime = locktime;
        tx.vout.emplace_back(value, CScript{});
        auto coin = std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, fee);
        OutputGroup group;
        group.Insert(coin, 0, 0);
        return group;
    };
    const CAmount first_value{max_money / 2};
    const CAmount second_value{max_money - first_value + 1};
    std::vector<OutputGroup> pool{make_fee_group(1213, first_value, 1), make_fee_group(1214, second_value, 1)};

    const auto selection{SelectCoinsBnB(pool, max_money - 1, 0)};
    BOOST_CHECK(!selection);
}

BOOST_AUTO_TEST_CASE(coin_grinder_rejects_raw_overrange_candidate_with_in_range_effective_value)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    auto make_fee_group = [](int locktime, CAmount value, CAmount fee) {
        CMutableTransaction tx;
        tx.nLockTime = locktime;
        tx.vout.emplace_back(value, CScript{});
        auto coin = std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, fee);
        OutputGroup group;
        group.Insert(coin, 0, 0);
        return group;
    };
    const CAmount first_value{max_money / 2};
    const CAmount second_value{max_money - first_value + 1};
    std::vector<OutputGroup> pool{make_fee_group(1215, first_value, 1), make_fee_group(1216, second_value, 1)};

    const auto selection{CoinGrinder(pool, max_money - 1, 0, MAX_STANDARD_TX_WEIGHT)};
    BOOST_CHECK(!selection);
}

BOOST_AUTO_TEST_CASE(srd_rejects_raw_overrange_candidate_with_in_range_effective_value)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    auto make_fee_group = [](int locktime, CAmount value, CAmount fee) {
        CMutableTransaction tx;
        tx.nLockTime = locktime;
        tx.vout.emplace_back(value, CScript{});
        auto coin = std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, fee);
        OutputGroup group;
        group.Insert(coin, 0, 0);
        return group;
    };
    const CAmount first_value{max_money / 2};
    const CAmount second_value{max_money - first_value + 1};
    std::vector<OutputGroup> pool{make_fee_group(1217, first_value, 1), make_fee_group(1218, second_value, 1)};
    FastRandomContext rng{};

    const auto selection{SelectCoinsSRD(pool, max_money - 1 - CHANGE_LOWER, 0, rng, MAX_STANDARD_TX_WEIGHT)};
    BOOST_CHECK(!selection);
}

BOOST_AUTO_TEST_CASE(knapsack_finds_in_range_subset_when_best_effective_pool_exceeds_raw_range)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    auto make_fee_group = [](int locktime, CAmount value, CAmount fee) {
        CMutableTransaction tx;
        tx.nLockTime = locktime;
        tx.vout.emplace_back(value, CScript{});
        auto coin = std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, fee);
        OutputGroup group;
        group.Insert(coin, 0, 0);
        return group;
    };
    const CAmount first_bad_value{max_money / 2};
    const CAmount second_bad_value{max_money - first_bad_value + 1};
    const CAmount first_good_value{(max_money - 1) / 2};
    const CAmount second_good_value{max_money - 1 - first_good_value};
    std::vector<OutputGroup> pool{
        make_fee_group(1219, first_bad_value, 1),
        make_fee_group(1220, second_bad_value, 1),
        make_fee_group(1221, first_good_value, 0),
        make_fee_group(1222, second_good_value, 0),
    };
    FastRandomContext rng{true};

    const auto selection{KnapsackSolver(pool, max_money - 1, 0, rng, MAX_STANDARD_TX_WEIGHT)};
    BOOST_REQUIRE(selection);
    BOOST_CHECK_EQUAL(selection->GetSelectedEffectiveValue(), max_money - 1);
    BOOST_CHECK_LE(selection->GetSelectedValue(), max_money);
}

BOOST_AUTO_TEST_CASE(output_group_amount_aggregates_obey_active_money_range)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    auto make_coin = [](int locktime, CAmount value, CAmount fee) {
        CMutableTransaction tx;
        tx.nLockTime = locktime;
        tx.vout.emplace_back(value, CScript{});
        return std::make_shared<COutput>(COutPoint(tx.GetHash(), 0), tx.vout[0], 1, 1, true, true, 0, false, fee);
    };

    OutputGroup amount_group;
    amount_group.Insert(make_coin(1301, max_money, 0), 0, 0);
    BOOST_CHECK_EQUAL(amount_group.m_value, max_money);
    BOOST_CHECK_EQUAL(amount_group.effective_value, max_money);
    BOOST_CHECK_THROW(amount_group.Insert(make_coin(1302, 1, 0), 0, 0), std::overflow_error);
    BOOST_CHECK_EQUAL(amount_group.m_outputs.size(), 1U);
    BOOST_CHECK_EQUAL(amount_group.m_value, max_money);

    OutputGroup fee_group;
    fee_group.Insert(make_coin(1303, max_money / 2, max_money), 0, 0);
    BOOST_CHECK_EQUAL(fee_group.fee, max_money);
    BOOST_CHECK_THROW(fee_group.Insert(make_coin(1304, max_money / 2, 1), 0, 0), std::overflow_error);
    BOOST_CHECK_EQUAL(fee_group.m_outputs.size(), 1U);
    BOOST_CHECK_EQUAL(fee_group.fee, max_money);
    BOOST_CHECK_EQUAL(fee_group.m_value, max_money / 2);

    OutputGroup ancestor_group;
    ancestor_group.m_ancestors = std::numeric_limits<size_t>::max();
    BOOST_CHECK_THROW(ancestor_group.Insert(make_coin(1305, 1, 0), 1, 0), std::overflow_error);
    BOOST_CHECK(ancestor_group.m_outputs.empty());
    BOOST_CHECK_EQUAL(ancestor_group.m_ancestors, std::numeric_limits<size_t>::max());
}

BOOST_AUTO_TEST_CASE(knapsack_rejects_invalid_group_amount_and_weight)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    FastRandomContext rng{};
    OutputGroup invalid_amount;
    invalid_amount.m_value = max_money + 1;
    invalid_amount.effective_value = max_money + 1;
    std::vector<OutputGroup> invalid_amount_pool{invalid_amount};
    BOOST_CHECK(!KnapsackSolver(invalid_amount_pool, 1, 0, rng, MAX_STANDARD_TX_WEIGHT));

    OutputGroup invalid_weight;
    invalid_weight.m_value = 1;
    invalid_weight.effective_value = 1;
    invalid_weight.m_weight = -1;
    std::vector<OutputGroup> invalid_weight_pool{invalid_weight};
    BOOST_CHECK(!KnapsackSolver(invalid_weight_pool, 1, 0, rng, MAX_STANDARD_TX_WEIGHT));
}

BOOST_AUTO_TEST_CASE(select_coins_rejects_target_above_active_money_range)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    std::unique_ptr<CWallet> wallet{NewWallet(m_node)};
    WITH_LOCK(wallet->cs_wallet, wallet->SetLastBlockProcessed(300, uint256{}));
    CoinsResult available_coins;
    CoinsResult preset_inputs;
    add_coin(available_coins, *wallet, 1);
    add_coin(preset_inputs, *wallet, max_money);
    FastRandomContext rng{};
    CoinSelectionParams params{rng, 31, 68, 0, CFeeRate(0), CFeeRate(0), CFeeRate(0), 0, false};
    params.m_subtract_fee_outputs = true;

    BOOST_CHECK_NO_THROW({
        const auto result{WITH_LOCK(wallet->cs_wallet, return SelectCoins(*wallet, available_coins, preset_inputs, max_money + 1, CCoinControl{}, params))};
        BOOST_CHECK(!result);
    });
}

BOOST_AUTO_TEST_CASE(automatic_coin_selection_rejects_out_of_range_target)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    std::unique_ptr<CWallet> wallet{NewWallet(m_node)};
    WITH_LOCK(wallet->cs_wallet, wallet->SetLastBlockProcessed(300, uint256{}));
    CoinsResult available_coins;
    add_coin(available_coins, *wallet, 1);
    FastRandomContext rng{};
    CoinSelectionParams params{rng, 31, 68, 0, CFeeRate(0), CFeeRate(0), CFeeRate(0), 0, false};

    const auto result{WITH_LOCK(wallet->cs_wallet, return AutomaticCoinSelection(*wallet, available_coins, -1, params))};
    BOOST_CHECK(!result);
    const auto over_range_result{WITH_LOCK(wallet->cs_wallet, return AutomaticCoinSelection(*wallet, available_coins, max_money + 1, params))};
    BOOST_CHECK(!over_range_result);
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet
