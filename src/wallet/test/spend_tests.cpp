// Copyright (c) 2021-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/amount.h>
#include <consensus/maza_amount.h>
#include <key.h>
#include <script/solver.h>
#include <validation.h>
#include <wallet/coincontrol.h>
#include <wallet/receive.h>
#include <wallet/spend.h>
#include <wallet/test/util.h>
#include <wallet/test/wallet_test_fixture.h>

#include <array>
#include <limits>
#include <numeric>

#include <boost/test/unit_test.hpp>

namespace wallet {
BOOST_FIXTURE_TEST_SUITE(spend_tests, WalletTestingSetup)

BOOST_AUTO_TEST_CASE(max_signed_input_size_uses_external_outpoint)
{
    const CKey key{GenerateRandomKey()};
    FillableSigningProvider provider;
    BOOST_REQUIRE(provider.AddKey(key));

    const CTxOut txout{COIN, GetScriptForDestination(PKHash{key.GetPubKey()})};
    const COutPoint outpoint{Txid{}, 0};
    CCoinControl coin_control;
    coin_control.Select(outpoint).SetTxOut(txout);

    const int low_r{CalculateMaximumSignedInputSize(txout, COutPoint{}, &provider, /*can_grind_r=*/true, &coin_control)};
    const int high_r{CalculateMaximumSignedInputSize(txout, outpoint, &provider, /*can_grind_r=*/true, &coin_control)};
    BOOST_CHECK_EQUAL(high_r, low_r + 1);
}

BOOST_FIXTURE_TEST_CASE(SubtractFee, TestChain100Setup)
{
    CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    auto wallet = CreateSyncedWallet(*m_node.chain, WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()), coinbaseKey);

    // Check that a subtract-from-recipient transaction slightly less than the
    // coinbase input amount does not create a change output (because it would
    // be uneconomical to add and spend the output), and make sure it pays the
    // leftover input amount which would have been change to the recipient
    // instead of the miner.
    const CAmount input_amount{m_coinbase_txns.front()->vout.at(0).nValue};
    auto check_tx = [&wallet, input_amount](CAmount leftover_input_amount) {
        CRecipient recipient{PubKeyDestination({}), input_amount - leftover_input_amount, /*subtract_fee=*/true, std::nullopt};
        CCoinControl coin_control;
        coin_control.m_feerate.emplace(10000);
        coin_control.fOverrideFeeRate = true;
        // We need to use a change type with high cost of change so that the leftover amount will be dropped to fee instead of added as a change output
        coin_control.m_change_type = OutputType::LEGACY;
        auto res = CreateTransaction(*wallet, {recipient}, /*change_pos=*/std::nullopt, coin_control);
        BOOST_CHECK(res);
        const auto& txr = *res;
        BOOST_CHECK_EQUAL(txr.tx->vout.size(), 1);
        BOOST_CHECK_EQUAL(txr.tx->vout[0].nValue, recipient.nAmount + leftover_input_amount - txr.fee);
        BOOST_CHECK_GT(txr.fee, 0);
        return txr.fee;
    };

    // Send full input amount to recipient, check that only nonzero fee is
    // subtracted (to_reduce == fee).
    const CAmount fee{check_tx(0)};

    // Send slightly less than full input amount to recipient, check leftover
    // input amount is paid to recipient not the miner (to_reduce == fee - 123)
    BOOST_CHECK_EQUAL(fee, check_tx(123));

    // Send full input minus fee amount to recipient, check leftover input
    // amount is paid to recipient not the miner (to_reduce == 0)
    BOOST_CHECK_EQUAL(fee, check_tx(fee));

    // Send full input minus more than the fee amount to recipient, check
    // leftover input amount is paid to recipient not the miner (to_reduce ==
    // -123). This overpays the recipient instead of overpaying the miner more
    // than double the necessary fee.
    BOOST_CHECK_EQUAL(fee, check_tx(fee + 123));
}

BOOST_FIXTURE_TEST_CASE(GetDebitRejectsOutOfRangeWalletInputsWithoutOverflow, TestChain100Setup)
{
    auto& consensus{const_cast<Consensus::Params&>(Params().GetConsensus())};
    struct RestoreMaxMoney {
        Consensus::Params& params;
        CAmount original;
        ~RestoreMaxMoney() { params.max_money = original; }
    } restore{consensus, consensus.max_money};
    CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    auto wallet = CreateSyncedWallet(*m_node.chain, WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()), coinbaseKey);
    consensus.max_money = COIN + COIN / 2;
    const CAmount max_money{consensus.max_money};
    const CScript owned_script{GetScriptForRawPubKey(coinbaseKey.GetPubKey())};
    CMutableTransaction funding;
    funding.nLockTime = 9471;
    funding.vout.emplace_back(max_money / 2, owned_script);
    funding.vout.emplace_back(max_money - max_money / 2, owned_script);
    funding.vout.emplace_back(max_money + 1, owned_script);
    const auto funding_ref{MakeTransactionRef(funding)};
    wallet->AddToWallet(funding_ref, TxStateInactive{});

    BOOST_CHECK_EQUAL(wallet->GetDebit(CTxIn{COutPoint(funding_ref->GetHash(), 0)}), max_money / 2);
    BOOST_CHECK_THROW(wallet->GetDebit(CTxIn{COutPoint(funding_ref->GetHash(), 2)}), std::runtime_error);

    CMutableTransaction spend;
    spend.vin.emplace_back(COutPoint(funding_ref->GetHash(), 0));
    spend.vin.emplace_back(COutPoint(funding_ref->GetHash(), 1));
    BOOST_CHECK_EQUAL(wallet->GetDebit(*MakeTransactionRef(spend)), max_money);

    spend.vin.emplace_back(COutPoint(funding_ref->GetHash(), 2));
    const auto spend_ref{MakeTransactionRef(spend)};
    BOOST_CHECK_THROW(wallet->GetDebit(*spend_ref), std::runtime_error);
}

BOOST_FIXTURE_TEST_CASE(TxGetCreditRejectsOutOfRangeOwnedOutputsWithoutOverflow, TestChain100Setup)
{
    auto& consensus{const_cast<Consensus::Params&>(Params().GetConsensus())};
    struct RestoreMaxMoney {
        Consensus::Params& params;
        CAmount original;
        ~RestoreMaxMoney() { params.max_money = original; }
    } restore{consensus, consensus.max_money};
    CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    auto wallet = CreateSyncedWallet(*m_node.chain, WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()), coinbaseKey);
    consensus.max_money = COIN + COIN / 2;
    const CAmount max_money{Params().GetConsensus().max_money};
    const CScript owned_script{GetScriptForRawPubKey(coinbaseKey.GetPubKey())};
    CMutableTransaction transaction;
    transaction.nLockTime = 9472;
    transaction.vout.emplace_back(max_money / 2, owned_script);
    transaction.vout.emplace_back(max_money - max_money / 2, owned_script);

    BOOST_CHECK_EQUAL(TxGetCredit(*wallet, CTransaction{transaction}), max_money);

    transaction.vout.emplace_back(max_money / 2 + 1, owned_script);
    BOOST_CHECK_THROW(TxGetCredit(*wallet, CTransaction{transaction}), std::runtime_error);

    CMutableTransaction individually_over_limit;
    individually_over_limit.vout.emplace_back(max_money + 1, CScript{} << OP_TRUE);
    BOOST_CHECK_THROW(TxGetCredit(*wallet, CTransaction{individually_over_limit}), std::runtime_error);
}

BOOST_FIXTURE_TEST_CASE(CachedWalletFeeUsesActiveMoneyRange, TestChain100Setup)
{
    auto& consensus{const_cast<Consensus::Params&>(Params().GetConsensus())};
    struct RestoreMaxMoney {
        Consensus::Params& params;
        CAmount original;
        ~RestoreMaxMoney() { params.max_money = original; }
    } restore{consensus, consensus.max_money};
    CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    auto wallet = CreateSyncedWallet(*m_node.chain, WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()), coinbaseKey);
    consensus.max_money = COIN + COIN / 2;
    const CAmount max_money{consensus.max_money};
    const CScript owned_script{GetScriptForRawPubKey(coinbaseKey.GetPubKey())};
    CMutableTransaction funding;
    funding.nLockTime = 9474;
    funding.vout.emplace_back(max_money, owned_script);
    const auto funding_ref{MakeTransactionRef(funding)};
    wallet->AddToWallet(funding_ref, TxStateInactive{});

    CMutableTransaction spend;
    spend.vin.emplace_back(COutPoint(funding_ref->GetHash(), 0));
    const CWalletTx wallet_tx{MakeTransactionRef(spend), TxStateInactive{}};
    std::list<COutputEntry> received;
    std::list<COutputEntry> sent;
    CAmount fee{0};
    CachedTxGetAmounts(*wallet, wallet_tx, received, sent, fee, /*include_change=*/true);
    BOOST_CHECK_EQUAL(fee, max_money);
}

BOOST_FIXTURE_TEST_CASE(CachedWalletAmountsRejectOutOfRangeOwnedOutputs, TestChain100Setup)
{
    CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    auto wallet = CreateSyncedWallet(*m_node.chain, WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()), coinbaseKey);
    CMutableTransaction transaction;
    transaction.vout.emplace_back(Params().GetConsensus().max_money + 1, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    const CWalletTx wallet_tx{MakeTransactionRef(transaction), TxStateInactive{}};
    std::list<COutputEntry> received;
    std::list<COutputEntry> sent;
    CAmount fee{0};

    BOOST_CHECK_THROW(CachedTxGetAmounts(*wallet, wallet_tx, received, sent, fee, /*include_change=*/true), std::overflow_error);
}

BOOST_FIXTURE_TEST_CASE(fee_subtracted_amount_stays_in_active_money_range, TestChain100Setup)
{
    auto& consensus{const_cast<Consensus::Params&>(Params().GetConsensus())};
    struct RestoreMaxMoney {
        Consensus::Params& params;
        CAmount original;
        ~RestoreMaxMoney() { params.max_money = original; }
    } restore{consensus, consensus.max_money};
    consensus.max_money = 1'000;
    const CAmount max_money{consensus.max_money};
    CAmount adjusted{0};
    BOOST_CHECK(CalculateFeeSubtractedAmount(100, 10, 3, true, adjusted));
    BOOST_CHECK_EQUAL(adjusted, 96);
    BOOST_CHECK(CalculateFeeSubtractedAmount(100, 10, 3, false, adjusted));
    BOOST_CHECK_EQUAL(adjusted, 97);
    BOOST_CHECK(CalculateFeeSubtractedAmount(100, -10, 3, true, adjusted));
    BOOST_CHECK_EQUAL(adjusted, 104);
    BOOST_CHECK(CalculateFeeSubtractedAmount(max_money, 0, 1, true, adjusted));
    BOOST_CHECK_EQUAL(adjusted, max_money);
    BOOST_CHECK(CalculateFeeSubtractedAmount(max_money - 1, -1, 1, true, adjusted));
    BOOST_CHECK_EQUAL(adjusted, max_money);

    adjusted = 17;
    BOOST_CHECK(!CalculateFeeSubtractedAmount(max_money, -1, 1, true, adjusted));
    BOOST_CHECK_EQUAL(adjusted, 17);
    BOOST_CHECK(!CalculateFeeSubtractedAmount(100, 1, 0, true, adjusted));
    BOOST_CHECK_EQUAL(adjusted, 17);
}

BOOST_FIXTURE_TEST_CASE(maza_fee_subtraction_preserves_high_value_amounts, TestChain100Setup)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    constexpr CAmount high_value{30'000'000 * COIN};
    BOOST_REQUIRE_EQUAL(max_money, maza::MAX_OUTPUT_TOTAL);
    BOOST_REQUIRE_GT(high_value, MAX_MONEY);

    CAmount adjusted{0};
    BOOST_CHECK(CalculateFeeSubtractedAmount(high_value, 1'000, 1, true, adjusted));
    BOOST_CHECK_EQUAL(adjusted, high_value - 1'000);
    BOOST_CHECK_GT(adjusted, MAX_MONEY);

    BOOST_CHECK(CalculateFeeSubtractedAmount(max_money, 0, 1, true, adjusted));
    BOOST_CHECK_EQUAL(adjusted, max_money);
    BOOST_CHECK(!CalculateFeeSubtractedAmount(max_money, -1, 1, true, adjusted));
    BOOST_CHECK_EQUAL(adjusted, max_money);
}

BOOST_FIXTURE_TEST_CASE(recipient_total_stays_in_active_money_range, TestChain100Setup)
{
    auto& consensus{const_cast<Consensus::Params&>(Params().GetConsensus())};
    struct RestoreMaxMoney {
        Consensus::Params& params;
        CAmount original;
        ~RestoreMaxMoney() { params.max_money = original; }
    } restore{consensus, consensus.max_money};
    auto wallet = CreateSyncedWallet(*m_node.chain, WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()), coinbaseKey);
    consensus.max_money = 1'000;
    const CAmount max_money{consensus.max_money};
    const CTxDestination destination{PubKeyDestination({})};
    const std::vector<CRecipient> recipients{
        {destination, max_money, false, std::nullopt},
        {destination, 1, false, std::nullopt},
    };

    const auto result{CreateTransaction(*wallet, recipients, /*change_pos=*/std::nullopt, CCoinControl{})};
    BOOST_REQUIRE(!result);
    BOOST_CHECK(util::ErrorString(result).original.find("Total transaction amount exceeds the active network money range") != std::string::npos);

    const std::vector<CRecipient> overflowing_recipients{
        {destination, max_money, false, std::nullopt},
        {destination, std::numeric_limits<CAmount>::max(), false, std::nullopt},
    };
    const auto overflow_result{CreateTransaction(*wallet, overflowing_recipients,
                                                  /*change_pos=*/std::nullopt, CCoinControl{})};
    BOOST_REQUIRE(!overflow_result);
    BOOST_CHECK(util::ErrorString(overflow_result).original.find("Transaction amount exceeds the active network money range") != std::string::npos);
}

BOOST_FIXTURE_TEST_CASE(fee_subtracted_multioutput_exact_cap_preserves_remainder, TestChain100Setup)
{
    auto& consensus{const_cast<Consensus::Params&>(Params().GetConsensus())};
    struct RestoreMaxMoney {
        Consensus::Params& params;
        CAmount original;
        ~RestoreMaxMoney() { params.max_money = original; }
    } restore{consensus, consensus.max_money};
    consensus.max_money = 1'000;

    const std::array<CAmount, 3> requested{400, 300, 300};
    std::array<CAmount, 3> adjusted{};
    for (size_t i{0}; i < requested.size(); ++i) {
        BOOST_REQUIRE(CalculateFeeSubtractedAmount(requested[i], 5, requested.size(), i == 0, adjusted[i]));
    }
    BOOST_CHECK_EQUAL(adjusted[0], 397);
    BOOST_CHECK_EQUAL(adjusted[1], 299);
    BOOST_CHECK_EQUAL(adjusted[2], 299);
    BOOST_CHECK_EQUAL(std::accumulate(adjusted.begin(), adjusted.end(), CAmount{0}), 995);

    CAmount unchanged{77};
    BOOST_CHECK(!CalculateFeeSubtractedAmount(1'000, -1, 3, true, unchanged));
    BOOST_CHECK_EQUAL(unchanged, 77);
}

BOOST_FIXTURE_TEST_CASE(transaction_target_stays_in_active_money_range, TestChain100Setup)
{
    auto& consensus{const_cast<Consensus::Params&>(Params().GetConsensus())};
    struct RestoreMaxMoney {
        Consensus::Params& params;
        CAmount original;
        ~RestoreMaxMoney() { params.max_money = original; }
    } restore{consensus, consensus.max_money};
    auto wallet = CreateSyncedWallet(*m_node.chain, WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()), coinbaseKey);
    consensus.max_money = 1'000'000;
    const CAmount max_money{consensus.max_money};
    const std::vector<CRecipient> recipients{{PubKeyDestination({}), max_money, false, std::nullopt}};
    CCoinControl coin_control;
    coin_control.m_feerate.emplace(1000);
    coin_control.fOverrideFeeRate = true;

    const auto result{CreateTransaction(*wallet, recipients, /*change_pos=*/std::nullopt, coin_control)};
    BOOST_REQUIRE(!result);
    BOOST_CHECK(util::ErrorString(result).original.find("Transaction target exceeds the active network money range") != std::string::npos);

    const std::vector<CRecipient> fee_safe_recipients{{PubKeyDestination({}), max_money - 10'000, false, std::nullopt}};
    const auto fee_safe_result{CreateTransaction(*wallet, fee_safe_recipients,
                                                 /*change_pos=*/std::nullopt, coin_control)};
    BOOST_REQUIRE(!fee_safe_result);
    BOOST_CHECK(util::ErrorString(fee_safe_result).original.find("Transaction target exceeds the active network money range") == std::string::npos);
}

BOOST_FIXTURE_TEST_CASE(fee_insufficiency_diagnostic_uses_checked_balances, TestChain100Setup)
{
    CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    auto wallet = CreateSyncedWallet(*m_node.chain, WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()), coinbaseKey);
    const CoinsResult available_coins{WITH_LOCK(wallet->cs_wallet, return AvailableCoins(*wallet))};
    BOOST_REQUIRE_GT(available_coins.GetTotalAmount(), 0);

    const std::vector<CRecipient> recipients{{PubKeyDestination({}), available_coins.GetTotalAmount(), false, std::nullopt}};
    CCoinControl coin_control;
    coin_control.m_allow_other_inputs = true;
    coin_control.m_feerate.emplace(1000);
    coin_control.fOverrideFeeRate = true;

    const auto result{CreateTransaction(*wallet, recipients, /*change_pos=*/std::nullopt, coin_control)};
    BOOST_REQUIRE(!result);
    BOOST_CHECK(util::ErrorString(result).original.find("The total exceeds your balance when the") != std::string::npos);
}

BOOST_FIXTURE_TEST_CASE(wallet_duplicated_preset_inputs_test, TestChain100Setup)
{
    // Verify that the wallet's Coin Selection process does not include pre-selected inputs twice in a transaction.

    // Make four coinbase outputs spendable.
    for (int i = 0; i < 4; i++) CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    auto wallet = CreateSyncedWallet(*m_node.chain, WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()), coinbaseKey);

    LOCK(wallet->cs_wallet);
    auto available_coins = AvailableCoins(*wallet);
    std::vector<COutput> coins = available_coins.All();
    BOOST_REQUIRE_EQUAL(coins.size(), 4);
    CAmount balance{0};
    for (const auto& coin : coins) balance += coin.txout.nValue;

    // Preselect three outputs. The target exceeds the true balance, but would
    // fit if the preselected outputs were counted a second time.
    std::set<COutPoint> preset_inputs = {coins[0].outpoint, coins[1].outpoint, coins[2].outpoint};
    constexpr CAmount shortfall{99 * COIN};
    BOOST_REQUIRE_GT(coins[0].txout.nValue + coins[1].txout.nValue + coins[2].txout.nValue, shortfall);
    std::vector<CRecipient> recipients{{*Assert(wallet->GetNewDestination(OutputType::BECH32, "dummy")),
                                           /*nAmount=*/balance + shortfall, /*fSubtractFeeFromAmount=*/true, std::nullopt}};
    CCoinControl coin_control;
    coin_control.m_allow_other_inputs = true;
    for (const auto& outpoint : preset_inputs) {
        coin_control.Select(outpoint);
    }

    // Even with fee subtraction, the wallet must not count preset inputs twice
    // or reduce the payment to cover the shortfall.

    // First case, use 'subtract_fee_from_outputs=true'
    BOOST_CHECK(!CreateTransaction(*wallet, recipients, /*change_pos=*/std::nullopt, coin_control));

    // Second case, don't use 'subtract_fee_from_outputs'.
    recipients[0].fSubtractFeeFromAmount = false;
    BOOST_CHECK(!CreateTransaction(*wallet, recipients, /*change_pos=*/std::nullopt, coin_control));
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet
