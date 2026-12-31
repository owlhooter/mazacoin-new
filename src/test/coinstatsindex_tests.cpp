// Copyright (c) 2020-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <chainparams.h>
#include <common/args.h>
#include <consensus/maza_amount.h>
#include <consensus/tx_check.h>
#include <dbwrapper.h>
#include <index/db_key.h>
#include <index/coinstatsindex.h>
#include <interfaces/chain.h>
#include <kernel/coinstats.h>
#include <key.h>
#include <node/miner.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <pow.h>
#include <script/script.h>
#include <serialize.h>
#include <streams.h>
#include <sync.h>
#include <test/data/maza_first_hive_block.raw.h>
#include <test/data/maza_first_hive_activation_window.raw.h>
#include <test/data/maza_first_hive_parent_muhash.raw.h>
#include <test/data/maza_first_hive_parent_header.raw.h>
#include <test/util/setup_common.h>
#include <txdb.h>
#include <undo.h>
#include <util/check.h>
#include <util/strencodings.h>
#include <validation.h>
#include <versionbits.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <bit>
#include <cstdlib>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <sstream>
#include <string_view>
#include <vector>

namespace {
struct TestDBVal {
    uint256 muhash{uint256::ZERO};
    uint64_t transaction_output_count{0};
    uint64_t bogo_size{0};
    CAmount total_amount{0};
    CAmount total_subsidy{0};
    uint256 total_prevout_spent_amount{};
    uint256 total_new_outputs_ex_coinbase_amount{};
    uint256 total_coinbase_amount{};
    CAmount total_unspendables_genesis_block{0};
    CAmount total_unspendables_bip30{0};
    CAmount total_unspendables_scripts{0};
    CAmount total_unspendables_unclaimed_rewards{0};

    SERIALIZE_METHODS(TestDBVal, obj)
    {
        READWRITE(obj.muhash, obj.transaction_output_count, obj.bogo_size, obj.total_amount, obj.total_subsidy,
                  obj.total_prevout_spent_amount, obj.total_new_outputs_ex_coinbase_amount, obj.total_coinbase_amount,
                  obj.total_unspendables_genesis_block, obj.total_unspendables_bip30, obj.total_unspendables_scripts,
                  obj.total_unspendables_unclaimed_rewards);
    }
};
} // namespace

class CoinStatsIndexTestAccess {
public:
    static void SeedParent(CoinStatsIndex& index, int height, const uint256& hash, CAmount subsidy)
    {
        SeedParentWithCumulativeFlows(index, height, hash, subsidy, subsidy, 0, 0,
                                      arith_uint256{static_cast<uint64_t>(subsidy)});
    }

    static void SeedParentWithCumulativeFlows(CoinStatsIndex& index, int height, const uint256& hash,
                                               CAmount utxo_amount, CAmount total_subsidy,
                                               arith_uint256 total_prevout_spent,
                                               arith_uint256 total_new_outputs,
                                               arith_uint256 total_coinbase,
                                               CAmount total_unclaimed_rewards = 0,
                                               CAmount total_script_unspendables = 0)
    {
        TestDBVal value;
        const CScript script{CScript{} << OP_TRUE};
        const Coin parent_coin{CTxOut{utxo_amount, script}, height, /*coinbase=*/true};
        COutPoint parent_outpoint;
        parent_outpoint.n = 0;
        index.m_muhash = MuHash3072{};
        kernel::ApplyCoinHash(index.m_muhash, parent_outpoint, parent_coin);
        index.m_transaction_output_count = 1;
        index.m_bogo_size = kernel::GetBogoSize(script);
        index.m_total_amount = utxo_amount;
        index.m_total_subsidy = total_subsidy;
        index.m_total_prevout_spent_amount = total_prevout_spent;
        index.m_total_new_outputs_ex_coinbase_amount = total_new_outputs;
        index.m_total_coinbase_amount = total_coinbase;
        index.m_total_unspendables_genesis_block = 0;
        index.m_total_unspendables_bip30 = 0;
        index.m_total_unspendables_scripts = total_script_unspendables;
        index.m_total_unspendables_unclaimed_rewards = total_unclaimed_rewards;
        index.m_current_block_hash = hash;
        value.transaction_output_count = index.m_transaction_output_count;
        value.bogo_size = index.m_bogo_size;
        value.total_amount = index.m_total_amount;
        value.total_subsidy = index.m_total_subsidy;
        value.total_prevout_spent_amount = ArithToUint256(index.m_total_prevout_spent_amount);
        value.total_new_outputs_ex_coinbase_amount = ArithToUint256(index.m_total_new_outputs_ex_coinbase_amount);
        value.total_coinbase_amount = ArithToUint256(index.m_total_coinbase_amount);
        value.total_unspendables_scripts = index.m_total_unspendables_scripts;
        value.total_unspendables_unclaimed_rewards = index.m_total_unspendables_unclaimed_rewards;
        index.m_muhash.Finalize(value.muhash);
        index.m_db->Write(index_util::DBHeightKey(height), std::pair{hash, value});
    }

    static void SeedParentWithHistoricalStats(CoinStatsIndex& index, int height, const uint256& hash,
                                               MuHash3072 parent_muhash, const kernel::CCoinsStats& stats)
    {
        TestDBVal value;
        index.m_muhash = std::move(parent_muhash);
        index.m_transaction_output_count = stats.nTransactionOutputs;
        index.m_bogo_size = stats.nBogoSize;
        index.m_total_amount = stats.total_amount.value();
        index.m_total_subsidy = stats.total_subsidy;
        index.m_total_prevout_spent_amount = stats.total_prevout_spent_amount;
        index.m_total_new_outputs_ex_coinbase_amount = stats.total_new_outputs_ex_coinbase_amount;
        index.m_total_coinbase_amount = stats.total_coinbase_amount;
        index.m_total_unspendables_genesis_block = stats.total_unspendables_genesis_block;
        index.m_total_unspendables_bip30 = stats.total_unspendables_bip30;
        index.m_total_unspendables_scripts = stats.total_unspendables_scripts;
        index.m_total_unspendables_unclaimed_rewards = stats.total_unspendables_unclaimed_rewards;
        index.m_current_block_hash = hash;
        value.transaction_output_count = index.m_transaction_output_count;
        value.bogo_size = index.m_bogo_size;
        value.total_amount = index.m_total_amount;
        value.total_subsidy = index.m_total_subsidy;
        value.total_prevout_spent_amount = ArithToUint256(index.m_total_prevout_spent_amount);
        value.total_new_outputs_ex_coinbase_amount = ArithToUint256(index.m_total_new_outputs_ex_coinbase_amount);
        value.total_coinbase_amount = ArithToUint256(index.m_total_coinbase_amount);
        value.total_unspendables_genesis_block = index.m_total_unspendables_genesis_block;
        value.total_unspendables_bip30 = index.m_total_unspendables_bip30;
        value.total_unspendables_scripts = index.m_total_unspendables_scripts;
        value.total_unspendables_unclaimed_rewards = index.m_total_unspendables_unclaimed_rewards;
        index.m_muhash.Finalize(value.muhash);
        index.m_db->Write(index_util::DBHeightKey(height), std::pair{hash, value});
    }

    static bool Append(CoinStatsIndex& index, const interfaces::BlockInfo& block)
    {
        return index.CustomAppend(block);
    }

    static arith_uint256 TotalCoinbase(const CoinStatsIndex& index) { return index.m_total_coinbase_amount; }
    static arith_uint256 TotalPrevoutSpent(const CoinStatsIndex& index) { return index.m_total_prevout_spent_amount; }
    static arith_uint256 TotalNewOutputs(const CoinStatsIndex& index) { return index.m_total_new_outputs_ex_coinbase_amount; }
    static uint64_t OutputCount(const CoinStatsIndex& index) { return index.m_transaction_output_count; }
    static uint64_t BogoSize(const CoinStatsIndex& index) { return index.m_bogo_size; }
    static uint256 MuHash(const CoinStatsIndex& index)
    {
        uint256 result;
        MuHash3072 copy{index.m_muhash};
        copy.Finalize(result);
        return result;
    }
    static bool HasValidState(const CoinStatsIndex& index)
    {
        kernel::CCoinsStats stats;
        stats.nTransactionOutputs = index.m_transaction_output_count;
        stats.nBogoSize = index.m_bogo_size;
        stats.total_amount = index.m_total_amount;
        stats.total_subsidy = index.m_total_subsidy;
        stats.total_prevout_spent_amount = index.m_total_prevout_spent_amount;
        stats.total_new_outputs_ex_coinbase_amount = index.m_total_new_outputs_ex_coinbase_amount;
        stats.total_coinbase_amount = index.m_total_coinbase_amount;
        stats.total_unspendables_genesis_block = index.m_total_unspendables_genesis_block;
        stats.total_unspendables_bip30 = index.m_total_unspendables_bip30;
        stats.total_unspendables_scripts = index.m_total_unspendables_scripts;
        stats.total_unspendables_unclaimed_rewards = index.m_total_unspendables_unclaimed_rewards;
        return IsValidCoinStatsIndexState(stats);
    }

    static bool Remove(CoinStatsIndex& index, const interfaces::BlockInfo& block)
    {
        return index.CustomRemove(block);
    }

    static bool CommitState(CoinStatsIndex& index)
    {
        CDBBatch batch{*index.m_db};
        if (!index.CustomCommit(batch)) return false;
        index.m_db->WriteBatch(batch);
        return true;
    }

    static void CommitAt(CoinStatsIndex& index, const CBlockIndex& tip)
    {
        index.SetBestBlockIndex(&tip);
        index.m_chainstate->ForceFlushStateToDisk();
        index.Commit();
    }

    static void AttemptUnflushedCommit(CoinStatsIndex& index, const CBlockIndex& tip)
    {
        index.SetBestBlockIndex(&tip);
        index.Commit();
    }

    static bool HasCommittedLocator(const CoinStatsIndex& index)
    {
        return !index.GetDB().ReadBestBlock().IsNull();
    }

    static uint256 BestBlock(const CoinStatsIndex& index)
    {
        const CBlockIndex* best{index.m_best_block_index.load()};
        return best ? best->GetBlockHash() : uint256::ZERO;
    }

    static uint256 MuHash(CoinStatsIndex& index)
    {
        uint256 result;
        index.m_muhash.Finalize(result);
        return result;
    }

    static CAmount TotalSubsidy(const CoinStatsIndex& index) { return index.m_total_subsidy; }
    static CAmount TotalAmount(const CoinStatsIndex& index) { return index.m_total_amount; }
    static CAmount TotalScriptUnspendables(const CoinStatsIndex& index) { return index.m_total_unspendables_scripts; }
    static CAmount TotalUnclaimedRewards(const CoinStatsIndex& index)
    {
        return index.m_total_unspendables_unclaimed_rewards;
    }
    static CAmount TotalBIP30Unspendables(const CoinStatsIndex& index)
    {
        return index.m_total_unspendables_bip30;
    }
    static void SetTotalBIP30Unspendables(CoinStatsIndex& index, CAmount amount)
    {
        index.m_total_unspendables_bip30 = amount;
    }
    static uint256 CurrentBlockHash(const CoinStatsIndex& index) { return index.m_current_block_hash; }
};

BOOST_AUTO_TEST_SUITE(coinstatsindex_tests)

BOOST_AUTO_TEST_CASE(coinstatsindex_lifetime_subsidy_range)
{
    kernel::CCoinsStats stats;
    stats.total_amount = maza::MAX_OUTPUT_TOTAL;
    stats.nTransactionOutputs = 1;
    stats.nBogoSize = kernel::GetBogoSize(CScript{});
    stats.total_subsidy = maza::MAX_OUTPUT_TOTAL + 1;
    // Lifetime receipts and cumulative flow are not per-transaction amounts and
    // may exceed the monetary range while their accounting identity is exact.
    stats.total_prevout_spent_amount = arith_uint256{static_cast<uint64_t>(2 * maza::MAX_OUTPUT_TOTAL)};
    stats.total_new_outputs_ex_coinbase_amount = arith_uint256{static_cast<uint64_t>(maza::MAX_OUTPUT_TOTAL + 1)};
    stats.total_coinbase_amount = arith_uint256{static_cast<uint64_t>(2 * maza::MAX_OUTPUT_TOTAL)};

    BOOST_CHECK(IsValidCoinStatsIndexState(stats));

    stats.total_new_outputs_ex_coinbase_amount = arith_uint256{0};
    stats.total_coinbase_amount = arith_uint256{static_cast<uint64_t>(maza::MAX_OUTPUT_TOTAL)};
    stats.total_unspendables_scripts = 2 * maza::MAX_OUTPUT_TOTAL + 1;
    BOOST_CHECK(IsValidCoinStatsIndexState(stats));
    stats.total_unspendables_scripts = -1;
    BOOST_CHECK(!IsValidCoinStatsIndexState(stats));
    stats.total_unspendables_scripts = 2 * maza::MAX_OUTPUT_TOTAL + 1;

    stats.total_amount = maza::MAX_OUTPUT_TOTAL + 1;
    BOOST_CHECK(!IsValidCoinStatsIndexState(stats));
    stats.total_amount = maza::MAX_OUTPUT_TOTAL;

    stats.nBogoSize = 0;
    BOOST_CHECK(!IsValidCoinStatsIndexState(stats));
    stats.nBogoSize = kernel::GetBogoSize(CScript{});

    stats.total_subsidy = -1;
    BOOST_CHECK(!IsValidCoinStatsIndexState(stats));
}

BOOST_FIXTURE_TEST_CASE(coinstatsindex_base_commit_resumes_locator_and_muhash, TestChain100Setup)
{
    CBlockIndex* tip{m_node.chainman->ActiveChain().Tip()};
    BOOST_REQUIRE(tip);
    const uint256 expected_hash{tip->GetBlockHash()};
    uint256 expected_muhash;
    const CAmount cumulative_subsidy{maza::MAX_OUTPUT_TOTAL + 100 * COIN};
    const CAmount cumulative_scripts{maza::MAX_OUTPUT_TOTAL + 1};
    const arith_uint256 cumulative_prevouts{static_cast<uint64_t>(2 * maza::MAX_OUTPUT_TOTAL + 1)};
    {
        CoinStatsIndex index{interfaces::MakeChain(m_node), 1_MiB, false, true};
        BOOST_REQUIRE(index.Init());
        CoinStatsIndexTestAccess::SeedParentWithCumulativeFlows(
            index, tip->nHeight, expected_hash, 100 * COIN, cumulative_subsidy,
            cumulative_prevouts,
            arith_uint256{static_cast<uint64_t>(maza::MAX_OUTPUT_TOTAL)},
            arith_uint256{static_cast<uint64_t>(cumulative_subsidy)}, 0, cumulative_scripts);
        CBlockIndex ahead_tip;
        ahead_tip.pprev = tip;
        ahead_tip.nHeight = tip->nHeight + 1;
        CoinStatsIndexTestAccess::AttemptUnflushedCommit(index, ahead_tip);
        BOOST_CHECK(!CoinStatsIndexTestAccess::HasCommittedLocator(index));
        const uint256 competing_hash{uint8_t{1}};
        CBlockIndex competing_tip;
        competing_tip.phashBlock = &competing_hash;
        competing_tip.pprev = tip->pprev;
        competing_tip.nHeight = tip->nHeight;
        CoinStatsIndexTestAccess::AttemptUnflushedCommit(index, competing_tip);
        BOOST_CHECK(!CoinStatsIndexTestAccess::HasCommittedLocator(index));
        CoinStatsIndexTestAccess::CommitAt(index, *tip);
        BOOST_CHECK(CoinStatsIndexTestAccess::HasCommittedLocator(index));
        expected_muhash = CoinStatsIndexTestAccess::MuHash(index);
        index.Stop();
    }

    CoinStatsIndex resumed{interfaces::MakeChain(m_node), 1_MiB, false, false};
    BOOST_REQUIRE(resumed.Init());
    BOOST_CHECK(CoinStatsIndexTestAccess::BestBlock(resumed) == expected_hash);
    BOOST_CHECK(CoinStatsIndexTestAccess::MuHash(resumed) == expected_muhash);
    const auto stats{resumed.LookUpStats(*tip)};
    BOOST_REQUIRE(stats);
    BOOST_CHECK_EQUAL(stats->total_subsidy, cumulative_subsidy);
    BOOST_CHECK(stats->total_prevout_spent_amount == cumulative_prevouts);
    BOOST_CHECK(stats->total_new_outputs_ex_coinbase_amount == arith_uint256{static_cast<uint64_t>(maza::MAX_OUTPUT_TOTAL)});
    BOOST_CHECK(stats->total_coinbase_amount == arith_uint256{static_cast<uint64_t>(cumulative_subsidy)});
    BOOST_CHECK_EQUAL(stats->total_unspendables_scripts, cumulative_scripts);
    resumed.Stop();
}

BOOST_AUTO_TEST_CASE(coinstatsindex_unspendable_total_range)
{
    kernel::CCoinsStats stats;
    stats.total_amount = 0;
    stats.total_prevout_spent_amount = arith_uint256{static_cast<uint64_t>(maza::MAX_OUTPUT_TOTAL)};
    stats.total_unspendables_genesis_block = maza::MAX_OUTPUT_TOTAL;

    BOOST_CHECK(IsValidCoinStatsIndexState(stats));

    stats.total_unspendables_bip30 = 1;
    BOOST_CHECK(!IsValidCoinStatsIndexState(stats));
}

BOOST_FIXTURE_TEST_CASE(coinstatsindex_cumulative_unspendables_may_exceed_maza_range, TestChain100Setup)
{
    kernel::CCoinsStats stats;
    stats.total_amount = 0;
    stats.total_subsidy = 5 * maza::MAX_OUTPUT_TOTAL + 3;
    stats.total_coinbase_amount = arith_uint256{static_cast<uint64_t>(maza::MAX_OUTPUT_TOTAL)};
    stats.total_unspendables_scripts = 2 * maza::MAX_OUTPUT_TOTAL + 1;
    stats.total_unspendables_bip30 = maza::MAX_OUTPUT_TOTAL + 1;
    stats.total_unspendables_unclaimed_rewards = maza::MAX_OUTPUT_TOTAL + 1;

    BOOST_CHECK_GT(stats.total_subsidy, maza::MAX_OUTPUT_TOTAL);
    BOOST_CHECK_GT(stats.total_unspendables_scripts, maza::MAX_OUTPUT_TOTAL);
    BOOST_CHECK_GT(stats.total_unspendables_bip30, maza::MAX_OUTPUT_TOTAL);
    BOOST_CHECK_GT(stats.total_unspendables_unclaimed_rewards, maza::MAX_OUTPUT_TOTAL);
    BOOST_CHECK(IsValidCoinStatsIndexState(stats));

    const CBlockIndex* tip{m_node.chainman->ActiveChain().Tip()};
    BOOST_REQUIRE(tip);
    const uint256 tip_hash{tip->GetBlockHash()};
    {
        CoinStatsIndex index{interfaces::MakeChain(m_node), 1_MiB, false, true};
        BOOST_REQUIRE(index.Init());
        CoinStatsIndexTestAccess::SeedParentWithHistoricalStats(index, tip->nHeight, tip_hash,
                                                                MuHash3072{}, stats);
        BOOST_REQUIRE(CoinStatsIndexTestAccess::HasValidState(index));
        CoinStatsIndexTestAccess::CommitAt(index, *tip);
        index.Stop();
    }
    {
        CoinStatsIndex reopened{interfaces::MakeChain(m_node), 1_MiB, false, false};
        BOOST_REQUIRE(reopened.Init());
        const auto restored{reopened.LookUpStats(*tip)};
        BOOST_REQUIRE(restored);
        BOOST_CHECK_EQUAL(restored->total_subsidy, stats.total_subsidy);
        BOOST_CHECK_EQUAL(restored->total_unspendables_scripts, stats.total_unspendables_scripts);
        BOOST_CHECK_EQUAL(restored->total_unspendables_bip30, stats.total_unspendables_bip30);
        BOOST_CHECK_EQUAL(restored->total_unspendables_unclaimed_rewards,
                          stats.total_unspendables_unclaimed_rewards);
        BOOST_CHECK(restored->total_coinbase_amount == stats.total_coinbase_amount);
        BOOST_CHECK(IsValidCoinStatsIndexState(*restored));
        reopened.Stop();
    }
}

BOOST_FIXTURE_TEST_CASE(coinstatsindex_script_unspendables_camount_overflow_rolls_back, TestChain100Setup)
{
    const CBlockIndex* tip{m_node.chainman->ActiveChain().Tip()};
    BOOST_REQUIRE(tip);
    const uint256 parent_hash{tip->GetBlockHash()};
    const CScript coinbase_script{CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG};
    CBlock block{CreateBlock({}, coinbase_script)};
    CMutableTransaction coinbase{*block.vtx.front()};
    constexpr CAmount script_unspendable{2};
    BOOST_REQUIRE_GT(coinbase.vout.front().nValue, script_unspendable);
    coinbase.vout.front().nValue -= script_unspendable;
    coinbase.vout.insert(coinbase.vout.begin(), CTxOut{script_unspendable, CScript{} << OP_RETURN});
    block.vtx.front() = MakeTransactionRef(std::move(coinbase));
    node::RegenerateCommitments(block, *Assert(m_node.chainman));

    interfaces::BlockInfo block_info{block.GetHash()};
    block_info.prev_hash = &parent_hash;
    block_info.height = tip->nHeight + 1;
    block_info.data = &block;

    const CAmount parent_script_unspendables{std::numeric_limits<CAmount>::max() - 1};
    CoinStatsIndex index{interfaces::MakeChain(m_node), 1_MiB, false, true};
    BOOST_REQUIRE(index.Init());
    CoinStatsIndexTestAccess::SeedParentWithCumulativeFlows(
        index, tip->nHeight, parent_hash, 0, 0,
        arith_uint256{static_cast<uint64_t>(parent_script_unspendables)}, arith_uint256{0}, arith_uint256{0}, 0,
        parent_script_unspendables);
    BOOST_REQUIRE(CoinStatsIndexTestAccess::HasValidState(index));

    BOOST_CHECK(!CoinStatsIndexTestAccess::Append(index, block_info));
    BOOST_CHECK_EQUAL(CoinStatsIndexTestAccess::TotalScriptUnspendables(index), parent_script_unspendables);
    BOOST_CHECK(CoinStatsIndexTestAccess::CurrentBlockHash(index) == parent_hash);
    BOOST_CHECK(CoinStatsIndexTestAccess::HasValidState(index));
    index.Stop();
}

BOOST_FIXTURE_TEST_CASE(coinstatsindex_unclaimed_rewards_camount_overflow_rolls_back, TestChain100Setup)
{
    const CBlockIndex* tip{m_node.chainman->ActiveChain().Tip()};
    BOOST_REQUIRE(tip);
    const uint256 parent_hash{tip->GetBlockHash()};
    const CScript coinbase_script{CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG};
    CBlock block{CreateBlock({}, coinbase_script)};
    CMutableTransaction coinbase{*block.vtx.front()};
    constexpr CAmount unclaimed_reward{2};
    BOOST_REQUIRE_GT(coinbase.vout.front().nValue, unclaimed_reward);
    coinbase.vout.front().nValue -= unclaimed_reward;
    block.vtx.front() = MakeTransactionRef(std::move(coinbase));
    node::RegenerateCommitments(block, *Assert(m_node.chainman));

    interfaces::BlockInfo block_info{block.GetHash()};
    block_info.prev_hash = &parent_hash;
    block_info.height = tip->nHeight + 1;
    block_info.data = &block;

    const CAmount parent_unclaimed_rewards{std::numeric_limits<CAmount>::max() - 1};
    CoinStatsIndex index{interfaces::MakeChain(m_node), 1_MiB, false, true};
    BOOST_REQUIRE(index.Init());
    CoinStatsIndexTestAccess::SeedParentWithCumulativeFlows(
        index, tip->nHeight, parent_hash, 0, 0,
        arith_uint256{static_cast<uint64_t>(parent_unclaimed_rewards)}, arith_uint256{0}, arith_uint256{0},
        parent_unclaimed_rewards);
    BOOST_REQUIRE(CoinStatsIndexTestAccess::HasValidState(index));

    BOOST_CHECK(!CoinStatsIndexTestAccess::Append(index, block_info));
    BOOST_CHECK_EQUAL(CoinStatsIndexTestAccess::TotalUnclaimedRewards(index), parent_unclaimed_rewards);
    BOOST_CHECK_EQUAL(CoinStatsIndexTestAccess::TotalSubsidy(index), 0);
    BOOST_CHECK(CoinStatsIndexTestAccess::TotalCoinbase(index) == arith_uint256{0});
    BOOST_CHECK(CoinStatsIndexTestAccess::CurrentBlockHash(index) == parent_hash);
    BOOST_CHECK(CoinStatsIndexTestAccess::HasValidState(index));
    index.Stop();
}

BOOST_FIXTURE_TEST_CASE(coinstatsindex_cumulative_coinbase_flow_exceeds_camount, TestChain100Setup)
{
    const CBlockIndex* tip{m_node.chainman->ActiveChain().Tip()};
    BOOST_REQUIRE(tip);
    const uint256 parent_hash{tip->GetBlockHash()};
    const CScript coinbase_script{CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG};
    const CBlock block{CreateBlock({}, coinbase_script)};
    const CAmount subsidy{block.vtx.front()->vout.front().nValue};
    BOOST_REQUIRE_GT(subsidy, 0);

    interfaces::BlockInfo block_info{block.GetHash()};
    block_info.prev_hash = &parent_hash;
    block_info.height = tip->nHeight + 1;
    block_info.data = &block;

    const arith_uint256 max_camount{static_cast<uint64_t>(std::numeric_limits<CAmount>::max())};
    const arith_uint256 parent_coinbase_flow{max_camount - 1};
    CoinStatsIndex index{interfaces::MakeChain(m_node), 1_MiB, false, true};
    BOOST_REQUIRE(index.Init());
    CoinStatsIndexTestAccess::SeedParentWithCumulativeFlows(
        index, tip->nHeight, parent_hash, 0, 0, parent_coinbase_flow, arith_uint256{0},
        parent_coinbase_flow);
    BOOST_REQUIRE(CoinStatsIndexTestAccess::HasValidState(index));

    BOOST_REQUIRE(CoinStatsIndexTestAccess::Append(index, block_info));
    const arith_uint256 expected_coinbase_flow{parent_coinbase_flow + arith_uint256{static_cast<uint64_t>(subsidy)}};
    BOOST_CHECK(expected_coinbase_flow > max_camount);
    BOOST_CHECK(CoinStatsIndexTestAccess::TotalCoinbase(index) == expected_coinbase_flow);
    BOOST_CHECK_EQUAL(CoinStatsIndexTestAccess::TotalSubsidy(index), subsidy);
    BOOST_CHECK_EQUAL(CoinStatsIndexTestAccess::TotalAmount(index), subsidy);
    BOOST_CHECK(CoinStatsIndexTestAccess::CurrentBlockHash(index) == block.GetHash());
    BOOST_CHECK(CoinStatsIndexTestAccess::HasValidState(index));
    index.Stop();
}

BOOST_FIXTURE_TEST_CASE(coinstatsindex_cumulative_new_output_flow_exceeds_camount, TestChain100Setup)
{
    const CBlockIndex* tip{m_node.chainman->ActiveChain().Tip()};
    BOOST_REQUIRE(tip);
    const uint256 parent_hash{tip->GetBlockHash()};
    const CScript coinbase_script{CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG};
    CBlock block{CreateBlock({}, coinbase_script)};
    const CAmount subsidy{block.vtx.front()->vout.front().nValue};
    constexpr CAmount new_output_amount{2};
    BOOST_REQUIRE_GT(subsidy, new_output_amount);
    CMutableTransaction coinbase{*block.vtx.front()};
    coinbase.vout.front().nValue -= new_output_amount;
    block.vtx.front() = MakeTransactionRef(std::move(coinbase));

    constexpr uint32_t parent_output_index{0};
    COutPoint parent_outpoint;
    parent_outpoint.n = parent_output_index;
    const CScript parent_script{CScript{} << OP_TRUE};
    CMutableTransaction spend;
    spend.vin.emplace_back(parent_outpoint, CScript{}, /*nSequence=*/0);
    spend.vout.emplace_back(new_output_amount, CScript{} << OP_TRUE);
    block.vtx.push_back(MakeTransactionRef(std::move(spend)));
    node::RegenerateCommitments(block, *Assert(m_node.chainman));

    CBlockUndo undo;
    CTxUndo tx_undo;
    tx_undo.vprevout.emplace_back(CTxOut{0, parent_script}, tip->nHeight, /*coinbase=*/true);
    undo.vtxundo.push_back(std::move(tx_undo));
    interfaces::BlockInfo block_info{block.GetHash()};
    block_info.prev_hash = &parent_hash;
    block_info.height = tip->nHeight + 1;
    block_info.data = &block;
    block_info.undo_data = &undo;

    const arith_uint256 max_camount{static_cast<uint64_t>(std::numeric_limits<CAmount>::max())};
    const arith_uint256 parent_new_output_flow{max_camount - 1};
    CoinStatsIndex index{interfaces::MakeChain(m_node), 1_MiB, false, true};
    BOOST_REQUIRE(index.Init());
    CoinStatsIndexTestAccess::SeedParentWithCumulativeFlows(
        index, tip->nHeight, parent_hash, 0, 0, parent_new_output_flow, parent_new_output_flow,
        arith_uint256{0});
    BOOST_REQUIRE(CoinStatsIndexTestAccess::HasValidState(index));

    BOOST_REQUIRE(CoinStatsIndexTestAccess::Append(index, block_info));
    const arith_uint256 expected_new_output_flow{parent_new_output_flow + arith_uint256{new_output_amount}};
    BOOST_CHECK(expected_new_output_flow > max_camount);
    BOOST_CHECK(CoinStatsIndexTestAccess::TotalNewOutputs(index) == expected_new_output_flow);
    BOOST_CHECK(CoinStatsIndexTestAccess::TotalCoinbase(index) ==
                arith_uint256{static_cast<uint64_t>(subsidy - new_output_amount)});
    BOOST_CHECK_EQUAL(CoinStatsIndexTestAccess::TotalSubsidy(index), subsidy);
    BOOST_CHECK_EQUAL(CoinStatsIndexTestAccess::TotalAmount(index), subsidy);
    BOOST_CHECK(CoinStatsIndexTestAccess::CurrentBlockHash(index) == block.GetHash());
    BOOST_CHECK(CoinStatsIndexTestAccess::HasValidState(index));
    index.Stop();
}

BOOST_FIXTURE_TEST_CASE(coinstatsindex_cumulative_prevout_flow_exceeds_camount, TestChain100Setup)
{
    const CBlockIndex* tip{m_node.chainman->ActiveChain().Tip()};
    BOOST_REQUIRE(tip);
    const uint256 parent_hash{tip->GetBlockHash()};
    const CScript coinbase_script{CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG};
    CBlock block{CreateBlock({}, coinbase_script)};
    const CAmount subsidy{block.vtx.front()->vout.front().nValue};

    const CScript parent_script{CScript{} << OP_TRUE};
    COutPoint parent_outpoint;
    parent_outpoint.n = 0;
    CMutableTransaction spend;
    spend.vin.emplace_back(parent_outpoint, CScript{}, /*nSequence=*/0);
    spend.vout.emplace_back(2, CScript{} << OP_TRUE);
    block.vtx.push_back(MakeTransactionRef(std::move(spend)));
    node::RegenerateCommitments(block, *Assert(m_node.chainman));

    CBlockUndo undo;
    CTxUndo tx_undo;
    tx_undo.vprevout.emplace_back(CTxOut{2, parent_script}, tip->nHeight, /*coinbase=*/true);
    undo.vtxundo.push_back(std::move(tx_undo));
    interfaces::BlockInfo block_info{block.GetHash()};
    block_info.prev_hash = &parent_hash;
    block_info.height = tip->nHeight + 1;
    block_info.data = &block;
    block_info.undo_data = &undo;

    const arith_uint256 max_camount{static_cast<uint64_t>(std::numeric_limits<CAmount>::max())};
    const arith_uint256 parent_prevout_flow{max_camount - 1};
    const arith_uint256 parent_new_output_flow{max_camount - 3};
    constexpr CAmount parent_unclaimed_rewards{2};
    CoinStatsIndex index{interfaces::MakeChain(m_node), 1_MiB, false, true};
    BOOST_REQUIRE(index.Init());
    CoinStatsIndexTestAccess::SeedParentWithCumulativeFlows(
        index, tip->nHeight, parent_hash, 2, 0, parent_prevout_flow, parent_new_output_flow,
        arith_uint256{0}, parent_unclaimed_rewards);
    BOOST_REQUIRE(CoinStatsIndexTestAccess::HasValidState(index));
    const uint256 parent_muhash{CoinStatsIndexTestAccess::MuHash(index)};
    const uint64_t parent_output_count{CoinStatsIndexTestAccess::OutputCount(index)};
    const uint64_t parent_bogo_size{CoinStatsIndexTestAccess::BogoSize(index)};

    BOOST_REQUIRE(CoinStatsIndexTestAccess::Append(index, block_info));
    const arith_uint256 expected_prevout_flow{parent_prevout_flow + arith_uint256{2}};
    BOOST_CHECK(expected_prevout_flow > max_camount);
    BOOST_CHECK(CoinStatsIndexTestAccess::TotalPrevoutSpent(index) == expected_prevout_flow);
    BOOST_CHECK(CoinStatsIndexTestAccess::TotalNewOutputs(index) == parent_new_output_flow + arith_uint256{2});
    BOOST_CHECK(CoinStatsIndexTestAccess::TotalCoinbase(index) == arith_uint256{static_cast<uint64_t>(subsidy)});
    BOOST_CHECK_EQUAL(CoinStatsIndexTestAccess::TotalSubsidy(index), subsidy);
    BOOST_CHECK_EQUAL(CoinStatsIndexTestAccess::TotalAmount(index), subsidy + 2);
    BOOST_CHECK(CoinStatsIndexTestAccess::CurrentBlockHash(index) == block.GetHash());
    BOOST_CHECK(CoinStatsIndexTestAccess::HasValidState(index));

    BOOST_REQUIRE(CoinStatsIndexTestAccess::Remove(index, block_info));
    BOOST_CHECK(CoinStatsIndexTestAccess::TotalPrevoutSpent(index) == parent_prevout_flow);
    BOOST_CHECK(CoinStatsIndexTestAccess::TotalNewOutputs(index) == parent_new_output_flow);
    BOOST_CHECK(CoinStatsIndexTestAccess::TotalCoinbase(index) == arith_uint256{0});
    BOOST_CHECK_EQUAL(CoinStatsIndexTestAccess::TotalSubsidy(index), 0);
    BOOST_CHECK_EQUAL(CoinStatsIndexTestAccess::TotalUnclaimedRewards(index), parent_unclaimed_rewards);
    BOOST_CHECK_EQUAL(CoinStatsIndexTestAccess::TotalAmount(index), 2);
    BOOST_CHECK_EQUAL(CoinStatsIndexTestAccess::OutputCount(index), parent_output_count);
    BOOST_CHECK_EQUAL(CoinStatsIndexTestAccess::BogoSize(index), parent_bogo_size);
    BOOST_CHECK(CoinStatsIndexTestAccess::CurrentBlockHash(index) == parent_hash);
    BOOST_CHECK(CoinStatsIndexTestAccess::MuHash(index) == parent_muhash);
    BOOST_CHECK(CoinStatsIndexTestAccess::HasValidState(index));
    index.Stop();
}

BOOST_FIXTURE_TEST_CASE(coinstatsindex_bip30_unspendables_camount_overflow_rolls_back, TestChain100Setup)
{
    const CBlockIndex* tip{m_node.chainman->ActiveChain().Tip()};
    BOOST_REQUIRE(tip);
    const uint256 parent_hash{tip->GetBlockHash()};
    const CScript coinbase_script{CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG};
    const CBlock block{CreateBlock({}, coinbase_script)};
    static constexpr uint256 bip30_hash{"00000000000271a2dc26e7667f8419f2e15416dc6955e5a6c6cdf3f2574dd08e"};

    interfaces::BlockInfo block_info{bip30_hash};
    block_info.prev_hash = &parent_hash;
    block_info.height = 91722;
    block_info.data = &block;

    const CAmount parent_bip30_unspendables{std::numeric_limits<CAmount>::max() - 1};
    const arith_uint256 parent_prevout_flow{static_cast<uint64_t>(parent_bip30_unspendables)};
    CoinStatsIndex index{interfaces::MakeChain(m_node), 1_MiB, false, true};
    BOOST_REQUIRE(index.Init());
    CoinStatsIndexTestAccess::SeedParentWithCumulativeFlows(
        index, tip->nHeight, parent_hash, 0, 0, parent_prevout_flow, arith_uint256{0}, arith_uint256{0});
    CoinStatsIndexTestAccess::SetTotalBIP30Unspendables(index, parent_bip30_unspendables);
    BOOST_REQUIRE(CoinStatsIndexTestAccess::HasValidState(index));

    BOOST_CHECK(!CoinStatsIndexTestAccess::Append(index, block_info));
    BOOST_CHECK_EQUAL(CoinStatsIndexTestAccess::TotalBIP30Unspendables(index), parent_bip30_unspendables);
    BOOST_CHECK_EQUAL(CoinStatsIndexTestAccess::TotalSubsidy(index), 0);
    BOOST_CHECK(CoinStatsIndexTestAccess::TotalCoinbase(index) == arith_uint256{0});
    BOOST_CHECK(CoinStatsIndexTestAccess::CurrentBlockHash(index) == parent_hash);
    BOOST_CHECK(CoinStatsIndexTestAccess::HasValidState(index));
    index.Stop();
}

BOOST_FIXTURE_TEST_CASE(coinstatsindex_cumulative_flows_above_camount_persist, TestChain100Setup)
{
    const CBlockIndex* tip{m_node.chainman->ActiveChain().Tip()};
    BOOST_REQUIRE(tip);

    kernel::CCoinsStats stats;
    stats.total_amount = 0;
    stats.nTransactionOutputs = 1;
    stats.nBogoSize = kernel::GetBogoSize(CScript{});
    const CAmount max_camount{std::numeric_limits<CAmount>::max()};
    stats.total_subsidy = max_camount - 1;
    const arith_uint256 max_wide{static_cast<uint64_t>(max_camount)};
    const arith_uint256 expected_prevout_flow{max_wide + arith_uint256{3}};
    const arith_uint256 expected_new_output_flow{max_wide + arith_uint256{1}};
    const arith_uint256 expected_coinbase_flow{max_wide + arith_uint256{1}};
    stats.total_prevout_spent_amount = expected_prevout_flow;
    stats.total_new_outputs_ex_coinbase_amount = expected_new_output_flow;
    stats.total_coinbase_amount = expected_coinbase_flow;
    BOOST_REQUIRE(IsValidCoinStatsIndexState(stats));

    const uint256 tip_hash{tip->GetBlockHash()};
    {
        CoinStatsIndex index{interfaces::MakeChain(m_node), 1_MiB, false, true};
        BOOST_REQUIRE(index.Init());
        CoinStatsIndexTestAccess::SeedParentWithHistoricalStats(index, tip->nHeight, tip_hash,
                                                                MuHash3072{}, stats);
        BOOST_REQUIRE(CoinStatsIndexTestAccess::HasValidState(index));
        CoinStatsIndexTestAccess::CommitAt(index, *tip);
        index.Stop();
    }
    {
        CoinStatsIndex reopened{interfaces::MakeChain(m_node), 1_MiB, false, false};
        BOOST_REQUIRE(reopened.Init());
        const auto restored{reopened.LookUpStats(*tip)};
        BOOST_REQUIRE(restored);
        BOOST_CHECK_EQUAL(restored->total_subsidy, max_camount - 1);
        BOOST_CHECK(restored->total_prevout_spent_amount == expected_prevout_flow);
        BOOST_CHECK(restored->total_new_outputs_ex_coinbase_amount == expected_new_output_flow);
        BOOST_CHECK(restored->total_coinbase_amount == expected_coinbase_flow);
        BOOST_CHECK(IsValidCoinStatsIndexState(*restored));
        reopened.Stop();
    }
}

BOOST_AUTO_TEST_CASE(coinstatsindex_hive_subsidy_accounting)
{
    const auto params{CChainParams::MazaPublic(ChainType::TESTNET)};
    const auto& consensus{params->GetConsensus()};
    constexpr int height{100};
    const CAmount subsidy{GetBlockSubsidy(height, consensus)};
    CBlock hive_block;
    hive_block.nNonce = consensus.maza.hive_nonce_marker;

    BOOST_CHECK_EQUAL(GetIndexedBlockSubsidy(height, hive_block, consensus, true), subsidy + subsidy / 2);
    BOOST_CHECK_EQUAL(GetIndexedBlockSubsidy(height, hive_block, consensus, false), subsidy);

    hive_block.nNonce = 0;
    BOOST_CHECK_EQUAL(GetIndexedBlockSubsidy(height, hive_block, consensus, true), subsidy);
}

BOOST_AUTO_TEST_CASE(coinstatsindex_legacy_0164_subsidy_vectors)
{
    // Fixed outputs from Maza 0.16.4 GetBlockSubsidy (5000 MAZA base reward,
    // 1/5 reduction at height 100000, then 950000-block halvings). Keep these
    // independent of the port's GetBlockSubsidy implementation.
    const auto params{CChainParams::MazaPublic(ChainType::MAIN)};
    const auto& consensus{params->GetConsensus()};
    const std::array<std::pair<int, CAmount>, 8> legacy_vectors{{
        {100000, 1000 * COIN},
        {1050000, 500 * COIN},
        {2000000, 250 * COIN},
        // First historical Hive marker in the validated export (block
        // 51e255935922781e0b98c40ac831421f40a54fa8c27257a5ac0a85cb42800ebb).
        {2129674, 250 * COIN},
        {2950000, 125 * COIN},
        {3900000, 625 * COIN / 10},
        {4850000, 3125 * COIN / 100},
        {5800000, 15625 * COIN / 1000},
    }};

    CBlock hive_block;
    hive_block.nNonce = consensus.maza.hive_nonce_marker;
    CBlock pow_block;
    for (const auto& [height, legacy_subsidy] : legacy_vectors) {
        BOOST_CHECK_EQUAL(GetBlockSubsidy(height, consensus), legacy_subsidy);
        BOOST_CHECK_EQUAL(GetIndexedBlockSubsidy(height, hive_block, consensus, true),
                          legacy_subsidy + legacy_subsidy / 2);
        BOOST_CHECK_EQUAL(GetIndexedBlockSubsidy(height, hive_block, consensus, false),
                          legacy_subsidy);
        BOOST_CHECK_EQUAL(GetIndexedBlockSubsidy(height, pow_block, consensus, true),
                          legacy_subsidy);
    }
    // The archived first-Hive header hashes to the block recorded in the
    // evidence note and carries the public mainnet marker nonce 192.
    CBlock first_historical_hive;
    first_historical_hive.nNonce = 192;
    BOOST_REQUIRE(IsMazaHiveBlock(first_historical_hive, consensus));
    BOOST_CHECK_EQUAL(GetIndexedBlockSubsidy(2129674, first_historical_hive, consensus, true),
                      375 * COIN);

    // Pinned serialized body of the first historical Hive block. This drives
    // the production per-block index accounting helper with the actual body.
    const auto raw_historical_block{ParseHex(
        "0000000033d658ee1662b46ba0579241acf9d6b2319823576296f4f4c764ee8702a24608f751fc46e20fc1454fed2b5c95e4ff2aacb62f457094c5ff9fae96344f3a12128fba2862ffff0f20c000000001010000000001010000000000000000000000000000000000000000000000000000000000000000ffffffff05030a7f2000ffffffff030000000000000000906abe04412c0a0004397c2000514038656637346631336161383538303834343135623231306431663964366638633336343936333631353032663430373364663933656237386236373938386237411f6d70a364b9a8bee64316778877866a168cb28184f9dac4d07a969f1493fa41903bc0daa84abfcf7b0342df96d65711d34a3a3fcb105d680b876974513f87ee1f00972cbb080000001976a91441d9ab55ff2c6012d580044ed7dc88b5b07b8a2988ac0000000000000000266a24aa21a9ede2f61c3f71d1defd3fa999dfa36953755c690689799962b48bebd836974e8cf90120000000000000000000000000000000000000000000000000000000000000000000000000")};
    auto block_stream{ParamsStream{DataStream{std::span<const uint8_t>{raw_historical_block}}, TX_WITH_WITNESS}};
    CBlock historical_block;
    block_stream >> historical_block;
    BOOST_REQUIRE(block_stream.empty());
    BOOST_REQUIRE_EQUAL(historical_block.GetHash().GetHex(),
                        "51e255935922781e0b98c40ac831421f40a54fa8c27257a5ac0a85cb42800ebb");
    BOOST_REQUIRE_EQUAL(historical_block.nNonce, consensus.maza.hive_nonce_marker);
    BOOST_REQUIRE_EQUAL(historical_block.vtx.size(), 1U);
    BOOST_REQUIRE(historical_block.vtx.front()->IsCoinBase());
    CAmount historical_coinbase_total{0};
    for (const CTxOut& output : historical_block.vtx.front()->vout) {
        historical_coinbase_total += output.nValue;
    }
    const CAmount historical_indexed_subsidy{
        GetIndexedBlockSubsidy(2129674, historical_block, consensus, true)};
    BOOST_CHECK_EQUAL(historical_coinbase_total, historical_indexed_subsidy);
    BOOST_CHECK_EQUAL(historical_indexed_subsidy, 375 * COIN);
    const CAmount historical_inactive_parent_subsidy{
        GetIndexedBlockSubsidy(2129674, historical_block, consensus, false)};
    BOOST_CHECK_EQUAL(historical_inactive_parent_subsidy, 250 * COIN);
    BOOST_CHECK_NE(historical_coinbase_total, historical_inactive_parent_subsidy);

    // The digest-pinned historical parent-link replay and native versionbits
    // check establish the first active child at 2128896 (activation parent
    // 2128895). Keep this fixture tied to that mainnet boundary; the short
    // synthetic ancestry below isolates the production parent-state routing.
    BOOST_CHECK_EQUAL(consensus.maza.hive_activation_height, 2128895);
    auto branch_consensus{consensus};
    auto& deployment{branch_consensus.vDeployments[Consensus::DEPLOYMENT_MAZA_MINOTAURX]};
    deployment.period = 2;
    deployment.threshold = 1;
    deployment.nStartTime = 1'700'000'001;
    deployment.nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
    const auto build_parent_branch = [&](bool signal) {
        std::vector<CBlockIndex> branch(11);
        for (size_t i = 0; i < branch.size(); ++i) {
            auto& index{branch[i]};
            index.nHeight = 2129663 + static_cast<int>(i);
            index.pprev = i == 0 ? nullptr : &branch[i - 1];
            index.nTime = 1'700'000'000 + static_cast<uint32_t>(i * 600);
            index.nVersion = VERSIONBITS_TOP_BITS;
            if (signal && (i == 3 || i == 4)) index.nVersion |= uint32_t{1} << deployment.bit;
        }
        return branch;
    };
    auto active_parent_branch{build_parent_branch(true)};
    auto inactive_parent_branch{build_parent_branch(false)};
    VersionBitsCache active_cache;
    VersionBitsCache inactive_cache;
    BOOST_CHECK_EQUAL(GetIndexedBlockSubsidy(&active_parent_branch.back(), 2129674,
                                             historical_block, branch_consensus, active_cache),
                      historical_coinbase_total);
    BOOST_CHECK_EQUAL(GetIndexedBlockSubsidy(&inactive_parent_branch.back(), 2129674,
                                             historical_block, branch_consensus, inactive_cache),
                      250 * COIN);

    CAmount active_cumulative_subsidy{100 * COIN};
    CAmount active_indexed_subsidy{0};
    BOOST_REQUIRE(AccumulateIndexedBlockSubsidy(active_cumulative_subsidy, active_indexed_subsidy,
                                                &active_parent_branch.back(), 2129674, historical_block,
                                                branch_consensus, active_cache));
    BOOST_CHECK_EQUAL(active_indexed_subsidy, historical_coinbase_total);
    BOOST_CHECK_EQUAL(active_cumulative_subsidy, 100 * COIN + historical_coinbase_total);
    CAmount inactive_cumulative_subsidy{100 * COIN};
    CAmount inactive_indexed_subsidy{0};
    BOOST_REQUIRE(AccumulateIndexedBlockSubsidy(inactive_cumulative_subsidy, inactive_indexed_subsidy,
                                                &inactive_parent_branch.back(), 2129674, historical_block,
                                                branch_consensus, inactive_cache));
    BOOST_CHECK_EQUAL(inactive_indexed_subsidy, 250 * COIN);
    BOOST_CHECK_EQUAL(inactive_cumulative_subsidy, 350 * COIN);

    CAmount above_output_cap{maza::MAX_OUTPUT_TOTAL - historical_coinbase_total + 1};
    BOOST_REQUIRE(AccumulateIndexedBlockSubsidy(above_output_cap, active_indexed_subsidy,
                                                &active_parent_branch.back(), 2129674, historical_block,
                                                branch_consensus, active_cache));
    BOOST_CHECK_EQUAL(above_output_cap, maza::MAX_OUTPUT_TOTAL + 1);

    CAmount overflowing_total{std::numeric_limits<CAmount>::max() - historical_coinbase_total + 1};
    const CAmount before_overflow{overflowing_total};
    BOOST_CHECK(!AccumulateIndexedBlockSubsidy(overflowing_total, active_indexed_subsidy,
                                               &active_parent_branch.back(), 2129674, historical_block,
                                               branch_consensus, active_cache));
    BOOST_CHECK_EQUAL(overflowing_total, before_overflow);

    // Feed the authentic mainnet deployment-window version/time values through
    // production VersionBits and cumulative subsidy accounting. Only the
    // pre-start prefix is synthetic; this fixture does not represent parent
    // hashes, proof of work, or the complete historical header chain.
    constexpr int first_window_height{2112757};
    constexpr int first_branch_height{2104693};
    constexpr int historical_parent_height{2129673};
    constexpr size_t header_record_size{8};
    const auto& header_window{test::data::maza_first_hive_activation_window};
    const size_t header_count{static_cast<size_t>(historical_parent_height - first_window_height + 1)};
    BOOST_REQUIRE_EQUAL(header_window.size_bytes(), header_count * header_record_size);
    const auto read_u32 = [&](size_t offset) {
        uint32_t value{0};
        for (size_t i = 0; i < sizeof(value); ++i) {
            value |= uint32_t{std::to_integer<uint8_t>(header_window[offset + i])} << (8 * i);
        }
        return value;
    };
    // A synthetic pre-start prefix is contiguous through the first relevant
    // MTP window and remains below nStartTime; the deployment-period headers
    // from the digest-pinned mainnet stream remain verbatim.
    const size_t branch_count{static_cast<size_t>(historical_parent_height - first_branch_height + 1)};
    std::vector<CBlockIndex> historical_parent_branch(branch_count);
    for (size_t i = 0; i < branch_count; ++i) {
        auto& index{historical_parent_branch[i]};
        index.nHeight = first_branch_height + static_cast<int>(i);
        index.pprev = i == 0 ? nullptr : &historical_parent_branch[i - 1];
        if (index.nHeight < first_window_height) {
            index.nVersion = VERSIONBITS_TOP_BITS;
            index.nTime = 0;
        } else {
            const size_t offset{static_cast<size_t>(index.nHeight - first_window_height) * header_record_size};
            index.nVersion = std::bit_cast<int32_t>(read_u32(offset));
            index.nTime = read_u32(offset + sizeof(uint32_t));
        }
    }
    BOOST_CHECK_EQUAL(historical_parent_branch.back().nHeight, historical_parent_height);
    VersionBitsCache historical_parent_cache;
    const auto historical_activation{MazaMinotaurXStateAfter(&historical_parent_branch.back(),
                                                             consensus, historical_parent_cache)};
    BOOST_REQUIRE(historical_activation.active_for_child);
    BOOST_REQUIRE(historical_activation.first_active_parent_height);
    BOOST_CHECK_EQUAL(*historical_activation.first_active_parent_height, 2128895);
    CAmount historical_cumulative_subsidy{100 * COIN};
    CAmount historical_parent_indexed_subsidy{0};
    BOOST_REQUIRE(AccumulateIndexedBlockSubsidy(historical_cumulative_subsidy,
                                                historical_parent_indexed_subsidy,
                                                &historical_parent_branch.back(), 2129674,
                                                historical_block, consensus, historical_parent_cache));
    BOOST_CHECK_EQUAL(historical_parent_indexed_subsidy, historical_coinbase_total);
    BOOST_CHECK_EQUAL(historical_cumulative_subsidy, 100 * COIN + historical_coinbase_total);

    // Replay the first-Hive disconnect and a non-Hive replacement against the
    // same authentic activation parent. Persistence/reorg mechanics are
    // exercised by the wallet integration fixture; this pins the body-specific
    // cumulative delta that those mechanics must preserve.
    historical_cumulative_subsidy -= historical_parent_indexed_subsidy;
    BOOST_CHECK_EQUAL(historical_cumulative_subsidy, 100 * COIN);
    CBlock replacement_block;
    CAmount replacement_indexed_subsidy{0};
    BOOST_REQUIRE(AccumulateIndexedBlockSubsidy(historical_cumulative_subsidy,
                                                replacement_indexed_subsidy,
                                                &historical_parent_branch.back(), 2129674,
                                                replacement_block, consensus, historical_parent_cache));
    BOOST_CHECK_EQUAL(replacement_indexed_subsidy, 250 * COIN);
    BOOST_CHECK_EQUAL(historical_cumulative_subsidy, 350 * COIN);

    // Testnet uses the legacy min-difficulty subsidy schedule anchored at
    // height 10, not the mainnet height-100000 reduction point.
    const auto testnet_params{CChainParams::MazaPublic(ChainType::TESTNET)};
    const auto& testnet_consensus{testnet_params->GetConsensus()};
    const std::array<std::pair<int, CAmount>, 3> testnet_vectors{{
        {10, 1000 * COIN},
        {950010, 500 * COIN},
        {1900010, 250 * COIN},
    }};
    hive_block.nNonce = testnet_consensus.maza.hive_nonce_marker;
    for (const auto& [height, legacy_subsidy] : testnet_vectors) {
        BOOST_CHECK_EQUAL(GetBlockSubsidy(height, testnet_consensus), legacy_subsidy);
        BOOST_CHECK_EQUAL(GetIndexedBlockSubsidy(height, hive_block, testnet_consensus, true),
                          legacy_subsidy + legacy_subsidy / 2);
        BOOST_CHECK_EQUAL(GetIndexedBlockSubsidy(height, hive_block, testnet_consensus, false),
                          legacy_subsidy);
        BOOST_CHECK_EQUAL(GetIndexedBlockSubsidy(height, pow_block, testnet_consensus, true),
                          legacy_subsidy);
    }
}

BOOST_AUTO_TEST_CASE(coinstatsindex_hive_bonus_flow_identity)
{
    const auto params{CChainParams::MazaPublic(ChainType::TESTNET)};
    const auto& consensus{params->GetConsensus()};
    const CAmount subsidy{GetBlockSubsidy(100, consensus)};
    kernel::CCoinsStats stats;
    stats.total_amount = 0;
    stats.total_subsidy = subsidy + subsidy / 2;
    stats.total_coinbase_amount = arith_uint256{static_cast<uint64_t>(stats.total_subsidy)};
    BOOST_CHECK(IsValidCoinStatsIndexState(stats));

    // The Hive bonus is part of lifetime subsidy and coinbase flow together;
    // the identity must reject either side being accounted with base subsidy.
    stats.total_subsidy = subsidy;
    BOOST_CHECK(!IsValidCoinStatsIndexState(stats));

    stats.total_subsidy = subsidy + subsidy / 2;
    stats.total_coinbase_amount = arith_uint256{static_cast<uint64_t>(subsidy)};
    BOOST_CHECK(!IsValidCoinStatsIndexState(stats));
}

BOOST_AUTO_TEST_CASE(coinstatsindex_hive_bonus_adds_to_base_subsidy)
{
    const auto params{CChainParams::MazaPublic(ChainType::TESTNET)};
    const auto& consensus{params->GetConsensus()};
    constexpr int height{100};
    const CAmount subsidy{GetBlockSubsidy(height, consensus)};
    CBlock hive_block;
    hive_block.nNonce = consensus.maza.hive_nonce_marker;
    hive_block.vtx.push_back(MakeTransactionRef(CMutableTransaction{}));
    const CAmount indexed{GetIndexedBlockSubsidy(height, hive_block, consensus, true)};

    kernel::CCoinsStats stats;
    stats.total_amount = 0;
    stats.total_subsidy = indexed;
    stats.total_coinbase_amount = arith_uint256{static_cast<uint64_t>(indexed)};
    BOOST_REQUIRE(IsValidCoinStatsIndexState(stats));
    BOOST_CHECK_EQUAL(indexed, subsidy + subsidy / 2);

    // CoinStatsIndex records consensus subsidy, not the block's fee-inclusive
    // coinbase claim. Adding a non-coinbase transaction must not inflate it.
    CMutableTransaction spend;
    spend.vin.emplace_back();
    spend.vout.emplace_back(1, CScript{} << OP_RETURN);
    hive_block.vtx.push_back(MakeTransactionRef(std::move(spend)));
    BOOST_CHECK_EQUAL(GetIndexedBlockSubsidy(height, hive_block, consensus, true), indexed);

    stats.total_subsidy += indexed;
    stats.total_coinbase_amount += arith_uint256{static_cast<uint64_t>(indexed)};
    BOOST_CHECK(IsValidCoinStatsIndexState(stats));
}

BOOST_FIXTURE_TEST_CASE(coinstatsindex_initial_sync, TestChain100Setup)
{
    CoinStatsIndex coin_stats_index{interfaces::MakeChain(m_node), 1_MiB, true};
    BOOST_REQUIRE(coin_stats_index.Init());

    const CBlockIndex* block_index;
    {
        LOCK(cs_main);
        block_index = m_node.chainman->ActiveChain().Tip();
    }

    // CoinStatsIndex should not be found before it is started.
    BOOST_CHECK(!coin_stats_index.LookUpStats(*block_index));

    // BlockUntilSyncedToCurrentChain should return false before CoinStatsIndex
    // is started.
    BOOST_CHECK(!coin_stats_index.BlockUntilSyncedToCurrentChain());

    coin_stats_index.Sync();

    // Check that CoinStatsIndex works for genesis block.
    const CBlockIndex* genesis_block_index;
    {
        LOCK(cs_main);
        genesis_block_index = m_node.chainman->ActiveChain().Genesis();
    }
    BOOST_CHECK(coin_stats_index.LookUpStats(*genesis_block_index));

    // Check that CoinStatsIndex updates with new blocks.
    BOOST_CHECK(coin_stats_index.LookUpStats(*block_index));

    const auto baseline_stats_lookup{coin_stats_index.LookUpStats(*block_index)};
    BOOST_REQUIRE(baseline_stats_lookup);
    const kernel::CCoinsStats& baseline_stats{*baseline_stats_lookup};
    const CScript script_pub_key{CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG};
    const std::vector<CMutableTransaction> noTxns;
    const CBlock first_new_block{CreateAndProcessBlock(noTxns, script_pub_key)};
    BOOST_REQUIRE(coin_stats_index.BlockUntilSyncedToCurrentChain());
    const CBlock second_new_block{CreateAndProcessBlock(noTxns, script_pub_key)};

    // Let the CoinStatsIndex catch up before invalidating the first new block.
    BOOST_REQUIRE(coin_stats_index.BlockUntilSyncedToCurrentChain());

    const CBlockIndex* new_block_index;
    {
        LOCK(cs_main);
        new_block_index = m_node.chainman->ActiveChain().Tip();
    }
    BOOST_REQUIRE(new_block_index->GetBlockHash() == second_new_block.GetHash());
    BOOST_REQUIRE(coin_stats_index.LookUpStats(*new_block_index));

    const auto before_underclaim_stats{coin_stats_index.LookUpStats(*new_block_index)};
    BOOST_REQUIRE(before_underclaim_stats);
    const CTransactionRef& mature_coinbase{m_coinbase_txns.front()};
    const COutPoint mature_coinbase_outpoint{mature_coinbase->GetHash(), 0};
    const CAmount mature_coinbase_amount{mature_coinbase->vout.front().nValue};
    constexpr CAmount transaction_fee{1'000};
    BOOST_REQUIRE_GT(mature_coinbase_amount, transaction_fee);
    auto [fee_transaction, fee_amount]{CreateValidTransaction(
        {mature_coinbase}, {mature_coinbase_outpoint}, 1, {coinbaseKey},
        {CTxOut{mature_coinbase_amount - transaction_fee, script_pub_key}}, std::nullopt, std::nullopt)};
    BOOST_CHECK_EQUAL(fee_amount, transaction_fee);
    CBlock fee_block{CreateBlock({fee_transaction}, script_pub_key)};
    CMutableTransaction fee_coinbase{*fee_block.vtx.front()};
    fee_coinbase.vout.front().nValue += fee_amount;
    fee_block.vtx.front() = MakeTransactionRef(std::move(fee_coinbase));
    node::RegenerateCommitments(fee_block, *Assert(m_node.chainman));
    while (!CheckProofOfWork(fee_block.GetHash(), fee_block.nBits,
                             m_node.chainman->GetConsensus())) {
        ++fee_block.nNonce;
    }
    BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(
        std::make_shared<const CBlock>(fee_block), true, true, nullptr));
    BOOST_REQUIRE(coin_stats_index.BlockUntilSyncedToCurrentChain());
    const CBlockIndex* fee_tip;
    {
        LOCK(cs_main);
        fee_tip = m_node.chainman->ActiveChain().Tip();
    }
    const auto fee_stats{coin_stats_index.LookUpStats(*fee_tip)};
    BOOST_REQUIRE(fee_stats);
    const CAmount fee_block_subsidy{GetBlockSubsidy(new_block_index->nHeight + 1,
                                                    m_node.chainman->GetConsensus())};
    BOOST_CHECK_EQUAL(fee_stats->total_subsidy - before_underclaim_stats->total_subsidy,
                      fee_block_subsidy);
    BOOST_CHECK(fee_stats->total_prevout_spent_amount - before_underclaim_stats->total_prevout_spent_amount ==
                arith_uint256{static_cast<uint64_t>(mature_coinbase_amount)});
    BOOST_CHECK(fee_stats->total_new_outputs_ex_coinbase_amount -
                    before_underclaim_stats->total_new_outputs_ex_coinbase_amount ==
                arith_uint256{static_cast<uint64_t>(mature_coinbase_amount - fee_amount)});
    BOOST_CHECK(fee_stats->total_coinbase_amount - before_underclaim_stats->total_coinbase_amount ==
                arith_uint256{static_cast<uint64_t>(fee_block_subsidy + fee_amount)});

    CBlock underclaim_block{CreateBlock(noTxns, script_pub_key)};
    CMutableTransaction underclaim_coinbase{*underclaim_block.vtx.front()};
    BOOST_REQUIRE_GT(underclaim_coinbase.vout.front().nValue, 0);
    --underclaim_coinbase.vout.front().nValue;
    underclaim_block.vtx.front() = MakeTransactionRef(std::move(underclaim_coinbase));
    node::RegenerateCommitments(underclaim_block, *Assert(m_node.chainman));
    while (!CheckProofOfWork(underclaim_block.GetHash(), underclaim_block.nBits,
                             m_node.chainman->GetConsensus())) {
        ++underclaim_block.nNonce;
    }
    BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(
        std::make_shared<const CBlock>(underclaim_block), true, true, nullptr));
    BOOST_REQUIRE(coin_stats_index.BlockUntilSyncedToCurrentChain());
    const CBlockIndex* underclaim_tip;
    {
        LOCK(cs_main);
        underclaim_tip = m_node.chainman->ActiveChain().Tip();
    }
    const auto underclaim_stats{coin_stats_index.LookUpStats(*underclaim_tip)};
    BOOST_REQUIRE(underclaim_stats);
    BOOST_CHECK_EQUAL(underclaim_stats->total_unspendables_unclaimed_rewards,
                      before_underclaim_stats->total_unspendables_unclaimed_rewards + 1);

    CBlockIndex* first_new_block_index{WITH_LOCK(cs_main, return m_node.chainman->m_blockman.LookupBlockIndex(first_new_block.GetHash()))};
    BOOST_REQUIRE(first_new_block_index);
    BlockValidationState state;
    BOOST_REQUIRE(m_node.chainman->ActiveChainstate().InvalidateBlock(state, first_new_block_index));
    BOOST_REQUIRE(coin_stats_index.BlockUntilSyncedToCurrentChain());

    const CBlockIndex* restored_tip;
    {
        LOCK(cs_main);
        restored_tip = m_node.chainman->ActiveChain().Tip();
    }
    BOOST_CHECK(restored_tip->GetBlockHash() == block_index->GetBlockHash());
    const auto restored_stats{coin_stats_index.LookUpStats(*restored_tip)};
    BOOST_REQUIRE(restored_stats);
    BOOST_CHECK_EQUAL(restored_stats->nTransactionOutputs, baseline_stats.nTransactionOutputs);
    BOOST_CHECK_EQUAL(restored_stats->nBogoSize, baseline_stats.nBogoSize);
    BOOST_CHECK(restored_stats->total_amount == baseline_stats.total_amount);
    BOOST_CHECK_EQUAL(restored_stats->total_subsidy, baseline_stats.total_subsidy);
    BOOST_CHECK(restored_stats->total_prevout_spent_amount == baseline_stats.total_prevout_spent_amount);
    BOOST_CHECK(restored_stats->total_new_outputs_ex_coinbase_amount == baseline_stats.total_new_outputs_ex_coinbase_amount);
    BOOST_CHECK(restored_stats->total_coinbase_amount == baseline_stats.total_coinbase_amount);
    BOOST_CHECK_EQUAL(restored_stats->total_unspendables_genesis_block, baseline_stats.total_unspendables_genesis_block);
    BOOST_CHECK_EQUAL(restored_stats->total_unspendables_bip30, baseline_stats.total_unspendables_bip30);
    BOOST_CHECK_EQUAL(restored_stats->total_unspendables_scripts, baseline_stats.total_unspendables_scripts);
    BOOST_CHECK_EQUAL(restored_stats->total_unspendables_unclaimed_rewards, baseline_stats.total_unspendables_unclaimed_rewards);

    // Shutdown sequence (c.f. Shutdown() in init.cpp)
    coin_stats_index.Stop();
}

BOOST_FIXTURE_TEST_CASE(coinstatsindex_persisted_amount_state, TestChain100Setup)
{
    const CBlockIndex* tip;
    std::optional<kernel::CCoinsStats> initial_stats;
    {
        CoinStatsIndex coin_stats_index{interfaces::MakeChain(m_node), 1_MiB, false, true};
        BOOST_REQUIRE(coin_stats_index.Init());
        coin_stats_index.Sync();

        {
            LOCK(cs_main);
            tip = m_node.chainman->ActiveChain().Tip();
        }
        initial_stats = coin_stats_index.LookUpStats(*tip);
        BOOST_REQUIRE(initial_stats);
        m_node.chainman->ActiveChainstate().ForceFlushStateToDisk();
        const auto replayed_stats{kernel::ComputeUTXOStats(
            kernel::CoinStatsHashType::MUHASH,
            m_node.chainman->ActiveChainstate().CoinsDB(), m_node.chainman->m_blockman)};
        BOOST_REQUIRE(replayed_stats);
        BOOST_CHECK(initial_stats->hashSerialized == replayed_stats->hashSerialized);
        BOOST_CHECK(initial_stats->total_amount == replayed_stats->total_amount);
        BOOST_CHECK_EQUAL(initial_stats->nTransactionOutputs, replayed_stats->nTransactionOutputs);
        BOOST_CHECK_EQUAL(initial_stats->nBogoSize, replayed_stats->nBogoSize);
        const auto& coins_db{m_node.chainman->ActiveChainstate().CoinsDB()};
        const auto cursor_stats{kernel::ComputeUTXOStatsFromCursor(
            kernel::CoinStatsHashType::MUHASH,
            coins_db.Cursor(), tip->nHeight, tip->GetBlockHash(), coins_db.EstimateSize())};
        BOOST_REQUIRE(cursor_stats);
        BOOST_CHECK(cursor_stats->hashSerialized == replayed_stats->hashSerialized);
        BOOST_CHECK(cursor_stats->total_amount == replayed_stats->total_amount);
        BOOST_CHECK_EQUAL(cursor_stats->nTransactions, replayed_stats->nTransactions);
        BOOST_CHECK_EQUAL(cursor_stats->nTransactionOutputs, replayed_stats->nTransactionOutputs);
        BOOST_CHECK_EQUAL(cursor_stats->nBogoSize, replayed_stats->nBogoSize);
        BOOST_CHECK_EQUAL(cursor_stats->coins_count, replayed_stats->coins_count);
        BOOST_CHECK_EQUAL(cursor_stats->nDiskSize, replayed_stats->nDiskSize);
        coin_stats_index.Stop();
    }

    {
        CoinStatsIndex reloaded_index{interfaces::MakeChain(m_node), 1_MiB, false};
        BOOST_REQUIRE(reloaded_index.Init());
        reloaded_index.Sync();

        const auto reloaded_stats{reloaded_index.LookUpStats(*tip)};
        BOOST_REQUIRE(reloaded_stats);
        BOOST_CHECK_EQUAL(reloaded_stats->nTransactionOutputs, initial_stats->nTransactionOutputs);
        BOOST_CHECK_EQUAL(reloaded_stats->nBogoSize, initial_stats->nBogoSize);
        BOOST_CHECK(reloaded_stats->nTransactionOutputs <= reloaded_stats->nBogoSize / kernel::GetBogoSize(CScript{}));
        BOOST_CHECK(reloaded_stats->total_amount == initial_stats->total_amount);
        BOOST_CHECK_EQUAL(reloaded_stats->total_subsidy, initial_stats->total_subsidy);
        BOOST_CHECK(reloaded_stats->total_prevout_spent_amount == initial_stats->total_prevout_spent_amount);
        BOOST_CHECK(reloaded_stats->total_new_outputs_ex_coinbase_amount == initial_stats->total_new_outputs_ex_coinbase_amount);
        BOOST_CHECK(reloaded_stats->total_coinbase_amount == initial_stats->total_coinbase_amount);
        BOOST_CHECK_EQUAL(reloaded_stats->total_unspendables_genesis_block, initial_stats->total_unspendables_genesis_block);
        BOOST_CHECK_EQUAL(reloaded_stats->total_unspendables_bip30, initial_stats->total_unspendables_bip30);
        BOOST_CHECK_EQUAL(reloaded_stats->total_unspendables_scripts, initial_stats->total_unspendables_scripts);
        BOOST_CHECK_EQUAL(reloaded_stats->total_unspendables_unclaimed_rewards, initial_stats->total_unspendables_unclaimed_rewards);
        reloaded_index.Stop();
    }

    const fs::path db_path{gArgs.GetDataDirNet() / "indexes" / "coinstatsindex" / "db"};
    std::pair<uint256, TestDBVal> valid_entry;
    {
        CDBWrapper db{DBParams{.path = db_path, .cache_bytes = 1_MiB, .memory_only = false, .wipe_data = false, .obfuscate = false}};
        BOOST_REQUIRE(db.Read(index_util::DBHeightKey{tip->nHeight}, valid_entry));
        MuHash3072 empty_muhash;
        empty_muhash.Finalize(valid_entry.second.muhash);
        db.Write(uint8_t{'M'}, empty_muhash);
        db.Write(uint8_t{'B'}, CBlockLocator{std::vector<uint256>{tip->GetBlockHash()}});
        db.Write(index_util::DBHeightKey{tip->nHeight}, valid_entry);
    }

    const auto original_entry{valid_entry};
    std::pair<uint256, TestDBVal> above_cap_entry{tip->GetBlockHash(), TestDBVal{}};
    MuHash3072 empty_muhash;
    const COutPoint exact_cap_outpoint{Txid::FromUint256(tip->GetBlockHash()), 0};
    const Coin exact_cap_coin{CTxOut{maza::MAX_OUTPUT_TOTAL, CScript{}}, tip->nHeight, /*coinbase=*/true};
    MuHash3072 exact_cap_muhash;
    kernel::ApplyCoinHash(exact_cap_muhash, exact_cap_outpoint, exact_cap_coin);
    exact_cap_muhash.Finalize(above_cap_entry.second.muhash);
    above_cap_entry.second.total_subsidy = maza::MAX_OUTPUT_TOTAL + 1;
    above_cap_entry.second.total_coinbase_amount = ArithToUint256(
        arith_uint256{static_cast<uint64_t>(above_cap_entry.second.total_subsidy)});
    std::pair<uint256, TestDBVal> persisted_above_cap;
    {
        CDBWrapper db{DBParams{.path = db_path, .cache_bytes = 1_MiB, .memory_only = false, .wipe_data = false, .obfuscate = false}};
        const index_util::DBHeightKey key{tip->nHeight};
        db.Write(uint8_t{'M'}, exact_cap_muhash);
        db.Write(key, above_cap_entry);
        BOOST_REQUIRE(db.Read(key, persisted_above_cap));
    }
    kernel::CCoinsStats persisted_stats;
    persisted_stats.nTransactionOutputs = persisted_above_cap.second.transaction_output_count;
    persisted_stats.nBogoSize = persisted_above_cap.second.bogo_size;
    persisted_stats.total_amount = persisted_above_cap.second.total_amount;
    persisted_stats.total_subsidy = persisted_above_cap.second.total_subsidy;
    persisted_stats.total_prevout_spent_amount = UintToArith256(persisted_above_cap.second.total_prevout_spent_amount);
    persisted_stats.total_new_outputs_ex_coinbase_amount = UintToArith256(persisted_above_cap.second.total_new_outputs_ex_coinbase_amount);
    persisted_stats.total_coinbase_amount = UintToArith256(persisted_above_cap.second.total_coinbase_amount);
    persisted_stats.total_unspendables_genesis_block = persisted_above_cap.second.total_unspendables_genesis_block;
    persisted_stats.total_unspendables_bip30 = persisted_above_cap.second.total_unspendables_bip30;
    persisted_stats.total_unspendables_scripts = persisted_above_cap.second.total_unspendables_scripts;
    persisted_stats.total_unspendables_unclaimed_rewards = persisted_above_cap.second.total_unspendables_unclaimed_rewards;
    BOOST_CHECK(IsValidCoinStatsIndexState(persisted_stats));
    {
        CoinStatsIndex above_cap_index{interfaces::MakeChain(m_node), 1_MiB, false};
        const bool initialized{above_cap_index.Init()};
        BOOST_CHECK(initialized);
        if (initialized) {
            above_cap_index.Sync();
            const auto stats{above_cap_index.LookUpStats(*tip)};
            BOOST_REQUIRE(stats);
            BOOST_CHECK_EQUAL(stats->total_subsidy, maza::MAX_OUTPUT_TOTAL + 1);
            above_cap_index.Stop();
        }
    }
    // Lifetime flow, subsidy, and coinbase totals can all exceed max_money.
    // The 10-unit difference between spent prevouts and non-coinbase outputs
    // is retained in the cumulative coinbase total as fees.
    const CAmount cumulative_subsidy{maza::MAX_OUTPUT_TOTAL + 1};
    const CAmount cumulative_prevouts{maza::MAX_OUTPUT_TOTAL + 10};
    const CAmount cumulative_coinbase{maza::MAX_OUTPUT_TOTAL + 11};
    above_cap_entry.second.total_subsidy = cumulative_subsidy;
    above_cap_entry.second.total_prevout_spent_amount = ArithToUint256(
        arith_uint256{static_cast<uint64_t>(cumulative_prevouts)});
    above_cap_entry.second.total_new_outputs_ex_coinbase_amount = ArithToUint256(
        arith_uint256{static_cast<uint64_t>(maza::MAX_OUTPUT_TOTAL)});
    above_cap_entry.second.total_coinbase_amount = ArithToUint256(
        arith_uint256{static_cast<uint64_t>(cumulative_coinbase)});
    {
        CDBWrapper db{DBParams{.path = db_path, .cache_bytes = 1_MiB, .memory_only = false, .wipe_data = false, .obfuscate = false}};
        db.Write(index_util::DBHeightKey{tip->nHeight}, above_cap_entry);
    }
    {
        CoinStatsIndex wide_totals_index{interfaces::MakeChain(m_node), 1_MiB, false};
        const bool initialized{wide_totals_index.Init()};
        BOOST_CHECK(initialized);
        if (initialized) {
            wide_totals_index.Sync();
            const auto stats{wide_totals_index.LookUpStats(*tip)};
            BOOST_REQUIRE(stats);
            BOOST_CHECK_EQUAL(stats->total_subsidy, cumulative_subsidy);
            BOOST_CHECK(stats->total_prevout_spent_amount == arith_uint256{static_cast<uint64_t>(cumulative_prevouts)});
            BOOST_CHECK(stats->total_new_outputs_ex_coinbase_amount ==
                        arith_uint256{static_cast<uint64_t>(maza::MAX_OUTPUT_TOTAL)});
            BOOST_CHECK(stats->total_coinbase_amount == arith_uint256{static_cast<uint64_t>(cumulative_coinbase)});
            wide_totals_index.Stop();
        }
    }
    {
        CoinStatsIndex reloaded_wide_totals_index{interfaces::MakeChain(m_node), 1_MiB, false};
        const bool initialized{reloaded_wide_totals_index.Init()};
        BOOST_CHECK(initialized);
        if (initialized) {
            reloaded_wide_totals_index.Sync();
            const auto stats{reloaded_wide_totals_index.LookUpStats(*tip)};
            BOOST_REQUIRE(stats);
            BOOST_CHECK_EQUAL(stats->total_subsidy, cumulative_subsidy);
            BOOST_CHECK(stats->total_prevout_spent_amount ==
                        arith_uint256{static_cast<uint64_t>(cumulative_prevouts)});
            BOOST_CHECK(stats->total_new_outputs_ex_coinbase_amount ==
                        arith_uint256{static_cast<uint64_t>(maza::MAX_OUTPUT_TOTAL)});
            BOOST_CHECK(stats->total_coinbase_amount ==
                        arith_uint256{static_cast<uint64_t>(cumulative_coinbase)});
            reloaded_wide_totals_index.Stop();
        }
    }
    // Current UTXO value is capped at max_money, unlike lifetime flow totals.
    above_cap_entry.second.total_amount = maza::MAX_OUTPUT_TOTAL;
    above_cap_entry.second.transaction_output_count = 1;
    above_cap_entry.second.bogo_size = kernel::GetBogoSize(CScript{});
    above_cap_entry.second.total_subsidy = 0;
    above_cap_entry.second.total_prevout_spent_amount = ArithToUint256(arith_uint256{0});
    above_cap_entry.second.total_new_outputs_ex_coinbase_amount = ArithToUint256(arith_uint256{0});
    above_cap_entry.second.total_coinbase_amount = ArithToUint256(arith_uint256{0});
    {
        CDBWrapper db{DBParams{.path = db_path, .cache_bytes = 1_MiB, .memory_only = false, .wipe_data = false, .obfuscate = false}};
        db.Write(index_util::DBHeightKey{tip->nHeight}, above_cap_entry);
    }
    {
        CoinStatsIndex exact_cap_utxo_index{interfaces::MakeChain(m_node), 1_MiB, false};
        const bool initialized{exact_cap_utxo_index.Init()};
        BOOST_CHECK(initialized);
        if (initialized) {
            exact_cap_utxo_index.Sync();
            const auto stats{exact_cap_utxo_index.LookUpStats(*tip)};
            BOOST_REQUIRE(stats);
            BOOST_CHECK(stats->total_amount == maza::MAX_OUTPUT_TOTAL);
            BOOST_CHECK(IsValidCoinStatsIndexState(*stats));
            exact_cap_utxo_index.Stop();
        }
    }
    std::vector<unsigned char> muhash_bytes{0x01};
    MuHash3072 mismatched_muhash;
    mismatched_muhash.Insert(std::span<const unsigned char>{muhash_bytes});
    {
        CDBWrapper db{DBParams{.path = db_path, .cache_bytes = 1_MiB, .memory_only = false, .wipe_data = false, .obfuscate = false}};
        db.Write(uint8_t{'M'}, mismatched_muhash);
        db.Write(index_util::DBHeightKey{tip->nHeight}, above_cap_entry);
    }
    {
        CoinStatsIndex mismatched_muhash_index{interfaces::MakeChain(m_node), 1_MiB, false};
        BOOST_CHECK(!mismatched_muhash_index.Init());
    }
    {
        CDBWrapper db{DBParams{.path = db_path, .cache_bytes = 1_MiB, .memory_only = false, .wipe_data = false, .obfuscate = false}};
        db.Write(uint8_t{'M'}, exact_cap_muhash);
    }
    {
        CoinStatsIndex restored_muhash_index{interfaces::MakeChain(m_node), 1_MiB, false};
        const bool initialized{restored_muhash_index.Init()};
        BOOST_CHECK(initialized);
        if (initialized) {
            restored_muhash_index.Sync();
            const auto stats{restored_muhash_index.LookUpStats(*tip)};
            BOOST_REQUIRE(stats);
            BOOST_CHECK(stats->total_amount == maza::MAX_OUTPUT_TOTAL);
            restored_muhash_index.Stop();
        }
    }
    const auto expect_invalid_utxo_stats_rejected = [&](const TestDBVal& invalid_value) {
        {
            CDBWrapper db{DBParams{.path = db_path, .cache_bytes = 1_MiB, .memory_only = false, .wipe_data = false, .obfuscate = false}};
            db.Write(index_util::DBHeightKey{tip->nHeight}, std::make_pair(tip->GetBlockHash(), invalid_value));
        }
        CoinStatsIndex invalid_utxo_index{interfaces::MakeChain(m_node), 1_MiB, false};
        BOOST_CHECK(!invalid_utxo_index.Init());
    };
    TestDBVal over_cap_utxo{above_cap_entry.second};
    over_cap_utxo.total_amount = maza::MAX_OUTPUT_TOTAL + 1;
    expect_invalid_utxo_stats_rejected(over_cap_utxo);
    TestDBVal negative_utxo_total{above_cap_entry.second};
    negative_utxo_total.total_amount = -1;
    expect_invalid_utxo_stats_rejected(negative_utxo_total);
    TestDBVal over_cap_unspendables{above_cap_entry.second};
    over_cap_unspendables.total_unspendables_genesis_block = maza::MAX_OUTPUT_TOTAL;
    over_cap_unspendables.total_unspendables_bip30 = 1;
    expect_invalid_utxo_stats_rejected(over_cap_unspendables);
    TestDBVal negative_unspendable{above_cap_entry.second};
    negative_unspendable.total_unspendables_scripts = -1;
    expect_invalid_utxo_stats_rejected(negative_unspendable);
    TestDBVal inconsistent_utxo_size{above_cap_entry.second};
    inconsistent_utxo_size.bogo_size = 0;
    expect_invalid_utxo_stats_rejected(inconsistent_utxo_size);
    {
        CDBWrapper db{DBParams{.path = db_path, .cache_bytes = 1_MiB, .memory_only = false, .wipe_data = false, .obfuscate = false}};
        db.Write(uint8_t{'M'}, empty_muhash);
        db.Write(index_util::DBHeightKey{tip->nHeight}, original_entry);
    }

    const auto expect_corrupt_flows_rejected = [&](const TestDBVal& corrupted_value) {
        {
            CDBWrapper db{DBParams{.path = db_path, .cache_bytes = 1_MiB, .memory_only = false, .wipe_data = false, .obfuscate = false}};
            const index_util::DBHeightKey key{tip->nHeight};
            db.Write(key, std::make_pair(tip->GetBlockHash(), corrupted_value));
            std::pair<uint256, TestDBVal> readback;
            BOOST_REQUIRE(db.Read(key, readback));
            BOOST_CHECK(readback.second.total_prevout_spent_amount == corrupted_value.total_prevout_spent_amount);
            BOOST_CHECK(readback.second.total_new_outputs_ex_coinbase_amount == corrupted_value.total_new_outputs_ex_coinbase_amount);
            BOOST_CHECK(readback.second.total_coinbase_amount == corrupted_value.total_coinbase_amount);
        }
        CoinStatsIndex corrupted_index{interfaces::MakeChain(m_node), 1_MiB, false};
        BOOST_CHECK(!corrupted_index.Init());
    };

    TestDBVal negative_lifetime_subsidy{valid_entry.second};
    negative_lifetime_subsidy.total_subsidy = -1;
    expect_corrupt_flows_rejected(negative_lifetime_subsidy);

    TestDBVal unbacked_output_flow{valid_entry.second};
    unbacked_output_flow.total_subsidy = 0;
    unbacked_output_flow.total_prevout_spent_amount = ArithToUint256(arith_uint256{0});
    unbacked_output_flow.total_new_outputs_ex_coinbase_amount = ArithToUint256(arith_uint256{1});
    unbacked_output_flow.total_coinbase_amount = ArithToUint256(arith_uint256{0});
    unbacked_output_flow.total_unspendables_genesis_block = 0;
    unbacked_output_flow.total_unspendables_bip30 = 0;
    unbacked_output_flow.total_unspendables_scripts = 0;
    unbacked_output_flow.total_unspendables_unclaimed_rewards = 0;
    expect_corrupt_flows_rejected(unbacked_output_flow);

    const uint256 max_wide_value{ArithToUint256(~arith_uint256{0})};
    TestDBVal available_overflow{valid_entry.second};
    available_overflow.total_prevout_spent_amount = max_wide_value;
    available_overflow.total_subsidy = 1;
    expect_corrupt_flows_rejected(available_overflow);

    TestDBVal accounted_overflow{valid_entry.second};
    accounted_overflow.total_new_outputs_ex_coinbase_amount = max_wide_value;
    accounted_overflow.total_coinbase_amount = ArithToUint256(arith_uint256{1});
    expect_corrupt_flows_rejected(accounted_overflow);

    TestDBVal output_overflow{valid_entry.second};
    output_overflow.total_new_outputs_ex_coinbase_amount = max_wide_value;
    output_overflow.total_coinbase_amount = ArithToUint256(arith_uint256{0});
    output_overflow.total_prevout_spent_amount = max_wide_value;
    output_overflow.total_subsidy = 0;
    expect_corrupt_flows_rejected(output_overflow);
}

BOOST_FIXTURE_TEST_CASE(coinstatsindex_historical_hive_custom_append_reorg_replacement, TestChain100Setup)
{
    // These embedded raw fixtures contain ASCII hex so their archived bytes
    // remain reviewable while still exercising exact production block bytes.
    const auto parse_hex_fixture = [](const auto& fixture) {
        return ParseHex(std::string_view{reinterpret_cast<const char*>(fixture.data()), fixture.size_bytes()});
    };
    const auto parent_header_bytes{parse_hex_fixture(test::data::maza_first_hive_parent_header)};
    DataStream parent_stream{std::span<const uint8_t>{parent_header_bytes}};
    CBlockHeader parent_header;
    parent_stream >> parent_header;
    BOOST_REQUIRE(parent_stream.empty());
    BOOST_REQUIRE_EQUAL(parent_header.GetHash().GetHex(),
                        "0846a20287ee64c7f4f4966257239831b2d6f9ac419257a06bb46216ee58d633");

    const auto block_bytes{parse_hex_fixture(test::data::maza_first_hive_block)};
    auto block_stream{ParamsStream{DataStream{std::span<const uint8_t>{block_bytes}}, TX_WITH_WITNESS}};
    CBlock historical_block;
    block_stream >> historical_block;
    BOOST_REQUIRE(block_stream.empty());
    BOOST_REQUIRE_EQUAL(historical_block.GetHash().GetHex(),
                        "51e255935922781e0b98c40ac831421f40a54fa8c27257a5ac0a85cb42800ebb");
    BOOST_REQUIRE(historical_block.hashPrevBlock == parent_header.GetHash());
    for (const auto& tx : historical_block.vtx) {
        TxValidationState tx_state;
        BOOST_REQUIRE_MESSAGE(CheckTransaction(*tx, tx_state, maza::MAX_OUTPUT_TOTAL),
                              "historical first-Hive transaction exceeds Maza output limits: " << tx_state.ToString());
    }

    constexpr int first_window_height{2112757};
    constexpr int first_branch_height{2104693};
    constexpr int parent_height{2129673};
    constexpr int branch_tip_height{parent_height - 1};
    constexpr size_t header_record_size{8};
    const auto& header_window{test::data::maza_first_hive_activation_window};
    const size_t header_count{static_cast<size_t>(parent_height - first_window_height + 1)};
    BOOST_REQUIRE_EQUAL(header_window.size_bytes(), header_count * header_record_size);
    const auto read_u32 = [&](size_t offset) {
        uint32_t value{0};
        for (size_t i = 0; i < sizeof(value); ++i) {
            value |= uint32_t{std::to_integer<uint8_t>(header_window[offset + i])} << (8 * i);
        }
        return value;
    };
    const size_t branch_count{static_cast<size_t>(branch_tip_height - first_branch_height + 1)};
    std::vector<CBlockIndex> parent_branch(branch_count);
    for (size_t i = 0; i < parent_branch.size(); ++i) {
        auto& index{parent_branch[i]};
        index.nHeight = first_branch_height + static_cast<int>(i);
        index.pprev = i == 0 ? nullptr : &parent_branch[i - 1];
        if (index.nHeight < first_window_height) {
            index.nVersion = VERSIONBITS_TOP_BITS;
            index.nTime = 0;
        } else {
            const size_t offset{static_cast<size_t>(index.nHeight - first_window_height) * header_record_size};
            index.nVersion = std::bit_cast<int32_t>(read_u32(offset));
            index.nTime = read_u32(offset + sizeof(uint32_t));
        }
    }

    CBlockIndex* parent_index{nullptr};
    CBlockIndex* hive_index{nullptr};
    {
        LOCK(cs_main);
        CBlockIndex* local_best_header{nullptr};
        parent_index = m_node.chainman->m_blockman.AddToBlockIndex(parent_header, local_best_header);
        parent_index->nHeight = parent_height;
        parent_index->pprev = &parent_branch.back();
        parent_index->nTimeMax = std::max(parent_index->nTime, parent_index->pprev->nTimeMax);
        parent_index->BuildSkip();
        hive_index = m_node.chainman->m_blockman.AddToBlockIndex(historical_block, local_best_header);
    }
    BOOST_REQUIRE(parent_index);
    BOOST_REQUIRE(hive_index);
    BOOST_CHECK_EQUAL(hive_index->nHeight, 2129674);

    SelectParams(ChainType::MAIN);
    struct RestoreRegtestParams {
        ~RestoreRegtestParams() { SelectParams(ChainType::REGTEST); }
    } restore_params;

    // Archive-replayed mainnet state through the parent of the first Hive block.
    // The full MuHash state is stored in maza_first_hive_parent_muhash.raw.
    const CAmount parent_subsidy{1'957'418'500 * COIN};
    // Archive header prefix SHA256 a3e0743bb229fae3c5a5cb4996d28915375857550df362da52cbc5f335c056f7,
    // ancestry-linked from genesis through the parent at height 2,129,673.
    constexpr CAmount parent_utxo_amount{195'739'959'999'998'778};
    const auto activation{MazaMinotaurXStateAfter(parent_index, Params().GetConsensus(),
                                                  m_node.chainman->m_versionbitscache)};
    BOOST_REQUIRE(activation.active_for_child);
    BOOST_REQUIRE(activation.first_active_parent_height);
    BOOST_CHECK_EQUAL(*activation.first_active_parent_height, 2128895);
    CAmount calculated_parent_subsidy{0};
    for (int height{0}; height <= parent_height; ++height) {
        calculated_parent_subsidy += GetBlockSubsidy(height, Params().GetConsensus());
    }
    BOOST_CHECK_EQUAL(calculated_parent_subsidy, parent_subsidy);

    CBlockIndex* replacement_index{nullptr};
    uint256 replacement_muhash;
    kernel::CCoinsStats replay_parent_stats;
    MuHash3072 replay_parent_muhash;
    const arith_uint256 parent_coinbase_flow{195'742'783'471'115'355ULL};
    constexpr CAmount parent_unclaimed_rewards{1'390'000'001'222};
    {
    CoinStatsIndex coin_stats_index{interfaces::MakeChain(m_node), 1_MiB, false, true};
    BOOST_REQUIRE(coin_stats_index.Init());
    const uint256 parent_hash{parent_index->GetBlockHash()};
    interfaces::BlockInfo hive_info{hive_index->GetBlockHash()};
    hive_info.prev_hash = &parent_hash;
    hive_info.height = hive_index->nHeight;
    hive_info.data = &historical_block;
    CBlockUndo undo;

    const CAmount near_camount_limit{std::numeric_limits<CAmount>::max() - 100 * COIN};
    CoinStatsIndexTestAccess::SeedParentWithCumulativeFlows(
        coin_stats_index, parent_height, parent_hash, 100 * COIN, near_camount_limit,
        arith_uint256{static_cast<uint64_t>(near_camount_limit - 100 * COIN)},
        arith_uint256{static_cast<uint64_t>(near_camount_limit - 100 * COIN)},
        arith_uint256{static_cast<uint64_t>(near_camount_limit)});
    BOOST_CHECK(!CoinStatsIndexTestAccess::Append(coin_stats_index, hive_info));
    BOOST_CHECK_EQUAL(CoinStatsIndexTestAccess::TotalSubsidy(coin_stats_index), near_camount_limit);
    BOOST_CHECK(CoinStatsIndexTestAccess::CurrentBlockHash(coin_stats_index) == parent_hash);

    const CAmount exact_camount_limit{std::numeric_limits<CAmount>::max() - 375 * COIN};
    CoinStatsIndexTestAccess::SeedParentWithCumulativeFlows(
        coin_stats_index, parent_height, parent_hash, 100 * COIN, exact_camount_limit,
        arith_uint256{static_cast<uint64_t>(exact_camount_limit - 100 * COIN)},
        arith_uint256{static_cast<uint64_t>(exact_camount_limit - 100 * COIN)},
        arith_uint256{static_cast<uint64_t>(exact_camount_limit)});
    hive_info.undo_data = &undo;
    BOOST_REQUIRE(CoinStatsIndexTestAccess::Append(coin_stats_index, hive_info));
    BOOST_CHECK_EQUAL(CoinStatsIndexTestAccess::TotalSubsidy(coin_stats_index), std::numeric_limits<CAmount>::max());
    BOOST_REQUIRE(CoinStatsIndexTestAccess::Remove(coin_stats_index, hive_info));
    BOOST_CHECK_EQUAL(CoinStatsIndexTestAccess::TotalSubsidy(coin_stats_index), exact_camount_limit);
    BOOST_CHECK(CoinStatsIndexTestAccess::CurrentBlockHash(coin_stats_index) == parent_hash);

    const CAmount subsidy_at_maza_boundary{maza::MAX_OUTPUT_TOTAL - 375 * COIN + 1};
    CoinStatsIndexTestAccess::SeedParentWithCumulativeFlows(
        coin_stats_index, parent_height, parent_hash, 100 * COIN, subsidy_at_maza_boundary,
        arith_uint256{static_cast<uint64_t>(subsidy_at_maza_boundary - 100 * COIN)},
        arith_uint256{static_cast<uint64_t>(subsidy_at_maza_boundary - 100 * COIN)},
        arith_uint256{static_cast<uint64_t>(subsidy_at_maza_boundary)});
    BOOST_REQUIRE(CoinStatsIndexTestAccess::Append(coin_stats_index, hive_info));
    BOOST_CHECK_EQUAL(CoinStatsIndexTestAccess::TotalSubsidy(coin_stats_index), maza::MAX_OUTPUT_TOTAL + 1);
    BOOST_REQUIRE(CoinStatsIndexTestAccess::Remove(coin_stats_index, hive_info));
    BOOST_CHECK_EQUAL(CoinStatsIndexTestAccess::TotalSubsidy(coin_stats_index), subsidy_at_maza_boundary);
    BOOST_CHECK(CoinStatsIndexTestAccess::CurrentBlockHash(coin_stats_index) == parent_hash);

    // A pruned/unavailable Hive body cannot be used to infer whether the
    // historical subsidy included the Hive bonus. Fail closed and preserve
    // the complete parent state so a later retry with the body is safe.
    interfaces::BlockInfo unavailable_hive_info{hive_index->GetBlockHash()};
    unavailable_hive_info.prev_hash = &parent_hash;
    unavailable_hive_info.height = hive_index->nHeight;
    const auto unavailable_parent_muhash{CoinStatsIndexTestAccess::MuHash(coin_stats_index)};
    const auto unavailable_parent_amount{CoinStatsIndexTestAccess::TotalAmount(coin_stats_index)};
    const auto unavailable_parent_subsidy{CoinStatsIndexTestAccess::TotalSubsidy(coin_stats_index)};
    const auto unavailable_parent_coinbase{CoinStatsIndexTestAccess::TotalCoinbase(coin_stats_index)};
    const auto unavailable_parent_prevouts{CoinStatsIndexTestAccess::TotalPrevoutSpent(coin_stats_index)};
    const auto unavailable_parent_outputs{CoinStatsIndexTestAccess::OutputCount(coin_stats_index)};
    const auto unavailable_parent_bogo{CoinStatsIndexTestAccess::BogoSize(coin_stats_index)};
    BOOST_CHECK(!CoinStatsIndexTestAccess::Append(coin_stats_index, unavailable_hive_info));
    BOOST_CHECK(CoinStatsIndexTestAccess::MuHash(coin_stats_index) == unavailable_parent_muhash);
    BOOST_CHECK_EQUAL(CoinStatsIndexTestAccess::TotalAmount(coin_stats_index), unavailable_parent_amount);
    BOOST_CHECK_EQUAL(CoinStatsIndexTestAccess::TotalSubsidy(coin_stats_index), unavailable_parent_subsidy);
    BOOST_CHECK(CoinStatsIndexTestAccess::TotalCoinbase(coin_stats_index) == unavailable_parent_coinbase);
    BOOST_CHECK(CoinStatsIndexTestAccess::TotalPrevoutSpent(coin_stats_index) == unavailable_parent_prevouts);
    BOOST_CHECK_EQUAL(CoinStatsIndexTestAccess::OutputCount(coin_stats_index), unavailable_parent_outputs);
    BOOST_CHECK_EQUAL(CoinStatsIndexTestAccess::BogoSize(coin_stats_index), unavailable_parent_bogo);
    BOOST_CHECK(CoinStatsIndexTestAccess::CurrentBlockHash(coin_stats_index) == parent_hash);
    BOOST_CHECK(CoinStatsIndexTestAccess::HasValidState(coin_stats_index));
    unavailable_hive_info.data = &historical_block;
    unavailable_hive_info.undo_data = &undo;
    BOOST_REQUIRE_MESSAGE(CoinStatsIndexTestAccess::Append(coin_stats_index, unavailable_hive_info),
                          "retry with the recovered historical body must append after the failed unavailable-body attempt");
    BOOST_CHECK_EQUAL(CoinStatsIndexTestAccess::TotalSubsidy(coin_stats_index), unavailable_parent_subsidy +
                      GetIndexedBlockSubsidy(parent_index, hive_index->nHeight, historical_block,
                                             Params().GetConsensus(), m_node.chainman->m_versionbitscache));
    BOOST_REQUIRE(CoinStatsIndexTestAccess::Remove(coin_stats_index, unavailable_hive_info));
    BOOST_CHECK(CoinStatsIndexTestAccess::CurrentBlockHash(coin_stats_index) == parent_hash);

    const CAmount exact_utxo_limit{maza::MAX_OUTPUT_TOTAL - 375 * COIN};
    CoinStatsIndexTestAccess::SeedParentWithCumulativeFlows(
        coin_stats_index, parent_height, parent_hash, exact_utxo_limit + 1, parent_subsidy,
        arith_uint256{static_cast<uint64_t>(parent_subsidy - 100 * COIN)},
        arith_uint256{static_cast<uint64_t>(parent_subsidy - 100 * COIN)},
        arith_uint256{static_cast<uint64_t>(parent_subsidy)});
    const auto rejected_parent_coinbase{CoinStatsIndexTestAccess::TotalCoinbase(coin_stats_index)};
    const auto rejected_parent_prevouts{CoinStatsIndexTestAccess::TotalPrevoutSpent(coin_stats_index)};
    const auto rejected_parent_new_outputs{CoinStatsIndexTestAccess::TotalNewOutputs(coin_stats_index)};
    const auto rejected_parent_amount{CoinStatsIndexTestAccess::TotalAmount(coin_stats_index)};
    const auto rejected_parent_outputs{CoinStatsIndexTestAccess::OutputCount(coin_stats_index)};
    const auto rejected_parent_bogo_size{CoinStatsIndexTestAccess::BogoSize(coin_stats_index)};
    const auto rejected_parent_muhash{CoinStatsIndexTestAccess::MuHash(coin_stats_index)};
    BOOST_CHECK(!CoinStatsIndexTestAccess::Append(coin_stats_index, hive_info));
    BOOST_CHECK_EQUAL(CoinStatsIndexTestAccess::TotalAmount(coin_stats_index), rejected_parent_amount);
    BOOST_CHECK(CoinStatsIndexTestAccess::TotalCoinbase(coin_stats_index) == rejected_parent_coinbase);
    BOOST_CHECK(CoinStatsIndexTestAccess::TotalPrevoutSpent(coin_stats_index) == rejected_parent_prevouts);
    BOOST_CHECK(CoinStatsIndexTestAccess::TotalNewOutputs(coin_stats_index) == rejected_parent_new_outputs);
    BOOST_CHECK_EQUAL(CoinStatsIndexTestAccess::OutputCount(coin_stats_index), rejected_parent_outputs);
    BOOST_CHECK_EQUAL(CoinStatsIndexTestAccess::BogoSize(coin_stats_index), rejected_parent_bogo_size);
    BOOST_CHECK(CoinStatsIndexTestAccess::MuHash(coin_stats_index) == rejected_parent_muhash);
    BOOST_CHECK(CoinStatsIndexTestAccess::HasValidState(coin_stats_index));
    BOOST_CHECK(CoinStatsIndexTestAccess::CurrentBlockHash(coin_stats_index) == parent_hash);

    CoinStatsIndexTestAccess::SeedParentWithCumulativeFlows(
        coin_stats_index, parent_height, parent_hash, exact_utxo_limit, parent_subsidy,
        arith_uint256{static_cast<uint64_t>(parent_subsidy - 100 * COIN)},
        arith_uint256{static_cast<uint64_t>(parent_subsidy - 100 * COIN)},
        arith_uint256{static_cast<uint64_t>(parent_subsidy)});
    BOOST_REQUIRE(CoinStatsIndexTestAccess::Append(coin_stats_index, hive_info));
    BOOST_CHECK_EQUAL(CoinStatsIndexTestAccess::TotalAmount(coin_stats_index), maza::MAX_OUTPUT_TOTAL);
    BOOST_REQUIRE(CoinStatsIndexTestAccess::Remove(coin_stats_index, hive_info));
    BOOST_CHECK_EQUAL(CoinStatsIndexTestAccess::TotalAmount(coin_stats_index), exact_utxo_limit);
    BOOST_CHECK(CoinStatsIndexTestAccess::CurrentBlockHash(coin_stats_index) == parent_hash);

    const CAmount transient_parent_amount{maza::MAX_OUTPUT_TOTAL - 100 * COIN};
    CoinStatsIndexTestAccess::SeedParentWithCumulativeFlows(
        coin_stats_index, parent_height, parent_hash, transient_parent_amount, parent_subsidy,
        arith_uint256{static_cast<uint64_t>(parent_subsidy - 100 * COIN)},
        arith_uint256{static_cast<uint64_t>(parent_subsidy - 100 * COIN)},
        arith_uint256{static_cast<uint64_t>(parent_subsidy)});
    CBlock transient_block{historical_block};
    CMutableTransaction transient_spend;
    transient_spend.vin.emplace_back();
    transient_spend.vin.back().prevout = COutPoint{Txid::FromUint256(uint256::ZERO), 0};
    transient_spend.vout.emplace_back(0, CScript{} << OP_RETURN);
    transient_block.vtx.push_back(MakeTransactionRef(std::move(transient_spend)));
    CBlockUndo transient_undo;
    CTxUndo transient_tx_undo;
    transient_tx_undo.vprevout.emplace_back(
        CTxOut{transient_parent_amount, CScript{} << OP_TRUE}, parent_height, /*coinbase=*/true);
    transient_undo.vtxundo.push_back(std::move(transient_tx_undo));
    interfaces::BlockInfo transient_info{hive_index->GetBlockHash()};
    transient_info.prev_hash = &parent_hash;
    transient_info.height = hive_index->nHeight;
    transient_info.data = &transient_block;
    transient_info.undo_data = &transient_undo;
    BOOST_REQUIRE(CoinStatsIndexTestAccess::Append(coin_stats_index, transient_info));
    BOOST_CHECK_EQUAL(CoinStatsIndexTestAccess::TotalAmount(coin_stats_index), 375 * COIN);
    BOOST_REQUIRE(CoinStatsIndexTestAccess::Remove(coin_stats_index, transient_info));
    BOOST_CHECK_EQUAL(CoinStatsIndexTestAccess::TotalAmount(coin_stats_index), transient_parent_amount);
    BOOST_CHECK(CoinStatsIndexTestAccess::CurrentBlockHash(coin_stats_index) == parent_hash);

    const CAmount cumulative_scripts_over_cap{maza::MAX_OUTPUT_TOTAL + 1};
    CoinStatsIndexTestAccess::SeedParentWithCumulativeFlows(
        coin_stats_index, parent_height, parent_hash, parent_utxo_amount, parent_subsidy,
        arith_uint256{static_cast<uint64_t>(cumulative_scripts_over_cap)}, arith_uint256{0},
        arith_uint256{static_cast<uint64_t>(parent_subsidy)}, 0, cumulative_scripts_over_cap);
    BOOST_CHECK(CoinStatsIndexTestAccess::HasValidState(coin_stats_index));
    BOOST_REQUIRE(CoinStatsIndexTestAccess::Append(coin_stats_index, hive_info));
    BOOST_CHECK_GE(CoinStatsIndexTestAccess::TotalScriptUnspendables(coin_stats_index), cumulative_scripts_over_cap);
    BOOST_CHECK(CoinStatsIndexTestAccess::HasValidState(coin_stats_index));
    BOOST_REQUIRE(CoinStatsIndexTestAccess::Remove(coin_stats_index, hive_info));
    BOOST_CHECK_EQUAL(CoinStatsIndexTestAccess::TotalScriptUnspendables(coin_stats_index), cumulative_scripts_over_cap);
    BOOST_CHECK(CoinStatsIndexTestAccess::HasValidState(coin_stats_index));

    const auto parent_muhash_bytes{test::data::maza_first_hive_parent_muhash};
    DataStream parent_muhash_stream{std::span<const uint8_t>{
        reinterpret_cast<const uint8_t*>(parent_muhash_bytes.data()), parent_muhash_bytes.size()}};
    MuHash3072 parent_muhash;
    parent_muhash_stream >> parent_muhash;
    BOOST_REQUIRE(parent_muhash_stream.empty());
    MuHash3072 checked_parent_muhash{parent_muhash};
    uint256 parent_muhash_hash;
    checked_parent_muhash.Finalize(parent_muhash_hash);
    BOOST_CHECK_EQUAL(parent_muhash_hash.GetHex(),
                      "1ca2972f0ec7ad5a6c9bc7c152541c1b14322d519a6a86efcc06ec155a835f82");

    kernel::CCoinsStats historical_parent_stats;
    historical_parent_stats.nTransactionOutputs = 4'445'929;
    historical_parent_stats.nBogoSize = 333'936'007;
    historical_parent_stats.total_amount = parent_utxo_amount;
    historical_parent_stats.total_subsidy = parent_subsidy;
    historical_parent_stats.total_prevout_spent_amount = arith_uint256{1'730'733'537'385'682'763ULL};
    historical_parent_stats.total_new_outputs_ex_coinbase_amount = arith_uint256{1'730'730'713'914'566'186ULL};
    historical_parent_stats.total_coinbase_amount = parent_coinbase_flow;
    historical_parent_stats.total_unspendables_genesis_block = 500'000'000'000;
    historical_parent_stats.total_unspendables_bip30 = 0;
    historical_parent_stats.total_unspendables_scripts = 0;
    historical_parent_stats.total_unspendables_unclaimed_rewards = 1'390'000'001'222;
    BOOST_CHECK(historical_parent_stats.total_prevout_spent_amount >
                arith_uint256{static_cast<uint64_t>(maza::MAX_OUTPUT_TOTAL)});
    BOOST_CHECK(historical_parent_stats.total_new_outputs_ex_coinbase_amount >
                arith_uint256{static_cast<uint64_t>(maza::MAX_OUTPUT_TOTAL)});
    replay_parent_stats = historical_parent_stats;
    replay_parent_muhash = parent_muhash;
    BOOST_REQUIRE_EQUAL(historical_block.vtx.size(), 1U);
    const CTransaction& historical_hive_coinbase{*historical_block.vtx.front()};
    BOOST_REQUIRE(historical_hive_coinbase.IsCoinBase());
    MuHash3072 expected_hive_muhash{parent_muhash};
    uint64_t expected_hive_output_count{historical_parent_stats.nTransactionOutputs};
    uint64_t expected_hive_bogo_size{historical_parent_stats.nBogoSize};
    CAmount expected_hive_total_amount{parent_utxo_amount};
    CAmount expected_hive_script_unspendables{historical_parent_stats.total_unspendables_scripts};
    arith_uint256 expected_hive_coinbase_flow{historical_parent_stats.total_coinbase_amount};
    for (uint32_t output_index{0}; output_index < historical_hive_coinbase.vout.size(); ++output_index) {
        const CTxOut& output{historical_hive_coinbase.vout[output_index]};
        if (output.scriptPubKey.IsUnspendable()) {
            const auto updated_scripts{maza::CheckedCAmountAdd(expected_hive_script_unspendables,
                                                               output.nValue)};
            BOOST_REQUIRE(updated_scripts);
            expected_hive_script_unspendables = *updated_scripts;
            continue;
        }
        const COutPoint outpoint{historical_hive_coinbase.GetHash(), output_index};
        kernel::ApplyCoinHash(expected_hive_muhash, outpoint,
                              Coin{output, hive_index->nHeight, /*coinbase=*/true});
        const auto updated_amount{maza::CheckedCAmountAdd(expected_hive_total_amount, output.nValue)};
        BOOST_REQUIRE(updated_amount);
        expected_hive_total_amount = *updated_amount;
        const auto updated_coinbase{maza::CheckedArithAdd(
            expected_hive_coinbase_flow, arith_uint256{static_cast<uint64_t>(output.nValue)})};
        BOOST_REQUIRE(updated_coinbase);
        expected_hive_coinbase_flow = *updated_coinbase;
        BOOST_REQUIRE_NE(expected_hive_output_count, std::numeric_limits<uint64_t>::max());
        ++expected_hive_output_count;
        const uint64_t bogo_size{kernel::GetBogoSize(output.scriptPubKey)};
        BOOST_REQUIRE_LE(bogo_size, std::numeric_limits<uint64_t>::max() - expected_hive_bogo_size);
        expected_hive_bogo_size += bogo_size;
    }
    uint256 expected_hive_muhash_hash;
    expected_hive_muhash.Finalize(expected_hive_muhash_hash);
    CoinStatsIndexTestAccess::SeedParentWithHistoricalStats(
        coin_stats_index, parent_height, parent_hash, std::move(parent_muhash), historical_parent_stats);
    BOOST_CHECK(CoinStatsIndexTestAccess::HasValidState(coin_stats_index));

    hive_info.undo_data = &undo;
    BOOST_REQUIRE(CoinStatsIndexTestAccess::Append(coin_stats_index, hive_info));
    const auto hive_stats{coin_stats_index.LookUpStats(*hive_index)};
    BOOST_REQUIRE(hive_stats);
    BOOST_CHECK_EQUAL(hive_stats->total_subsidy, parent_subsidy + 375 * COIN);
    BOOST_CHECK(hive_stats->total_coinbase_amount == expected_hive_coinbase_flow);
    BOOST_CHECK(hive_stats->total_prevout_spent_amount == historical_parent_stats.total_prevout_spent_amount);
    BOOST_CHECK(hive_stats->total_new_outputs_ex_coinbase_amount ==
                historical_parent_stats.total_new_outputs_ex_coinbase_amount);
    BOOST_CHECK(hive_stats->total_prevout_spent_amount >
                arith_uint256{static_cast<uint64_t>(maza::MAX_OUTPUT_TOTAL)});
    BOOST_CHECK(hive_stats->total_new_outputs_ex_coinbase_amount >
                arith_uint256{static_cast<uint64_t>(maza::MAX_OUTPUT_TOTAL)});
    BOOST_CHECK_EQUAL(hive_stats->nTransactionOutputs, expected_hive_output_count);
    BOOST_CHECK_EQUAL(hive_stats->nBogoSize, expected_hive_bogo_size);
    BOOST_CHECK(hive_stats->hashSerialized == expected_hive_muhash_hash);
    BOOST_REQUIRE(hive_stats->total_amount);
    BOOST_CHECK_EQUAL(*hive_stats->total_amount, expected_hive_total_amount);
    BOOST_CHECK_EQUAL(hive_stats->total_unspendables_scripts, expected_hive_script_unspendables);
    BOOST_CHECK_EQUAL(hive_stats->total_unspendables_genesis_block,
                      historical_parent_stats.total_unspendables_genesis_block);
    BOOST_CHECK_EQUAL(hive_stats->total_unspendables_bip30,
                      historical_parent_stats.total_unspendables_bip30);
    BOOST_CHECK_EQUAL(hive_stats->total_unspendables_unclaimed_rewards, parent_unclaimed_rewards);

    BOOST_REQUIRE(CoinStatsIndexTestAccess::Remove(coin_stats_index, hive_info));
    BOOST_CHECK_EQUAL(CoinStatsIndexTestAccess::TotalSubsidy(coin_stats_index), parent_subsidy);
    BOOST_CHECK(CoinStatsIndexTestAccess::CurrentBlockHash(coin_stats_index) == parent_hash);
    const auto restored_parent_stats{coin_stats_index.LookUpStats(*parent_index)};
    BOOST_REQUIRE(restored_parent_stats);
    BOOST_CHECK_EQUAL(restored_parent_stats->nTransactionOutputs,
                      historical_parent_stats.nTransactionOutputs);
    BOOST_CHECK_EQUAL(restored_parent_stats->nBogoSize, historical_parent_stats.nBogoSize);
    BOOST_CHECK(restored_parent_stats->hashSerialized == parent_muhash_hash);
    BOOST_CHECK_EQUAL(restored_parent_stats->total_subsidy, parent_subsidy);
    BOOST_REQUIRE(restored_parent_stats->total_amount);
    BOOST_CHECK_EQUAL(*restored_parent_stats->total_amount, parent_utxo_amount);
    BOOST_CHECK(restored_parent_stats->total_coinbase_amount == parent_coinbase_flow);
    BOOST_CHECK(restored_parent_stats->total_prevout_spent_amount ==
                historical_parent_stats.total_prevout_spent_amount);
    BOOST_CHECK(restored_parent_stats->total_new_outputs_ex_coinbase_amount ==
                historical_parent_stats.total_new_outputs_ex_coinbase_amount);
    BOOST_CHECK_EQUAL(restored_parent_stats->total_unspendables_genesis_block,
                      historical_parent_stats.total_unspendables_genesis_block);
    BOOST_CHECK_EQUAL(restored_parent_stats->total_unspendables_bip30,
                      historical_parent_stats.total_unspendables_bip30);
    BOOST_CHECK_EQUAL(restored_parent_stats->total_unspendables_scripts,
                      historical_parent_stats.total_unspendables_scripts);
    BOOST_CHECK_EQUAL(restored_parent_stats->total_unspendables_unclaimed_rewards,
                      historical_parent_stats.total_unspendables_unclaimed_rewards);

    CBlock replacement_block{historical_block};
    CMutableTransaction replacement_coinbase{*replacement_block.vtx.front()};
    CAmount reduction{125 * COIN};
    for (CTxOut& output : replacement_coinbase.vout) {
        const CAmount amount{std::min(output.nValue, reduction)};
        output.nValue -= amount;
        reduction -= amount;
        if (reduction == 0) break;
    }
    BOOST_REQUIRE_EQUAL(reduction, 0);
    replacement_block.vtx.front() = MakeTransactionRef(std::move(replacement_coinbase));
    replacement_block.nNonce = 0;
    node::RegenerateCommitments(replacement_block, *m_node.chainman);

    {
        LOCK(cs_main);
        CBlockIndex* local_best_header{nullptr};
        replacement_index = m_node.chainman->m_blockman.AddToBlockIndex(replacement_block,
                                                                         local_best_header);
    }
    BOOST_REQUIRE(replacement_index);
    interfaces::BlockInfo replacement_info{replacement_index->GetBlockHash()};
    replacement_info.prev_hash = &parent_hash;
    replacement_info.height = replacement_index->nHeight;
    replacement_info.data = &replacement_block;
    replacement_info.undo_data = &undo;
    BOOST_REQUIRE(CoinStatsIndexTestAccess::Append(coin_stats_index, replacement_info));
    const auto replacement_stats{coin_stats_index.LookUpStats(*replacement_index)};
    BOOST_REQUIRE(replacement_stats);
    BOOST_CHECK_EQUAL(replacement_stats->total_subsidy, parent_subsidy + 250 * COIN);
    BOOST_CHECK(replacement_stats->total_coinbase_amount == parent_coinbase_flow + arith_uint256{static_cast<uint64_t>(250 * COIN)});
    BOOST_REQUIRE(replacement_stats->total_amount);
    BOOST_CHECK_EQUAL(*replacement_stats->total_amount, parent_utxo_amount + 250 * COIN);
    replacement_muhash = replacement_stats->hashSerialized;
    // Reorg from the canonical replacement to the authentic Hive block and
    // back; each branch must recover its own subsidy and MuHash snapshot.
    const CAmount expected_hive_subsidy{parent_subsidy + 375 * COIN};
    replacement_info.prev_hash = &parent_hash;
    hive_info.prev_hash = &parent_hash;
    BOOST_REQUIRE(CoinStatsIndexTestAccess::Remove(coin_stats_index, replacement_info));
    BOOST_REQUIRE(CoinStatsIndexTestAccess::Append(coin_stats_index, hive_info));
    const auto reorged_back_to_hive{coin_stats_index.LookUpStats(*hive_index)};
    BOOST_REQUIRE(reorged_back_to_hive);
    BOOST_CHECK_EQUAL(reorged_back_to_hive->total_subsidy, expected_hive_subsidy);
    BOOST_CHECK(reorged_back_to_hive->hashSerialized == expected_hive_muhash_hash);
    BOOST_REQUIRE(CoinStatsIndexTestAccess::Remove(coin_stats_index, hive_info));
    BOOST_REQUIRE(CoinStatsIndexTestAccess::Append(coin_stats_index, replacement_info));
    const auto restored_replacement{coin_stats_index.LookUpStats(*replacement_index)};
    BOOST_REQUIRE(restored_replacement);
    BOOST_CHECK_EQUAL(restored_replacement->total_subsidy, parent_subsidy + 250 * COIN);
    BOOST_CHECK(restored_replacement->hashSerialized == replacement_muhash);
    BOOST_CHECK(CoinStatsIndexTestAccess::CommitState(coin_stats_index));
    coin_stats_index.Stop();
    }

    {
    CoinStatsIndex reopened_index{interfaces::MakeChain(m_node), 1_MiB, false, false};
    BOOST_REQUIRE(reopened_index.Init());
    BOOST_CHECK(CoinStatsIndexTestAccess::MuHash(reopened_index) == replacement_muhash);
    const auto reopened_stats{reopened_index.LookUpStats(*replacement_index)};
    BOOST_REQUIRE(reopened_stats);
    BOOST_CHECK_EQUAL(reopened_stats->total_subsidy, parent_subsidy + 250 * COIN);
    BOOST_CHECK(reopened_stats->total_coinbase_amount == parent_coinbase_flow + arith_uint256{static_cast<uint64_t>(250 * COIN)});
    BOOST_CHECK(reopened_stats->hashSerialized == replacement_muhash);
    BOOST_CHECK_EQUAL(reopened_stats->total_unspendables_unclaimed_rewards, parent_unclaimed_rewards);
    reopened_index.Stop();
    }

    // Persist the authentic Hive record itself, then reopen and compare its
    // subsidy and coinbase flows. The earlier restart above ends on a PoW
    // replacement and therefore does not cover stored Hive bonus state.
    uint256 hive_muhash;
    uint256 seeded_parent_muhash;
    kernel::CCoinsStats seeded_parent_stats;
    arith_uint256 seeded_parent_coinbase;
    arith_uint256 seeded_parent_prevouts;
    arith_uint256 seeded_parent_new_outputs;
    const uint256 persisted_parent_hash{parent_index->GetBlockHash()};
    interfaces::BlockInfo persisted_hive_info{hive_index->GetBlockHash()};
    persisted_hive_info.prev_hash = &persisted_parent_hash;
    persisted_hive_info.height = hive_index->nHeight;
    persisted_hive_info.data = &historical_block;
    CBlockUndo persisted_hive_undo;
    persisted_hive_info.undo_data = &persisted_hive_undo;
    const CAmount persisted_parent_subsidy{maza::MAX_OUTPUT_TOTAL - 100 * COIN};
    const arith_uint256 persisted_parent_prevouts{static_cast<uint64_t>(2 * maza::MAX_OUTPUT_TOTAL + 1)};
    const arith_uint256 persisted_parent_new_outputs{persisted_parent_prevouts};
    {
        CoinStatsIndex hive_index_store{interfaces::MakeChain(m_node), 1_MiB, false, false};
        BOOST_REQUIRE(hive_index_store.Init());
        CoinStatsIndexTestAccess::SeedParentWithCumulativeFlows(
            hive_index_store, parent_height, persisted_parent_hash, parent_utxo_amount, persisted_parent_subsidy,
            persisted_parent_prevouts, persisted_parent_new_outputs,
            arith_uint256{static_cast<uint64_t>(persisted_parent_subsidy)});
        const auto seeded_stats{hive_index_store.LookUpStats(*parent_index)};
        BOOST_REQUIRE(seeded_stats);
        seeded_parent_stats = *seeded_stats;
        seeded_parent_muhash = seeded_stats->hashSerialized;
        seeded_parent_coinbase = CoinStatsIndexTestAccess::TotalCoinbase(hive_index_store);
        seeded_parent_prevouts = CoinStatsIndexTestAccess::TotalPrevoutSpent(hive_index_store);
        seeded_parent_new_outputs = CoinStatsIndexTestAccess::TotalNewOutputs(hive_index_store);
        BOOST_REQUIRE(CoinStatsIndexTestAccess::Append(hive_index_store, persisted_hive_info));
        const auto stored_hive_stats{hive_index_store.LookUpStats(*hive_index)};
        BOOST_REQUIRE(stored_hive_stats);
        BOOST_CHECK_EQUAL(stored_hive_stats->total_subsidy, persisted_parent_subsidy + 375 * COIN);
        BOOST_CHECK_GT(stored_hive_stats->total_subsidy, maza::MAX_OUTPUT_TOTAL);
        BOOST_CHECK(stored_hive_stats->total_coinbase_amount ==
                    arith_uint256{static_cast<uint64_t>(persisted_parent_subsidy + 375 * COIN)});
        BOOST_CHECK(stored_hive_stats->total_coinbase_amount > arith_uint256{static_cast<uint64_t>(maza::MAX_OUTPUT_TOTAL)});
        BOOST_CHECK(stored_hive_stats->total_prevout_spent_amount > arith_uint256{static_cast<uint64_t>(maza::MAX_OUTPUT_TOTAL)});
        BOOST_CHECK(stored_hive_stats->total_new_outputs_ex_coinbase_amount >
                    arith_uint256{static_cast<uint64_t>(maza::MAX_OUTPUT_TOTAL)});
        BOOST_REQUIRE(stored_hive_stats->total_amount);
        BOOST_CHECK_EQUAL(*stored_hive_stats->total_amount, parent_utxo_amount + 375 * COIN);
        BOOST_CHECK_LE(*stored_hive_stats->total_amount, maza::MAX_OUTPUT_TOTAL);
        hive_muhash = stored_hive_stats->hashSerialized;
        BOOST_REQUIRE(CoinStatsIndexTestAccess::CommitState(hive_index_store));
        hive_index_store.Stop();
    }
    {
    CoinStatsIndex reopened_hive_index{interfaces::MakeChain(m_node), 1_MiB, false, false};
    BOOST_REQUIRE(reopened_hive_index.Init());
    const auto reopened_hive_stats{reopened_hive_index.LookUpStats(*hive_index)};
    BOOST_REQUIRE(reopened_hive_stats);
    BOOST_CHECK_EQUAL(reopened_hive_stats->total_subsidy, persisted_parent_subsidy + 375 * COIN);
    BOOST_CHECK(reopened_hive_stats->total_coinbase_amount ==
                arith_uint256{static_cast<uint64_t>(persisted_parent_subsidy + 375 * COIN)});
    BOOST_CHECK(reopened_hive_stats->total_coinbase_amount >
                arith_uint256{static_cast<uint64_t>(maza::MAX_OUTPUT_TOTAL)});
    BOOST_CHECK_GT(reopened_hive_stats->total_subsidy, maza::MAX_OUTPUT_TOTAL);
    BOOST_CHECK(reopened_hive_stats->total_prevout_spent_amount > arith_uint256{static_cast<uint64_t>(maza::MAX_OUTPUT_TOTAL)});
    BOOST_CHECK(reopened_hive_stats->total_new_outputs_ex_coinbase_amount >
                arith_uint256{static_cast<uint64_t>(maza::MAX_OUTPUT_TOTAL)});
    BOOST_REQUIRE(reopened_hive_stats->total_amount);
    BOOST_CHECK_EQUAL(*reopened_hive_stats->total_amount, parent_utxo_amount + 375 * COIN);
    BOOST_CHECK_LE(*reopened_hive_stats->total_amount, maza::MAX_OUTPUT_TOTAL);
    BOOST_CHECK(reopened_hive_stats->hashSerialized == hive_muhash);
    BOOST_REQUIRE(CoinStatsIndexTestAccess::Remove(reopened_hive_index, persisted_hive_info));
    BOOST_CHECK_EQUAL(CoinStatsIndexTestAccess::TotalSubsidy(reopened_hive_index), persisted_parent_subsidy);
    BOOST_CHECK(CoinStatsIndexTestAccess::CurrentBlockHash(reopened_hive_index) == persisted_parent_hash);
    BOOST_CHECK(CoinStatsIndexTestAccess::MuHash(reopened_hive_index) == seeded_parent_muhash);
    BOOST_CHECK(CoinStatsIndexTestAccess::TotalCoinbase(reopened_hive_index) == seeded_parent_coinbase);
    BOOST_CHECK(CoinStatsIndexTestAccess::TotalPrevoutSpent(reopened_hive_index) == seeded_parent_prevouts);
    BOOST_CHECK(CoinStatsIndexTestAccess::TotalNewOutputs(reopened_hive_index) == seeded_parent_new_outputs);
    const auto restored_parent_stats{reopened_hive_index.LookUpStats(*parent_index)};
    BOOST_REQUIRE(restored_parent_stats);
    BOOST_CHECK_EQUAL(restored_parent_stats->nHeight, seeded_parent_stats.nHeight);
    BOOST_CHECK(restored_parent_stats->hashBlock == seeded_parent_stats.hashBlock);
    BOOST_CHECK_EQUAL(restored_parent_stats->nTransactions, seeded_parent_stats.nTransactions);
    BOOST_CHECK_EQUAL(restored_parent_stats->nTransactionOutputs, seeded_parent_stats.nTransactionOutputs);
    BOOST_CHECK_EQUAL(restored_parent_stats->nBogoSize, seeded_parent_stats.nBogoSize);
    BOOST_CHECK(restored_parent_stats->hashSerialized == seeded_parent_stats.hashSerialized);
    BOOST_CHECK_EQUAL(restored_parent_stats->nDiskSize, seeded_parent_stats.nDiskSize);
    BOOST_CHECK(restored_parent_stats->total_amount == seeded_parent_stats.total_amount);
    BOOST_CHECK_EQUAL(restored_parent_stats->coins_count, seeded_parent_stats.coins_count);
    BOOST_CHECK_EQUAL(restored_parent_stats->index_used, seeded_parent_stats.index_used);
    BOOST_CHECK_EQUAL(restored_parent_stats->total_subsidy, seeded_parent_stats.total_subsidy);
    BOOST_CHECK_EQUAL(restored_parent_stats->total_unspendables_genesis_block, seeded_parent_stats.total_unspendables_genesis_block);
    BOOST_CHECK_EQUAL(restored_parent_stats->total_unspendables_bip30, seeded_parent_stats.total_unspendables_bip30);
    BOOST_CHECK_EQUAL(restored_parent_stats->total_unspendables_scripts, seeded_parent_stats.total_unspendables_scripts);
    BOOST_CHECK_EQUAL(restored_parent_stats->total_unspendables_unclaimed_rewards,
                      seeded_parent_stats.total_unspendables_unclaimed_rewards);
    BOOST_CHECK(restored_parent_stats->total_prevout_spent_amount == seeded_parent_stats.total_prevout_spent_amount);
    BOOST_CHECK(restored_parent_stats->total_new_outputs_ex_coinbase_amount ==
                seeded_parent_stats.total_new_outputs_ex_coinbase_amount);
    BOOST_CHECK(restored_parent_stats->total_coinbase_amount == seeded_parent_stats.total_coinbase_amount);
    reopened_hive_index.Stop();
    }

    // Persist the replay-derived parent state with the authentic first-Hive
    // record, reopen it, and disconnect it. This covers historical index DB
    // lifecycle behavior; the parent state is still replay-seeded here.
    const uint256 replay_parent_hash{parent_index->GetBlockHash()};
    interfaces::BlockInfo replay_hive_info{hive_index->GetBlockHash()};
    replay_hive_info.prev_hash = &replay_parent_hash;
    replay_hive_info.height = hive_index->nHeight;
    replay_hive_info.data = &historical_block;
    CBlockUndo replay_hive_undo;
    replay_hive_info.undo_data = &replay_hive_undo;
    kernel::CCoinsStats persisted_replay_hive_stats;
    {
        CoinStatsIndex replay_hive_store{interfaces::MakeChain(m_node), 1_MiB, false, false};
        BOOST_REQUIRE(replay_hive_store.Init());
        CoinStatsIndexTestAccess::SeedParentWithHistoricalStats(
            replay_hive_store, parent_height, replay_parent_hash, replay_parent_muhash, replay_parent_stats);
        const auto seeded_replay_parent_stats{replay_hive_store.LookUpStats(*parent_index)};
        BOOST_REQUIRE(seeded_replay_parent_stats);
        replay_parent_stats = *seeded_replay_parent_stats;
        BOOST_REQUIRE(CoinStatsIndexTestAccess::Append(replay_hive_store, replay_hive_info));
        const auto replay_hive_stats{replay_hive_store.LookUpStats(*hive_index)};
        BOOST_REQUIRE(replay_hive_stats);
        persisted_replay_hive_stats = *replay_hive_stats;
        BOOST_REQUIRE(CoinStatsIndexTestAccess::CommitState(replay_hive_store));
        replay_hive_store.Stop();
    }
    const auto check_stats_equal = [](const kernel::CCoinsStats& actual, const kernel::CCoinsStats& expected) {
        BOOST_CHECK_EQUAL(actual.nHeight, expected.nHeight);
        BOOST_CHECK(actual.hashBlock == expected.hashBlock);
        BOOST_CHECK_EQUAL(actual.nTransactions, expected.nTransactions);
        BOOST_CHECK_EQUAL(actual.nTransactionOutputs, expected.nTransactionOutputs);
        BOOST_CHECK_EQUAL(actual.nBogoSize, expected.nBogoSize);
        BOOST_CHECK(actual.hashSerialized == expected.hashSerialized);
        BOOST_CHECK_EQUAL(actual.nDiskSize, expected.nDiskSize);
        BOOST_CHECK(actual.total_amount == expected.total_amount);
        BOOST_CHECK_EQUAL(actual.coins_count, expected.coins_count);
        BOOST_CHECK_EQUAL(actual.index_used, expected.index_used);
        BOOST_CHECK_EQUAL(actual.total_subsidy, expected.total_subsidy);
        BOOST_CHECK_EQUAL(actual.total_unspendables_genesis_block, expected.total_unspendables_genesis_block);
        BOOST_CHECK_EQUAL(actual.total_unspendables_bip30, expected.total_unspendables_bip30);
        BOOST_CHECK_EQUAL(actual.total_unspendables_scripts, expected.total_unspendables_scripts);
        BOOST_CHECK_EQUAL(actual.total_unspendables_unclaimed_rewards,
                          expected.total_unspendables_unclaimed_rewards);
        BOOST_CHECK(actual.total_prevout_spent_amount == expected.total_prevout_spent_amount);
        BOOST_CHECK(actual.total_new_outputs_ex_coinbase_amount == expected.total_new_outputs_ex_coinbase_amount);
        BOOST_CHECK(actual.total_coinbase_amount == expected.total_coinbase_amount);
    };
    {
        CoinStatsIndex reopened_replay_hive_store{interfaces::MakeChain(m_node), 1_MiB, false, false};
        BOOST_REQUIRE(reopened_replay_hive_store.Init());
        const auto reopened_replay_hive_stats{reopened_replay_hive_store.LookUpStats(*hive_index)};
        BOOST_REQUIRE(reopened_replay_hive_stats);
        check_stats_equal(*reopened_replay_hive_stats, persisted_replay_hive_stats);
        BOOST_CHECK_EQUAL(reopened_replay_hive_stats->total_subsidy,
                          replay_parent_stats.total_subsidy + 375 * COIN);
        BOOST_CHECK(reopened_replay_hive_stats->hashSerialized == persisted_replay_hive_stats.hashSerialized);
        interfaces::BlockInfo missing_parent_info{replay_hive_info};
        uint256 missing_parent_hash{};
        missing_parent_info.prev_hash = &missing_parent_hash;
        const uint256 current_hash_before_rejected_remove{
            CoinStatsIndexTestAccess::CurrentBlockHash(reopened_replay_hive_store)};
        BOOST_CHECK(!CoinStatsIndexTestAccess::Remove(reopened_replay_hive_store, missing_parent_info));
        BOOST_CHECK(CoinStatsIndexTestAccess::CurrentBlockHash(reopened_replay_hive_store) == current_hash_before_rejected_remove);
        const auto unchanged_replay_hive_stats{reopened_replay_hive_store.LookUpStats(*hive_index)};
        BOOST_REQUIRE(unchanged_replay_hive_stats);
        check_stats_equal(*unchanged_replay_hive_stats, persisted_replay_hive_stats);
        BOOST_REQUIRE(CoinStatsIndexTestAccess::Remove(reopened_replay_hive_store, replay_hive_info));
        const auto restored_replay_parent_stats{reopened_replay_hive_store.LookUpStats(*parent_index)};
        BOOST_REQUIRE(restored_replay_parent_stats);
        check_stats_equal(*restored_replay_parent_stats, replay_parent_stats);
        BOOST_REQUIRE(CoinStatsIndexTestAccess::CommitState(reopened_replay_hive_store));
        reopened_replay_hive_store.Stop();
    }
    {
        CoinStatsIndex reopened_replay_parent_store{interfaces::MakeChain(m_node), 1_MiB, false, false};
        BOOST_REQUIRE(reopened_replay_parent_store.Init());
        const auto reopened_replay_parent_stats{reopened_replay_parent_store.LookUpStats(*parent_index)};
        BOOST_REQUIRE(reopened_replay_parent_stats);
        check_stats_equal(*reopened_replay_parent_stats, replay_parent_stats);
        reopened_replay_parent_store.Stop();
    }
}

BOOST_FIXTURE_TEST_CASE(coinstatsindex_production_stats_from_persistent_coinsdb, TestChain100Setup)
{
    const auto tip{m_node.chainman->ActiveChain().Tip()};
    BOOST_REQUIRE(tip);

    {
        const fs::path missing_index_db_path{m_args.GetDataDirBase() / "coinstats_missing_block_index"};
        CCoinsViewDB missing_index_db{{.path = missing_index_db_path, .cache_bytes = 1_MiB, .wipe_data = true}, {}};
        const uint256 unknown_best_block{uint256{uint8_t{255}}};
        CCoinsViewCache missing_index_cache{&missing_index_db};
        missing_index_cache.SetBestBlock(unknown_best_block);
        missing_index_cache.Flush();
        BOOST_CHECK(!kernel::ComputeUTXOStats(kernel::CoinStatsHashType::MUHASH,
                                              missing_index_db, m_node.chainman->m_blockman));
    }

    {
        const fs::path over_limit_db_path{m_args.GetDataDirBase() / "coinstats_over_limit_utxo"};
        CCoinsViewDB over_limit_db{{.path = over_limit_db_path, .cache_bytes = 1_MiB, .wipe_data = true}, {}};
        CCoinsViewCache over_limit_cache{&over_limit_db};
        const CScript spendable_script{CScript{} << OP_TRUE};
        over_limit_cache.AddCoin(COutPoint{Txid::FromUint256(uint256::ONE), 0},
                                 Coin{CTxOut{maza::MAX_OUTPUT_TOTAL, spendable_script}, 50, false}, false);
        over_limit_cache.AddCoin(COutPoint{Txid::FromUint256(uint256{2}), 0},
                                 Coin{CTxOut{1, spendable_script}, 50, false}, false);
        over_limit_cache.SetBestBlock(tip->GetBlockHash());
        over_limit_cache.Flush();
        BOOST_CHECK(!kernel::ComputeUTXOStats(kernel::CoinStatsHashType::MUHASH,
                                              over_limit_db, m_node.chainman->m_blockman));
    }

    {
        const fs::path invalid_coin_db_path{m_args.GetDataDirBase() / "coinstats_invalid_coin_amount"};
        CCoinsViewDB invalid_coin_db{{.path = invalid_coin_db_path, .cache_bytes = 1_MiB, .wipe_data = true}, {}};
        CCoinsViewCache invalid_coin_cache{&invalid_coin_db};
        invalid_coin_cache.AddCoin(COutPoint{Txid::FromUint256(uint256{3}), 0},
                                   Coin{CTxOut{maza::MAX_OUTPUT_TOTAL + 1, CScript{} << OP_TRUE}, 50, false}, false);
        invalid_coin_cache.SetBestBlock(tip->GetBlockHash());
        invalid_coin_cache.Flush();
        BOOST_CHECK(!kernel::ComputeUTXOStats(kernel::CoinStatsHashType::MUHASH,
                                              invalid_coin_db, m_node.chainman->m_blockman));
    }

    const fs::path db_path{m_args.GetDataDirBase() / "coinstats_persistent_coinsdb"};
    const uint256 expected_hash{tip->GetBlockHash()};
    const int expected_height{tip->nHeight};
    uint256 expected_muhash;
    CAmount expected_amount{0};
    uint64_t expected_output_count{0};
    uint64_t expected_bogo_size{0};
    uint64_t expected_transaction_count{0};
    {
        CCoinsViewDB coins_db{{.path = db_path, .cache_bytes = 1_MiB, .wipe_data = true}, {}};
        CCoinsViewCache coins_cache{&coins_db};
        COutPoint outpoint_a{Txid::FromUint256(uint256::ONE), 0};
        COutPoint outpoint_b{Txid::FromUint256(uint256{2}), 1};
        const CScript spendable_script{CScript{} << OP_TRUE};
        coins_cache.AddCoin(outpoint_a, Coin{CTxOut{maza::MAX_OUTPUT_TOTAL - COIN, spendable_script}, 50, false}, false);
        coins_cache.AddCoin(outpoint_b, Coin{CTxOut{COIN, spendable_script}, 75, true}, false);
        coins_cache.SetBestBlock(expected_hash);
        coins_cache.Flush();

        const auto stats{kernel::ComputeUTXOStats(kernel::CoinStatsHashType::MUHASH, coins_db,
                                                   m_node.chainman->m_blockman)};
        BOOST_REQUIRE(stats);
        BOOST_CHECK_EQUAL(stats->nHeight, expected_height);
        BOOST_CHECK(stats->hashBlock == expected_hash);
        BOOST_REQUIRE(stats->total_amount);
        BOOST_CHECK_EQUAL(*stats->total_amount, maza::MAX_OUTPUT_TOTAL);
        BOOST_CHECK_EQUAL(stats->nTransactionOutputs, 2);
        BOOST_CHECK_EQUAL(stats->nTransactions, 2);
        BOOST_CHECK_EQUAL(stats->nBogoSize, 2 * kernel::GetBogoSize(spendable_script));
        const auto cursor_stats{kernel::ComputeUTXOStatsFromCursor(
            kernel::CoinStatsHashType::MUHASH, coins_db.Cursor(), expected_height, expected_hash, 0)};
        BOOST_REQUIRE(cursor_stats);
        BOOST_CHECK(cursor_stats->hashSerialized == stats->hashSerialized);
        BOOST_CHECK_EQUAL(cursor_stats->nHeight, stats->nHeight);
        BOOST_CHECK(cursor_stats->hashBlock == stats->hashBlock);
        BOOST_CHECK_EQUAL(cursor_stats->coins_count, stats->coins_count);
        BOOST_CHECK_EQUAL(cursor_stats->nTransactions, stats->nTransactions);
        BOOST_CHECK_EQUAL(cursor_stats->nTransactionOutputs, stats->nTransactionOutputs);
        BOOST_CHECK_EQUAL(cursor_stats->nBogoSize, stats->nBogoSize);
        BOOST_CHECK_EQUAL(*cursor_stats->total_amount, *stats->total_amount);
        expected_muhash = stats->hashSerialized;
        expected_amount = *stats->total_amount;
        expected_output_count = stats->nTransactionOutputs;
        expected_bogo_size = stats->nBogoSize;
        expected_transaction_count = stats->nTransactions;
    }

    {
        CCoinsViewDB reopened_db{{.path = db_path, .cache_bytes = 1_MiB}, {}};
        const auto stats{kernel::ComputeUTXOStats(kernel::CoinStatsHashType::MUHASH, reopened_db,
                                                   m_node.chainman->m_blockman)};
        BOOST_REQUIRE(stats);
        BOOST_CHECK_EQUAL(stats->nHeight, expected_height);
        BOOST_CHECK(stats->hashBlock == expected_hash);
        BOOST_CHECK(stats->hashSerialized == expected_muhash);
        BOOST_REQUIRE(stats->total_amount);
        BOOST_CHECK_EQUAL(*stats->total_amount, expected_amount);
        BOOST_CHECK_EQUAL(stats->nTransactionOutputs, expected_output_count);
        BOOST_CHECK_EQUAL(stats->nTransactions, expected_transaction_count);
        BOOST_CHECK_EQUAL(stats->nBogoSize, expected_bogo_size);
        const auto cursor_stats{kernel::ComputeUTXOStatsFromCursor(
            kernel::CoinStatsHashType::MUHASH, reopened_db.Cursor(), expected_height, expected_hash, 0)};
        BOOST_REQUIRE(cursor_stats);
        BOOST_CHECK(cursor_stats->hashSerialized == stats->hashSerialized);
        BOOST_CHECK_EQUAL(cursor_stats->coins_count, stats->coins_count);
        BOOST_CHECK_EQUAL(cursor_stats->nTransactions, stats->nTransactions);
        BOOST_CHECK_EQUAL(cursor_stats->nTransactionOutputs, stats->nTransactionOutputs);
        BOOST_CHECK_EQUAL(cursor_stats->nBogoSize, stats->nBogoSize);
        BOOST_REQUIRE(cursor_stats->total_amount);
        BOOST_CHECK_EQUAL(*cursor_stats->total_amount, *stats->total_amount);
        class WrongBestBlockCursor final : public CCoinsViewCursor {
            std::unique_ptr<CCoinsViewCursor> m_cursor;
        public:
            explicit WrongBestBlockCursor(std::unique_ptr<CCoinsViewCursor> cursor)
                : CCoinsViewCursor(uint256{255}), m_cursor{std::move(cursor)} {}
            bool GetKey(COutPoint& key) const override { return m_cursor->GetKey(key); }
            bool GetValue(Coin& coin) const override { return m_cursor->GetValue(coin); }
            bool Valid() const override { return m_cursor->Valid(); }
            void Next() override { m_cursor->Next(); }
        } wrong_block_cursor{reopened_db.Cursor()};
        BOOST_CHECK(!kernel::ComputeUTXOStatsFromCursor(
            kernel::CoinStatsHashType::MUHASH,
            std::make_unique<WrongBestBlockCursor>(std::move(wrong_block_cursor)),
            expected_height, expected_hash, 0));
    }
}

BOOST_FIXTURE_TEST_CASE(coinstatsindex_historical_parent_replay_coinsdb, TestChain100Setup)
{
    const char* const export_path{std::getenv("MAZA_P017_REPLAY_UTXO_EXPORT")};
    if (!export_path || !*export_path) {
        BOOST_TEST_MESSAGE("MAZA_P017_REPLAY_UTXO_EXPORT unset - skipping optional historical replay test");
        return;
    }
    const auto parent_hash{uint256::FromHex("0846a20287ee64c7f4f4966257239831b2d6f9ac419257a06bb46216ee58d633")};
    const auto expected_muhash{uint256::FromHex("1ca2972f0ec7ad5a6c9bc7c152541c1b14322d519a6a86efcc06ec155a835f82")};
    BOOST_REQUIRE(parent_hash);
    BOOST_REQUIRE(expected_muhash);
    constexpr int PARENT_HEIGHT{2129673};
    constexpr uint64_t EXPECTED_COINS{4445929};
    constexpr uint64_t EXPECTED_TRANSACTIONS{345916};
    constexpr CAmount EXPECTED_AMOUNT{195739959999998778LL};
    constexpr uint64_t EXPECTED_BOGO_SIZE{333936007};
    const auto header_bytes{ParseHex(std::string_view{
        reinterpret_cast<const char*>(test::data::maza_first_hive_parent_header.data()),
        test::data::maza_first_hive_parent_header.size_bytes()})};
    DataStream header_stream{std::span<const uint8_t>{header_bytes}};
    CBlockHeader parent_header;
    header_stream >> parent_header;
    BOOST_REQUIRE(header_stream.empty());
    BOOST_REQUIRE(parent_header.GetHash() == *parent_hash);
    CBlockIndex* parent_index{nullptr};
    {
        LOCK(cs_main);
        CBlockIndex* local_best_header{nullptr};
        parent_index = m_node.chainman->m_blockman.AddToBlockIndex(parent_header, local_best_header);
        BOOST_REQUIRE(parent_index);
        parent_index->nHeight = PARENT_HEIGHT;
    }
    const fs::path db_path{m_args.GetDataDirBase() / "coinstats_historical_parent_coinsdb"};
    std::ifstream input{export_path};
    BOOST_REQUIRE_MESSAGE(input.good(), "cannot open MAZA_P017_REPLAY_UTXO_EXPORT file");
    uint64_t coin_count{0};
    uint64_t transaction_count{0};
    uint64_t bogo_size{0};
    CAmount total_amount{0};
    Txid previous_txid;
    uint32_t previous_output_index{0};
    bool have_previous_txid{false};
    uint256 persisted_muhash;
    {
        CCoinsViewDB coins_db{{.path = db_path, .cache_bytes = 64_MiB, .wipe_data = true}, {}};
        CCoinsViewCache coins_cache{&coins_db};
        std::string line;
        while (std::getline(input, line)) {
            std::istringstream row{line};
            std::string txid_text;
            uint32_t output_index;
            uint32_t height;
            bool coinbase;
            CAmount amount;
            std::string script_hex;
            BOOST_REQUIRE_MESSAGE(row >> txid_text >> output_index >> height >> coinbase >> amount,
                                  "malformed replay UTXO row " << coin_count + 1);
            row >> script_hex; // Empty scriptPubKey rows have five fields.
            std::string extra;
            BOOST_REQUIRE_MESSAGE(!(row >> extra), "unexpected replay UTXO field at row " << coin_count + 1);
            const auto txid_hash{uint256::FromHex(txid_text)};
            const std::vector<unsigned char> script_bytes{ParseHex(script_hex)};
            BOOST_REQUIRE_MESSAGE(txid_hash && amount >= 0 && amount <= maza::MAX_OUTPUT_TOTAL,
                                  "invalid replay UTXO at row " << coin_count + 1);
            const Txid txid{Txid::FromUint256(*txid_hash)};
            if (height > PARENT_HEIGHT ||
                (have_previous_txid &&
                 (txid < previous_txid || (txid == previous_txid && output_index <= previous_output_index)))) {
                BOOST_ERROR("replay UTXO export is not strictly ordered or has an invalid height at row "
                            << coin_count + 1);
                break;
            }
            const CScript script{script_bytes.begin(), script_bytes.end()};
            const auto next_total_amount{maza::CheckedCAmountSum({total_amount, amount})};
            BOOST_REQUIRE_MESSAGE(next_total_amount && maza::MazaMoneyRange(*next_total_amount),
                                  "replay UTXO aggregate exceeds the Maza money range at row " << coin_count + 1);
            coins_cache.AddCoin(COutPoint{txid, output_index},
                                Coin{CTxOut{amount, script}, static_cast<int>(height), coinbase}, false);
            ++coin_count;
            total_amount = *next_total_amount;
            bogo_size += kernel::GetBogoSize(script);
            if (!have_previous_txid || txid != previous_txid) {
                ++transaction_count;
                previous_txid = txid;
                have_previous_txid = true;
            }
            previous_output_index = output_index;
        }
        BOOST_REQUIRE(input.eof());
        BOOST_CHECK_EQUAL(coin_count, EXPECTED_COINS);
        BOOST_CHECK_EQUAL(transaction_count, EXPECTED_TRANSACTIONS);
        BOOST_CHECK_EQUAL(total_amount, EXPECTED_AMOUNT);
        BOOST_CHECK_EQUAL(bogo_size, EXPECTED_BOGO_SIZE);
        coins_cache.SetBestBlock(*parent_hash);
        coins_cache.Flush();
        const auto stats{kernel::ComputeUTXOStatsFromCursor(kernel::CoinStatsHashType::MUHASH,
                                                             coins_db.Cursor(), PARENT_HEIGHT, *parent_hash, 0)};
        BOOST_REQUIRE(stats);
        BOOST_CHECK(stats->hashSerialized == *expected_muhash);
        BOOST_CHECK_EQUAL(stats->nHeight, PARENT_HEIGHT);
        BOOST_CHECK(stats->hashBlock == *parent_hash);
        BOOST_CHECK_EQUAL(stats->coins_count, EXPECTED_COINS);
        BOOST_CHECK_EQUAL(stats->nTransactions, EXPECTED_TRANSACTIONS);
        BOOST_CHECK_EQUAL(stats->nTransactionOutputs, EXPECTED_COINS);
        BOOST_CHECK_EQUAL(stats->nBogoSize, EXPECTED_BOGO_SIZE);
        BOOST_REQUIRE(stats->total_amount);
        BOOST_CHECK_EQUAL(*stats->total_amount, EXPECTED_AMOUNT);
        const auto public_stats{kernel::ComputeUTXOStats(kernel::CoinStatsHashType::MUHASH,
                                                         coins_db, m_node.chainman->m_blockman)};
        BOOST_REQUIRE(public_stats);
        BOOST_CHECK_EQUAL(public_stats->nHeight, PARENT_HEIGHT);
        BOOST_CHECK(public_stats->hashBlock == *parent_hash);
        BOOST_CHECK(public_stats->hashSerialized == *expected_muhash);
        BOOST_CHECK_EQUAL(public_stats->coins_count, EXPECTED_COINS);
        BOOST_CHECK_EQUAL(public_stats->nTransactions, EXPECTED_TRANSACTIONS);
        BOOST_CHECK_EQUAL(public_stats->nTransactionOutputs, EXPECTED_COINS);
        BOOST_CHECK_EQUAL(public_stats->nBogoSize, EXPECTED_BOGO_SIZE);
        BOOST_REQUIRE(public_stats->total_amount);
        BOOST_CHECK_EQUAL(*public_stats->total_amount, EXPECTED_AMOUNT);
        persisted_muhash = stats->hashSerialized;
    }
    {
        CCoinsViewDB reopened_db{{.path = db_path, .cache_bytes = 64_MiB}, {}};
        const auto stats{kernel::ComputeUTXOStatsFromCursor(kernel::CoinStatsHashType::MUHASH,
                                                             reopened_db.Cursor(), PARENT_HEIGHT, *parent_hash, 0)};
        BOOST_REQUIRE(stats);
        BOOST_CHECK(stats->hashSerialized == persisted_muhash);
        BOOST_CHECK(stats->hashSerialized == *expected_muhash);
        BOOST_CHECK_EQUAL(stats->coins_count, EXPECTED_COINS);
        BOOST_CHECK_EQUAL(stats->nTransactions, EXPECTED_TRANSACTIONS);
        BOOST_CHECK_EQUAL(stats->nTransactionOutputs, EXPECTED_COINS);
        BOOST_CHECK_EQUAL(stats->nBogoSize, EXPECTED_BOGO_SIZE);
        BOOST_REQUIRE(stats->total_amount);
        BOOST_CHECK_EQUAL(*stats->total_amount, EXPECTED_AMOUNT);
        const auto public_stats{kernel::ComputeUTXOStats(kernel::CoinStatsHashType::MUHASH,
                                                         reopened_db, m_node.chainman->m_blockman)};
        BOOST_REQUIRE(public_stats);
        BOOST_CHECK_EQUAL(public_stats->nHeight, PARENT_HEIGHT);
        BOOST_CHECK(public_stats->hashBlock == *parent_hash);
        BOOST_CHECK(public_stats->hashSerialized == persisted_muhash);
        BOOST_CHECK(public_stats->hashSerialized == *expected_muhash);
        BOOST_CHECK_EQUAL(public_stats->coins_count, EXPECTED_COINS);
        BOOST_CHECK_EQUAL(public_stats->nTransactions, EXPECTED_TRANSACTIONS);
        BOOST_CHECK_EQUAL(public_stats->nTransactionOutputs, EXPECTED_COINS);
        BOOST_CHECK_EQUAL(public_stats->nBogoSize, EXPECTED_BOGO_SIZE);
        BOOST_REQUIRE(public_stats->total_amount);
        BOOST_CHECK_EQUAL(*public_stats->total_amount, EXPECTED_AMOUNT);
    }
}

BOOST_AUTO_TEST_SUITE_END()
