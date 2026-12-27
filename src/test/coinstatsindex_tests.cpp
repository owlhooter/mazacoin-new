// Copyright (c) 2020-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <common/args.h>
#include <dbwrapper.h>
#include <index/db_key.h>
#include <index/coinstatsindex.h>
#include <interfaces/chain.h>
#include <kernel/coinstats.h>
#include <key.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <serialize.h>
#include <sync.h>
#include <test/util/setup_common.h>
#include <util/check.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <memory>
#include <optional>
#include <span>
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

BOOST_AUTO_TEST_SUITE(coinstatsindex_tests)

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
        CoinStatsIndex coin_stats_index{interfaces::MakeChain(m_node), 1_MiB, false};
        BOOST_REQUIRE(coin_stats_index.Init());
        coin_stats_index.Sync();

        {
            LOCK(cs_main);
            tip = m_node.chainman->ActiveChain().Tip();
        }
        initial_stats = coin_stats_index.LookUpStats(*tip);
        BOOST_REQUIRE(initial_stats);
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
    TestDBVal valid_dbval;
    {
        CDBWrapper db{DBParams{.path = db_path, .cache_bytes = 1_MiB, .memory_only = false, .wipe_data = false, .obfuscate = false}};
        BOOST_REQUIRE(db.Read(index_util::DBHeightKey{tip->nHeight}, valid_dbval));
        MuHash3072 empty_muhash;
        empty_muhash.Finalize(valid_dbval.muhash);
        db.Write(uint8_t{'M'}, empty_muhash);
        db.Write(uint8_t{'B'}, CBlockLocator{std::vector<uint256>{tip->GetBlockHash()}});
    }
    const auto expect_corrupt_flows_rejected = [&](const TestDBVal& corrupted_value) {
        {
            CDBWrapper db{DBParams{.path = db_path, .cache_bytes = 1_MiB, .memory_only = false, .wipe_data = false, .obfuscate = false}};
            const index_util::DBHeightKey key{tip->nHeight};
            db.Write(key, corrupted_value);
            TestDBVal readback;
            BOOST_REQUIRE(db.Read(key, readback));
            BOOST_CHECK(readback.total_prevout_spent_amount == corrupted_value.total_prevout_spent_amount);
            BOOST_CHECK(readback.total_new_outputs_ex_coinbase_amount == corrupted_value.total_new_outputs_ex_coinbase_amount);
            BOOST_CHECK(readback.total_coinbase_amount == corrupted_value.total_coinbase_amount);
        }
        CoinStatsIndex corrupted_index{interfaces::MakeChain(m_node), 1_MiB, false};
        BOOST_CHECK(!corrupted_index.Init());
    };

    const uint256 max_wide_value{ArithToUint256(~arith_uint256{0})};
    TestDBVal available_overflow{valid_dbval};
    available_overflow.total_prevout_spent_amount = max_wide_value;
    available_overflow.total_subsidy = 1;
    expect_corrupt_flows_rejected(available_overflow);

    TestDBVal accounted_overflow{valid_dbval};
    accounted_overflow.total_new_outputs_ex_coinbase_amount = max_wide_value;
    accounted_overflow.total_coinbase_amount = ArithToUint256(arith_uint256{1});
    expect_corrupt_flows_rejected(accounted_overflow);
}

BOOST_AUTO_TEST_SUITE_END()
