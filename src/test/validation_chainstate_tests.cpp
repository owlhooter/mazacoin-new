// Copyright (c) 2020-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
#include <chain.h>
#include <chainparams.h>
#include <addresstype.h>
#include <coins.h>
#include <consensus/amount.h>
#include <consensus/maza_amount.h>
#include <consensus/validation.h>
#include <node/blockstorage.h>
#include <node/kernel_notifications.h>
#include <node/miner.h>
#include <key.h>
#include <pow.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <random.h>
#include <script/script.h>
#include <sync.h>
#include <test/util/chainstate.h>
#include <test/util/coins.h>
#include <test/util/common.h>
#include <test/util/setup_common.h>
#include <test/util/transaction_utils.h>
#include <tinyformat.h>
#include <txmempool.h>
#include <uint256.h>
#include <util/check.h>
#include <util/chaintype.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <memory>
#include <optional>
#include <utility>
#include <vector>

class CTxMemPool;

struct MazaMempoolConsistencySetup : TestChain100Setup {
    MazaMempoolConsistencySetup()
        : TestChain100Setup{ChainType::REGTEST, {}}
    {
    }
};

BOOST_FIXTURE_TEST_SUITE(validation_chainstate_tests, ChainTestingSetup)

//! Test resizing coins-related Chainstate caches during runtime.
//!
BOOST_AUTO_TEST_CASE(validation_chainstate_resize_caches)
{
    ChainstateManager& manager = *Assert(m_node.chainman);
    CTxMemPool& mempool = *Assert(m_node.mempool);
    Chainstate& c1 = WITH_LOCK(cs_main, return manager.InitializeChainstate(&mempool));
    c1.InitCoinsDB(
        /*cache_size_bytes=*/8_MiB, /*in_memory=*/true, /*should_wipe=*/false);
    WITH_LOCK(::cs_main, c1.InitCoinsCache(8_MiB));
    BOOST_REQUIRE(manager.LoadGenesisBlock()); // Need at least one block loaded to be able to flush caches

    // Add a coin to the in-memory cache, upsize once, then downsize.
    {
        LOCK(::cs_main);
        const auto outpoint = AddTestCoin(m_rng, c1.CoinsTip());

        // Set a meaningless bestblock value in the coinsview cache - otherwise we won't
        // flush during ResizecoinsCaches() and will subsequently hit an assertion.
        c1.CoinsTip().SetBestBlock(m_rng.rand256());

        BOOST_CHECK(c1.CoinsTip().HaveCoinInCache(outpoint));

        c1.ResizeCoinsCaches(
            16_MiB, // upsizing the coinsview cache
            4_MiB // downsizing the coinsdb cache
        );

        // View should still have the coin cached, since we haven't destructed the cache on upsize.
        BOOST_CHECK(c1.CoinsTip().HaveCoinInCache(outpoint));

        c1.ResizeCoinsCaches(
            4_MiB, // downsizing the coinsview cache
            8_MiB // upsizing the coinsdb cache
        );

        // The view cache should be empty since we had to destruct to downsize.
        BOOST_CHECK(!c1.CoinsTip().HaveCoinInCache(outpoint));
    }
}

BOOST_FIXTURE_TEST_CASE(connect_tip_does_not_cache_inputs_on_failed_connect, TestChain100Setup)
{
    Chainstate& chainstate{Assert(m_node.chainman)->ActiveChainstate()};

    COutPoint outpoint;
    {
        LOCK(cs_main);
        outpoint = AddTestCoin(m_rng, chainstate.CoinsTip());
        chainstate.CoinsTip().Flush(/*reallocate_cache=*/false);
    }

    CMutableTransaction tx;
    tx.vin.emplace_back(outpoint);
    tx.vout.emplace_back(MAX_MONEY, CScript{} << OP_TRUE);

    const auto tip{WITH_LOCK(cs_main, return chainstate.m_chain.Tip()->GetBlockHash())};
    const CBlock block{CreateBlock({tx}, CScript{} << OP_TRUE)};
    BOOST_CHECK(Assert(m_node.chainman)->ProcessNewBlock(std::make_shared<CBlock>(block), true, true, nullptr));

    LOCK(cs_main);
    BOOST_CHECK_EQUAL(tip, chainstate.m_chain.Tip()->GetBlockHash()); // block rejected
    BOOST_CHECK(!chainstate.CoinsTip().HaveCoinInCache(outpoint));    // input not cached
}

BOOST_FIXTURE_TEST_CASE(maza_high_value_output_connects_through_active_chainstate, TestChain100Setup)
{
    Chainstate& chainstate{Assert(m_node.chainman)->ActiveChainstate()};
    COutPoint outpoint;
    {
        LOCK(cs_main);
        outpoint = AddTestCoin(m_rng, chainstate.CoinsTip());
        Coin coin{CTxOut{30'000'000 * COIN, CScript{} << OP_TRUE}, /*nHeight=*/1, /*fCoinBase=*/false};
        chainstate.CoinsTip().AddCoin(outpoint, std::move(coin), /*possible_overwrite=*/true);
        chainstate.CoinsTip().Flush(/*reallocate_cache=*/false);
    }

    CMutableTransaction tx;
    tx.vin.emplace_back(outpoint);
    tx.vout.emplace_back(30'000'000 * COIN - 1000, CScript{} << OP_TRUE);
    const CTransactionRef tx_ref{MakeTransactionRef(tx)};
    const auto tip_before{WITH_LOCK(cs_main, return chainstate.m_chain.Tip()->GetBlockHash())};
    CBlock block{CreateBlock({tx}, CScript{} << OP_TRUE)};

    BOOST_REQUIRE(Assert(m_node.chainman)->ProcessNewBlock(std::make_shared<CBlock>(block), true, true, nullptr));

    LOCK(cs_main);
    BOOST_CHECK_GT(tx_ref->vout.front().nValue, MAX_MONEY);
    BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() != tip_before);
    BOOST_CHECK(!chainstate.CoinsTip().HaveCoin(outpoint));
}

BOOST_FIXTURE_TEST_CASE(maza_max_value_output_connects_through_active_chainstate, TestChain100Setup)
{
    Chainstate& chainstate{Assert(m_node.chainman)->ActiveChainstate()};
    const CAmount max_money{m_node.chainman->GetConsensus().max_money};
    constexpr CAmount FEE{0};
    COutPoint outpoint;
    {
        LOCK(cs_main);
        outpoint = AddTestCoin(m_rng, chainstate.CoinsTip());
        Coin coin{CTxOut{max_money, CScript{} << OP_TRUE}, /*nHeight=*/1, /*fCoinBase=*/false};
        chainstate.CoinsTip().AddCoin(outpoint, std::move(coin), /*possible_overwrite=*/true);
        chainstate.CoinsTip().Flush(/*reallocate_cache=*/false);
    }

    CMutableTransaction tx;
    tx.vin.emplace_back(outpoint);
    tx.vout.emplace_back(max_money - FEE, CScript{} << OP_TRUE);
    const CTransactionRef tx_ref{MakeTransactionRef(tx)};
    const auto tip_before{WITH_LOCK(cs_main, return chainstate.m_chain.Tip()->GetBlockHash())};
    CBlock block{CreateBlock({tx}, CScript{} << OP_TRUE)};

    BOOST_REQUIRE(Assert(m_node.chainman)->ProcessNewBlock(std::make_shared<CBlock>(block), true, true, nullptr));

    LOCK(cs_main);
    BOOST_CHECK_EQUAL(tx_ref->vout.front().nValue, max_money - FEE);
    BOOST_CHECK_GT(tx_ref->vout.front().nValue, MAX_MONEY);
    BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() != tip_before);
    BOOST_CHECK(!chainstate.CoinsTip().HaveCoin(outpoint));

    const COutPoint created_outpoint{tx_ref->GetHash(), /*n=*/0};
    chainstate.CoinsTip().Flush(/*reallocate_cache=*/false);
    chainstate.CoinsTip().Uncache(created_outpoint);
    const std::optional<Coin> persisted_coin{chainstate.CoinsTip().GetCoin(created_outpoint)};
    BOOST_REQUIRE(persisted_coin);
    BOOST_CHECK_EQUAL(persisted_coin->out.nValue, max_money - FEE);
}

BOOST_FIXTURE_TEST_CASE(maza_max_reward_coinbase_connects_with_high_fee, TestChain100Setup)
{
    Chainstate& chainstate{Assert(m_node.chainman)->ActiveChainstate()};
    const CAmount max_money{m_node.chainman->GetConsensus().max_money};
    const CScript script_pub_key{CScript{} << OP_TRUE};
    const CBlock template_block{CreateBlock({}, script_pub_key)};
    const CAmount subsidy{template_block.vtx.front()->vout.front().nValue};
    BOOST_REQUIRE_GT(subsidy, 0);
    BOOST_REQUIRE_LT(subsidy, max_money);
    const CAmount fees{max_money};
    BOOST_REQUIRE_GT(fees, MAX_MONEY);
    const int block_height{WITH_LOCK(cs_main, return chainstate.m_chain.Height() + 1)};
    BOOST_CHECK_GT(GetMazaBlockReward(block_height, fees,
                                      m_node.chainman->GetConsensus(), /*hive_bonus=*/false), max_money);

    COutPoint outpoint;
    {
        LOCK(cs_main);
        outpoint = AddTestCoin(m_rng, chainstate.CoinsTip());
        Coin coin{CTxOut{max_money, script_pub_key}, /*nHeight=*/1, /*fCoinBase=*/false};
        chainstate.CoinsTip().AddCoin(outpoint, std::move(coin), /*possible_overwrite=*/true);
        chainstate.CoinsTip().Flush(/*reallocate_cache=*/false);
    }

    CMutableTransaction tx;
    tx.vin.emplace_back(outpoint);
    tx.vout.emplace_back(0, script_pub_key);
    CBlock block{CreateBlock({tx}, script_pub_key)};
    CMutableTransaction coinbase{*block.vtx.front()};
    coinbase.vout.front().nValue = max_money;
    block.vtx.front() = MakeTransactionRef(coinbase);
    node::RegenerateCommitments(block, *Assert(m_node.chainman));
    block.nNonce = 0;
    while (!CheckProofOfWork(block.GetHash(), block.nBits, m_node.chainman->GetConsensus())) ++block.nNonce;

    BOOST_REQUIRE(Assert(m_node.chainman)->ProcessNewBlock(std::make_shared<CBlock>(block), true, true, nullptr));

    LOCK(cs_main);
    const COutPoint coinbase_outpoint{block.vtx.front()->GetHash(), /*n=*/0};
    const std::optional<Coin> coinbase_coin{chainstate.CoinsTip().GetCoin(coinbase_outpoint)};
    BOOST_REQUIRE(coinbase_coin);
    BOOST_CHECK_EQUAL(coinbase_coin->out.nValue, max_money);
    BOOST_CHECK(coinbase_coin->IsCoinBase());
    BOOST_CHECK(!chainstate.CoinsTip().HaveCoin(outpoint));
}

BOOST_FIXTURE_TEST_CASE(maza_over_max_coinbase_rejected_with_high_fee, TestChain100Setup)
{
    Chainstate& chainstate{Assert(m_node.chainman)->ActiveChainstate()};
    const CAmount max_money{m_node.chainman->GetConsensus().max_money};
    const CScript script_pub_key{CScript{} << OP_TRUE};
    COutPoint outpoint;
    {
        LOCK(cs_main);
        outpoint = AddTestCoin(m_rng, chainstate.CoinsTip());
        Coin coin{CTxOut{max_money, script_pub_key}, /*nHeight=*/1, /*fCoinBase=*/false};
        chainstate.CoinsTip().AddCoin(outpoint, std::move(coin), /*possible_overwrite=*/true);
        chainstate.CoinsTip().Flush(/*reallocate_cache=*/false);
    }

    CMutableTransaction tx;
    tx.vin.emplace_back(outpoint);
    tx.vout.emplace_back(1, script_pub_key);
    CBlock block{CreateBlock({tx}, script_pub_key)};
    CMutableTransaction coinbase{*block.vtx.front()};
    coinbase.vout.front().nValue = max_money + 1;
    block.vtx.front() = MakeTransactionRef(coinbase);
    node::RegenerateCommitments(block, *Assert(m_node.chainman));
    block.nNonce = 0;
    while (!CheckProofOfWork(block.GetHash(), block.nBits, m_node.chainman->GetConsensus())) ++block.nNonce;
    const auto tip_before{WITH_LOCK(cs_main, return chainstate.m_chain.Tip()->GetBlockHash())};

    BlockValidationState state;
    BOOST_CHECK(!Assert(m_node.chainman)->ProcessNewBlock(
        std::make_shared<CBlock>(block), true, true, nullptr, &state));
    BOOST_CHECK(state.IsInvalid());
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-vout-toolarge");

    LOCK(cs_main);
    BOOST_CHECK_EQUAL(chainstate.m_chain.Tip()->GetBlockHash(), tip_before);
    BOOST_CHECK(chainstate.CoinsTip().HaveCoin(outpoint));
}

BOOST_FIXTURE_TEST_CASE(maza_accumulated_high_fees_rejected_at_money_limit, TestChain100Setup)
{
    Chainstate& chainstate{Assert(m_node.chainman)->ActiveChainstate()};
    const CAmount max_money{m_node.chainman->GetConsensus().max_money};
    const CScript script_pub_key{CScript{} << OP_TRUE};
    std::array<COutPoint, 2> outpoints;
    {
        LOCK(cs_main);
        for (COutPoint& outpoint : outpoints) {
            outpoint = AddTestCoin(m_rng, chainstate.CoinsTip());
            Coin coin{CTxOut{max_money, script_pub_key}, /*nHeight=*/1, /*fCoinBase=*/false};
            chainstate.CoinsTip().AddCoin(outpoint, std::move(coin), /*possible_overwrite=*/true);
        }
        chainstate.CoinsTip().Flush(/*reallocate_cache=*/false);
    }

    std::vector<CMutableTransaction> txs;
    for (const COutPoint& outpoint : outpoints) {
        CMutableTransaction tx;
        tx.vin.emplace_back(outpoint);
        tx.vout.emplace_back(1, script_pub_key);
        txs.push_back(std::move(tx));
    }
    const CBlock block{CreateBlock(txs, script_pub_key)};
    const auto tip_before{WITH_LOCK(cs_main, return chainstate.m_chain.Tip()->GetBlockHash())};

    const BlockValidationState state{TestBlockValidity(
        chainstate, block, /*check_pow=*/true, /*check_merkle_root=*/true)};
    BOOST_CHECK(state.IsInvalid());
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-accumulated-fee-outofrange");

    LOCK(cs_main);
    BOOST_CHECK_EQUAL(chainstate.m_chain.Tip()->GetBlockHash(), tip_before);
    for (const COutPoint& outpoint : outpoints) BOOST_CHECK(chainstate.CoinsTip().HaveCoin(outpoint));
}

BOOST_FIXTURE_TEST_CASE(maza_aggregate_input_value_rejected_through_block_validation, TestChain100Setup)
{
    Chainstate& chainstate{Assert(m_node.chainman)->ActiveChainstate()};
    const CAmount max_money{m_node.chainman->GetConsensus().max_money};
    const CAmount input_value{max_money / 2 + 1};
    const CScript script_pub_key{CScript{} << OP_TRUE};
    std::array<COutPoint, 2> outpoints;
    {
        LOCK(cs_main);
        for (COutPoint& outpoint : outpoints) {
            outpoint = AddTestCoin(m_rng, chainstate.CoinsTip());
            Coin coin{CTxOut{input_value, script_pub_key}, /*nHeight=*/1, /*fCoinBase=*/false};
            chainstate.CoinsTip().AddCoin(outpoint, std::move(coin), /*possible_overwrite=*/true);
        }
        chainstate.CoinsTip().Flush(/*reallocate_cache=*/false);
    }

    CMutableTransaction tx;
    for (const COutPoint& outpoint : outpoints) tx.vin.emplace_back(outpoint);
    tx.vout.emplace_back(1, script_pub_key);
    const CBlock block{CreateBlock({tx}, script_pub_key)};
    const auto tip_before{WITH_LOCK(cs_main, return chainstate.m_chain.Tip()->GetBlockHash())};
    const BlockValidationState state{TestBlockValidity(
        chainstate, block, /*check_pow=*/true, /*check_merkle_root=*/true)};
    BOOST_CHECK(state.IsInvalid());
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-inputvalues-outofrange");

    LOCK(cs_main);
    BOOST_CHECK_EQUAL(chainstate.m_chain.Tip()->GetBlockHash(), tip_before);
    for (const COutPoint& outpoint : outpoints) BOOST_CHECK(chainstate.CoinsTip().HaveCoin(outpoint));
}

BOOST_FIXTURE_TEST_CASE(maza_aggregate_input_value_at_money_limit_accepted, TestChain100Setup)
{
    Chainstate& chainstate{Assert(m_node.chainman)->ActiveChainstate()};
    const CAmount max_money{m_node.chainman->GetConsensus().max_money};
    const CAmount input_value{max_money / 2};
    const CScript script_pub_key{CScript{} << OP_TRUE};
    std::array<COutPoint, 2> outpoints;
    {
        LOCK(cs_main);
        for (COutPoint& outpoint : outpoints) {
            outpoint = AddTestCoin(m_rng, chainstate.CoinsTip());
            Coin coin{CTxOut{input_value, script_pub_key}, /*nHeight=*/1, /*fCoinBase=*/false};
            chainstate.CoinsTip().AddCoin(outpoint, std::move(coin), /*possible_overwrite=*/true);
        }
        chainstate.CoinsTip().Flush(/*reallocate_cache=*/false);
    }

    CMutableTransaction tx;
    for (const COutPoint& outpoint : outpoints) tx.vin.emplace_back(outpoint);
    tx.vout.emplace_back(1, script_pub_key);
    const CBlock block{CreateBlock({tx}, script_pub_key)};
    const auto tip_before{WITH_LOCK(cs_main, return chainstate.m_chain.Tip()->GetBlockHash())};
    const BlockValidationState state{TestBlockValidity(
        chainstate, block, /*check_pow=*/true, /*check_merkle_root=*/true)};
    BOOST_REQUIRE_MESSAGE(state.IsValid(), state.ToString());

    BOOST_REQUIRE(Assert(m_node.chainman)->ProcessNewBlock(std::make_shared<CBlock>(block), true, true, nullptr));
    LOCK(cs_main);
    BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() != tip_before);
    for (const COutPoint& outpoint : outpoints) BOOST_CHECK(!chainstate.CoinsTip().HaveCoin(outpoint));
    BOOST_CHECK(chainstate.CoinsTip().HaveCoin(COutPoint{tx.GetHash(), 0}));
}

BOOST_FIXTURE_TEST_CASE(maza_over_max_transaction_output_rejected_in_block, TestChain100Setup)
{
    Chainstate& chainstate{Assert(m_node.chainman)->ActiveChainstate()};
    const CAmount max_money{m_node.chainman->GetConsensus().max_money};
    const CScript script_pub_key{CScript{} << OP_TRUE};
    COutPoint outpoint;
    {
        LOCK(cs_main);
        outpoint = AddTestCoin(m_rng, chainstate.CoinsTip());
        Coin coin{CTxOut{max_money, script_pub_key}, /*nHeight=*/1, /*fCoinBase=*/false};
        chainstate.CoinsTip().AddCoin(outpoint, std::move(coin), /*possible_overwrite=*/true);
        chainstate.CoinsTip().Flush(/*reallocate_cache=*/false);
    }

    CMutableTransaction tx;
    tx.vin.emplace_back(outpoint);
    tx.vout.emplace_back(max_money + 1, script_pub_key);
    const CBlock block{CreateBlock({tx}, script_pub_key)};
    const auto tip_before{WITH_LOCK(cs_main, return chainstate.m_chain.Tip()->GetBlockHash())};
    const BlockValidationState state{TestBlockValidity(
        chainstate, block, /*check_pow=*/true, /*check_merkle_root=*/true)};
    BOOST_CHECK(state.IsInvalid());
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-vout-toolarge");

    LOCK(cs_main);
    BOOST_CHECK_EQUAL(chainstate.m_chain.Tip()->GetBlockHash(), tip_before);
    BOOST_CHECK(chainstate.CoinsTip().HaveCoin(outpoint));
}

BOOST_FIXTURE_TEST_CASE(maza_aggregate_transaction_outputs_rejected_in_block, TestChain100Setup)
{
    Chainstate& chainstate{Assert(m_node.chainman)->ActiveChainstate()};
    const CAmount max_money{m_node.chainman->GetConsensus().max_money};
    const CScript script_pub_key{CScript{} << OP_TRUE};
    COutPoint outpoint;
    {
        LOCK(cs_main);
        outpoint = AddTestCoin(m_rng, chainstate.CoinsTip());
        Coin coin{CTxOut{max_money, script_pub_key}, /*nHeight=*/1, /*fCoinBase=*/false};
        chainstate.CoinsTip().AddCoin(outpoint, std::move(coin), /*possible_overwrite=*/true);
        chainstate.CoinsTip().Flush(/*reallocate_cache=*/false);
    }

    CMutableTransaction tx;
    tx.vin.emplace_back(outpoint);
    tx.vout.emplace_back(max_money / 2, script_pub_key);
    tx.vout.emplace_back(max_money / 2 + 1, script_pub_key);
    const CBlock block{CreateBlock({tx}, script_pub_key)};
    const auto tip_before{WITH_LOCK(cs_main, return chainstate.m_chain.Tip()->GetBlockHash())};
    const BlockValidationState state{TestBlockValidity(
        chainstate, block, /*check_pow=*/true, /*check_merkle_root=*/true)};
    BOOST_CHECK(state.IsInvalid());
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-txouttotal-toolarge");

    LOCK(cs_main);
    BOOST_CHECK_EQUAL(chainstate.m_chain.Tip()->GetBlockHash(), tip_before);
    BOOST_CHECK(chainstate.CoinsTip().HaveCoin(outpoint));
}

BOOST_FIXTURE_TEST_CASE(maza_aggregate_transaction_outputs_at_money_limit_accepted, TestChain100Setup)
{
    Chainstate& chainstate{Assert(m_node.chainman)->ActiveChainstate()};
    const CAmount max_money{m_node.chainman->GetConsensus().max_money};
    const CAmount output_value{max_money / 2};
    const CScript script_pub_key{CScript{} << OP_TRUE};
    COutPoint outpoint;
    {
        LOCK(cs_main);
        outpoint = AddTestCoin(m_rng, chainstate.CoinsTip());
        Coin coin{CTxOut{max_money, script_pub_key}, /*nHeight=*/1, /*fCoinBase=*/false};
        chainstate.CoinsTip().AddCoin(outpoint, std::move(coin), /*possible_overwrite=*/true);
        chainstate.CoinsTip().Flush(/*reallocate_cache=*/false);
    }

    CMutableTransaction tx;
    tx.vin.emplace_back(outpoint);
    tx.vout.emplace_back(output_value, script_pub_key);
    tx.vout.emplace_back(output_value, script_pub_key);
    BOOST_REQUIRE_EQUAL(tx.vout[0].nValue + tx.vout[1].nValue, max_money);
    const CBlock block{CreateBlock({tx}, script_pub_key)};
    const auto tip_before{WITH_LOCK(cs_main, return chainstate.m_chain.Tip()->GetBlockHash())};
    const BlockValidationState state{TestBlockValidity(
        chainstate, block, /*check_pow=*/true, /*check_merkle_root=*/true)};
    BOOST_REQUIRE_MESSAGE(state.IsValid(), state.ToString());

    BOOST_REQUIRE(Assert(m_node.chainman)->ProcessNewBlock(std::make_shared<CBlock>(block), true, true, nullptr));
    LOCK(cs_main);
    BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() != tip_before);
    BOOST_CHECK(!chainstate.CoinsTip().HaveCoin(outpoint));
    BOOST_CHECK(chainstate.CoinsTip().HaveCoin(COutPoint{tx.GetHash(), 0}));
    BOOST_CHECK(chainstate.CoinsTip().HaveCoin(COutPoint{tx.GetHash(), 1}));
}

BOOST_FIXTURE_TEST_CASE(maza_accumulated_high_fees_at_money_limit_accepted, TestChain100Setup)
{
    Chainstate& chainstate{Assert(m_node.chainman)->ActiveChainstate()};
    const CAmount max_money{m_node.chainman->GetConsensus().max_money};
    const CScript script_pub_key{CScript{} << OP_TRUE};
    std::array<COutPoint, 2> outpoints;
    {
        LOCK(cs_main);
        for (COutPoint& outpoint : outpoints) {
            outpoint = AddTestCoin(m_rng, chainstate.CoinsTip());
            Coin coin{CTxOut{max_money, script_pub_key}, /*nHeight=*/1, /*fCoinBase=*/false};
            chainstate.CoinsTip().AddCoin(outpoint, std::move(coin), /*possible_overwrite=*/true);
        }
        chainstate.CoinsTip().Flush(/*reallocate_cache=*/false);
    }

    const CAmount first_output{max_money / 2};
    const CAmount second_output{max_money - first_output};
    BOOST_REQUIRE_EQUAL((max_money - first_output) + (max_money - second_output), max_money);
    std::vector<CMutableTransaction> txs;
    for (const auto& [outpoint, output] : {std::pair{outpoints[0], first_output},
                                           std::pair{outpoints[1], second_output}}) {
        CMutableTransaction tx;
        tx.vin.emplace_back(outpoint);
        tx.vout.emplace_back(output, script_pub_key);
        txs.push_back(std::move(tx));
    }
    const CBlock block{CreateBlock(txs, script_pub_key)};
    const auto tip_before{WITH_LOCK(cs_main, return chainstate.m_chain.Tip()->GetBlockHash())};
    const BlockValidationState state{TestBlockValidity(
        chainstate, block, /*check_pow=*/true, /*check_merkle_root=*/true)};
    BOOST_REQUIRE_MESSAGE(state.IsValid(), state.ToString());

    BOOST_REQUIRE(Assert(m_node.chainman)->ProcessNewBlock(std::make_shared<CBlock>(block), true, true, nullptr));
    LOCK(cs_main);
    BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() != tip_before);
    for (const COutPoint& outpoint : outpoints) BOOST_CHECK(!chainstate.CoinsTip().HaveCoin(outpoint));
}

BOOST_FIXTURE_TEST_CASE(maza_high_value_output_enters_mempool, MazaMempoolConsistencySetup)
{
    Chainstate& chainstate{Assert(m_node.chainman)->ActiveChainstate()};
    FillableSigningProvider keystore;
    CKey key;
    key.MakeNewKey(/*fCompressed=*/true);
    BOOST_REQUIRE(keystore.AddKey(key));
    const CScript script_pub_key{CScript{} << key.GetPubKey() << OP_CHECKSIG};
    COutPoint outpoint;
    {
        LOCK(cs_main);
        outpoint = AddTestCoin(m_rng, chainstate.CoinsTip());
        Coin coin{CTxOut{30'000'000 * COIN, script_pub_key}, /*nHeight=*/1, /*fCoinBase=*/false};
        chainstate.CoinsTip().AddCoin(outpoint, std::move(coin), /*possible_overwrite=*/true);
        chainstate.CoinsTip().Flush(/*reallocate_cache=*/false);
    }

    CMutableTransaction tx;
    tx.vin.emplace_back(outpoint);
    tx.vout.emplace_back(30'000'000 * COIN - 10'000, GetScriptForDestination(PKHash{uint160{}}));
    SignatureData sig_data;
    BOOST_REQUIRE(SignSignature(keystore, script_pub_key, tx, /*nIn=*/0, 30'000'000 * COIN, SIGHASH_ALL, sig_data));
    const CTransactionRef tx_ref{MakeTransactionRef(tx)};

    const MempoolAcceptResult result{WITH_LOCK(cs_main, return m_node.chainman->ProcessTransaction(tx_ref))};
    BOOST_CHECK_MESSAGE(result.m_result_type == MempoolAcceptResult::ResultType::VALID,
                        strprintf("%s (mempool result %i)", result.m_state.ToString(), static_cast<int>(result.m_result_type)));
    BOOST_CHECK_GT(tx_ref->vout.front().nValue, MAX_MONEY);
    BOOST_CHECK(m_node.mempool->exists(tx_ref->GetHash()));
    {
        LOCK(cs_main);
        BOOST_REQUIRE(m_node.chainman->GetParams().DefaultConsistencyChecks());
        m_node.mempool->check(chainstate.CoinsTip(), chainstate.m_chain.Height() + 1,
                              m_node.chainman->GetConsensus().max_money);
    }
}

BOOST_FIXTURE_TEST_CASE(maza_max_value_output_enters_mempool, TestChain100Setup)
{
    Chainstate& chainstate{Assert(m_node.chainman)->ActiveChainstate()};
    const CAmount max_money{m_node.chainman->GetConsensus().max_money};
    constexpr CAmount FEE{10'000};

    FillableSigningProvider keystore;
    CKey key;
    key.MakeNewKey(/*fCompressed=*/true);
    BOOST_REQUIRE(keystore.AddKey(key));
    const CScript script_pub_key{CScript{} << key.GetPubKey() << OP_CHECKSIG};
    COutPoint outpoint;
    {
        LOCK(cs_main);
        outpoint = AddTestCoin(m_rng, chainstate.CoinsTip());
        Coin coin{CTxOut{max_money, script_pub_key}, /*nHeight=*/1, /*fCoinBase=*/false};
        chainstate.CoinsTip().AddCoin(outpoint, std::move(coin), /*possible_overwrite=*/true);
        chainstate.CoinsTip().Flush(/*reallocate_cache=*/false);
    }

    CMutableTransaction tx;
    tx.vin.emplace_back(outpoint);
    tx.vout.emplace_back(max_money - FEE, GetScriptForDestination(PKHash{uint160{}}));
    SignatureData sig_data;
    BOOST_REQUIRE(SignSignature(keystore, script_pub_key, tx, /*nIn=*/0, max_money, SIGHASH_ALL, sig_data));
    const CTransactionRef tx_ref{MakeTransactionRef(tx)};

    const MempoolAcceptResult result{WITH_LOCK(cs_main, return m_node.chainman->ProcessTransaction(tx_ref))};
    BOOST_CHECK_MESSAGE(result.m_result_type == MempoolAcceptResult::ResultType::VALID,
                        strprintf("%s (mempool result %i)", result.m_state.ToString(), static_cast<int>(result.m_result_type)));
    BOOST_CHECK_EQUAL(tx_ref->vout.front().nValue, max_money - FEE);
    BOOST_CHECK_GT(tx_ref->vout.front().nValue, MAX_MONEY);
    BOOST_CHECK(m_node.mempool->exists(tx_ref->GetHash()));
}

BOOST_FIXTURE_TEST_CASE(maza_aggregate_high_value_outputs_enter_mempool, TestChain100Setup)
{
    Chainstate& chainstate{Assert(m_node.chainman)->ActiveChainstate()};
    const CAmount max_money{m_node.chainman->GetConsensus().max_money};
    constexpr CAmount FEE{10'000};
    FillableSigningProvider keystore;
    CKey key;
    key.MakeNewKey(/*fCompressed=*/true);
    BOOST_REQUIRE(keystore.AddKey(key));
    const CScript script_pub_key{CScript{} << key.GetPubKey() << OP_CHECKSIG};
    COutPoint outpoint;
    {
        LOCK(cs_main);
        outpoint = AddTestCoin(m_rng, chainstate.CoinsTip());
        Coin coin{CTxOut{max_money, script_pub_key}, /*nHeight=*/1, /*fCoinBase=*/false};
        chainstate.CoinsTip().AddCoin(outpoint, std::move(coin), /*possible_overwrite=*/true);
        chainstate.CoinsTip().Flush(/*reallocate_cache=*/false);
    }

    CMutableTransaction tx;
    tx.vin.emplace_back(outpoint);
    tx.vout.emplace_back(max_money / 2, GetScriptForDestination(PKHash{uint160{}}));
    tx.vout.emplace_back(max_money / 2 - FEE, GetScriptForDestination(PKHash{uint160{}}));
    BOOST_REQUIRE_EQUAL(tx.vout[0].nValue + tx.vout[1].nValue, max_money - FEE);
    SignatureData sig_data;
    BOOST_REQUIRE(SignSignature(keystore, script_pub_key, tx, /*nIn=*/0, max_money, SIGHASH_ALL, sig_data));
    const CTransactionRef tx_ref{MakeTransactionRef(tx)};

    const MempoolAcceptResult result{WITH_LOCK(cs_main, return m_node.chainman->ProcessTransaction(tx_ref))};
    BOOST_CHECK_MESSAGE(result.m_result_type == MempoolAcceptResult::ResultType::VALID,
                        strprintf("%s (mempool result %i)", result.m_state.ToString(), static_cast<int>(result.m_result_type)));
    BOOST_CHECK_GT(tx_ref->vout[0].nValue, MAX_MONEY);
    BOOST_CHECK_GT(tx_ref->vout[1].nValue, MAX_MONEY);
    BOOST_CHECK(m_node.mempool->exists(tx_ref->GetHash()));
}

BOOST_FIXTURE_TEST_CASE(maza_over_limit_aggregate_outputs_rejected_from_mempool, TestChain100Setup)
{
    Chainstate& chainstate{Assert(m_node.chainman)->ActiveChainstate()};
    const CAmount max_money{m_node.chainman->GetConsensus().max_money};
    FillableSigningProvider keystore;
    CKey key;
    key.MakeNewKey(/*fCompressed=*/true);
    BOOST_REQUIRE(keystore.AddKey(key));
    const CScript script_pub_key{CScript{} << key.GetPubKey() << OP_CHECKSIG};
    COutPoint outpoint;
    {
        LOCK(cs_main);
        outpoint = AddTestCoin(m_rng, chainstate.CoinsTip());
        Coin coin{CTxOut{max_money, script_pub_key}, /*nHeight=*/1, /*fCoinBase=*/false};
        chainstate.CoinsTip().AddCoin(outpoint, std::move(coin), /*possible_overwrite=*/true);
        chainstate.CoinsTip().Flush(/*reallocate_cache=*/false);
    }

    CMutableTransaction tx;
    tx.vin.emplace_back(outpoint);
    tx.vout.emplace_back(max_money / 2, GetScriptForDestination(PKHash{uint160{}}));
    tx.vout.emplace_back(max_money / 2 + 1, GetScriptForDestination(PKHash{uint160{}}));
    SignatureData sig_data;
    BOOST_REQUIRE(SignSignature(keystore, script_pub_key, tx, /*nIn=*/0, max_money, SIGHASH_ALL, sig_data));
    const CTransactionRef tx_ref{MakeTransactionRef(tx)};

    const MempoolAcceptResult result{WITH_LOCK(cs_main, return m_node.chainman->ProcessTransaction(tx_ref))};
    BOOST_CHECK(result.m_result_type == MempoolAcceptResult::ResultType::INVALID);
    BOOST_CHECK_EQUAL(result.m_state.GetRejectReason(), "bad-txns-txouttotal-toolarge");
    BOOST_CHECK(!m_node.mempool->exists(tx_ref->GetHash()));
}

BOOST_FIXTURE_TEST_CASE(maza_over_limit_aggregate_inputs_rejected_from_mempool, TestChain100Setup)
{
    Chainstate& chainstate{Assert(m_node.chainman)->ActiveChainstate()};
    const CAmount max_money{m_node.chainman->GetConsensus().max_money};
    const CAmount input_value{max_money / 2 + 1};
    FillableSigningProvider keystore;
    CKey key;
    key.MakeNewKey(/*fCompressed=*/true);
    BOOST_REQUIRE(keystore.AddKey(key));
    const CScript script_pub_key{CScript{} << key.GetPubKey() << OP_CHECKSIG};
    std::array<COutPoint, 2> outpoints;
    {
        LOCK(cs_main);
        for (COutPoint& outpoint : outpoints) {
            outpoint = AddTestCoin(m_rng, chainstate.CoinsTip());
            Coin coin{CTxOut{input_value, script_pub_key}, /*nHeight=*/1, /*fCoinBase=*/false};
            chainstate.CoinsTip().AddCoin(outpoint, std::move(coin), /*possible_overwrite=*/true);
        }
        chainstate.CoinsTip().Flush(/*reallocate_cache=*/false);
    }

    CMutableTransaction tx;
    for (const COutPoint& outpoint : outpoints) tx.vin.emplace_back(outpoint);
    tx.vout.emplace_back(1, GetScriptForDestination(PKHash{uint160{}}));
    SignatureData sig_data;
    for (size_t i = 0; i < outpoints.size(); ++i) {
        BOOST_REQUIRE(SignSignature(keystore, script_pub_key, tx, i, input_value, SIGHASH_ALL, sig_data));
    }
    const CTransactionRef tx_ref{MakeTransactionRef(tx)};

    const MempoolAcceptResult result{WITH_LOCK(cs_main, return m_node.chainman->ProcessTransaction(tx_ref))};
    BOOST_CHECK(result.m_result_type == MempoolAcceptResult::ResultType::INVALID);
    BOOST_CHECK_EQUAL(result.m_state.GetRejectReason(), "bad-txns-inputvalues-outofrange");
    BOOST_CHECK(!m_node.mempool->exists(tx_ref->GetHash()));
}

BOOST_FIXTURE_TEST_CASE(maza_aggregate_input_value_at_money_limit_enters_mempool, TestChain100Setup)
{
    Chainstate& chainstate{Assert(m_node.chainman)->ActiveChainstate()};
    const CAmount max_money{m_node.chainman->GetConsensus().max_money};
    const CAmount input_value{max_money / 2};
    constexpr CAmount FEE{10'000};
    FillableSigningProvider keystore;
    CKey key;
    key.MakeNewKey(/*fCompressed=*/true);
    BOOST_REQUIRE(keystore.AddKey(key));
    const CScript script_pub_key{CScript{} << key.GetPubKey() << OP_CHECKSIG};
    std::array<COutPoint, 2> outpoints;
    {
        LOCK(cs_main);
        for (COutPoint& outpoint : outpoints) {
            outpoint = AddTestCoin(m_rng, chainstate.CoinsTip());
            Coin coin{CTxOut{input_value, script_pub_key}, /*nHeight=*/1, /*fCoinBase=*/false};
            chainstate.CoinsTip().AddCoin(outpoint, std::move(coin), /*possible_overwrite=*/true);
        }
        chainstate.CoinsTip().Flush(/*reallocate_cache=*/false);
    }

    CMutableTransaction tx;
    for (const COutPoint& outpoint : outpoints) tx.vin.emplace_back(outpoint);
    tx.vout.emplace_back(max_money - FEE, GetScriptForDestination(PKHash{uint160{}}));
    for (size_t i = 0; i < outpoints.size(); ++i) {
        SignatureData sig_data;
        BOOST_REQUIRE(ProduceSignature(keystore,
                                       MutableTransactionSignatureCreator(tx, i, input_value, {.sighash_type = SIGHASH_ALL}),
                                       script_pub_key, sig_data));
        UpdateInput(tx.vin[i], sig_data);
    }
    const CTransactionRef tx_ref{MakeTransactionRef(tx)};

    const MempoolAcceptResult result{WITH_LOCK(cs_main, return m_node.chainman->ProcessTransaction(tx_ref))};
    BOOST_CHECK_MESSAGE(result.m_result_type == MempoolAcceptResult::ResultType::VALID,
                        strprintf("%s (mempool result %i)", result.m_state.ToString(), static_cast<int>(result.m_result_type)));
    BOOST_CHECK_EQUAL(tx_ref->vout.front().nValue, max_money - FEE);
    BOOST_CHECK_GT(tx_ref->vout.front().nValue, MAX_MONEY);
    BOOST_CHECK(m_node.mempool->exists(tx_ref->GetHash()));
}

//! Test UpdateTip behavior for both active and background chainstates.
//!
//! When run on the background chainstate, UpdateTip should do a subset
//! of what it does for the active chainstate.
BOOST_FIXTURE_TEST_CASE(chainstate_update_tip, MazaSnapshotChain100Setup)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    const auto get_notify_tip{[&]() {
        LOCK(m_node.notifications->m_tip_block_mutex);
        BOOST_REQUIRE(m_node.notifications->TipBlock());
        return *m_node.notifications->TipBlock();
    }};
    uint256 curr_tip = get_notify_tip();

    // Mine 10 more blocks, putting at us height 110 where a valid assumeutxo value can
    // be found.
    mineBlocks(10);

    // After adding some blocks to the tip, best block should have changed.
    BOOST_CHECK(get_notify_tip() != curr_tip);

    // Grab block 1 from disk; we'll add it to the background chain later.
    std::shared_ptr<CBlock> pblockone = std::make_shared<CBlock>();
    {
        LOCK(::cs_main);
        chainman.m_blockman.ReadBlock(*pblockone, *chainman.ActiveChain()[1]);
    }

    BOOST_REQUIRE(CreateAndActivateUTXOSnapshot(
        this, NoMalleation, /*reset_chainstate=*/ true));

    // Ensure our active chain is the snapshot chainstate.
    BOOST_CHECK(WITH_LOCK(::cs_main, return chainman.CurrentChainstate().m_from_snapshot_blockhash));

    curr_tip = get_notify_tip();

    // Mine a new block on top of the activated snapshot chainstate.
    mineBlocks(1);  // Defined in TestChain100Setup.

    // After adding some blocks to the snapshot tip, best block should have changed.
    BOOST_CHECK(get_notify_tip() != curr_tip);

    curr_tip = get_notify_tip();

    Chainstate& background_cs{*Assert(WITH_LOCK(::cs_main, return chainman.HistoricalChainstate()))};

    // Append the first block to the background chain.
    BlockValidationState state;
    CBlockIndex* pindex = nullptr;
    const CChainParams& chainparams = Params();
    bool newblock = false;

    // TODO: much of this is inlined from ProcessNewBlock(); just reuse PNB()
    // once it is changed to support multiple chainstates.
    {
        LOCK(::cs_main);
        bool checked = CheckBlock(*pblockone, state, chainparams.GetConsensus());
        BOOST_CHECK(checked);
        bool accepted = chainman.AcceptBlock(
            pblockone, state, &pindex, true, nullptr, &newblock, true);
        BOOST_CHECK(accepted);
    }

    // UpdateTip is called here
    bool block_added = background_cs.ActivateBestChain(state, pblockone);

    // Ensure tip is as expected
    BOOST_CHECK_EQUAL(background_cs.m_chain.Tip()->GetBlockHash(), pblockone->GetHash());

    // get_notify_tip() should be unchanged after adding a block to the background
    // validation chain.
    BOOST_CHECK(block_added);
    BOOST_CHECK_EQUAL(curr_tip, get_notify_tip());
}

BOOST_AUTO_TEST_SUITE_END()
