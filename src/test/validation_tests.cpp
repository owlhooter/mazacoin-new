// Copyright (c) 2014-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <consensus/amount.h>
#include <consensus/merkle.h>
#include <core_io.h>
#include <hash.h>
#include <net.h>
#include <signet.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <versionbits.h>
#include <validation.h>

#include <limits>
#include <string>
#include <vector>

#include <test/util/chainstate.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(validation_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(maza_hive_live_gate_preserves_chain_proof_domains)
{
    BOOST_CHECK(static_cast<int>(GetMazaHiveProofNetwork(ChainType::MAIN)) == static_cast<int>(maza::HiveProofNetwork::MAINNET));
    BOOST_CHECK(static_cast<int>(GetMazaHiveProofNetwork(ChainType::TESTNET)) == static_cast<int>(maza::HiveProofNetwork::TESTNET));
    BOOST_CHECK(static_cast<int>(GetMazaHiveProofNetwork(ChainType::REGTEST)) == static_cast<int>(maza::HiveProofNetwork::REGTEST));
    BOOST_CHECK(static_cast<int>(GetMazaHiveProofNetwork(ChainType::SIGNET)) == static_cast<int>(maza::HiveProofNetwork::TESTNET));
}

BOOST_AUTO_TEST_CASE(maza_future_timestamp_limit_uses_chain_schedule)
{
    const auto maza{CChainParams::MazaPublic(ChainType::TESTNET)};
    BOOST_CHECK_EQUAL(GetMazaFutureTimeLimitSeconds(*maza, /*minotaurx_active=*/false), MAX_FUTURE_BLOCK_TIME);
    BOOST_CHECK_EQUAL(GetMazaFutureTimeLimitSeconds(*maza, /*minotaurx_active=*/true), 1350);
    BOOST_CHECK_EQUAL(GetMazaFutureTimeLimitSeconds(*CChainParams::MazaPublic(ChainType::MAIN), false), MAX_FUTURE_BLOCK_TIME);
    BOOST_CHECK_EQUAL(GetMazaFutureTimeLimitSeconds(*CChainParams::MazaPublic(ChainType::MAIN), true), 1350);
    BOOST_CHECK_EQUAL(GetMazaFutureTimeLimitSeconds(*CChainParams::Main(), false), MAX_FUTURE_BLOCK_TIME);
    BOOST_CHECK_EQUAL(GetMazaFutureTimeLimitSeconds(*CChainParams::Main(), true), MAX_FUTURE_BLOCK_TIME);
    BOOST_CHECK_EQUAL(GetMazaFutureTimeLimitSeconds(*CChainParams::TestNet(), false), MAX_FUTURE_BLOCK_TIME);
    BOOST_CHECK_EQUAL(GetMazaFutureTimeLimitSeconds(*CChainParams::TestNet(), true), MAX_FUTURE_BLOCK_TIME);
    constexpr int64_t NOW{1'000'000};
    BOOST_CHECK(IsMazaFutureBlockTimeAllowed(*maza, NOW + MAX_FUTURE_BLOCK_TIME, NOW, false));
    BOOST_CHECK(!IsMazaFutureBlockTimeAllowed(*maza, NOW + MAX_FUTURE_BLOCK_TIME + 1, NOW, false));
    // Legacy CheckBlockHeader switches limits from the parent branch's
    // MinotaurX state; candidate timestamp alone must not select the limit.
    BOOST_CHECK(IsMazaFutureBlockTimeAllowed(*maza, NOW + 1351, NOW, false));
    BOOST_CHECK(!IsMazaFutureBlockTimeAllowed(*maza, NOW + 7201, NOW, false));
    BOOST_CHECK(IsMazaFutureBlockTimeAllowed(*maza, NOW + 7200, NOW, false));
    BOOST_CHECK(IsMazaFutureBlockTimeAllowed(*maza, NOW + 1350, NOW, true));
    BOOST_CHECK(!IsMazaFutureBlockTimeAllowed(*maza, NOW + 1351, NOW, true));
}

BOOST_AUTO_TEST_CASE(maza_hive_pruning_retains_full_bct_age_window)
{
    Consensus::Params consensus;
    BOOST_CHECK_EQUAL(GetMinimumBlocksToKeep(consensus), MIN_BLOCKS_TO_KEEP);

    consensus.maza.enabled = true;
    consensus.maza.hive_gate.bee_gestation_blocks = 720;
    consensus.maza.hive_gate.bee_lifespan_blocks = 10080;
    BOOST_CHECK_EQUAL(GetMinimumBlocksToKeep(consensus), 11088);
    BOOST_CHECK_EQUAL(GetMaxPruneHeight(20000, consensus), 8912);
    BOOST_CHECK_EQUAL(GetMaxPruneHeight(11087, consensus), 0);
    BOOST_CHECK_EQUAL(ClampManualPruneHeight(19000, 20000, consensus), 8912);
    BOOST_CHECK_EQUAL(ClampManualPruneHeight(8000, 20000, consensus), 8000);

    consensus.maza.hive_gate.bee_gestation_blocks = 40;
    consensus.maza.hive_gate.bee_lifespan_blocks = 16128;
    BOOST_CHECK_EQUAL(GetMinimumBlocksToKeep(consensus), 16456);
    BOOST_CHECK_EQUAL(GetMaxPruneHeight(20000, consensus), 3544);
    BOOST_CHECK_EQUAL(GetMaxPruneHeight(1000, consensus), 0);
    BOOST_CHECK_EQUAL(ClampManualPruneHeight(19000, 20000, consensus), 3544);
    BOOST_CHECK_EQUAL(ClampManualPruneHeight(200, 1000, consensus), 0);

    consensus.maza.hive_gate.bee_gestation_blocks = -1;
    consensus.maza.hive_gate.bee_lifespan_blocks = -1;
    BOOST_CHECK_EQUAL(GetMinimumBlocksToKeep(consensus), MIN_BLOCKS_TO_KEEP);

    consensus.maza.hive_gate.bee_gestation_blocks = std::numeric_limits<int>::max();
    consensus.maza.hive_gate.bee_lifespan_blocks = std::numeric_limits<int>::max();
    BOOST_CHECK_EQUAL(GetMinimumBlocksToKeep(consensus), std::numeric_limits<int>::max());

    consensus.maza.hive_gate.bee_gestation_blocks = 0;
    consensus.maza.hive_gate.bee_lifespan_blocks = 0;
    BOOST_CHECK_EQUAL(GetMinimumBlocksToKeep(consensus), MIN_BLOCKS_TO_KEEP);
    BOOST_CHECK_EQUAL(GetMaxPruneHeight(std::numeric_limits<int>::max(), consensus),
                       std::numeric_limits<int>::max() - static_cast<int>(MIN_BLOCKS_TO_KEEP));
}

static void TestBlockSubsidyHalvings(const Consensus::Params& consensusParams)
{
    int maxHalvings = 64;
    CAmount nInitialSubsidy = 50 * COIN;

    CAmount nPreviousSubsidy = nInitialSubsidy * 2; // for height == 0
    BOOST_CHECK_EQUAL(nPreviousSubsidy, nInitialSubsidy * 2);
    for (int nHalvings = 0; nHalvings < maxHalvings; nHalvings++) {
        int nHeight = nHalvings * consensusParams.nSubsidyHalvingInterval;
        CAmount nSubsidy = GetBlockSubsidy(nHeight, consensusParams);
        BOOST_CHECK(nSubsidy <= nInitialSubsidy);
        BOOST_CHECK_EQUAL(nSubsidy, nPreviousSubsidy / 2);
        nPreviousSubsidy = nSubsidy;
    }
    BOOST_CHECK_EQUAL(GetBlockSubsidy(maxHalvings * consensusParams.nSubsidyHalvingInterval, consensusParams), 0);
}

static void TestBlockSubsidyHalvings(int nSubsidyHalvingInterval)
{
    Consensus::Params consensusParams;
    consensusParams.nSubsidyHalvingInterval = nSubsidyHalvingInterval;
    TestBlockSubsidyHalvings(consensusParams);
}

BOOST_AUTO_TEST_CASE(block_subsidy_test)
{
    // Testnet4 retains the upstream subsidy schedule; Maza mainnet does not.
    const auto chainParams = CreateChainParams(*m_node.args, ChainType::TESTNET4);
    TestBlockSubsidyHalvings(chainParams->GetConsensus());
    TestBlockSubsidyHalvings(150); // Upstream regtest interval
    TestBlockSubsidyHalvings(1000); // Just another interval
}

BOOST_AUTO_TEST_CASE(subsidy_limit_test)
{
    const auto chainParams = CreateChainParams(*m_node.args, ChainType::TESTNET4);
    CAmount nSum = 0;
    for (int nHeight = 0; nHeight < 14000000; nHeight += 1000) {
        CAmount nSubsidy = GetBlockSubsidy(nHeight, chainParams->GetConsensus());
        BOOST_CHECK(nSubsidy <= 50 * COIN);
        nSum += nSubsidy * 1000;
        BOOST_CHECK(MoneyRange(nSum));
    }
    BOOST_CHECK_EQUAL(nSum, CAmount{2099999997690000});
}

BOOST_AUTO_TEST_CASE(maza_public_base_subsidy)
{
    // Base subsidy only: height zero is a schedule query, not a spendable
    // genesis reward. Fees and any Hive bonus are separate from this function.
    for (const auto chain : {ChainType::MAIN, ChainType::TESTNET}) {
        const auto params = CChainParams::MazaPublic(chain);
        const int drop{chain == ChainType::MAIN ? 100000 : 10};
        constexpr int interval{950000};
        const auto check = [&](int height, CAmount expected) {
            BOOST_TEST_CONTEXT("drop=" << drop << " height=" << height) {
                BOOST_CHECK_EQUAL(GetBlockSubsidy(height, params->GetConsensus()), expected);
            }
        };
        check(0, 5000 * COIN);
        check(drop - 1, 5000 * COIN);
        check(drop, 1000 * COIN);
        check(drop + interval - 1, 1000 * COIN);
        check(drop + interval, 500 * COIN);
        check(drop + interval + 1, 500 * COIN);
        check(drop + 9 * interval, 195312500);
        check(drop + 10 * interval - 1, 195312500);
        check(drop + 10 * interval, COIN);
        check(drop + 63 * interval, COIN);
        // The port explicitly keeps the floor instead of shifting by 64;
        // there is no defined legacy C++ output to compare at this height.
        check(drop + 64 * interval, COIN);
    }
}

BOOST_AUTO_TEST_CASE(block_subsidy_rejects_zero_halving_interval)
{
    Consensus::Params params;
    params.nSubsidyHalvingInterval = 0;
    BOOST_CHECK_EQUAL(GetBlockSubsidy(0, params), 0);
    BOOST_CHECK_EQUAL(GetBlockSubsidy(100, params), 0);
}

BOOST_AUTO_TEST_CASE(maza_hive_reward_excludes_fees_from_bonus)
{
    const auto params = CChainParams::MazaPublic(ChainType::TESTNET);
    const CAmount subsidy{GetBlockSubsidy(100, params->GetConsensus())};
    const CAmount fees{1234};

    BOOST_CHECK_EQUAL(GetMazaBlockReward(100, fees, params->GetConsensus(), true),
                      subsidy + subsidy / 2 + fees);
    BOOST_CHECK_EQUAL(GetMazaBlockReward(100, fees, params->GetConsensus(), false),
                      subsidy + fees);

    // Changing fees must move the reward one-for-one, never by 150% of the
    // fee delta; the Hive increment is independent of fees.
    const CAmount more_fees{98765};
    BOOST_CHECK_EQUAL(
        GetMazaBlockReward(100, more_fees, params->GetConsensus(), true) -
            GetMazaBlockReward(100, fees, params->GetConsensus(), true),
        more_fees - fees);
    BOOST_CHECK_EQUAL(
        GetMazaBlockReward(100, fees, params->GetConsensus(), true) -
            GetMazaBlockReward(100, fees, params->GetConsensus(), false),
        subsidy / 2);
}

BOOST_AUTO_TEST_CASE(maza_hive_honey_pot_uses_legacy_typical_spacing)
{
    const auto params = CChainParams::MazaPublic(ChainType::TESTNET);
    const auto& consensus = params->GetConsensus();
    const auto& hive = consensus.maza.hive_gate;
    const CAmount reward{GetMazaBlockReward(100, 0, consensus, true)};
    const CAmount expected{hive.bee_lifespan_blocks * reward / hive.hive_block_spacing_typical};

    BOOST_CHECK_EQUAL(hive.hive_block_spacing_target, 2);
    BOOST_CHECK_EQUAL(hive.hive_block_spacing_typical, 2);
    BOOST_CHECK_GT(reward, 0);
    BOOST_CHECK_EQUAL(expected, hive.bee_lifespan_blocks * reward / 2);
}

BOOST_AUTO_TEST_CASE(maza_hive_population_projection_fixture)
{
    const auto params = CChainParams::MazaPublic(ChainType::TESTNET);
    const auto& hive = params->GetConsensus().maza.hive_gate;
    const int bees{3};
    const int bct_age{0};
    const int window{hive.bee_gestation_blocks + hive.bee_lifespan_blocks};
    std::vector<int> immature(window, 0), mature(window, 0);

    for (int offset = 1; offset < window - bct_age; ++offset) {
        const int projected_age{bct_age + offset};
        if (projected_age < hive.bee_gestation_blocks) immature[offset] += bees;
        else if (projected_age < window) mature[offset] += bees;
    }

    BOOST_CHECK_EQUAL(immature.at(1), bees);
    BOOST_CHECK_EQUAL(immature.at(hive.bee_gestation_blocks - 1), bees);
    BOOST_CHECK_EQUAL(mature.at(hive.bee_gestation_blocks), bees);
    BOOST_CHECK_EQUAL(mature.at(window - 1), bees);
}

BOOST_AUTO_TEST_CASE(maza_hive_marker_requires_maza_consensus)
{
    const auto params = CChainParams::MazaPublic(ChainType::TESTNET);
    CBlock block;
    block.nNonce = params->GetConsensus().maza.hive_nonce_marker;
    BOOST_CHECK(IsMazaHiveBlock(block, params->GetConsensus()));

    auto upstream = CreateChainParams(*m_node.args, ChainType::TESTNET4);
    block.nNonce = upstream->GetConsensus().maza.hive_nonce_marker;
    BOOST_CHECK(!IsMazaHiveBlock(block, upstream->GetConsensus()));
}

BOOST_AUTO_TEST_CASE(maza_hive_coinbase_reward_gate_accepts_exact_and_rejects_excess)
{
    const auto params = CChainParams::MazaPublic(ChainType::TESTNET);
    const int height{100};
    const CAmount fees{1234};
    const CAmount limit{GetMazaBlockReward(height, fees, params->GetConsensus(), true)};

    BOOST_CHECK(IsMazaCoinbaseRewardValid(limit, height, fees, params->GetConsensus(), true));
    BOOST_CHECK(!IsMazaCoinbaseRewardValid(limit + 1, height, fees, params->GetConsensus(), true));
    BOOST_CHECK(IsMazaCoinbaseRewardValid(
        GetMazaBlockReward(height, fees, params->GetConsensus(), false), height, fees,
        params->GetConsensus(), false));
    BOOST_CHECK(!IsMazaCoinbaseRewardValid(
        GetMazaBlockReward(height, fees, params->GetConsensus(), false) + 1, height, fees,
        params->GetConsensus(), false));
    BOOST_CHECK(!IsMazaCoinbaseRewardValid(-1, height, fees, params->GetConsensus(), true));
    BOOST_CHECK(!IsMazaCoinbaseRewardValid(0, height, -1, params->GetConsensus(), true));

    // The shared production reward helper must also fail closed when called
    // directly with an invalid aggregate fee total; this protects template
    // and wallet callers from manufacturing an overflowed reward bound.
    BOOST_CHECK_EQUAL(GetMazaBlockReward(height, -1, params->GetConsensus(), true), 0);
    BOOST_CHECK_GT(GetMazaBlockReward(height, MAX_MONEY + 1, params->GetConsensus(), true), MAX_MONEY);
    BOOST_CHECK_EQUAL(GetMazaBlockReward(height, params->GetConsensus().max_money + 1,
                                         params->GetConsensus(), true), 0);
    BOOST_CHECK_EQUAL(GetMazaCoinbaseOutputValue(height, params->GetConsensus().max_money,
                                                 params->GetConsensus(), false),
                      params->GetConsensus().max_money);
    BOOST_CHECK_EQUAL(GetMazaCoinbaseOutputValue(height, params->GetConsensus().max_money,
                                                 params->GetConsensus(), true),
                      params->GetConsensus().max_money);
    BOOST_CHECK_EQUAL(GetMazaCoinbaseOutputValue(height, params->GetConsensus().max_money + 1,
                                                 params->GetConsensus(), false), 0);

    // The upstream 21M threshold is not Maza's consensus amount limit.
    BOOST_CHECK(IsMazaCoinbaseRewardValid(MAX_MONEY + 1, height, MAX_MONEY,
                                          params->GetConsensus(), true));
    BOOST_CHECK(!IsMazaCoinbaseRewardValid(params->GetConsensus().max_money + 1, height,
                                           params->GetConsensus().max_money,
                                           params->GetConsensus(), true));

    // ConnectBlock validates against the exact reward value it just computed;
    // keep the production boundary fail-closed for exact, excess, and invalid
    // reward values without recomputing consensus inputs in the gate.
    BOOST_CHECK(IsMazaCoinbaseRewardValid(limit, limit));
    BOOST_CHECK(!IsMazaCoinbaseRewardValid(limit + 1, limit));
    BOOST_CHECK(!IsMazaCoinbaseRewardValid(MAX_MONEY + 1, limit));
    BOOST_CHECK(!IsMazaCoinbaseRewardValid(0, 0));
}

BOOST_AUTO_TEST_CASE(maza_hive_reward_limit_may_exceed_money_range_due_to_fees)
{
    const auto params = CChainParams::MazaPublic(ChainType::TESTNET);
    const auto& consensus{params->GetConsensus()};
    const int height{100};
    const CAmount fees{MAX_MONEY};
    const CAmount subsidy{GetBlockSubsidy(height, consensus)};
    const CAmount legacy_hive_limit{subsidy + subsidy / 2 + fees};
    const CAmount legacy_pow_limit{subsidy + fees};

    // Legacy ConnectBlock adds the validated fee total to the subsidy limit;
    // the limit is not itself a transaction output and need not MoneyRange.
    BOOST_CHECK_GT(legacy_hive_limit, MAX_MONEY);
    BOOST_CHECK_GT(legacy_pow_limit, MAX_MONEY);
    BOOST_CHECK_EQUAL(GetMazaBlockReward(height, fees, consensus, true), legacy_hive_limit);
    BOOST_CHECK_EQUAL(GetMazaBlockReward(height, fees, consensus, false), legacy_pow_limit);
    BOOST_CHECK(IsMazaCoinbaseRewardValid(MAX_MONEY, height, fees, consensus, true));
    BOOST_CHECK(IsMazaCoinbaseRewardValid(MAX_MONEY, legacy_hive_limit));
    BOOST_CHECK(IsMazaCoinbaseRewardValid(MAX_MONEY + 1, legacy_hive_limit));
    BOOST_CHECK(!IsMazaCoinbaseRewardValid(consensus.max_money + 1, legacy_hive_limit));

    // A Maza-valid fee total may exceed Bitcoin's upstream 21M cap. Its
    // subsidy-plus-fees ceiling can exceed Maza's output limit, but the
    // coinbase itself must remain within that limit.
    BOOST_CHECK_EQUAL(consensus.max_money, maza::MAX_OUTPUT_TOTAL);
    const CAmount maza_max_fee_limit{GetMazaBlockReward(height, consensus.max_money, consensus, true)};
    BOOST_CHECK_EQUAL(maza_max_fee_limit, subsidy + subsidy / 2 + consensus.max_money);
    BOOST_CHECK_GT(maza_max_fee_limit, consensus.max_money);
    BOOST_CHECK(IsMazaCoinbaseRewardValid(consensus.max_money, height, consensus.max_money,
                                          consensus, true));
    BOOST_CHECK(!IsMazaCoinbaseRewardValid(consensus.max_money + 1, height, consensus.max_money,
                                           consensus, true));
    BOOST_CHECK(IsMazaCoinbaseRewardValid(consensus.max_money, maza_max_fee_limit));
    BOOST_CHECK(!IsMazaCoinbaseRewardValid(consensus.max_money + 1, maza_max_fee_limit));
}

BOOST_AUTO_TEST_CASE(signet_parse_tests)
{
    ArgsManager signet_argsman;
    signet_argsman.ForceSetArg("-signetchallenge", "51"); // set challenge to OP_TRUE
    const auto signet_params = CreateChainParams(signet_argsman, ChainType::SIGNET);
    CBlock block;
    BOOST_CHECK(signet_params->GetConsensus().signet_challenge == std::vector<uint8_t>{OP_TRUE});
    CScript challenge{OP_TRUE};

    // empty block is invalid
    BOOST_CHECK(!SignetTxs::Create(block, challenge));
    BOOST_CHECK(!CheckSignetBlockSolution(block, signet_params->GetConsensus()));

    // no witness commitment
    CMutableTransaction cb;
    cb.vout.emplace_back(0, CScript{});
    block.vtx.push_back(MakeTransactionRef(cb));
    block.vtx.push_back(MakeTransactionRef(cb)); // Add dummy tx to exercise merkle root code
    BOOST_CHECK(!SignetTxs::Create(block, challenge));
    BOOST_CHECK(!CheckSignetBlockSolution(block, signet_params->GetConsensus()));

    // no header is treated valid
    std::vector<uint8_t> witness_commitment_section_141{0xaa, 0x21, 0xa9, 0xed};
    for (int i = 0; i < 32; ++i) {
        witness_commitment_section_141.push_back(0xff);
    }
    cb.vout.at(0).scriptPubKey = CScript{} << OP_RETURN << witness_commitment_section_141;
    block.vtx.at(0) = MakeTransactionRef(cb);
    BOOST_CHECK(SignetTxs::Create(block, challenge));
    BOOST_CHECK(CheckSignetBlockSolution(block, signet_params->GetConsensus()));

    // no data after header, valid
    std::vector<uint8_t> witness_commitment_section_325{0xec, 0xc7, 0xda, 0xa2};
    cb.vout.at(0).scriptPubKey = CScript{} << OP_RETURN << witness_commitment_section_141 << witness_commitment_section_325;
    block.vtx.at(0) = MakeTransactionRef(cb);
    BOOST_CHECK(SignetTxs::Create(block, challenge));
    BOOST_CHECK(CheckSignetBlockSolution(block, signet_params->GetConsensus()));

    // Premature end of data, invalid
    witness_commitment_section_325.push_back(0x01);
    witness_commitment_section_325.push_back(0x51);
    cb.vout.at(0).scriptPubKey = CScript{} << OP_RETURN << witness_commitment_section_141 << witness_commitment_section_325;
    block.vtx.at(0) = MakeTransactionRef(cb);
    BOOST_CHECK(!SignetTxs::Create(block, challenge));
    BOOST_CHECK(!CheckSignetBlockSolution(block, signet_params->GetConsensus()));

    // has data, valid
    witness_commitment_section_325.push_back(0x00);
    cb.vout.at(0).scriptPubKey = CScript{} << OP_RETURN << witness_commitment_section_141 << witness_commitment_section_325;
    block.vtx.at(0) = MakeTransactionRef(cb);
    BOOST_CHECK(SignetTxs::Create(block, challenge));
    BOOST_CHECK(CheckSignetBlockSolution(block, signet_params->GetConsensus()));

    // Extraneous data, invalid
    witness_commitment_section_325.push_back(0x00);
    cb.vout.at(0).scriptPubKey = CScript{} << OP_RETURN << witness_commitment_section_141 << witness_commitment_section_325;
    block.vtx.at(0) = MakeTransactionRef(cb);
    BOOST_CHECK(!SignetTxs::Create(block, challenge));
    BOOST_CHECK(!CheckSignetBlockSolution(block, signet_params->GetConsensus()));
}

//! Test retrieval of valid assumeutxo values.
BOOST_FIXTURE_TEST_CASE(test_assumeutxo, MazaSnapshotChain100Setup)
{
    const auto& params = m_node.chainman->GetParams();

    // Only height 110 is present in the test fixture.
    std::vector<int> bad_heights{0, 100, 111, 115, 209, 211};

    for (auto empty : bad_heights) {
        const auto out = params.AssumeutxoForHeight(empty);
        BOOST_CHECK(!out);
    }

    const auto out110 = params.AssumeutxoForHeight(110);
    BOOST_REQUIRE(out110);
    BOOST_CHECK_EQUAL(out110->hash_serialized.ToString(), "0cd7877d46b9ae3d1928149b2c6e6aeaf80eacb3465796bd52153e4c831bd2cb");
    BOOST_CHECK_EQUAL(out110->m_chain_tx_count, 111U);

    const auto out110_2 = params.AssumeutxoForBlockhash(uint256{"44c223b3cf37725d17a81bdb97bef2f44d33b1aa7e315143cd52320fcbc528ca"});
    BOOST_REQUIRE(out110_2);
    BOOST_CHECK_EQUAL(out110_2->hash_serialized.ToString(), "0cd7877d46b9ae3d1928149b2c6e6aeaf80eacb3465796bd52153e4c831bd2cb");
    BOOST_CHECK_EQUAL(out110_2->m_chain_tx_count, 111U);
}

BOOST_AUTO_TEST_CASE(block_malleation)
{
    // Test utilities that calls `IsBlockMutated` and then clears the validity
    // cache flags on `CBlock`.
    auto is_mutated = [](CBlock& block, bool check_witness_root) {
        bool mutated{IsBlockMutated(block, check_witness_root)};
        block.fChecked = false;
        block.m_checked_witness_commitment = false;
        block.m_checked_merkle_root = false;
        return mutated;
    };
    auto is_not_mutated = [&is_mutated](CBlock& block, bool check_witness_root) {
        return !is_mutated(block, check_witness_root);
    };

    // Test utilities to create coinbase transactions and insert witness
    // commitments.
    //
    // Note: this will not include the witness stack by default to avoid
    // triggering the "no witnesses allowed for blocks that don't commit to
    // witnesses" rule when testing other malleation vectors.
    auto create_coinbase_tx = [](bool include_witness = false) {
        CMutableTransaction coinbase;
        coinbase.vin.resize(1);
        if (include_witness) {
            coinbase.vin[0].scriptWitness.stack.resize(1);
            coinbase.vin[0].scriptWitness.stack[0] = std::vector<unsigned char>(32, 0x00);
        }

        coinbase.vout.resize(1);
        coinbase.vout[0].scriptPubKey.resize(MINIMUM_WITNESS_COMMITMENT);
        coinbase.vout[0].scriptPubKey[0] = OP_RETURN;
        coinbase.vout[0].scriptPubKey[1] = 0x24;
        coinbase.vout[0].scriptPubKey[2] = 0xaa;
        coinbase.vout[0].scriptPubKey[3] = 0x21;
        coinbase.vout[0].scriptPubKey[4] = 0xa9;
        coinbase.vout[0].scriptPubKey[5] = 0xed;

        auto tx = MakeTransactionRef(coinbase);
        assert(tx->IsCoinBase());
        return tx;
    };
    auto insert_witness_commitment = [](CBlock& block, uint256 commitment) {
        assert(!block.vtx.empty() && block.vtx[0]->IsCoinBase() && !block.vtx[0]->vout.empty());

        CMutableTransaction mtx{*block.vtx[0]};
        CHash256().Write(commitment).Write(std::vector<unsigned char>(32, 0x00)).Finalize(commitment);
        memcpy(&mtx.vout[0].scriptPubKey[6], commitment.begin(), 32);
        block.vtx[0] = MakeTransactionRef(mtx);
    };

    {
        CBlock block;

        // Empty block is expected to have merkle root of 0x0.
        BOOST_CHECK(block.vtx.empty());
        block.hashMerkleRoot = uint256{1};
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/false));
        block.hashMerkleRoot = uint256{};
        BOOST_CHECK(is_not_mutated(block, /*check_witness_root=*/false));

        // Block with a single coinbase tx is mutated if the merkle root is not
        // equal to the coinbase tx's hash.
        block.vtx.push_back(create_coinbase_tx());
        BOOST_CHECK(block.vtx[0]->GetHash().ToUint256() != block.hashMerkleRoot);
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/false));
        block.hashMerkleRoot = block.vtx[0]->GetHash().ToUint256();
        BOOST_CHECK(is_not_mutated(block, /*check_witness_root=*/false));

        // Block with two transactions is mutated if the merkle root does not
        // match the double sha256 of the concatenation of the two transaction
        // hashes.
        block.vtx.push_back(MakeTransactionRef(CMutableTransaction{}));
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/false));
        HashWriter hasher;
        hasher.write(block.vtx[0]->GetHash());
        hasher.write(block.vtx[1]->GetHash());
        block.hashMerkleRoot = hasher.GetHash();
        BOOST_CHECK(is_not_mutated(block, /*check_witness_root=*/false));

        // Block with two transactions is mutated if any node is duplicate.
        {
            block.vtx[1] = block.vtx[0];
            HashWriter hasher;
            hasher.write(block.vtx[0]->GetHash());
            hasher.write(block.vtx[1]->GetHash());
            block.hashMerkleRoot = hasher.GetHash();
            BOOST_CHECK(is_mutated(block, /*check_witness_root=*/false));
        }

        // Blocks with 64-byte coinbase transactions are not considered mutated
        block.vtx.clear();
        {
            CMutableTransaction mtx;
            mtx.vin.resize(1);
            mtx.vout.resize(1);
            mtx.vout[0].scriptPubKey.resize(4);
            block.vtx.push_back(MakeTransactionRef(mtx));
            block.hashMerkleRoot = block.vtx.back()->GetHash().ToUint256();
            assert(block.vtx.back()->IsCoinBase());
            assert(GetSerializeSize(TX_NO_WITNESS(block.vtx.back())) == 64);
        }
        BOOST_CHECK(is_not_mutated(block, /*check_witness_root=*/false));
    }

    {
        // Test merkle root malleation

        // Pseudo code to mine transactions tx{1,2,3}:
        //
        // ```
        // loop {
        //   tx1 = random_tx()
        //   tx2 = random_tx()
        //   tx3 = deserialize_tx(txid(tx1) || txid(tx2));
        //   if serialized_size_without_witness(tx3) == 64 {
        //     print(hex(tx3))
        //     break
        //   }
        // }
        // ```
        //
        // The `random_tx` function used to mine the txs below simply created
        // empty transactions with a random version field.
        CMutableTransaction tx1;
        BOOST_CHECK(DecodeHexTx(tx1, "ff204bd0000000000000", /*try_no_witness=*/true, /*try_witness=*/false));
        CMutableTransaction tx2;
        BOOST_CHECK(DecodeHexTx(tx2, "8ae53c92000000000000", /*try_no_witness=*/true, /*try_witness=*/false));
        CMutableTransaction tx3;
        BOOST_CHECK(DecodeHexTx(tx3, "cdaf22d00002c6a7f848f8ae4d30054e61dcf3303d6fe01d282163341f06feecc10032b3160fcab87bdfe3ecfb769206ef2d991b92f8a268e423a6ef4d485f06", /*try_no_witness=*/true, /*try_witness=*/false));
        {
            // Verify that double_sha256(txid1||txid2) == txid3
            HashWriter hasher;
            hasher.write(tx1.GetHash());
            hasher.write(tx2.GetHash());
            assert(hasher.GetHash() == tx3.GetHash().ToUint256());
            // Verify that tx3 is 64 bytes in size (without witness).
            assert(GetSerializeSize(TX_NO_WITNESS(tx3)) == 64);
        }

        CBlock block;
        block.vtx.push_back(MakeTransactionRef(tx1));
        block.vtx.push_back(MakeTransactionRef(tx2));
        uint256 merkle_root = block.hashMerkleRoot = BlockMerkleRoot(block);
        BOOST_CHECK(is_not_mutated(block, /*check_witness_root=*/false));

        // Mutate the block by replacing the two transactions with one 64-byte
        // transaction that serializes into the concatenation of the txids of
        // the transactions in the unmutated block.
        block.vtx.clear();
        block.vtx.push_back(MakeTransactionRef(tx3));
        BOOST_CHECK(!block.vtx.back()->IsCoinBase());
        BOOST_CHECK(BlockMerkleRoot(block) == merkle_root);
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/false));
    }

    {
        CBlock block;
        block.vtx.push_back(create_coinbase_tx(/*include_witness=*/true));
        {
            CMutableTransaction mtx;
            mtx.vin.resize(1);
            mtx.vin[0].scriptWitness.stack.resize(1);
            mtx.vin[0].scriptWitness.stack[0] = {0};
            block.vtx.push_back(MakeTransactionRef(mtx));
        }
        block.hashMerkleRoot = BlockMerkleRoot(block);
        // Block with witnesses is considered mutated if the witness commitment
        // is not validated.
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/false));
        // Block with invalid witness commitment is considered mutated.
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/true));

        // Block with valid commitment is not mutated
        {
            auto commitment{BlockWitnessMerkleRoot(block)};
            insert_witness_commitment(block, commitment);
            block.hashMerkleRoot = BlockMerkleRoot(block);
        }
        BOOST_CHECK(is_not_mutated(block, /*check_witness_root=*/true));

        // Malleating witnesses should be caught by `IsBlockMutated`.
        {
            CMutableTransaction mtx{*block.vtx[1]};
            assert(!mtx.vin[0].scriptWitness.stack[0].empty());
            ++mtx.vin[0].scriptWitness.stack[0][0];
            block.vtx[1] = MakeTransactionRef(mtx);
        }
        // Without also updating the witness commitment, the merkle root should
        // not change when changing one of the witnesses.
        BOOST_CHECK(block.hashMerkleRoot == BlockMerkleRoot(block));
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/true));
        {
            auto commitment{BlockWitnessMerkleRoot(block)};
            insert_witness_commitment(block, commitment);
            block.hashMerkleRoot = BlockMerkleRoot(block);
        }
        BOOST_CHECK(is_not_mutated(block, /*check_witness_root=*/true));

        // Test malleating the coinbase witness reserved value
        {
            CMutableTransaction mtx{*block.vtx[0]};
            mtx.vin[0].scriptWitness.stack.resize(0);
            block.vtx[0] = MakeTransactionRef(mtx);
            block.hashMerkleRoot = BlockMerkleRoot(block);
        }
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/true));
    }
}

BOOST_AUTO_TEST_SUITE_END()
