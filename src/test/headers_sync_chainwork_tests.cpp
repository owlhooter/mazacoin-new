// Copyright (c) 2022-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <chainparams.h>
#include <consensus/params.h>
#include <headerssync.h>
#include <net_processing.h>
#include <pow.h>
#include <test/util/common.h>
#include <test/util/setup_common.h>
#include <test/util/time.h>
#include <validation.h>

#include <array>
#include <cstddef>
#include <vector>

#include <boost/test/unit_test.hpp>

using State = HeadersSyncState::State;

class DeterministicHeadersSyncState : public HeadersSyncState
{
public:
    DeterministicHeadersSyncState(NodeId id, const Consensus::Params& consensus_params,
                                  const HeadersSyncParams& params, const CBlockIndex& chain_start,
                                  const arith_uint256& minimum_required_work, size_t commitment_offset)
        : HeadersSyncState{id, consensus_params, params, chain_start, minimum_required_work,
                           commitment_offset}
    {
    }
};

// Standard set of checks common to all scenarios. Macro keeps failure lines at the call-site.
#define CHECK_RESULT(result_expression, hss, exp_state, exp_success, exp_request_more,                   \
                     exp_headers_size, exp_pow_validated_prev, exp_locator_hash)                         \
    do {                                                                                                 \
        const auto result{result_expression};                                                            \
        BOOST_REQUIRE_EQUAL(hss.GetState(), exp_state);                                                  \
        BOOST_CHECK_EQUAL(result.success, exp_success);                                                  \
        BOOST_CHECK_EQUAL(result.request_more, exp_request_more);                                        \
        BOOST_CHECK_EQUAL(result.pow_validated_headers.size(), exp_headers_size);                        \
        const std::optional<uint256> pow_validated_prev_opt{exp_pow_validated_prev};                     \
        if (pow_validated_prev_opt) {                                                                    \
            BOOST_CHECK_EQUAL(result.pow_validated_headers.at(0).hashPrevBlock, pow_validated_prev_opt); \
        } else {                                                                                         \
            BOOST_CHECK_EQUAL(exp_headers_size, 0);                                                      \
        }                                                                                                \
        const std::optional<uint256> locator_hash_opt{exp_locator_hash};                                 \
        if (locator_hash_opt) {                                                                          \
            BOOST_CHECK_EQUAL(hss.NextHeadersRequestLocator().vHave.at(0), locator_hash_opt);            \
        } else {                                                                                         \
            BOOST_CHECK_EQUAL(exp_state, State::FINAL);                                                  \
        }                                                                                                \
    } while (false)

constexpr size_t TARGET_BLOCKS{15'000};
constexpr arith_uint256 CHAIN_WORK{TARGET_BLOCKS * 2};

// Subtract MAX_HEADERS_RESULTS (2000 headers/message) + an arbitrary smaller
// value (123) so our redownload buffer is well below the number of blocks
// required to reach the CHAIN_WORK threshold, to behave similarly to mainnet.
constexpr size_t REDOWNLOAD_BUFFER_SIZE{TARGET_BLOCKS - (MAX_HEADERS_RESULTS + 123)};
constexpr size_t COMMITMENT_PERIOD{600}; // Somewhat close to mainnet.

struct HeadersGeneratorSetup : public RegTestingSetup {
    const CBlock& genesis{Params().GenesisBlock()};
    CBlockIndex& chain_start{WITH_LOCK(::cs_main, return *Assert(m_node.chainman->m_blockman.LookupBlockIndex(genesis.GetHash())))};

    // Generate headers for two different chains (using differing merkle roots
    // to ensure the headers are different).
    const std::vector<CBlockHeader>& FirstChain()
    {
        // Block header hash target is half of max uint256 (2**256 / 2), expressible
        // roughly as the coefficient 0x7fffff with the exponent 0x20 (32 bytes).
        // This implies around every 2nd hash attempt should succeed, which
        // is why CHAIN_WORK == TARGET_BLOCKS * 2.
        assert(genesis.nBits == 0x207fffff);

        // Subtract 1 since the genesis block also contributes work so we reach
        // the CHAIN_WORK target.
        static const auto first_chain{GenerateHeaders(/*count=*/TARGET_BLOCKS - 1, genesis.GetHash(),
                genesis.nVersion, genesis.nTime, /*merkle_root=*/uint256::ZERO, genesis.nBits)};
        return first_chain;
    }
    const std::vector<CBlockHeader>& SecondChain()
    {
        // Subtract 2 to keep total work below the target.
        static const auto second_chain{GenerateHeaders(/*count=*/TARGET_BLOCKS - 2, genesis.GetHash(),
                genesis.nVersion, genesis.nTime, /*merkle_root=*/uint256::ONE, genesis.nBits)};
        return second_chain;
    }

    HeadersSyncState CreateState()
    {
        arith_uint256 minimum_required_work{CHAIN_WORK};
        if (Params().GetConsensus().maza.enabled) {
            const auto& p{Params().GetConsensus().maza};
            maza::HiveChainworkState weighted{chain_start,
                {p.hive_nonce_marker, p.min_hive_weight, p.max_hive_weight,
                 p.max_pow_weight, p.max_hive_difficulty, p.pow_split1, p.pow_split2},
                p.hive_activation_height};
            minimum_required_work = chain_start.nChainWork;
            int height{chain_start.nHeight};
            for (const auto& header : FirstChain()) {
                const auto work{weighted.AddHeader(header, ++height)};
                assert(work.has_value());
                minimum_required_work += *work;
            }
        }
        assert(CalculateClaimedHeadersWork(FirstChain(), chain_start, Params().GetConsensus()) ==
               minimum_required_work - chain_start.nChainWork);
        return {/*id=*/0,
                Params().GetConsensus(),
                HeadersSyncParams{
                    .commitment_period = COMMITMENT_PERIOD,
                    .redownload_buffer_size = REDOWNLOAD_BUFFER_SIZE,
                },
                chain_start,
                /*minimum_required_work=*/minimum_required_work};
    }

private:
    /** Search for a nonce to meet (regtest) proof of work */
    void FindProofOfWork(CBlockHeader& starting_header);
    /**
     * Generate headers in a chain that build off a given starting hash, using
     * the given nVersion, advancing time by 1 second from the starting
     * prev_time, and with a fixed merkle root hash.
     */
    std::vector<CBlockHeader> GenerateHeaders(size_t count,
            uint256 prev_hash, int32_t nVersion, uint32_t prev_time,
            const uint256& merkle_root, uint32_t nBits);
};

void HeadersGeneratorSetup::FindProofOfWork(CBlockHeader& starting_header)
{
    while (!CheckProofOfWork(starting_header.GetHash(), starting_header.nBits, Params().GetConsensus())) {
        ++starting_header.nNonce;
    }
}

std::vector<CBlockHeader> HeadersGeneratorSetup::GenerateHeaders(
        const size_t count, uint256 prev_hash, const int32_t nVersion,
        uint32_t prev_time, const uint256& merkle_root, const uint32_t nBits)
{
    std::vector<CBlockHeader> headers(count);
    for (auto& next_header : headers) {
        next_header.nVersion = nVersion;
        next_header.hashPrevBlock = prev_hash;
        next_header.hashMerkleRoot = merkle_root;
        next_header.nTime = ++prev_time;
        next_header.nBits = nBits;

        FindProofOfWork(next_header);
        prev_hash = next_header.GetHash();
    }
    return headers;
}

// In this test, we construct two sets of headers from genesis, one with
// sufficient proof of work and one without.
// 1. We deliver the first set of headers and verify that the headers sync state
//    updates to the REDOWNLOAD phase successfully.
//    Then we deliver the second set of headers and verify that they fail
//    processing (presumably due to commitments not matching).
// 2. Verify that repeating with the first set of headers in both phases is
//    successful.
// 3. Repeat the second set of headers in both phases to demonstrate behavior
//    when the chain a peer provides has too little work.
BOOST_FIXTURE_TEST_SUITE(headers_sync_chainwork_tests, HeadersGeneratorSetup)

BOOST_AUTO_TEST_CASE(sneaky_redownload)
{
    const auto& first_chain{FirstChain()};
    const auto& second_chain{SecondChain()};

    // Feed the first chain to HeadersSyncState, by delivering 1 header
    // initially and then the rest.
    HeadersSyncState hss{CreateState()};

    // Just feed one header and check state.
    // Pretend the message is still "full", so we don't abort.
    CHECK_RESULT(hss.ProcessNextHeaders({{first_chain.front()}}, /*full_headers_message=*/true),
        hss, /*exp_state=*/State::PRESYNC,
        /*exp_success=*/true, /*exp_request_more=*/true,
        /*exp_headers_size=*/0, /*exp_pow_validated_prev=*/std::nullopt,
        /*exp_locator_hash=*/first_chain.front().GetHash());

    // This chain should look valid, and we should have met the proof-of-work
    // requirement during PRESYNC and transitioned to REDOWNLOAD.
    CHECK_RESULT(hss.ProcessNextHeaders(std::span{first_chain}.subspan(1), true),
        hss, /*exp_state=*/State::REDOWNLOAD,
        /*exp_success=*/true, /*exp_request_more=*/true,
        /*exp_headers_size=*/0, /*exp_pow_validated_prev=*/std::nullopt,
        /*exp_locator_hash=*/genesis.GetHash());

    // Below is the number of commitment bits that must randomly match between
    // the two chains for this test to spuriously fail. 1 / 2^25 =
    // 1 in 33'554'432 (somewhat less due to HeadersSyncState::m_commit_offset).
    static_assert(TARGET_BLOCKS / COMMITMENT_PERIOD == 25);

    // Try to sneakily feed back the second chain during REDOWNLOAD.
    CHECK_RESULT(hss.ProcessNextHeaders(second_chain, true),
        hss, /*exp_state=*/State::FINAL,
        /*exp_success=*/false, // Foiled! We detected mismatching headers.
        /*exp_request_more=*/false,
        /*exp_headers_size=*/0, /*exp_pow_validated_prev=*/std::nullopt,
        /*exp_locator_hash=*/std::nullopt);
}

BOOST_AUTO_TEST_CASE(happy_path)
{
    const auto& first_chain{FirstChain()};

    // Headers message that moves us to the next state doesn't need to be full.
    for (const bool full_headers_message : {false, true}) {
        // This time we feed the first chain twice.
        HeadersSyncState hss{CreateState()};

        // Sufficient work transitions us from PRESYNC to REDOWNLOAD:
        const auto genesis_hash{genesis.GetHash()};
        CHECK_RESULT(hss.ProcessNextHeaders(first_chain, full_headers_message),
            hss, /*exp_state=*/State::REDOWNLOAD,
            /*exp_success=*/true, /*exp_request_more=*/true,
            /*exp_headers_size=*/0, /*exp_pow_validated_prev=*/std::nullopt,
            /*exp_locator_hash=*/genesis_hash);

        // Process only so that the internal threshold isn't exceeded, meaning
        // validated headers shouldn't be returned yet:
        CHECK_RESULT(hss.ProcessNextHeaders({first_chain.begin(), REDOWNLOAD_BUFFER_SIZE}, true),
            hss, /*exp_state=*/State::REDOWNLOAD,
            /*exp_success=*/true, /*exp_request_more=*/true,
            /*exp_headers_size=*/0, /*exp_pow_validated_prev=*/std::nullopt,
            /*exp_locator_hash=*/first_chain[REDOWNLOAD_BUFFER_SIZE - 1].GetHash());

        // We start receiving headers for permanent storage before completing:
        CHECK_RESULT(hss.ProcessNextHeaders({{first_chain[REDOWNLOAD_BUFFER_SIZE]}}, true),
            hss, /*exp_state=*/State::REDOWNLOAD,
            /*exp_success=*/true, /*exp_request_more=*/true,
            /*exp_headers_size=*/1, /*exp_pow_validated_prev=*/genesis_hash,
            /*exp_locator_hash=*/first_chain[REDOWNLOAD_BUFFER_SIZE].GetHash());

        // Feed in remaining headers, meeting the work threshold again and
        // completing the REDOWNLOAD phase:
        CHECK_RESULT(hss.ProcessNextHeaders({first_chain.begin() + REDOWNLOAD_BUFFER_SIZE + 1, first_chain.end()}, full_headers_message),
            hss, /*exp_state=*/State::FINAL,
            /*exp_success=*/true, /*exp_request_more=*/false,
            // All headers except the one already returned above:
            /*exp_headers_size=*/first_chain.size() - 1, /*exp_pow_validated_prev=*/first_chain.front().GetHash(),
            /*exp_locator_hash=*/std::nullopt);
    }
}

BOOST_AUTO_TEST_CASE(too_little_work)
{
    const auto& second_chain{SecondChain()};

    // Verify that just trying to process the second chain would not succeed
    // (too little work).
    HeadersSyncState hss{CreateState()};
    BOOST_REQUIRE_EQUAL(hss.GetState(), State::PRESYNC);

    // Pretend just the first message is "full", so we don't abort.
    CHECK_RESULT(hss.ProcessNextHeaders({{second_chain.front()}}, true),
        hss, /*exp_state=*/State::PRESYNC,
        /*exp_success=*/true, /*exp_request_more=*/true,
        /*exp_headers_size=*/0, /*exp_pow_validated_prev=*/std::nullopt,
        /*exp_locator_hash=*/second_chain.front().GetHash());

    // Tell the sync logic that the headers message was not full, implying no
    // more headers can be requested. For a low-work-chain, this should cause
    // the sync to end with no headers for acceptance.
    CHECK_RESULT(hss.ProcessNextHeaders(std::span{second_chain}.subspan(1), false),
        hss, /*exp_state=*/State::FINAL,
        // Nevertheless, no validation errors should have been detected with the
        // chain:
        /*exp_success=*/true,
        /*exp_request_more=*/false,
        /*exp_headers_size=*/0, /*exp_pow_validated_prev=*/std::nullopt,
        /*exp_locator_hash=*/std::nullopt);
}

BOOST_AUTO_TEST_CASE(system_clock_lagging_behind_chain_start)
{
    FakeNodeClock clock{(chain_start.GetBlockTime() - MAX_FUTURE_BLOCK_TIME) * 1s};
    BOOST_CHECK_NO_THROW(CreateState());

    clock -= 1s;
    BOOST_CHECK_THROW(CreateState(), HeadersSyncState::SystemClockError);
}

BOOST_AUTO_TEST_CASE(maza_public_headers_sync_parameters_are_initialized)
{
    const auto& main_params{CreateChainParams(ArgsManager{}, ChainType::MAIN)};
    const auto& test_params{CreateChainParams(ArgsManager{}, ChainType::TESTNET)};
    const auto& regtest_params{CreateChainParams(ArgsManager{}, ChainType::REGTEST)};

    for (const auto* params : {main_params.get(), test_params.get(), regtest_params.get()}) {
        BOOST_CHECK_GT(params->HeadersSync().commitment_period, 0U);
        BOOST_CHECK_GT(params->HeadersSync().redownload_buffer_size, 0U);
    }

    BOOST_CHECK_EQUAL(main_params->HeadersSync().commitment_period, 649U);
    BOOST_CHECK_EQUAL(main_params->HeadersSync().redownload_buffer_size, 15400U);
    BOOST_CHECK_EQUAL(test_params->HeadersSync().commitment_period, 649U);
    BOOST_CHECK_EQUAL(test_params->HeadersSync().redownload_buffer_size, 15400U);

    // Regtest is Maza-owned in 32.1, so it must not silently inherit the
    // upstream zero-initialized header-sync policy.  Keep the exact public
    // guard values aligned with the Maza main/test networks.
    BOOST_CHECK_EQUAL(regtest_params->HeadersSync().commitment_period, 649U);
    BOOST_CHECK_EQUAL(regtest_params->HeadersSync().redownload_buffer_size, 15400U);
}

BOOST_AUTO_TEST_CASE(headers_sync_rejects_invalid_commitment_parameters)
{
    const HeadersSyncParams zero_period{};
    BOOST_CHECK_THROW(
        (HeadersSyncState{0, Params().GetConsensus(), zero_period, chain_start, arith_uint256{}}),
        std::invalid_argument);

    const HeadersSyncParams one_block_period{.commitment_period = 1, .redownload_buffer_size = 0};
    BOOST_CHECK_THROW(
        (DeterministicHeadersSyncState{0, Params().GetConsensus(), one_block_period,
                                       chain_start, arith_uint256{}, 1}),
        std::invalid_argument);
    BOOST_CHECK_NO_THROW(
        (DeterministicHeadersSyncState{0, Params().GetConsensus(), one_block_period,
                                       chain_start, arith_uint256{}, 0}));
}

BOOST_AUTO_TEST_CASE(maza_hive_chainwork_activation_height_is_last_inactive)
{
    auto consensus{Params().GetConsensus()};
    BOOST_REQUIRE(consensus.maza.enabled);
    constexpr int activation_height{10};
    consensus.maza.hive_activation_height = activation_height;
    const auto& p{consensus.maza};
    const maza::HiveChainworkParams work_params{
        p.hive_nonce_marker, p.min_hive_weight, p.max_hive_weight,
        p.max_pow_weight, p.max_hive_difficulty, p.pow_split1, p.pow_split2};

    std::vector<CBlockIndex> ancestry(activation_height);
    for (int height{0}; height < activation_height; ++height) {
        auto& index{ancestry[height]};
        index.nHeight = height;
        index.pprev = height == 0 ? nullptr : &ancestry[height - 1];
        index.nBits = 0x207fffff;
        index.nNonce = 0;
    }

    CBlockIndex activation_block;
    activation_block.nHeight = activation_height;
    activation_block.pprev = &ancestry.back();
    activation_block.nBits = 0x1d00ffff;
    activation_block.nNonce = p.hive_nonce_marker;
    const auto inactive_work{maza::GetHiveWeightedBlockProof(
        activation_block, work_params, /*active_for_child=*/false)};
    const auto active_work{maza::GetHiveWeightedBlockProof(
        activation_block, work_params, /*active_for_child=*/true)};
    BOOST_REQUIRE(inactive_work);
    BOOST_REQUIRE(active_work);
    BOOST_REQUIRE(*inactive_work != *active_work);

    // hive_activation_height is the last pre-activation block: the block at
    // that height must receive Hive 1.0 work, and only the next height gets
    // MinotaurX weighted work.
    BOOST_CHECK_EQUAL(GetMazaBlockProof(activation_block, consensus), *inactive_work);
    maza::HiveChainworkState stream{ancestry.back(), work_params, activation_height};
    CBlockHeader activation_header;
    activation_header.nBits = activation_block.nBits;
    activation_header.nNonce = activation_block.nNonce;
    const auto activation_stream_work{stream.AddHeader(activation_header, activation_height)};
    BOOST_REQUIRE(activation_stream_work);
    BOOST_CHECK_EQUAL(*activation_stream_work, *inactive_work);

    CBlockIndex first_active_block;
    first_active_block.nHeight = activation_height + 1;
    first_active_block.pprev = &activation_block;
    first_active_block.nBits = activation_block.nBits;
    first_active_block.nNonce = p.hive_nonce_marker;
    const auto first_active_work{maza::GetHiveWeightedBlockProof(
        first_active_block, work_params, /*active_for_child=*/true)};
    BOOST_REQUIRE(first_active_work);
    // The fixed-height boundary is no longer sufficient: this fixture's
    // parent branch has not signalled MinotaurX, so indexed proof follows the
    // deployment state even though the synthetic height is beyond the cutoff.
    BOOST_CHECK_EQUAL(GetMazaBlockProof(first_active_block, consensus), *inactive_work);
    auto active_consensus{consensus};
    active_consensus.vDeployments[Consensus::DEPLOYMENT_MAZA_MINOTAURX].nStartTime =
        Consensus::BIP9Deployment::ALWAYS_ACTIVE;
    const auto branch_active_work{maza::GetHiveWeightedBlockProof(
        first_active_block, work_params, /*active_for_child=*/true)};
    BOOST_REQUIRE(branch_active_work);
    BOOST_CHECK_EQUAL(GetMazaBlockProof(first_active_block, active_consensus), *branch_active_work);
    CBlockHeader first_active_header;
    first_active_header.nBits = first_active_block.nBits;
    first_active_header.nNonce = first_active_block.nNonce;
    const auto first_active_stream_work{stream.AddHeader(first_active_header, activation_height + 1)};
    BOOST_REQUIRE(first_active_stream_work);
    BOOST_CHECK_EQUAL(*first_active_stream_work, *first_active_work);
}

BOOST_AUTO_TEST_CASE(maza_claimed_headers_work_uses_parent_deployment_state)
{
    auto consensus{Params().GetConsensus()};
    BOOST_REQUIRE(consensus.maza.enabled);
    consensus.fPowNoRetargeting = false;
    consensus.maza.hive_activation_height = 30;
    auto& deployment{consensus.vDeployments[Consensus::DEPLOYMENT_MAZA_MINOTAURX]};
    deployment.nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;

    CBlockIndex chain_start;
    chain_start.nHeight = 50; // Above the old fixed-height cutoff, but deployment is NEVER_ACTIVE.
    chain_start.nTime = 1'700'000'000;
    chain_start.nBits = 0x207fffff;
    chain_start.nNonce = 0;

    CBlockHeader candidate;
    candidate.nBits = 0x1d00ffff;
    candidate.nNonce = consensus.maza.hive_nonce_marker;
    CBlockIndex indexed_candidate;
    indexed_candidate.nHeight = chain_start.nHeight + 1;
    indexed_candidate.pprev = &chain_start;
    indexed_candidate.nBits = candidate.nBits;
    indexed_candidate.nNonce = candidate.nNonce;

    const auto& p{consensus.maza};
    const maza::HiveChainworkParams work_params{
        p.hive_nonce_marker, p.min_hive_weight, p.max_hive_weight,
        p.max_pow_weight, p.max_hive_difficulty, p.pow_split1, p.pow_split2};
    const auto inactive_work{maza::GetHiveWeightedBlockProof(
        indexed_candidate, work_params, /*active_for_child=*/false)};
    const auto active_work{maza::GetHiveWeightedBlockProof(
        indexed_candidate, work_params, /*active_for_child=*/true)};
    BOOST_REQUIRE(inactive_work);
    BOOST_REQUIRE(active_work);
    BOOST_REQUIRE(*inactive_work != *active_work);

    const std::array<CBlockHeader, 1> headers{candidate};
    BOOST_CHECK_EQUAL(CalculateClaimedHeadersWork(headers, chain_start, consensus), *inactive_work);
    BOOST_CHECK_EQUAL(GetMazaBlockProof(candidate, chain_start, consensus), *inactive_work);
    auto active_consensus{consensus};
    active_consensus.vDeployments[Consensus::DEPLOYMENT_MAZA_MINOTAURX].nStartTime =
        Consensus::BIP9Deployment::ALWAYS_ACTIVE;
    BOOST_CHECK_EQUAL(GetMazaBlockProof(candidate, chain_start, active_consensus), *active_work);
}

BOOST_AUTO_TEST_CASE(maza_claimed_headers_work_fails_closed_without_weight_params)
{
    auto consensus{Params().GetConsensus()};
    BOOST_REQUIRE(consensus.maza.enabled);
    CBlockIndex chain_start;
    chain_start.nHeight = 50;
    chain_start.nTime = 1'700'000'000;
    chain_start.nBits = 0x207fffff;
    CBlockHeader candidate;
    candidate.nBits = 0x207fffff;
    const std::array<CBlockHeader, 1> headers{candidate};

    consensus.maza.max_hive_difficulty = 0;
    BOOST_CHECK_EQUAL(CalculateClaimedHeadersWork(headers, chain_start, consensus), 0);
}

BOOST_AUTO_TEST_CASE(maza_indexed_hive_proof_uses_raw_fallback_without_parent_history)
{
    const auto consensus{Params().GetConsensus()};
    BOOST_REQUIRE(consensus.maza.enabled);
    CBlockHeader header;
    header.nBits = 0x207fffff;
    header.nNonce = consensus.maza.hive_nonce_marker;
    CBlockIndex candidate{header};

    // At an ancestry boundary, legacy GetMazaBlockProof intentionally retains
    // raw candidate work when the Hive helper cannot recover its preceding PoW.
    BOOST_CHECK_EQUAL(GetMazaBlockProof(candidate, consensus), GetBlockProof(header));
}

BOOST_AUTO_TEST_CASE(maza_streamed_and_indexed_chainwork_match_across_ancestry_fallbacks)
{
    auto consensus{Params().GetConsensus()};
    BOOST_REQUIRE(consensus.maza.enabled);
    consensus.fPowNoRetargeting = false;
    consensus.maza.hive_activation_height = 0;
    consensus.vDeployments[Consensus::DEPLOYMENT_MAZA_MINOTAURX].nStartTime =
        Consensus::BIP9Deployment::ALWAYS_ACTIVE;

    const auto& p{consensus.maza};
    const maza::HiveChainworkParams work_params{
        p.hive_nonce_marker, p.min_hive_weight, p.max_hive_weight,
        p.max_pow_weight, p.max_hive_difficulty, p.pow_split1, p.pow_split2};
    std::array<CBlockIndex, 25> index;
    index[0].nHeight = 0;
    index[0].nBits = 0x207fffff;
    maza::HiveChainworkState streamed{index[0], work_params, /*activation_height=*/0};
    std::vector<CBlockHeader> headers;
    arith_uint256 indexed_total{0};
    for (int height = 1; height <= 24; ++height) {
        CBlockHeader header;
        header.nBits = 0x207fffff;
        header.nNonce = (height == 3 || height == 11 || height == 24)
            ? p.hive_nonce_marker : static_cast<uint32_t>(height);

        const auto streamed_work{streamed.AddHeader(header, height)};
        index[height].pprev = &index[height - 1];
        index[height].nHeight = height;
        index[height].nBits = header.nBits;
        index[height].nNonce = header.nNonce;
        BOOST_REQUIRE(streamed_work);
        const auto indexed_work{GetMazaBlockProof(index[height], consensus)};
        BOOST_CHECK_EQUAL(*streamed_work, indexed_work);
        indexed_total += indexed_work;
        headers.push_back(header);
    }
    BOOST_CHECK_EQUAL(CalculateClaimedHeadersWork(headers, index[0], consensus), indexed_total);
}

BOOST_AUTO_TEST_CASE(maza_hive_weighted_headers_sync)
{
    auto consensus{Params().GetConsensus()};
    BOOST_REQUIRE(consensus.maza.enabled);
    consensus.vDeployments[Consensus::DEPLOYMENT_MAZA_MINOTAURX].nStartTime =
        Consensus::BIP9Deployment::ALWAYS_ACTIVE;

    CBlockHeader hive_header;
    hive_header.nVersion = genesis.nVersion;
    hive_header.hashPrevBlock = genesis.GetHash();
    hive_header.hashMerkleRoot = uint256::ONE;
    hive_header.nTime = genesis.nTime + 1;
    hive_header.nBits = genesis.nBits;
    hive_header.nNonce = consensus.maza.hive_nonce_marker;
    while (!CheckProofOfWork(hive_header.GetHash(), hive_header.nBits, consensus)) ++hive_header.nTime;

    CBlockIndex candidate;
    candidate.nHeight = chain_start.nHeight + 1;
    candidate.pprev = &chain_start;
    candidate.nBits = hive_header.nBits;
    candidate.nNonce = hive_header.nNonce;
    const arith_uint256 hive_work{GetMazaBlockProof(candidate, consensus)};
    BOOST_REQUIRE_GT(hive_work, GetBlockProof(hive_header));

    const arith_uint256 threshold{chain_start.nChainWork + GetBlockProof(hive_header) + 1};
    BOOST_REQUIRE_LT(GetBlockProof(hive_header), threshold - chain_start.nChainWork);
    BOOST_REQUIRE_GT(hive_work, threshold - chain_start.nChainWork);
    HeadersSyncState sync{0, consensus,
        HeadersSyncParams{.commitment_period = 1, .redownload_buffer_size = 0},
        chain_start, threshold};

    const auto presync{sync.ProcessNextHeaders({{hive_header}}, /*full_headers_message=*/true)};
    BOOST_CHECK(presync.success);
    BOOST_CHECK(presync.request_more);
    BOOST_CHECK_EQUAL(sync.GetState(), State::REDOWNLOAD);

    const auto redownload{sync.ProcessNextHeaders({{hive_header}}, /*full_headers_message=*/true)};
    BOOST_CHECK(redownload.success);
    BOOST_CHECK_EQUAL(redownload.pow_validated_headers.size(), 1U);
    BOOST_CHECK_EQUAL(redownload.pow_validated_headers.front().GetHash(), hive_header.GetHash());
    BOOST_CHECK_EQUAL(sync.GetState(), State::FINAL);
}

BOOST_AUTO_TEST_CASE(maza_streamed_chainwork_tracks_bip9_threshold_branches)
{
    auto consensus{Params().GetConsensus()};
    BOOST_REQUIRE(consensus.maza.enabled);
    auto& deployment{consensus.vDeployments[Consensus::DEPLOYMENT_MAZA_MINOTAURX]};
    deployment.period = 2;
    deployment.threshold = 2;
    deployment.nStartTime = 0;
    deployment.nTimeout = 10'000;
    deployment.min_activation_height = 6;
    consensus.maza.hive_activation_height = 0;

    const auto& p{consensus.maza};
    const maza::HiveChainworkParams work_params{
        p.hive_nonce_marker, p.min_hive_weight, p.max_hive_weight,
        p.max_pow_weight, p.max_hive_difficulty, p.pow_split1, p.pow_split2};
    std::vector<CBlockIndex> active_index(7), inactive_index(7);
    for (auto* index : {&active_index[0], &inactive_index[0]}) {
        index->nHeight = 0;
        index->nTime = 100;
        index->nBits = 0x207fffff;
        index->nVersion = VERSIONBITS_TOP_BITS;
    }
    active_index[0].nVersion |= 1U << deployment.bit;

    auto delayed_consensus{consensus};
    delayed_consensus.vDeployments[Consensus::DEPLOYMENT_MAZA_MINOTAURX].min_activation_height = 7;
    std::vector<CBlockIndex> delayed_index(7);
    delayed_index[0].nHeight = 0;
    delayed_index[0].nTime = 100;
    delayed_index[0].nBits = 0x207fffff;
    delayed_index[0].nVersion = active_index[0].nVersion;

    maza::HiveChainworkState active{active_index[0], work_params, consensus};
    maza::HiveChainworkState inactive{inactive_index[0], work_params, consensus};
    maza::HiveChainworkState delayed{delayed_index[0], work_params, delayed_consensus};
    std::optional<arith_uint256> active_work, inactive_work, delayed_work;
    for (int height = 1; height <= 6; ++height) {
        CBlockHeader header;
        header.nTime = 100 + height;
        header.nBits = height == 6 ? 0x1d00ffff : 0x207fffff;
        header.nNonce = height == 6 ? p.hive_nonce_marker : 0;
        header.nVersion = VERSIONBITS_TOP_BITS |
            ((height == 2 || height == 3) ? (1U << deployment.bit) : 0U);
        auto inactive_header{header};
        if (height == 3) inactive_header.nVersion = VERSIONBITS_TOP_BITS;
        const auto active_result{active.AddHeader(header, height)};
        const auto inactive_result{inactive.AddHeader(inactive_header, height)};
        const auto delayed_result{delayed.AddHeader(header, height)};
        BOOST_REQUIRE(active_result);
        BOOST_REQUIRE(inactive_result);
        BOOST_REQUIRE(delayed_result);
        auto& active_block{active_index[height]};
        active_block.nHeight = height;
        active_block.pprev = &active_index[height - 1];
        active_block.nTime = header.nTime;
        active_block.nBits = header.nBits;
        active_block.nNonce = header.nNonce;
        active_block.nVersion = header.nVersion;
        auto& inactive_block{inactive_index[height]};
        inactive_block.nHeight = height;
        inactive_block.pprev = &inactive_index[height - 1];
        inactive_block.nTime = inactive_header.nTime;
        inactive_block.nBits = inactive_header.nBits;
        inactive_block.nNonce = inactive_header.nNonce;
        inactive_block.nVersion = inactive_header.nVersion;
        auto& delayed_block{delayed_index[height]};
        delayed_block.nHeight = height;
        delayed_block.pprev = &delayed_index[height - 1];
        delayed_block.nTime = header.nTime;
        delayed_block.nBits = header.nBits;
        delayed_block.nNonce = header.nNonce;
        delayed_block.nVersion = header.nVersion;
        VersionBitsCache active_cache, inactive_cache;
        const bool active_for_child{active_cache.IsActiveAfter(
            active_block.pprev, consensus, Consensus::DEPLOYMENT_MAZA_MINOTAURX)};
        const bool inactive_for_child{inactive_cache.IsActiveAfter(
            inactive_block.pprev, consensus, Consensus::DEPLOYMENT_MAZA_MINOTAURX)};
        VersionBitsCache delayed_cache;
        const bool delayed_for_child{delayed_cache.IsActiveAfter(
            delayed_block.pprev, delayed_consensus, Consensus::DEPLOYMENT_MAZA_MINOTAURX)};
        BOOST_CHECK_EQUAL(*active_result, *maza::GetHiveWeightedBlockProof(
            active_block, work_params, active_for_child));
        BOOST_CHECK_EQUAL(*inactive_result, *maza::GetHiveWeightedBlockProof(
            inactive_block, work_params, inactive_for_child));
        BOOST_CHECK_EQUAL(*delayed_result, *maza::GetHiveWeightedBlockProof(
            delayed_block, work_params, delayed_for_child));
        if (height == 6) {
            BOOST_CHECK(active_for_child); // min_activation_height equality
            BOOST_CHECK(!delayed_for_child); // one block above the minimum is still pending
        }
        active_work = active_result;
        inactive_work = inactive_result;
        delayed_work = delayed_result;
    }
    BOOST_CHECK_NE(*active_work, *inactive_work);
    BOOST_CHECK_NE(*active_work, *delayed_work);
}

BOOST_AUTO_TEST_CASE(maza_streamed_chainwork_fails_closed_at_bip9_timeout)
{
    auto consensus{Params().GetConsensus()};
    auto& deployment{consensus.vDeployments[Consensus::DEPLOYMENT_MAZA_MINOTAURX]};
    deployment.period = 2;
    deployment.threshold = 2;
    deployment.nStartTime = 0;
    deployment.nTimeout = 102;
    deployment.min_activation_height = 0;
    const auto& p{consensus.maza};
    const maza::HiveChainworkParams work_params{
        p.hive_nonce_marker, p.min_hive_weight, p.max_hive_weight,
        p.max_pow_weight, p.max_hive_difficulty, p.pow_split1, p.pow_split2};
    std::vector<CBlockIndex> index(5);
    index[0].nHeight = 0;
    index[0].nTime = 100;
    index[0].nBits = 0x207fffff;
    index[0].nVersion = VERSIONBITS_TOP_BITS;
    maza::HiveChainworkState stream{index[0], work_params, consensus};
    std::optional<arith_uint256> streamed_work;
    for (int height = 1; height <= 4; ++height) {
        CBlockHeader header;
        header.nTime = 100 + height;
        header.nBits = height == 4 ? 0x1d00ffff : 0x207fffff;
        header.nNonce = height == 4 ? p.hive_nonce_marker : 0;
        header.nVersion = VERSIONBITS_TOP_BITS;
        streamed_work = stream.AddHeader(header, height);
        BOOST_REQUIRE(streamed_work);
        auto& block{index[height]};
        block.nHeight = height;
        block.pprev = &index[height - 1];
        block.nTime = header.nTime;
        block.nBits = header.nBits;
        block.nNonce = header.nNonce;
        block.nVersion = header.nVersion;
    }
    VersionBitsCache cache;
    BOOST_CHECK(!cache.IsActiveAfter(index.back().pprev, consensus, Consensus::DEPLOYMENT_MAZA_MINOTAURX));
    BOOST_CHECK_EQUAL(*streamed_work, *maza::GetHiveWeightedBlockProof(index.back(), work_params, false));
}

BOOST_AUTO_TEST_CASE(maza_streamed_chainwork_observes_bip9_start_time_boundary)
{
    auto early_consensus{Params().GetConsensus()};
    auto late_consensus{early_consensus};
    for (auto* params : {&early_consensus, &late_consensus}) {
        auto& deployment{params->vDeployments[Consensus::DEPLOYMENT_MAZA_MINOTAURX]};
        deployment.period = 2;
        deployment.threshold = 2;
        deployment.nTimeout = 10'000;
        deployment.min_activation_height = 0;
    }
    early_consensus.vDeployments[Consensus::DEPLOYMENT_MAZA_MINOTAURX].nStartTime = 102;
    late_consensus.vDeployments[Consensus::DEPLOYMENT_MAZA_MINOTAURX].nStartTime = 103;
    const auto& p{early_consensus.maza};
    const maza::HiveChainworkParams work_params{
        p.hive_nonce_marker, p.min_hive_weight, p.max_hive_weight,
        p.max_pow_weight, p.max_hive_difficulty, p.pow_split1, p.pow_split2};
    std::vector<CBlockIndex> early_index(9), late_index(9);
    for (auto* index : {&early_index[0], &late_index[0]}) {
        index->nHeight = 0;
        index->nTime = 100;
        index->nBits = 0x207fffff;
        index->nVersion = VERSIONBITS_TOP_BITS;
    }
    maza::HiveChainworkState early{early_index[0], work_params, early_consensus};
    maza::HiveChainworkState late{late_index[0], work_params, late_consensus};
    std::optional<arith_uint256> early_work, late_work;
    for (int height = 1; height <= 8; ++height) {
        CBlockHeader header;
        header.nTime = 100 + height;
        header.nBits = height == 8 ? 0x1d00ffff : 0x207fffff;
        header.nNonce = height == 8 ? p.hive_nonce_marker : 0;
        header.nVersion = VERSIONBITS_TOP_BITS |
            ((height == 4 || height == 5) ? (1U << early_consensus.vDeployments[
                Consensus::DEPLOYMENT_MAZA_MINOTAURX].bit) : 0U);
        early_work = early.AddHeader(header, height);
        late_work = late.AddHeader(header, height);
        BOOST_REQUIRE(early_work);
        BOOST_REQUIRE(late_work);
        auto& early_block{early_index[height]};
        early_block.nHeight = height;
        early_block.pprev = &early_index[height - 1];
        early_block.nTime = header.nTime;
        early_block.nBits = header.nBits;
        early_block.nNonce = header.nNonce;
        early_block.nVersion = header.nVersion;
        auto& late_block{late_index[height]};
        late_block.nHeight = height;
        late_block.pprev = &late_index[height - 1];
        late_block.nTime = header.nTime;
        late_block.nBits = header.nBits;
        late_block.nNonce = header.nNonce;
        late_block.nVersion = header.nVersion;
        VersionBitsCache early_cache, late_cache;
        const bool early_active{early_cache.IsActiveAfter(
            early_block.pprev, early_consensus, Consensus::DEPLOYMENT_MAZA_MINOTAURX)};
        const bool late_active{late_cache.IsActiveAfter(
            late_block.pprev, late_consensus, Consensus::DEPLOYMENT_MAZA_MINOTAURX)};
        BOOST_CHECK_EQUAL(*early_work, *maza::GetHiveWeightedBlockProof(early_block, work_params, early_active));
        BOOST_CHECK_EQUAL(*late_work, *maza::GetHiveWeightedBlockProof(late_block, work_params, late_active));
    }
    BOOST_CHECK_NE(*early_work, *late_work);
}

BOOST_AUTO_TEST_CASE(maza_indexed_hive_proof_uses_parent_deployment_state)
{
    auto consensus{Params().GetConsensus()};
    BOOST_REQUIRE(consensus.maza.enabled);
    auto& deployment{consensus.vDeployments[Consensus::DEPLOYMENT_MAZA_MINOTAURX]};
    deployment.period = 2;
    deployment.threshold = 2;
    deployment.nStartTime = 0;
    deployment.nTimeout = 10'000;
    deployment.min_activation_height = 0;
    consensus.fPowNoRetargeting = false;
    // Keep these synthetic index addresses stable for the process-static
    // VersionBitsCache used by GetMazaBlockProof.
    static std::vector<CBlockIndex> index(6);
    index[0].nHeight = 0;
    index[0].nTime = 100;
    index[0].nBits = 0x207fffff;
    index[0].nVersion = VERSIONBITS_TOP_BITS | (1U << deployment.bit);
    for (int height = 1; height <= 5; ++height) {
        auto& block{index[height]};
        block.nHeight = height;
        block.pprev = &index[height - 1];
        block.nTime = 100 + height;
        block.nBits = height == 5 ? 0x1d00ffff : 0x207fffff;
        block.nNonce = height == 5 ? consensus.maza.hive_nonce_marker : 0;
        block.nVersion = VERSIONBITS_TOP_BITS |
            ((height == 2 || height == 3) ? (1U << deployment.bit) : 0U);
    }
    VersionBitsCache cache;
    BOOST_CHECK(!cache.IsActiveAfter(&index[4], consensus, Consensus::DEPLOYMENT_MAZA_MINOTAURX));
    BOOST_CHECK(cache.IsActiveAfter(&index[5], consensus, Consensus::DEPLOYMENT_MAZA_MINOTAURX));
    const auto& p{consensus.maza};
    const maza::HiveChainworkParams work_params{
        p.hive_nonce_marker, p.min_hive_weight, p.max_hive_weight,
        p.max_pow_weight, p.max_hive_difficulty, p.pow_split1, p.pow_split2};
    const auto expected{maza::GetHiveWeightedBlockProof(index[5], work_params, false)};
    BOOST_REQUIRE(expected);
    BOOST_CHECK_EQUAL(GetMazaBlockProof(index[5], consensus), *expected);
}

BOOST_AUTO_TEST_CASE(maza_streamed_chainwork_initializes_from_non_genesis_branch_tip)
{
    auto consensus{Params().GetConsensus()};
    auto& deployment{consensus.vDeployments[Consensus::DEPLOYMENT_MAZA_MINOTAURX]};
    deployment.period = 2;
    deployment.threshold = 2;
    deployment.nStartTime = 0;
    deployment.nTimeout = 10'000;
    deployment.min_activation_height = 0;
    consensus.fPowNoRetargeting = false;
    const auto& p{consensus.maza};
    const maza::HiveChainworkParams work_params{
        p.hive_nonce_marker, p.min_hive_weight, p.max_hive_weight,
        p.max_pow_weight, p.max_hive_difficulty, p.pow_split1, p.pow_split2};
    std::vector<CBlockIndex> active_index(7), inactive_index(7);
    for (auto* index : {&active_index[0], &inactive_index[0]}) {
        index->nHeight = 0;
        index->nTime = 100;
        index->nBits = 0x207fffff;
        index->nVersion = VERSIONBITS_TOP_BITS;
    }
    for (int height = 1; height <= 2; ++height) {
        for (auto* branch : {&active_index, &inactive_index}) {
            auto& block{(*branch)[height]};
            block.nHeight = height;
            block.pprev = &(*branch)[height - 1];
            block.nTime = 100 + height;
            block.nBits = 0x207fffff;
            block.nVersion = VERSIONBITS_TOP_BITS;
        }
    }
    active_index[2].nVersion |= 1U << deployment.bit;
    maza::HiveChainworkState active{active_index[2], work_params, consensus};
    maza::HiveChainworkState inactive{inactive_index[2], work_params, consensus};
    std::optional<arith_uint256> active_final, inactive_final;
    for (int height = 3; height <= 6; ++height) {
        CBlockHeader header;
        header.nTime = 100 + height;
        header.nBits = height == 6 ? 0x1d00ffff : 0x207fffff;
        header.nNonce = height == 6 ? p.hive_nonce_marker : 0;
        header.nVersion = VERSIONBITS_TOP_BITS | (height == 3 ? (1U << deployment.bit) : 0U);
        auto inactive_header{header};
        if (height == 3) inactive_header.nVersion = VERSIONBITS_TOP_BITS;
        const auto active_work{active.AddHeader(header, height)};
        const auto inactive_work{inactive.AddHeader(inactive_header, height)};
        BOOST_REQUIRE(active_work);
        BOOST_REQUIRE(inactive_work);
        auto& active_block{active_index[height]};
        active_block.nHeight = height;
        active_block.pprev = &active_index[height - 1];
        active_block.nTime = header.nTime;
        active_block.nBits = header.nBits;
        active_block.nNonce = header.nNonce;
        active_block.nVersion = header.nVersion;
        auto& inactive_block{inactive_index[height]};
        inactive_block.nHeight = height;
        inactive_block.pprev = &inactive_index[height - 1];
        inactive_block.nTime = inactive_header.nTime;
        inactive_block.nBits = inactive_header.nBits;
        inactive_block.nNonce = inactive_header.nNonce;
        inactive_block.nVersion = inactive_header.nVersion;
        VersionBitsCache active_cache, inactive_cache;
        const bool active_for_child{active_cache.IsActiveAfter(
            active_block.pprev, consensus, Consensus::DEPLOYMENT_MAZA_MINOTAURX)};
        const bool inactive_for_child{inactive_cache.IsActiveAfter(
            inactive_block.pprev, consensus, Consensus::DEPLOYMENT_MAZA_MINOTAURX)};
        BOOST_CHECK_EQUAL(*active_work, *maza::GetHiveWeightedBlockProof(
            active_block, work_params, active_for_child));
        BOOST_CHECK_EQUAL(*inactive_work, *maza::GetHiveWeightedBlockProof(
            inactive_block, work_params, inactive_for_child));
        active_final = active_work;
        inactive_final = inactive_work;
    }
    BOOST_CHECK_NE(*active_final, *inactive_final);
}

BOOST_AUTO_TEST_CASE(maza_headers_sync_reinitializes_weight_at_non_genesis_tip)
{
    auto consensus{Params().GetConsensus()};
    BOOST_REQUIRE(consensus.maza.enabled);
    auto& deployment{consensus.vDeployments[Consensus::DEPLOYMENT_MAZA_MINOTAURX]};
    deployment.period = 2;
    deployment.threshold = 2;
    deployment.nStartTime = 0;
    deployment.nTimeout = 10'000;
    deployment.min_activation_height = 0;
    consensus.fPowNoRetargeting = true;

    uint256 height_one_hash, height_two_hash;
    CBlockIndex height_one, fork_start;
    height_one.nHeight = 1;
    height_one.pprev = &chain_start;
    height_one.nTime = genesis.nTime + 1;
    height_one.nBits = genesis.nBits;
    height_one.nVersion = genesis.nVersion;
    height_one.phashBlock = &height_one_hash;
    height_one_hash = height_one.GetBlockHeader().GetHash();
    height_one.nChainWork = chain_start.nChainWork + GetBlockProof(height_one);
    fork_start.nHeight = 2;
    fork_start.pprev = &height_one;
    fork_start.nTime = genesis.nTime + 2;
    fork_start.nBits = genesis.nBits;
    fork_start.nVersion = VERSIONBITS_TOP_BITS | (1U << deployment.bit);
    fork_start.phashBlock = &height_two_hash;
    height_two_hash = fork_start.GetBlockHeader().GetHash();
    fork_start.nChainWork = height_one.nChainWork + GetBlockProof(fork_start);

    const auto& p{consensus.maza};
    maza::HiveChainworkState expected_stream{fork_start,
        {p.hive_nonce_marker, p.min_hive_weight, p.max_hive_weight,
         p.max_pow_weight, p.max_hive_difficulty, p.pow_split1, p.pow_split2}, consensus};
    std::vector<CBlockHeader> headers;
    uint256 previous_hash{fork_start.GetBlockHash()};
    arith_uint256 minimum_work{fork_start.nChainWork};
    constexpr int FINAL_HEIGHT{70};
    for (int height = 3; height <= FINAL_HEIGHT; ++height) {
        CBlockHeader header;
        header.nVersion = VERSIONBITS_TOP_BITS |
            (height == 3 ? (1U << deployment.bit) : 0U);
        header.hashPrevBlock = previous_hash;
        header.hashMerkleRoot = uint256{static_cast<uint8_t>(height)};
        header.nTime = fork_start.nTime + (height - 2);
        header.nBits = fork_start.nBits;
        header.nNonce = height == FINAL_HEIGHT ? p.hive_nonce_marker : 0;
        const auto work{expected_stream.AddHeader(header, height)};
        BOOST_REQUIRE(work);
        minimum_work += *work;
        previous_hash = header.GetHash();
        headers.push_back(header);
    }
    const HeadersSyncParams sync_params{.commitment_period = 2, .redownload_buffer_size = 0};
    HeadersSyncState sync{0, consensus, sync_params,
        fork_start, minimum_work};

    for (size_t i = 0; i < headers.size(); ++i) {
        const auto presync{sync.ProcessNextHeaders({{headers[i]}}, /*full_headers_message=*/true)};
        BOOST_CHECK(presync.success);
        BOOST_CHECK(presync.request_more);
        BOOST_CHECK_EQUAL(sync.GetState(), i + 1 == headers.size() ? State::REDOWNLOAD : State::PRESYNC);
    }
    std::vector<CBlockHeader> accepted_headers;
    for (size_t i = 0; i < headers.size(); ++i) {
        const auto redownload{sync.ProcessNextHeaders({{headers[i]}}, /*full_headers_message=*/true)};
        BOOST_CHECK(redownload.success);
        accepted_headers.insert(accepted_headers.end(), redownload.pow_validated_headers.begin(),
                                redownload.pow_validated_headers.end());
    }
    BOOST_CHECK_EQUAL(sync.GetState(), State::FINAL);
    BOOST_REQUIRE_EQUAL(accepted_headers.size(), headers.size());
    for (size_t i = 0; i < headers.size(); ++i) {
        BOOST_CHECK_EQUAL(accepted_headers[i].GetHash(), headers[i].GetHash());
    }

    for (size_t offset = 0; offset < sync_params.commitment_period; ++offset) {
        DeterministicHeadersSyncState offset_sync{0, consensus, sync_params, fork_start,
                                                  minimum_work, offset};
        for (size_t i = 0; i < headers.size(); ++i) {
            const auto presync{offset_sync.ProcessNextHeaders({{headers[i]}}, /*full_headers_message=*/true)};
            BOOST_REQUIRE(presync.success);
            BOOST_CHECK_EQUAL(offset_sync.GetState(),
                i + 1 == headers.size() ? State::REDOWNLOAD : State::PRESYNC);
        }
        for (size_t i = 0; i < headers.size(); ++i) {
            const auto redownload{offset_sync.ProcessNextHeaders({{headers[i]}}, /*full_headers_message=*/true)};
            BOOST_REQUIRE(redownload.success);
        }
        BOOST_CHECK_EQUAL(offset_sync.GetState(), State::FINAL);

        // The activation boundary is h5 -> h6: offset 1 commits h5, while
        // offset 0 commits the Hive candidate at h6. Mutate exactly that
        // committed header and keep the descendant chain continuous.
        const int committed_height{offset == 1 ? 5 : 6};
        const size_t committed_index{static_cast<size_t>(committed_height - 3)};
        BOOST_CHECK_EQUAL(static_cast<size_t>(committed_height) % sync_params.commitment_period, offset);
        auto boundary_mutation{headers};
        boundary_mutation[committed_index].hashMerkleRoot = uint256{static_cast<uint8_t>(100 + offset)};
        uint256 boundary_prev{fork_start.GetBlockHash()};
        for (auto& header : boundary_mutation) {
            header.hashPrevBlock = boundary_prev;
            boundary_prev = header.GetHash();
        }
        DeterministicHeadersSyncState boundary_sync{0, consensus, sync_params, fork_start,
                                                     minimum_work, offset};
        for (const auto& header : headers) {
            const auto presync{boundary_sync.ProcessNextHeaders({{header}}, /*full_headers_message=*/true)};
            BOOST_REQUIRE(presync.success);
        }
        BOOST_REQUIRE_EQUAL(boundary_sync.GetState(), State::REDOWNLOAD);
        const auto boundary_redownload{boundary_sync.ProcessNextHeaders(
            boundary_mutation, /*full_headers_message=*/true)};
        BOOST_CHECK(!boundary_redownload.success);
        BOOST_CHECK_EQUAL(boundary_sync.GetState(), State::FINAL);
        BOOST_CHECK(boundary_redownload.pow_validated_headers.empty());
    }

    auto mutated_headers{headers};
    mutated_headers.front().nVersion &= ~(1U << deployment.bit);
    uint256 mutated_prev{fork_start.GetBlockHash()};
    for (auto& header : mutated_headers) {
        header.hashPrevBlock = mutated_prev;
        mutated_prev = header.GetHash();
    }
    bool redownload_rejected{false};
    std::vector<CBlockHeader> rejected_output;
    // The commitment is a salted 1-bit hash. Extend the changed-prevhash tail
    // across many individually committed headers to avoid relying on one bit.
    HeadersSyncState mutation_sync{0, consensus,
        HeadersSyncParams{.commitment_period = 1, .redownload_buffer_size = 0},
        fork_start, minimum_work};
    const auto mutation_presync{mutation_sync.ProcessNextHeaders(headers, /*full_headers_message=*/true)};
    BOOST_REQUIRE(mutation_presync.success);
    BOOST_REQUIRE_EQUAL(mutation_sync.GetState(), State::REDOWNLOAD);
    const auto mutated_redownload{mutation_sync.ProcessNextHeaders(
        mutated_headers, /*full_headers_message=*/true)};
    if (!mutated_redownload.success) {
        redownload_rejected = true;
        rejected_output = mutated_redownload.pow_validated_headers;
        BOOST_CHECK_EQUAL(mutation_sync.GetState(), State::FINAL);
        BOOST_CHECK(rejected_output.empty());
    }
    BOOST_CHECK(redownload_rejected);
}

BOOST_AUTO_TEST_SUITE_END()
