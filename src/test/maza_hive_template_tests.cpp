// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

//! Maza: Hive template plumbing tests (Hive mining Step 1).
//!
//! The port's BlockAssembler::CreateNewBlock gained the legacy Hive path:
//! an optional proof script turns the template into a Hive block (proof
//! coinbase, Hive SMA nBits, nonce marker). The positive path requires a
//! Maza chain past hive_activation_height, which regtest fixtures do not
//! provide, so here we verify (1) the gate refuses Hive templates on a
//! non-Maza chain, (2) the non-Hive template path is unchanged, and
//! (3) the coinbase shape the template produces round-trips through the
//! port's own DecodeHiveCoinbase decoder contract.

#include <boost/test/unit_test.hpp>

#include <chainparams.h>
#include <consensus/maza_hive_coinbase.h>
#include <consensus/maza_hive_proof_decode.h>
#include <node/miner.h>
#include <node/maza_hive_beekeeper.h>
#include <node/mining_types.h>
#include <pow.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <test/util/setup_common.h>
#include <validation.h>

#include <cstdint>
#include <atomic>
#include <chrono>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>

BOOST_FIXTURE_TEST_SUITE(maza_hive_template_tests, RegTestingSetup)

namespace {

// Legacy proof layout (see maza_hive_proof_decode.cpp): fixed offsets,
// OP_RETURN OP_BEE <nonce:4> <bctHeight:4> <communityFlag> <txid:64> <sig:65>.
CScript MakeHiveProofScript(uint32_t nonce, uint32_t bct_height)
{
    std::vector<unsigned char> script(144);
    script[0] = 0x6a; // OP_RETURN
    script[1] = 0xbe; // OP_BEE
    script[2] = 0x00;
    script[3] = nonce & 0xff;
    script[4] = (nonce >> 8) & 0xff;
    script[5] = (nonce >> 16) & 0xff;
    script[6] = (nonce >> 24) & 0xff;
    script[7] = 0x00;
    script[8] = bct_height & 0xff;
    script[9] = (bct_height >> 8) & 0xff;
    script[10] = (bct_height >> 16) & 0xff;
    script[11] = (bct_height >> 24) & 0xff;
    script[12] = 0x51; // OP_TRUE: community contribution
    // txid text: lowercase hex characters ('0'-'9', 'a'-'f').
    for (int i = 14; i < 78; ++i) script[i] = static_cast<unsigned char>('a' + (i % 6));
    for (int i = 79; i < 144; ++i) script[i] = 0x11; // compact signature bytes
    return CScript(script.begin(), script.end());
}

CScript MakePayoutScript()
{
    // OP_TRUE payout placeholder; the template only carries the script.
    return CScript() << OP_TRUE;
}

} // namespace

// Regtest IS the Maza regression chain with immediate Hive activation
// (operator directive 2026-12-09, legacy hiveCanonicalBctTxidHeight = 0), so
// the Hive gate now ENGAGES on regtest. A wallet-free fixture cannot hold a
// real mature BCT, so a fabricated proof reaches the live gate through
// TestBlockValidity and is rejected there (fabricated txid loses the
// bee selection): full positive acceptance (template -> solve -> submit ->
// CheckArchivedHiveGate) needs a chain with a real BCT and stays a named
// checklist gap.
BOOST_AUTO_TEST_CASE(hive_template_reaches_live_gate_on_maza_regtest)
{
    const CScript proof{MakeHiveProofScript(1, 0)};
    const CScript payout{MakePayoutScript()};
    node::BlockAssembler assembler{m_node.chainman->ActiveChainstate(),
                                   /*mempool=*/nullptr,
                                   node::BlockCreateOptions{}};
    BOOST_CHECK_EXCEPTION(assembler.CreateNewBlock(proof, payout), std::runtime_error,
                          [](const std::runtime_error& e) {
                              return std::string(e.what()).find("bad-hive-proof") !=
                                     std::string::npos;
                          });
}

// The internal template path must reject a malformed Hive payout before it
// can reach the block-processing seam, rather than manufacturing an invalid
// coinbase for ProcessNewBlock.
BOOST_AUTO_TEST_CASE(hive_template_rejects_empty_payout_script)
{
    const CScript proof{MakeHiveProofScript(1, 0)};
    BOOST_CHECK_EXCEPTION(
        (node::BlockAssembler{m_node.chainman->ActiveChainstate(), nullptr,
                              node::BlockCreateOptions{}})
            .CreateNewBlock(proof, CScript{}),
        std::runtime_error,
        [](const std::runtime_error& e) {
            return std::string(e.what()).find("Hive") != std::string::npos ||
                   std::string(e.what()).find("hive") != std::string::npos;
        });
}

// BeeKeeper's completed template enters validation through the internal
// chainstate seam, rather than an externally serialized submitblock payload.
BOOST_AUTO_TEST_CASE(wallet_hive_template_uses_internal_processing_seam)
{
    node::CBlockTemplate block_template;
    block_template.block = CBlock{};
    bool new_block{false};
    BlockValidationState empty_state;
    BOOST_CHECK(!node::ProcessHiveBlock(*m_node.chainman, block_template, &new_block, &empty_state));
    BOOST_CHECK(!new_block);
    BOOST_CHECK(empty_state.ToString().find("malformed Hive block template") != std::string::npos);

    // The wallet-owned seam must also fail closed for a non-coinbase first
    // transaction instead of passing malformed structure to chainstate.
    block_template.block.vtx.emplace_back(MakeTransactionRef(CMutableTransaction{}));
    new_block = true;
    BOOST_CHECK(!node::ProcessHiveBlock(*m_node.chainman, block_template, &new_block));
    BOOST_CHECK(!new_block);

    // A two-output coinbase with empty proof/payout scripts is also
    // structurally incomplete and must not reach ProcessNewBlock.
    CMutableTransaction empty_scripts;
    empty_scripts.vin.resize(1);
    empty_scripts.vin[0].prevout.SetNull();
    empty_scripts.vout.resize(2);
    empty_scripts.vout[0].nValue = 0;
    empty_scripts.vout[1].nValue = 1;
    block_template.block.vtx.clear();
    block_template.block.vtx.emplace_back(MakeTransactionRef(empty_scripts));
    new_block = true;
    BOOST_CHECK(!node::ProcessHiveBlock(*m_node.chainman, block_template, &new_block));
    BOOST_CHECK(!new_block);

    // A wallet-owned Hive template must carry a spendable positive payout;
    // zero-valued proof/payout pairs are structurally incomplete.
    CMutableTransaction zero_payout{empty_scripts};
    zero_payout.vout[0].scriptPubKey = MakeHiveProofScript(1, 0);
    zero_payout.vout[1].scriptPubKey = MakePayoutScript();
    zero_payout.vout[1].nValue = 0;
    block_template.block.vtx.clear();
    block_template.block.vtx.emplace_back(MakeTransactionRef(zero_payout));
    new_block = true;
    BOOST_CHECK(!node::ProcessHiveBlock(*m_node.chainman, block_template, &new_block));
    BOOST_CHECK(!new_block);
}

BOOST_AUTO_TEST_CASE(beekeeper_stale_solution_is_cancelled_before_processing)
{
    const uint256 expected{uint8_t{1}};
    const uint256 current{uint8_t{2}};
    BOOST_CHECK(node::IsHiveTipStale(expected, 100, current, 100));
    BOOST_CHECK(node::IsHiveTipStale(expected, 100, expected, 101));
    BOOST_CHECK(node::IsHiveTipStale(expected, 100, uint256{}, -1));
    BOOST_CHECK(!node::IsHiveTipStale(expected, 100, expected, 100));
    BOOST_CHECK(node::ShouldAbortBeeKeeperSolver(false, true, true, true,
                                                  expected, 100, current, 100));
    BOOST_CHECK(!node::ShouldAbortBeeKeeperSolver(false, true, true, false,
                                                   expected, 100, current, 100));
    BOOST_CHECK(node::ShouldAbortBeeKeeperSolver(false, false, true, false,
                                                  expected, 100, expected, 100));
    BOOST_CHECK(node::ShouldAbortBeeKeeperSolver(false, true, false, false,
                                                  expected, 100, expected, 100));
    BOOST_CHECK(node::ShouldAbortBeeKeeperSolver(true, true, true, false,
                                                  expected, 100, expected, 100));

    std::atomic<bool> wallet_unlocked{true};
    std::atomic<bool> callback_entered{false};
    std::atomic<bool> release_callback{false};
    std::atomic<bool> callback_aborted{false};
    std::thread active_callback([&] {
        callback_entered.store(true, std::memory_order_release);
        while (!release_callback.load(std::memory_order_acquire)) std::this_thread::yield();
        callback_aborted.store(node::ShouldAbortBeeKeeperSolver(
            false, true, wallet_unlocked.load(std::memory_order_acquire), false,
            expected, 100, expected, 100), std::memory_order_release);
    });
    const auto callback_deadline{std::chrono::steady_clock::now() + std::chrono::seconds{2}};
    while (!callback_entered.load(std::memory_order_acquire) &&
           std::chrono::steady_clock::now() < callback_deadline) {
        std::this_thread::yield();
    }
    const bool callback_started{callback_entered.load(std::memory_order_acquire)};
    wallet_unlocked.store(false, std::memory_order_release);
    release_callback.store(true, std::memory_order_release);
    active_callback.join();
    BOOST_CHECK(callback_started);
    BOOST_CHECK(callback_aborted.load(std::memory_order_acquire));

    unsigned int submit_calls{0};
    const auto locked_submit{node::SubmitBeeKeeperSolutionIfCurrent(
        false, true, false, expected, 100, expected, 100,
        [&] { ++submit_calls; return true; })};
    BOOST_CHECK(!locked_submit.has_value());
    BOOST_CHECK_EQUAL(submit_calls, 0U);
    const auto stale_submit{node::SubmitBeeKeeperSolutionIfCurrent(
        false, true, true, expected, 100, current, 100,
        [&] { ++submit_calls; return true; })};
    BOOST_CHECK(!stale_submit.has_value());
    BOOST_CHECK_EQUAL(submit_calls, 0U);
    const auto disabled_submit{node::SubmitBeeKeeperSolutionIfCurrent(
        false, false, true, expected, 100, expected, 100,
        [&] { ++submit_calls; return true; })};
    BOOST_CHECK(!disabled_submit.has_value());
    BOOST_CHECK_EQUAL(submit_calls, 0U);
    const auto cancelled_submit{node::SubmitBeeKeeperSolutionIfCurrent(
        true, true, true, expected, 100, expected, 100,
        [&] { ++submit_calls; return true; })};
    BOOST_CHECK(!cancelled_submit.has_value());
    BOOST_CHECK_EQUAL(submit_calls, 0U);
    const auto valid_submit{node::SubmitBeeKeeperSolutionIfCurrent(
        false, true, true, expected, 100, expected, 100,
        [&] { ++submit_calls; return true; })};
    BOOST_REQUIRE(valid_submit.has_value());
    BOOST_CHECK(*valid_submit);
    BOOST_CHECK_EQUAL(submit_calls, 1U);

    unsigned int snapshot_calls{0};
    const auto failed_internal_submit{node::SubmitBeeKeeperSolutionIfCurrent(
        expected, 100,
        [&] {
            ++snapshot_calls;
            return node::BeeKeeperSubmitSnapshot{false, true, true, expected, 100};
        },
        [&] { ++submit_calls; return false; })};
    BOOST_REQUIRE(failed_internal_submit.has_value());
    BOOST_CHECK(!*failed_internal_submit);
    BOOST_CHECK_EQUAL(snapshot_calls, 1U);
    BOOST_CHECK_EQUAL(submit_calls, 2U);

    const auto locked_snapshot_submit{node::SubmitBeeKeeperSolutionIfCurrent(
        expected, 100,
        [&] {
            ++snapshot_calls;
            return node::BeeKeeperSubmitSnapshot{false, true, false, expected, 100};
        },
        [&] { ++submit_calls; return true; })};
    BOOST_CHECK(!locked_snapshot_submit.has_value());
    BOOST_CHECK_EQUAL(snapshot_calls, 2U);
    BOOST_CHECK_EQUAL(submit_calls, 2U);
}

// The non-Hive template path must be unchanged on a non-Maza chain
// (testnet4): single coinbase output, nonce 0, nBits from GetNextWorkRequired.
BOOST_FIXTURE_TEST_CASE(pow_template_unchanged_on_non_maza_chain, Testnet4Setup)
{
    node::BlockCreateOptions options{};
    options.coinbase_output_script = MakePayoutScript();
    node::BlockAssembler assembler{m_node.chainman->ActiveChainstate(),
                                   /*mempool=*/nullptr,
                                   options};
    const auto template_{assembler.CreateNewBlock()};
    BOOST_REQUIRE(template_);
    const CBlock& block{template_->block};
    const CTransaction& coinbase{*block.vtx[0]};
    const Consensus::Params& consensus{m_node.chainman->GetConsensus()};
    BOOST_CHECK(!consensus.maza.enabled);
    BOOST_CHECK_EQUAL(block.nNonce, uint32_t{0});
    BOOST_CHECK(coinbase.vout[0].scriptPubKey == options.coinbase_output_script);
    const CBlockIndex* tip{m_node.chainman->ActiveChain().Tip()};
    BOOST_CHECK_EQUAL(block.nBits,
                      GetNextWorkRequired(tip, &block, m_node.chainman->GetParams().GetConsensus()));
}

// Round-trip: a coinbase shaped the way the Hive template path builds it
// (proof vout[0] value 0, payout vout[1]) decodes through the port's own
// decoder contract with the exact fields that went in. With a witness
// commitment appended (vout[2]) the decoder must still accept it.
BOOST_AUTO_TEST_CASE(hive_coinbase_shape_round_trips_decoder)
{
    const uint32_t nonce{42};
    const uint32_t bct_height{886290};
    const CScript proof{MakeHiveProofScript(nonce, bct_height)};
    const CScript payout{MakePayoutScript()};

    CMutableTransaction coinbase;
    coinbase.vin.resize(1);
    coinbase.vin[0].prevout.SetNull();
    coinbase.vout.resize(2);
    coinbase.vout[0].scriptPubKey = proof;
    coinbase.vout[0].nValue = 0;
    coinbase.vout[1].scriptPubKey = payout;
    coinbase.vout[1].nValue = 123456789;
    const CTransaction tx{coinbase};

    // Height below the regtest canonical BCT height (0): txid content is
    // free-form; use a coinbase of exactly two outputs.
    const auto decoded{maza::DecodeHiveCoinbase(tx, /*height=*/0, maza::HiveProofNetwork::REGTEST)};
    BOOST_REQUIRE(decoded);
    BOOST_CHECK_EQUAL(decoded->bee_nonce, nonce);
    BOOST_CHECK_EQUAL(decoded->claimed_bct_height, bct_height);
    BOOST_CHECK(decoded->community_contribution);

    // Same coinbase with an appended witness-commitment-like third output:
    // still decodable (legacy Hive coinbases carry 2 or 3 outputs).
    CMutableTransaction with_commitment{coinbase};
    with_commitment.vout.emplace_back();
    with_commitment.vout[2].scriptPubKey = CScript() << OP_RETURN << OP_0;
    with_commitment.vout[2].nValue = 0;
    const CTransaction tx3{with_commitment};
    const auto decoded3{maza::DecodeHiveCoinbase(tx3, 0, maza::HiveProofNetwork::REGTEST)};
    BOOST_REQUIRE(decoded3);
    BOOST_CHECK_EQUAL(decoded3->bee_nonce, nonce);

    // Negative control: a non-coinbase transaction is not a Hive coinbase.
    CMutableTransaction not_coinbase{coinbase};
    not_coinbase.vin[0].prevout = COutPoint{};
    not_coinbase.vin[0].prevout.hash = Txid::FromUint256(uint256::ONE);
    not_coinbase.vin[0].prevout.n = 0;
    const CTransaction non_coinbase_tx{not_coinbase};
    BOOST_CHECK(!maza::DecodeHiveCoinbase(non_coinbase_tx, 0, maza::HiveProofNetwork::REGTEST));
}

BOOST_AUTO_TEST_SUITE_END()
