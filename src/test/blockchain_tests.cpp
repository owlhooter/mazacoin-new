// Copyright (c) 2017-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <consensus/maza_hive_bee_selection.h>
#include <consensus/maza_hive_binding.h>
#include <consensus/maza_hive_challenge.h>
#include <consensus/maza_hive_proof_decode.h>
#include <consensus/maza_hive_sma.h>
#include <deploymentstatus.h>
#include <init.h>
#include <key.h>
#include <logging.h>
#include <node/blockstorage.h>
#include <node/blockmanager_args.h>
#include <node/chainstatemanager_args.h>
#include <node/kernel_notifications.h>
#include <node/miner.h>
#include <rpc/blockchain.h>
#include <script/solver.h>
#include <sync.h>
#include <test/util/logging.h>
#include <test/util/setup_common.h>
#include <util/string.h>

#include <boost/test/unit_test.hpp>

#include <vector>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <optional>
#include <stdexcept>
#include <string>

using util::ToString;
using node::KernelNotifications;

struct MazaPruningTestSetup : TestChain100Setup {
    MazaPruningTestSetup()
        : TestChain100Setup{ChainType::REGTEST, TestOpts{
              .extra_args = {"-prune=550"},
              .coins_db_in_memory = false,
              .block_tree_db_in_memory = false,
          }}
    {
    }

    ChainstateManager& SimulateNodeRestart()
    {
        ChainstateManager& chainman{*Assert(m_node.chainman)};
        {
            LOCK(chainman.GetMutex());
            for (const auto& chainstate : chainman.m_chainstates) {
                if (chainstate->CanFlushToDisk()) chainstate->ForceFlushStateToDisk();
            }
        }
        m_node.validation_signals->SyncWithValidationInterfaceQueue();
        LOCK(::cs_main);
        chainman.ResetChainstates();
        m_node.notifications = std::make_unique<KernelNotifications>(
            Assert(m_node.shutdown_request), m_node.exit_status, *Assert(m_node.warnings));
        const ChainstateManager::Options chainman_opts{
            .chainparams = chainman.GetParams(),
            .datadir = chainman.m_options.datadir,
            .notifications = *m_node.notifications,
            .signals = m_node.validation_signals.get(),
        };
        node::BlockManager::Options blockman_opts{
            .chainparams = chainman_opts.chainparams,
            .blocks_dir = m_args.GetBlocksDirPath(),
            .notifications = chainman_opts.notifications,
            .block_tree_db_params = DBParams{
                .path = chainman.m_options.datadir / "blocks" / "index",
                .cache_bytes = m_kernel_cache_sizes.block_tree_db,
                .memory_only = m_block_tree_db_in_memory,
            },
        };
        Assert(node::ApplyArgsManOptions(*m_node.args, blockman_opts));
        m_node.chainman.reset();
        m_node.chainman = std::make_unique<ChainstateManager>(
            *Assert(m_node.shutdown_signal), chainman_opts, blockman_opts);
        return *Assert(m_node.chainman);
    }
};

/* Equality between doubles is imprecise. Comparison should be done
 * with a small threshold of tolerance, rather than exact equality.
 */
static bool DoubleEquals(double a, double b, double epsilon)
{
    return std::abs(a - b) < epsilon;
}

static CBlockIndex* CreateBlockIndexWithNbits(uint32_t nbits)
{
    CBlockIndex* block_index = new CBlockIndex();
    block_index->nHeight = 46367;
    block_index->nTime = 1269211443;
    block_index->nBits = nbits;
    return block_index;
}

static void RejectDifficultyMismatch(double difficulty, double expected_difficulty) {
     BOOST_CHECK_MESSAGE(
        DoubleEquals(difficulty, expected_difficulty, 0.00001),
        "Difficulty was " + ToString(difficulty)
            + " but was expected to be " + ToString(expected_difficulty));
}

/* Given a BlockIndex with the provided nbits,
 * verify that the expected difficulty results.
 */
static void TestDifficulty(uint32_t nbits, double expected_difficulty)
{
    CBlockIndex* block_index = CreateBlockIndexWithNbits(nbits);
    double difficulty = GetDifficulty(*block_index);
    delete block_index;

    RejectDifficultyMismatch(difficulty, expected_difficulty);
}

BOOST_FIXTURE_TEST_SUITE(blockchain_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(get_difficulty_for_very_low_target)
{
    TestDifficulty(0x1f111111, 0.000001);
}

BOOST_AUTO_TEST_CASE(get_difficulty_for_low_target)
{
    TestDifficulty(0x1ef88f6f, 0.000016);
}

BOOST_AUTO_TEST_CASE(get_difficulty_for_mid_target)
{
    TestDifficulty(0x1df88f6f, 0.004023);
}

BOOST_AUTO_TEST_CASE(get_difficulty_for_high_target)
{
    TestDifficulty(0x1cf88f6f, 1.029916);
}

BOOST_AUTO_TEST_CASE(get_difficulty_for_very_high_target)
{
    TestDifficulty(0x12345678, 5913134931067755359633408.0);
}

//! Prune chain from height down to genesis block and check that
//! GetPruneHeight returns the correct value
static void CheckGetPruneHeight(const node::BlockManager& blockman, const CChain& chain, int height) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    AssertLockHeld(::cs_main);

    // Emulate pruning all blocks from `height` down to the genesis block
    // by unsetting the `BLOCK_HAVE_DATA` flag from `nStatus`
    for (CBlockIndex* it{chain[height]}; it != nullptr && it->nHeight > 0; it = it->pprev) {
        it->nStatus &= ~BLOCK_HAVE_DATA;
    }

    const auto prune_height{GetPruneHeight(blockman, chain)};
    BOOST_REQUIRE(prune_height.has_value());
    BOOST_CHECK_EQUAL(*prune_height, height);
}

BOOST_FIXTURE_TEST_CASE(get_prune_height, TestChain100Setup)
{
    LOCK(::cs_main);
    const auto& chain = m_node.chainman->ActiveChain();
    const auto& blockman = m_node.chainman->m_blockman;

    // Fresh chain of 100 blocks without any pruned blocks, so std::nullopt should be returned
    BOOST_CHECK(!GetPruneHeight(blockman, chain).has_value());

    // Start pruning
    CheckGetPruneHeight(blockman, chain, 1);
    CheckGetPruneHeight(blockman, chain, 99);
    CheckGetPruneHeight(blockman, chain, 100);
}

BOOST_FIXTURE_TEST_CASE(maza_prune_range_respects_hive_retention, TestChain100Setup)
{
    LOCK(cs_main);
    auto& chainstate{m_node.chainman->ActiveChainstate()};
    auto& consensus{const_cast<Consensus::Params&>(m_node.chainman->GetConsensus())};
    CBlockIndex* const original_tip{chainstate.m_chain.Tip()};
    BOOST_REQUIRE(original_tip);
    const auto original_maza{consensus.maza};
    struct RestoreState {
        Chainstate& chainstate;
        CBlockIndex* original_tip;
        Consensus::Params& consensus;
        Consensus::Params::Maza original_maza;
        ~RestoreState()
        {
            chainstate.m_chain.SetTip(*original_tip);
            consensus.maza = original_maza;
        }
    } restore{chainstate, original_tip, consensus, original_maza};

    consensus.maza.enabled = true;
    consensus.maza.hive_gate.bee_gestation_blocks = 40;
    consensus.maza.hive_gate.bee_lifespan_blocks = 100;
    std::vector<CBlockIndex> synthetic_chain(501);
    for (int height{0}; height < static_cast<int>(synthetic_chain.size()); ++height) {
        auto& index{synthetic_chain[height]};
        index.nHeight = height;
        index.pprev = height == 0 ? nullptr : &synthetic_chain[height - 1];
        index.BuildSkip();
    }
    chainstate.m_chain.SetTip(synthetic_chain.back());
    BOOST_CHECK_EQUAL(chainstate.GetPruneRange(500).second, 72);
    BOOST_CHECK_EQUAL(chainstate.GetPruneRange(50).second, 50);

    chainstate.m_chain.SetTip(synthetic_chain[427]);
    BOOST_CHECK_EQUAL(chainstate.GetPruneRange(500).second, 0);
    chainstate.m_chain.SetTip(synthetic_chain[428]);
    BOOST_CHECK_EQUAL(chainstate.GetPruneRange(500).second, 0);
    chainstate.m_chain.SetTip(synthetic_chain[429]);
    BOOST_CHECK_EQUAL(chainstate.GetPruneRange(500).second, 1);

    // A competing active branch rooted at height 250 must derive its prune
    // boundary from its own shorter tip, not the former height-500 branch.
    std::vector<CBlockIndex> reorg_chain(180);
    for (int offset{0}; offset < static_cast<int>(reorg_chain.size()); ++offset) {
        auto& index{reorg_chain[offset]};
        index.nHeight = 251 + offset;
        index.pprev = offset == 0 ? &synthetic_chain[250] : &reorg_chain[offset - 1];
        index.BuildSkip();
    }
    chainstate.m_chain.SetTip(reorg_chain.back());
    BOOST_CHECK_EQUAL(chainstate.m_chain.Height(), 430);
    BOOST_CHECK_EQUAL(chainstate.GetPruneRange(500).second, 2);
}

BOOST_AUTO_TEST_CASE(maza_prune_target_shortfall_predicate)
{
    using node::MazaPruneTargetBlockedByRetention;
    BOOST_CHECK(MazaPruneTargetBlockedByRetention(true, 800, 500, 200, 100, 100));
    BOOST_CHECK(!MazaPruneTargetBlockedByRetention(false, 800, 500, 200, 100, 100));
    BOOST_CHECK(!MazaPruneTargetBlockedByRetention(true, 500, 500, 200, 100, 100));
    BOOST_CHECK(!MazaPruneTargetBlockedByRetention(true, 800, 500, 100, 100, 100));
    BOOST_CHECK(!MazaPruneTargetBlockedByRetention(true, 800, 500, 200, 100, 99));
}

BOOST_AUTO_TEST_CASE(maza_hive_prune_retention_floor_exact_boundaries)
{
    auto params{CChainParams::MazaPublic(ChainType::TESTNET)};
    auto& consensus{const_cast<Consensus::Params&>(params->GetConsensus())};
    consensus.maza.hive_gate.bee_gestation_blocks = 40;
    consensus.maza.hive_gate.bee_lifespan_blocks = 100;

    const int floor{GetMinimumBlocksToKeep(consensus)};
    BOOST_CHECK_EQUAL(floor, 428);
    BOOST_CHECK_EQUAL(GetMaxPruneHeight(1000, consensus), 572);
    BOOST_CHECK_EQUAL(ClampManualPruneHeight(1000, 1000, consensus), 572);
    BOOST_CHECK_EQUAL(ClampManualPruneHeight(571, 1000, consensus), 571);
}

BOOST_FIXTURE_TEST_CASE(maza_automatic_prune_logs_retention_limited_target, MazaPruningTestSetup)
{
    auto& chainman{*Assert(m_node.chainman)};
    auto& blockman{chainman.m_blockman};
    auto& consensus{const_cast<Consensus::Params&>(chainman.GetConsensus())};
    consensus.maza.hive_gate.bee_gestation_blocks = 40;
    consensus.maza.hive_gate.bee_lifespan_blocks = 100;
    mineBlocks(1001);
    BOOST_REQUIRE_EQUAL(chainman.ActiveTip()->nHeight, 1101);

    const fs::path log_path{m_node.args->GetDataDirBase() / "maza_automatic_prune.log"};
    struct RestoreLogSettings {
        fs::path file_path;
        bool reopen_file;
        bool print_to_file;
        BCLog::Level level;
        ~RestoreLogSettings()
        {
            auto& logger{LogInstance()};
            logger.m_file_path = file_path;
            LogInfo("Restore log file after Maza automatic-prune test");
            logger.m_reopen_file = reopen_file;
            logger.m_print_to_file = print_to_file;
            logger.SetLogLevel(level);
        }
    } restore_log{LogInstance().m_file_path, LogInstance().m_reopen_file,
                  LogInstance().m_print_to_file, LogInstance().LogLevel()};
    LogInstance().m_file_path = log_path;
    LogInstance().m_reopen_file = true;
    LogInstance().m_print_to_file = true;
    LogInstance().SetLogLevel(BCLog::Level::Debug);
    LogInfo("Begin Maza automatic-prune log capture");

    uint64_t original_file_size{0};
    {
        LOCK(::cs_main);
        const int active_file{chainman.ActiveTip()->GetBlockPos().nFile};
        kernel::CBlockFileInfo* const active_info{blockman.GetBlockFileInfo(active_file)};
        BOOST_REQUIRE(active_info);
        original_file_size = active_info->nSize;
        active_info->nSize = blockman.GetPruneTarget() + 1_MiB;
    }
    chainman.ActiveChainstate().PruneAndFlush();
    {
        LOCK(::cs_main);
        BOOST_CHECK_EQUAL(chainman.ActiveTip()->nHeight, 1101);
        BOOST_CHECK(!blockman.IsBlockPruned(*chainman.ActiveTip()));
        const int active_file{chainman.ActiveTip()->GetBlockPos().nFile};
        kernel::CBlockFileInfo* const active_info{blockman.GetBlockFileInfo(active_file)};
        BOOST_REQUIRE(active_info);
        active_info->nSize = original_file_size;
    }
    std::ifstream log_file{log_path.std_path()};
    const std::string log_text{std::istreambuf_iterator<char>{log_file}, std::istreambuf_iterator<char>{}};
    BOOST_CHECK(log_text.find("Maza Hive retention floor prevents reaching prune target") != std::string::npos);
    BOOST_CHECK(log_text.find("retain=428 blocks") != std::string::npos);
}

BOOST_FIXTURE_TEST_CASE(maza_manual_pruning_keeps_the_live_bct_window, MazaPruningTestSetup)
{
    auto& chainman{*Assert(m_node.chainman)};
    auto& blockman{chainman.m_blockman};
    BOOST_REQUIRE(blockman.IsPruneMode());
    auto& consensus{const_cast<Consensus::Params&>(chainman.GetConsensus())};
    const auto original_maza{consensus.maza};
    struct RestoreConsensus {
        Consensus::Params& consensus;
        Consensus::Params::Maza original;
        ~RestoreConsensus() { consensus.maza = original; }
    } restore{consensus, original_maza};
    consensus.maza.hive_gate.bee_gestation_blocks = 40;
    consensus.maza.hive_gate.bee_lifespan_blocks = 100;

    CBlockIndex* const old_tip{chainman.ActiveTip()};
    BOOST_REQUIRE(old_tip);
    const int old_file{old_tip->GetBlockPos().nFile};
    WITH_LOCK(chainman.GetMutex(), blockman.GetBlockFileInfo(old_file)->nSize = node::MAX_BLOCKFILE_SIZE);
    CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    mineBlocks(428);
    CBlockIndex* const new_tip{chainman.ActiveTip()};
    BOOST_REQUIRE(new_tip);
    BOOST_REQUIRE_EQUAL(new_tip->nHeight, 529);
    const uint256 retained_tip_hash{new_tip->GetBlockHash()};

    PruneBlockFilesManual(chainman.ActiveChainstate(), /*nManualPruneHeight=*/500);
    BOOST_CHECK(!(old_tip->nStatus & BLOCK_HAVE_DATA));
    BOOST_CHECK(new_tip->nStatus & BLOCK_HAVE_DATA);
    BOOST_CHECK(blockman.IsBlockPruned(*old_tip));
    BOOST_CHECK(!blockman.IsBlockPruned(*new_tip));
    bool pruned_files_recorded{false};
    BOOST_CHECK(blockman.m_block_tree_db->ReadFlag("prunedblockfiles", pruned_files_recorded));
    BOOST_CHECK(pruned_files_recorded);
    WITH_LOCK(chainman.GetMutex(), blockman.WriteBlockIndexDB());
    blockman.m_have_pruned = false;
    BOOST_REQUIRE(blockman.LoadBlockIndexDB(std::nullopt));
    BOOST_CHECK(blockman.m_have_pruned);
    bool reloaded_prune_flag{false};
    BOOST_CHECK(blockman.m_block_tree_db->ReadFlag("prunedblockfiles", reloaded_prune_flag));
    BOOST_CHECK(reloaded_prune_flag);
    BOOST_CHECK(chainman.ActiveTip()->GetBlockHash() == retained_tip_hash);
    BOOST_CHECK_EQUAL(chainman.ActiveTip()->nHeight, 529);
    BOOST_CHECK(blockman.IsBlockPruned(*old_tip));
    BOOST_CHECK(!blockman.IsBlockPruned(*new_tip));
    CBlockIndex header_only_index;
    header_only_index.nStatus = BLOCK_VALID_TREE;
    BOOST_CHECK(!blockman.IsBlockPruned(header_only_index));
    CBlockIndex data_present_index;
    data_present_index.nStatus = BLOCK_HAVE_DATA;
    data_present_index.nTx = 1;
    BOOST_CHECK(!blockman.IsBlockPruned(data_present_index));
    data_present_index.nStatus = BLOCK_VALID_TREE;
    BOOST_CHECK(blockman.IsBlockPruned(data_present_index));
    blockman.m_have_pruned = false;
    BOOST_CHECK(!blockman.IsBlockPruned(*old_tip));
    blockman.m_have_pruned = true;
    BOOST_CHECK(blockman.IsBlockPruned(*old_tip));
    CBlock disk_block;
    BOOST_CHECK(!blockman.ReadBlock(disk_block, *old_tip));
    BOOST_CHECK(blockman.ReadBlock(disk_block, *new_tip));
    BOOST_CHECK(!fs::exists(blockman.GetBlockPosFilename(old_tip->GetBlockPos())));
    BOOST_CHECK(fs::exists(blockman.GetBlockPosFilename(new_tip->GetBlockPos())));
    BOOST_CHECK_EQUAL(chainman.ActiveChainstate().GetPruneRange(500).second, 101);
}

BOOST_FIXTURE_TEST_CASE(maza_pruned_state_survives_chainmanager_restart, MazaPruningTestSetup)
{
    auto& chainman{*Assert(m_node.chainman)};
    auto& blockman{chainman.m_blockman};
    auto& consensus{const_cast<Consensus::Params&>(chainman.GetConsensus())};
    const auto original_maza{consensus.maza};
    struct RestoreConsensus {
        Consensus::Params* consensus;
        Consensus::Params::Maza original;
        ~RestoreConsensus() { consensus->maza = original; }
    } restore{&consensus, original_maza};
    consensus.maza.hive_gate.bee_gestation_blocks = 40;
    consensus.maza.hive_gate.bee_lifespan_blocks = 100;

    const CBlockIndex* const old_tip{chainman.ActiveTip()};
    BOOST_REQUIRE(old_tip);
    const uint256 pruned_hash{old_tip->GetBlockHash()};
    WITH_LOCK(chainman.GetMutex(), blockman.GetBlockFileInfo(old_tip->GetBlockPos().nFile)->nSize = node::MAX_BLOCKFILE_SIZE);
    CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    mineBlocks(428);
    CBlockIndex* const retained_tip{chainman.ActiveTip()};
    BOOST_REQUIRE(retained_tip);
    const uint256 retained_tip_hash{retained_tip->GetBlockHash()};
    BOOST_REQUIRE_EQUAL(retained_tip->nHeight, 529);

    PruneBlockFilesManual(chainman.ActiveChainstate(), /*nManualPruneHeight=*/500);
    BOOST_REQUIRE(blockman.m_have_pruned);
    BOOST_REQUIRE(blockman.IsBlockPruned(*old_tip));

    ChainstateManager& restarted{SimulateNodeRestart()};
    auto& restarted_consensus{const_cast<Consensus::Params&>(restarted.GetConsensus())};
    restore.consensus = &restarted_consensus;
    LoadVerifyActivateChainstate();
    {
        LOCK(::cs_main);
        BOOST_CHECK(restarted.m_blockman.m_have_pruned);
        BOOST_CHECK(restarted.ActiveTip()->GetBlockHash() == retained_tip_hash);
        const CBlockIndex* const reloaded_pruned_index{restarted.m_blockman.LookupBlockIndex(pruned_hash)};
        BOOST_REQUIRE(reloaded_pruned_index);
        BOOST_CHECK(restarted.m_blockman.IsBlockPruned(*reloaded_pruned_index));
        BOOST_CHECK(!restarted.m_blockman.IsBlockPruned(*restarted.ActiveTip()));
        const auto pruned_read{ReadLiveHiveBctBlock(
            restarted.m_blockman, *reloaded_pruned_index,
            restarted.GetParams().GenesisBlock().vtx.front()->GetHash().ToUint256())};
        BOOST_CHECK(pruned_read.status == maza::DiskStatus::PRUNED);
        CBlock active_block;
        BOOST_REQUIRE(restarted.m_blockman.ReadBlock(active_block, *restarted.ActiveTip()));
        const uint256 retained_txid{active_block.vtx.front()->GetHash().ToUint256()};
        const auto retained_read{ReadLiveHiveBctBlock(restarted.m_blockman, *restarted.ActiveTip(), retained_txid)};
        BOOST_CHECK(retained_read.status == maza::DiskStatus::READ);
        BOOST_REQUIRE_EQUAL(retained_read.matches.size(), 1);
        BOOST_CHECK(retained_read.matches.front() == retained_txid);
        CBlockIndex missing_file_index{active_block};
        const uint256 retained_block_hash{restarted.ActiveTip()->GetBlockHash()};
        missing_file_index.phashBlock = &retained_block_hash;
        missing_file_index.nStatus = restarted.ActiveTip()->nStatus;
        missing_file_index.nDataPos = restarted.ActiveTip()->nDataPos;
        missing_file_index.nTx = restarted.ActiveTip()->nTx;
        missing_file_index.nFile = 999999;
        BOOST_CHECK(!restarted.m_blockman.IsBlockPruned(missing_file_index));
        const auto unreadable_read{ReadLiveHiveBctBlock(restarted.m_blockman, missing_file_index, retained_txid)};
        BOOST_CHECK(unreadable_read.status == maza::DiskStatus::UNREADABLE);
    }

    // Admit a height-zero BCT claim at the block-age boundary, then produce a
    // valid signed/selected candidate. Its missing active coin must reach the
    // pruned historical index through the production CheckLiveHiveGate path.
    restarted_consensus.maza.hive_gate.bee_lifespan_blocks = 1000;
    std::string hive_challenge;
    uint32_t hive_bits{0};
    {
        LOCK(::cs_main);
        const auto challenge{maza::HiveChallenge(*restarted.ActiveTip())};
        BOOST_REQUIRE(challenge);
        hive_challenge = *challenge;
        const auto activation{MazaMinotaurXStateAfter(
            restarted.ActiveTip(), restarted_consensus, restarted.m_versionbitscache)};
        const auto& hive_params{restarted_consensus.maza.hive_gate};
        const maza::HiveSmaParams sma{
            UintToArith256(hive_params.hive_sma_pow_limit), restarted_consensus.maza.hive_nonce_marker,
            hive_params.hive_sma_window, hive_params.hive_sma_spacing};
        hive_bits = maza::GetNextHiveWorkRequiredSMA(
            restarted.ActiveTip(), sma, activation.first_active_parent_height);
    }
    CKey signing_key;
    signing_key.MakeNewKey(true);
    std::vector<unsigned char> compact_signature;
    BOOST_REQUIRE(signing_key.SignCompact(maza::ChallengeHash(hive_challenge), compact_signature));
    const CScript payout_script{GetScriptForRawPubKey(signing_key.GetPubKey())};
    const std::string missing_bct_txid(64, '1');
    std::optional<uint32_t> selected_nonce;
    for (uint32_t nonce{0}; nonce < 10000; ++nonce) {
        if (maza::BeeSelectionPass(maza::BeeSelectionHash(hive_challenge, missing_bct_txid, nonce), hive_bits)) {
            selected_nonce = nonce;
            break;
        }
    }
    BOOST_REQUIRE(selected_nonce);
    const auto proof_bytes{maza::EncodeSignedHiveProofScript(
        *selected_nonce, 0, /*community_contribution=*/false, missing_bct_txid, compact_signature)};
    BOOST_REQUIRE(proof_bytes);
    const CScript proof_script{proof_bytes->begin(), proof_bytes->end()};
    std::string gate_rejection;
    try {
        node::BlockAssembler assembler{restarted.ActiveChainstate(), /*mempool=*/nullptr,
                                       node::BlockCreateOptions{}};
        (void)assembler.CreateNewBlock(proof_script, payout_script);
    } catch (const std::runtime_error& error) {
        gate_rejection = error.what();
    }
    BOOST_CHECK_MESSAGE(gate_rejection.find("status 10: pruned") != std::string::npos,
                        "full live Hive gate did not reject the signed, selection-passing pruned claim as PRUNED: "
                            << gate_rejection);
}


BOOST_AUTO_TEST_CASE(num_chain_tx_max)
{
    CBlockIndex block_index{};
    block_index.m_chain_tx_count = std::numeric_limits<uint64_t>::max();
    BOOST_CHECK_EQUAL(block_index.m_chain_tx_count, std::numeric_limits<uint64_t>::max());
}

BOOST_FIXTURE_TEST_CASE(invalidate_block, TestChain100Setup)
{
    const CChain& active{*WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return &Assert(m_node.chainman)->ActiveChain())};

    // Check BlockStatus when doing InvalidateBlock()
    BlockValidationState state;
    auto* orig_tip = active.Tip();
    int height_to_invalidate = orig_tip->nHeight - 10;
    auto* tip_to_invalidate = active[height_to_invalidate];
    m_node.chainman->ActiveChainstate().InvalidateBlock(state, tip_to_invalidate);

    // tip_to_invalidate just got invalidated, so it's BLOCK_FAILED_VALID
    WITH_LOCK(::cs_main, assert(tip_to_invalidate->nStatus & BLOCK_FAILED_VALID));

    // check all ancestors of the invalidated block are validated up to BLOCK_VALID_TRANSACTIONS and are not invalid
    auto pindex = tip_to_invalidate->pprev;
    while (pindex) {
        WITH_LOCK(::cs_main, assert(pindex->IsValid(BLOCK_VALID_TRANSACTIONS)));
        WITH_LOCK(::cs_main, assert((pindex->nStatus & BLOCK_FAILED_VALID) == 0));
        pindex = pindex->pprev;
    }

    // check all descendants of the invalidated block are BLOCK_FAILED_VALID
    pindex = orig_tip;
    while (pindex && pindex != tip_to_invalidate) {
        WITH_LOCK(::cs_main, assert(pindex->nStatus & BLOCK_FAILED_VALID));
        pindex = pindex->pprev;
    }
}

BOOST_AUTO_TEST_SUITE_END()
