// Copyright (c) 2026 The Maza developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <maza_pow_validation.h>

#include <arith_uint256.h>
#include <chain.h>
#include <consensus/params.h>
#include <crypto/maza_minotaur.h>
#include <kernel/chainparams.h>
#include <pow.h>
#include <primitives/block.h>
#include <util/chaintype.h>

#include <cstdint>

namespace maza {
LiveProofStatus CheckLiveHeaderProof(const CBlockHeader& header, const Consensus::Params& params)
{
    if (header.nNonce == params.maza.hive_nonce_marker) return LiveProofStatus::HIVE_PENDING;
    const auto pow_hash{LegacyHeaderPoWHash(header, static_cast<uint32_t>(params.maza.pow_fork_time))};
    if (!pow_hash) return LiveProofStatus::INVALID;
    const auto target{DeriveTarget(header.nBits, params.maza.max_pow_target)};
    if (!target) return LiveProofStatus::INVALID;
    return UintToArith256(*pow_hash) <= *target ? LiveProofStatus::VALID : LiveProofStatus::INVALID;
}

HeaderPoWResult CheckArchivedHeaderPoW(const CBlockHeader& header, const CBlockIndex* previous, ChainType chain, MiningEra era)
{
    using enum HeaderPoWResult;
    if (chain != ChainType::MAIN && chain != ChainType::TESTNET) return UNSUPPORTED_CHAIN;
    static const auto MAINNET{CChainParams::MazaPublic(ChainType::MAIN)};
    static const auto TESTNET{CChainParams::MazaPublic(ChainType::TESTNET)};
    const bool testnet{chain == ChainType::TESTNET};
    const auto& consensus{(testnet ? TESTNET : MAINNET)->GetConsensus()};

    // Genesis is identified by its pinned block ID; its nBits differ from the
    // value the general retarget functions return for a null predecessor.
    if (!previous) return header.GetHash() == consensus.hashGenesisBlock ? VALID : WRONG_GENESIS;
    if (!previous->phashBlock || header.hashPrevBlock != previous->GetBlockHash()) return WRONG_PREVIOUS_BLOCK;
    const uint32_t hive_nonce{consensus.maza.hive_nonce_marker};
    if (header.nNonce == hive_nonce) return HIVE_NOT_CHECKED;

    // The legacy hash timestamp cutoff and the branch's versionbits mining
    // era are separate. Replay must determine the latter from chain history.
    const uint32_t fork_time{static_cast<uint32_t>(consensus.maza.pow_fork_time)};
    const auto algorithm{(static_cast<uint32_t>(header.nVersion) >> 16) & 0xffU};
    if ((era == MiningEra::LWMA || header.nTime > fork_time) && algorithm > 1) return UNKNOWN_ALGORITHM;

    uint32_t expected_bits;
    if (era == MiningEra::LWMA) {
        expected_bits = GetNextWorkRequiredLWMA(previous, header.GetBlockTime(), static_cast<LWMAAlgorithm>(algorithm), testnet);
    } else {
        const SHA256DifficultyParams params{
            .pow_limit = consensus.powLimit,
            .starting_target = consensus.maza.starting_target,
            .target_spacing = consensus.nPowTargetSpacing,
            .target_timespan = consensus.nPowTargetTimespan,
            .dgw_height = consensus.maza.dgw_height,
            .allow_min_difficulty = consensus.fPowAllowMinDifficultyBlocks,
            .no_retargeting = consensus.fPowNoRetargeting,
        };
        expected_bits = GetNextWorkRequiredSHA256(previous, header.GetBlockTime(), params);
    }
    if (header.nBits != expected_bits) return WRONG_DIFFICULTY;

    // Legacy independent proof validation uses the larger PoW limit. The
    // contextual difficulty check above already requires exact per-era bits.
    const auto target{DeriveTarget(header.nBits, consensus.maza.max_pow_target)};
    if (!target) return INVALID_PROOF;
    const auto hash{LegacyHeaderPoWHash(header, fork_time)};
    return hash && UintToArith256(*hash) <= *target ? VALID : INVALID_PROOF;
}
} // namespace maza
