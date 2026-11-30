// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_POW_H
#define BITCOIN_POW_H

#include <consensus/params.h>

#include <cstdint>

class CBlockHeader;
class CBlockIndex;
class uint256;
class arith_uint256;

/**
 * Convert nBits value to target.
 *
 * @param[in] nBits     compact representation of the target
 * @param[in] pow_limit PoW limit (consensus parameter)
 *
 * @return              the proof-of-work target or nullopt if the nBits value
 *                      is invalid (due to overflow or exceeding pow_limit)
 */
std::optional<arith_uint256> DeriveTarget(unsigned int nBits, uint256 pow_limit);

unsigned int GetNextWorkRequired(const CBlockIndex* pindexLast, const CBlockHeader *pblock, const Consensus::Params&);
unsigned int CalculateNextWorkRequired(const CBlockIndex* pindexLast, int64_t nFirstBlockTime, const Consensus::Params&);

/** Check whether a block hash satisfies the proof-of-work requirement specified by nBits */
bool CheckProofOfWork(uint256 hash, unsigned int nBits, const Consensus::Params&);
bool CheckProofOfWorkImpl(uint256 hash, unsigned int nBits, const Consensus::Params&);

/**
 * Return false if the proof-of-work requirement specified by new_nbits at a
 * given height is not possible, given the proof-of-work on the prior block as
 * specified by old_nbits.
 *
 * This function only checks that the new value is within a factor of 4 of the
 * old value for blocks at the difficulty adjustment interval, and otherwise
 * requires the values to be the same.
 *
 * Always returns true on networks where min difficulty blocks are allowed,
 * such as regtest/testnet.
 */
bool PermittedDifficultyTransition(const Consensus::Params& params, int64_t height, uint32_t old_nbits, uint32_t new_nbits);

namespace maza {
/** Parameters for the historical Maza SHA-256 rules, independent of upstream PoW parameters. */
struct SHA256DifficultyParams {
    uint256 pow_limit;
    uint256 starting_target;
    int64_t target_spacing;
    int64_t target_timespan;
    int dgw_height;
    bool allow_min_difficulty;
    bool no_retargeting;
};

/** Pre-DGW rules. The parameters must describe a valid interval and last must have its ancestral history. */
uint32_t GetNextWorkRequiredPreDGW(const CBlockIndex* last, int64_t candidate_time, const SHA256DifficultyParams& params);

/** Legacy DarkGravityWave v3 for SHA256, before the Hive/MinotaurX fork. */
uint32_t DarkGravityWave(const CBlockIndex* last, const SHA256DifficultyParams& params);

/** Select the historical SHA-256 rule by candidate height. Not for post-fork blocks. */
uint32_t GetNextWorkRequiredSHA256(const CBlockIndex* last, int64_t candidate_time, const SHA256DifficultyParams& params);

enum class LWMAAlgorithm : uint8_t { SHA256D = 0, MINOTAURX = 1 };

/** Post-fork Maza PoW retarget for offline mainnet/testnet history, not Hive.
 * The caller selects the algorithm and fork era. Missing history returns the algorithm's limit.
 */
uint32_t GetNextWorkRequiredLWMA(const CBlockIndex* last, int64_t candidate_time, LWMAAlgorithm algorithm, bool testnet);
} // namespace maza

#endif // BITCOIN_POW_H
