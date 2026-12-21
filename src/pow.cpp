// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pow.h>

#include <arith_uint256.h>
#include <chain.h>
#include <primitives/block.h>
#include <uint256.h>
#include <util/check.h>
#include <versionbits.h>

#include <algorithm>
#include <array>

unsigned int GetNextWorkRequired(const CBlockIndex* pindexLast, const CBlockHeader *pblock, const Consensus::Params& params)
{
    assert(pindexLast != nullptr);

    // Maza public chains dispatch to the legacy retarget algorithms instead of
    // the upstream interval rules. The retarget-era boundary is the MinotaurX
    // activation, audit-pinned as hive_activation_height (last DGW block;
    // its child is the first LWMA block): stream evidence at 2128895 (0x1a024e39,
    // DGW) -> 2128896 (0x1e0fffff, LWMA limit). pow_fork_time drives only the
    // proof-hash switch inside LegacyHeaderPoWHash, not the retarget era. Hive
    // marker candidates use the Hive SMA difficulty, which is wired together
    // with the Hive block gate (P0-2e); until then their expectation mismatches
    // nBits and the exact-nBits check in ContextualCheckBlockHeader fails closed.
    if (params.maza.enabled) {
        static VersionBitsCache versionbitscache;
        const bool minotaurx_active{params.fPowNoRetargeting && params.maza.hive_activation_height == 0
            ? true
            : versionbitscache.IsActiveAfter(pindexLast, params, Consensus::DEPLOYMENT_MAZA_MINOTAURX)};
        // Regtest runs Maza consensus with legacy regtest difficulty semantics:
        // no retargeting, every block at the genesis 0x207fffff bits (legacy
        // 0.16.4 CRegTestParams fPowNoRetargeting). Without this the LWMA path
        // returns its hard-coded SHA limit (0x00000fffff...), which is far
        // harder than the regtest genesis target and makes template mining
        // fail ~half the time even at 1M tries.
        if (params.fPowNoRetargeting) return pindexLast->nBits;
        const bool testnet{params.fPowAllowMinDifficultyBlocks};
        if (minotaurx_active) {
            const uint32_t algorithm{(static_cast<uint32_t>(pblock->nVersion) >> 16) & 0xffU};
            if (algorithm > 1) {
                // Unknown post-fork algorithm: return the legacy maximum so
                // the exact-nBits check rejects the header.
                return UintToArith256(params.maza.max_pow_target).GetCompact();
            }
            return maza::GetNextWorkRequiredLWMA(pindexLast, pblock->GetBlockTime(),
                                                 algorithm == 0 ? maza::LWMAAlgorithm::SHA256D : maza::LWMAAlgorithm::MINOTAURX,
                                                 testnet);
        }
        return maza::GetNextWorkRequiredSHA256(pindexLast, pblock->GetBlockTime(),
                                               maza::SHA256DifficultyParams{
                                             .pow_limit = params.powLimit,
                                             .starting_target = params.maza.starting_target,
                                             .target_spacing = params.nPowTargetSpacing,
                                             .target_timespan = params.nPowTargetTimespan,
                                             .dgw_height = params.maza.dgw_height,
                                             .allow_min_difficulty = params.fPowAllowMinDifficultyBlocks,
                                             .no_retargeting = params.fPowNoRetargeting,
                                         });
    }

    unsigned int nProofOfWorkLimit = UintToArith256(params.powLimit).GetCompact();

    // Only change once per difficulty adjustment interval
    if ((pindexLast->nHeight+1) % params.DifficultyAdjustmentInterval() != 0)
    {
        if (params.fPowAllowMinDifficultyBlocks)
        {
            // Special difficulty rule for testnet:
            // If the new block's timestamp is more than 2* 10 minutes
            // then it MUST be a min-difficulty block.
            if (pblock->GetBlockTime() > pindexLast->GetBlockTime() + params.nPowTargetSpacing*2)
                return nProofOfWorkLimit;
            else
            {
                // Return the last non-special-min-difficulty-rules-block
                const CBlockIndex* pindex = pindexLast;
                while (pindex->pprev && pindex->nHeight % params.DifficultyAdjustmentInterval() != 0 && pindex->nBits == nProofOfWorkLimit)
                    pindex = pindex->pprev;
                return pindex->nBits;
            }
        }
        return pindexLast->nBits;
    }

    // Go back by what we want to be 14 days worth of blocks
    int nHeightFirst = pindexLast->nHeight - (params.DifficultyAdjustmentInterval()-1);
    assert(nHeightFirst >= 0);
    const CBlockIndex* pindexFirst = pindexLast->GetAncestor(nHeightFirst);
    assert(pindexFirst);

    return CalculateNextWorkRequired(pindexLast, pindexFirst->GetBlockTime(), params);
}

unsigned int CalculateNextWorkRequired(const CBlockIndex* pindexLast, int64_t nFirstBlockTime, const Consensus::Params& params)
{
    if (params.fPowNoRetargeting)
        return pindexLast->nBits;

    // Limit adjustment step
    int64_t nActualTimespan = pindexLast->GetBlockTime() - nFirstBlockTime;
    if (nActualTimespan < params.nPowTargetTimespan/4)
        nActualTimespan = params.nPowTargetTimespan/4;
    if (nActualTimespan > params.nPowTargetTimespan*4)
        nActualTimespan = params.nPowTargetTimespan*4;

    // Retarget
    const arith_uint256 bnPowLimit = UintToArith256(params.powLimit);
    arith_uint256 bnNew;

    // Special difficulty rule for Testnet4
    if (params.enforce_BIP94) {
        // Here we use the first block of the difficulty period. This way
        // the real difficulty is always preserved in the first block as
        // it is not allowed to use the min-difficulty exception.
        int nHeightFirst = pindexLast->nHeight - (params.DifficultyAdjustmentInterval()-1);
        const CBlockIndex* pindexFirst = pindexLast->GetAncestor(nHeightFirst);
        bnNew.SetCompact(pindexFirst->nBits);
    } else {
        bnNew.SetCompact(pindexLast->nBits);
    }

    bnNew *= nActualTimespan;
    bnNew /= params.nPowTargetTimespan;

    if (bnNew > bnPowLimit)
        bnNew = bnPowLimit;

    return bnNew.GetCompact();
}

// Check that on difficulty adjustments, the new difficulty does not increase
// or decrease beyond the permitted limits.
bool PermittedDifficultyTransition(const Consensus::Params& params, int64_t height, uint32_t old_nbits, uint32_t new_nbits)
{
    // Maza's own retarget algorithms (DGW, LWMA, Hive SMA) carry no upstream
    // 4x transition constraint; the per-block exact-nBits check against the
    // Maza retarget functions in ContextualCheckBlockHeader is authoritative
    // and is audit-validated over the full history through 4510303.
    if (params.maza.enabled) return true;

    if (params.fPowAllowMinDifficultyBlocks) return true;

    if (height % params.DifficultyAdjustmentInterval() == 0) {
        int64_t smallest_timespan = params.nPowTargetTimespan/4;
        int64_t largest_timespan = params.nPowTargetTimespan*4;

        const arith_uint256 pow_limit = UintToArith256(params.powLimit);
        arith_uint256 observed_new_target;
        observed_new_target.SetCompact(new_nbits);

        // Calculate the largest difficulty value possible:
        arith_uint256 largest_difficulty_target;
        largest_difficulty_target.SetCompact(old_nbits);
        largest_difficulty_target *= largest_timespan;
        largest_difficulty_target /= params.nPowTargetTimespan;

        if (largest_difficulty_target > pow_limit) {
            largest_difficulty_target = pow_limit;
        }

        // Round and then compare this new calculated value to what is
        // observed.
        arith_uint256 maximum_new_target;
        maximum_new_target.SetCompact(largest_difficulty_target.GetCompact());
        if (maximum_new_target < observed_new_target) return false;

        // Calculate the smallest difficulty value possible:
        arith_uint256 smallest_difficulty_target;
        smallest_difficulty_target.SetCompact(old_nbits);
        smallest_difficulty_target *= smallest_timespan;
        smallest_difficulty_target /= params.nPowTargetTimespan;

        if (smallest_difficulty_target > pow_limit) {
            smallest_difficulty_target = pow_limit;
        }

        // Round and then compare this new calculated value to what is
        // observed.
        arith_uint256 minimum_new_target;
        minimum_new_target.SetCompact(smallest_difficulty_target.GetCompact());
        if (minimum_new_target > observed_new_target) return false;
    } else if (old_nbits != new_nbits) {
        return false;
    }
    return true;
}

// Bypasses the actual proof of work check during fuzz testing with a simplified validation checking whether
// the most significant bit of the last byte of the hash is set.
bool CheckProofOfWork(uint256 hash, unsigned int nBits, const Consensus::Params& params)
{
    if (EnableFuzzDeterminism()) return (hash.data()[31] & 0x80) == 0;
    return CheckProofOfWorkImpl(hash, nBits, params);
}

std::optional<arith_uint256> DeriveTarget(unsigned int nBits, const uint256 pow_limit)
{
    bool fNegative;
    bool fOverflow;
    arith_uint256 bnTarget;

    bnTarget.SetCompact(nBits, &fNegative, &fOverflow);

    // Check range
    if (fNegative || bnTarget == 0 || fOverflow || bnTarget > UintToArith256(pow_limit))
        return {};

    return bnTarget;
}

bool CheckProofOfWorkImpl(uint256 hash, unsigned int nBits, const Consensus::Params& params)
{
    auto bnTarget{DeriveTarget(nBits, params.powLimit)};
    if (!bnTarget) return false;

    // Check proof of work matches claimed amount
    if (UintToArith256(hash) > bnTarget)
        return false;

    return true;
}

namespace maza {
uint32_t GetNextWorkRequiredPreDGW(const CBlockIndex* last, int64_t candidate_time, const SHA256DifficultyParams& params)
{
    const arith_uint256 pow_limit{UintToArith256(params.pow_limit)};
    const uint32_t limit_bits{pow_limit.GetCompact()};
    if (!last) return limit_bits;

    if (params.target_spacing <= 0 || params.target_timespan <= 0) return limit_bits;
    const int64_t interval{params.target_timespan / params.target_spacing};
    if (interval <= 0) return limit_bits;
    const int64_t averaging_interval{20 * interval}; // 80 blocks with historical parameters.
    const int64_t next_height{int64_t{last->nHeight} + 1};
    if (next_height < averaging_interval) return UintToArith256(params.starting_target).GetCompact();

    if (next_height % interval != 0) {
        if (!params.allow_min_difficulty) return last->nBits;
        if (candidate_time > last->GetBlockTime() + 2 * params.target_spacing) return limit_bits;

        const CBlockIndex* block{last};
        while (block->pprev && block->nHeight % interval != 0 && block->nBits == limit_bits) {
            block = block->pprev;
        }
        return block->nBits;
    }

    const CBlockIndex* first{last};
    for (int64_t i = 1; i < averaging_interval; ++i) {
        assert(first->pprev);
        first = first->pprev;
    }
    if (params.no_retargeting) return last->nBits;

    // Legacy uses a fixed 120 seconds per block here, not target_spacing.
    const int64_t target_timespan{averaging_interval * 120};
    const int64_t elapsed{std::clamp(last->GetBlockTime() - first->GetBlockTime(),
                                     target_timespan * 85 / 100, target_timespan * 120 / 100)};
    arith_uint256 target{arith_uint256{}.SetCompact(last->nBits)};
    target *= static_cast<uint32_t>(elapsed);
    target /= target_timespan;
    return std::min(target, pow_limit).GetCompact();
}

// DarkGravityWave v3 by Evan Duffield, as used by Maza before Hive/MinotaurX.
uint32_t DarkGravityWave(const CBlockIndex* last, const SHA256DifficultyParams& params)
{
    constexpr uint32_t WINDOW{24};
    const arith_uint256 pow_limit{UintToArith256(params.pow_limit)};
    if (!last || last->nHeight < int64_t{WINDOW}) return pow_limit.GetCompact();

    const CBlockIndex* block{last};
    arith_uint256 average;
    average.SetCompact(block->nBits);
    for (uint32_t count = 2; count <= WINDOW; ++count) {
        assert(block->pprev);
        block = block->pprev;
        const arith_uint256 target{arith_uint256{}.SetCompact(block->nBits)};
        // Preserve the legacy recurrence and its truncation at each step.
        average = (average * count + target) / (count + 1);
    }

    // Measure 23 gaps but scale against 24 spacings, as in the legacy code.
    if (params.target_spacing <= 0) return pow_limit.GetCompact();
    const int64_t target_timespan{WINDOW * params.target_spacing};
    const int64_t elapsed{std::clamp(last->GetBlockTime() - block->GetBlockTime(),
                                     target_timespan / 3, target_timespan * 3)};
    average *= static_cast<uint32_t>(elapsed);
    average /= target_timespan;
    return std::min(average, pow_limit).GetCompact();
}

uint32_t GetNextWorkRequiredSHA256(const CBlockIndex* last, int64_t candidate_time, const SHA256DifficultyParams& params)
{
    if (last && int64_t{last->nHeight} + 1 >= params.dgw_height) {
        return DarkGravityWave(last, params);
    }
    return GetNextWorkRequiredPreDGW(last, candidate_time, params);
}

// Modified LWMA-3 by Zawy (from Tom Harding's WT-144), as used in Maza 0.16.4.
// Copyright (c) 2017-2021 The Bitcoin Gold developers, Zawy, iamstenman
// (Microbitcoin), and The Litecoin Cash developers. MIT License.
uint32_t GetNextWorkRequiredLWMA(const CBlockIndex* last, int64_t candidate_time, LWMAAlgorithm algorithm, bool testnet)
{
    constexpr int64_t N{90};
    constexpr int64_t T{2 * 120}; // Twice the legacy block spacing on both networks.
    constexpr int64_t K{N * (N + 1) * T / 2};
    constexpr uint32_t HIVE_NONCE{192};
    constexpr uint256 SHA_LIMIT{"00000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"};
    constexpr uint256 MX_LIMIT{"000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"};
    const auto pow_limit{UintToArith256(algorithm == LWMAAlgorithm::SHA256D ? SHA_LIMIT : MX_LIMIT)};

    if (!last) return pow_limit.GetCompact();
    if (testnet && candidate_time > last->GetBlockTime() + 10 * T) return pow_limit.GetCompact();
    if (last->nHeight < N) return pow_limit.GetCompact();

    std::array<const CBlockIndex*, N> wanted;
    auto out{wanted.rbegin()}; // Walk backward but store oldest first.
    for (auto* block{last}; out != wanted.rend(); block = block->pprev) {
        // The legacy signed version cutoff takes precedence over Hive/algorithm filtering.
        if (!block || block->nVersion >= 0x20000000) return pow_limit.GetCompact();
        const auto type{(static_cast<uint32_t>(block->nVersion) >> 16) & 0xff};
        if (block->nNonce == HIVE_NONCE || type != static_cast<uint8_t>(algorithm)) continue;
        *out++ = block;
    }

    int64_t previous_time{wanted.front()->GetBlockTime()};
    int64_t weighted_solvetimes{0};
    int64_t weight{0};
    arith_uint256 average_target;
    for (const auto* block : wanted) {
        // The oldest sample contributes a one-second solve. Carry the corrected
        // timestamp forward, not the raw timestamp or the capped solve time.
        const int64_t time{std::max(block->GetBlockTime(), previous_time + 1)};
        weighted_solvetimes += std::min(6 * T, time - previous_time) * ++weight;
        previous_time = time;

        const arith_uint256 target{arith_uint256{}.SetCompact(block->nBits)};
        average_target += target / N / K; // Preserve truncation before accumulation.
    }

    const arith_uint256 next_target{average_target * static_cast<uint32_t>(weighted_solvetimes)};
    return std::min(next_target, pow_limit).GetCompact();
}
} // namespace maza
