// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2017 The Bitcoin Core developers
// Copyright (c) 2014-2022 The MAZA Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/maza_hive_chainwork.h>

#include <chain.h>

#include <algorithm>
#include <cassert>
#include <cmath>
#include <limits>

namespace maza {
namespace {
// Legacy RPC difficulty for an already-selected Hive block: use raw nBits,
// the diff-1 mantissa, and exponent 29, not the Hive target limit.
double HiveDifficulty(uint32_t bits)
{
    int exponent = bits >> 24;
    const uint32_t mantissa = bits & 0x00ffffff;
    // Preserve legacy positive infinity without dividing by zero.
    if (mantissa == 0) return std::numeric_limits<double>::infinity();
    double difficulty = 65535.0 / mantissa;
    for (; exponent < 29; ++exponent) difficulty *= 256.0;
    for (; exponent > 29; --exponent) difficulty /= 256.0;
    return difficulty;
}
} // namespace

std::optional<arith_uint256> GetHiveWeightedBlockProof(const CBlockIndex& block,
                                                      const HiveChainworkParams& params,
                                                      bool active_for_child)
{
    arith_uint256 work = GetBitsProof(block.nBits);
    if (work == 0) return work;

    const auto is_hive = [&](const CBlockIndex& index) { return index.nNonce == params.nonce_marker; };
    const CBlockIndex* prev = block.pprev;
    if (is_hive(block)) {
        // The preceding PoW contribution predates the activation-gated boost.
        while (prev && is_hive(*prev)) prev = prev->pprev;
        if (!prev) return std::nullopt;
        const auto preceding_work = GetBitsProof(prev->nBits);
        if (preceding_work == 0) return preceding_work;
        work += preceding_work;
        if (active_for_child) {
            assert(params.max_hive_weight >= params.min_hive_weight);
            assert(params.max_hive_difficulty > 0 && std::isfinite(params.max_hive_difficulty));
            const double ratio = std::min(HiveDifficulty(block.nBits) / params.max_hive_difficulty, 1.0);
            // Round the product before addition as in the legacy non-FMA build.
            const volatile double scaled = ratio * (params.max_hive_weight - params.min_hive_weight);
            work *= static_cast<uint32_t>(std::floor(scaled + params.min_hive_weight));
        }
    } else if (active_for_child) {
        uint32_t weight = params.max_pow_weight;
        double difficulty{0};
        for (; weight > 0; --weight) {
            if (!prev) return std::nullopt;
            if (is_hive(*prev)) {
                difficulty = HiveDifficulty(prev->nBits);
                break;
            }
            if (!prev->pprev) return std::nullopt; // Legacy asserts even on the last miss.
            prev = prev->pprev;
        }
        if (difficulty < params.pow_split1) weight >>= 1;
        if (difficulty < params.pow_split2) weight >>= 1;
        work *= std::max(weight, uint32_t{1});
    }
    return work;
}
} // namespace maza
