// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2017 The Bitcoin Core developers
// Copyright (c) 2014-2022 The MAZA Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/maza_hive_sma.h>

#include <chain.h>

#include <algorithm>
#include <cassert>

namespace maza {
uint32_t GetNextHiveWorkRequiredSMA(const CBlockIndex* last, const HiveSmaParams& params,
                                  std::optional<int> first_active_parent_height)
{
    // Malformed synthetic/regtest parameters must fail closed instead of
    // reaching the sample division below.  Valid Maza chain parameters are
    // positive; returning the configured limit preserves the legacy
    // insufficient-history result without weakening validation.
    if (params.window == 0 || params.spacing == 0) return params.pow_limit.GetCompact();
    if (!first_active_parent_height) return params.pow_limit.GetCompact();

    arith_uint256 target;
    uint32_t samples{0};
    uint32_t traversed{0};
    for (auto* block{last}; block && block->pprev && block->nHeight >= *first_active_parent_height;
         block = block->pprev) {
        ++traversed; // Both PoW and Hive blocks contribute, including the oldest sample.
        if (block->nNonce != params.nonce_marker) continue;
        target += arith_uint256{}.SetCompact(block->nBits);
        if (++samples == params.window) break;
    }
    if (samples != params.window) return params.pow_limit.GetCompact();

    // Preserve legacy truncation and 256-bit wrap before clamping.
    target /= samples;
    target *= traversed;
    target /= uint64_t{samples} * params.spacing;
    return std::min(target, params.pow_limit).GetCompact();
}
} // namespace maza
