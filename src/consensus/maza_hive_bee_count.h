// Distributed under the MIT software license, see COPYING.
#ifndef BITCOIN_CONSENSUS_MAZA_HIVE_BEE_COUNT_H
#define BITCOIN_CONSENSUS_MAZA_HIVE_BEE_COUNT_H

#include <consensus/amount.h>

#include <algorithm>
#include <cassert>
#include <cstdint>
#include <limits>

namespace maza {
struct BeeCostParams {
    bool allow_min_difficulty;
    int halving_interval;
    CAmount cost_factor;
    CAmount minimum_cost;
};

// Supply the verified creation height and effective value after any validated
// donation. This fixture helper does not authenticate the BCT or validate age.
struct VerifiedBct {
    int creation_height;
    CAmount effective_value;
};

enum class BeeCountStatus { ACCEPT, BELOW_MINIMUM, BELOW_COST, NONCE_OUT_OF_RANGE, INVALID_PARAMETERS };
struct BeeCountResult {
    CAmount cost;
    uint32_t count; // Zero when an amount check failed before division.
    BeeCountStatus status;
};

// Maza 0.16.4 validation.cpp:1137-1169 and pow.cpp:739-760.
// Invalid arithmetic parameters or shifts fail closed before division/shifting.
// No chain, proof parsing, or I/O involved.
inline BeeCountResult CheckBeeCount(VerifiedBct bct, uint32_t nonce, const BeeCostParams& params)
{
    if (bct.creation_height < 0 || params.halving_interval <= 0 ||
        params.cost_factor <= 0 || params.minimum_cost <= 0) {
        return {0, 0, BeeCountStatus::INVALID_PARAMETERS};
    }
    const int drop_height = params.allow_min_difficulty ? 10 : 100000;
    const int64_t halvings{(int64_t{bct.creation_height} - drop_height) / params.halving_interval};
    if (halvings < 0 || halvings >= std::numeric_limits<CAmount>::digits + 1) {
        return {0, 0, BeeCountStatus::INVALID_PARAMETERS};
    }
    const CAmount initial = (bct.creation_height >= drop_height ? 1000 : 5000) * COIN;
    const CAmount subsidy = std::max(COIN, initial >> halvings);
    const CAmount cost = std::max(params.minimum_cost, subsidy / params.cost_factor);
    if (bct.effective_value < params.minimum_cost) return {cost, 0, BeeCountStatus::BELOW_MINIMUM};
    if (bct.effective_value < cost) return {cost, 0, BeeCountStatus::BELOW_COST};
    // The historical quotient was assigned to 32-bit unsigned int before
    // comparing. Do not saturate or compare the original int64_t quotient.
    const auto count = static_cast<uint32_t>(bct.effective_value / cost);
    return {cost, count, nonce < count ? BeeCountStatus::ACCEPT : BeeCountStatus::NONCE_OUT_OF_RANGE};
}
} // namespace maza

#endif // BITCOIN_CONSENSUS_MAZA_HIVE_BEE_COUNT_H
