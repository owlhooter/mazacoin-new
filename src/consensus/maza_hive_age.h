// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_CONSENSUS_MAZA_HIVE_AGE_H
#define BITCOIN_CONSENSUS_MAZA_HIVE_AGE_H

#include <cstdint>

namespace maza {
struct BeeAgeLimits {
    int gestation;
    int lifespan;
};

constexpr int64_t MaxBeeAgeDepth(BeeAgeLimits limits)
{
    return int64_t{limits.gestation} + limits.lifespan;
}

constexpr bool IsValidBeeAgeLimits(BeeAgeLimits limits)
{
    return limits.gestation >= 0 && limits.lifespan >= 0;
}

// Public network parameters from Maza 0.16.4 (not regtest).
inline constexpr BeeAgeLimits MAIN_BEE_AGE{30 * 24, 30 * 24 * 14};
inline constexpr BeeAgeLimits TESTNET_BEE_AGE{40, 48 * 24 * 14};

/** Offline age check only. found_height must come from a verified lookup on the candidate's branch. */
constexpr bool CheckBeeCreationAge(int candidate_height, uint32_t claimed_height, uint32_t found_height, BeeAgeLimits limits)
{
    const int64_t depth{int64_t{candidate_height} - found_height};
    return IsValidBeeAgeLimits(limits) && claimed_height == found_height &&
           depth >= limits.gestation && depth <= MaxBeeAgeDepth(limits);
}
} // namespace maza

#endif // BITCOIN_CONSENSUS_MAZA_HIVE_AGE_H
