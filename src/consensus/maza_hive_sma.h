// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_MAZA_HIVE_SMA_H
#define BITCOIN_CONSENSUS_MAZA_HIVE_SMA_H

#include <arith_uint256.h>

#include <cstdint>
#include <optional>

class CBlockIndex;

namespace maza {
struct HiveSmaParams {
    arith_uint256 pow_limit;
    uint32_t nonce_marker;
    uint32_t window; // Number of Hive samples; must be positive.
    uint32_t spacing; // Target total blocks per Hive block; must be positive.
};

/** Compute the next Hive nBits from the candidate's parent on its own branch.
 *  first_active_parent_height is the first parent whose legacy MinotaurX BIP9
 *  state for its child is ACTIVE (activation block height minus one). Use
 *  std::nullopt if the branch has not activated. The caller supplies branch-local
 *  deployment context and decides whether Hive rules apply to the candidate.
 *  Neither the PoW hash-switch timestamp nor the PoW LWMA version cutoff gives
 *  this boundary. Insufficient history returns pow_limit in compact form.
 */
uint32_t GetNextHiveWorkRequiredSMA(const CBlockIndex* last, const HiveSmaParams& params,
                                  std::optional<int> first_active_parent_height);
} // namespace maza

#endif // BITCOIN_CONSENSUS_MAZA_HIVE_SMA_H
