// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_MAZA_HIVE_CHAINWORK_H
#define BITCOIN_CONSENSUS_MAZA_HIVE_CHAINWORK_H

#include <arith_uint256.h>

#include <cstdint>
#include <optional>

class CBlockIndex;

namespace maza {
struct HiveChainworkParams {
    uint32_t nonce_marker;
    uint32_t min_hive_weight;
    uint32_t max_hive_weight; // At least min_hive_weight.
    uint32_t max_pow_weight;
    double max_hive_difficulty; // Positive and finite.
    double pow_split1;
    double pow_split2;
};

/** Legacy work contribution of block, not cumulative chainwork.
 *  Walks only block.pprev on its own branch. The caller supplies legacy
 *  MinotaurX deployment state queried with &block as the parent (state for
 *  its child, not the state obtained by querying block.pprev).
 *  Invalid current compact or required preceding PoW compact returns zero.
 *  An absent ancestor where the legacy routine requires one returns nullopt.
 *  Does not validate block type, PoW, Hive proofs, or activation itself.
 */
std::optional<arith_uint256> GetHiveWeightedBlockProof(const CBlockIndex& block,
                                                      const HiveChainworkParams& params,
                                                      bool active_for_child);
} // namespace maza

#endif // BITCOIN_CONSENSUS_MAZA_HIVE_CHAINWORK_H
