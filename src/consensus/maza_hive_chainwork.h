// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_MAZA_HIVE_CHAINWORK_H
#define BITCOIN_CONSENSUS_MAZA_HIVE_CHAINWORK_H

#include <arith_uint256.h>

#include <cstdint>
#include <deque>
#include <optional>

namespace Consensus { struct Params; }

class CBlockIndex;
class CBlockHeader;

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

/** Bounded-memory accumulator for untrusted sequential headers. */
class HiveChainworkState {
public:
    // activation_height is the last block before MinotaurX chainwork applies.
    HiveChainworkState(const CBlockIndex& chain_start, const HiveChainworkParams& params,
                       int activation_height);
    HiveChainworkState(const CBlockIndex& chain_start, const HiveChainworkParams& params,
                       const Consensus::Params& consensus);
    std::optional<arith_uint256> AddHeader(const CBlockHeader& header, int height);

private:
    HiveChainworkParams m_params;
    int m_activation_height;

    const Consensus::Params* m_consensus{nullptr};
    uint32_t m_period{0};
    uint32_t m_threshold{0};
    uint32_t m_signals{0};
    int m_bit{-1};
    int64_t m_start_time{0};
    int64_t m_timeout{0};
    int m_min_activation_height{0};
    int m_deployment_state{0};
    std::deque<int64_t> m_recent_times;

    uint32_t m_last_pow_bits{0};
    bool m_have_last_pow{false};
    uint32_t m_recent_hive_bits{0};
    bool m_have_recent_hive{false};
    uint32_t m_blocks_since_hive{0};
    uint64_t m_ancestor_depth{0};
};
} // namespace maza

#endif // BITCOIN_CONSENSUS_MAZA_HIVE_CHAINWORK_H
