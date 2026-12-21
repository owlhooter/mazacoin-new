// Distributed under the MIT software license, see COPYING.
#ifndef BITCOIN_CONSENSUS_MAZA_HIVE_SOLVER_H
#define BITCOIN_CONSENSUS_MAZA_HIVE_SOLVER_H

#include <consensus/maza_hive_bee_selection.h>

#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <vector>

namespace maza {
/** One mature BCT's bee window, as the legacy miner's CBeeRange. */
struct HiveBeeRange {
    std::string txid_text; //!< BCT txid in the legacy display hex form the bee selection hashes
    uint32_t offset{0};    //!< first bee index of this BCT's window
    uint32_t count{0};     //!< number of bees in the window
};

/** A winning bee: which bin (in scan order), and the bee index. */
struct HiveSolution {
    size_t range_index{0};
    std::string txid_text;
    uint32_t bee{0};
};

/**
 * Mining-side reference solver, matching the legacy miner's CheckBin /
 * CheckBinMinotaur selection semantics: bins are scanned in the order given,
 * bee indices ascend within a bin, and the FIRST bee whose bee selection hash is
 * below the compact bee target wins. Single-threaded on purpose: it defines
 * the deterministic answer the threaded miner must reproduce, and it hashes
 * exactly what validation hashes (BeeSelectionHash/BeeSelectionPass), so a mined
 * solution is by construction acceptable to CheckArchivedHiveGate.
 *
 * On Maza chains only the Minotaur path exists (Hive never produced blocks
 * before MinotaurX activation), matching the legacy CheckBinMinotaur input:
 * challenge + txid + decimal bee index, raw concatenation.
 */
inline std::optional<HiveSolution> SolveHiveBees(const std::string& challenge,
                                                 const std::vector<HiveBeeRange>& bins,
                                                 uint32_t bee_target_bits)
{
    for (size_t i = 0; i < bins.size(); ++i) {
        const HiveBeeRange& bin = bins[i];
        // Legacy iterates int i over [offset, offset+count); use a 64-bit end
        // so a window touching the top of the index space cannot wrap before
        // the comparison, and truncate only when hashing (bee nonces are
        // uint32 on the wire).
        // The legacy bee index is a uint32_t.  A range reaching UINT32_MAX
        // is inclusive of that final bee but must never wrap and probe index 0.
        const uint64_t end{std::min<uint64_t>(
            uint64_t{std::numeric_limits<uint32_t>::max()} + 1,
            uint64_t{bin.offset} + bin.count)};
        for (uint64_t bee = bin.offset; bee < end; ++bee) {
            if (BeeSelectionPass(BeeSelectionHash(challenge, bin.txid_text, uint32_t(bee)), bee_target_bits)) {
                return HiveSolution{i, bin.txid_text, uint32_t(bee)};
            }
        }
    }
    return std::nullopt;
}
} // namespace maza

#endif // BITCOIN_CONSENSUS_MAZA_HIVE_SOLVER_H
