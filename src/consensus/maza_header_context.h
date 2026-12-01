// Distributed under the MIT software license, see COPYING.
#ifndef BITCOIN_CONSENSUS_MAZA_HEADER_CONTEXT_H
#define BITCOIN_CONSENSUS_MAZA_HEADER_CONTEXT_H

#include <consensus/params.h>
#include <primitives/block.h>

namespace maza {
enum class HeaderContextResult { PASS, TIME_TOO_OLD, TIME_TOO_NEW, BAD_VERSION, OLD_VERSIONBITS, BAD_BLOCK_TYPE };

/** Only the timestamp and version checks at the end of legacy ContextualCheckBlockHeader.
 * Supply the non-genesis candidate height, its parent's MTP and deployment states
 * for this child, and the historical adjusted time (not today's wall clock).
 * Does not check proof, difficulty, ancestry or checkpoints. */
inline HeaderContextResult CheckArchivedTimeAndVersion(const CBlockHeader& header, int height, const Consensus::Params& params,
                                                      int64_t parent_mtp, int64_t adjusted_time, bool minotaur_active, bool witness_active)
{
    using enum HeaderContextResult;
    const int64_t time{header.GetBlockTime()};
    if (time <= parent_mtp) return TIME_TOO_OLD;
    // Subtract the allowance from unsigned-32-bit header time (in int64_t),
    // rather than adding it to a caller-supplied signed timestamp.
    if (time - (minotaur_active ? 1350 : 7200) > adjusted_time) return TIME_TOO_NEW;
    const int32_t version{header.nVersion};
    if (!minotaur_active) {
        if ((height >= params.BIP34Height && version < 2) || (height >= params.BIP66Height && version < 3) ||
            (height >= params.BIP65Height && version < 4) || (witness_active && version < 0x20000000)) return BAD_VERSION;
    } else {
        const auto bits = static_cast<uint32_t>(version);
        if ((bits & 0xff000000U) != 0) return OLD_VERSIONBITS;
        if (((bits >> 16) & 0xffU) >= 2) return BAD_BLOCK_TYPE;
    }
    return PASS;
}
} // namespace maza

#endif // BITCOIN_CONSENSUS_MAZA_HEADER_CONTEXT_H
