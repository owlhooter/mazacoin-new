// Distributed under the MIT software license, see COPYING.
#ifndef BITCOIN_CONSENSUS_MAZA_HIVE_STREAK_H
#define BITCOIN_CONSENSUS_MAZA_HIVE_STREAK_H

#include <chain.h>

namespace maza {
/** Only the deployment and consecutive-Hive gates for a public Maza Hive candidate.
 * The deployment state is for the parent's child, not the parent itself. */
inline bool HiveStreakAllowsChild(const CBlockIndex& parent, bool active_for_child)
{
    if (parent.nHeight < 0 || !active_for_child) return false;
    // CheckHiveProof is only valid once MinotaurX is active. After activation,
    // enforce the bounded consecutive-Hive policy below.
    const CBlockIndex* p = &parent;
    // On both public chains a third consecutive Hive block is disallowed.
    for (int i = 0; i < 2; ++i) {
        if (p->nNonce != 192) return true;
        if (!p->pprev || p->nHeight == 0 || p->pprev->nHeight != p->nHeight - 1) return false;
        p = p->pprev;
    }
    return false;
}
} // namespace maza

#endif // BITCOIN_CONSENSUS_MAZA_HIVE_STREAK_H
