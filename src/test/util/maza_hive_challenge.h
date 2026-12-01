// Distributed under the MIT software license, see COPYING.
#ifndef BITCOIN_TEST_UTIL_MAZA_HIVE_CHALLENGE_H
#define BITCOIN_TEST_UTIL_MAZA_HIVE_CHALLENGE_H

#include <chain.h>

#include <optional>
#include <string>

namespace maza::test {
/** Build the legacy Hive challenge from validated candidate-parent ancestry.
 * A genesis boundary is normal; missing ancestry needed for a sample is not. */
inline std::optional<std::string> HiveChallenge(const CBlockIndex& parent)
{
    std::string challenge;
    if (parent.nHeight < 0) return std::nullopt;
    const CBlockIndex* index = &parent;
    int depth{0};
    for (int offset : {0, 13, 173, 471, 1363, 12103}) {
        if (offset > parent.nHeight) break;
        while (depth < offset) {
            if (!index->pprev || index->pprev->nHeight != index->nHeight - 1) return std::nullopt;
            index = index->pprev;
            ++depth;
        }
        if (!index->phashBlock) return std::nullopt;
        challenge += index->GetBlockHash().GetHex();
    }
    return challenge;
}
} // namespace maza::test

#endif // BITCOIN_TEST_UTIL_MAZA_HIVE_CHALLENGE_H
