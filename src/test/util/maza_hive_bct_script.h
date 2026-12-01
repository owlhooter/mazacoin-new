// Distributed under the MIT software license, see COPYING.
#ifndef BITCOIN_TEST_UTIL_MAZA_HIVE_BCT_SCRIPT_H
#define BITCOIN_TEST_UTIL_MAZA_HIVE_BCT_SCRIPT_H

#include <script/script.h>

#include <algorithm>
#include <optional>
#include <span>

namespace maza::test {
/** Borrow the honey suffix of an exact legacy BCT envelope. The suffix may
 * be nonstandard. Classification alone does not establish a valid payout. */
inline std::optional<std::span<const unsigned char>> BctHoneyScript(const CScript& script, const CScript& creation)
{
    if (script.size() != 52 || creation.size() != 25 || !std::equal(creation.begin(), creation.end(), script.begin()) ||
        script[25] != OP_RETURN || script[26] != 0xbe) return std::nullopt;
    return std::span<const unsigned char>{script.data(), script.size()}.subspan(27);
}
} // namespace maza::test

#endif // BITCOIN_TEST_UTIL_MAZA_HIVE_BCT_SCRIPT_H
