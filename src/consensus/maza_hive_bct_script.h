// Distributed under the MIT software license, see COPYING.
#ifndef BITCOIN_CONSENSUS_MAZA_HIVE_BCT_SCRIPT_H
#define BITCOIN_CONSENSUS_MAZA_HIVE_BCT_SCRIPT_H

#include <script/script.h>
#include <script/solver.h>

#include <algorithm>
#include <optional>
#include <span>

namespace maza {
/** Construct the legacy 52-byte BCT envelope from its two P2PKH scripts.
 * The wallet/RPC creation path uses this instead of duplicating the legacy
 * OP_RETURN/OP_BEE layout.  Both scripts are deliberately size-checked: the
 * consensus classifier accepts only the historical fixed-width envelope. */
inline std::optional<CScript> BuildBctHoneyScript(const CScript& creation, const CScript& honey)
{
    if (creation.size() != 25 || honey.size() != 25) return std::nullopt;
    std::vector<std::vector<unsigned char>> creation_solutions, honey_solutions;
    if (Solver(creation, creation_solutions) != TxoutType::PUBKEYHASH ||
        Solver(honey, honey_solutions) != TxoutType::PUBKEYHASH) {
        return std::nullopt;
    }
    CScript result{creation};
    result << OP_RETURN << static_cast<opcodetype>(0xbe);
    result.insert(result.end(), honey.begin(), honey.end());
    return result;
}

/** Borrow the honey suffix of an exact legacy BCT envelope. The suffix may
 * be nonstandard. Classification alone does not establish a valid payout. */
inline std::optional<std::span<const unsigned char>> BctHoneyScript(const CScript& script, const CScript& creation)
{
    if (script.size() != 52 || creation.size() != 25 || !std::equal(creation.begin(), creation.end(), script.begin()) ||
        script[25] != OP_RETURN || script[26] != 0xbe) return std::nullopt;
    return std::span<const unsigned char>{script.data(), script.size()}.subspan(27);
}

/** Recognize only the exact historical envelope accepted by Maza policy. */
inline bool IsBctHoneyEnvelope(const CScript& script)
{
    if (script.size() != 52 || script[25] != OP_RETURN || script[26] != 0xbe) return false;
    CScript creation{script.begin(), script.begin() + 25};
    CScript honey{script.begin() + 27, script.end()};
    return BuildBctHoneyScript(creation, honey).has_value();
}
} // namespace maza

#endif // BITCOIN_CONSENSUS_MAZA_HIVE_BCT_SCRIPT_H
