// Distributed under the MIT software license, see COPYING.
#ifndef BITCOIN_CONSENSUS_MAZA_HIVE_BCT_COLLECTOR_H
#define BITCOIN_CONSENSUS_MAZA_HIVE_BCT_COLLECTOR_H

// Mining-side mature BCT collection (Hive mining Step 3), the port equivalent
// of the legacy wallet pieces BusyBees consumes: CWallet::GetBCTs/GetBCT
// (wallet.cpp 2711-2823) filtered to beeStatus == "mature" (miner.cpp 786), and
// legacy IsBCT's classification of a creation transaction. It reuses the exact
// validation-side primitives (maza_hive_bct_script envelope classification,
// maza_hive_bee_count cost math, maza_hive_age limits, maza_hive_lookup
// donation rule), so a collected window is by construction acceptable to
// CheckArchivedHiveGate's lookup/age/count checks. Wallet key signing stays
// behind the wallet interface (Step 4/5); nothing here reads keys or disk.

#include <consensus/maza_hive_age.h>
#include <consensus/maza_hive_bct_script.h>
#include <consensus/maza_hive_bee_count.h>
#include <consensus/maza_hive_solver.h> // HiveBeeRange (Step 2 bin input)

#include <primitives/transaction.h>

#include <span>
#include <string>
#include <vector>

namespace maza {

/** Legacy wallet.cpp 2735-2744 status math in blocks (BeeAgeLimits units):
 * blocks_left = gestation + lifespan - depth + 1; dead when blocks_left < 1,
 * otherwise mature strictly after gestation depth. A bee at depth exactly
 * gestation is IMMATURE to the legacy miner even though the validator-side
 * CheckBeeCreationAge accepts depth >= gestation; the miner mirrors the
 * stricter wallet rule, so it never proposes what the gate would still take. */
enum class BctMaturity { IMMATURE, MATURE, EXPIRED };
constexpr BctMaturity BctMaturityAt(int depth, BeeAgeLimits limits)
{
    const int64_t blocks_left{int64_t{limits.gestation} + limits.lifespan - depth + 1};
    if (blocks_left < 1) return BctMaturity::EXPIRED;
    return depth > limits.gestation ? BctMaturity::MATURE : BctMaturity::IMMATURE;
}

/** One BCT the chain exposes for mining, mirroring the BctOutput LookupBct
 * returns for a FOUND request plus its txid: output 0 is the 52-byte envelope
 * (creation script + OP_RETURN OP_BEE + honey), an optional output 1 community
 * donation is folded into value under the same 1.5x rule the gate enforces. */
struct HiveBctCandidate {
    Txid txid;
    uint32_t creation_height;
    CAmount value;
    CScript script; //!< The exact envelope script (MatchesBctHoney input).
    bool community_contribution{false};
};

enum class BctExtract { OK, NO_BCT, DONATION_SCRIPT, DONATION_AMOUNT };

/** Classify a creation transaction exactly as LookupBct reads it back: output
 * 0 must be the 52-byte BCT envelope; an output 1 matching the donation script
 * must satisfy d == (v+d)/factor + ((v+d)/factor)/2 (LookupBct lines 103-123),
 * otherwise the candidate can never fund an accepted Hive block. Returns
 * NO_BCT for any other shape. */
inline BctExtract ExtractBct(const CTransaction& tx, const CScript& creation, const CScript& donation_script,
                             CAmount contribution_factor, uint32_t creation_height, HiveBctCandidate& out)
{
    if (tx.vout.empty()) return BctExtract::NO_BCT;
    if (!BctHoneyScript(tx.vout.front().scriptPubKey, creation)) return BctExtract::NO_BCT;
    out.txid = tx.GetHash();
    out.creation_height = creation_height;
    out.value = tx.vout.front().nValue;
    out.script = tx.vout.front().scriptPubKey;
    out.community_contribution = false;
    if (tx.vout.size() < 2) return BctExtract::OK;
    const auto& donation{tx.vout[1]};
    if (donation.scriptPubKey != donation_script) return BctExtract::DONATION_SCRIPT;
    assert(contribution_factor > 0);
    const CAmount total{out.value + donation.nValue};
    CAmount expected{total / contribution_factor};
    expected += expected >> 1;
    if (donation.nValue != expected) return BctExtract::DONATION_AMOUNT;
    out.value = total;
    out.community_contribution = true;
    return BctExtract::OK;
}

/** A mined-window entry: the Step 2 bin plus the cost facts that produced it. */
struct MatureHiveBct {
    HiveBeeRange window;
    uint32_t creation_height;
    CAmount cost;
};

/** Collect the mature bee windows the miner bins across threads (legacy
 * miner.cpp 779-791, includeDead=false so EXPIRED bees are skipped). Bee count
 * uses the exact consensus cost math via CheckBeeCount; count 0 (below
 * minimum/cost) drops the candidate the same way a NONCE_OUT_OF_RANGE probe
 * with nonce 0 would reject it. Windows carry offset 0 and the full count; the
 * caller's binning (Step 4) splits them. */
inline std::vector<MatureHiveBct> CollectMatureBcts(std::span<const HiveBctCandidate> candidates, int tip_height,
                                                    BeeAgeLimits limits, BeeCostParams cost)
{
    std::vector<MatureHiveBct> mature;
    for (const auto& candidate : candidates) {
        const int depth{tip_height - static_cast<int>(candidate.creation_height)};
        if (BctMaturityAt(depth, limits) != BctMaturity::MATURE) continue;
        const auto count{CheckBeeCount({static_cast<int>(candidate.creation_height), candidate.value}, 0, cost)};
        if (count.count == 0) continue; // BELOW_MINIMUM / BELOW_COST / empty window.
        mature.push_back({HiveBeeRange{candidate.txid.GetHex(), 0, count.count},
                          candidate.creation_height, count.cost});
    }
    return mature;
}

} // namespace maza

#endif // BITCOIN_CONSENSUS_MAZA_HIVE_BCT_COLLECTOR_H
