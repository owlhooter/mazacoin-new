// Distributed under the MIT software license, see COPYING.
#ifndef BITCOIN_CONSENSUS_MAZA_HIVE_BLOCK_GATE_H
#define BITCOIN_CONSENSUS_MAZA_HIVE_BLOCK_GATE_H

// The reviewed offline block-aware Hive gate for one externally identified
// candidate, assembled from the port's tested gate components in the order the
// historical first-Hive instruments validated against the pinned 0.16.4
// CheckBlock + CheckHiveProof semantics (active-UTXO probes of outputs 0 and 1,
// disk fallback drilling into the bee-creation block, donation rule, streak,
// SMA difficulty with the Hive limit, deterministic bee selection, compact-signature
// binding, bee age and bee count).
//
// The compact payout-binding probe lives in the signature fixture, which is
// single-file so the pinned-legacy oracle can compile it against the reference
// tree; include it once per translation unit with main() renamed. Do not
// include <test/maza_hive_signature_tests.cpp> separately in any TU of an
// executable that includes this header (the renamed main collides at link
// time otherwise).
#include <chain.h>
#include <consensus/maza_hive_age.h>
#include <consensus/maza_hive_binding.h>
#include <consensus/maza_hive_coinbase.h>
#include <consensus/maza_hive_sma.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <consensus/maza_hive_bct_lookup.h>
#include <consensus/maza_hive_bee_count.h>
#include <consensus/maza_hive_challenge.h>
#include <consensus/maza_hive_bee_selection.h>
#include <consensus/maza_hive_streak.h>

#include <attributes.h>

#include <cstdint>
#include <optional>

namespace maza {

struct HiveGateParams {
    HiveProofNetwork network;
    // Whether MinotaurX (Hive 1.2) is active for the candidate's child.
    bool hive_active;
    // First parent whose MinotaurX state for its child is ACTIVE, or nullopt.
    std::optional<int> first_active_parent_height;
    maza::HiveSmaParams sma;
    CScript creation;    // 25-byte legacy BCT creation script for honey matching.
    CScript donation;    // Expected community donation script of BCT output 1.
    int contribution_factor; // Positive legacy network parameter.
    maza::BeeAgeLimits age;
    BeeCostParams cost;
};

// Lookup failures carry the BctStatus meaning unchanged; the caller can consult
// the reviewed LookupBct documentation for the active/disk precedence.
enum class HiveGateStatus {
    ACCEPT,
    WRONG_PREVIOUS_BLOCK,
    NO_PROOF,
    STREAK_REJECTED,
    FOLLOWER_BCT,
    NO_CHALLENGE,
    WRONG_DIFFICULTY,
    BEE_SELECTION_FAILED,
    BAD_SIGNATURE,
    ABOVE_PARENT,
    PRUNED,
    UNREADABLE,
    NOT_FOUND,
    DONATION_SCRIPT,
    DONATION_AMOUNT,
    WRONG_HEIGHT,
    WRONG_BCT_HONEY,
    BAD_BEE_AGE,
    BAD_BEE_COUNT,
    HIVE_DISABLED,
};

// Hive proof payout is distinct from the BCT creation output; keep the legacy
// coinbase layout explicit so BCT_OUTPUT_INDEX cannot be applied here.
inline constexpr unsigned HIVE_PAYOUT_OUTPUT_INDEX{1};

// Trusted fixture inputs: hive_active, first_active_parent_height and the
// whole sma block come from the caller's independently replayed deployment
// state, network/cost facts and scripts are pinned network parameters, and the
// two readers own the active/disk views per LookupBct's contract. The gate
// derives nothing; a fixture that lies in any of these defeats it.
struct HiveGateResult {
    HiveGateStatus status;
    bool deep_drill{false}; // At least one disk transaction lookup succeeded.
};

/** Validate one Hive candidate with block and BCT context. The caller supplies
 * a structurally valid block (Merkle root already verified) whose coinbase and
 * single transaction shape the gate reads directly, linked and validated parent
 * ancestry through the candidate's parent, and a parallel BranchBlock view of
 * the same branch for the reviewed BCT lookup (matching heights). The active
 * reader maps spent/missing outputs to nullopt; the disk reader models indexed
 * block I/O and partial-Merkle extraction as documented by LookupBct. This is
 * an offline test-only instrument: it neither selects a chain nor contacts a
 * node, and header timestamp/version, transaction scripts, weight, witnesses,
 * sigops, rewards and cumulative work remain the caller's checks.
 */
inline HiveGateResult CheckArchivedHiveGate(const CBlock& block, const CBlockIndex& parent,
                                            const BranchBlock& lookup_parent,
                                            const HiveGateParams& params,
                                            const auto& read_active, const auto& read_disk)
{
    Assert(!block.vtx.empty());
    assert(parent.nHeight == lookup_parent.height);
    const int height{parent.nHeight + 1};
    if (!params.hive_active) return {HiveGateStatus::HIVE_DISABLED};
    if (block.hashPrevBlock != parent.GetBlockHash()) return {HiveGateStatus::WRONG_PREVIOUS_BLOCK};
    // The BCT envelope is a consensus discriminator, not an optional wallet
    // hint.  A missing creation script must fail closed before any lookup can
    // treat output zero as a candidate BCT.
    if (params.creation.empty()) return {HiveGateStatus::NO_PROOF};

    const auto& coinbase{*Assert(block.vtx.front())};
    const auto proof{DecodeHiveCoinbase(coinbase, static_cast<uint32_t>(height), params.network)};
    if (!proof) return {HiveGateStatus::NO_PROOF};
    // The proof decoder validates the proof payload, but the payout is a
    // separate consensus output.  Reject a truncated coinbase before any
    // indexed access below rather than allowing malformed input to abort.
    if (coinbase.vout.size() < 2) return {HiveGateStatus::NO_PROOF};
    if (coinbase.vout[HIVE_PAYOUT_OUTPUT_INDEX].scriptPubKey.empty()) return {HiveGateStatus::NO_PROOF};
    if (!HiveStreakAllowsChild(parent, true)) return {HiveGateStatus::STREAK_REJECTED};
    // Legacy rejects Hivemined blocks that contain follower bee-creation
    // transactions: it classifies each follower's first output against the
    // creation script (pinned pow.cpp "Hivemined block contains BCTs").
    for (auto it = block.vtx.begin() + 1; it != block.vtx.end(); ++it) {
        if ((*it)->vout.empty()) continue;
        if (BctHoneyScript((*it)->vout.front().scriptPubKey, params.creation)) return {HiveGateStatus::FOLLOWER_BCT};
    }

    if (block.nBits != maza::GetNextHiveWorkRequiredSMA(&parent, params.sma, params.first_active_parent_height)) {
        return {HiveGateStatus::WRONG_DIFFICULTY};
    }

    const auto challenge{HiveChallenge(parent)};
    if (!challenge) return {HiveGateStatus::NO_CHALLENGE};
    if (!BeeSelectionPass(BeeSelectionHash(*challenge, proof->bct_txid_text, proof->bee_nonce), block.nBits)) {
        return {HiveGateStatus::BEE_SELECTION_FAILED};
    }

    const std::vector<unsigned char> signature{proof->compact_signature.begin(), proof->compact_signature.end()};
    if (CheckBinding(coinbase.vout[HIVE_PAYOUT_OUTPUT_INDEX].scriptPubKey, ChallengeHash(*challenge), signature) != Binding::ACCEPT) {
        return {HiveGateStatus::BAD_SIGNATURE};
    }

    // Before the canonical-txid fork, preserve legacy SetHex parsing; at and
    // after the fork, accept only the canonical lowercase encoding.
    const auto claimed_txid{ParseHiveBctTxid(proof->bct_txid_text, static_cast<uint32_t>(height), params.network)};
    if (!claimed_txid) return {HiveGateStatus::NO_PROOF};
    const BctRequest request{*claimed_txid, proof->claimed_bct_height, proof->community_contribution,
                             params.donation, params.contribution_factor, params.creation};
    const auto found{LookupBct(request, lookup_parent, read_active, read_disk)};
    switch (found.status) {
    case BctStatus::FOUND: break;
    case BctStatus::ABOVE_PARENT: return {HiveGateStatus::ABOVE_PARENT, found.deep_drill};
    case BctStatus::PRUNED: return {HiveGateStatus::PRUNED, found.deep_drill};
    case BctStatus::UNREADABLE: return {HiveGateStatus::UNREADABLE, found.deep_drill};
    case BctStatus::NOT_FOUND: return {HiveGateStatus::NOT_FOUND, found.deep_drill};
    case BctStatus::DONATION_SCRIPT: return {HiveGateStatus::DONATION_SCRIPT, found.deep_drill};
    case BctStatus::DONATION_AMOUNT: return {HiveGateStatus::DONATION_AMOUNT, found.deep_drill};
    case BctStatus::WRONG_HEIGHT: return {HiveGateStatus::WRONG_HEIGHT, found.deep_drill};
    }

    const auto& bct{*found.bct};
    if (!MatchesBctHoney(coinbase.vout[HIVE_PAYOUT_OUTPUT_INDEX].scriptPubKey, bct.script, params.creation)) {
        return {HiveGateStatus::WRONG_BCT_HONEY, found.deep_drill};
    }
    if (!maza::CheckBeeCreationAge(height, proof->claimed_bct_height, bct.height, params.age)) {
        return {HiveGateStatus::BAD_BEE_AGE, found.deep_drill};
    }
    const auto count{CheckBeeCount({static_cast<int>(bct.height), bct.value}, proof->bee_nonce, params.cost)};
    if (count.status != BeeCountStatus::ACCEPT) return {HiveGateStatus::BAD_BEE_COUNT, found.deep_drill};
    return {HiveGateStatus::ACCEPT, found.deep_drill};
}

} // namespace maza

#endif // BITCOIN_CONSENSUS_MAZA_HIVE_BLOCK_GATE_H
