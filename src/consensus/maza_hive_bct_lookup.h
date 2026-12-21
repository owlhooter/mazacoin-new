// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_CONSENSUS_MAZA_HIVE_BCT_LOOKUP_H
#define BITCOIN_CONSENSUS_MAZA_HIVE_BCT_LOOKUP_H

#include <primitives/transaction.h>
#include <consensus/amount.h>
#include <consensus/maza_amount.h>
#include <consensus/maza_hive_bct_script.h>

#include <cassert>
#include <cstdint>
#include <optional>
#include <limits>
#include <vector>

namespace maza {
struct BranchBlock {
    int height;
    const BranchBlock* prev;
};
struct BctRequest {
    uint256 txid;
    uint32_t claimed_height;
    bool community_contribution;
    CScript community_script;
    int contribution_factor;
    // When supplied, verify that the consensus-canonical output zero carries
    // the expected BCT envelope. Never search another output as a substitute.
    CScript creation_script;
};
// Legacy 0.16.4 derives the contribution from the gross envelope. Keep this
// equation in consensus-owned code so wallet creation and validation cannot
// drift into different donation rules.
inline CAmount LegacyHiveContribution(CAmount gross, int contribution_factor)
{
    assert(contribution_factor > 0);
    const CAmount quotient{gross / contribution_factor};
    // Pinned 0.16.4 CheckHiveProof validates the community output as the
    // quotient plus half the quotient; the wallet creator uses the same
    // integer rounding before subtracting it from the gross BCT cost.
    return quotient + (quotient >> 1);
}
// Legacy 0.16.4 consensus binds the BCT to output zero. Keep this index
// named so active-UTXO and historical-disk reads cannot drift apart.
inline constexpr unsigned int BCT_OUTPUT_INDEX{0};
inline constexpr unsigned int CONTRIBUTION_OUTPUT_INDEX{1};
inline const CTxOut* CanonicalBctOutput(const std::vector<CTxOut>& outputs)
{
    if (outputs.size() <= BCT_OUTPUT_INDEX) return nullptr;
    return &outputs[BCT_OUTPUT_INDEX];
}
// The optional community contribution is the next consensus output. Keep its
// boundary named as well so active-UTXO and historical-disk paths cannot drift
// into accepting a contribution from a wallet-change output.
inline const CTxOut* CanonicalContributionOutput(const std::vector<CTxOut>& outputs)
{
    if (outputs.size() <= CONTRIBUTION_OUTPUT_INDEX) return nullptr;
    return &outputs[CONTRIBUTION_OUTPUT_INDEX];
}
struct ActiveCoin {
    CTxOut output;
    // Legacy Coin::nHeight is signed; preserve that domain at the lookup
    // boundary instead of allowing a negative active height to wrap.
    int height;
};
inline const CTxOut* CanonicalBctOutput(const ActiveCoin& coin)
{
    return &coin.output;
}
// The active-UTXO reader returns one output per call, but keep the contribution
// boundary named at that adapter too.  This makes the active and historical
// readers use the same canonical output contract instead of relying on a raw
// positional expression in only one path.
inline const CTxOut* CanonicalContributionOutput(const ActiveCoin& coin)
{
    return &coin.output;
}
enum class BctStatus {
    FOUND, NOT_FOUND, ABOVE_PARENT, PRUNED, UNREADABLE, WRONG_HEIGHT,
    DONATION_SCRIPT, DONATION_AMOUNT,
};
enum class DiskStatus { READ, PRUNED, UNREADABLE };
struct DiskTransaction {
    uint256 txid;
    std::vector<CTxOut> outputs;
};
inline const CTxOut* CanonicalBctOutput(const DiskTransaction& transaction)
{
    return CanonicalBctOutput(transaction.outputs);
}
struct DiskBlock {
    DiskStatus status{DiskStatus::UNREADABLE};
    uint256 header_merkle_root;
    uint256 extracted_merkle_root;
    std::vector<uint256> matches;
    std::vector<DiskTransaction> transactions;
};
struct BctOutput {
    CAmount value;
    CScript script;
    int height;
};
struct BctResult {
    BctStatus status;
    bool deep_drill; // At least one disk transaction lookup succeeded.
    std::optional<BctOutput> bct{};
};

/** Test-only model of the lookup/height checks in legacy pow.cpp:621–706 and
 * validation.cpp:3126–3158. It does not validate proof scripts or bee age.
 * The active reader maps spent/missing outputs to nullopt. A hit deliberately
 * need not belong to the candidate branch. The disk reader gets the selected
 * index (by identity, not just height) and the query txid. It owns block I/O,
 * indexed hash/work checks, and partial-Merkle extraction. Its pruned/unreadable
 * statuses represent the corresponding legacy exceptions, not no-match.
 * Supply linked block indexes and outputs from structurally valid transactions.
 */
inline BctResult LookupBct(const BctRequest& request, const BranchBlock& parent,
                           const auto& read_active, const auto& read_disk)
{
    DiskBlock disk;
    const DiskTransaction* transaction{nullptr};
    const auto drill = [&] {
        // The legacy lookup receives a signed height.  Reject an unsigned
        // claim that cannot be represented before narrowing it; otherwise a
        // malformed proof can wrap to a negative height and accidentally
        // select an unrelated ancestry boundary.
        if (request.claimed_height > static_cast<uint32_t>(std::numeric_limits<int>::max())) {
            return BctStatus::UNREADABLE;
        }
        // Legacy passes the uint32_t claim to an int parameter.
        const int height = static_cast<int>(request.claimed_height);
        if (parent.height < height) return BctStatus::ABOVE_PARENT;
        auto* block = &parent;
        while (block && block->height > height) block = block->prev;
        if (!block || block->height != height) return BctStatus::UNREADABLE;
        disk = read_disk(*block, request.txid);
        if (disk.status == DiskStatus::PRUNED) return BctStatus::PRUNED;
        if (disk.status == DiskStatus::UNREADABLE) return BctStatus::UNREADABLE;
        if (disk.extracted_merkle_root != disk.header_merkle_root ||
            disk.matches.size() != 1 || disk.matches.front() != request.txid) return BctStatus::NOT_FOUND;
        for (const auto& tx : disk.transactions) {
            if (tx.txid == request.txid) {
                transaction = &tx;
                return BctStatus::FOUND;
            }
        }
        return BctStatus::NOT_FOUND;
    };

    BctOutput bct;
    const auto is_valid_bct_output = [&](const CTxOut& output) {
        // The legacy validator reads output zero, then requires that output to
        // be the chain's BCT envelope.  Keep the optional script supplied by
        // the live gate as a narrow consensus check; never broaden lookup to a
        // different output merely because output zero is malformed.
        return request.creation_script.empty() ||
               BctHoneyScript(output.scriptPubKey, request.creation_script).has_value();
    };
    // Apply the legacy signed-height representability rule before either the
    // active UTXO or historical-disk reader.  Otherwise an active hit could
    // bypass the same malformed claimed-height rejection enforced by drill().
    if (request.claimed_height > static_cast<uint32_t>(std::numeric_limits<int>::max())) {
        return {BctStatus::UNREADABLE, false};
    }
    // Legacy consensus identifies the BCT at output zero.  Wallet-created
    // transactions must preserve that layout; validation must not broaden the
    // lookup to accept a different output arrangement.
    std::optional<ActiveCoin> active_coin{read_active(request.txid, BCT_OUTPUT_INDEX)};
    if (active_coin) {
        if (active_coin->height < 0) return {BctStatus::UNREADABLE, false};
        const CTxOut* out{CanonicalBctOutput(*active_coin)};
        if (!is_valid_bct_output(*out)) return {BctStatus::NOT_FOUND, false};
        bct = {out->nValue, out->scriptPubKey, active_coin->height};
    } else {
        const auto status = drill();
        if (status != BctStatus::FOUND) return {status, false};
        // The legacy consensus path uses output 0.  A malformed historical
        // transaction is a lookup miss, not a process-terminating assertion.
        // The wallet output-order contract keeps the BCT there, so active and
        // disk views agree without broadening consensus to another output.
        const CTxOut* out{CanonicalBctOutput(*transaction)};
        if (!out) return {BctStatus::NOT_FOUND, true};
        if (!is_valid_bct_output(*out)) return {BctStatus::NOT_FOUND, true};
        bct = {out->nValue, out->scriptPubKey, static_cast<int>(request.claimed_height)};
    }
    // Keep malformed active-UTXO and historical-disk amounts fail-closed at
    // the shared lookup boundary.  The disk path must not be the only path
    // protected by the later contribution arithmetic guard.
    if (!MazaMoneyRange(bct.value)) return {BctStatus::DONATION_AMOUNT, transaction != nullptr};
    if (request.community_contribution) {
        // Malformed consensus parameters must fail closed.  In particular,
        // do not let an invalid divisor reach the legacy quotient below in a
        // production build where assertions may be disabled.
        if (request.contribution_factor <= 0) return {BctStatus::DONATION_AMOUNT, transaction != nullptr};
        std::optional<ActiveCoin> coin;
        if (!transaction) {
            coin = read_active(request.txid, 1);
            if (!coin) {
                const auto status = drill();
                if (status != BctStatus::FOUND) return {status, false};
            }
        }
        const bool deep_drill = transaction != nullptr;
        const CTxOut* out{nullptr};
        if (coin) out = CanonicalContributionOutput(*coin);
        else out = CanonicalContributionOutput(transaction->outputs);
        if (!out || out->scriptPubKey != request.community_script) return {BctStatus::DONATION_SCRIPT, deep_drill};
        // Reject an out-of-range gross amount before adding.  Consensus must
        // not rely on signed overflow being benign, and the wallet-side cost
        // helper applies the same MoneyRange boundary.
        if (!MazaMoneyRange(bct.value) || !MazaMoneyRange(out->nValue) ||
            bct.value > MAX_OUTPUT_TOTAL - out->nValue) {
            return {BctStatus::DONATION_AMOUNT, deep_drill};
        }
        const CAmount total = bct.value + out->nValue;
        // Legacy 0.16.4 validates the contribution as the quotient of the
        // gross BCT value plus contribution, plus half of that quotient.
        const CAmount expected = LegacyHiveContribution(total, request.contribution_factor);
        if (out->nValue != expected) return {BctStatus::DONATION_AMOUNT, deep_drill};
        bct.value = total;
    }
    if (bct.height != static_cast<int>(request.claimed_height)) return {BctStatus::WRONG_HEIGHT, transaction != nullptr};
    return {BctStatus::FOUND, transaction != nullptr, bct};
}
} // namespace maza

#endif // BITCOIN_CONSENSUS_MAZA_HIVE_BCT_LOOKUP_H
