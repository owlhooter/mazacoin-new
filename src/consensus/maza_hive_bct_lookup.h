// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_CONSENSUS_MAZA_HIVE_BCT_LOOKUP_H
#define BITCOIN_CONSENSUS_MAZA_HIVE_BCT_LOOKUP_H

#include <primitives/transaction.h>
#include <consensus/maza_hive_bct_script.h>

#include <cassert>
#include <cstdint>
#include <optional>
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
    // When supplied, identify the BCT output by its canonical envelope rather
    // than assuming wallet transaction output zero.  Wallet coin selection may
    // place change before the requested BCT output.
    CScript creation_script;
};
struct ActiveCoin {
    CTxOut output;
    uint32_t height;
};
enum class BctStatus {
    FOUND, NOT_FOUND, ABOVE_PARENT, PRUNED, UNREADABLE, WRONG_HEIGHT,
    DONATION_SCRIPT, DONATION_AMOUNT,
};
enum class DiskStatus { READ, PRUNED, UNREADABLE };
struct DiskTransaction {
    uint256 txid;
    std::vector<CTxOut> outputs;
};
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
    uint32_t height;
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
    std::optional<ActiveCoin> active_coin{read_active(request.txid, 0)};
    if (!request.creation_script.empty() &&
        (!active_coin || !BctHoneyScript(active_coin->output.scriptPubKey, request.creation_script))) {
        active_coin.reset();
        for (unsigned int output{1}; output < 16; ++output) {
            const auto candidate{read_active(request.txid, output)};
            if (candidate && BctHoneyScript(candidate->output.scriptPubKey, request.creation_script)) {
                active_coin = candidate;
                break;
            }
        }
    }
    if (active_coin) {
        bct = {active_coin->output.nValue, active_coin->output.scriptPubKey, active_coin->height};
    } else {
        const auto status = drill();
        if (status != BctStatus::FOUND) return {status, false};
        // Legacy assumes a transaction read from the block has output 0.
        assert(!transaction->outputs.empty());
        const auto& out = transaction->outputs.front();
        bct = {out.nValue, out.scriptPubKey, request.claimed_height};
    }
    if (request.community_contribution) {
        assert(request.contribution_factor > 0);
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
        if (coin) out = &coin->output;
        else if (transaction->outputs.size() > 1) out = &transaction->outputs[1];
        if (!out || out->scriptPubKey != request.community_script) return {BctStatus::DONATION_SCRIPT, deep_drill};
        const CAmount total = bct.value + out->nValue;
        CAmount expected = total / request.contribution_factor;
        expected += expected >> 1;
        if (out->nValue != expected) return {BctStatus::DONATION_AMOUNT, deep_drill};
        bct.value = total;
    }
    if (bct.height != request.claimed_height) return {BctStatus::WRONG_HEIGHT, transaction != nullptr};
    return {BctStatus::FOUND, transaction != nullptr, bct};
}
} // namespace maza

#endif // BITCOIN_CONSENSUS_MAZA_HIVE_BCT_LOOKUP_H
