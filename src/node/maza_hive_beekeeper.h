// Copyright (c) 2026 The Maza developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/license/mit/.

#ifndef MAZA_NODE_MAZA_HIVE_BEEKEEPER_H
#define MAZA_NODE_MAZA_HIVE_BEEKEEPER_H

#include <consensus/maza_hive_beekeeper.h>
#include <node/maza_hive_wake_queue.h>
#include <uint256.h>

#include <chrono>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string_view>
#include <type_traits>
#include <utility>

namespace wallet {
struct WalletContext;
} // namespace wallet

namespace node {
//! Return whether a solved Hive attempt belongs to the currently active tip.
//! Kept pure so the stale-solution cancellation boundary is directly tested.
inline bool IsHiveTipStale(const uint256& expected_hash, int expected_height,
                           const uint256& current_hash, int current_height)
{
    return expected_hash != current_hash || expected_height != current_height;
}
//! Allow a BeeKeeper attempt to enter or continue solving only for the active tip.
inline bool IsBeeKeeperAttemptCurrent(const uint256& expected_hash, int expected_height,
                                      const uint256& current_hash, int current_height)
{
    return !IsHiveTipStale(expected_hash, expected_height, current_hash, current_height);
}
//! Combine wallet cancellation gates with the production early-out tip check.
inline bool ShouldAbortBeeKeeperSolver(bool cancellation_requested, bool beekeeper_enabled,
                                       bool wallet_unlocked, bool early_out,
                                       const uint256& expected_hash, int expected_height,
                                       const uint256& current_hash, int current_height)
{
    return cancellation_requested || !beekeeper_enabled || !wallet_unlocked ||
           (early_out && IsHiveTipStale(expected_hash, expected_height,
                                        current_hash, current_height));
}
//! Invoke the block submission only while the solved tip and wallet gates remain valid.
struct BeeKeeperSubmitSnapshot {
    bool cancellation_requested{false};
    bool beekeeper_enabled{false};
    bool wallet_unlocked{false};
    uint256 current_hash;
    int current_height{-1};
};

template <typename Submit>
std::optional<bool> SubmitBeeKeeperSolutionIfCurrent(
    bool cancellation_requested, bool beekeeper_enabled, bool wallet_unlocked,
    const uint256& expected_hash, int expected_height,
    const uint256& current_hash, int current_height, Submit&& submit)
{
    if (ShouldAbortBeeKeeperSolver(cancellation_requested, beekeeper_enabled,
                                   wallet_unlocked, true, expected_hash, expected_height,
                                   current_hash, current_height)) {
        return std::nullopt;
    }
    return std::forward<Submit>(submit)();
}

//! Take final wallet/tip state immediately before applying the submission gate.
template <typename Snapshot, typename Submit>
std::optional<bool> SubmitBeeKeeperSolutionIfCurrent(
    const uint256& expected_hash, int expected_height,
    Snapshot&& snapshot, Submit&& submit)
{
    const BeeKeeperSubmitSnapshot current{std::forward<Snapshot>(snapshot)()};
    return SubmitBeeKeeperSolutionIfCurrent(
        current.cancellation_requested, current.beekeeper_enabled, current.wallet_unlocked,
        expected_hash, expected_height, current.current_hash, current.current_height,
        std::forward<Submit>(submit));
}
//! Decide whether a queued/active attempt must stop because it was cancelled,
//! BeeKeeper was disabled, or the wallet is locked.
inline bool ShouldCancelBeeKeeperAttempt(bool cancellation_requested, bool beekeeper_enabled,
                                         bool wallet_unlocked)
{
    return cancellation_requested || !beekeeper_enabled || !wallet_unlocked;
}

//! Re-arm the node worker's same-tip identity after the wallet reserves an unlock retry.
template <typename ReadActiveTip>
inline bool ArmBeeKeeperWorkerRetryForWalletUnlock(
    maza::BeeKeeperWakeState& wake_state, std::mutex& wake_mutex,
    const uint256& solved_hash, int solved_height,
    ReadActiveTip&& read_active_tip)
{
    const auto [active_hash, active_height]{std::forward<ReadActiveTip>(read_active_tip)()};
    std::lock_guard lock{wake_mutex};
    return wake_state.RetryIfActive(solved_hash, solved_height, active_hash, active_height);
}

//! Requeue one failed internal submission only if its solved tip is still
//! active. Callers may hold unrelated locks; this helper serializes the retry
//! budget independently and copies the original attempt into the wake queue.
template <typename Attempt>
bool QueueBeeKeeperRetryForActiveTip(
    maza::BeeKeeperWakeState& wake_state, std::mutex& wake_mutex,
    const uint256& solved_hash, int solved_height,
    const uint256& active_hash, int active_height,
    const Attempt& attempt,
    const auto& get_queue,
    std::chrono::milliseconds delay, bool early_out)
{
    {
        std::lock_guard lock{wake_mutex};
        if (!wake_state.CanRetryIfActive(solved_hash, solved_height, active_hash, active_height)) {
            return false;
        }
    }
    const auto queue{get_queue()};
    if (!queue) return false;
    {
        std::lock_guard lock{wake_mutex};
        if (!wake_state.RetryIfActive(solved_hash, solved_height, active_hash, active_height)) {
            return false;
        }
    }
    queue->Enqueue(attempt, delay, early_out);
    return true;
}

struct BeeKeeperSubmissionResult {
    bool processed{false};
    bool retry_queued{false};
    bool cancelled{false};
};

struct BeeKeeperWakeContinuationHooks {
    std::function<void(std::string_view wallet_name)> on_attempt_started;
    std::function<void()> after_solver_before_submit;
    std::function<void(const BeeKeeperSubmissionResult&, bool wallet_retry_reserved)> after_submission;
};

//! Submit one wallet-built Hive block and, on failure, requeue the unchanged
//! attempt only if a fresh active-tip snapshot still matches its solved tip.
template <typename Submit, typename ReadActiveTip, typename GetQueue,
          typename Attempt, typename BeforeSubmit>
BeeKeeperSubmissionResult ProcessHiveBlockWithActiveTipRetry(
    Submit&& submit, ReadActiveTip&& read_active_tip, GetQueue&& get_queue,
    maza::BeeKeeperWakeState& wake_state, std::mutex& wake_mutex,
    const uint256& solved_hash, int solved_height, const Attempt& attempt,
    std::chrono::milliseconds delay, bool early_out, BeforeSubmit&& before_submit)
{
    BeeKeeperSubmissionResult result;
    std::forward<BeforeSubmit>(before_submit)();
    auto submit_result{std::forward<Submit>(submit)()};
    if constexpr (std::is_same_v<decltype(submit_result), std::optional<bool>>) {
        if (!submit_result) {
            result.cancelled = true;
            return result;
        }
        result.processed = *submit_result;
    } else {
        result.processed = submit_result;
    }
    if (result.processed) return result;

    const auto [active_hash, active_height]{std::forward<ReadActiveTip>(read_active_tip)()};
    // A stale solved tip cannot be retried. Avoid even resolving the wallet's
    // queue for work that QueueBeeKeeperRetryForActiveTip will discard.
    if (active_hash != solved_hash || active_height != solved_height) return result;
    result.retry_queued = QueueBeeKeeperRetryForActiveTip(
        wake_state, wake_mutex, solved_hash, solved_height,
        active_hash, active_height, attempt,
        std::forward<GetQueue>(get_queue), delay, early_out);
    return result;
}

template <typename Submit, typename ReadActiveTip, typename GetQueue, typename Attempt>
BeeKeeperSubmissionResult ProcessHiveBlockWithActiveTipRetry(
    Submit&& submit, ReadActiveTip&& read_active_tip, GetQueue&& get_queue,
    maza::BeeKeeperWakeState& wake_state, std::mutex& wake_mutex,
    const uint256& solved_hash, int solved_height, const Attempt& attempt,
    std::chrono::milliseconds delay, bool early_out)
{
    return ProcessHiveBlockWithActiveTipRetry(
        std::forward<Submit>(submit), std::forward<ReadActiveTip>(read_active_tip),
        std::forward<GetQueue>(get_queue), wake_state, wake_mutex,
        solved_hash, solved_height, attempt, delay, early_out, [] {});
}

//! Install the node-owned BeeKeeper wake continuation on every wallet loaded
//! so far. Called from init after the wallet chain client has started, so the
//! callback can see the live ChainstateManager and mempool.
//!
//! Why this lives in the node library: the wallet library must stay linkable
//! by the offline bitcoin-wallet tool, which has no ChainstateManager,
//! mempool, or BlockAssembler. Every BeeKeeper step that needs node
//! internals — the winning-bee scan against the parent-derived compact nBits,
//! wallet-owned template assembly, and internal block processing — is
//! compiled here (including the CWallet::CreateHiveBlockTemplate and
//! CWallet::ProcessHiveBlock definitions, whose declarations remain in
//! wallet/wallet.h).
void InstallBeeKeeperWakeCallbacks(
    wallet::WalletContext& context,
    std::shared_ptr<const BeeKeeperWakeContinuationHooks> continuation_hooks = {});
} // namespace node

#endif // MAZA_NODE_MAZA_HIVE_BEEKEEPER_H
