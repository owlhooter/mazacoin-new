// Copyright (c) 2026 The Maza developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/license/mit/.

#include <node/maza_hive_beekeeper.h>

#include <bitcoin-build-config.h> // IWYU pragma: keep

#ifdef ENABLE_WALLET

#include <addresstype.h>
#include <chain.h>
#include <chainparams.h>
#include <common/args.h>
#include <common/system.h>
#include <deploymentstatus.h>
#include <common/messages.h>
#include <consensus/maza_hive_bee_selection.h>
#include <consensus/maza_hive_bct_collector.h>
#include <consensus/maza_hive_bct_script.h>
#include <consensus/maza_hive_beekeeper.h>
#include <consensus/maza_hive_busybees.h>
#include <consensus/maza_hive_challenge.h>
#include <consensus/maza_hive_proof_decode.h>
#include <consensus/maza_hive_solver.h>
#include <consensus/maza_hive_sma.h>
#include <consensus/maza_hive_streak.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <interfaces/chain.h>
#include <interfaces/handler.h>
#include <key_io.h>
#include <logging.h>
#include <node/blockstorage.h>
#include <node/context.h>
#include <node/maza_hive_wake_queue.h>
#include <node/miner.h>
#include <node/types.h>
#include <policy/policy.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <sync.h>
#include <uint256.h>
#include <validation.h>
#include <wallet/wallet.h>
#include <wallet/context.h>

#include <algorithm>
#include <atomic>
#include <cassert>
#include <chrono>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace node {
void InstallBeeKeeperWakeCallbacks(
    wallet::WalletContext& context,
    std::shared_ptr<const BeeKeeperWakeContinuationHooks> continuation_hooks)
{
    if (!context.chain) return;
    // The bee target is the parent-derived compact nBits, which lives only
    // behind ChainstateManager, so the winning-bee scan runs in this
    // node-owned continuation before the internal wallet processing call.
    if (node::NodeContext* node_context{context.chain->context()};
        node_context && node_context->chainman && node_context->mempool) {
        if (context.beekeeper_wallet_added_handler) return;
        LogInfo("Maza BeeKeeper registering wallet-added wake callback\n");
        auto wallet_added_handler{wallet::HandleWalletAdded(
            context, [node_context, continuation_hooks](
                         const std::shared_ptr<wallet::CWallet>& wallet) {
            const auto wake_state{std::make_shared<maza::BeeKeeperWakeState>()};
            const auto wake_mutex{std::make_shared<std::mutex>()};
            using WakeQueue = node::LatestTipWakeQueue<wallet::CWallet::BeeKeeperAttempt>;
            const auto wake_queue_ref{std::make_shared<std::weak_ptr<WakeQueue>>()};
            const std::weak_ptr<wallet::CWallet> weak_wallet{wallet};
            auto process_attempt{[weak_wallet, node_context, wake_state, wake_mutex, wake_queue_ref,
                                 continuation_hooks](
                const wallet::CWallet::BeeKeeperAttempt& attempt,
                const node::LatestTipWakeQueue<wallet::CWallet::BeeKeeperAttempt>::CancelFlag& cancellation,
                bool early_out) {
                const auto wallet{weak_wallet.lock()};
                if (!wallet) return;
                if (continuation_hooks && continuation_hooks->on_attempt_started) {
                    continuation_hooks->on_attempt_started(wallet->GetName());
                }
                if (ShouldCancelBeeKeeperAttempt(
                                   cancellation->load(std::memory_order_relaxed),
                                   wallet->IsBeeKeeperEnabled(), !wallet->IsLocked()) ||
                    !node_context->chainman || !node_context->mempool) return;
                LogInfo("Maza BeeKeeper wake callback entered wallet=%s tip=%s\n",
                        wallet->GetName(), attempt.tip_hash);
                bool new_block{false};
                BlockValidationState state;
                uint256 tip_hash;
                int tip_height{-1};
                int best_header_height{-1};
                bool best_header_matches_tip{false};
                std::optional<std::string> challenge;
                uint32_t hive_bits{0};
                {
                    LOCK(cs_main);
                    const auto* tip{node_context->chainman->ActiveChainstate().m_chain.Tip()};
                    const auto* best_header{node_context->chainman->m_best_header};
                    best_header_height = best_header ? best_header->nHeight : -1;
                    if (tip) {
                        tip_hash = tip->GetBlockHash();
                        tip_height = tip->nHeight;
                        best_header_matches_tip = best_header &&
                            best_header->GetAncestor(tip->nHeight) == tip;
                        if (maza::BeeKeeperWakeState::HeadersSynchronized(
                                tip_height, best_header_height, best_header_matches_tip)) {
                            const auto& consensus{node_context->chainman->GetParams().GetConsensus()};
                            const auto activation{MazaMinotaurXStateAfter(
                                tip, consensus, node_context->chainman->m_versionbitscache)};
                            if (activation.active_for_child) challenge = maza::HiveChallenge(*tip);
                            if (challenge) {
                                const auto& hive{consensus.maza.hive_gate};
                                hive_bits = maza::GetNextHiveWorkRequiredSMA(
                                    tip, maza::HiveSmaParams{UintToArith256(hive.hive_sma_pow_limit),
                                                             consensus.maza.hive_nonce_marker,
                                                             hive.hive_sma_window, hive.hive_sma_spacing},
                                    activation.first_active_parent_height);
                            }
                        }
                    }
                }
                if (!maza::BeeKeeperWakeState::HeadersSynchronized(
                        tip_height, best_header_height, best_header_matches_tip)) {
                    LogInfo("Maza BeeKeeper wake deferred: validated tip lags best headers tip=%d headers=%d\n",
                            tip_height, best_header_height);
                    return;
                }
                uint32_t bee_nonce{0};
                bool processed{false};
                if (tip_height >= 0) {
                    if (attempt.tip_hash.empty()) {
                        LogInfo("Maza BeeKeeper wake rejected attempt with empty tip binding height=%d\n",
                                tip_height);
                        return;
                    }
                    const auto attempt_tip{uint256::FromHex(attempt.tip_hash)};
                    if (!attempt_tip || !IsBeeKeeperAttemptCurrent(
                                            *attempt_tip, tip_height, tip_hash, tip_height)) {
                        LogInfo("Maza BeeKeeper wake rejected attempt bound to stale tip height=%d\n",
                                tip_height);
                        return;
                    }
                    {
                        std::lock_guard lock{*wake_mutex};
                        if (!wake_state->ShouldAttempt(tip_hash, tip_height)) {
                            LogInfo("Maza BeeKeeper wake skipped duplicate tip height=%d\n", tip_height);
                            return;
                        }
                    }
                    if (!challenge) {
                        LogInfo("Maza BeeKeeper wake deferred: incomplete challenge ancestry height=%d\n",
                                tip_height);
                        return;
                    }
                    if (attempt.eligible_bcts.empty()) {
                        LogInfo("Maza BeeKeeper wake rejected attempt with no eligible BCT windows height=%d\n",
                                tip_height);
                        return;
                    }
                    std::vector<maza::MatureHiveBct> mature_bcts;
                    mature_bcts.reserve(attempt.eligible_bcts.size());
                    for (const auto& bct : attempt.eligible_bcts) {
                        mature_bcts.push_back({{bct.bct_txid, bct.window_offset, bct.window_count},
                                               bct.bct_height, 0, bct.community_contribution});
                    }
                    const int64_t requested_threads{node_context->args ?
                        node_context->args->GetIntArg("-hivecheckthreads", -2) : -2};
                    const int thread_count{maza::ResolveHiveThreadCount(requested_threads, GetNumCores())};
                    const auto bins{maza::BinHiveBees(mature_bcts, thread_count)};
                    std::atomic<bool> early_abort{false};
                    const std::function<bool()> abort_requested{[&] {
                        if (ShouldCancelBeeKeeperAttempt(
                                cancellation->load(std::memory_order_relaxed),
                                wallet->IsBeeKeeperEnabled(), !wallet->IsLocked())) {
                            early_abort.store(true, std::memory_order_relaxed);
                            return true;
                        }
                        if (!early_out) return false;
                        uint256 current_hash;
                        int current_height{-1};
                        {
                            LOCK(cs_main);
                            const auto* current_tip{
                                node_context->chainman->ActiveChainstate().m_chain.Tip()};
                            if (current_tip) {
                                current_hash = current_tip->GetBlockHash();
                                current_height = current_tip->nHeight;
                            }
                        }
                        const bool stale{!IsBeeKeeperAttemptCurrent(
                            tip_hash, tip_height, current_hash, current_height)};
                        // Read wallet gates only after releasing cs_main. This
                        // avoids lock inversion and uses the freshest safe snapshot.
                        const bool beekeeper_enabled{wallet->IsBeeKeeperEnabled()};
                        const bool wallet_unlocked{!wallet->IsLocked()};
                        if (ShouldAbortBeeKeeperSolver(
                                cancellation->load(std::memory_order_relaxed),
                                beekeeper_enabled, wallet_unlocked, early_out,
                                tip_hash, tip_height, current_hash, current_height)) {
                            early_abort.store(true, std::memory_order_relaxed);
                            if (stale) cancellation->store(true, std::memory_order_relaxed);
                        }
                        return early_abort.load(std::memory_order_relaxed);
                    }};
                    LogInfo("Maza BeeKeeper candidate tip=%d eligible_bcts=%u first_bct=%s target_bits=%08x\n",
                            tip_height, static_cast<unsigned int>(attempt.eligible_bcts.size()),
                            attempt.eligible_bcts.front().bct_txid,
                            hive_bits);
                    LogInfo("Maza BeeKeeper solver threads=%d bins=%u earlyout=%d\n",
                            thread_count, static_cast<unsigned int>(bins.size()), early_out);
                    if (const auto solution{maza::SolveHiveBeesThreaded(
                            *challenge, bins, hive_bits, thread_count, abort_requested)}) {
                        if (solution->bin >= bins.size() ||
                            solution->range >= bins[solution->bin].size()) {
                            LogInfo("Maza BeeKeeper solver returned an invalid bin/range bin=%u range=%u\n",
                                    static_cast<unsigned int>(solution->bin),
                                    static_cast<unsigned int>(solution->range));
                            return;
                        }
                        const auto& winning_range{bins[solution->bin][solution->range]};
                        const auto winner_it{std::find_if(
                            attempt.eligible_bcts.begin(), attempt.eligible_bcts.end(),
                            [&](const auto& bct) { return bct.bct_txid == winning_range.txid_text; })};
                        if (winner_it == attempt.eligible_bcts.end() ||
                            solution->bee < winning_range.offset ||
                            uint64_t{solution->bee} >= uint64_t{winning_range.offset} + winning_range.count) {
                            LogInfo("Maza BeeKeeper solver returned an unmatched BCT range %s\n",
                                    winning_range.txid_text);
                            return;
                        }
                        const auto& winner{*winner_it};
                        if (continuation_hooks && continuation_hooks->after_solver_before_submit) {
                            continuation_hooks->after_solver_before_submit();
                        }
                        // Solving can span a tip notification. Never submit a
                        // proof solved for the old parent against a newer
                        // active chain tip; the newer wake will build its own
                        // challenge and retry policy.
                        uint256 current_tip_hash;
                        int current_tip_height{-1};
                        {
                            LOCK(cs_main);
                            const auto* current_tip{node_context->chainman->ActiveChainstate().m_chain.Tip()};
                            if (current_tip) {
                                current_tip_hash = current_tip->GetBlockHash();
                                current_tip_height = current_tip->nHeight;
                            }
                        }
                        const bool stale_solution{!IsBeeKeeperAttemptCurrent(
                            tip_hash, tip_height, current_tip_hash, current_tip_height)};
                        const bool beekeeper_enabled{wallet->IsBeeKeeperEnabled()};
                        const bool wallet_unlocked{!wallet->IsLocked()};
                        const bool cancellation_requested{
                            cancellation->load(std::memory_order_relaxed)};
                        if (cancellation_requested || !beekeeper_enabled || stale_solution) {
                            if (stale_solution) {
                                LogInfo("Maza BeeKeeper wake cancelled stale solution old_height=%d new_height=%d\n",
                                        tip_height, current_tip_height);
                            } else {
                                LogInfo("Maza BeeKeeper wake cancelled after solving because mining was disabled or cancellation was requested\n");
                            }
                            return;
                        }
                        if (!wallet_unlocked) {
                            // Keep the solved attempt on the submission path so
                            // the final gate can reserve the one unlock retry.
                            LogInfo("Maza BeeKeeper wallet locked after solving; deferring to final submit gate\n");
                        }
                        bee_nonce = solution->bee;
                        LogInfo("Maza BeeKeeper selected BCT=%s bee=%u range=%u\n",
                                winner.bct_txid, bee_nonce,
                                static_cast<unsigned int>(solution->range));
                        const int64_t delay_ms{node_context->args ?
                            node_context->args->GetIntArg("-hivecheckdelay", 1) : 1};
                        const bool retry_early_out{node_context->args ?
                            node_context->args->GetBoolArg("-hiveearlyout", true) : true};
                        bool wallet_retry_reserved{false};
                        const auto submission{node::ProcessHiveBlockWithActiveTipRetry(
                            [&] {
                                node::BeeKeeperSubmitSnapshot final_gate_snapshot;
                                const auto submit_result{node::SubmitBeeKeeperSolutionIfCurrent(
                                    tip_hash, tip_height,
                                    [&] {
                                        {
                                            LOCK(cs_main);
                                            const auto* submit_tip{
                                                node_context->chainman->ActiveChainstate().m_chain.Tip()};
                                            if (submit_tip) {
                                                final_gate_snapshot.current_hash = submit_tip->GetBlockHash();
                                                final_gate_snapshot.current_height = submit_tip->nHeight;
                                            }
                                        }
                                        final_gate_snapshot.cancellation_requested =
                                            cancellation->load(std::memory_order_relaxed);
                                        final_gate_snapshot.beekeeper_enabled = wallet->IsBeeKeeperEnabled();
                                        final_gate_snapshot.wallet_unlocked = !wallet->IsLocked();
                                        return final_gate_snapshot;
                                    },
                                    [&] {
                                        return wallet->ProcessHiveBlock(
                                            *node_context->chainman, node_context->mempool.get(),
                                            winner.honey_destination, bee_nonce, winner.bct_height,
                                            winner.community_contribution, winner.bct_txid,
                                            *challenge, &new_block, &state);
                                    })};
                                if (!submit_result && !final_gate_snapshot.cancellation_requested &&
                                    final_gate_snapshot.beekeeper_enabled &&
                                    !final_gate_snapshot.wallet_unlocked &&
                                    node::IsBeeKeeperAttemptCurrent(
                                        tip_hash, tip_height, final_gate_snapshot.current_hash,
                                        final_gate_snapshot.current_height)) {
                                    wallet_retry_reserved = wallet->ReserveBeeKeeperRetryForTip(
                                        tip_hash, tip_height);
                                }
                                return submit_result;
                            },
                            [&] {
                                uint256 retry_tip_hash;
                                int retry_tip_height{-1};
                                LOCK(cs_main);
                                const auto* retry_tip{node_context->chainman->ActiveChainstate().m_chain.Tip()};
                                if (retry_tip) {
                                    retry_tip_hash = retry_tip->GetBlockHash();
                                    retry_tip_height = retry_tip->nHeight;
                                }
                                return std::pair{retry_tip_hash, retry_tip_height};
                            },
                            [&] { return wake_queue_ref->lock(); },
                            *wake_state, *wake_mutex,
                            tip_hash, tip_height, attempt,
                            node::NormalizeHiveCheckDelay(std::chrono::milliseconds{delay_ms}),
                            retry_early_out)};
                        processed = submission.processed;
                        if (submission.cancelled) {
                            if (wallet_retry_reserved) {
                                const bool worker_retry_armed{
                                    node::ArmBeeKeeperWorkerRetryForWalletUnlock(
                                        *wake_state, *wake_mutex, tip_hash, tip_height, [&] {
                                            uint256 retry_active_hash;
                                            int retry_active_height{-1};
                                            {
                                                LOCK(cs_main);
                                                const auto* retry_active_tip{
                                                    node_context->chainman->ActiveChainstate().m_chain.Tip()};
                                                if (retry_active_tip) {
                                                    retry_active_hash = retry_active_tip->GetBlockHash();
                                                    retry_active_height = retry_active_tip->nHeight;
                                                }
                                            }
                                            return std::pair{retry_active_hash, retry_active_height};
                                        })};
                                if (!worker_retry_armed) {
                                    LogInfo("Maza BeeKeeper unlock retry superseded before worker re-arm height=%d\n",
                                            tip_height);
                                }
                            }
                            LogInfo("Maza BeeKeeper submission cancelled before ProcessHiveBlock; wallet_retry_reserved=%d\n",
                                    wallet_retry_reserved);
                        }
                        if (continuation_hooks && continuation_hooks->after_submission) {
                            continuation_hooks->after_submission(submission, wallet_retry_reserved);
                        }
                        if (!submission.cancelled && !submission.processed &&
                            !submission.retry_queued) {
                            LogInfo("Maza BeeKeeper submission retry suppressed for stale tip or stopped queue height=%d\n",
                                    tip_height);
                        }
                    } else if (early_abort.load(std::memory_order_relaxed)) {
                        LogInfo("Maza BeeKeeper wake cancelled early after active tip changed height=%d\n",
                                tip_height);
                    } else {
                        LogInfo("Maza BeeKeeper wake found no winning bee at tip %d\n", tip_height);
                    }
                }
                LogInfo("Maza BeeKeeper wake processed wallet=%s processed=%d new_block=%d state=%s\n",
                        wallet->GetName(), processed, new_block, state.ToString());
            }};
            const auto safe_process_attempt{[process_attempt = std::move(process_attempt), weak_wallet](
                const wallet::CWallet::BeeKeeperAttempt& attempt,
                const node::LatestTipWakeQueue<wallet::CWallet::BeeKeeperAttempt>::CancelFlag& cancellation,
                bool early_out) {
                try {
                    process_attempt(attempt, cancellation, early_out);
                } catch (const std::exception& error) {
                    const auto wallet{weak_wallet.lock()};
                    LogError("Maza BeeKeeper continuation failed wallet=%s error=%s\n",
                             wallet ? wallet->GetName() : "unloaded", error.what());
                } catch (...) {
                    const auto wallet{weak_wallet.lock()};
                    LogError("Maza BeeKeeper continuation failed wallet=%s with unknown exception\n",
                             wallet ? wallet->GetName() : "unloaded");
                }
            }};
            const auto wake_queue{std::make_shared<WakeQueue>(
                std::move(safe_process_attempt))};
            *wake_queue_ref = wake_queue;
            wallet->SetBeeKeeperWakeCallbackIfUnset([node_context, wake_queue](
                const wallet::CWallet::BeeKeeperAttempt& attempt) {
                const int64_t delay_ms{node_context->args ?
                    node_context->args->GetIntArg("-hivecheckdelay", 1) : 1};
                const bool early_out{node_context->args ?
                    node_context->args->GetBoolArg("-hiveearlyout", true) : true};
                wake_queue->Enqueue(attempt,
                                    node::NormalizeHiveCheckDelay(std::chrono::milliseconds{delay_ms}),
                                    early_out);
            });
        })};
        context.beekeeper_wallet_added_handler = interfaces::MakeCleanupHandler(
            [&context, registration = std::shared_ptr<interfaces::Handler>{wallet_added_handler.release()}]() mutable {
                // Stop future wallet callbacks first, then clear callbacks
                // already installed. Clearing outside cs_wallet drains queued
                // work before the captured node context is torn down.
                registration.reset();
                for (const auto& loaded_wallet : wallet::GetWallets(context)) {
                    loaded_wallet->SetBeeKeeperWakeCallback({});
                }
            });
    }
}
} // namespace node
#endif // ENABLE_WALLET

#ifdef ENABLE_WALLET

namespace wallet {
// ---------------------------------------------------------------------------
// CWallet BeeKeeper entry points that need node internals. Defined here (node
// library) so the wallet library stays linkable by the offline bitcoin-wallet
// tool; see node/maza_hive_beekeeper.h for the rationale.
// ---------------------------------------------------------------------------

std::unique_ptr<node::CBlockTemplate> CWallet::CreateHiveBlockTemplate(
    Chainstate& chainstate, const CTxMemPool* mempool,
    const CTxDestination& honey_destination, uint32_t bee_nonce, uint32_t bct_height,
    bool community_contribution, std::string_view bct_txid,
    std::string_view deterministic_challenge) const
{
    const auto& hive{chainstate.m_chainman.GetParams().GetConsensus().maza.hive_gate};
    uint256 parent_hash;
    int tip_height{-1};
    uint32_t hive_bits{0};
    std::optional<std::string> expected_challenge;
    {
        LOCK(cs_main);
        const auto* tip{chainstate.m_chain.Tip()};
        if (!tip) throw std::runtime_error("Hive template requires a chain tip");
        const auto* best_header{chainstate.m_chainman.m_best_header};
        const bool best_header_matches_tip{best_header &&
                                           best_header->GetAncestor(tip->nHeight) == tip};
        if (!maza::BeeKeeperWakeState::HeadersSynchronized(
                tip->nHeight, best_header ? best_header->nHeight : -1,
                best_header_matches_tip)) {
            throw std::runtime_error("Hive template requires synchronized headers");
        }
        const auto& consensus{chainstate.m_chainman.GetParams().GetConsensus()};
        const auto activation{MazaMinotaurXStateAfter(
            tip, consensus, chainstate.m_chainman.m_versionbitscache)};
        if (!activation.active_for_child) {
            throw std::runtime_error("Hive template requested before MinotaurX activation");
        }
        if (!maza::HiveStreakAllowsChild(*tip, activation.active_for_child)) {
            throw std::runtime_error("Hive template rejected at consecutive-Hive limit");
        }
        parent_hash = tip->GetBlockHash();
        tip_height = tip->nHeight;
        expected_challenge = maza::HiveChallenge(*tip);
        if (expected_challenge) {
            hive_bits = maza::GetNextHiveWorkRequiredSMA(
                tip, maza::HiveSmaParams{UintToArith256(hive.hive_sma_pow_limit),
                                         consensus.maza.hive_nonce_marker,
                                         hive.hive_sma_window, hive.hive_sma_spacing},
                activation.first_active_parent_height);
        }
    }
    if (!maza::BeeKeeperWakeState::IsBctMature(
            tip_height, bct_height, hive.bee_gestation_blocks)) {
        throw std::runtime_error("Hive BCT has not reached its block-count gestation period");
    }
    if (!maza::BeeKeeperWakeState::IsBctWithinLifetime(
            tip_height, bct_height, hive.bee_gestation_blocks, hive.bee_lifespan_blocks)) {
        throw std::runtime_error("Hive BCT is beyond its block-count lifespan");
    }
    if (!expected_challenge || *expected_challenge != deterministic_challenge) {
        throw std::runtime_error("Hive challenge does not match the active chain tip");
    }
    // Bind BeeKeeper template construction to an actual wallet-held BCT.
    // A syntactically valid txid alone must never authorize a Hive template.
    const auto txid{Txid::FromHex(bct_txid)};
    if (!txid) throw std::runtime_error("Hive BCT transaction id is invalid");
    LOCK(cs_wallet);
    const auto wallet_tx{mapWallet.find(*txid)};
    if (wallet_tx == mapWallet.end()) throw std::runtime_error("Hive BCT transaction is not in this wallet");
    // A wallet-local or mempool transaction is not a matured BCT.  Require the
    // transaction to be in the active chain before the BeeKeeper can assemble
    // a Hive block; the height-age check above is not sufficient on its own.
    if (GetTxDepthInMainChain(wallet_tx->second) <= 0) {
        throw std::runtime_error("Hive BCT transaction is not confirmed in the active chain");
    }
    const auto* confirmed{std::get_if<TxStateConfirmed>(&wallet_tx->second.m_state)};
    if (!confirmed || confirmed->confirmed_block_height != static_cast<int>(bct_height)) {
        throw std::runtime_error("Hive BCT height does not match its wallet confirmation");
    }
    CScript creation_script{hive.bee_creation_script.begin(), hive.bee_creation_script.end()};
    const auto& bct_outputs{wallet_tx->second.GetTx()->vout};
    const CTxOut* bct_output{maza::CanonicalBctOutput(bct_outputs)};
    if (!bct_output || !maza::BctHoneyScript(bct_output->scriptPubKey, creation_script)) {
        throw std::runtime_error("Hive BCT transaction has no canonical wallet-owned BCT output");
    }
    // Do not let a dust-sized or otherwise economically impossible output
    // reach BeeKeeper.  The legacy createbees path prices every bee above the
    // configured floor; keeping the same floor at this wallet-owned seam
    // prevents a caller from bypassing that funding requirement by supplying
    // a hand-crafted transaction.
    const size_t matching_bct_outputs{static_cast<size_t>(std::count_if(bct_outputs.begin(),
                                           bct_outputs.end(),
                                           [&](const CTxOut& output) {
                                               return maza::BctHoneyScript(output.scriptPubKey, creation_script);
                                           }))};
    if (matching_bct_outputs != 1) {
        // Do not silently choose one output from an ambiguous BCT transaction.
        throw std::runtime_error("Hive BCT transaction has multiple wallet-owned BCT outputs");
    }
    const CScript donation_script{hive.donation_script.begin(), hive.donation_script.end()};
    const auto bct_candidate{maza::CandidateFromWalletTx(
        *wallet_tx->second.GetTx(), static_cast<uint32_t>(confirmed->confirmed_block_height),
        creation_script, donation_script, hive.contribution_factor)};
    if (!bct_candidate) {
        throw std::runtime_error("Hive BCT transaction has no valid funded bee population");
    }
    // Contribution-enabled createbees stores only the net BCT amount at
    // output zero; consensus folds the canonical donation output back into
    // the gross funded value before applying the bee-cost floor.
    if (bct_candidate->value < hive.bee_min_cost) {
        throw std::runtime_error("Hive BCT transaction funds fewer than the minimum bee cost");
    }
    const auto bee_count{maza::CheckBeeCount(
        {confirmed->confirmed_block_height, bct_candidate->value}, 0,
        maza::BeeCostParams{hive.bee_min_difficulty, hive.bee_halving_interval,
                            hive.bee_cost_factor, hive.bee_min_cost})};
    if (bee_count.count == 0 || bee_nonce >= bee_count.count) {
        throw std::runtime_error("Hive BeeKeeper bee nonce is outside the BCT population");
    }
    // Search only the funded population. A passing index beyond this bound is
    // not a bee in this BCT and cannot produce a valid Hive proof.
    uint32_t solved_nonce{bee_nonce};
    bool bee_selection_pass{false};
    for (uint64_t candidate{bee_nonce}; candidate < bee_count.count; ++candidate) {
        if (maza::BeeSelectionPass(maza::BeeSelectionHash(
                                       std::string{deterministic_challenge},
                                       std::string{bct_txid}, static_cast<uint32_t>(candidate)),
                                   hive_bits)) {
            solved_nonce = static_cast<uint32_t>(candidate);
            bee_selection_pass = true;
            break;
        }
    }
    if (!bee_selection_pass) {
        throw std::runtime_error("Hive BeeKeeper found no passing bee in the funded BCT population");
    }
    // The persisted BCT envelope is authoritative for the honey destination.
    // Reconstructing the payout from a caller-supplied destination can produce
    // a structurally valid but consensus-invalid coinbase when the wallet's
    // BCT was created with an explicit honey address.  Keep the requested
    // destination as an ownership check, then use the exact stored suffix for
    // the wallet-owned template.
    const auto stored_honey{maza::BctHoneyScript(bct_output->scriptPubKey, creation_script)};
    CTxDestination persisted_honey_destination;
    if (!stored_honey ||
        !ExtractDestination(CScript(stored_honey->begin(), stored_honey->end()),
                            persisted_honey_destination) ||
        !IsMine(persisted_honey_destination)) {
        throw std::runtime_error("Hive BCT honey is not a wallet-owned destination");
    }
    const auto requested_payout{GetHivePayoutScript(honey_destination)};
    if (!stored_honey || !requested_payout ||
        CScript(stored_honey->begin(), stored_honey->end()) != *requested_payout) {
        throw std::runtime_error("Hive BCT honey does not match the wallet payout destination");
    }
    const auto scripts{CreateHiveMiningScripts(
        honey_destination, solved_nonce, bct_height, community_contribution,
        bct_txid, deterministic_challenge)};
    if (!scripts) return nullptr;
    if (scripts->second != CScript(stored_honey->begin(), stored_honey->end())) {
        throw std::runtime_error("Hive wallet payout differs from the persisted BCT honey");
    }
    node::BlockAssembler assembler{chainstate, mempool, node::BlockCreateOptions{}};
    auto block_template{assembler.CreateNewBlock(scripts->first, scripts->second)};
    if (!block_template || block_template->block.hashPrevBlock != parent_hash) {
        throw std::runtime_error("Hive template parent changed during construction");
    }
    // BlockAssembler leaves the merkle root for external mining callers to
    // finalize. BeeKeeper owns the complete block internally, so finalize it
    // before returning across the wallet/node boundary.
    block_template->block.hashMerkleRoot = BlockMerkleRoot(block_template->block);
    return block_template;
}

bool CWallet::ProcessHiveBlock(
    ChainstateManager& chainman, const CTxMemPool* mempool,
    const CTxDestination& honey_destination, uint32_t bee_nonce, uint32_t bct_height,
    bool community_contribution, std::string_view bct_txid,
    std::string_view deterministic_challenge, bool* new_block,
    BlockValidationState* validation_state) const
{
    // Serialize the complete Hive processing attempt with wallet disable. A
    // disable publishes cancellation first, then waits on this guard before it
    // returns, so no processing can remain in flight after disable completes.
    std::lock_guard beekeeper_lock{m_beekeeper_state_mutex};
    // BeeKeeper is an internal wallet worker: every invocation must begin with
    // a deterministic result, including when template construction fails before
    // the node processing path is reached.
    if (new_block) *new_block = false;
    if (validation_state) *validation_state = BlockValidationState{};
    if (!IsBeeKeeperEnabled()) return false;
    // Keep the wallet-owned lifecycle contract in front of template creation:
    // only a complete, mature-BCT attempt payload may reach internal
    // ProcessHiveBlock.  The wake worker supplies the chain-derived challenge
    // and BCT selection; this guard also protects direct internal callers from
    // bypassing the same BeeKeeper gate.
    maza::BeeKeeperWakeState::GateInput gates;
    gates.initial_download = false;
    {
        LOCK(cs_main);
        const auto* tip{chainman.ActiveChainstate().m_chain.Tip()};
        const auto* best_header{chainman.m_best_header};
        gates.chain_connected = tip != nullptr;
        gates.tip_height = tip ? tip->nHeight : -1;
        gates.best_header_height = best_header ? best_header->nHeight : -1;
        gates.best_header_matches_tip = best_header && tip &&
                                        best_header->GetAncestor(tip->nHeight) == tip;
        if (tip) {
            const auto& consensus{chainman.GetParams().GetConsensus()};
            const auto activation{MazaMinotaurXStateAfter(
                tip, consensus, chainman.m_versionbitscache)};
            gates.hive_active = activation.active_for_child;
            gates.hive_streak_available = !activation.active_for_child ||
                maza::HiveStreakAllowsChild(*tip, activation.active_for_child);
        }
    }
    gates.wallet_available = true;
    gates.wallet_unlocked = !IsLocked();
    // Do not advertise maturity to the lifecycle gate until the exact
    // consensus gestation check below has passed.
    gates.mature_bct_available = false;
    if (bct_height > static_cast<uint32_t>(std::numeric_limits<int>::max())) {
        WalletLogPrintf("Wallet BeeKeeper Hive attempt rejected: BCT height is unrepresentable\n");

        return false;
    }
    const int gestation_blocks{chainman.GetConsensus().maza.hive_gate.bee_gestation_blocks};
    const int lifespan_blocks{chainman.GetConsensus().maza.hive_gate.bee_lifespan_blocks};
    gates.gestation_blocks = gestation_blocks;
    gates.lifespan_blocks = lifespan_blocks;
    if (!gates.chain_connected ||
        !maza::BeeKeeperWakeState::IsBctMature(gates.tip_height, bct_height, gestation_blocks)) {

        WalletLogPrintf("Wallet BeeKeeper Hive attempt rejected: BCT is not mature\n");
        return false;
    }
    if (!maza::BeeKeeperWakeState::IsBctWithinLifetime(
            gates.tip_height, bct_height, gestation_blocks, lifespan_blocks)) {
        WalletLogPrintf("Wallet BeeKeeper Hive attempt rejected: BCT is beyond its block-count lifespan\n");
        return false;
    }
    gates.mature_bct_available = true;
    gates.bct_height = static_cast<int>(bct_height);
    if (!maza::BeeKeeperWakeState::BuildAttempt(gates, bct_txid, deterministic_challenge)) {

        WalletLogPrintf("Wallet BeeKeeper Hive attempt rejected by lifecycle gate\n");
        return false;
    }
    try {
        auto block_template{CreateHiveBlockTemplate(chainman.ActiveChainstate(), mempool,
                                                    honey_destination, bee_nonce, bct_height,
                                                    community_contribution, bct_txid,
                                                    deterministic_challenge)};
        if (!block_template) {

            return false;
        }
        BlockValidationState internal_state;
        const bool processed{node::ProcessHiveBlock(chainman, *block_template, new_block, &internal_state)};
        if (validation_state) *validation_state = internal_state;
        if (!processed) {
            WalletLogPrintf("Wallet BeeKeeper Hive block rejected by internal validation: %s\n",
                            internal_state.ToString());
        }
        return processed;
    } catch (const std::exception& exception) {
        // Wallet-owned callers receive a failed processing result rather than
        // an exception for an invalid or immature BeeKeeper request.

        WalletLogPrintf("Wallet BeeKeeper Hive block processing failed: %s\n", exception.what());
        return false;
    }
}
} // namespace wallet

#endif // ENABLE_WALLET
