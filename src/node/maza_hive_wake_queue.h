// Copyright (c) 2026 The Maza developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_MAZA_HIVE_WAKE_QUEUE_H
#define BITCOIN_NODE_MAZA_HIVE_WAKE_QUEUE_H

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>
#include <utility>

namespace node {

/** Preserve the legacy BeeKeeper's one millisecond minimum poll interval. */
inline std::chrono::milliseconds NormalizeHiveCheckDelay(std::chrono::milliseconds delay)
{
    return std::max(delay, std::chrono::milliseconds{1});
}

/**
 * Serialize Hive wake jobs on a dedicated worker. The newest pending tip
 * replaces older pending tips and restarts the configured delay. A running job
 * can be cancelled when its early-out setting is enabled. Shutdown requests
 * cancellation and joins the worker, except when the final owner is released
 * by the worker itself; in that case the shared worker state survives until
 * the worker observes the stop request and exits.
 */
template <typename Attempt>
class LatestTipWakeQueue
{
public:
    using CancelFlag = std::shared_ptr<std::atomic<bool>>;
    using Callback = std::function<void(const Attempt&, const CancelFlag&, bool)>;

    explicit LatestTipWakeQueue(Callback callback)
        : m_state{std::make_shared<State>(std::move(callback))},
          m_worker{[state = m_state] { Run(state); }}
    {
    }

    LatestTipWakeQueue(const LatestTipWakeQueue&) = delete;
    LatestTipWakeQueue& operator=(const LatestTipWakeQueue&) = delete;

    ~LatestTipWakeQueue()
    {
        const auto state{m_state};
        {
            std::lock_guard lock{state->mutex};
            state->stopping = true;
            state->pending.reset();
            if (state->running_cancel) {
                state->running_cancel->store(true, std::memory_order_relaxed);
            }
        }
        state->changed.notify_all();
        if (m_worker.joinable()) {
            if (m_worker.get_id() == std::this_thread::get_id()) {
                m_worker.detach();
            } else {
                m_worker.join();
            }
        }
    }

    void Enqueue(Attempt attempt, std::chrono::milliseconds delay, bool early_out)
    {
        const auto now{std::chrono::steady_clock::now()};
        const auto max_delay{std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::time_point::max() - now).count()};
        const auto delay_count{std::clamp<int64_t>(delay.count(), 0, max_delay)};
        const auto state{m_state};
        {
            std::lock_guard lock{state->mutex};
            if (state->stopping) return;
            if (state->running_cancel && state->running_early_out) {
                state->running_cancel->store(true, std::memory_order_relaxed);
            }
            state->pending = Job{std::move(attempt), now + std::chrono::milliseconds{delay_count},
                                 early_out, ++state->generation};
        }
        state->changed.notify_all();
    }

private:
    struct Job {
        Attempt attempt;
        std::chrono::steady_clock::time_point due;
        bool early_out;
        uint64_t generation;
    };

    struct State {
        explicit State(Callback callback_in) : callback{std::move(callback_in)} {}
        Callback callback;
        std::mutex mutex;
        std::condition_variable changed;
        std::optional<Job> pending;
        CancelFlag running_cancel;
        bool running_early_out{false};
        bool stopping{false};
        uint64_t generation{0};
    };

    static void Run(const std::shared_ptr<State>& state)
    {
        std::unique_lock lock{state->mutex};
        while (!state->stopping) {
            state->changed.wait(lock, [&] { return state->stopping || state->pending.has_value(); });
            if (state->stopping) break;

            const uint64_t generation{state->pending->generation};
            const auto due{state->pending->due};
            if (state->changed.wait_until(lock, due, [&] {
                    return state->stopping || !state->pending ||
                           state->pending->generation != generation;
                })) {
                continue;
            }
            if (state->stopping || !state->pending || state->pending->generation != generation) continue;

            Job job{std::move(*state->pending)};
            state->pending.reset();
            const CancelFlag cancellation{std::make_shared<std::atomic<bool>>(false)};
            state->running_cancel = cancellation;
            state->running_early_out = job.early_out;
            lock.unlock();
            state->callback(job.attempt, cancellation, job.early_out);
            lock.lock();
            if (state->running_cancel == cancellation) {
                state->running_cancel.reset();
                state->running_early_out = false;
            }
        }
    }

    std::shared_ptr<State> m_state;
    std::thread m_worker;
};

} // namespace node

#endif // BITCOIN_NODE_MAZA_HIVE_WAKE_QUEUE_H
