// Distributed under the MIT software license, see COPYING.
#include <consensus/maza_hive_beekeeper.h>
#include <node/maza_hive_wake_queue.h>
#include <uint256.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <iostream>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

int main()
{
    int failures{0};
    const auto check = [&](const char* name, bool ok) {
        std::cout << name << ": " << (ok ? "PASS" : "FAIL") << '\n';
        failures += !ok;
    };

    check("legacy Hive check delay clamps negative and zero values to one millisecond",
          node::NormalizeHiveCheckDelay(std::chrono::milliseconds{-5}) ==
                  std::chrono::milliseconds{1} &&
              node::NormalizeHiveCheckDelay(std::chrono::milliseconds{0}) ==
                  std::chrono::milliseconds{1} &&
              node::NormalizeHiveCheckDelay(std::chrono::milliseconds{25}) ==
                  std::chrono::milliseconds{25});

    maza::BeeKeeperWakeState state;
    const uint256 tip_a{uint8_t{1}};
    const uint256 tip_b{uint8_t{2}};
    check("first tip wakes worker", state.ShouldAttempt(tip_a, 100));
    check("same tip is not retried", !state.ShouldAttempt(tip_a, 100));
    check("height change is a new notification", state.ShouldAttempt(tip_a, 101));
    check("hash change is a new notification", state.ShouldAttempt(tip_b, 102));
    check("failed attempt arms one retry", state.RetryCurrentTip());
    check("failed attempt can retry the same tip", state.ShouldAttempt(tip_b, 102));
    check("successful retry is not repeated", !state.ShouldAttempt(tip_b, 102));
    check("second failed attempt cannot retry forever", !state.RetryCurrentTip());
    check("new tip resets retry budget", state.ShouldAttempt(tip_a, 103));
    check("new tip failure can retry once", state.RetryCurrentTip());
    check("retry remains bound to the new tip", state.ShouldAttempt(tip_a, 103));
    check("stale attempt is superseded by a newer tip", state.ShouldAttempt(tip_b, 104));
    check("stale cancellation leaves retry budget untouched", state.RetryCurrentTip());
    check("stale cancellation retry is delivered for current tip", state.ShouldAttempt(tip_b, 104));
    check("stale cancellation still permits only one retry", !state.RetryCurrentTip());
    check("failed submission retry belongs to solved tip",
          maza::BeeKeeperWakeState::RetryBelongsToTip(tip_b, 104, tip_b, 104));
    check("newer tip cannot inherit failed old-tip retry",
          !maza::BeeKeeperWakeState::RetryBelongsToTip(tip_b, 104, tip_a, 105));
    check("same hash at a different height cannot inherit retry",
          !maza::BeeKeeperWakeState::RetryBelongsToTip(tip_b, 104, tip_b, 105));
    state.Reset();
    check("active tip is recorded before failed submission",
          state.ShouldAttempt(tip_b, 104));
    check("active failed submission arms bounded retry",
          state.RetryIfActive(tip_b, 104, tip_b, 104));
    check("active retry is consumed once",
          state.ShouldAttempt(tip_b, 104));
    check("stale failed submission cannot arm retry",
          !state.RetryIfActive(tip_b, 104, tip_a, 105));
    state.Reset();
    check("invalid tip is ignored", !state.ShouldAttempt(uint256{}, 103));
    state.Reset();
    check("reset permits current tip again", state.ShouldAttempt(tip_b, 102));
    state.Reset();
    check("empty tip binding cannot arm a worker attempt",
          !state.ShouldAttempt(uint256{}, 102));

    maza::BeeKeeperWakeState::GateInput gates;
    gates.hive_active = true;
    gates.gestation_blocks = 40;
    gates.lifespan_blocks = 100;
    check("header sync requires exact validated/best-header height and ancestry",
          maza::BeeKeeperWakeState::HeadersSynchronized(200, 200, true));
    check("headers ahead are not synchronized even on the same ancestry",
          !maza::BeeKeeperWakeState::HeadersSynchronized(200, 201, true));
    check("equal-height competing header is not synchronized",
          !maza::BeeKeeperWakeState::HeadersSynchronized(200, 200, false));
    check("negative validated height cannot be synchronized",
          !maza::BeeKeeperWakeState::HeadersSynchronized(-1, -1, true));
    check("IBD blocks attempt", maza::BeeKeeperWakeState::EvaluateGates(gates) ==
          maza::BeeKeeperWakeState::GateResult::WAIT_INITIAL_DOWNLOAD);
    gates.initial_download = false;
    check("disconnected chain blocks attempt", maza::BeeKeeperWakeState::EvaluateGates(gates) ==
          maza::BeeKeeperWakeState::GateResult::WAIT_CHAIN);
    gates.chain_connected = true;
    check("missing active tip blocks attempt despite a header height",
          maza::BeeKeeperWakeState::EvaluateGates(gates) ==
              maza::BeeKeeperWakeState::GateResult::WAIT_HEADER_SYNC);
    gates.tip_height = 200;
    check("validated tip behind headers blocks attempt after IBD clears",
          maza::BeeKeeperWakeState::EvaluateGates(gates) ==
              maza::BeeKeeperWakeState::GateResult::WAIT_HEADER_SYNC);
    check("active tip behind best headers blocks attempt with IBD false",
          !maza::BeeKeeperWakeState::BuildAttempt(gates, std::string(64, 'a'),
                                                   std::string(64, 'b')));
    gates.best_header_height = gates.tip_height + 1;
    check("future best header also blocks attempt",
          maza::BeeKeeperWakeState::EvaluateGates(gates) ==
              maza::BeeKeeperWakeState::GateResult::WAIT_HEADER_SYNC);
    gates.best_header_height = gates.tip_height;
    check("equal-height competing best header blocks attempt",
          maza::BeeKeeperWakeState::EvaluateGates(gates) ==
              maza::BeeKeeperWakeState::GateResult::WAIT_HEADER_SYNC);
    check("equal tip/header heights without verified ancestry fail closed",
          maza::BeeKeeperWakeState::EvaluateGates(gates) ==
              maza::BeeKeeperWakeState::GateResult::WAIT_HEADER_SYNC);
    gates.best_header_matches_tip = true;
    check("matching header identity permits later gates",
          maza::BeeKeeperWakeState::EvaluateGates(gates) ==
              maza::BeeKeeperWakeState::GateResult::WAIT_WALLET);
    gates.best_header_matches_tip = false;
    check("matching header height without active-chain ancestry blocks attempt",
          maza::BeeKeeperWakeState::EvaluateGates(gates) ==
              maza::BeeKeeperWakeState::GateResult::WAIT_HEADER_SYNC);
    gates.best_header_matches_tip = true;
    check("missing wallet blocks attempt", maza::BeeKeeperWakeState::EvaluateGates(gates) ==
          maza::BeeKeeperWakeState::GateResult::WAIT_WALLET);
    gates.wallet_available = true;
    gates.wallet_unlocked = true;
    gates.tip_height = 200;
    gates.best_header_height = 200;
    gates.best_header_matches_tip = true;
    gates.bct_height = 161;
    check("missing mature BCT blocks attempt", maza::BeeKeeperWakeState::EvaluateGates(gates) ==
          maza::BeeKeeperWakeState::GateResult::WAIT_MATURE_BCT);
    gates.mature_bct_available = true;
    gates.bct_height = 159;
    check("mature wallet BCT permits attempt", maza::BeeKeeperWakeState::EvaluateGates(gates) ==
          maza::BeeKeeperWakeState::GateResult::READY);
    auto max_streak = gates;
    max_streak.hive_streak_available = false;
    check("maximum consecutive-Hive streak blocks a worker attempt",
          maza::BeeKeeperWakeState::EvaluateGates(max_streak) ==
              maza::BeeKeeperWakeState::GateResult::WAIT_HIVE_STREAK);
    max_streak.hive_streak_available = true;
    check("available Hive streak preserves the ready path",
          maza::BeeKeeperWakeState::EvaluateGates(max_streak) ==
              maza::BeeKeeperWakeState::GateResult::READY);
    auto inactive_hive = gates;
    inactive_hive.hive_active = false;
    check("inactive MinotaurX deployment blocks a worker attempt",
          maza::BeeKeeperWakeState::EvaluateGates(inactive_hive) ==
              maza::BeeKeeperWakeState::GateResult::WAIT_HIVE_INACTIVE);
    check("inactive MinotaurX deployment cannot build a solver payload",
          !maza::BeeKeeperWakeState::BuildAttempt(
              inactive_hive,
              "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
              "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"));
    auto invalid_bct_height = gates;
    invalid_bct_height.bct_height = -1;
    check("negative BCT height is rejected before readiness",
          maza::BeeKeeperWakeState::EvaluateGates(invalid_bct_height) ==
              maza::BeeKeeperWakeState::GateResult::WAIT_MATURE_BCT);
    invalid_bct_height.bct_height = invalid_bct_height.tip_height + 1;
    check("future BCT height is rejected before readiness",
          maza::BeeKeeperWakeState::EvaluateGates(invalid_bct_height) ==
              maza::BeeKeeperWakeState::GateResult::WAIT_MATURE_BCT);
    invalid_bct_height.mature_bct_available = false;
    check("absent BCT is rejected even with an in-range cached height",
          maza::BeeKeeperWakeState::EvaluateGates(invalid_bct_height) ==
              maza::BeeKeeperWakeState::GateResult::WAIT_MATURE_BCT);
    invalid_bct_height.bct_height = 160;
    check("missing BCT availability cannot pass on a mature-looking height",
          maza::BeeKeeperWakeState::EvaluateGates(invalid_bct_height) ==
              maza::BeeKeeperWakeState::GateResult::WAIT_MATURE_BCT);
    invalid_bct_height.mature_bct_available = true;
    invalid_bct_height.bct_height = 160;
    check("BCT at exact gestation boundary does not wake worker",
          maza::BeeKeeperWakeState::EvaluateGates(invalid_bct_height) ==
              maza::BeeKeeperWakeState::GateResult::WAIT_MATURE_BCT);
    invalid_bct_height.bct_height = 159;
    check("BCT wakes worker on first legacy-mature block",
          maza::BeeKeeperWakeState::EvaluateGates(invalid_bct_height) ==
              maza::BeeKeeperWakeState::GateResult::READY);
    gates.best_header_matches_tip = false;
    check("equal-height competing header cannot build solver payload",
          !maza::BeeKeeperWakeState::BuildAttempt(
              gates, std::string(64, 'a'), std::string(64, 'b')));
    gates.best_header_matches_tip = true;
    check("ready BCT with challenge permits wallet attempt",
          maza::BeeKeeperWakeState::CanAttempt(gates,
              "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
              "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"));
    check("two-hash ancestry challenge permits wallet attempt",
          maza::BeeKeeperWakeState::CanAttempt(gates,
              "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
              "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
              "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"));
    check("partial ancestry hash is rejected",
          !maza::BeeKeeperWakeState::CanAttempt(gates,
              "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
              "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
              "0123456789abcdef"));
    check("short BCT id cannot reach wallet attempt",
          !maza::BeeKeeperWakeState::CanAttempt(gates, "deadbeef", "abcdef"));
    check("non-hex BCT id cannot reach wallet attempt",
          !maza::BeeKeeperWakeState::CanAttempt(gates, std::string(64, 'z'),
                                                "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"));
    check("non-hex challenge cannot reach wallet attempt",
          !maza::BeeKeeperWakeState::CanAttempt(gates,
              "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
              std::string(64, 'z')));
    const auto payload{maza::BeeKeeperWakeState::BuildAttempt(
        gates, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789")};
    check("ready gate builds wallet solver payload", payload && payload->bct_height == 159);
    auto immature_gate = gates;
    immature_gate.tip_height = 887603;
    immature_gate.best_header_height = 887603;
    immature_gate.best_header_matches_tip = true;
    immature_gate.bct_height = 887572;
    immature_gate.mature_bct_available = false;
    check("immature gate cannot build wallet solver payload",
          !maza::BeeKeeperWakeState::BuildAttempt(
              immature_gate,
              "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
              "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"));
    check("BCT maturity rejects exact gestation boundary per legacy wallet status",
          !maza::BeeKeeperWakeState::IsBctMature(200, 160, 40));
    check("BCT maturity accepts first block after gestation",
          maza::BeeKeeperWakeState::IsBctMature(200, 159, 40));
    check("BCT maturity rejects one block before boundary",
          !maza::BeeKeeperWakeState::IsBctMature(200, 161, 40));
    check("BCT maturity rejects future creation height",
          !maza::BeeKeeperWakeState::IsBctMature(200, 201, 40));
    check("BCT maturity rejects negative tip",
          !maza::BeeKeeperWakeState::IsBctMature(-1, 0, 0));
    check("BCT maturity rejects negative gestation",
          !maza::BeeKeeperWakeState::IsBctMature(200, 160, -1));
    check("BCT maturity rejects unrepresentable creation height",
          !maza::BeeKeeperWakeState::IsBctMature(200, UINT32_MAX, 0));
    check("BCT maturity accepts signed-height upper boundary",
          maza::BeeKeeperWakeState::IsBctMature(std::numeric_limits<int>::max(),
                                                static_cast<uint32_t>(std::numeric_limits<int>::max() - 1), 0));
    check("BCT is eligible at exact maximum lifetime",
          maza::BeeKeeperWakeState::IsBctWithinLifetime(200, 60, 40, 100));
    check("BCT is ineligible one block beyond maximum lifetime",
          !maza::BeeKeeperWakeState::IsBctWithinLifetime(201, 60, 40, 100));
    check("BCT lifetime rejects exact gestation boundary per legacy wallet status",
          !maza::BeeKeeperWakeState::IsBctWithinLifetime(200, 160, 40, 100));
    check("BCT lifetime accepts first mature block after gestation",
          maza::BeeKeeperWakeState::IsBctWithinLifetime(200, 159, 40, 100));
    check("BCT lifetime rejects negative gestation and lifespan",
          !maza::BeeKeeperWakeState::IsBctWithinLifetime(200, 160, -1, 100) &&
              !maza::BeeKeeperWakeState::IsBctWithinLifetime(200, 160, 40, -1));
    check("retry identity remains independent of preceding block bits",
          maza::BeeKeeperWakeState::RetryBelongsToTip(tip_b, 104, tip_b, 104));

    std::mutex retry_mutex;
    std::condition_variable retry_ready;
    unsigned int retry_calls{0};
    maza::BeeKeeperWakeState retry_state;
    retry_state.ShouldAttempt(tip_b, 104);
    const auto retry_queue_ref{std::make_shared<
        std::weak_ptr<node::LatestTipWakeQueue<int>>>()};
    auto retry_queue{std::make_shared<node::LatestTipWakeQueue<int>>(
        [&](const int& attempt, const auto&, bool early_out) {
            unsigned int call;
            {
                std::lock_guard lock{retry_mutex};
                call = ++retry_calls;
            }
            if (call == 1 && retry_state.RetryIfActive(tip_b, 104, tip_b, 104)) {
                if (const auto queue{retry_queue_ref->lock()}) {
                    queue->Enqueue(attempt, std::chrono::milliseconds{1}, early_out);
                }
            }
            retry_ready.notify_all();
        })};
    *retry_queue_ref = retry_queue;
    retry_queue->Enqueue(7, std::chrono::milliseconds{1}, true);
    {
        std::unique_lock lock{retry_mutex};
        retry_ready.wait_for(lock, std::chrono::seconds{2}, [&] {
            return retry_calls == 2;
        });
    }
    check("active same-tip internal failure re-enqueues exactly one retry",
          retry_calls == 2 &&
              !retry_state.RetryIfActive(tip_b, 104, tip_b, 104));
    retry_queue.reset();

    unsigned int stale_retry_calls{0};
    maza::BeeKeeperWakeState stale_retry_state;
    stale_retry_state.ShouldAttempt(tip_b, 104);
    node::LatestTipWakeQueue<int> stale_retry_queue{[&](const int& attempt, const auto&, bool early_out) {
        {
            std::lock_guard lock{retry_mutex};
            ++stale_retry_calls;
        }
        if (stale_retry_state.RetryIfActive(tip_b, 104, tip_a, 105)) {
            check("changed tip does not arm retry", false);
            (void)attempt;
            (void)early_out;
        }
        retry_ready.notify_all();
    }};
    stale_retry_queue.Enqueue(8, std::chrono::milliseconds{1}, true);
    {
        std::unique_lock lock{retry_mutex};
        retry_ready.wait_for(lock, std::chrono::seconds{2}, [&] {
            return stale_retry_calls == 1;
        });
    }
    check("changed tip does not re-enqueue failed attempt",
          stale_retry_calls == 1);

    std::mutex delayed_mutex;
    std::condition_variable delayed_ready;
    std::vector<int> delayed_values;
    {
        node::LatestTipWakeQueue<int> queue{[&](const int& value, const auto&, bool) {
            {
                std::lock_guard lock{delayed_mutex};
                delayed_values.push_back(value);
            }
            delayed_ready.notify_all();
        }};
        queue.Enqueue(1, std::chrono::milliseconds{60}, true);
        std::this_thread::sleep_for(std::chrono::milliseconds{5});
        queue.Enqueue(2, std::chrono::milliseconds{60}, true);
        std::unique_lock lock{delayed_mutex};
        const bool delivered{delayed_ready.wait_for(
            lock, std::chrono::seconds{2}, [&] { return !delayed_values.empty(); })};
        check("delayed wakes coalesce to latest tip", delivered && delayed_values == std::vector<int>{2});
    }

    std::mutex cancel_mutex;
    std::condition_variable cancel_ready;
    std::atomic<bool> first_started{false};
    std::atomic<bool> first_cancelled{false};
    std::atomic<bool> second_started{false};
    {
        node::LatestTipWakeQueue<int> queue{[&](const int& value, const auto& cancelled, bool) {
            if (value == 1) {
                first_started.store(true, std::memory_order_release);
                cancel_ready.notify_all();
                while (!cancelled->load(std::memory_order_relaxed)) {
                    std::this_thread::sleep_for(std::chrono::milliseconds{1});
                }
                first_cancelled.store(true, std::memory_order_release);
            } else {
                second_started.store(true, std::memory_order_release);
                cancel_ready.notify_all();
            }
        }};
        queue.Enqueue(1, std::chrono::milliseconds{1}, true);
        {
            std::unique_lock lock{cancel_mutex};
            cancel_ready.wait_for(lock, std::chrono::seconds{2}, [&] {
                return first_started.load(std::memory_order_acquire);
            });
        }
        queue.Enqueue(2, std::chrono::milliseconds{1}, true);
        {
            std::unique_lock lock{cancel_mutex};
            cancel_ready.wait_for(lock, std::chrono::seconds{2}, [&] {
                return second_started.load(std::memory_order_acquire);
            });
        }
        check("new tip cancels active early-out work",
              first_started.load(std::memory_order_acquire) &&
                  first_cancelled.load(std::memory_order_acquire) &&
                  second_started.load(std::memory_order_acquire));
    }

    std::atomic<bool> pending_ran{false};
    {
        node::LatestTipWakeQueue<int> queue{[&](const int&, const auto&, bool) {
            pending_ran.store(true, std::memory_order_release);
        }};
        queue.Enqueue(3, std::chrono::seconds{1}, true);
    }
    check("queue shutdown discards delayed pending wake",
          !pending_ran.load(std::memory_order_acquire));

    std::mutex shutdown_mutex;
    std::condition_variable shutdown_ready;
    std::atomic<bool> shutdown_started{false};
    std::atomic<bool> shutdown_cancelled{false};
    {
        node::LatestTipWakeQueue<int> queue{[&](const int&, const auto& cancelled, bool) {
            shutdown_started.store(true, std::memory_order_release);
            shutdown_ready.notify_all();
            while (!cancelled->load(std::memory_order_relaxed)) {
                std::this_thread::sleep_for(std::chrono::milliseconds{1});
            }
            shutdown_cancelled.store(true, std::memory_order_release);
        }};
        queue.Enqueue(4, std::chrono::milliseconds{1}, false);
        std::unique_lock lock{shutdown_mutex};
        shutdown_ready.wait_for(lock, std::chrono::seconds{2}, [&] {
            return shutdown_started.load(std::memory_order_acquire);
        });
    }
    check("queue shutdown cancels active work even without early-out",
          shutdown_started.load(std::memory_order_acquire) &&
              shutdown_cancelled.load(std::memory_order_acquire));

    std::mutex self_destroy_mutex;
    std::condition_variable self_destroy_ready;
    bool self_destroyed{false};
    std::unique_ptr<node::LatestTipWakeQueue<int>> self_destroy_queue;
    self_destroy_queue = std::make_unique<node::LatestTipWakeQueue<int>>(
        [&](const int&, const auto&, bool) {
            delete self_destroy_queue.release();
            {
                std::lock_guard lock{self_destroy_mutex};
                self_destroyed = true;
            }
            self_destroy_ready.notify_all();
        });
    self_destroy_queue->Enqueue(5, std::chrono::milliseconds{1}, false);
    {
        std::unique_lock lock{self_destroy_mutex};
        self_destroy_ready.wait_for(lock, std::chrono::seconds{2}, [&] { return self_destroyed; });
    }
    check("worker-owned final queue release is safe", self_destroyed && !self_destroy_queue);
    return failures;
}
