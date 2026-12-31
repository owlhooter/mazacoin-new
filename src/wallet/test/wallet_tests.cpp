// Copyright (c) 2012-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/wallet.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <future>
#include <limits>
#include <mutex>
#include <stdexcept>

#include <memory>
#include <thread>
#include <vector>

#include <addresstype.h>
#include <arith_uint256.h>
#include <consensus/merkle.h>
#include <consensus/maza_amount.h>
#include <chain.h>
#include <consensus/maza_hive_busybees.h>
#include <consensus/maza_hive_bct_lookup.h>
#include <consensus/maza_hive_bct_collector.h>
#include <consensus/maza_hive_bct_script.h>
#include <consensus/maza_hive_bee_count.h>
#include <core_io.h>
#include <wallet/crypter.h>
#include <consensus/maza_hive_bee_selection.h>
#include <consensus/maza_hive_binding.h>
#include <consensus/maza_hive_challenge.h>
#include <consensus/maza_hive_proof_decode.h>
#include <consensus/maza_hive_sma.h>
#include <chainparams.h>
#include <deploymentstatus.h>
#include <interfaces/chain.h>
#include <index/coinstatsindex.h>
#include <kernel/coinstats.h>
#include <interfaces/wallet.h>
#include <kernel/chain.h>
#include <kernel/types.h>
#include <key_io.h>
#include <node/blockstorage.h>
#include <node/maza_hive_beekeeper.h>
#include <node/maza_hive_wake_queue.h>
#include <node/miner.h>
#include <node/types.h>
#include <policy/policy.h>
#include <rpc/server.h>
#include <rpc/util.h>
#include <script/solver.h>
#include <test/util/common.h>
#include <test/util/logging.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <util/moneystr.h>
#include <util/translation.h>
#include <validation.h>
#include <validationinterface.h>
#include <wallet/coincontrol.h>
#include <wallet/context.h>
#include <wallet/hive_bct_cost.h>
#include <wallet/receive.h>
#include <wallet/rpc/wallet.h>
#include <wallet/rpc/util.h>
#include <wallet/spend.h>
#include <wallet/test/util.h>
#include <wallet/test/wallet_test_fixture.h>
#include <wallet/walletdb.h>

#include <boost/test/unit_test.hpp>
#include <univalue.h>

using node::MAX_BLOCKFILE_SIZE;

namespace wallet {

// Ensure that fee levels defined in the wallet are at least as high
// as the default levels for node policy.
static_assert(DEFAULT_TRANSACTION_MINFEE >= DEFAULT_MIN_RELAY_TX_FEE, "wallet minimum fee is smaller than default relay fee");
static_assert(WALLET_INCREMENTAL_RELAY_FEE >= DEFAULT_INCREMENTAL_RELAY_FEE, "wallet incremental fee is smaller than default incremental relay fee");

BOOST_FIXTURE_TEST_SUITE(wallet_tests, WalletTestingSetup)

BOOST_AUTO_TEST_CASE(MazaBeeKeeperCallbackClearsOnReplacement)
{
    unsigned int previous_calls{0};
    unsigned int current_calls{0};
    m_wallet.SetBeeKeeperWakeCallback([&](const CWallet::BeeKeeperAttempt&) { ++previous_calls; });
    m_wallet.SetBeeKeeperWakeCallback([&](const CWallet::BeeKeeperAttempt&) { ++current_calls; });
    std::function<void(const CWallet::BeeKeeperAttempt&)> callback;
    {
        LOCK(m_wallet.cs_wallet);
        callback = m_wallet.m_beekeeper_wake_callback;
    }
    BOOST_REQUIRE(callback);
    callback(CWallet::BeeKeeperAttempt{});
    BOOST_CHECK_EQUAL(current_calls, 1U);
    BOOST_CHECK_EQUAL(previous_calls, 0U);
    callback = {};
    m_wallet.SetBeeKeeperWakeCallback({});
    {
        LOCK(m_wallet.cs_wallet);
        BOOST_CHECK(!m_wallet.m_beekeeper_wake_callback);
    }
    m_wallet.SetBeeKeeperWakeCallback([&](const CWallet::BeeKeeperAttempt&) { ++current_calls; });
    {
        LOCK(m_wallet.cs_wallet);
        callback = m_wallet.m_beekeeper_wake_callback;
    }
    BOOST_REQUIRE(callback);
    callback(CWallet::BeeKeeperAttempt{});
    BOOST_CHECK_EQUAL(current_calls, 2U);
}

BOOST_AUTO_TEST_CASE(MazaBeeKeeperCallbackInstallIfUnsetPreservesExistingCallback)
{
    std::atomic<unsigned int> existing_calls{0};
    std::atomic<unsigned int> rejected_calls{0};
    m_wallet.SetBeeKeeperWakeCallback({});
    BOOST_CHECK(m_wallet.SetBeeKeeperWakeCallbackIfUnset(
        [&](const CWallet::BeeKeeperAttempt&) { ++existing_calls; }));
    BOOST_CHECK(!m_wallet.SetBeeKeeperWakeCallbackIfUnset(
        [&](const CWallet::BeeKeeperAttempt&) { ++rejected_calls; }));

    std::function<void(const CWallet::BeeKeeperAttempt&)> callback;
    {
        LOCK(m_wallet.cs_wallet);
        callback = m_wallet.m_beekeeper_wake_callback;
    }
    BOOST_REQUIRE(callback);
    const unsigned int calls_before{existing_calls.load()};
    callback(CWallet::BeeKeeperAttempt{});
    BOOST_CHECK_EQUAL(existing_calls.load(), calls_before + 1);
    BOOST_CHECK_EQUAL(rejected_calls.load(), 0U);
    m_wallet.SetBeeKeeperWakeCallback({});
}

BOOST_AUTO_TEST_CASE(MazaBeeKeeperUnloadClosesCallbackInstallRace)
{
    m_wallet.SetBeeKeeperEnabled(false);
    std::atomic<unsigned int> calls{0};
    std::atomic<unsigned int> ready{0};
    std::atomic<bool> start{false};
    auto await_start{[&] {
        ready.fetch_add(1, std::memory_order_release);
        while (!start.load(std::memory_order_acquire)) std::this_thread::yield();
    }};
    auto installing{std::async(std::launch::async, [&] {
        await_start();
        m_wallet.SetBeeKeeperWakeCallback([&](const CWallet::BeeKeeperAttempt&) { ++calls; });
        return m_wallet.SetBeeKeeperWakeCallbackIfUnset(
            [&](const CWallet::BeeKeeperAttempt&) { ++calls; });
    })};
    auto closing{std::async(std::launch::async, [&] {
        await_start();
        m_wallet.CloseBeeKeeperWakeCallbacks();
    })};
    while (ready.load(std::memory_order_acquire) != 2) std::this_thread::yield();
    start.store(true, std::memory_order_release);
    (void)installing.get();
    closing.get();
    {
        LOCK(m_wallet.cs_wallet);
        BOOST_CHECK(!m_wallet.m_beekeeper_wake_callback);
        BOOST_CHECK(m_wallet.m_beekeeper_wake_callbacks_closed);
    }
    m_wallet.DispatchBeeKeeperWakeCallback(CWallet::BeeKeeperAttempt{});
    BOOST_CHECK_EQUAL(calls.load(), 0U);
}

BOOST_AUTO_TEST_CASE(MazaBeeKeeperInstallAttachesToWalletAlreadyLoaded)
{
    auto* const context{m_wallet_loader->context()};
    BOOST_REQUIRE(context);
    context->beekeeper_wallet_added_handler.reset();

    const std::string wallet_name{"maza-beekeeper-loaded-before-hook"};
    std::vector<bilingual_str> warnings;
    auto created{m_wallet_loader->createWallet(wallet_name, SecureString{}, WALLET_FLAG_DESCRIPTORS, warnings)};
    BOOST_REQUIRE_MESSAGE(created, util::ErrorString(created).original);
    auto wallet_interface{std::move(created.value())};
    CWallet* const wallet{wallet_interface->wallet()};
    BOOST_REQUIRE(wallet);
    wallet->SetBeeKeeperWakeCallback({});
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK(!wallet->m_beekeeper_wake_callback);
    }

    node::InstallBeeKeeperWakeCallbacks(*context);
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK(wallet->m_beekeeper_wake_callback);
    }

    wallet_interface.reset();
    auto loaded{GetWallet(*context, wallet_name)};
    BOOST_REQUIRE(loaded);
    BOOST_CHECK(RemoveWallet(*context, loaded, std::nullopt, warnings));
    context->beekeeper_wallet_added_handler.reset();
}

BOOST_AUTO_TEST_CASE(MazaBeeKeeperCallbackReinstallsAfterWalletReload)
{
    auto* const context{m_wallet_loader->context()};
    BOOST_REQUIRE(context);
    node::InstallBeeKeeperWakeCallbacks(*context);

    const std::string wallet_name{"maza-beekeeper-runtime-reload"};
    SecureString passphrase{"maza-beekeeper-reload-passphrase"};
    std::vector<bilingual_str> warnings;
    auto created{m_wallet_loader->createWallet(wallet_name, SecureString{}, WALLET_FLAG_DESCRIPTORS, warnings)};
    BOOST_REQUIRE_MESSAGE(created, util::ErrorString(created).original);
    auto wallet_interface{std::move(created.value())};
    CWallet* const created_wallet{wallet_interface->wallet()};
    BOOST_REQUIRE(created_wallet);
    BOOST_REQUIRE(created_wallet->EncryptWallet(passphrase));
    created_wallet->SetBeeKeeperEnabled(false);
    BOOST_CHECK(created_wallet->IsLocked());
    BOOST_CHECK(!created_wallet->IsBeeKeeperEnabled());
    wallet_interface.reset();
    auto loaded{GetWallet(*context, wallet_name)};
    BOOST_REQUIRE(loaded);
    BOOST_CHECK(RemoveWallet(*context, loaded, std::nullopt, warnings));
    {
        LOCK(loaded->cs_wallet);
        BOOST_CHECK(loaded->m_beekeeper_wake_callbacks_closed);
        BOOST_CHECK(!loaded->m_beekeeper_wake_callback);
    }
    loaded.reset();

    auto reloaded{m_wallet_loader->loadWallet(wallet_name, warnings)};
    BOOST_REQUIRE_MESSAGE(reloaded, util::ErrorString(reloaded).original);
    auto reloaded_interface{std::move(reloaded.value())};
    CWallet* const wallet{reloaded_interface->wallet()};
    BOOST_REQUIRE(wallet);
    BOOST_CHECK(wallet->IsLocked());
    BOOST_CHECK(!wallet->IsBeeKeeperEnabled());
    BOOST_CHECK(wallet->IsWalletFlagSet(WALLET_FLAG_BEEKEEPER_DISABLED));
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK(!wallet->m_beekeeper_wake_callbacks_closed);
        BOOST_CHECK(wallet->m_beekeeper_wake_callback);
    }
    BOOST_REQUIRE(wallet->Unlock(passphrase));
    BOOST_CHECK(!wallet->IsLocked());
    BOOST_CHECK(!wallet->IsBeeKeeperEnabled());
    wallet->SetBeeKeeperEnabled(true);
    BOOST_CHECK(wallet->IsBeeKeeperEnabled());

    reloaded_interface.reset();
    auto reloaded_wallet{GetWallet(*context, wallet_name)};
    BOOST_REQUIRE(reloaded_wallet);
    BOOST_CHECK(RemoveWallet(*context, reloaded_wallet, std::nullopt, warnings));
    reloaded_wallet.reset();
    context->beekeeper_wallet_added_handler.reset();
}

BOOST_AUTO_TEST_CASE(MazaWalletUnloadReleasesPendingScheduledRelock)
{
    auto* const context{m_wallet_loader->context()};
    BOOST_REQUIRE(context);
    context->scheduler = m_node.scheduler.get();
    BOOST_REQUIRE(context->scheduler);
    const std::string wallet_name{"maza-pending-relock-unload"};
    std::vector<bilingual_str> warnings;
    auto created{m_wallet_loader->createWallet(wallet_name, SecureString{}, WALLET_FLAG_DESCRIPTORS, warnings)};
    BOOST_REQUIRE_MESSAGE(created, util::ErrorString(created).original);
    auto wallet_interface{std::move(created.value())};
    CWallet* const wallet_ptr{wallet_interface->wallet()};
    BOOST_REQUIRE(wallet_ptr);
    SecureString passphrase{"maza-pending-relock-unload-passphrase"};
    BOOST_REQUIRE(wallet_ptr->EncryptWallet(passphrase));
    wallet_interface.reset();

    auto wallet{GetWallet(*context, wallet_name)};
    BOOST_REQUIRE(wallet);
    std::weak_ptr<CWallet> weak_wallet{wallet};
    const auto commands{GetWalletRPCCommands()};
    const auto passphrase_command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "walletpassphrase";
    })};
    BOOST_REQUIRE(passphrase_command != commands.end());
    JSONRPCRequest request;
    request.context = context;
    request.URI = "/wallet/" + wallet_name;
    request.strMethod = "walletpassphrase";
    request.params = UniValue(UniValue::VARR);
    request.params.push_back("maza-pending-relock-unload-passphrase");
    request.params.push_back(20);
    UniValue result;
    BOOST_REQUIRE(passphrase_command->actor(request, result, true));
    BOOST_CHECK(!wallet->IsLocked());
    int64_t old_relock_time;
    {
        LOCK(wallet->cs_wallet);
        old_relock_time = wallet->nRelockTime;
    }

    BOOST_REQUIRE(RemoveWallet(*context, wallet, std::nullopt, warnings));
    wallet.reset();
    const auto release_deadline{std::chrono::steady_clock::now() + std::chrono::seconds{5}};
    while (!weak_wallet.expired() && std::chrono::steady_clock::now() < release_deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    BOOST_CHECK(weak_wallet.expired());

    // Reload the same wallet name while the old wallet's scheduled relock is
    // still pending. Its callback must remain tied to the destroyed instance.
    BOOST_REQUIRE_LT(GetTime(), old_relock_time);
    auto reloaded{m_wallet_loader->loadWallet(wallet_name, warnings)};
    BOOST_REQUIRE_MESSAGE(reloaded, util::ErrorString(reloaded).original);
    auto reloaded_interface{std::move(reloaded.value())};
    BOOST_REQUIRE(reloaded_interface->wallet());
    reloaded_interface.reset();
    auto reloaded_wallet{GetWallet(*context, wallet_name)};
    BOOST_REQUIRE(reloaded_wallet);
    std::weak_ptr<CWallet> weak_reloaded_wallet{reloaded_wallet};
    request.params = UniValue(UniValue::VARR);
    request.params.push_back("maza-pending-relock-unload-passphrase");
    request.params.push_back(60);
    BOOST_REQUIRE(passphrase_command->actor(request, result, true));
    BOOST_CHECK(!reloaded_wallet->IsLocked());

    const auto seconds_until_old_relock{old_relock_time + 1 - GetTime()};
    BOOST_REQUIRE_GT(seconds_until_old_relock, 0);
    std::this_thread::sleep_for(std::chrono::seconds{seconds_until_old_relock});
    // The old scheduled event has now reached its due time. It must not relock
    // the new wallet instance, which has its own later timeout.
    BOOST_CHECK(!reloaded_wallet->IsLocked());

    const auto lock_command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "walletlock";
    })};
    BOOST_REQUIRE(lock_command != commands.end());
    request.strMethod = "walletlock";
    request.params = UniValue(UniValue::VARR);
    BOOST_REQUIRE(lock_command->actor(request, result, true));
    BOOST_CHECK(reloaded_wallet->IsLocked());
    BOOST_REQUIRE(RemoveWallet(*context, reloaded_wallet, std::nullopt, warnings));
    reloaded_wallet.reset();
    const auto reloaded_release_deadline{std::chrono::steady_clock::now() + std::chrono::seconds{5}};
    while (!weak_reloaded_wallet.expired() && std::chrono::steady_clock::now() < reloaded_release_deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    BOOST_CHECK(weak_reloaded_wallet.expired());
}

BOOST_AUTO_TEST_CASE(MazaBeeKeeperCallbackInstallationRechecksTip)
{
    const uint256 stale_tip{GetRandHash()};
    {
        std::lock_guard lock{m_wallet.m_beekeeper_state_mutex};
        BOOST_REQUIRE(m_wallet.m_beekeeper_wake_state.ShouldAttempt(stale_tip, 100));
    }

    m_wallet.SetBeeKeeperWakeCallback([](const CWallet::BeeKeeperAttempt&) {});

    {
        std::lock_guard lock{m_wallet.m_beekeeper_state_mutex};
        BOOST_CHECK(m_wallet.m_beekeeper_wake_state.LastTip() != stale_tip);
    }
    m_wallet.SetBeeKeeperWakeCallback({});
}

BOOST_AUTO_TEST_CASE(MazaBeeKeeperCallbackReplacementRechecksTip)
{
    m_wallet.SetBeeKeeperWakeCallback([](const CWallet::BeeKeeperAttempt&) {});
    const uint256 old_tip{GetRandHash()};
    {
        std::lock_guard lock{m_wallet.m_beekeeper_state_mutex};
        BOOST_REQUIRE(m_wallet.m_beekeeper_wake_state.ShouldAttempt(old_tip, 100));
    }

    const uint256 current_tip{GetRandHash()};
    {
        std::lock_guard lock{m_wallet.m_beekeeper_state_mutex};
        BOOST_REQUIRE(m_wallet.m_beekeeper_wake_state.ShouldAttempt(current_tip, 101));
    }

    m_wallet.SetBeeKeeperWakeCallback([](const CWallet::BeeKeeperAttempt&) {});

    {
        std::lock_guard lock{m_wallet.m_beekeeper_state_mutex};
        BOOST_CHECK_EQUAL(m_wallet.m_beekeeper_wake_state.LastTip(), current_tip);
    }
    m_wallet.SetBeeKeeperWakeCallback({});
}

BOOST_AUTO_TEST_CASE(MazaBeeKeeperCallbackReplacementDoesNotRetryCurrentTip)
{
    m_wallet.SetBeeKeeperWakeCallback([](const CWallet::BeeKeeperAttempt&) {});
    const uint256 current_tip{GetRandHash()};
    {
        std::lock_guard lock{m_wallet.m_beekeeper_state_mutex};
        BOOST_REQUIRE(m_wallet.m_beekeeper_wake_state.ShouldAttempt(current_tip, 100));
    }

    // Replacing an installed callback is not a new-tip/re-enable boundary.
    // Preserve current-tip dedupe rather than scheduling duplicate work.
    m_wallet.SetBeeKeeperWakeCallback([](const CWallet::BeeKeeperAttempt&) {});
    {
        std::lock_guard lock{m_wallet.m_beekeeper_state_mutex};
        BOOST_CHECK_EQUAL(m_wallet.m_beekeeper_wake_state.LastTip(), current_tip);
    }
    m_wallet.SetBeeKeeperWakeCallback({});
}

BOOST_AUTO_TEST_CASE(MazaBeeKeeperCallbackClearReleasesCapturedOwner)
{
    struct LockOnDestruction {
        CWallet& wallet;
        ~LockOnDestruction()
        {
            LOCK(wallet.cs_wallet);
        }
    };
    auto owner{std::make_shared<LockOnDestruction>(LockOnDestruction{m_wallet})};
    std::weak_ptr<LockOnDestruction> weak_owner{owner};
    m_wallet.SetBeeKeeperWakeCallback(
        [captured = owner](const CWallet::BeeKeeperAttempt&) { (void)captured; });
    owner.reset();
    BOOST_CHECK(!weak_owner.expired());
    m_wallet.SetBeeKeeperWakeCallback([](const CWallet::BeeKeeperAttempt&) {});
    BOOST_CHECK(weak_owner.expired());
    m_wallet.SetBeeKeeperWakeCallback({});
    {
        LOCK(m_wallet.cs_wallet);
        BOOST_CHECK(!m_wallet.m_beekeeper_wake_callback);
    }
}

BOOST_AUTO_TEST_CASE(MazaBeeKeeperWakeRetainsCapturedCallbackAcrossReplacement)
{
    struct LockOnDestruction {
        CWallet& wallet;
        ~LockOnDestruction()
        {
            LOCK(wallet.cs_wallet);
        }
    };
    std::mutex mutex;
    std::condition_variable changed;
    bool callback_started{false};
    bool release_callback{false};
    auto owner{std::make_shared<LockOnDestruction>(LockOnDestruction{m_wallet})};
    std::weak_ptr<LockOnDestruction> weak_owner{owner};
    m_wallet.SetBeeKeeperWakeCallback([captured = owner, &mutex, &changed,
                                       &callback_started, &release_callback](const CWallet::BeeKeeperAttempt&) {
        (void)captured;
        std::unique_lock lock{mutex};
        callback_started = true;
        changed.notify_all();
        changed.wait(lock, [&] { return release_callback; });
    });
    owner.reset();

    CWallet::BeeKeeperAttempt attempt;
    auto wake{std::async(std::launch::async, [&] {
        m_wallet.DispatchBeeKeeperWakeCallback(attempt);
    })};
    bool started{false};
    {
        std::unique_lock lock{mutex};
        started = changed.wait_for(lock, std::chrono::seconds{2}, [&] { return callback_started; });
    }

    std::atomic<unsigned int> replacement_calls{0};
    m_wallet.SetBeeKeeperWakeCallback([&](const CWallet::BeeKeeperAttempt&) { ++replacement_calls; });
    const bool retained_by_in_flight_wake{!weak_owner.expired()};
    {
        std::lock_guard lock{mutex};
        release_callback = true;
    }
    changed.notify_all();
    const bool finished{wake.wait_for(std::chrono::seconds{2}) == std::future_status::ready};
    if (finished) wake.get();

    BOOST_CHECK(started);
    BOOST_CHECK(retained_by_in_flight_wake);
    BOOST_CHECK(finished);
    BOOST_CHECK(weak_owner.expired());
    const unsigned int calls_before{replacement_calls.load()};
    m_wallet.DispatchBeeKeeperWakeCallback(attempt);
    BOOST_CHECK_EQUAL(replacement_calls.load(), calls_before + 1);
    m_wallet.SetBeeKeeperWakeCallback({});
}

BOOST_AUTO_TEST_CASE(MazaBeeKeeperWakeRetainsCapturedCallbackAcrossClear)
{
    struct LockOnDestruction {
        CWallet& wallet;
        ~LockOnDestruction()
        {
            LOCK(wallet.cs_wallet);
        }
    };
    std::mutex mutex;
    std::condition_variable changed;
    bool callback_started{false};
    bool release_callback{false};
    auto owner{std::make_shared<LockOnDestruction>(LockOnDestruction{m_wallet})};
    std::weak_ptr<LockOnDestruction> weak_owner{owner};
    m_wallet.SetBeeKeeperWakeCallback([captured = owner, &mutex, &changed,
                                       &callback_started, &release_callback](const CWallet::BeeKeeperAttempt&) {
        (void)captured;
        std::unique_lock lock{mutex};
        callback_started = true;
        changed.notify_all();
        changed.wait(lock, [&] { return release_callback; });
    });
    owner.reset();

    CWallet::BeeKeeperAttempt attempt;
    auto wake{std::async(std::launch::async, [&] {
        m_wallet.DispatchBeeKeeperWakeCallback(attempt);
    })};
    bool started{false};
    {
        std::unique_lock lock{mutex};
        started = changed.wait_for(lock, std::chrono::seconds{2}, [&] { return callback_started; });
    }

    m_wallet.SetBeeKeeperWakeCallback({});
    const bool retained_by_in_flight_wake{!weak_owner.expired()};
    {
        std::lock_guard lock{mutex};
        release_callback = true;
    }
    changed.notify_all();
    const bool finished{wake.wait_for(std::chrono::seconds{2}) == std::future_status::ready};
    if (finished) wake.get();

    BOOST_CHECK(started);
    BOOST_CHECK(retained_by_in_flight_wake);
    BOOST_CHECK(finished);
    BOOST_CHECK(weak_owner.expired());
    m_wallet.DispatchBeeKeeperWakeCallback(attempt);
    {
        LOCK(m_wallet.cs_wallet);
        BOOST_CHECK(!m_wallet.m_beekeeper_wake_callback);
    }
}

BOOST_AUTO_TEST_CASE(MazaBeeKeeperRetryPreservesEligibleBctWindows)
{
    const uint256 tip_hash{7};
    CWallet::BeeKeeperAttempt attempt;
    attempt.bct_height = 120;
    attempt.bct_txid = uint256{11}.ToString();
    attempt.window_offset = 32;
    attempt.window_count = 16;
    attempt.deterministic_challenge = "retry-challenge";
    attempt.tip_hash = tip_hash.ToString();
    attempt.eligible_bcts.push_back({CTxDestination{}, 120, false,
                                     uint256{11}.ToString(), 32, 16});

    maza::BeeKeeperWakeState retry_state;
    BOOST_REQUIRE(retry_state.ShouldAttempt(tip_hash, 200));
    std::mutex retry_state_mutex;
    std::mutex mutex;
    std::condition_variable changed;
    std::vector<CWallet::BeeKeeperAttempt> received;
    std::atomic<bool> active_retry_queued{false};
    std::atomic<bool> successful_submission_skipped_retry{false};
    std::atomic<unsigned int> active_tip_reads{0};
    const auto queue_ref{std::make_shared<
        std::weak_ptr<node::LatestTipWakeQueue<CWallet::BeeKeeperAttempt>>>()};
    auto queue{std::make_shared<node::LatestTipWakeQueue<CWallet::BeeKeeperAttempt>>(
        [&](const CWallet::BeeKeeperAttempt& current, const auto&, bool early_out) {
            bool first_attempt{false};
            {
                std::lock_guard lock{mutex};
                received.push_back(current);
                first_attempt = received.size() == 1;
            }
            const auto submission{node::ProcessHiveBlockWithActiveTipRetry(
                [first_attempt] { return !first_attempt; },
                [&] {
                    active_tip_reads.fetch_add(1, std::memory_order_relaxed);
                    return std::pair{tip_hash, 200};
                },
                [&] { return queue_ref->lock(); },
                retry_state, retry_state_mutex,
                tip_hash, 200, current,
                std::chrono::milliseconds{1}, early_out)};
            if (first_attempt) {
                active_retry_queued.store(!submission.processed && submission.retry_queued,
                                          std::memory_order_release);
            } else {
                successful_submission_skipped_retry.store(
                    submission.processed && !submission.retry_queued, std::memory_order_release);
            }
            changed.notify_all();
        })};
    *queue_ref = queue;
    const std::shared_ptr<node::LatestTipWakeQueue<CWallet::BeeKeeperAttempt>> stopped_queue;
    const auto stopped_submission{node::ProcessHiveBlockWithActiveTipRetry(
        [] { return false; },
        [&] { return std::pair{tip_hash, 200}; },
        [&] { return stopped_queue; },
        retry_state, retry_state_mutex,
        tip_hash, 200, attempt, std::chrono::milliseconds{1}, true)};
    BOOST_CHECK(!stopped_submission.processed && !stopped_submission.retry_queued);
    queue->Enqueue(attempt, std::chrono::milliseconds{1}, true);

    {
        std::unique_lock lock{mutex};
        BOOST_REQUIRE(changed.wait_for(lock, std::chrono::seconds{2}, [&] {
            return received.size() == 2;
        }));
    }
    maza::BeeKeeperWakeState stale_retry_state;
    BOOST_REQUIRE(stale_retry_state.ShouldAttempt(tip_hash, 200));
    const uint256 newer_tip{8};
    const auto stale_submission{node::ProcessHiveBlockWithActiveTipRetry(
        [] { return false; },
        [&] { return std::pair{newer_tip, 201}; },
        [&] { return queue; },
        stale_retry_state, retry_state_mutex,
        tip_hash, 200, attempt, std::chrono::milliseconds{1}, true)};
    BOOST_CHECK(!stale_submission.processed && !stale_submission.retry_queued);
    BOOST_CHECK(stale_retry_state.ShouldAttempt(newer_tip, 201));
    const auto exhausted_submission{node::ProcessHiveBlockWithActiveTipRetry(
        [] { return false; },
        [&] { return std::pair{tip_hash, 200}; },
        [&] { return queue; },
        retry_state, retry_state_mutex,
        tip_hash, 200, attempt, std::chrono::milliseconds{1}, true)};
    BOOST_CHECK(!exhausted_submission.processed && !exhausted_submission.retry_queued);
    queue.reset();

    std::lock_guard lock{mutex};
    BOOST_CHECK(active_retry_queued.load(std::memory_order_acquire));
    BOOST_CHECK(successful_submission_skipped_retry.load(std::memory_order_acquire));
    BOOST_CHECK_EQUAL(active_tip_reads.load(std::memory_order_relaxed), 1U);
    BOOST_CHECK_EQUAL(received.size(), 2U);
    BOOST_CHECK_EQUAL(received[1].tip_hash, attempt.tip_hash);
    BOOST_CHECK_EQUAL(received[1].deterministic_challenge, attempt.deterministic_challenge);
    BOOST_REQUIRE_EQUAL(received[1].eligible_bcts.size(), 1U);
    BOOST_CHECK_EQUAL(received[1].eligible_bcts.front().bct_txid, attempt.bct_txid);
    BOOST_CHECK_EQUAL(received[1].eligible_bcts.front().bct_height, attempt.bct_height);
    BOOST_CHECK_EQUAL(received[1].eligible_bcts.front().window_offset, attempt.window_offset);
    BOOST_CHECK_EQUAL(received[1].eligible_bcts.front().window_count, attempt.window_count);
}

BOOST_AUTO_TEST_CASE(MazaBeeKeeperNewTipSupersedesPendingRetry)
{
    const uint256 old_tip{21};
    const uint256 new_tip{22};
    CWallet::BeeKeeperAttempt old_attempt;
    old_attempt.bct_height = 120;
    old_attempt.bct_txid = uint256{31}.ToString();
    old_attempt.tip_hash = old_tip.ToString();
    old_attempt.deterministic_challenge = "old-tip-retry";
    CWallet::BeeKeeperAttempt new_attempt{old_attempt};
    new_attempt.tip_hash = new_tip.ToString();
    new_attempt.deterministic_challenge = "new-tip-wake";

    maza::BeeKeeperWakeState retry_state;
    BOOST_REQUIRE(retry_state.ShouldAttempt(old_tip, 200));
    std::mutex retry_state_mutex;
    std::mutex mutex;
    std::condition_variable changed;
    std::vector<CWallet::BeeKeeperAttempt> received;
    bool first_retry_queued{false};
    bool new_tip_processed{false};
    std::atomic<unsigned int> active_tip_reads{0};
    const auto queue_ref{std::make_shared<
        std::weak_ptr<node::LatestTipWakeQueue<CWallet::BeeKeeperAttempt>>>()};
    auto queue{std::make_shared<node::LatestTipWakeQueue<CWallet::BeeKeeperAttempt>>(
        [&](const CWallet::BeeKeeperAttempt& current, const auto&, bool early_out) {
            size_t call{0};
            {
                std::lock_guard lock{mutex};
                received.push_back(current);
                call = received.size();
            }
            const bool first_attempt{call == 1};
            const uint256& solved_tip{first_attempt ? old_tip : new_tip};
            const int solved_height{first_attempt ? 200 : 201};
            const std::chrono::milliseconds retry_delay{
                first_attempt ? 3'600'000 : 1};
            const auto submission{node::ProcessHiveBlockWithActiveTipRetry(
                [first_attempt] { return !first_attempt; },
                [&] {
                    active_tip_reads.fetch_add(1, std::memory_order_relaxed);
                    return std::pair{solved_tip, solved_height};
                },
                [&] { return queue_ref->lock(); },
                retry_state, retry_state_mutex,
                solved_tip, solved_height, current, retry_delay, early_out)};
            {
                std::lock_guard lock{mutex};
                if (first_attempt) {
                    first_retry_queued = !submission.processed && submission.retry_queued;
                } else {
                    new_tip_processed = submission.processed && !submission.retry_queued;
                }
            }
            changed.notify_all();
        })};
    *queue_ref = queue;
    queue->Enqueue(old_attempt, std::chrono::milliseconds{1}, true);
    {
        std::unique_lock lock{mutex};
        BOOST_REQUIRE(changed.wait_for(lock, std::chrono::seconds{2}, [&] {
            return first_retry_queued;
        }));
    }

    // The failed old-tip attempt is now pending for an hour; the new wake must
    // replace it rather than allowing the stale attempt to run first.
    queue->Enqueue(new_attempt, std::chrono::milliseconds{1}, true);
    {
        std::unique_lock lock{mutex};
        BOOST_REQUIRE(changed.wait_for(lock, std::chrono::seconds{2}, [&] {
            return new_tip_processed;
        }));
        BOOST_CHECK_EQUAL(received.size(), 2U);
        BOOST_CHECK_EQUAL(received[1].tip_hash, new_attempt.tip_hash);
        BOOST_CHECK_EQUAL(received[1].deterministic_challenge, new_attempt.deterministic_challenge);
    }
    BOOST_CHECK_EQUAL(active_tip_reads.load(std::memory_order_relaxed), 1U);
}

BOOST_AUTO_TEST_CASE(MazaBeeKeeperCallbackReplacementSupersedesPendingRetry)
{
    struct LockOnDestruction {
        CWallet& wallet;
        ~LockOnDestruction()
        {
            LOCK(wallet.cs_wallet);
        }
    };
    const uint256 old_tip{41};
    const uint256 new_tip{42};
    CWallet::BeeKeeperAttempt old_attempt;
    old_attempt.bct_height = 120;
    old_attempt.bct_txid = uint256{51}.ToString();
    old_attempt.tip_hash = old_tip.ToString();
    old_attempt.deterministic_challenge = "callback-old-tip";
    CWallet::BeeKeeperAttempt intermediate_attempt{old_attempt};
    intermediate_attempt.tip_hash = uint256{43}.ToString();
    intermediate_attempt.deterministic_challenge = "callback-intermediate-tip";
    CWallet::BeeKeeperAttempt new_attempt{old_attempt};
    new_attempt.tip_hash = new_tip.ToString();
    new_attempt.deterministic_challenge = "callback-new-tip";

    using WakeQueue = node::LatestTipWakeQueue<CWallet::BeeKeeperAttempt>;
    maza::BeeKeeperWakeState retry_state;
    BOOST_REQUIRE(retry_state.ShouldAttempt(old_tip, 200));
    std::mutex retry_state_mutex;
    std::mutex mutex;
    std::condition_variable changed;
    std::vector<CWallet::BeeKeeperAttempt> received;
    bool retry_pending{false};
    bool new_tip_processed{false};
    const auto queue_ref{std::make_shared<std::weak_ptr<WakeQueue>>()};
    auto queue{std::make_shared<WakeQueue>(
        [&](const CWallet::BeeKeeperAttempt& current, const auto&, bool early_out) {
            size_t call{0};
            {
                std::lock_guard lock{mutex};
                received.push_back(current);
                call = received.size();
            }
            const bool first_attempt{call == 1};
            const uint256& solved_tip{first_attempt ? old_tip : new_tip};
            const int solved_height{first_attempt ? 200 : 201};
            const auto submission{node::ProcessHiveBlockWithActiveTipRetry(
                [first_attempt] { return !first_attempt; },
                [&] { return std::pair{solved_tip, solved_height}; },
                [&] { return queue_ref->lock(); },
                retry_state, retry_state_mutex,
                solved_tip, solved_height, current,
                std::chrono::milliseconds{first_attempt ? 3'600'000 : 1}, early_out)};
            {
                std::lock_guard lock{mutex};
                if (first_attempt) retry_pending = !submission.processed && submission.retry_queued;
                else new_tip_processed = submission.processed && !submission.retry_queued;
            }
            changed.notify_all();
        })};
    *queue_ref = queue;
    m_wallet.SetBeeKeeperEnabled(false);
    auto owner{std::make_shared<LockOnDestruction>(LockOnDestruction{m_wallet})};
    std::weak_ptr<LockOnDestruction> weak_owner{owner};
    m_wallet.SetBeeKeeperWakeCallback([queue, captured = owner](const CWallet::BeeKeeperAttempt& attempt) {
        (void)captured;
        queue->Enqueue(attempt, std::chrono::milliseconds{1}, true);
    });
    owner.reset();
    queue.reset();

    m_wallet.DispatchBeeKeeperWakeCallback(old_attempt);
    bool retry_was_pending{false};
    {
        std::unique_lock lock{mutex};
        retry_was_pending = changed.wait_for(lock, std::chrono::seconds{2}, [&] { return retry_pending; });
    }

    auto replacement_queue{queue_ref->lock()};
    BOOST_REQUIRE(replacement_queue);
    m_wallet.SetBeeKeeperWakeCallback([replacement_queue](const CWallet::BeeKeeperAttempt& attempt) {
        replacement_queue->Enqueue(attempt, std::chrono::milliseconds{1}, true);
    });
    replacement_queue.reset();
    const bool old_callback_released{weak_owner.expired()};
    m_wallet.DispatchBeeKeeperWakeCallback(intermediate_attempt);
    m_wallet.DispatchBeeKeeperWakeCallback(new_attempt);

    bool new_tip_completed{false};
    {
        std::unique_lock lock{mutex};
        new_tip_completed = changed.wait_for(lock, std::chrono::seconds{2}, [&] {
            return new_tip_processed;
        });
        BOOST_CHECK_EQUAL(received.size(), 2U);
        BOOST_CHECK_EQUAL(received[1].tip_hash, new_attempt.tip_hash);
        BOOST_CHECK_EQUAL(received[1].deterministic_challenge, new_attempt.deterministic_challenge);
    }
    BOOST_CHECK(retry_was_pending);
    BOOST_CHECK(old_callback_released);
    BOOST_CHECK(new_tip_completed);
    m_wallet.SetBeeKeeperWakeCallback({});
}

BOOST_AUTO_TEST_CASE(MazaBeeKeeperCallbackReplacementCoalescesActiveOldTip)
{
    struct LockOnDestruction {
        CWallet& wallet;
        ~LockOnDestruction()
        {
            LOCK(wallet.cs_wallet);
        }
    };
    const uint256 old_tip{61};
    const uint256 new_tip{62};
    CWallet::BeeKeeperAttempt old_attempt;
    old_attempt.bct_height = 120;
    old_attempt.bct_txid = uint256{71}.ToString();
    old_attempt.tip_hash = old_tip.ToString();
    old_attempt.deterministic_challenge = "active-old-tip";
    old_attempt.eligible_bcts.push_back({CTxDestination{}, 120, false,
                                         uint256{72}.ToString(), 64, 8});
    CWallet::BeeKeeperAttempt intermediate_attempt{old_attempt};
    intermediate_attempt.tip_hash = uint256{63}.ToString();
    intermediate_attempt.deterministic_challenge = "active-intermediate-tip";
    CWallet::BeeKeeperAttempt new_attempt{old_attempt};
    new_attempt.tip_hash = new_tip.ToString();
    new_attempt.deterministic_challenge = "active-new-tip";

    using WakeQueue = node::LatestTipWakeQueue<CWallet::BeeKeeperAttempt>;
    maza::BeeKeeperWakeState retry_state;
    BOOST_REQUIRE(retry_state.ShouldAttempt(old_tip, 200));
    std::mutex retry_state_mutex;
    std::mutex mutex;
    std::condition_variable changed;
    std::vector<CWallet::BeeKeeperAttempt> received;
    bool old_callback_started{false};
    bool old_callback_cancelled{false};
    bool old_retry_suppressed{false};
    bool new_tip_processed{false};
    std::atomic<unsigned int> active_tip_reads{0};
    const auto queue_ref{std::make_shared<std::weak_ptr<WakeQueue>>()};
    auto queue{std::make_shared<WakeQueue>(
        [&](const CWallet::BeeKeeperAttempt& current, const auto& cancellation, bool early_out) {
            size_t call{0};
            {
                std::lock_guard lock{mutex};
                received.push_back(current);
                call = received.size();
            }
            const bool first_attempt{call == 1};
            const uint256& solved_tip{first_attempt ? old_tip : new_tip};
            const int solved_height{first_attempt ? 200 : 201};
            const auto submission{node::ProcessHiveBlockWithActiveTipRetry(
                [&] {
                    if (!first_attempt) return true;
                    {
                        std::lock_guard lock{mutex};
                        old_callback_started = true;
                    }
                    changed.notify_all();
                    const auto deadline{std::chrono::steady_clock::now() + std::chrono::seconds{2}};
                    while (!cancellation->load(std::memory_order_relaxed) &&
                           std::chrono::steady_clock::now() < deadline) {
                        std::this_thread::sleep_for(std::chrono::milliseconds{1});
                    }
                    {
                        std::lock_guard lock{mutex};
                        old_callback_cancelled = cancellation->load(std::memory_order_relaxed);
                    }
                    return false;
                },
                [&] {
                    active_tip_reads.fetch_add(1, std::memory_order_relaxed);
                    const bool cancelled{cancellation->load(std::memory_order_relaxed)};
                    return std::pair{cancelled ? new_tip : old_tip, cancelled ? 201 : 200};
                },
                [&] { return queue_ref->lock(); },
                retry_state, retry_state_mutex,
                old_tip, 200, current,
                std::chrono::milliseconds{5}, early_out)};
            {
                std::lock_guard lock{mutex};
                if (first_attempt) old_retry_suppressed = !submission.processed && !submission.retry_queued;
                else new_tip_processed = submission.processed && !submission.retry_queued;
            }
            changed.notify_all();
        })};
    *queue_ref = queue;
    m_wallet.SetBeeKeeperEnabled(false);
    auto owner{std::make_shared<LockOnDestruction>(LockOnDestruction{m_wallet})};
    std::weak_ptr<LockOnDestruction> weak_owner{owner};
    m_wallet.SetBeeKeeperWakeCallback([queue, captured = owner](const CWallet::BeeKeeperAttempt& attempt) {
        (void)captured;
        queue->Enqueue(attempt, std::chrono::milliseconds{1}, true);
    });
    owner.reset();
    queue.reset();

    m_wallet.DispatchBeeKeeperWakeCallback(old_attempt);
    bool started{false};
    {
        std::unique_lock lock{mutex};
        started = changed.wait_for(lock, std::chrono::seconds{2}, [&] { return old_callback_started; });
    }
    auto replacement_queue{queue_ref->lock()};
    BOOST_REQUIRE(replacement_queue);
    m_wallet.SetBeeKeeperWakeCallback([replacement_queue](const CWallet::BeeKeeperAttempt& attempt) {
        replacement_queue->Enqueue(attempt, std::chrono::milliseconds{1}, true);
    });
    replacement_queue.reset();
    const bool old_callback_released{weak_owner.expired()};
    m_wallet.DispatchBeeKeeperWakeCallback(intermediate_attempt);
    m_wallet.DispatchBeeKeeperWakeCallback(new_attempt);

    bool completed{false};
    {
        std::unique_lock lock{mutex};
        completed = changed.wait_for(lock, std::chrono::seconds{3}, [&] { return new_tip_processed; });
        BOOST_CHECK_EQUAL(received.size(), 2U);
        BOOST_CHECK_EQUAL(received[1].tip_hash, new_attempt.tip_hash);
    }
    BOOST_CHECK(started);
    BOOST_CHECK(old_callback_cancelled);
    BOOST_CHECK(old_retry_suppressed);
    BOOST_CHECK(old_callback_released);
    BOOST_CHECK(completed);
    BOOST_CHECK_EQUAL(active_tip_reads.load(std::memory_order_relaxed), 1U);
    {
        std::lock_guard lock{mutex};
        BOOST_CHECK_EQUAL(received[1].deterministic_challenge, new_attempt.deterministic_challenge);
        BOOST_REQUIRE_EQUAL(received[1].eligible_bcts.size(), 1U);
        BOOST_CHECK_EQUAL(received[1].eligible_bcts.front().bct_txid, uint256{72}.ToString());
        BOOST_CHECK_EQUAL(received[1].eligible_bcts.front().window_offset, 64U);
        BOOST_CHECK_EQUAL(received[1].eligible_bcts.front().window_count, 8U);
    }
    m_wallet.SetBeeKeeperWakeCallback({});
}

BOOST_AUTO_TEST_CASE(MazaBeeKeeperCallbackReplacementPreservesActiveQueue)
{
    std::mutex mutex;
    std::condition_variable changed;
    bool entered{false};
    bool release{false};
    std::vector<CWallet::BeeKeeperAttempt> received;
    using WakeQueue = node::LatestTipWakeQueue<CWallet::BeeKeeperAttempt>;
    auto queue{std::make_shared<WakeQueue>(
        [&](const CWallet::BeeKeeperAttempt& attempt, const auto&, bool) {
            std::unique_lock lock{mutex};
            received.push_back(attempt);
            if (received.size() == 1) {
                entered = true;
                changed.notify_all();
                changed.wait(lock, [&] { return release; });
            }
            changed.notify_all();
        })};
    CWallet::BeeKeeperAttempt first;
    first.tip_hash = GetRandHash().ToString();
    CWallet::BeeKeeperAttempt latest;
    latest.tip_hash = GetRandHash().ToString();
    m_wallet.SetBeeKeeperWakeCallback([queue](const CWallet::BeeKeeperAttempt& attempt) {
        queue->Enqueue(attempt, std::chrono::milliseconds{0}, false);
    });
    m_wallet.DispatchBeeKeeperWakeCallback(first);
    {
        std::unique_lock lock{mutex};
        BOOST_REQUIRE(changed.wait_for(lock, std::chrono::seconds{2}, [&] { return entered; }));
    }
    std::atomic<unsigned int> replacement_calls{0};
    m_wallet.SetBeeKeeperWakeCallback([queue, &replacement_calls](const CWallet::BeeKeeperAttempt& attempt) {
        replacement_calls.fetch_add(1, std::memory_order_relaxed);
        queue->Enqueue(attempt, std::chrono::milliseconds{0}, false);
    });
    m_wallet.DispatchBeeKeeperWakeCallback(latest);
    {
        std::lock_guard lock{mutex};
        release = true;
    }
    changed.notify_all();
    {
        std::unique_lock lock{mutex};
        BOOST_REQUIRE(changed.wait_for(lock, std::chrono::seconds{2}, [&] { return received.size() == 2; }));
        BOOST_CHECK_EQUAL(received[0].tip_hash, first.tip_hash);
        BOOST_CHECK_EQUAL(received[1].tip_hash, latest.tip_hash);
    }
    BOOST_CHECK_EQUAL(replacement_calls.load(std::memory_order_relaxed), 1U);
    m_wallet.SetBeeKeeperWakeCallback({});
}

BOOST_AUTO_TEST_CASE(MazaBeeKeeperQueueCoalescesNonEarlyOutTipWakes)
{
    const uint256 old_tip{81};
    const uint256 new_tip{82};
    CWallet::BeeKeeperAttempt old_attempt;
    old_attempt.bct_height = 130;
    old_attempt.bct_txid = uint256{91}.ToString();
    old_attempt.tip_hash = old_tip.ToString();
    old_attempt.deterministic_challenge = "non-early-out-old-tip";
    CWallet::BeeKeeperAttempt intermediate_attempt{old_attempt};
    intermediate_attempt.tip_hash = uint256{83}.ToString();
    intermediate_attempt.deterministic_challenge = "non-early-out-intermediate-tip";
    CWallet::BeeKeeperAttempt new_attempt{old_attempt};
    new_attempt.tip_hash = new_tip.ToString();
    new_attempt.deterministic_challenge = "non-early-out-new-tip";

    using WakeQueue = node::LatestTipWakeQueue<CWallet::BeeKeeperAttempt>;
    maza::BeeKeeperWakeState retry_state;
    BOOST_REQUIRE(retry_state.ShouldAttempt(old_tip, 300));
    std::mutex retry_state_mutex;
    std::mutex mutex;
    std::condition_variable changed;
    std::atomic<bool> active_tip_changed{false};
    std::vector<CWallet::BeeKeeperAttempt> received;
    bool old_callback_started{false};
    bool release_old_callback{false};
    bool old_callback_cancelled{false};
    bool old_retry_suppressed{false};
    bool new_tip_processed{false};
    const auto queue_ref{std::make_shared<std::weak_ptr<WakeQueue>>()};
    const auto running_cancel_ref{std::make_shared<std::weak_ptr<std::atomic<bool>>>()};
    auto queue{std::make_shared<WakeQueue>(
        [&, running_cancel_ref](const CWallet::BeeKeeperAttempt& current, const auto& cancellation, bool early_out) {
            size_t call{0};
            {
                std::lock_guard lock{mutex};
                received.push_back(current);
                call = received.size();
            }
            const bool first_attempt{call == 1};
            const uint256& solved_tip{first_attempt ? old_tip : new_tip};
            const int solved_height{first_attempt ? 300 : 301};
            const auto submission{node::ProcessHiveBlockWithActiveTipRetry(
                [&] {
                    if (!first_attempt) return true;
                    std::unique_lock lock{mutex};
                    *running_cancel_ref = cancellation;
                    old_callback_started = true;
                    changed.notify_all();
                    changed.wait(lock, [&] { return release_old_callback; });
                    old_callback_cancelled = cancellation->load(std::memory_order_relaxed);
                    return false;
                },
                [&] {
                    const bool changed_tip{active_tip_changed.load(std::memory_order_acquire)};
                    return std::pair{changed_tip ? new_tip : old_tip, changed_tip ? 301 : 300};
                },
                [&] { return queue_ref->lock(); },
                retry_state, retry_state_mutex,
                solved_tip, solved_height, current,
                std::chrono::milliseconds{5}, early_out)};
            {
                std::lock_guard lock{mutex};
                if (first_attempt) old_retry_suppressed = !submission.processed && !submission.retry_queued;
                else new_tip_processed = submission.processed && !submission.retry_queued;
            }
            changed.notify_all();
        })};
    *queue_ref = queue;

    queue->Enqueue(old_attempt, std::chrono::milliseconds{1}, false);
    bool started{false};
    {
        std::unique_lock lock{mutex};
        started = changed.wait_for(lock, std::chrono::seconds{2}, [&] { return old_callback_started; });
    }
    active_tip_changed.store(true, std::memory_order_release);
    queue->Enqueue(intermediate_attempt, std::chrono::milliseconds{1}, true);
    queue->Enqueue(new_attempt, std::chrono::milliseconds{1}, true);
    const auto running_cancel{running_cancel_ref->lock()};
    const bool not_cancelled{running_cancel && !running_cancel->load(std::memory_order_relaxed)};
    {
        std::lock_guard lock{mutex};
        release_old_callback = true;
    }
    changed.notify_all();

    bool completed{false};
    {
        std::unique_lock lock{mutex};
        completed = changed.wait_for(lock, std::chrono::seconds{3}, [&] { return new_tip_processed; });
        BOOST_CHECK_EQUAL(received.size(), 2U);
        BOOST_CHECK_EQUAL(received[1].tip_hash, new_attempt.tip_hash);
        BOOST_CHECK_EQUAL(received[1].deterministic_challenge, new_attempt.deterministic_challenge);
    }
    BOOST_CHECK(started);
    BOOST_CHECK(not_cancelled);
    BOOST_CHECK(!old_callback_cancelled);
    BOOST_CHECK(old_retry_suppressed);
    BOOST_CHECK(completed);
}

BOOST_AUTO_TEST_CASE(MazaBeeKeeperCallbackClearCancelsPendingQueueRetry)
{
    std::atomic<unsigned int> retry_count{0};
    auto queue{std::make_shared<node::LatestTipWakeQueue<int>>(
        [&](const int&, const auto&, bool) { retry_count.fetch_add(1, std::memory_order_release); })};
    m_wallet.SetBeeKeeperWakeCallback([queue](const CWallet::BeeKeeperAttempt&) {
        queue->Enqueue(1, std::chrono::seconds{1}, true);
    });
    queue.reset();

    std::function<void(const CWallet::BeeKeeperAttempt&)> callback;
    {
        LOCK(m_wallet.cs_wallet);
        callback = m_wallet.m_beekeeper_wake_callback;
    }
    BOOST_REQUIRE(callback);
    callback(CWallet::BeeKeeperAttempt{});
    callback(CWallet::BeeKeeperAttempt{});
    callback = {};
    m_wallet.SetBeeKeeperWakeCallback({});

    BOOST_CHECK_EQUAL(retry_count.load(std::memory_order_acquire), 0U);
    {
        LOCK(m_wallet.cs_wallet);
        BOOST_CHECK(!m_wallet.m_beekeeper_wake_callback);
    }
}

BOOST_AUTO_TEST_CASE(MazaBeeKeeperRpcUnloadWalletDrainsRunningCallback)
{
    const std::string wallet_name{"maza-rpc-unload-drain"};
    std::vector<bilingual_str> warnings;
    auto created{m_wallet_loader->createWallet(wallet_name, SecureString{}, WALLET_FLAG_DESCRIPTORS, warnings)};
    BOOST_REQUIRE_MESSAGE(created, util::ErrorString(created).original);
    auto wallet_interface{std::move(created.value())};
    CWallet* wallet{wallet_interface->wallet()};
    BOOST_REQUIRE(wallet);

    std::mutex mutex;
    std::condition_variable changed;
    bool worker_started{false};
    bool release_worker{false};
    bool cancellation_requested{false};
    bool cancellation_seen{false};
    std::vector<std::string> delivered_challenges;
    CWallet::BeeKeeperAttempt intermediate_attempt;
    intermediate_attempt.deterministic_challenge = "unload-intermediate";
    CWallet::BeeKeeperAttempt latest_attempt{intermediate_attempt};
    latest_attempt.deterministic_challenge = "unload-latest";
    auto queue{std::make_shared<node::LatestTipWakeQueue<CWallet::BeeKeeperAttempt>>(
        [&](const CWallet::BeeKeeperAttempt& attempt,
            const node::LatestTipWakeQueue<CWallet::BeeKeeperAttempt>::CancelFlag& cancel, bool) {
            std::unique_lock lock{mutex};
            delivered_challenges.push_back(attempt.deterministic_challenge);
            worker_started = true;
            changed.notify_all();
            while (!release_worker) {
                if (cancel->load(std::memory_order_relaxed)) {
                    cancellation_requested = true;
                    changed.notify_all();
                }
                changed.wait_for(lock, std::chrono::milliseconds{1});
            }
            cancellation_seen = cancel->load(std::memory_order_relaxed);
        })};
    wallet->SetBeeKeeperWakeCallback([queue](const CWallet::BeeKeeperAttempt& attempt) {
        queue->Enqueue(attempt, std::chrono::milliseconds{0}, false);
    });
    queue.reset();
    std::function<void(const CWallet::BeeKeeperAttempt&)> callback;
    {
        LOCK(wallet->cs_wallet);
        callback = wallet->m_beekeeper_wake_callback;
    }
    BOOST_REQUIRE(callback);
    callback(CWallet::BeeKeeperAttempt{});
    callback = {};
    bool started{false};
    {
        std::unique_lock lock{mutex};
        started = changed.wait_for(lock, std::chrono::seconds{5}, [&] { return worker_started; });
    }
    if (!started) {
        {
            std::lock_guard lock{mutex};
            release_worker = true;
        }
        changed.notify_all();
        wallet->SetBeeKeeperWakeCallback({});
        BOOST_FAIL("callback queue worker did not start before timeout");
    }

    {
        LOCK(wallet->cs_wallet);
        callback = wallet->m_beekeeper_wake_callback;
    }
    BOOST_REQUIRE(callback);
    callback(intermediate_attempt);
    callback(latest_attempt);
    callback = {};
    wallet_interface.reset();
    JSONRPCRequest request;
    request.context = &m_node;
    request.URI = "/wallet/" + wallet_name;
    request.strMethod = "unloadwallet";
    request.params = UniValue(UniValue::VARR);
    if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
    auto unload{std::async(std::launch::async, [request] { return tableRPC.execute(request); })};
    bool shutdown_started{false};
    {
        std::unique_lock lock{mutex};
        shutdown_started = changed.wait_for(lock, std::chrono::seconds{5}, [&] { return cancellation_requested; });
    }
    const auto before_release{unload.wait_for(std::chrono::milliseconds{50})};
    BOOST_CHECK(shutdown_started);
    if (shutdown_started) {
        BOOST_CHECK(GetWallet(*m_wallet_loader->context(), wallet_name));
    }
    {
        std::lock_guard lock{mutex};
        release_worker = true;
    }
    changed.notify_all();
    BOOST_CHECK(before_release == std::future_status::timeout);
    if (unload.wait_for(std::chrono::seconds{5}) != std::future_status::ready) {
        BOOST_FAIL("unloadwallet did not finish after callback worker release");
        return;
    }
    UniValue result;
    try {
        result = unload.get();
    } catch (const UniValue& error) {
        BOOST_FAIL("unloadwallet RPC failed: " << error.write());
        return;
    }
    BOOST_CHECK(result.isObject());
    BOOST_CHECK(cancellation_seen);
    BOOST_CHECK(!GetWallet(*m_wallet_loader->context(), wallet_name));
    BOOST_CHECK_EQUAL(delivered_challenges.size(), 1U);
    BOOST_CHECK(delivered_challenges.front().empty());
}

BOOST_AUTO_TEST_CASE(MazaBeeKeeperInstalledContinuationHoldsWalletDuringUnload)
{
    auto* const context{m_wallet_loader->context()};
    BOOST_REQUIRE(context);
    context->beekeeper_wallet_added_handler.reset();
    const std::string wallet_name{"maza-installed-continuation-unload"};
    std::vector<bilingual_str> warnings;
    auto created{m_wallet_loader->createWallet(
        wallet_name, SecureString{}, WALLET_FLAG_DESCRIPTORS, warnings)};
    BOOST_REQUIRE_MESSAGE(created, util::ErrorString(created).original);
    auto wallet_interface{std::move(created.value())};
    CWallet* const wallet{wallet_interface->wallet()};
    BOOST_REQUIRE(wallet);

    struct ContinuationUnloadBarrier {
        std::mutex mutex;
        std::condition_variable changed;
        bool entered{false};
        bool release{false};
        bool completed{false};
    };
    const auto barrier{std::make_shared<ContinuationUnloadBarrier>()};
    auto hooks{std::make_shared<node::BeeKeeperWakeContinuationHooks>()};
    hooks->on_attempt_started = [barrier, wallet_name](std::string_view attempted_wallet) {
        if (attempted_wallet != wallet_name) return;
        std::unique_lock lock{barrier->mutex};
        if (barrier->entered) return;
        barrier->entered = true;
        barrier->changed.notify_all();
        barrier->changed.wait(lock, [&] { return barrier->release; });
        barrier->completed = true;
        barrier->changed.notify_all();
    };
    node::InstallBeeKeeperWakeCallbacks(*context, hooks);
    std::function<void(const CWallet::BeeKeeperAttempt&)> callback;
    {
        LOCK(wallet->cs_wallet);
        callback = wallet->m_beekeeper_wake_callback;
    }
    BOOST_REQUIRE(callback);
    callback(CWallet::BeeKeeperAttempt{});
    callback = {};
    bool continuation_entered{false};
    {
        std::unique_lock lock{barrier->mutex};
        continuation_entered = barrier->changed.wait_for(
            lock, std::chrono::seconds{5}, [&] { return barrier->entered; });
    }
    if (!continuation_entered) {
        context->beekeeper_wallet_added_handler.reset();
        BOOST_FAIL("production BeeKeeper continuation did not enter its lifetime barrier");
        return;
    }

    std::weak_ptr<CWallet> weak_wallet;
    {
        auto wallet_owner{GetWallet(*context, wallet_name)};
        BOOST_REQUIRE(wallet_owner);
        weak_wallet = wallet_owner;
    }
    wallet_interface.reset();
    JSONRPCRequest request;
    request.context = &m_node;
    request.URI = "/wallet/" + wallet_name;
    request.strMethod = "unloadwallet";
    request.params = UniValue(UniValue::VARR);
    if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
    auto unload{std::async(std::launch::async, [request] { return tableRPC.execute(request); })};
    const auto unload_before_release{unload.wait_for(std::chrono::milliseconds{50})};
    const bool wallet_remains_live{!weak_wallet.expired() &&
                                   static_cast<bool>(GetWallet(*context, wallet_name))};
    {
        std::lock_guard lock{barrier->mutex};
        barrier->release = true;
    }
    barrier->changed.notify_all();
    BOOST_CHECK(unload_before_release == std::future_status::timeout);
    BOOST_CHECK(wallet_remains_live);
    if (unload.wait_for(std::chrono::seconds{5}) != std::future_status::ready) {
        context->beekeeper_wallet_added_handler.reset();
        BOOST_FAIL("production continuation unload did not finish after release");
        return;
    }
    UniValue result;
    try {
        result = unload.get();
    } catch (const UniValue& error) {
        context->beekeeper_wallet_added_handler.reset();
        BOOST_FAIL("production continuation unloadwallet RPC failed: " << error.write());
        return;
    }
    {
        std::unique_lock lock{barrier->mutex};
        BOOST_CHECK(barrier->changed.wait_for(
            lock, std::chrono::seconds{2}, [&] { return barrier->completed; }));
    }
    BOOST_CHECK(result.isObject());
    BOOST_CHECK(!GetWallet(*context, wallet_name));
    BOOST_CHECK(weak_wallet.expired());
    context->beekeeper_wallet_added_handler.reset();
}

BOOST_AUTO_TEST_CASE(MazaBeeKeeperRpcUnloadCancelsCoalescedPendingRetry)
{
    const std::string wallet_name{"maza-rpc-unload-pending-retry"};
    std::vector<bilingual_str> warnings;
    auto created{m_wallet_loader->createWallet(wallet_name, SecureString{}, WALLET_FLAG_DESCRIPTORS, warnings)};
    BOOST_REQUIRE_MESSAGE(created, util::ErrorString(created).original);
    auto wallet_interface{std::move(created.value())};
    CWallet* wallet{wallet_interface->wallet()};
    BOOST_REQUIRE(wallet);

    const uint256 old_tip{101};
    CWallet::BeeKeeperAttempt old_attempt;
    old_attempt.bct_height = 400;
    old_attempt.bct_txid = uint256{102}.ToString();
    old_attempt.tip_hash = old_tip.ToString();
    old_attempt.deterministic_challenge = "unload-retry-old-tip";
    CWallet::BeeKeeperAttempt intermediate_attempt{old_attempt};
    intermediate_attempt.tip_hash = uint256{103}.ToString();
    intermediate_attempt.deterministic_challenge = "unload-retry-intermediate-tip";
    CWallet::BeeKeeperAttempt latest_attempt{old_attempt};
    latest_attempt.tip_hash = uint256{104}.ToString();
    latest_attempt.deterministic_challenge = "unload-retry-latest-tip";

    using WakeQueue = node::LatestTipWakeQueue<CWallet::BeeKeeperAttempt>;
    maza::BeeKeeperWakeState retry_state;
    BOOST_REQUIRE(retry_state.ShouldAttempt(old_tip, 400));
    std::mutex retry_state_mutex;
    std::mutex mutex;
    std::condition_variable changed;
    std::vector<std::string> delivered_challenges;
    bool delayed_retry_queued{false};
    const auto queue_ref{std::make_shared<std::weak_ptr<WakeQueue>>()};
    auto queue{std::make_shared<WakeQueue>(
        [&](const CWallet::BeeKeeperAttempt& current, const auto&, bool early_out) {
            {
                std::lock_guard lock{mutex};
                delivered_challenges.push_back(current.deterministic_challenge);
            }
            if (current.tip_hash != old_attempt.tip_hash) return;
            const auto submission{node::ProcessHiveBlockWithActiveTipRetry(
                [] { return false; },
                [&] { return std::pair{old_tip, 400}; },
                [&] { return queue_ref->lock(); },
                retry_state, retry_state_mutex,
                old_tip, 400, current,
                std::chrono::milliseconds{3'600'000}, early_out)};
            {
                std::lock_guard lock{mutex};
                delayed_retry_queued = submission.retry_queued;
            }
            changed.notify_all();
        })};
    *queue_ref = queue;
    wallet->SetBeeKeeperWakeCallback([queue, old_tip](const CWallet::BeeKeeperAttempt& attempt) {
        const auto delay{attempt.tip_hash == old_tip.ToString()
                             ? std::chrono::milliseconds{0}
                             : std::chrono::milliseconds{3'600'000}};
        queue->Enqueue(attempt, delay, true);
    });
    queue.reset();

    std::function<void(const CWallet::BeeKeeperAttempt&)> callback;
    {
        LOCK(wallet->cs_wallet);
        callback = wallet->m_beekeeper_wake_callback;
    }
    BOOST_REQUIRE(callback);
    callback(old_attempt);
    callback = {};
    bool retry_ready{false};
    {
        std::unique_lock lock{mutex};
        retry_ready = changed.wait_for(lock, std::chrono::seconds{2}, [&] { return delayed_retry_queued; });
    }
    BOOST_REQUIRE(retry_ready);

    {
        LOCK(wallet->cs_wallet);
        callback = wallet->m_beekeeper_wake_callback;
    }
    BOOST_REQUIRE(callback);
    callback(intermediate_attempt);
    callback(latest_attempt);
    callback = {};
    wallet_interface.reset();

    JSONRPCRequest request;
    request.context = &m_node;
    request.URI = "/wallet/" + wallet_name;
    request.strMethod = "unloadwallet";
    request.params = UniValue(UniValue::VARR);
    if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
    auto unload{std::async(std::launch::async, [request] { return tableRPC.execute(request); })};
    if (unload.wait_for(std::chrono::seconds{5}) != std::future_status::ready) {
        BOOST_FAIL("unloadwallet did not cancel delayed retry and latest pending wake");
        return;
    }
    UniValue result;
    try {
        result = unload.get();
    } catch (const UniValue& error) {
        BOOST_FAIL("unloadwallet RPC failed: " << error.write());
        return;
    }
    BOOST_CHECK(result.isObject());
    BOOST_CHECK(!GetWallet(*m_wallet_loader->context(), wallet_name));
    BOOST_CHECK_EQUAL(delivered_challenges.size(), 1U);
    BOOST_CHECK_EQUAL(delivered_challenges.front(), old_attempt.deterministic_challenge);
}

BOOST_AUTO_TEST_CASE(MazaBeeKeeperDirectCallbackClearCancelsPendingRetry)
{
    const uint256 tip_hash{111};
    CWallet::BeeKeeperAttempt attempt;
    attempt.bct_height = 410;
    attempt.bct_txid = uint256{112}.ToString();
    attempt.tip_hash = tip_hash.ToString();
    attempt.deterministic_challenge = "direct-clear-pending-retry";

    maza::BeeKeeperWakeState retry_state;
    BOOST_REQUIRE(retry_state.ShouldAttempt(tip_hash, 410));
    std::mutex retry_state_mutex;
    std::mutex mutex;
    std::condition_variable changed;
    std::vector<std::string> delivered_challenges;
    bool delayed_retry_queued{false};
    using WakeQueue = node::LatestTipWakeQueue<CWallet::BeeKeeperAttempt>;
    const auto queue_ref{std::make_shared<std::weak_ptr<WakeQueue>>()};
    auto queue{std::make_shared<WakeQueue>(
        [&](const CWallet::BeeKeeperAttempt& current, const auto&, bool early_out) {
            {
                std::lock_guard lock{mutex};
                delivered_challenges.push_back(current.deterministic_challenge);
            }
            const auto submission{node::ProcessHiveBlockWithActiveTipRetry(
                [] { return false; },
                [&] { return std::pair{tip_hash, 410}; },
                [&] { return queue_ref->lock(); },
                retry_state, retry_state_mutex,
                tip_hash, 410, current,
                std::chrono::milliseconds{3'600'000}, early_out)};
            {
                std::lock_guard lock{mutex};
                delayed_retry_queued = submission.retry_queued;
            }
            changed.notify_all();
        })};
    *queue_ref = queue;
    m_wallet.SetBeeKeeperWakeCallback([queue](const CWallet::BeeKeeperAttempt& wake) {
        queue->Enqueue(wake, std::chrono::milliseconds{0}, true);
    });
    std::weak_ptr<WakeQueue> weak_queue{queue};
    queue.reset();

    m_wallet.DispatchBeeKeeperWakeCallback(attempt);
    bool retry_ready{false};
    {
        std::unique_lock lock{mutex};
        retry_ready = changed.wait_for(lock, std::chrono::seconds{2}, [&] {
            return delayed_retry_queued;
        });
    }
    BOOST_REQUIRE(retry_ready);

    m_wallet.SetBeeKeeperWakeCallback({});
    BOOST_CHECK(weak_queue.expired());
    std::lock_guard lock{mutex};
    BOOST_REQUIRE_EQUAL(delivered_challenges.size(), 1U);
    BOOST_CHECK_EQUAL(delivered_challenges.front(), attempt.deterministic_challenge);
}

BOOST_AUTO_TEST_CASE(MazaBeeKeeperQueueFinalOwnerReleasedOnWorker)
{
    std::mutex mutex;
    std::condition_variable changed;
    bool callback_finished{false};
    bool worker_finished{false};
    bool active_cancel_seen{false};
    std::vector<std::string> delivered_challenges;
    CWallet::BeeKeeperAttempt first;
    first.deterministic_challenge = "worker-final-owner-first";
    CWallet::BeeKeeperAttempt pending;
    pending.deterministic_challenge = "worker-final-owner-pending";
    using WakeQueue = node::LatestTipWakeQueue<CWallet::BeeKeeperAttempt>;
    const auto queue_ref{std::make_shared<std::weak_ptr<WakeQueue>>()};
    struct ExitSignal {
        ExitSignal(std::mutex& mutex_in, std::condition_variable& changed_in, bool& worker_finished_in)
            : mutex{mutex_in}, changed{changed_in}, worker_finished{worker_finished_in} {}
        std::mutex& mutex;
        std::condition_variable& changed;
        bool& worker_finished;
        ~ExitSignal()
        {
            {
                std::lock_guard lock{mutex};
                worker_finished = true;
            }
            changed.notify_all();
        }
    };
    auto exit_signal{std::make_shared<ExitSignal>(mutex, changed, worker_finished)};
    auto queue{std::make_shared<WakeQueue>(
        [this, queue_ref, &mutex, &changed, &callback_finished, &active_cancel_seen,
         &delivered_challenges, exit_signal, first, pending](
            const CWallet::BeeKeeperAttempt& current, const WakeQueue::CancelFlag& cancellation, bool) {
            {
                std::lock_guard lock{mutex};
                delivered_challenges.push_back(current.deterministic_challenge);
            }
            if (current.deterministic_challenge != first.deterministic_challenge) return;
            {
                const auto self{queue_ref->lock()};
                if (self) self->Enqueue(pending, std::chrono::seconds{1}, true);
            }
            // This removes the last owning callback from the worker itself.
            m_wallet.SetBeeKeeperWakeCallback({});
            {
                std::lock_guard lock{mutex};
                callback_finished = true;
                active_cancel_seen = cancellation->load(std::memory_order_relaxed);
            }
            changed.notify_all();
            (void)exit_signal;
        })};
    *queue_ref = queue;
    m_wallet.SetBeeKeeperWakeCallback([queue](const CWallet::BeeKeeperAttempt& wake) {
        queue->Enqueue(wake, std::chrono::milliseconds{0}, true);
    });
    std::weak_ptr<WakeQueue> weak_queue{queue};
    std::weak_ptr<ExitSignal> weak_exit_signal{exit_signal};
    queue.reset();
    exit_signal.reset();

    m_wallet.DispatchBeeKeeperWakeCallback(first);
    {
        std::unique_lock lock{mutex};
        BOOST_REQUIRE(changed.wait_for(lock, std::chrono::seconds{2}, [&] {
            return callback_finished;
        }));
        BOOST_REQUIRE(changed.wait_for(lock, std::chrono::seconds{2}, [&] {
            return worker_finished;
        }));
    }
    BOOST_CHECK(weak_queue.expired());
    BOOST_CHECK(weak_exit_signal.expired());
    BOOST_CHECK(active_cancel_seen);
    {
        LOCK(m_wallet.cs_wallet);
        BOOST_CHECK(!m_wallet.m_beekeeper_wake_callback);
    }
    std::lock_guard lock{mutex};
    BOOST_REQUIRE_EQUAL(delivered_challenges.size(), 1U);
    BOOST_CHECK_EQUAL(delivered_challenges.front(), first.deterministic_challenge);
}

BOOST_AUTO_TEST_CASE(MazaBeeKeeperQueueShutdownCancelsActiveAndDropsPending)
{
    std::mutex mutex;
    std::condition_variable changed;
    bool entered{false};
    bool cancelled{false};
    unsigned int calls{0};
    using WakeQueue = node::LatestTipWakeQueue<CWallet::BeeKeeperAttempt>;
    auto queue{std::make_unique<WakeQueue>(
        [&](const CWallet::BeeKeeperAttempt&, const WakeQueue::CancelFlag& cancellation, bool) {
            {
                std::lock_guard lock{mutex};
                ++calls;
                entered = true;
            }
            changed.notify_all();
            while (!cancellation->load(std::memory_order_relaxed)) {
                std::this_thread::sleep_for(std::chrono::milliseconds{1});
            }
            {
                std::lock_guard lock{mutex};
                cancelled = true;
            }
            changed.notify_all();
        })};
    CWallet::BeeKeeperAttempt active;
    active.tip_hash = GetRandHash().ToString();
    CWallet::BeeKeeperAttempt pending;
    pending.tip_hash = GetRandHash().ToString();
    queue->Enqueue(active, std::chrono::milliseconds{0}, false);
    {
        std::unique_lock lock{mutex};
        BOOST_REQUIRE(changed.wait_for(lock, std::chrono::seconds{2}, [&] { return entered; }));
    }
    queue->Enqueue(pending, std::chrono::seconds{1}, false);
    queue.reset(); // joins only after publishing cancellation and dropping pending work
    BOOST_CHECK(cancelled);
    BOOST_CHECK_EQUAL(calls, 1U);
}

BOOST_AUTO_TEST_CASE(MazaBeeKeeperQueueShutdownCancellationStress)
{
    using WakeQueue = node::LatestTipWakeQueue<CWallet::BeeKeeperAttempt>;
    for (unsigned int iteration{0}; iteration < 16; ++iteration) {
        std::mutex mutex;
        std::condition_variable changed;
        bool entered{false};
        bool cancelled{false};
        unsigned int calls{0};
        auto queue{std::make_unique<WakeQueue>(
            [&](const CWallet::BeeKeeperAttempt&, const WakeQueue::CancelFlag& cancellation, bool) {
                {
                    std::lock_guard lock{mutex};
                    ++calls;
                    entered = true;
                }
                changed.notify_all();
                while (!cancellation->load(std::memory_order_relaxed)) {
                    std::this_thread::yield();
                }
                {
                    std::lock_guard lock{mutex};
                    cancelled = true;
                }
                changed.notify_all();
            })};
        CWallet::BeeKeeperAttempt active;
        active.tip_hash = GetRandHash().ToString();
        CWallet::BeeKeeperAttempt pending;
        pending.tip_hash = GetRandHash().ToString();
        queue->Enqueue(active, std::chrono::milliseconds{0}, false);
        {
            std::unique_lock lock{mutex};
            BOOST_REQUIRE(changed.wait_for(lock, std::chrono::seconds{2}, [&] { return entered; }));
        }
        queue->Enqueue(pending, std::chrono::seconds{1}, false);
        queue.reset();
        BOOST_CHECK(cancelled);
        BOOST_CHECK_EQUAL(calls, 1U);
    }
}

BOOST_AUTO_TEST_CASE(MazaBeeKeeperWorkerFinalOwnerDuringProcessHiveBlockDrain)
{
    std::mutex mutex;
    std::condition_variable changed;
    bool callback_finished{false};
    bool successful_process{false};
    bool no_retry_queued{false};
    bool stale_retry_suppressed{false};
    bool worker_finished{false};
    bool active_cancel_seen{false};
    bool queue_available{false};
    unsigned int process_calls{0};
    maza::BeeKeeperWakeState retry_state;
    std::mutex retry_state_mutex;
    BOOST_REQUIRE(retry_state.ShouldAttempt(uint256{121}, 420));
    CWallet::BeeKeeperAttempt first;
    first.deterministic_challenge = "worker-final-owner-process-drain";
    CWallet::BeeKeeperAttempt pending;
    pending.deterministic_challenge = "worker-final-owner-process-pending";
    using WakeQueue = node::LatestTipWakeQueue<CWallet::BeeKeeperAttempt>;
    const auto queue_ref{std::make_shared<std::weak_ptr<WakeQueue>>()};
    struct ExitSignal {
        ExitSignal(std::mutex& mutex_in, std::condition_variable& changed_in, bool& finished_in)
            : mutex{mutex_in}, changed{changed_in}, finished{finished_in} {}
        std::mutex& mutex;
        std::condition_variable& changed;
        bool& finished;
        ~ExitSignal()
        {
            {
                std::lock_guard lock{mutex};
                finished = true;
            }
            changed.notify_all();
        }
    };
    auto exit_signal{std::make_shared<ExitSignal>(mutex, changed, worker_finished)};
    auto queue{std::make_shared<WakeQueue>(
        [this, queue_ref, &mutex, &changed, &callback_finished, &successful_process, &no_retry_queued, &stale_retry_suppressed,
         &active_cancel_seen, &queue_available, &process_calls, &retry_state, &retry_state_mutex,
         exit_signal, first, pending](
            const CWallet::BeeKeeperAttempt& current, const WakeQueue::CancelFlag& cancellation, bool) {
            if (current.deterministic_challenge != first.deterministic_challenge) return;
            {
                const auto self{queue_ref->lock()};
                if (self) {
                    self->Enqueue(pending, std::chrono::seconds{1}, true);
                    std::lock_guard lock{mutex};
                    queue_available = true;
                }
            }
            const auto submission{node::ProcessHiveBlockWithActiveTipRetry(
                [&] {
                    ++process_calls;
                    return true;
                },
                [] { return std::pair{uint256{121}, 420}; },
                [&] { return queue_ref->lock(); },
                retry_state, retry_state_mutex,
                uint256{121}, 420, current,
                std::chrono::milliseconds{3'600'000}, true)};
            const auto stale_submission{node::ProcessHiveBlockWithActiveTipRetry(
                [&] {
                    ++process_calls;
                    return false;
                },
                [] { return std::pair{uint256{122}, 421}; },
                [&] { return queue_ref->lock(); },
                retry_state, retry_state_mutex,
                uint256{121}, 420, current,
                std::chrono::milliseconds{3'600'000}, true)};
            {
                std::lock_guard lock{mutex};
                successful_process = submission.processed;
                no_retry_queued = !submission.retry_queued;
                stale_retry_suppressed = !stale_submission.processed && !stale_submission.retry_queued;
                callback_finished = submission.processed && stale_retry_suppressed;
            }
            this->m_wallet.SetBeeKeeperWakeCallback({});
            {
                std::lock_guard lock{mutex};
                active_cancel_seen = cancellation->load(std::memory_order_relaxed);
            }
            changed.notify_all();
            (void)exit_signal;
        })};
    *queue_ref = queue;
    m_wallet.SetBeeKeeperWakeCallback([queue](const CWallet::BeeKeeperAttempt& wake) {
        queue->Enqueue(wake, std::chrono::milliseconds{0}, true);
    });
    std::weak_ptr<WakeQueue> weak_queue{queue};
    std::weak_ptr<ExitSignal> weak_exit_signal{exit_signal};
    queue.reset();
    exit_signal.reset();

    m_wallet.DispatchBeeKeeperWakeCallback(first);
    {
        std::unique_lock lock{mutex};
        BOOST_REQUIRE(changed.wait_for(lock, std::chrono::seconds{2}, [&] {
            return callback_finished;
        }));
        BOOST_REQUIRE(changed.wait_for(lock, std::chrono::seconds{2}, [&] {
            return worker_finished;
        }));
    }
    BOOST_CHECK(weak_queue.expired());
    BOOST_CHECK(weak_exit_signal.expired());
    BOOST_CHECK(active_cancel_seen);
    BOOST_CHECK(queue_available);
    BOOST_CHECK(successful_process);
    BOOST_CHECK(no_retry_queued);
    BOOST_CHECK(stale_retry_suppressed);
    BOOST_CHECK_EQUAL(process_calls, 2U);
}

BOOST_AUTO_TEST_CASE(MazaBeeKeeperSuccessfulProcessConsumesRetryState)
{
    maza::BeeKeeperWakeState retry_state;
    std::mutex retry_state_mutex;
    const uint256 tip{123};
    constexpr int height{421};
    BOOST_REQUIRE(retry_state.ShouldAttempt(tip, height));

    CWallet::BeeKeeperAttempt attempt;
    attempt.deterministic_challenge = "successful-process-consumes-retry";
    unsigned int process_calls{0};
    unsigned int retry_queue_requests{0};
    const auto submission{node::ProcessHiveBlockWithActiveTipRetry(
        [&] {
            ++process_calls;
            return true;
        },
        [=] { return std::pair{tip, height}; },
        [&] {
            ++retry_queue_requests;
            return std::shared_ptr<node::LatestTipWakeQueue<CWallet::BeeKeeperAttempt>>{};
        },
        retry_state, retry_state_mutex, tip, height, attempt,
        std::chrono::milliseconds{0}, true)};

    BOOST_CHECK(submission.processed);
    BOOST_CHECK(!submission.retry_queued);
    BOOST_CHECK_EQUAL(process_calls, 1U);
    BOOST_CHECK_EQUAL(retry_queue_requests, 0U);
}

BOOST_AUTO_TEST_CASE(MazaBeeKeeperStaleTipDoesNotRequestRetryQueue)
{
    maza::BeeKeeperWakeState retry_state;
    std::mutex retry_state_mutex;
    const uint256 attempted_tip{123};
    constexpr int attempted_height{421};
    BOOST_REQUIRE(retry_state.ShouldAttempt(attempted_tip, attempted_height));

    CWallet::BeeKeeperAttempt attempt;
    attempt.deterministic_challenge = "stale-tip-does-not-request-retry";
    unsigned int process_calls{0};
    unsigned int retry_queue_requests{0};
    const auto submission{node::ProcessHiveBlockWithActiveTipRetry(
        [&] {
            ++process_calls;
            return false;
        },
        [] { return std::pair{uint256{124}, 422}; },
        [&] {
            ++retry_queue_requests;
            return std::shared_ptr<node::LatestTipWakeQueue<CWallet::BeeKeeperAttempt>>{};
        },
        retry_state, retry_state_mutex, attempted_tip, attempted_height, attempt,
        std::chrono::milliseconds{0}, true)};

    BOOST_CHECK(!submission.processed);
    BOOST_CHECK(!submission.retry_queued);
    BOOST_CHECK_EQUAL(process_calls, 1U);
    BOOST_CHECK_EQUAL(retry_queue_requests, 0U);
}

BOOST_AUTO_TEST_CASE(MazaBeeKeeperStaleTipDoesNotConsumeRetryAllowance)
{
    maza::BeeKeeperWakeState retry_state;
    std::mutex retry_state_mutex;
    const uint256 solved_tip{123};
    constexpr int solved_height{421};
    BOOST_REQUIRE(retry_state.ShouldAttempt(solved_tip, solved_height));

    CWallet::BeeKeeperAttempt attempt;
    attempt.deterministic_challenge = "stale-tip-preserves-retry-allowance";
    unsigned int queue_requests{0};
    const auto stale_result{node::ProcessHiveBlockWithActiveTipRetry(
        [] { return false; },
        [] { return std::pair{uint256{124}, 422}; },
        [&] {
            ++queue_requests;
            return std::shared_ptr<node::LatestTipWakeQueue<CWallet::BeeKeeperAttempt>>{};
        },
        retry_state, retry_state_mutex, solved_tip, solved_height, attempt,
        std::chrono::milliseconds{0}, true)};
    BOOST_CHECK(!stale_result.retry_queued);
    BOOST_CHECK_EQUAL(queue_requests, 0U);

    // A later retry for the still-current solved tip remains available. This
    // guards the wake-state allowance from being consumed by stale work.
    BOOST_CHECK(retry_state.RetryIfActive(solved_tip, solved_height, solved_tip, solved_height));
}

BOOST_AUTO_TEST_CASE(MazaBeeKeeperExhaustedRetryDoesNotResolveQueue)
{
    maza::BeeKeeperWakeState retry_state;
    std::mutex retry_state_mutex;
    const uint256 tip{125};
    constexpr int height{423};
    BOOST_REQUIRE(retry_state.ShouldAttempt(tip, height));
    BOOST_REQUIRE(retry_state.RetryIfActive(tip, height, tip, height));

    CWallet::BeeKeeperAttempt attempt;
    attempt.deterministic_challenge = "exhausted-retry-skips-queue-resolution";
    unsigned int queue_requests{0};
    const auto result{node::ProcessHiveBlockWithActiveTipRetry(
        [] { return false; },
        [=] { return std::pair{tip, height}; },
        [&] {
            ++queue_requests;
            return std::shared_ptr<node::LatestTipWakeQueue<CWallet::BeeKeeperAttempt>>{};
        },
        retry_state, retry_state_mutex, tip, height, attempt,
        std::chrono::milliseconds{0}, true)};
    BOOST_CHECK(!result.retry_queued);
    BOOST_CHECK_EQUAL(queue_requests, 0U);
}

BOOST_AUTO_TEST_CASE(MazaBeeKeeperMissingQueuePreservesRetryAllowance)
{
    maza::BeeKeeperWakeState retry_state;
    std::mutex retry_state_mutex;
    const uint256 tip{126};
    constexpr int height{424};
    BOOST_REQUIRE(retry_state.ShouldAttempt(tip, height));
    CWallet::BeeKeeperAttempt attempt;
    attempt.deterministic_challenge = "missing-queue-preserves-retry";

    const auto result{node::ProcessHiveBlockWithActiveTipRetry(
        [] { return false; },
        [=] { return std::pair{tip, height}; },
        [] { return std::shared_ptr<node::LatestTipWakeQueue<CWallet::BeeKeeperAttempt>>{}; },
        retry_state, retry_state_mutex, tip, height, attempt,
        std::chrono::milliseconds{0}, true)};
    BOOST_CHECK(!result.retry_queued);
    BOOST_CHECK(retry_state.CanRetryIfActive(tip, height, tip, height));
}

BOOST_AUTO_TEST_CASE(MazaBeeKeeperTipChangeDuringQueueResolutionRejectsRetry)
{
    maza::BeeKeeperWakeState retry_state;
    std::mutex retry_state_mutex;
    const uint256 solved_tip{127};
    const uint256 newer_tip{128};
    constexpr int solved_height{425};
    BOOST_REQUIRE(retry_state.ShouldAttempt(solved_tip, solved_height));
    CWallet::BeeKeeperAttempt attempt;
    attempt.deterministic_challenge = "tip-changes-during-queue-resolution";
    auto queue{std::make_shared<node::LatestTipWakeQueue<CWallet::BeeKeeperAttempt>>(
        [](const auto&, const auto&, bool) {})};
    const auto result{node::ProcessHiveBlockWithActiveTipRetry(
        [] { return false; },
        [=] { return std::pair{solved_tip, solved_height}; },
        [&] {
            std::lock_guard lock{retry_state_mutex};
            retry_state.ShouldAttempt(newer_tip, solved_height + 1);
            return queue;
        },
        retry_state, retry_state_mutex, solved_tip, solved_height, attempt,
        std::chrono::milliseconds{0}, true)};
    BOOST_CHECK(!result.retry_queued);
    BOOST_CHECK(retry_state.CanRetryIfActive(newer_tip, solved_height + 1,
                                             newer_tip, solved_height + 1));
}

BOOST_AUTO_TEST_CASE(MazaBeeKeeperInstallsCallbackForWalletLoadedAfterStartup)
{
    auto* const context{m_wallet_loader->context()};
    BOOST_REQUIRE(context);

    const std::string wallet_already_loaded{"maza-beekeeper-preloaded"};
    std::vector<bilingual_str> warnings;
    auto preloaded_created{m_wallet_loader->createWallet(wallet_already_loaded, SecureString{}, WALLET_FLAG_DESCRIPTORS, warnings)};
    BOOST_REQUIRE_MESSAGE(preloaded_created, util::ErrorString(preloaded_created).original);
    auto preloaded_interface{std::move(preloaded_created.value())};
    preloaded_interface.reset();
    auto preloaded{GetWallet(*context, wallet_already_loaded)};
    BOOST_REQUIRE(preloaded);

    node::InstallBeeKeeperWakeCallbacks(*context);
    node::InstallBeeKeeperWakeCallbacks(*context);
    {
        LOCK(preloaded->cs_wallet);
        BOOST_CHECK(preloaded->m_beekeeper_wake_callback);
    }

    const std::string wallet_name{"maza-beekeeper-dynamic-load"};
    auto created{m_wallet_loader->createWallet(wallet_name, SecureString{}, WALLET_FLAG_DESCRIPTORS, warnings)};
    BOOST_REQUIRE_MESSAGE(created, util::ErrorString(created).original);
    auto wallet_interface{std::move(created.value())};
    CWallet* const wallet{wallet_interface->wallet()};
    BOOST_REQUIRE(wallet);
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK(wallet->m_beekeeper_wake_callback);
    }

    wallet_interface.reset();
    auto loaded{GetWallet(*context, wallet_name)};
    BOOST_REQUIRE(loaded);
    context->beekeeper_wallet_added_handler.reset();
    {
        LOCK(loaded->cs_wallet);
        BOOST_CHECK(!loaded->m_beekeeper_wake_callback);
    }
    {
        LOCK(preloaded->cs_wallet);
        BOOST_CHECK(!preloaded->m_beekeeper_wake_callback);
    }
    BOOST_CHECK(RemoveWallet(*context, loaded, std::nullopt, warnings));
    BOOST_CHECK(RemoveWallet(*context, preloaded, std::nullopt, warnings));

    const std::string wallet_after_disconnect{"maza-beekeeper-after-disconnect"};
    auto created_after_disconnect{m_wallet_loader->createWallet(wallet_after_disconnect, SecureString{}, WALLET_FLAG_DESCRIPTORS, warnings)};
    BOOST_REQUIRE_MESSAGE(created_after_disconnect, util::ErrorString(created_after_disconnect).original);
    auto disconnected_wallet_interface{std::move(created_after_disconnect.value())};
    CWallet* const disconnected_wallet_ptr{disconnected_wallet_interface->wallet()};
    BOOST_REQUIRE(disconnected_wallet_ptr);
    {
        LOCK(disconnected_wallet_ptr->cs_wallet);
        BOOST_CHECK(!disconnected_wallet_ptr->m_beekeeper_wake_callback);
    }
    disconnected_wallet_interface.reset();
    auto disconnected_wallet{GetWallet(*context, wallet_after_disconnect)};
    BOOST_REQUIRE(disconnected_wallet);
    BOOST_CHECK(RemoveWallet(*context, disconnected_wallet, std::nullopt, warnings));
}

BOOST_AUTO_TEST_CASE(MazaBeeKeeperWalletAddedHandlerExceptionDoesNotRetainRegistration)
{
    auto* const context{m_wallet_loader->context()};
    BOOST_REQUIRE(context);
    auto existing_wallet{std::make_shared<CWallet>(m_node.chain.get(), "maza-beekeeper-handler-throw-existing",
                                                   CreateMockableWalletDatabase())};
    BOOST_REQUIRE(AddWallet(*context, existing_wallet));
    std::atomic<unsigned int> callback_invocations{0};
    BOOST_CHECK_THROW(HandleWalletAdded(*context, [&](const std::shared_ptr<CWallet>&) {
        ++callback_invocations;
        throw std::runtime_error("expected wallet-added callback failure");
    }), std::runtime_error);
    BOOST_CHECK_EQUAL(callback_invocations.load(), 1U);

    auto later_wallet{std::make_shared<CWallet>(m_node.chain.get(), "maza-beekeeper-handler-throw-later",
                                                CreateMockableWalletDatabase())};
    BOOST_REQUIRE(AddWallet(*context, later_wallet));
    BOOST_CHECK_EQUAL(callback_invocations.load(), 1U);
    std::vector<bilingual_str> warnings;
    BOOST_CHECK(RemoveWallet(*context, later_wallet, std::nullopt, warnings));
    BOOST_CHECK(RemoveWallet(*context, existing_wallet, std::nullopt, warnings));
}

BOOST_AUTO_TEST_CASE(MazaBeeKeeperWalletAddedHandlerWaitsForInFlightCallback)
{
    auto* const context{m_wallet_loader->context()};
    BOOST_REQUIRE(context);
    const std::string wallet_name{"maza-beekeeper-inflight-add"};
    std::promise<void> callback_started_promise;
    auto callback_started_future{callback_started_promise.get_future()};
    std::promise<void> callback_release_promise;
    auto callback_release{callback_release_promise.get_future().share()};
    std::atomic<unsigned int> callback_invocations{0};
    auto handler{HandleWalletAdded(*context, [&](const std::shared_ptr<CWallet>& wallet) {
        ++callback_invocations;
        if (wallet->GetName() != wallet_name) return;
        callback_started_promise.set_value();
        callback_release.wait();
    })};

    auto create_future{std::async(std::launch::async, [this, wallet_name] {
        std::vector<bilingual_str> warnings;
        return m_wallet_loader->createWallet(wallet_name, SecureString{}, WALLET_FLAG_DESCRIPTORS, warnings);
    })};
    // Wallet database creation can take several seconds on slow CI/storage;
    // keep the teardown race deterministic without mistaking startup latency
    // for a callback-registration failure.
    const bool callback_started{callback_started_future.wait_for(std::chrono::seconds{30}) == std::future_status::ready};
    auto disconnect_future{std::async(std::launch::async, [&handler] { handler.reset(); })};
    const bool disconnected_before_callback_release{
        disconnect_future.wait_for(std::chrono::milliseconds{100}) == std::future_status::ready};
    callback_release_promise.set_value();
    const bool creation_completed{create_future.wait_for(std::chrono::seconds{30}) == std::future_status::ready};
    const bool disconnect_completed{disconnect_future.wait_for(std::chrono::seconds{30}) == std::future_status::ready};

    BOOST_CHECK(callback_started);
    BOOST_CHECK(!disconnected_before_callback_release);
    BOOST_CHECK(creation_completed);
    BOOST_CHECK(disconnect_completed);
    if (!creation_completed || !disconnect_completed) return;

    auto created{create_future.get()};
    BOOST_REQUIRE_MESSAGE(created, util::ErrorString(created).original);
    auto wallet_interface{std::move(created.value())};
    wallet_interface.reset();
    const unsigned int invocations_after_disconnect{callback_invocations.load()};
    auto later_wallet{std::make_shared<CWallet>(m_node.chain.get(), "maza-beekeeper-after-handler-disconnect",
                                                CreateMockableWalletDatabase())};
    BOOST_REQUIRE(AddWallet(*context, later_wallet));
    BOOST_CHECK_EQUAL(callback_invocations.load(), invocations_after_disconnect);
    std::vector<bilingual_str> later_warnings;
    BOOST_CHECK(RemoveWallet(*context, later_wallet, std::nullopt, later_warnings));
    auto loaded{GetWallet(*context, wallet_name)};
    BOOST_REQUIRE(loaded);
    std::vector<bilingual_str> warnings;
    BOOST_CHECK(RemoveWallet(*context, loaded, std::nullopt, warnings));
}

BOOST_AUTO_TEST_CASE(MazaBeeKeeperUnlockHandlesMissingChainInterface)
{
    // Wallet migration loads its private working wallet without attaching a
    // node Chain interface. Unlocking it must not assume a chain is present.
    CWallet migration_wallet{nullptr, "maza-migration-unattached", CreateMockableWalletDatabase()};
    {
        LOCK(migration_wallet.cs_wallet);
        migration_wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    }
    SecureString passphrase{"maza-detached-wallet-unlock"};
    BOOST_REQUIRE(migration_wallet.EncryptWallet(passphrase));
    BOOST_REQUIRE(migration_wallet.IsLocked());

    BOOST_CHECK(migration_wallet.Unlock(passphrase));
    BOOST_CHECK(!migration_wallet.IsLocked());
    BOOST_CHECK(!migration_wallet.ReserveBeeKeeperRetryForTip(uint256{uint8_t{1}}, 0));
    migration_wallet.Lock();
}

BOOST_AUTO_TEST_CASE(MazaBeeKeeperWakeUnencryptedWalletLeavesUnlocked)
{
    BOOST_CHECK(!m_wallet.IsLocked());
    BOOST_CHECK(m_wallet.WakeBeeKeeperForTip() != maza::BeeKeeperWakeState::GateResult::READY);
    BOOST_CHECK(!m_wallet.IsLocked());
}

BOOST_AUTO_TEST_CASE(MazaBeeKeeperEncryptedWalletWakeHonorsLockState)
{
    {
        LOCK(m_wallet.cs_wallet);
        m_wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        m_wallet.SetupDescriptorScriptPubKeyMans();
        FlatSigningProvider provider;
        const auto key{GenerateRandomKey()};
        std::string error;
        auto descriptors{Parse("combo(" + EncodeSecret(key) + ")", provider, error,
                               /*require_checksum=*/false)};
        BOOST_REQUIRE_EQUAL(descriptors.size(), 1U);
        WalletDescriptor descriptor{std::move(descriptors.front()), 0, 0, 1, 1};
        BOOST_REQUIRE(m_wallet.AddWalletDescriptor(descriptor, provider, "", false));
    }
    SecureString passphrase{"maza-beekeeper-test-passphrase"};
    BOOST_REQUIRE(m_wallet.EncryptWallet(passphrase));
    BOOST_CHECK(m_wallet.IsLocked());
    BOOST_CHECK(m_wallet.WakeBeeKeeperForTip() != maza::BeeKeeperWakeState::GateResult::READY);
    BOOST_CHECK(m_wallet.IsLocked());
    m_wallet.SetBeeKeeperEnabled(false);
    m_wallet.SetBeeKeeperEnabled(true);
    const auto [tip_hash, tip_height]{WITH_LOCK(Assert(m_node.chainman)->GetMutex(),
        return std::make_pair(m_node.chainman->ActiveChain().Tip()->GetBlockHash(),
                              m_node.chainman->ActiveChain().Height()))};
    BOOST_REQUIRE(m_wallet.ReserveBeeKeeperRetryForTip(tip_hash, tip_height));
    BOOST_REQUIRE(m_wallet.Unlock(passphrase));
    BOOST_CHECK(!m_wallet.IsLocked());
    BOOST_CHECK(!m_wallet.ReserveBeeKeeperRetryForTip(tip_hash, tip_height));
    BOOST_CHECK(m_wallet.WakeBeeKeeperForTip() != maza::BeeKeeperWakeState::GateResult::READY);
    BOOST_CHECK(!m_wallet.IsLocked());
    std::atomic<bool> locked_by_solver{false};
    std::atomic<unsigned int> abort_checks{0};
    const std::vector<std::vector<maza::HiveBeeRange>> solver_bins{
        {{"wallet-lock-during-solve", 0, 1}}};
    const auto cancelled_solution{maza::SolveHiveBeesThreaded(
        "wallet-lock-test", solver_bins, 0, 1, [&] {
            abort_checks.fetch_add(1, std::memory_order_relaxed);
            if (!locked_by_solver.exchange(true, std::memory_order_relaxed)) {
                m_wallet.Lock();
            }
            return m_wallet.IsLocked();
        })};
    BOOST_CHECK(!cancelled_solution);
    BOOST_CHECK(abort_checks.load(std::memory_order_relaxed) > 0);
    BOOST_CHECK(m_wallet.IsLocked());
    BOOST_REQUIRE(m_wallet.Unlock(passphrase));
    std::atomic<bool> submitted{false};
    const auto locked_before_submit{node::SubmitBeeKeeperSolutionIfCurrent(
        tip_hash, tip_height,
        [&] {
            m_wallet.Lock();
            return node::BeeKeeperSubmitSnapshot{
                false, m_wallet.IsBeeKeeperEnabled(), !m_wallet.IsLocked(), tip_hash, tip_height};
        },
        [&] {
            submitted.store(true, std::memory_order_relaxed);
            return true;
        })};
    BOOST_CHECK(!locked_before_submit);
    BOOST_CHECK(!submitted.load(std::memory_order_relaxed));
    BOOST_CHECK(m_wallet.IsLocked());
    BOOST_REQUIRE(m_wallet.Unlock(passphrase));
    maza::BeeKeeperWakeState submission_wake_state;
    BOOST_REQUIRE(submission_wake_state.ShouldAttempt(tip_hash, tip_height));
    std::mutex submission_wake_mutex;
    std::atomic<unsigned int> pause_calls{0};
    std::atomic<unsigned int> process_calls{0};
    std::atomic<unsigned int> queue_lookups{0};
    const auto no_queue{std::shared_ptr<node::LatestTipWakeQueue<int>>{}};
    const auto cancelled_submission{node::ProcessHiveBlockWithActiveTipRetry(
        [&]() -> std::optional<bool> {
            return node::SubmitBeeKeeperSolutionIfCurrent(
                tip_hash, tip_height,
                [&] {
                    return node::BeeKeeperSubmitSnapshot{
                        false, m_wallet.IsBeeKeeperEnabled(), !m_wallet.IsLocked(),
                        tip_hash, tip_height};
                },
                [&] {
                    process_calls.fetch_add(1, std::memory_order_relaxed);
                    return true;
                });
        },
        [&] { return std::make_pair(tip_hash, tip_height); },
        [&] {
            queue_lookups.fetch_add(1, std::memory_order_relaxed);
            return no_queue;
        },
        submission_wake_state, submission_wake_mutex,
        tip_hash, tip_height, 7, std::chrono::milliseconds{1}, true,
        [&] {
            pause_calls.fetch_add(1, std::memory_order_relaxed);
            m_wallet.Lock();
        })};
    BOOST_CHECK(cancelled_submission.cancelled);
    BOOST_CHECK(!cancelled_submission.processed);
    BOOST_CHECK(!cancelled_submission.retry_queued);
    BOOST_CHECK_EQUAL(pause_calls.load(std::memory_order_relaxed), 1U);
    BOOST_CHECK_EQUAL(process_calls.load(std::memory_order_relaxed), 0U);
    BOOST_CHECK_EQUAL(queue_lookups.load(std::memory_order_relaxed), 0U);
    BOOST_REQUIRE(m_wallet.Unlock(passphrase));

    m_wallet.SetBeeKeeperEnabled(false);
    m_wallet.SetBeeKeeperEnabled(true);
    maza::BeeKeeperWakeState unlock_first_state;
    BOOST_REQUIRE(unlock_first_state.ShouldAttempt(tip_hash, tip_height));
    std::mutex unlock_first_mutex;
    unsigned int unlock_first_process_calls{0};
    unsigned int unlock_first_queue_lookups{0};
    const auto unlocked_before_snapshot{node::ProcessHiveBlockWithActiveTipRetry(
        [&]() -> std::optional<bool> {
            return node::SubmitBeeKeeperSolutionIfCurrent(
                tip_hash, tip_height,
                [&] {
                    return node::BeeKeeperSubmitSnapshot{
                        false, m_wallet.IsBeeKeeperEnabled(), !m_wallet.IsLocked(),
                        tip_hash, tip_height};
                },
                [&] { ++unlock_first_process_calls; return true; });
        },
        [&] { return std::make_pair(tip_hash, tip_height); },
        [&] {
            ++unlock_first_queue_lookups;
            return no_queue;
        },
        unlock_first_state, unlock_first_mutex,
        tip_hash, tip_height, 8, std::chrono::milliseconds{1}, true,
        [&] {
            m_wallet.Lock();
            BOOST_CHECK(m_wallet.Unlock(passphrase));
        })};
    BOOST_CHECK(unlocked_before_snapshot.processed);
    BOOST_CHECK(!unlocked_before_snapshot.cancelled);
    BOOST_CHECK_EQUAL(unlock_first_process_calls, 1U);
    BOOST_CHECK_EQUAL(unlock_first_queue_lookups, 0U);

    m_wallet.SetBeeKeeperEnabled(false);
    m_wallet.SetBeeKeeperEnabled(true);
    maza::BeeKeeperWakeState reserve_first_state;
    BOOST_REQUIRE(reserve_first_state.ShouldAttempt(tip_hash, tip_height));
    {
        std::lock_guard lock{m_wallet.m_beekeeper_state_mutex};
        m_wallet.m_beekeeper_wake_state.Reset();
        BOOST_REQUIRE(m_wallet.m_beekeeper_wake_state.ShouldAttempt(tip_hash, tip_height));
    }
    std::mutex reserve_first_mutex;
    bool wallet_retry_reserved{false};
    unsigned int reserve_first_process_calls{0};
    unsigned int reserve_first_queue_lookups{0};
    const auto unlock_after_reservation{node::ProcessHiveBlockWithActiveTipRetry(
        [&]() -> std::optional<bool> {
            const auto result{node::SubmitBeeKeeperSolutionIfCurrent(
                tip_hash, tip_height,
                [&] {
                    return node::BeeKeeperSubmitSnapshot{
                        false, m_wallet.IsBeeKeeperEnabled(), !m_wallet.IsLocked(),
                        tip_hash, tip_height};
                },
                [&] { ++reserve_first_process_calls; return true; })};
            if (!result && m_wallet.IsBeeKeeperEnabled() && m_wallet.IsLocked()) {
                wallet_retry_reserved = m_wallet.ReserveBeeKeeperRetryForTip(tip_hash, tip_height);
            }
            return result;
        },
        [&] { return std::make_pair(tip_hash, tip_height); },
        [&] {
            ++reserve_first_queue_lookups;
            return no_queue;
        },
        reserve_first_state, reserve_first_mutex,
        tip_hash, tip_height, 9, std::chrono::milliseconds{1}, true,
        [&] { m_wallet.Lock(); })};
    BOOST_CHECK(unlock_after_reservation.cancelled);
    BOOST_CHECK(wallet_retry_reserved);
    BOOST_CHECK_EQUAL(reserve_first_process_calls, 0U);
    BOOST_CHECK_EQUAL(reserve_first_queue_lookups, 0U);
    BOOST_REQUIRE(m_wallet.Unlock(passphrase));
    BOOST_CHECK(!m_wallet.ReserveBeeKeeperRetryForTip(tip_hash, tip_height));
    m_wallet.Lock();
}

BOOST_AUTO_TEST_CASE(MazaBeeKeeperCancelledLockReservesOneSameTipWake)
{
    m_wallet.SetBeeKeeperEnabled(false);
    m_wallet.SetBeeKeeperEnabled(true);
    const auto [tip_hash, tip_height]{WITH_LOCK(Assert(m_node.chainman)->GetMutex(),
        return std::make_pair(m_node.chainman->ActiveChain().Tip()->GetBlockHash(),
                              m_node.chainman->ActiveChain().Height()))};

    BOOST_CHECK(!m_wallet.ReserveBeeKeeperRetryForTip(uint256{}, tip_height));
    BOOST_CHECK(!m_wallet.ReserveBeeKeeperRetryForTip(tip_hash, -1));
    BOOST_CHECK(!m_wallet.ReserveBeeKeeperRetryForTip(uint256{uint8_t{1}}, tip_height));
    BOOST_CHECK(!m_wallet.ReserveBeeKeeperRetryForTip(tip_hash, tip_height + 1));
    BOOST_CHECK(m_wallet.ReserveBeeKeeperRetryForTip(tip_hash, tip_height));
    BOOST_CHECK(!m_wallet.ReserveBeeKeeperRetryForTip(tip_hash, tip_height));
    m_wallet.SetBeeKeeperEnabled(false);
    BOOST_CHECK(!m_wallet.ReserveBeeKeeperRetryForTip(tip_hash, tip_height));
    m_wallet.SetBeeKeeperEnabled(true);
    BOOST_CHECK(m_wallet.ReserveBeeKeeperRetryForTip(tip_hash, tip_height));
    BOOST_CHECK(!m_wallet.ReserveBeeKeeperRetryForTip(tip_hash, tip_height));
    BOOST_CHECK(m_wallet.WakeBeeKeeperForTip() != maza::BeeKeeperWakeState::GateResult::READY);
    BOOST_CHECK(!m_wallet.ReserveBeeKeeperRetryForTip(tip_hash, tip_height));
    BOOST_CHECK(!m_wallet.ReserveBeeKeeperRetryForTip(uint256{uint8_t{1}}, tip_height));
    BOOST_CHECK(!m_wallet.ReserveBeeKeeperRetryForTip(tip_hash, tip_height + 1));
    m_wallet.SetBeeKeeperEnabled(false);
}

static CMutableTransaction TestSimpleSpend(const CTransaction& from, uint32_t index, const CKey& key, const CScript& pubkey)
{
    CMutableTransaction mtx;
    mtx.vout.emplace_back(from.vout[index].nValue - DEFAULT_TRANSACTION_MAXFEE, pubkey);
    mtx.vin.push_back({CTxIn{from.GetHash(), index}});
    FillableSigningProvider keystore;
    keystore.AddKey(key);
    std::map<COutPoint, Coin> coins;
    coins[mtx.vin[0].prevout].out = from.vout[index];
    std::map<int, bilingual_str> input_errors;
    BOOST_CHECK(SignTransaction(mtx, &keystore, coins, {.sighash_type = SIGHASH_ALL}, input_errors));
    return mtx;
}

static void AddKey(CWallet& wallet, const CKey& key)
{
    LOCK(wallet.cs_wallet);
    FlatSigningProvider provider;
    std::string error;
    auto descs = Parse("combo(" + EncodeSecret(key) + ")", provider, error, /* require_checksum=*/ false);
    assert(descs.size() == 1);
    auto& desc = descs.at(0);
    WalletDescriptor w_desc(std::move(desc), 0, 0, 1, 1);
    Assert(wallet.AddWalletDescriptor(w_desc, provider, "", false));
}

BOOST_FIXTURE_TEST_CASE(update_non_range_descriptor, TestingSetup)
{
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    {
        LOCK(wallet.cs_wallet);
        wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        auto key{GenerateRandomKey()};
        auto desc_str{"combo(" + EncodeSecret(key) + ")"};
        FlatSigningProvider provider;
        std::string error;
        auto descs{Parse(desc_str, provider, error, /* require_checksum=*/ false)};
        auto& desc{descs.at(0)};
        WalletDescriptor w_desc{std::move(desc), 0, 0, 0, 0};
        BOOST_CHECK(wallet.AddWalletDescriptor(w_desc, provider, "", false));
        // Wallet should update the non-range descriptor successfully
        BOOST_CHECK(wallet.AddWalletDescriptor(w_desc, provider, "", false));
    }
}

BOOST_FIXTURE_TEST_CASE(scan_for_wallet_transactions, TestChain100Setup)
{
    // Cap last block file size, and mine new block in a new block file.
    CBlockIndex* oldTip = WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain().Tip());
    WITH_LOCK(::cs_main, m_node.chainman->m_blockman.GetBlockFileInfo(oldTip->GetBlockPos().nFile)->nSize = MAX_BLOCKFILE_SIZE);
    const CAmount old_reward = m_coinbase_txns.back()->vout.at(0).nValue;
    const CAmount new_reward = CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx.at(0)->vout.at(0).nValue;
    CBlockIndex* newTip = WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain().Tip());

    // Verify ScanForWalletTransactions fails to read an unknown start block.
    {
        CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
        {
            LOCK(wallet.cs_wallet);
            LOCK(Assert(m_node.chainman)->GetMutex());
            wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
            wallet.SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        }
        AddKey(wallet, coinbaseKey);
        WalletRescanReserver reserver(wallet);
        reserver.reserve();
        CWallet::ScanResult result = wallet.ScanForWalletTransactions(/*start_block=*/{}, /*start_height=*/0, /*max_height=*/{}, reserver, /*save_progress=*/false);
        BOOST_CHECK_EQUAL(result.status, CWallet::ScanResult::FAILURE);
        BOOST_CHECK(result.last_failed_block.IsNull());
        BOOST_CHECK(result.last_scanned_block.IsNull());
        BOOST_CHECK(!result.last_scanned_height);
        BOOST_CHECK_EQUAL(GetBalance(wallet).m_mine_immature, 0);
    }

    // Verify ScanForWalletTransactions picks up transactions in both the old
    // and new block files.
    {
        CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
        {
            LOCK(wallet.cs_wallet);
            LOCK(Assert(m_node.chainman)->GetMutex());
            wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
            wallet.SetLastBlockProcessed(newTip->nHeight, newTip->GetBlockHash());
        }
        AddKey(wallet, coinbaseKey);
        WalletRescanReserver reserver(wallet);
        std::chrono::steady_clock::time_point fake_time;
        reserver.setNow([&] { fake_time += 60s; return fake_time; });
        reserver.reserve();

        {
            CBlockLocator locator;
            BOOST_CHECK(WalletBatch{wallet.GetDatabase()}.ReadBestBlock(locator));
            BOOST_REQUIRE(!locator.IsNull());
            BOOST_CHECK(locator.vHave.front() == newTip->GetBlockHash());
        }

        CWallet::ScanResult result = wallet.ScanForWalletTransactions(/*start_block=*/oldTip->GetBlockHash(), /*start_height=*/oldTip->nHeight, /*max_height=*/{}, reserver, /*save_progress=*/true);
        BOOST_CHECK_EQUAL(result.status, CWallet::ScanResult::SUCCESS);
        BOOST_CHECK(result.last_failed_block.IsNull());
        BOOST_CHECK_EQUAL(result.last_scanned_block, newTip->GetBlockHash());
        BOOST_CHECK_EQUAL(*result.last_scanned_height, newTip->nHeight);
        BOOST_CHECK_EQUAL(GetBalance(wallet).m_mine_immature, old_reward + new_reward);

        {
            CBlockLocator locator;
            BOOST_CHECK(WalletBatch{wallet.GetDatabase()}.ReadBestBlock(locator));
            BOOST_REQUIRE(!locator.IsNull());
            BOOST_CHECK(locator.vHave.front() == newTip->GetBlockHash());
        }
    }

    // Prune the older block file.
    int file_number;
    {
        LOCK(cs_main);
        file_number = oldTip->GetBlockPos().nFile;
        Assert(m_node.chainman)->m_blockman.PruneOneBlockFile(file_number);
    }
    m_node.chainman->m_blockman.UnlinkPrunedFiles({file_number});

    // Verify ScanForWalletTransactions only picks transactions in the new block
    // file.
    {
        CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
        {
            LOCK(wallet.cs_wallet);
            LOCK(Assert(m_node.chainman)->GetMutex());
            wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
            wallet.SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        }
        AddKey(wallet, coinbaseKey);
        WalletRescanReserver reserver(wallet);
        reserver.reserve();
        CWallet::ScanResult result = wallet.ScanForWalletTransactions(/*start_block=*/oldTip->GetBlockHash(), /*start_height=*/oldTip->nHeight, /*max_height=*/{}, reserver, /*save_progress=*/false);
        BOOST_CHECK_EQUAL(result.status, CWallet::ScanResult::FAILURE);
        BOOST_CHECK_EQUAL(result.last_failed_block, oldTip->GetBlockHash());
        BOOST_CHECK_EQUAL(result.last_scanned_block, newTip->GetBlockHash());
        BOOST_CHECK_EQUAL(*result.last_scanned_height, newTip->nHeight);
        BOOST_CHECK_EQUAL(GetBalance(wallet).m_mine_immature, new_reward);
    }

    // Prune the remaining block file.
    {
        LOCK(cs_main);
        file_number = newTip->GetBlockPos().nFile;
        Assert(m_node.chainman)->m_blockman.PruneOneBlockFile(file_number);
    }
    m_node.chainman->m_blockman.UnlinkPrunedFiles({file_number});

    // Verify ScanForWalletTransactions scans no blocks.
    {
        CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
        {
            LOCK(wallet.cs_wallet);
            LOCK(Assert(m_node.chainman)->GetMutex());
            wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
            wallet.SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        }
        AddKey(wallet, coinbaseKey);
        WalletRescanReserver reserver(wallet);
        reserver.reserve();
        CWallet::ScanResult result = wallet.ScanForWalletTransactions(/*start_block=*/oldTip->GetBlockHash(), /*start_height=*/oldTip->nHeight, /*max_height=*/{}, reserver, /*save_progress=*/false);
        BOOST_CHECK_EQUAL(result.status, CWallet::ScanResult::FAILURE);
        BOOST_CHECK_EQUAL(result.last_failed_block, newTip->GetBlockHash());
        BOOST_CHECK(result.last_scanned_block.IsNull());
        BOOST_CHECK(!result.last_scanned_height);
        BOOST_CHECK_EQUAL(GetBalance(wallet).m_mine_immature, 0);
    }
}

BOOST_FIXTURE_TEST_CASE(scan_for_wallet_transactions_abort, TestChain100Setup)
{
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    uint256 genesis_hash;
    {
        LOCK(wallet.cs_wallet);
        LOCK(Assert(m_node.chainman)->GetMutex());
        wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        wallet.SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        genesis_hash = m_node.chainman->ActiveChain().Genesis()->GetBlockHash();
    }

    // An abort requested while no rescan is held is stale and must
    // not cancel a later scan.
    wallet.AbortRescan();
    WalletRescanReserver reserver(wallet);
    BOOST_CHECK(reserver.reserve());
    BOOST_CHECK(!wallet.IsAbortingRescan());

    // An abort requested after the reservation but before the scan starts
    // (e.g. while importdescriptors is still deriving keys) must cancel the
    // scan.
    wallet.AbortRescan();
    CWallet::ScanResult result = wallet.ScanForWalletTransactions(genesis_hash, /*start_height=*/0, /*max_height=*/{}, reserver, /*save_progress=*/false);
    BOOST_CHECK_EQUAL(result.status, CWallet::ScanResult::USER_ABORT);
    BOOST_CHECK(result.last_scanned_block.IsNull());
    BOOST_CHECK(!result.last_scanned_height);
    BOOST_CHECK(result.last_failed_block.IsNull());
}

// This test verifies that wallet settings can be added and removed
// concurrently, ensuring no race conditions occur during either process.
BOOST_FIXTURE_TEST_CASE(write_wallet_settings_concurrently, TestingSetup)
{
    auto chain = m_node.chain.get();
    const auto NUM_WALLETS{5};

    // Since we're counting the number of wallets, ensure we start without any.
    BOOST_REQUIRE(chain->getRwSetting("wallet").isNull());

    const auto& check_concurrent_wallet = [&](const auto& settings_function, int num_expected_wallets) {
        std::vector<std::thread> threads;
        threads.reserve(NUM_WALLETS);
        for (auto i{0}; i < NUM_WALLETS; ++i) threads.emplace_back(settings_function, i);
        for (auto& t : threads) t.join();

        auto wallets = chain->getRwSetting("wallet");
        BOOST_CHECK_EQUAL(wallets.getValues().size(), num_expected_wallets);
    };

    // Add NUM_WALLETS wallets concurrently, ensure we end up with NUM_WALLETS stored.
    check_concurrent_wallet([&chain](int i) {
        Assert(AddWalletSetting(*chain, strprintf("wallet_%d", i)));
    },
                            /*num_expected_wallets=*/NUM_WALLETS);

    // Remove NUM_WALLETS wallets concurrently, ensure we end up with 0 wallets.
    check_concurrent_wallet([&chain](int i) {
        Assert(RemoveWalletSetting(*chain, strprintf("wallet_%d", i)));
    },
                            /*num_expected_wallets=*/0);
}

static int64_t AddTx(ChainstateManager& chainman, CWallet& wallet, uint32_t lockTime, std::chrono::seconds mock_time, int64_t blockTime)
{
    CMutableTransaction tx;
    TxState state = TxStateInactive{};
    tx.nLockTime = lockTime;
    FakeNodeClock clock{mock_time};
    CBlockIndex* block = nullptr;
    if (blockTime > 0) {
        LOCK(cs_main);
        auto inserted = chainman.BlockIndex().emplace(std::piecewise_construct, std::make_tuple(GetRandHash()), std::make_tuple());
        assert(inserted.second);
        const uint256& hash = inserted.first->first;
        block = &inserted.first->second;
        block->nTime = blockTime;
        block->phashBlock = &hash;
        state = TxStateConfirmed{hash, block->nHeight, /*index=*/0};
    }
    return wallet.AddToWallet(MakeTransactionRef(tx), state, [&](CWalletTx& wtx, bool /* new_tx */) {
        // Assign wtx.m_state to simplify test and avoid the need to simulate
        // reorg events. Without this, AddToWallet asserts false when the same
        // transaction is confirmed in different blocks.
        wtx.m_state = state;
        return true;
    })->nTimeSmart;
}

// Simple test to verify assignment of CWalletTx::nSmartTime value. Could be
// expanded to cover more corner cases of smart time logic.
BOOST_AUTO_TEST_CASE(ComputeTimeSmart)
{
    // New transaction should use clock time if lower than block time.
    BOOST_CHECK_EQUAL(AddTx(*m_node.chainman, m_wallet, 1, 100s, 120), 100);

    // Test that updating existing transaction does not change smart time.
    BOOST_CHECK_EQUAL(AddTx(*m_node.chainman, m_wallet, 1, 200s, 220), 100);

    // New transaction should use clock time if there's no block time.
    BOOST_CHECK_EQUAL(AddTx(*m_node.chainman, m_wallet, 2, 300s, 0), 300);

    // New transaction should use block time if lower than clock time.
    BOOST_CHECK_EQUAL(AddTx(*m_node.chainman, m_wallet, 3, 420s, 400), 400);

    // New transaction should use latest entry time if higher than
    // min(block time, clock time).
    BOOST_CHECK_EQUAL(AddTx(*m_node.chainman, m_wallet, 4, 500s, 390), 400);

    // If there are future entries, new transaction should use time of the
    // newest entry that is no more than 300 seconds ahead of the clock time.
    BOOST_CHECK_EQUAL(AddTx(*m_node.chainman, m_wallet, 5, 50s, 600), 300);
}

void TestLoadWallet(const std::string& name, DatabaseFormat format, std::function<void(std::shared_ptr<CWallet>)> f)
{
    node::NodeContext node;
    auto chain{interfaces::MakeChain(node)};
    DatabaseOptions options;
    options.require_format = format;
    DatabaseStatus status;
    bilingual_str error;
    std::vector<bilingual_str> warnings;
    auto database{MakeWalletDatabase(name, options, status, error)};
    auto wallet{std::make_shared<CWallet>(chain.get(), "", std::move(database))};
    BOOST_CHECK_EQUAL(wallet->PopulateWalletFromDB(error, warnings), DBErrors::LOAD_OK);
    WITH_LOCK(wallet->cs_wallet, f(wallet));
}

BOOST_FIXTURE_TEST_CASE(MazaBeeKeeperDisabledFlagPersistsAcrossWalletReload, TestingSetup)
{
    for (const DatabaseFormat format : DATABASE_FORMATS) {
        const std::string name{strprintf("maza-beekeeper-disabled-reload-%i", format)};
        TestLoadWallet(name, format, [](std::shared_ptr<CWallet> loaded) EXCLUSIVE_LOCKS_REQUIRED(loaded->cs_wallet) {
            loaded->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
            loaded->SetBeeKeeperEnabled(false);
            BOOST_CHECK(loaded->IsWalletFlagSet(WALLET_FLAG_BEEKEEPER_DISABLED));
            BOOST_CHECK(!loaded->IsBeeKeeperEnabled());
        });
        TestLoadWallet(name, format, [](std::shared_ptr<CWallet> loaded) EXCLUSIVE_LOCKS_REQUIRED(loaded->cs_wallet) {
            BOOST_CHECK(loaded->IsWalletFlagSet(WALLET_FLAG_BEEKEEPER_DISABLED));
            BOOST_CHECK(!loaded->IsBeeKeeperEnabled());
            BOOST_CHECK_EQUAL(static_cast<int>(loaded->WakeBeeKeeperForTip()),
                              static_cast<int>(maza::BeeKeeperWakeState::GateResult::DISABLED));
        });
        TestLoadWallet(name, format, [](std::shared_ptr<CWallet> loaded) EXCLUSIVE_LOCKS_REQUIRED(loaded->cs_wallet) {
            loaded->SetBeeKeeperEnabled(true);
            BOOST_CHECK(!loaded->IsWalletFlagSet(WALLET_FLAG_BEEKEEPER_DISABLED));
            BOOST_CHECK(loaded->IsBeeKeeperEnabled());
        });
        TestLoadWallet(name, format, [](std::shared_ptr<CWallet> loaded) EXCLUSIVE_LOCKS_REQUIRED(loaded->cs_wallet) {
            BOOST_CHECK(!loaded->IsWalletFlagSet(WALLET_FLAG_BEEKEEPER_DISABLED));
            BOOST_CHECK(loaded->IsBeeKeeperEnabled());
        });
    }
}

BOOST_FIXTURE_TEST_CASE(LoadReceiveRequests, TestingSetup)
{
    for (DatabaseFormat format : DATABASE_FORMATS) {
        const std::string name{strprintf("receive-requests-%i", format)};
        TestLoadWallet(name, format, [](std::shared_ptr<CWallet> wallet) EXCLUSIVE_LOCKS_REQUIRED(wallet->cs_wallet) {
            BOOST_CHECK(!wallet->IsAddressPreviouslySpent(PKHash()));
            WalletBatch batch{wallet->GetDatabase()};
            BOOST_CHECK(batch.WriteAddressPreviouslySpent(PKHash(), true));
            BOOST_CHECK(batch.WriteAddressPreviouslySpent(ScriptHash(), true));
            BOOST_CHECK(wallet->SetAddressReceiveRequest(batch, PKHash(), "0", "val_rr00"));
            BOOST_CHECK(wallet->EraseAddressReceiveRequest(batch, PKHash(), "0"));
            BOOST_CHECK(wallet->SetAddressReceiveRequest(batch, PKHash(), "1", "val_rr10"));
            BOOST_CHECK(wallet->SetAddressReceiveRequest(batch, PKHash(), "1", "val_rr11"));
            BOOST_CHECK(wallet->SetAddressReceiveRequest(batch, ScriptHash(), "2", "val_rr20"));
        });
        TestLoadWallet(name, format, [](std::shared_ptr<CWallet> wallet) EXCLUSIVE_LOCKS_REQUIRED(wallet->cs_wallet) {
            BOOST_CHECK(wallet->IsAddressPreviouslySpent(PKHash()));
            BOOST_CHECK(wallet->IsAddressPreviouslySpent(ScriptHash()));
            auto requests = wallet->GetAddressReceiveRequests();
            auto erequests = {"val_rr11", "val_rr20"};
            BOOST_CHECK_EQUAL_COLLECTIONS(requests.begin(), requests.end(), std::begin(erequests), std::end(erequests));
            RunWithinTxn(wallet->GetDatabase(), /*process_desc=*/"test", [](WalletBatch& batch){
                BOOST_CHECK(batch.WriteAddressPreviouslySpent(PKHash(), false));
                BOOST_CHECK(batch.EraseAddressData(ScriptHash()));
                return true;
            });
        });
        TestLoadWallet(name, format, [](std::shared_ptr<CWallet> wallet) EXCLUSIVE_LOCKS_REQUIRED(wallet->cs_wallet) {
            BOOST_CHECK(!wallet->IsAddressPreviouslySpent(PKHash()));
            BOOST_CHECK(!wallet->IsAddressPreviouslySpent(ScriptHash()));
            auto requests = wallet->GetAddressReceiveRequests();
            auto erequests = {"val_rr11"};
            BOOST_CHECK_EQUAL_COLLECTIONS(requests.begin(), requests.end(), std::begin(erequests), std::end(erequests));
        });
    }
}

class ListCoinsTestingSetup : public TestChain100Setup
{
public:
    ListCoinsTestingSetup()
    {
        CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
        wallet = CreateSyncedWallet(*m_node.chain, WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()), coinbaseKey);
    }

    ~ListCoinsTestingSetup()
    {
        wallet.reset();
    }

    CWalletTx& AddTx(CRecipient recipient, std::optional<int> change_pos = std::nullopt)
    {
        return AddTxWithRecipients({recipient}, change_pos);
    }

    CWalletTx& AddTxWithRecipients(std::vector<CRecipient> recipients, std::optional<int> change_pos = std::nullopt)
    {
        CTransactionRef tx;
        CCoinControl dummy;
        {
            auto res = CreateTransaction(*wallet, recipients, change_pos, dummy);
            BOOST_REQUIRE_MESSAGE(res, util::ErrorString(res).original);
            tx = res->tx;
        }
        wallet->CommitTransaction(tx);
        CMutableTransaction blocktx;
        {
            LOCK(wallet->cs_wallet);
            blocktx = CMutableTransaction(*wallet->mapWallet.at(tx->GetHash()).GetTx());
        }
        CreateAndProcessBlock({CMutableTransaction(blocktx)}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));

        LOCK(wallet->cs_wallet);
        LOCK(Assert(m_node.chainman)->GetMutex());
        wallet->SetLastBlockProcessed(wallet->GetLastBlockHeight() + 1, m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        auto it = wallet->mapWallet.find(tx->GetHash());
        BOOST_CHECK(it != wallet->mapWallet.end());
        it->second.m_state = TxStateConfirmed{m_node.chainman->ActiveChain().Tip()->GetBlockHash(), m_node.chainman->ActiveChain().Height(), /*index=*/1};
        return it->second;
    }

    std::unique_ptr<CWallet> wallet;
};

BOOST_FIXTURE_TEST_CASE(ListCoinsTest, ListCoinsTestingSetup)
{
    std::string coinbaseAddress = coinbaseKey.GetPubKey().GetID().ToString();

    // Confirm ListCoins initially returns 1 coin grouped under coinbaseKey
    // address.
    std::map<CTxDestination, std::vector<COutput>> list;
    {
        LOCK(wallet->cs_wallet);
        list = ListCoins(*wallet);
    }
    BOOST_CHECK_EQUAL(list.size(), 1U);
    BOOST_CHECK_EQUAL(std::get<PKHash>(list.begin()->first).ToString(), coinbaseAddress);
    BOOST_CHECK_EQUAL(list.begin()->second.size(), 1U);

    // Check initial balance from one mature coinbase transaction.
    BOOST_CHECK_EQUAL(m_coinbase_txns.front()->vout.at(0).nValue, WITH_LOCK(wallet->cs_wallet, return AvailableCoins(*wallet).GetTotalAmount()));

    // Add a transaction creating a change address, and confirm ListCoins still
    // returns the coin associated with the change address underneath the
    // coinbaseKey pubkey, even though the change address has a different
    // pubkey.
    AddTx(CRecipient{PubKeyDestination{{}}, 1 * COIN, /*subtract_fee=*/false});
    {
        LOCK(wallet->cs_wallet);
        list = ListCoins(*wallet);
    }
    BOOST_CHECK_EQUAL(list.size(), 1U);
    BOOST_CHECK_EQUAL(std::get<PKHash>(list.begin()->first).ToString(), coinbaseAddress);
    BOOST_CHECK_EQUAL(list.begin()->second.size(), 2U);

    // Lock both coins. Confirm number of available coins drops to 0.
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_EQUAL(AvailableCoins(*wallet).Size(), 2U);
    }
    for (const auto& group : list) {
        for (const auto& coin : group.second) {
            LOCK(wallet->cs_wallet);
            wallet->LockCoin(coin.outpoint, /*persist=*/false);
        }
    }
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_EQUAL(AvailableCoins(*wallet).Size(), 0U);
    }
    // Confirm ListCoins still returns same result as before, despite coins
    // being locked.
    {
        LOCK(wallet->cs_wallet);
        list = ListCoins(*wallet);
    }
    BOOST_CHECK_EQUAL(list.size(), 1U);
    BOOST_CHECK_EQUAL(std::get<PKHash>(list.begin()->first).ToString(), coinbaseAddress);
    BOOST_CHECK_EQUAL(list.begin()->second.size(), 2U);
}

BOOST_FIXTURE_TEST_CASE(MazaHiveCustomRecipientTest, ListCoinsTestingSetup)
{
    CScript honey_script;
    honey_script << OP_DUP << OP_HASH160;
    honey_script << std::vector<unsigned char>(20, 0x01) << OP_EQUALVERIFY << OP_CHECKSIG;
    CScript creation_script;
    creation_script << OP_DUP << OP_HASH160 << std::vector<unsigned char>(20, 0x02)
                    << OP_EQUALVERIFY << OP_CHECKSIG;
    const auto bct_script{maza::BuildBctHoneyScript(creation_script, honey_script)};
    BOOST_REQUIRE(bct_script);

    const CAmount amount{10 * COIN};
    CWalletTx& wtx = AddTx(CRecipient{CNoDestination{}, amount, false, *bct_script});
    bool found_bct{false};
    for (const auto& output : wtx.GetTx()->vout) {
        if (output.scriptPubKey == *bct_script) {
            BOOST_CHECK_EQUAL(output.nValue, amount);
            found_bct = true;
        }
    }
    BOOST_CHECK(found_bct);
}

BOOST_FIXTURE_TEST_CASE(MazaHiveWalletPayoutScriptTest, ListCoinsTestingSetup)
{
    const auto destination{Assert(wallet->GetNewDestination(OutputType::LEGACY, "hive-payout"))};
    const auto payout_script{wallet->GetHivePayoutScript(*destination)};
    BOOST_REQUIRE(payout_script);

    std::vector<std::vector<unsigned char>> solutions;
    BOOST_CHECK_EQUAL(Solver(*payout_script, solutions), TxoutType::PUBKEYHASH);

    const auto foreign{PKHash{uint160{std::vector<unsigned char>(20, 0x42)}}};
    BOOST_CHECK(!wallet->GetHivePayoutScript(foreign));
}

BOOST_FIXTURE_TEST_CASE(MazaCreateBeesCostValidation, ListCoinsTestingSetup)
{
    const auto& hive{Assert(m_node.chainman)->GetParams().GetConsensus().maza.hive_gate};

    const auto invalid_count{CalculateHiveBctCost(hive, /*height=*/100, /*bee_count=*/0, /*contribute=*/true)};
    BOOST_CHECK(!invalid_count);
    BOOST_CHECK_EQUAL(util::ErrorString(invalid_count).original, "bee_count must be positive");

    const auto invalid_height{CalculateHiveBctCost(hive, /*height=*/-1, /*bee_count=*/1, /*contribute=*/false)};
    BOOST_CHECK(!invalid_height);
    BOOST_CHECK_EQUAL(util::ErrorString(invalid_height).original, "BCT cost is undefined at this height");

    auto expensive_hive{hive};
    expensive_hive.bee_min_cost = 2 * COIN;
    const auto too_many{CalculateHiveBctCost(expensive_hive, /*height=*/100,
                                             std::numeric_limits<int>::max(), /*contribute=*/false)};
    BOOST_CHECK(!too_many);
    BOOST_CHECK_EQUAL(util::ErrorString(too_many).original, "bee_count is too large");

    auto invalid_contribution{hive};
    invalid_contribution.contribution_factor = 1;
    const auto invalid_factor{CalculateHiveBctCost(invalid_contribution, /*height=*/100, /*bee_count=*/1, /*contribute=*/true)};
    BOOST_CHECK(!invalid_factor);
    BOOST_CHECK_EQUAL(util::ErrorString(invalid_factor).original, "Invalid Hive contribution factor");
}

BOOST_FIXTURE_TEST_CASE(MazaCreateBeesCostUsesExactLegacyContribution, ListCoinsTestingSetup)
{
    const auto& hive{Assert(m_node.chainman)->GetParams().GetConsensus().maza.hive_gate};
    const auto cost{CalculateHiveBctCost(hive, /*height=*/100, /*bee_count=*/1, /*contribute=*/true)};
    BOOST_REQUIRE(cost);
    const CAmount donation{maza::LegacyHiveContribution(*cost, hive.contribution_factor)};
    const auto values{HiveBctOutputsForCost(*cost, /*contribute=*/true, hive.contribution_factor)};
    BOOST_REQUIRE(values);
    BOOST_CHECK_EQUAL(values->Total(), *cost);
    BOOST_CHECK_EQUAL(values->contribution, donation);
    BOOST_CHECK_GT(donation, 0);
    BOOST_CHECK_GT(values->bct, 0);
    BOOST_CHECK_EQUAL(*cost, std::max(hive.bee_min_cost,
                                      std::max(COIN, 1000 * COIN >>
                                          ((100 - (hive.bee_min_difficulty ? 10 : 100000)) /
                                           hive.bee_halving_interval)) / hive.bee_cost_factor));
}

BOOST_FIXTURE_TEST_CASE(MazaCreateBeesCostSupportsMazaMoneyRange, ListCoinsTestingSetup)
{
    const auto& hive{Assert(m_node.chainman)->GetParams().GetConsensus().maza.hive_gate};
    const CAmount large_gross{30'000'000 * COIN};

    const auto outputs{HiveBctOutputsForCost(large_gross, /*contribute=*/true, hive.contribution_factor)};
    BOOST_CHECK(outputs);
    if (outputs) {
        BOOST_CHECK_GT(outputs->bct, MAX_MONEY);
        BOOST_CHECK_EQUAL(outputs->Total(), large_gross);
    }

    const auto funding{HiveBctRequiredFunding(large_gross, COIN)};
    BOOST_CHECK(funding);
    if (funding) BOOST_CHECK_EQUAL(*funding, large_gross + COIN);
    const auto max_outputs{HiveBctOutputsForCost(maza::MAX_OUTPUT_TOTAL, /*contribute=*/true,
                                                 hive.contribution_factor)};
    BOOST_REQUIRE(max_outputs);
    BOOST_CHECK_EQUAL(max_outputs->Total(), maza::MAX_OUTPUT_TOTAL);
    BOOST_CHECK(maza::MazaMoneyRange(max_outputs->bct));
    BOOST_CHECK(maza::MazaMoneyRange(max_outputs->contribution));
    const auto max_funding{HiveBctRequiredFunding(maza::MAX_OUTPUT_TOTAL - 1, 1)};
    BOOST_REQUIRE(max_funding);
    BOOST_CHECK_EQUAL(*max_funding, maza::MAX_OUTPUT_TOTAL);
    BOOST_CHECK(!HiveBctRequiredFunding(maza::MAX_OUTPUT_TOTAL, 1));
    BOOST_CHECK(!HiveBctOutputsForCost(maza::MAX_OUTPUT_TOTAL + 1, /*contribute=*/false,
                                       hive.contribution_factor));

    auto expensive_hive{hive};
    expensive_hive.bee_min_cost = 2 * COIN;
    const auto cost{CalculateHiveBctCost(expensive_hive, /*height=*/100,
                                         /*bee_count=*/20'000'000, /*contribute=*/true)};
    BOOST_CHECK(cost);
    if (cost) {
        BOOST_CHECK_GT(*cost, MAX_MONEY);
        BOOST_CHECK_LE(*cost, maza::MAX_OUTPUT_TOTAL);
    }
}

BOOST_FIXTURE_TEST_CASE(MazaCreateBeesUsesParentCostAtSubsidyBoundary, ListCoinsTestingSetup)
{
    auto& chainman{*Assert(m_node.chainman)};
    auto& hive{const_cast<Consensus::Params&>(chainman.GetConsensus()).maza.hive_gate};
    const int original_interval{hive.bee_halving_interval};
    const CAmount original_minimum_cost{hive.bee_min_cost};
    struct RestoreCostParams {
        Consensus::Params::Maza::HiveGate& hive;
        int interval;
        CAmount minimum_cost;
        ~RestoreCostParams()
        {
            hive.bee_halving_interval = interval;
            hive.bee_min_cost = minimum_cost;
        }
    } restore{hive, original_interval, original_minimum_cost};

    const int tip_height{chainman.ActiveChain().Height()};
    const int drop_height{hive.bee_min_difficulty ? 10 : 100000};
    BOOST_REQUIRE_GT(tip_height, drop_height);
    hive.bee_halving_interval = tip_height + 1 - drop_height;
    hive.bee_min_cost = 1;
    const auto parent_cost{CalculateHiveBctCost(hive, tip_height, 1, false)};
    const auto inclusion_cost{CalculateHiveBctCost(hive, tip_height + 1, 1, false)};
    BOOST_REQUIRE(parent_cost);
    BOOST_REQUIRE(inclusion_cost);
    BOOST_REQUIRE_NE(*parent_cost, *inclusion_cost);

    WalletContext context;
    context.chain = m_node.chain.get();
    context.args = Assert(m_node.args);
    const std::shared_ptr<CWallet> wallet_ref{wallet.get(), [](CWallet*) {}};
    auto wallet_interface{interfaces::MakeWallet(context, wallet_ref)};
    const auto created{wallet_interface->createHiveBct(
        1, /*community_contribution=*/false, std::nullopt, std::nullopt)};
    BOOST_REQUIRE_MESSAGE(created, util::ErrorString(created).original);
    BOOST_REQUIRE(!(*created)->vout.empty());
    BOOST_CHECK_EQUAL((*created)->vout[0].nValue, *parent_cost);
}

BOOST_FIXTURE_TEST_CASE(MazaWalletBalanceAggregatesAboveBitcoinMoneyLimit, ListCoinsTestingSetup)
{
    auto& chainman{*Assert(m_node.chainman)};
    auto& consensus{const_cast<Consensus::Params&>(chainman.GetConsensus())};
    BOOST_REQUIRE_EQUAL(consensus.max_money, maza::MAX_OUTPUT_TOTAL);
    const auto destination{*Assert(wallet->GetNewDestination(OutputType::LEGACY, "maza-balance"))};
    const CAmount baseline{GetBalance(*wallet).m_mine_trusted};
    COutPoint spendable_outpoint;
    for (const auto nonce : {uint8_t{3}, uint8_t{4}}) {
        CMutableTransaction tx;
        tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{nonce}), 0});
        tx.vout.emplace_back(30'000'000 * COIN, GetScriptForDestination(destination));
        const auto tx_ref{MakeTransactionRef(std::move(tx))};
        if (nonce == 3) spendable_outpoint = COutPoint{tx_ref->GetHash(), 0};
        {
            LOCK(cs_main);
            chainman.ActiveChainstate().CoinsTip().AddCoin(
                COutPoint{tx_ref->GetHash(), 0},
                Coin{tx_ref->vout[0], chainman.ActiveChain().Height(), /*coinbase=*/false}, false);
        }
        wallet->AddToWallet(tx_ref, TxStateConfirmed{chainman.ActiveChain().Tip()->GetBlockHash(),
                                                      chainman.ActiveChain().Height(), 1});
    }
    const auto total{GetBalance(*wallet).m_mine_trusted};
    BOOST_CHECK_EQUAL(total - baseline, 60'000'000 * COIN);
    BOOST_CHECK_GT(total, MAX_MONEY);
    BOOST_CHECK_LE(total, consensus.max_money);
    const auto address_balances{GetAddressBalances(*wallet)};
    BOOST_REQUIRE(address_balances.contains(destination));
    BOOST_CHECK_EQUAL(address_balances.at(destination), 60'000'000 * COIN);

    WalletContext interface_context;
    interface_context.chain = m_node.chain.get();
    interface_context.args = Assert(m_node.args);
    auto wallet_interface{interfaces::MakeWallet(
        interface_context, std::shared_ptr<CWallet>{wallet.get(), [](CWallet*) {}})};
    CCoinControl selected_coin_control;
    selected_coin_control.Select(spendable_outpoint);
    selected_coin_control.m_allow_other_inputs = false;
    BOOST_CHECK_EQUAL(wallet_interface->getAvailableBalance(selected_coin_control), 30'000'000 * COIN);
    CCoinControl all_available_coin_control;
    all_available_coin_control.m_allow_other_inputs = true;
    BOOST_CHECK_EQUAL(wallet_interface->getAvailableBalance(all_available_coin_control), baseline + 60'000'000 * COIN);

    const CKey watch_only_key{GenerateRandomKey()};
    const CScript watch_only_script{GetScriptForDestination(PKHash{watch_only_key.GetPubKey().GetID()})};
    FlatSigningProvider watch_only_provider;
    std::string watch_only_error;
    auto watch_only_descriptors{Parse("raw(" + HexStr(watch_only_script) + ")",
                                      watch_only_provider, watch_only_error,
                                      /*require_checksum=*/false)};
    BOOST_REQUIRE_EQUAL(watch_only_descriptors.size(), 1U);
    {
        LOCK(wallet->cs_wallet);
        wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        WalletDescriptor watch_only_descriptor{std::move(watch_only_descriptors.front()), 0, 0, 0, 0};
        BOOST_REQUIRE(wallet->AddWalletDescriptor(watch_only_descriptor, watch_only_provider, "", false));
    }
    CMutableTransaction watch_only_tx;
    watch_only_tx.nLockTime = 9469;
    watch_only_tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{7}), 0});
    watch_only_tx.vout.emplace_back(11'000'000 * COIN, watch_only_script);
    const auto watch_only_ref{MakeTransactionRef(std::move(watch_only_tx))};
    const COutPoint watch_only_outpoint{watch_only_ref->GetHash(), 0};
    {
        LOCK(cs_main);
        chainman.ActiveChainstate().CoinsTip().AddCoin(
            watch_only_outpoint,
            Coin{watch_only_ref->vout[0], chainman.ActiveChain().Height(), /*coinbase=*/false}, false);
    }
    wallet->AddToWallet(watch_only_ref, TxStateConfirmed{
        chainman.ActiveChain().Tip()->GetBlockHash(), chainman.ActiveChain().Height(), 1});
    const auto with_watch_only{GetBalance(*wallet)};
    BOOST_CHECK_EQUAL(with_watch_only.m_mine_trusted, baseline + 60'000'000 * COIN);
    const auto watch_only_address_balances{GetAddressBalances(*wallet)};
    CTxDestination watch_only_destination;
    BOOST_REQUIRE(ExtractDestination(watch_only_script, watch_only_destination));
    BOOST_REQUIRE(watch_only_address_balances.contains(watch_only_destination));
    BOOST_CHECK_EQUAL(watch_only_address_balances.at(watch_only_destination), 11'000'000 * COIN);

    const CKey watch_only_external_key{GenerateRandomKey()};
    CMutableTransaction watch_only_external_parent;
    watch_only_external_parent.nLockTime = 9468;
    watch_only_external_parent.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{8}), 0});
    watch_only_external_parent.vout.emplace_back(
        8'000'000 * COIN, GetScriptForRawPubKey(watch_only_external_key.GetPubKey()));
    const CTransactionRef watch_only_external_parent_ref{
        MakeTransactionRef(std::move(watch_only_external_parent))};
    const auto watch_parent_height{chainman.ActiveChain().Height()};
    {
        LOCK(cs_main);
        chainman.ActiveChainstate().CoinsTip().AddCoin(
            COutPoint{watch_only_external_parent_ref->GetHash(), 0},
            Coin{watch_only_external_parent_ref->vout[0], watch_parent_height, /*coinbase=*/false}, false);
    }
    const auto watch_only_pending_tx{CreateValidMempoolTransaction(
        watch_only_external_parent_ref, 0, watch_parent_height, watch_only_external_key,
        watch_only_script, 4'000'000 * COIN)};
    const CTransactionRef watch_only_pending_ref{MakeTransactionRef(watch_only_pending_tx)};
    BOOST_REQUIRE(WITH_LOCK(m_node.mempool->cs,
        return m_node.mempool->GetIter(watch_only_pending_ref->GetHash()).has_value()));
    wallet->AddToWallet(watch_only_pending_ref, TxStateInMempool{});
    const auto with_watch_only_pending{GetBalance(*wallet)};
    BOOST_CHECK_EQUAL(with_watch_only_pending.m_mine_trusted, baseline + 60'000'000 * COIN);
    BOOST_CHECK_EQUAL(with_watch_only_pending.m_mine_untrusted_pending, 0);
    const auto watch_only_pending_addresses{GetAddressBalances(*wallet)};
    BOOST_REQUIRE(watch_only_pending_addresses.contains(watch_only_destination));
    BOOST_CHECK_EQUAL(watch_only_pending_addresses.at(watch_only_destination), 11'000'000 * COIN);

    CMutableTransaction nonmempool_watch_spend;
    nonmempool_watch_spend.nLockTime = 9467;
    nonmempool_watch_spend.vin.emplace_back(watch_only_outpoint);
    wallet->AddToWallet(MakeTransactionRef(std::move(nonmempool_watch_spend)), TxStateInactive{});
    const auto with_nonmempool_watch_spend{GetBalance(
        *wallet, /*min_depth=*/0, /*avoid_reuse=*/true, /*include_nonmempool=*/true)};
    BOOST_CHECK_EQUAL(with_nonmempool_watch_spend.m_mine_nonmempool, 0);

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.args = Assert(m_node.args);
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet.get(), [](CWallet*) {});
    }
    const auto rpc_commands{GetWalletRPCCommands()};
    const auto getbalances_command{std::find_if(rpc_commands.begin(), rpc_commands.end(),
        [](const CRPCCommand& command) { return command.name == "getbalances"; })};
    BOOST_REQUIRE(getbalances_command != rpc_commands.end());
    JSONRPCRequest getbalances_request;
    getbalances_request.context = &rpc_context;
    getbalances_request.strMethod = "getbalances";
    getbalances_request.params = UniValue(UniValue::VARR);
    UniValue getbalances_result;
    BOOST_REQUIRE(getbalances_command->actor(getbalances_request, getbalances_result, true));
    const auto mine_balances{getbalances_result.find_value("mine")};
    BOOST_CHECK_EQUAL(AmountFromValue(mine_balances.find_value("trusted")),
                      baseline + 60'000'000 * COIN);
    BOOST_CHECK_EQUAL(AmountFromValue(mine_balances.find_value("untrusted_pending")), 0);
    BOOST_CHECK_EQUAL(AmountFromValue(mine_balances.find_value("nonmempool")), 0);
    const auto getbalance_command{std::find_if(rpc_commands.begin(), rpc_commands.end(),
        [](const CRPCCommand& command) { return command.name == "getbalance"; })};
    BOOST_REQUIRE(getbalance_command != rpc_commands.end());
    JSONRPCRequest getbalance_request;
    getbalance_request.context = &rpc_context;
    getbalance_request.strMethod = "getbalance";
    getbalance_request.params = UniValue(UniValue::VARR);
    UniValue getbalance_result;
    BOOST_REQUIRE(getbalance_command->actor(getbalance_request, getbalance_result, true));
    BOOST_CHECK_EQUAL(AmountFromValue(getbalance_result), baseline + 60'000'000 * COIN);

    const auto listaddressgroupings_command{std::find_if(rpc_commands.begin(), rpc_commands.end(),
        [](const CRPCCommand& command) { return command.name == "listaddressgroupings"; })};
    BOOST_REQUIRE(listaddressgroupings_command != rpc_commands.end());
    JSONRPCRequest listaddressgroupings_request;
    listaddressgroupings_request.context = &rpc_context;
    listaddressgroupings_request.strMethod = "listaddressgroupings";
    listaddressgroupings_request.params = UniValue{UniValue::VARR};
    UniValue listaddressgroupings_result;
    BOOST_REQUIRE(listaddressgroupings_command->actor(
        listaddressgroupings_request, listaddressgroupings_result, true));
    bool found_high_value_address{false};
    for (const auto& grouping : listaddressgroupings_result.getValues()) {
        for (const auto& address_info : grouping.getValues()) {
            if (address_info[0].get_str() != EncodeDestination(destination)) continue;
            found_high_value_address = true;
            BOOST_CHECK_EQUAL(AmountFromValue(address_info[1]), 60'000'000 * COIN);
        }
    }
    BOOST_REQUIRE(found_high_value_address);

    CMutableTransaction untrusted_tx;
    untrusted_tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{5}), 0});
    untrusted_tx.vout.emplace_back(7'000'000 * COIN, GetScriptForDestination(destination));
    wallet->AddToWallet(MakeTransactionRef(std::move(untrusted_tx)), TxStateInactive{});
    const auto with_untrusted{GetBalance(*wallet)};
    BOOST_CHECK_EQUAL(with_untrusted.m_mine_trusted, total);
    BOOST_CHECK_EQUAL(with_untrusted.m_mine_untrusted_pending, 0);
    const auto address_balances_with_untrusted{GetAddressBalances(*wallet)};
    BOOST_REQUIRE(address_balances_with_untrusted.contains(destination));
    BOOST_CHECK_EQUAL(address_balances_with_untrusted.at(destination), 60'000'000 * COIN);

    CMutableTransaction pending_tx;
    pending_tx.nLockTime = 9472;
    pending_tx.vin.emplace_back(spendable_outpoint);
    pending_tx.vout.emplace_back(7'000'000 * COIN, GetScriptForDestination(destination));
    const auto pending_ref{MakeTransactionRef(std::move(pending_tx))};
    wallet->AddToWallet(pending_ref, TxStateInMempool{});
    {
        LOCK(wallet->cs_wallet);
        wallet->mapWallet.at(pending_ref->GetHash()).m_cached_from_me = true;
    }
    wallet->m_spend_zero_conf_change = true;
    const auto with_pending{GetBalance(*wallet)};
    BOOST_CHECK_EQUAL(with_pending.m_mine_trusted, total - 23'000'000 * COIN);
    BOOST_CHECK_EQUAL(with_pending.m_mine_untrusted_pending, 0);
    const auto pending_address_balances{GetAddressBalances(*wallet)};
    BOOST_REQUIRE(pending_address_balances.contains(destination));
    BOOST_CHECK_EQUAL(pending_address_balances.at(destination), 37'000'000 * COIN);

    const CKey external_key{GenerateRandomKey()};
    CMutableTransaction external_parent;
    external_parent.nLockTime = 9470;
    external_parent.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{6}), 0});
    external_parent.vout.emplace_back(35'000'000 * COIN,
                                      GetScriptForRawPubKey(external_key.GetPubKey()));
    const CTransactionRef external_parent_ref{MakeTransactionRef(std::move(external_parent))};
    const auto tip_height{chainman.ActiveChain().Height()};
    {
        LOCK(cs_main);
        chainman.ActiveChainstate().CoinsTip().AddCoin(
            COutPoint{external_parent_ref->GetHash(), 0},
            Coin{external_parent_ref->vout[0], tip_height, /*coinbase=*/false}, false);
    }
    const CMutableTransaction external_pending_tx{CreateValidMempoolTransaction(
        external_parent_ref, 0, tip_height, external_key, GetScriptForDestination(destination),
        30'000'000 * COIN)};
    const CTransactionRef external_pending_ref{MakeTransactionRef(external_pending_tx)};
    BOOST_REQUIRE(WITH_LOCK(m_node.mempool->cs, return m_node.mempool->GetIter(external_pending_ref->GetHash()).has_value()));
    wallet->AddToWallet(external_pending_ref, TxStateInMempool{});
    const auto with_external_pending{GetBalance(*wallet)};
    BOOST_CHECK_EQUAL(with_external_pending.m_mine_trusted, with_pending.m_mine_trusted);
    BOOST_CHECK_EQUAL(with_external_pending.m_mine_untrusted_pending, 30'000'000 * COIN);
    BOOST_CHECK_GT(with_external_pending.m_mine_untrusted_pending, MAX_MONEY);
    BOOST_CHECK_LE(with_external_pending.m_mine_untrusted_pending, consensus.max_money);
    const auto external_pending_addresses{GetAddressBalances(*wallet)};
    BOOST_REQUIRE(external_pending_addresses.contains(destination));
    BOOST_CHECK_EQUAL(external_pending_addresses.at(destination), 37'000'000 * COIN);
    const auto getunconfirmedbalance_command{std::find_if(rpc_commands.begin(), rpc_commands.end(),
        [](const CRPCCommand& command) { return command.name == "getunconfirmedbalance"; })};
    BOOST_REQUIRE(getunconfirmedbalance_command != rpc_commands.end());
    JSONRPCRequest getunconfirmedbalance_request;
    getunconfirmedbalance_request.context = &rpc_context;
    getunconfirmedbalance_request.strMethod = "getunconfirmedbalance";
    getunconfirmedbalance_request.params = UniValue(UniValue::VARR);
    UniValue getunconfirmedbalance_result;
    BOOST_REQUIRE(getunconfirmedbalance_command->actor(
        getunconfirmedbalance_request, getunconfirmedbalance_result, true));
    BOOST_CHECK_EQUAL(AmountFromValue(getunconfirmedbalance_result), 30'000'000 * COIN);
    const auto getwalletinfo_command{std::find_if(rpc_commands.begin(), rpc_commands.end(),
        [](const CRPCCommand& command) { return command.name == "getwalletinfo"; })};
    BOOST_REQUIRE(getwalletinfo_command != rpc_commands.end());
    JSONRPCRequest getwalletinfo_request;
    getwalletinfo_request.context = &rpc_context;
    getwalletinfo_request.strMethod = "getwalletinfo";
    getwalletinfo_request.params = UniValue(UniValue::VARR);
    UniValue getwalletinfo_result;
    BOOST_REQUIRE(getwalletinfo_command->actor(getwalletinfo_request, getwalletinfo_result, true));
    const auto expected_walletinfo_balances{GetBalance(*wallet, /*min_depth=*/0,
                                                         /*avoid_reuse=*/false,
                                                         /*include_nonmempool=*/false)};
    BOOST_CHECK_EQUAL(AmountFromValue(getwalletinfo_result.find_value("balance")),
                      expected_walletinfo_balances.m_mine_trusted);
    BOOST_CHECK_EQUAL(AmountFromValue(getwalletinfo_result.find_value("unconfirmed_balance")),
                      expected_walletinfo_balances.m_mine_untrusted_pending);
    BOOST_CHECK_EQUAL(AmountFromValue(getwalletinfo_result.find_value("immature_balance")),
                      expected_walletinfo_balances.m_mine_immature);

    const CAmount immature_baseline{GetBalance(*wallet).m_mine_immature};
    const CBlock immature_block{CreateAndProcessBlock(
        {}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()))};
    const CTransactionRef immature_reward{immature_block.vtx.front()};
    wallet->AddToWallet(immature_reward, TxStateConfirmed{
        immature_block.GetHash(), chainman.ActiveChain().Height(), 0});
    const auto with_immature{GetBalance(*wallet)};
    BOOST_CHECK_EQUAL(with_immature.m_mine_immature - immature_baseline,
                      immature_reward->vout[0].nValue);
    BOOST_CHECK_EQUAL(with_immature.m_mine_trusted, with_external_pending.m_mine_trusted);
    UniValue getwalletinfo_after_immature;
    BOOST_REQUIRE(getwalletinfo_command->actor(
        getwalletinfo_request, getwalletinfo_after_immature, true));
    BOOST_CHECK_EQUAL(AmountFromValue(getwalletinfo_after_immature.find_value("immature_balance")),
                      with_immature.m_mine_immature);
    BOOST_CHECK_EQUAL(AmountFromValue(getwalletinfo_after_immature.find_value("unconfirmed_balance")),
                      with_immature.m_mine_untrusted_pending);
}

BOOST_FIXTURE_TEST_CASE(MazaUnconfirmedBalanceRPCsPreserveExactMazaMoneyLimit, ListCoinsTestingSetup)
{
    auto& chainman{*Assert(m_node.chainman)};
    const CAmount max_money{chainman.GetConsensus().max_money};
    const CAmount first_output_value{max_money / 2};
    const CAmount second_output_value{max_money - first_output_value};
    BOOST_REQUIRE_GT(first_output_value, MAX_MONEY);

    const auto destination{*Assert(wallet->GetNewDestination(OutputType::LEGACY, "exact-cap-unconfirmed"))};
    const auto tip_height{chainman.ActiveChain().Height()};
    const std::array<CAmount, 2> output_values{first_output_value, second_output_value};
    for (size_t i{0}; i < output_values.size(); ++i) {
        const CAmount output_value{output_values[i]};
        const CKey external_key{GenerateRandomKey()};
        CMutableTransaction parent;
        parent.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{static_cast<uint8_t>(700 + i)}), 0});
        parent.vout.emplace_back(output_value + COIN,
                                 GetScriptForRawPubKey(external_key.GetPubKey()));
        const CTransactionRef parent_ref{MakeTransactionRef(std::move(parent))};
        const COutPoint parent_outpoint{parent_ref->GetHash(), 0};
        {
            LOCK(cs_main);
            chainman.ActiveChainstate().CoinsTip().AddCoin(
                parent_outpoint, Coin{parent_ref->vout[0], tip_height, /*coinbase=*/false},
                /*possible_overwrite=*/false);
        }

        const CMutableTransaction pending{CreateValidMempoolTransaction(
            parent_ref, 0, tip_height, external_key, GetScriptForDestination(destination), output_value)};
        const CTransactionRef pending_ref{MakeTransactionRef(pending)};
        BOOST_REQUIRE(WITH_LOCK(m_node.mempool->cs,
                                return m_node.mempool->GetIter(pending_ref->GetHash()).has_value()));
        wallet->AddToWallet(pending_ref, TxStateInMempool{});
    }

    const auto balances{GetBalance(*wallet)};
    BOOST_CHECK_EQUAL(balances.m_mine_untrusted_pending, max_money);
    BOOST_CHECK_GT(balances.m_mine_untrusted_pending, MAX_MONEY);

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.args = Assert(m_node.args);
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet.get(), [](CWallet*) {});
    }
    const auto commands{GetWalletRPCCommands()};
    const auto getunconfirmedbalance_command{std::find_if(commands.begin(), commands.end(),
        [](const CRPCCommand& command) { return command.name == "getunconfirmedbalance"; })};
    const auto getbalances_command{std::find_if(commands.begin(), commands.end(),
        [](const CRPCCommand& command) { return command.name == "getbalances"; })};
    const auto getwalletinfo_command{std::find_if(commands.begin(), commands.end(),
        [](const CRPCCommand& command) { return command.name == "getwalletinfo"; })};
    BOOST_REQUIRE(getunconfirmedbalance_command != commands.end());
    BOOST_REQUIRE(getbalances_command != commands.end());
    BOOST_REQUIRE(getwalletinfo_command != commands.end());

    JSONRPCRequest getunconfirmedbalance_request;
    getunconfirmedbalance_request.context = &rpc_context;
    getunconfirmedbalance_request.strMethod = "getunconfirmedbalance";
    getunconfirmedbalance_request.params = UniValue{UniValue::VARR};
    UniValue getunconfirmedbalance_result;
    BOOST_REQUIRE(getunconfirmedbalance_command->actor(
        getunconfirmedbalance_request, getunconfirmedbalance_result, true));
    BOOST_CHECK_EQUAL(AmountFromValue(getunconfirmedbalance_result), max_money);

    JSONRPCRequest getbalances_request;
    getbalances_request.context = &rpc_context;
    getbalances_request.strMethod = "getbalances";
    getbalances_request.params = UniValue{UniValue::VARR};
    UniValue getbalances_result;
    BOOST_REQUIRE(getbalances_command->actor(getbalances_request, getbalances_result, true));
    BOOST_CHECK_EQUAL(AmountFromValue(getbalances_result["mine"]["untrusted_pending"]), max_money);

    JSONRPCRequest getwalletinfo_request;
    getwalletinfo_request.context = &rpc_context;
    getwalletinfo_request.strMethod = "getwalletinfo";
    getwalletinfo_request.params = UniValue{UniValue::VARR};
    UniValue getwalletinfo_result;
    BOOST_REQUIRE(getwalletinfo_command->actor(getwalletinfo_request, getwalletinfo_result, true));
    BOOST_CHECK_EQUAL(AmountFromValue(getwalletinfo_result["unconfirmed_balance"]), max_money);
}

BOOST_FIXTURE_TEST_CASE(MazaWalletCreatesFundedHighValueBctOutputs, ListCoinsTestingSetup)
{
    auto& chainman{*Assert(m_node.chainman)};
    auto& consensus{const_cast<Consensus::Params&>(chainman.GetConsensus())};
    auto& hive{consensus.maza.hive_gate};
    constexpr CAmount GROSS_BCT_COST{30'000'000 * COIN};
    constexpr CAmount FUNDING_VALUE{31'000'000 * COIN};
    hive.bee_min_cost = GROSS_BCT_COST;

    const auto funding_destination{*Assert(wallet->GetNewDestination(OutputType::LEGACY, "high-bct-funding"))};
    CMutableTransaction funding_tx;
    funding_tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{3}), 0});
    funding_tx.vout.emplace_back(FUNDING_VALUE, GetScriptForDestination(funding_destination));
    const CTransactionRef funding_ref{MakeTransactionRef(std::move(funding_tx))};
    const COutPoint funding_outpoint{funding_ref->GetHash(), 0};
    {
        LOCK(cs_main);
        chainman.ActiveChainstate().CoinsTip().AddCoin(
            funding_outpoint,
            Coin{funding_ref->vout[0], chainman.ActiveChain().Height(), /*coinbase=*/false},
            /*possible_overwrite=*/false);
    }
    const uint256 confirmed_block_hash{chainman.ActiveChain().Tip()->GetBlockHash()};
    wallet->AddToWallet(funding_ref, TxStateConfirmed{confirmed_block_hash,
                                                       chainman.ActiveChain().Height(),
                                                       /*index=*/1});
    const CAmount trusted_balance{GetBalance(*wallet).m_mine_trusted};
    BOOST_CHECK_GE(trusted_balance, FUNDING_VALUE);
    BOOST_CHECK_LE(trusted_balance, maza::MAX_OUTPUT_TOTAL);
    BOOST_CHECK(WalletMoneyRange(trusted_balance));
    const auto address_balances{GetAddressBalances(*wallet)};
    BOOST_REQUIRE(address_balances.contains(funding_destination));
    BOOST_CHECK_GE(address_balances.at(funding_destination), FUNDING_VALUE);
    BOOST_CHECK_LE(address_balances.at(funding_destination), maza::MAX_OUTPUT_TOTAL);
    const auto default_available{WITH_LOCK(wallet->cs_wallet, return AvailableCoins(*wallet))};
    const auto default_available_outputs{default_available.All()};
    BOOST_CHECK(std::any_of(default_available_outputs.begin(), default_available_outputs.end(),
                            [&](const COutput& output) {
                                return output.outpoint == funding_outpoint &&
                                       output.txout.nValue == FUNDING_VALUE;
                            }));
    CoinFilterParams minimum_sum_filter;
    minimum_sum_filter.min_sum_amount = FUNDING_VALUE;
    const auto minimum_sum_available{WITH_LOCK(
        wallet->cs_wallet, return AvailableCoins(*wallet, nullptr, std::nullopt, minimum_sum_filter))};
    BOOST_CHECK_GE(minimum_sum_available.GetTotalAmount(), FUNDING_VALUE);

    CoinFilterParams upstream_cap_filter;
    upstream_cap_filter.max_amount = MAX_MONEY;
    const auto below_upstream_cap{WITH_LOCK(
        wallet->cs_wallet, return AvailableCoins(*wallet, nullptr, std::nullopt, upstream_cap_filter))};
    const auto below_upstream_cap_outputs{below_upstream_cap.All()};
    BOOST_CHECK(std::none_of(below_upstream_cap_outputs.begin(), below_upstream_cap_outputs.end(),
                             [&](const COutput& output) { return output.outpoint == funding_outpoint; }));

    CoinFilterParams maza_cap_filter;
    maza_cap_filter.max_amount = consensus.max_money;
    const auto within_maza_cap{WITH_LOCK(
        wallet->cs_wallet, return AvailableCoins(*wallet, nullptr, std::nullopt, maza_cap_filter))};
    const auto within_maza_cap_outputs{within_maza_cap.All()};
    BOOST_CHECK(std::any_of(within_maza_cap_outputs.begin(), within_maza_cap_outputs.end(),
                            [&](const COutput& output) { return output.outpoint == funding_outpoint; }));

    const auto honey_destination{*Assert(wallet->GetNewDestination(OutputType::LEGACY, "high-bct-honey"))};
    const CScript honey_script{*Assert(wallet->GetHivePayoutScript(honey_destination))};
    const CScript creation_script(hive.bee_creation_script.begin(), hive.bee_creation_script.end());
    const auto bct_script{maza::BuildBctHoneyScript(creation_script, honey_script)};
    BOOST_REQUIRE(bct_script);
    const CAmount contribution{maza::LegacyHiveContribution(GROSS_BCT_COST, hive.contribution_factor)};
    std::vector<CRecipient> outputs{
        CRecipient{CNoDestination{}, GROSS_BCT_COST - contribution, false, *bct_script},
        CRecipient{CNoDestination{}, contribution, false,
                   CScript(hive.donation_script.begin(), hive.donation_script.end())},
    };
    CCoinControl coin_control;
    coin_control.Select(funding_outpoint).SetTxOut(funding_ref->vout[0]);
    const auto change_destination{*Assert(wallet->GetNewDestination(OutputType::LEGACY, "high-bct-change"))};
    coin_control.destChange = change_destination;
    const auto created{CreateTransaction(*wallet, outputs, /*change_pos=*/2, coin_control, true)};
    BOOST_REQUIRE_MESSAGE(created, util::ErrorString(created).original);
    BOOST_REQUIRE_EQUAL(created->tx->vout.size(), 3U);
    BOOST_CHECK_GT(created->tx->vout[0].nValue, MAX_MONEY);
    BOOST_CHECK_EQUAL(created->tx->vout[0].nValue, GROSS_BCT_COST - contribution);
    BOOST_CHECK_EQUAL(created->tx->vout[1].nValue, contribution);
    BOOST_CHECK_EQUAL(created->tx->vout[0].nValue + created->tx->vout[1].nValue,
                      GROSS_BCT_COST);
    BOOST_CHECK_THROW(created->tx->GetValueOut(MAX_MONEY), std::runtime_error);
    BOOST_CHECK_EQUAL(created->tx->GetValueOut(Params().GetConsensus().max_money),
                      GROSS_BCT_COST + created->tx->vout[2].nValue);
    BOOST_CHECK_EQUAL(created->tx->GetValueOut(maza::MAX_OUTPUT_TOTAL),
                      GROSS_BCT_COST + created->tx->vout[2].nValue);
    BOOST_CHECK_THROW(created->tx->GetValueOut(GROSS_BCT_COST), std::runtime_error);
    BOOST_CHECK(created->tx->vout[0].scriptPubKey == *bct_script);
    BOOST_CHECK(created->tx->vout[1].scriptPubKey == outputs[1].scriptPubKey);
    BOOST_REQUIRE_EQUAL(created->tx->vin.size(), 1U);
    BOOST_CHECK(created->tx->vin[0].prevout == funding_outpoint);
    BOOST_CHECK(created->tx->vout[2].scriptPubKey == GetScriptForDestination(change_destination));
    BOOST_CHECK_GT(created->tx->vout[2].nValue, 0);

    // The high-value output must also remain recognizable as a funded Maza
    // BCT by the same wallet-facing candidate parser used by BeeKeeper.
    const auto candidate{maza::CandidateFromWalletTx(
        *created->tx, /*confirmed_height=*/0, creation_script,
        CScript(hive.donation_script.begin(), hive.donation_script.end()),
        hive.contribution_factor)};
    BOOST_REQUIRE(candidate);
    BOOST_CHECK_EQUAL(candidate->value, GROSS_BCT_COST);
    const auto bee_count{maza::CheckBeeCount(
        {0, candidate->value}, 0,
        maza::BeeCostParams{hive.bee_min_difficulty, hive.bee_halving_interval,
                            hive.bee_cost_factor, hive.bee_min_cost})};
    BOOST_CHECK_GT(bee_count.count, 0U);
    BOOST_CHECK_EQUAL(candidate->creation_height, 0U);

    // Prove the greater-than-upstream-MAX_MONEY BCT survives the real Maza
    // block-connection path, not only the wallet transaction constructor and
    // candidate parser. The synthetic funding coin is already in test chainstate.
    const auto accepted_block{CreateAndProcessBlock(
        {CMutableTransaction(*created->tx)},
        GetScriptForRawPubKey(coinbaseKey.GetPubKey()))};
    BOOST_REQUIRE_EQUAL(accepted_block.vtx.size(), 2U);
    BOOST_CHECK_EQUAL(accepted_block.vtx.at(1)->GetHash(), created->tx->GetHash());
}

BOOST_FIXTURE_TEST_CASE(MazaWalletHighValueBctMaturesAndBuildsHiveProof, ListCoinsTestingSetup)
{
    auto& chainman{*Assert(m_node.chainman)};
    auto& consensus{const_cast<Consensus::Params&>(chainman.GetConsensus())};
    auto& hive{consensus.maza.hive_gate};
    constexpr CAmount GROSS_BCT_COST{2'000'000'000LL * COIN};
    constexpr CAmount FUNDING_VALUE{2'100'000'000LL * COIN};
    // This test targets high-value admission and internal acceptance, not
    // solve-probability. Keep enough funded candidates that the regtest Hive
    // target cannot make the fixture intermittently run out of passing bees.
    hive.bee_min_cost = 1'000'000 * COIN;

    const auto honey{*Assert(wallet->GetNewDestination(OutputType::LEGACY, "mature-high-bct-honey"))};
    const auto change{*Assert(wallet->GetNewDestination(OutputType::LEGACY, "mature-high-bct-change"))};
    const auto funding_destination{*Assert(wallet->GetNewDestination(OutputType::LEGACY, "mature-high-bct-funding"))};
    CMutableTransaction funding_tx;
    funding_tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{5}), 0});
    funding_tx.vout.emplace_back(FUNDING_VALUE, GetScriptForDestination(funding_destination));
    const CTransactionRef funding{MakeTransactionRef(std::move(funding_tx))};
    const COutPoint funding_outpoint{funding->GetHash(), 0};
    {
        LOCK(cs_main);
        chainman.ActiveChainstate().CoinsTip().AddCoin(
            funding_outpoint, Coin{funding->vout[0], chainman.ActiveChain().Height(), false}, false);
    }
    wallet->AddToWallet(funding, TxStateConfirmed{chainman.ActiveChain().Tip()->GetBlockHash(),
                                                  chainman.ActiveChain().Height(), 1});
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK(wallet->IsSpendable(funding_outpoint));
    }
    const CAmount near_cap_trusted_balance{GetBalance(*wallet).m_mine_trusted};
    BOOST_CHECK_GE(near_cap_trusted_balance, FUNDING_VALUE);
    BOOST_CHECK(WalletMoneyRange(near_cap_trusted_balance));
    const auto near_cap_address_balances{GetAddressBalances(*wallet)};
    BOOST_REQUIRE(near_cap_address_balances.contains(funding_destination));
    BOOST_CHECK_GE(near_cap_address_balances.at(funding_destination), FUNDING_VALUE);
    CoinFilterParams below_maza_filter;
    below_maza_filter.max_amount = MAX_MONEY;
    const auto below_maza_filter_outputs{WITH_LOCK(
        wallet->cs_wallet, return AvailableCoins(*wallet, nullptr, std::nullopt, below_maza_filter).All())};
    BOOST_CHECK(std::none_of(below_maza_filter_outputs.begin(), below_maza_filter_outputs.end(),
                             [&](const COutput& output) { return output.outpoint == funding_outpoint; }));
    CoinFilterParams full_maza_filter;
    full_maza_filter.max_amount = consensus.max_money;
    const auto full_maza_filter_outputs{WITH_LOCK(
        wallet->cs_wallet, return AvailableCoins(*wallet, nullptr, std::nullopt, full_maza_filter).All())};
    BOOST_CHECK(std::any_of(full_maza_filter_outputs.begin(), full_maza_filter_outputs.end(),
                            [&](const COutput& output) { return output.outpoint == funding_outpoint; }));
    CoinFilterParams near_cap_minimum_sum_filter;
    near_cap_minimum_sum_filter.min_sum_amount = FUNDING_VALUE;
    const auto near_cap_minimum_sum_coins{WITH_LOCK(
        wallet->cs_wallet, return AvailableCoins(*wallet, nullptr, std::nullopt, near_cap_minimum_sum_filter))};
    BOOST_CHECK_GE(near_cap_minimum_sum_coins.GetTotalAmount(), FUNDING_VALUE);
    CoinFilterParams exact_near_cap_amount_filter;
    exact_near_cap_amount_filter.min_amount = FUNDING_VALUE;
    exact_near_cap_amount_filter.max_amount = FUNDING_VALUE;
    const auto exact_near_cap_amount_outputs{WITH_LOCK(
        wallet->cs_wallet, return AvailableCoins(*wallet, nullptr, std::nullopt, exact_near_cap_amount_filter).All())};
    BOOST_REQUIRE_EQUAL(exact_near_cap_amount_outputs.size(), 1U);
    BOOST_CHECK_EQUAL(exact_near_cap_amount_outputs.front().outpoint, funding_outpoint);

    const CScript creation{hive.bee_creation_script.begin(), hive.bee_creation_script.end()};
    const CScript payout{*Assert(wallet->GetHivePayoutScript(honey))};
    const auto bct_script{maza::BuildBctHoneyScript(creation, payout)};
    BOOST_REQUIRE(bct_script);
    const CAmount contribution{maza::LegacyHiveContribution(GROSS_BCT_COST, hive.contribution_factor)};
    std::vector<CRecipient> recipients{
        CRecipient{CNoDestination{}, GROSS_BCT_COST - contribution, false, *bct_script},
        CRecipient{CNoDestination{}, contribution, false,
                   CScript(hive.donation_script.begin(), hive.donation_script.end())},
    };
    CCoinControl coin_control;
    coin_control.Select(funding_outpoint).SetTxOut(funding->vout[0]);
    coin_control.destChange = change;
    coin_control.m_feerate = CFeeRate{1'000};
    const auto created{CreateTransaction(*wallet, recipients, /*change_pos=*/2, coin_control, true)};
    BOOST_REQUIRE_MESSAGE(created, util::ErrorString(created).original);
    BOOST_REQUIRE_EQUAL(created->tx->vout.size(), 3U);
    BOOST_REQUIRE_GT(created->tx->vout[0].nValue, MAX_MONEY);
    BOOST_CHECK_EQUAL(created->tx->vout[0].nValue + created->tx->vout[1].nValue, GROSS_BCT_COST);
    BOOST_CHECK(created->tx->vout[2].scriptPubKey == GetScriptForDestination(change));
    BOOST_CHECK_GT(created->tx->vout[2].nValue, 0);
    BOOST_CHECK_GT(created->fee, 0);
    BOOST_CHECK_LE(created->fee, wallet->m_default_max_tx_fee);
    CAmount transaction_value{created->fee};
    for (const CTxOut& output : created->tx->vout) transaction_value += output.nValue;
    BOOST_CHECK_EQUAL(transaction_value, FUNDING_VALUE);
    wallet->CommitTransaction(created->tx);

    const auto bct_block{CreateAndProcessBlock(
        {CMutableTransaction(*created->tx)}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()))};
    BOOST_REQUIRE_EQUAL(bct_block.vtx.at(1)->GetHash(), created->tx->GetHash());
    const auto* accepted_bct_index{chainman.m_blockman.LookupBlockIndex(bct_block.GetHash())};
    BOOST_REQUIRE(accepted_bct_index);
    CBlock accepted_bct_block;
    BOOST_REQUIRE(chainman.m_blockman.ReadBlock(accepted_bct_block, *accepted_bct_index));
    BOOST_REQUIRE_EQUAL(accepted_bct_block.vtx.at(1)->GetHash(), created->tx->GetHash());
    BOOST_REQUIRE_EQUAL(accepted_bct_block.vtx.at(1)->vout.size(), 3U);
    BOOST_CHECK(accepted_bct_block.vtx.at(1)->vout.at(2).scriptPubKey ==
                GetScriptForDestination(change));
    BOOST_CHECK_EQUAL(accepted_bct_block.vtx.at(1)->vout.at(2).nValue,
                      created->tx->vout.at(2).nValue);
    BOOST_CHECK_EQUAL(accepted_bct_block.vtx.at(1)->vout.at(0).nValue,
                      GROSS_BCT_COST - contribution);
    BOOST_CHECK_EQUAL(accepted_bct_block.vtx.at(1)->vout.at(1).nValue, contribution);
    BOOST_CHECK(accepted_bct_block.vtx.at(1)->vout.at(1).scriptPubKey ==
                CScript(hive.donation_script.begin(), hive.donation_script.end()));
    CAmount accepted_bct_output_total{0};
    for (const CTxOut& output : accepted_bct_block.vtx.at(1)->vout) {
        BOOST_REQUIRE(maza::MazaMoneyRange(output.nValue));
        BOOST_REQUIRE_LE(accepted_bct_output_total,
                         consensus.max_money - output.nValue);
        accepted_bct_output_total += output.nValue;
    }
    BOOST_CHECK(maza::MazaMoneyRange(accepted_bct_output_total));
    const int bct_height{chainman.ActiveChain().Height()};
    wallet->blockConnected(kernel::ChainstateRole{},
                           kernel::MakeBlockInfo(accepted_bct_index, &accepted_bct_block));
    BOOST_REQUIRE(std::holds_alternative<TxStateConfirmed>(
        wallet->mapWallet.at(created->tx->GetHash()).m_state));
    wallet->blockDisconnected(kernel::MakeBlockInfo(accepted_bct_index, &accepted_bct_block));
    BOOST_CHECK(std::holds_alternative<TxStateInactive>(
        wallet->mapWallet.at(created->tx->GetHash()).m_state));
    BOOST_CHECK(wallet->WakeBeeKeeperForTip() ==
                maza::BeeKeeperWakeState::GateResult::WAIT_MATURE_BCT);
    wallet->blockConnected(kernel::ChainstateRole{},
                           kernel::MakeBlockInfo(accepted_bct_index, &accepted_bct_block));
    BOOST_CHECK(std::holds_alternative<TxStateConfirmed>(
        wallet->mapWallet.at(created->tx->GetHash()).m_state));
    for (int i{0}; i < hive.bee_gestation_blocks + 1; ++i) {
        const CBlock maturity_block{CreateAndProcessBlock(
            {}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()))};
        const auto* maturity_index{chainman.m_blockman.LookupBlockIndex(maturity_block.GetHash())};
        BOOST_REQUIRE(maturity_index);
        wallet->blockConnected(kernel::ChainstateRole{},
                               kernel::MakeBlockInfo(maturity_index, &maturity_block));
    }
    BOOST_CHECK(wallet->WakeBeeKeeperForTip() ==
                maza::BeeKeeperWakeState::GateResult::READY);
    WalletContext high_value_rpc_context;
    high_value_rpc_context.chain = m_node.chain.get();
    high_value_rpc_context.args = Assert(m_node.args);
    {
        LOCK(high_value_rpc_context.wallets_mutex);
        high_value_rpc_context.wallets.emplace_back(wallet.get(), [](CWallet*) {});
    }
    const auto high_value_rpc_commands{GetWalletRPCCommands()};
    const auto high_value_hive_info_command{
        std::find_if(high_value_rpc_commands.begin(), high_value_rpc_commands.end(),
                     [](const CRPCCommand& command) {
                         return command.name == "gethiveinfo";
                     })};
    BOOST_REQUIRE(high_value_hive_info_command != high_value_rpc_commands.end());
    JSONRPCRequest high_value_hive_info_request;
    high_value_hive_info_request.context = &high_value_rpc_context;
    high_value_hive_info_request.strMethod = "gethiveinfo";
    high_value_hive_info_request.params = UniValue(UniValue::VARR);
    high_value_hive_info_request.params.push_back(false);
    high_value_hive_info_request.params.push_back(1);
    UniValue high_value_hive_info;
    BOOST_REQUIRE(high_value_hive_info_command->actor(
        high_value_hive_info_request, high_value_hive_info, true));
    BOOST_CHECK_EQUAL(high_value_hive_info.find_value("bct_count").getInt<int>(), 1);
    const UniValue& high_value_hive_summary{high_value_hive_info.find_value("summary")};
    const UniValue& high_value_hive_bees{high_value_hive_info.find_value("bees")};
    BOOST_REQUIRE_EQUAL(high_value_hive_bees.size(), 1U);
    BOOST_CHECK_EQUAL(high_value_hive_summary.find_value("bee_fee_paid").getValStr(),
                      ValueFromAmount(GROSS_BCT_COST).getValStr());
    BOOST_CHECK_EQUAL(high_value_hive_bees[0].find_value("bee_fee_paid").getValStr(),
                      ValueFromAmount(GROSS_BCT_COST).getValStr());
    const CScript donation_script{hive.donation_script.begin(), hive.donation_script.end()};
    const auto candidate{maza::CandidateFromWalletTx(*created->tx, bct_height, creation,
                                                      donation_script, hive.contribution_factor)};
    BOOST_REQUIRE(candidate);
    const auto mature{maza::CollectMatureBcts(
        std::span<const maza::HiveBctCandidate>{&*candidate, 1}, chainman.ActiveChain().Height(),
        maza::BeeAgeLimits{hive.bee_gestation_blocks, hive.bee_lifespan_blocks},
        maza::BeeCostParams{hive.bee_min_difficulty, hive.bee_halving_interval,
                            hive.bee_cost_factor, hive.bee_min_cost})};
    BOOST_REQUIRE_EQUAL(mature.size(), 1U);
    BOOST_CHECK_GT(mature.front().window.count, 0U);
    BOOST_CHECK_EQUAL(mature.front().window.count, maza::CheckBeeCount(
        {bct_height, GROSS_BCT_COST}, 0,
        maza::BeeCostParams{hive.bee_min_difficulty, hive.bee_halving_interval,
                            hive.bee_cost_factor, hive.bee_min_cost}).count);
    const auto network_hive_info_command{
        std::find_if(high_value_rpc_commands.begin(), high_value_rpc_commands.end(),
                     [](const CRPCCommand& command) {
                         return command.name == "getnetworkhiveinfo";
                     })};
    BOOST_REQUIRE(network_hive_info_command != high_value_rpc_commands.end());
    JSONRPCRequest high_value_network_hive_info_request;
    high_value_network_hive_info_request.context = &high_value_rpc_context;
    high_value_network_hive_info_request.strMethod = "getnetworkhiveinfo";
    high_value_network_hive_info_request.params = UniValue(UniValue::VARR);
    high_value_network_hive_info_request.params.push_back(false);
    UniValue high_value_network_hive_info;
    BOOST_REQUIRE(network_hive_info_command->actor(
        high_value_network_hive_info_request, high_value_network_hive_info, true));
    BOOST_CHECK_EQUAL(high_value_network_hive_info.find_value("mature_bct_count").getInt<int>(), 1);
    BOOST_CHECK_EQUAL(high_value_network_hive_info.find_value("mature_bee_count").getInt<int>(),
                      mature.front().window.count);
    BOOST_CHECK_EQUAL(high_value_network_hive_info.find_value("immature_bct_count").getInt<int>(), 0);

    auto hive_stats_index{std::make_unique<CoinStatsIndex>(interfaces::MakeChain(m_node), 1_MiB, false, true)};
    BOOST_REQUIRE(hive_stats_index->Init());
    hive_stats_index->Sync();
    const CBlockIndex* stats_parent;
    {
        LOCK(cs_main);
        stats_parent = chainman.ActiveChain().Tip();
    }
    const auto stats_before{hive_stats_index->LookUpStats(*stats_parent)};
    BOOST_REQUIRE(stats_before);

    const auto challenge{maza::HiveChallenge(*chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(challenge);
    const auto block_template{wallet->CreateHiveBlockTemplate(
        chainman.ActiveChainstate(), m_node.mempool.get(), honey, mature.front().window.offset,
        mature.front().creation_height, mature.front().community_contribution,
        mature.front().window.txid_text, *challenge)};
    BOOST_REQUIRE(block_template);
    BOOST_REQUIRE(!block_template->block.vtx.empty());
    const auto proof{maza::DecodeHiveProofScript(
        block_template->block.vtx.front()->vout.front().scriptPubKey,
        static_cast<uint32_t>(chainman.ActiveChain().Height() + 1),
        maza::HiveProofNetwork::REGTEST)};
    BOOST_REQUIRE(proof);
    BOOST_CHECK_EQUAL(proof->bct_txid_text, created->tx->GetHash().GetHex());
    BOOST_CHECK_EQUAL(proof->claimed_bct_height, static_cast<uint32_t>(bct_height));

    WalletContext beekeeper_context;
    beekeeper_context.chain = m_node.chain.get();
    beekeeper_context.args = Assert(m_node.args);
    const int parent_height{chainman.ActiveChain().Height()};
    {
        LOCK(beekeeper_context.wallets_mutex);
        beekeeper_context.wallets.emplace_back(wallet.get(), [](CWallet*) {});
    }
    auto wallet_notifications{m_node.chain->handleNotifications(
        {wallet.get(), [](CWallet*) {}})};
    ASSERT_DEBUG_LOG("processed=1 new_block=1");
    node::InstallBeeKeeperWakeCallbacks(beekeeper_context);
    const auto accepted_deadline{std::chrono::steady_clock::now() + std::chrono::seconds{10}};
    while (chainman.ActiveChain().Height() == parent_height &&
           std::chrono::steady_clock::now() < accepted_deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds{10});
    }
    BOOST_REQUIRE_GE(chainman.ActiveChain().Height(), parent_height + 1);
    BOOST_REQUIRE(hive_stats_index->BlockUntilSyncedToCurrentChain());
    const CBlockIndex* stats_hive_tip;
    {
        LOCK(cs_main);
        stats_hive_tip = chainman.ActiveChain()[parent_height + 1];
    }
    BOOST_REQUIRE(stats_hive_tip);
    const auto stats_after{hive_stats_index->LookUpStats(*stats_hive_tip)};
    BOOST_REQUIRE(stats_after);
    const auto to_camount_delta{[&](const arith_uint256& current, const arith_uint256& previous) {
        return maza::CheckedArithDifferenceToCAmount(current, previous);
    }};
    const auto hive_prevout_delta{to_camount_delta(stats_after->total_prevout_spent_amount,
                                                    stats_before->total_prevout_spent_amount)};
    const auto hive_coinbase_delta{to_camount_delta(stats_after->total_coinbase_amount,
                                                     stats_before->total_coinbase_amount)};
    const auto hive_outputs_delta{to_camount_delta(stats_after->total_new_outputs_ex_coinbase_amount,
                                                    stats_before->total_new_outputs_ex_coinbase_amount)};
    BOOST_REQUIRE(hive_prevout_delta);
    BOOST_REQUIRE(hive_coinbase_delta);
    BOOST_REQUIRE(hive_outputs_delta);
    const auto hive_genesis_unspendable{maza::CheckedCAmountDifference(
        stats_after->total_unspendables_genesis_block, stats_before->total_unspendables_genesis_block)};
    const auto hive_bip30_unspendable{maza::CheckedCAmountDifference(
        stats_after->total_unspendables_bip30, stats_before->total_unspendables_bip30)};
    const auto hive_scripts_unspendable{maza::CheckedCAmountDifference(
        stats_after->total_unspendables_scripts, stats_before->total_unspendables_scripts)};
    const auto hive_rewards_unspendable{maza::CheckedCAmountDifference(
        stats_after->total_unspendables_unclaimed_rewards,
        stats_before->total_unspendables_unclaimed_rewards)};
    BOOST_REQUIRE(hive_genesis_unspendable);
    BOOST_REQUIRE(hive_bip30_unspendable);
    BOOST_REQUIRE(hive_scripts_unspendable);
    BOOST_REQUIRE(hive_rewards_unspendable);
    const auto hive_block_unspendable{maza::CheckedCAmountSum(
        {*hive_genesis_unspendable, *hive_bip30_unspendable,
         *hive_scripts_unspendable, *hive_rewards_unspendable})};
    const auto hive_total_unspendable{maza::CheckedCAmountSum(
        {stats_after->total_unspendables_genesis_block, stats_after->total_unspendables_bip30,
         stats_after->total_unspendables_scripts,
         stats_after->total_unspendables_unclaimed_rewards})};
    BOOST_REQUIRE(hive_block_unspendable);
    BOOST_REQUIRE(hive_total_unspendable);

    // Query the registered node RPC using the live global index. This block was
    // accepted by the production Hive proof path above, so the RPC must report
    // the same Hive coinbase bonus and flow deltas as the index's real ancestry.
    BOOST_REQUIRE(!g_coin_stats_index);
    g_coin_stats_index = std::move(hive_stats_index);
    struct ScopedGlobalCoinStatsIndex {
        node::NodeContext& node;
        ~ScopedGlobalCoinStatsIndex()
        {
            if (!g_coin_stats_index) return;
            g_coin_stats_index->Stop();
            node.chain->context()->validation_signals->SyncWithValidationInterfaceQueue();
            g_coin_stats_index.reset();
        }
    } scoped_global_index{m_node};
    JSONRPCRequest txoutset_request;
    txoutset_request.context = &m_node;
    txoutset_request.strMethod = "gettxoutsetinfo";
    txoutset_request.params = UniValue(UniValue::VARR);
    txoutset_request.params.push_back("none");
    txoutset_request.params.push_back(stats_hive_tip->nHeight);
    txoutset_request.params.push_back(true);
    if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
    const UniValue hive_txoutset{tableRPC.execute(txoutset_request)};
    BOOST_CHECK_EQUAL(hive_txoutset["height"].getInt<int>(), stats_hive_tip->nHeight);
    BOOST_CHECK_EQUAL(hive_txoutset["bestblock"].get_str(), stats_hive_tip->GetBlockHash().GetHex());
    BOOST_CHECK_EQUAL(hive_txoutset["total_unspendable_amount"].write(),
                      ValueFromAmount(*hive_total_unspendable).write());
    const UniValue& hive_block_info{hive_txoutset["block_info"]};
    BOOST_REQUIRE(hive_block_info.isObject());
    BOOST_CHECK_EQUAL(hive_block_info["prevout_spent"].write(), ValueFromAmount(*hive_prevout_delta).write());
    BOOST_CHECK_EQUAL(hive_block_info["coinbase"].write(), ValueFromAmount(*hive_coinbase_delta).write());
    BOOST_CHECK_EQUAL(hive_block_info["new_outputs_ex_coinbase"].write(),
                      ValueFromAmount(*hive_outputs_delta).write());
    BOOST_CHECK_EQUAL(hive_block_info["unspendable"].write(),
                      ValueFromAmount(*hive_block_unspendable).write());
    BOOST_CHECK_EQUAL(hive_block_info["unspendables"]["genesis_block"].write(),
                      ValueFromAmount(*hive_genesis_unspendable).write());
    BOOST_CHECK_EQUAL(hive_block_info["unspendables"]["bip30"].write(),
                      ValueFromAmount(*hive_bip30_unspendable).write());
    BOOST_CHECK_EQUAL(hive_block_info["unspendables"]["scripts"].write(),
                      ValueFromAmount(*hive_scripts_unspendable).write());
    BOOST_CHECK_EQUAL(hive_block_info["unspendables"]["unclaimed_rewards"].write(),
                      ValueFromAmount(*hive_rewards_unspendable).write());
    hive_stats_index = std::move(g_coin_stats_index);

    const CAmount hive_subsidy{GetBlockSubsidy(stats_hive_tip->nHeight, consensus)};
    BOOST_CHECK_EQUAL(stats_after->total_subsidy - stats_before->total_subsidy,
                      hive_subsidy + hive_subsidy / 2);
    BOOST_CHECK_EQUAL(stats_after->total_coinbase_amount - stats_before->total_coinbase_amount,
                      arith_uint256{static_cast<uint64_t>(hive_subsidy + hive_subsidy / 2)});
    BOOST_REQUIRE(stats_after->total_amount);
    BOOST_REQUIRE(stats_before->total_amount);
    BOOST_CHECK_EQUAL(*stats_after->total_amount - *stats_before->total_amount,
                      hive_subsidy + hive_subsidy / 2);
    wallet->SetBeeKeeperEnabled(false);
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    const int accepted_end_height{chainman.ActiveChain().Height()};
    const auto* accepted_tip{chainman.ActiveChain()[parent_height + 1]};
    BOOST_REQUIRE(accepted_tip);
    const auto* accepted_index{chainman.m_blockman.LookupBlockIndex(accepted_tip->GetBlockHash())};
    BOOST_REQUIRE(accepted_index);
    CBlock accepted_block;
    BOOST_REQUIRE(chainman.m_blockman.ReadBlock(accepted_block, *accepted_index));
    BOOST_REQUIRE(!accepted_block.vtx.empty());
    const CScript expected_honey_script{GetScriptForDestination(honey)};
    const auto accepted_honey_output{std::find_if(
        accepted_block.vtx.front()->vout.begin(), accepted_block.vtx.front()->vout.end(),
        [&](const CTxOut& output) { return output.scriptPubKey == expected_honey_script; })};
    BOOST_REQUIRE(accepted_honey_output != accepted_block.vtx.front()->vout.end());
    BOOST_CHECK_GT(accepted_honey_output->nValue, 0);
    const auto accepted_proof{maza::DecodeHiveProofScript(
        accepted_block.vtx.front()->vout.front().scriptPubKey,
        static_cast<uint32_t>(accepted_tip->nHeight), maza::HiveProofNetwork::REGTEST)};
    BOOST_REQUIRE(accepted_proof);
    BOOST_CHECK_EQUAL(accepted_proof->bct_txid_text, created->tx->GetHash().GetHex());
    BOOST_CHECK_EQUAL(accepted_proof->claimed_bct_height, proof->claimed_bct_height);
    BOOST_CHECK_EQUAL(accepted_proof->community_contribution, proof->community_contribution);
    BOOST_CHECK(accepted_proof->compact_signature == proof->compact_signature);
    BOOST_CHECK_GE(accepted_proof->bee_nonce, mature.front().window.offset);
    BOOST_CHECK_LT(static_cast<uint64_t>(accepted_proof->bee_nonce),
                   static_cast<uint64_t>(mature.front().window.offset) + mature.front().window.count);
    // Acceptance above happened through the node path. The registered wallet
    // notification handler must have observed it without fixture-side inserts.
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK(wallet->mapWallet.contains(accepted_block.vtx.front()->GetHash()));
        BOOST_CHECK_GE(wallet->GetLastBlockHeight(), accepted_tip->nHeight);
    }
    int accepted_bct_blocks{0};
    CAmount accepted_bct_rewards{0};
    for (int height{parent_height + 1}; height <= accepted_end_height; ++height) {
        const auto* index{chainman.ActiveChain()[height]};
        BOOST_REQUIRE(index);
        CBlock block;
        BOOST_REQUIRE(chainman.m_blockman.ReadBlock(block, *index));
        BOOST_REQUIRE(!block.vtx.empty());
        const auto block_proof{maza::DecodeHiveProofScript(
            block.vtx.front()->vout.front().scriptPubKey, static_cast<uint32_t>(height),
            maza::HiveProofNetwork::REGTEST)};
        if (!block_proof || block_proof->bct_txid_text != created->tx->GetHash().GetHex()) continue;
        const auto honey_output{std::find_if(
            block.vtx.front()->vout.begin(), block.vtx.front()->vout.end(),
            [&](const CTxOut& output) { return output.scriptPubKey == expected_honey_script; })};
        BOOST_REQUIRE(honey_output != block.vtx.front()->vout.end());
        ++accepted_bct_blocks;
        accepted_bct_rewards += honey_output->nValue;
    }
    BOOST_CHECK_GT(accepted_bct_blocks, 0);
    BOOST_CHECK_GT(accepted_bct_rewards, 0);
    const auto get_bct_info_command{
        std::find_if(high_value_rpc_commands.begin(), high_value_rpc_commands.end(),
                     [](const CRPCCommand& command) { return command.name == "getbctinfo"; })};
    BOOST_REQUIRE(get_bct_info_command != high_value_rpc_commands.end());
    JSONRPCRequest accepted_bct_info_request;
    accepted_bct_info_request.context = &high_value_rpc_context;
    accepted_bct_info_request.strMethod = "getbctinfo";
    accepted_bct_info_request.params = UniValue(UniValue::VARR);
    accepted_bct_info_request.params.push_back(created->tx->GetHash().GetHex());
    UniValue accepted_bct_info;
    BOOST_REQUIRE(get_bct_info_command->actor(accepted_bct_info_request, accepted_bct_info, true));
    BOOST_CHECK_EQUAL(accepted_bct_info.find_value("honey_address").get_str(),
                      EncodeDestination(honey));
    BOOST_CHECK_EQUAL(accepted_bct_info.find_value("blocks_found").getInt<int>(), accepted_bct_blocks);
    BOOST_CHECK_EQUAL(accepted_bct_info.find_value("rewards_paid").getValStr(),
                      ValueFromAmount(accepted_bct_rewards).getValStr());
    JSONRPCRequest accepted_hive_info_request;
    accepted_hive_info_request.context = &high_value_rpc_context;
    accepted_hive_info_request.strMethod = "gethiveinfo";
    accepted_hive_info_request.params = UniValue(UniValue::VARR);
    accepted_hive_info_request.params.push_back(false);
    accepted_hive_info_request.params.push_back(1);
    UniValue accepted_hive_info;
    BOOST_REQUIRE(high_value_hive_info_command->actor(
        accepted_hive_info_request, accepted_hive_info, true));
    const UniValue& accepted_hive_summary{accepted_hive_info.find_value("summary")};
    BOOST_CHECK_EQUAL(accepted_hive_summary.find_value("blocks_found").getInt<int>(), accepted_bct_blocks);
    BOOST_CHECK_EQUAL(accepted_hive_summary.find_value("rewards_paid").getValStr(),
                      ValueFromAmount(accepted_bct_rewards).getValStr());
    const UniValue& accepted_hive_bees{accepted_hive_info.find_value("bees")};
    BOOST_REQUIRE_EQUAL(accepted_hive_bees.size(), 1U);
    BOOST_CHECK_EQUAL(accepted_hive_bees[0].find_value("blocks_found").getInt<int>(), accepted_bct_blocks);
    const auto get_bee_creation_txid_command{
        std::find_if(high_value_rpc_commands.begin(), high_value_rpc_commands.end(),
                     [](const CRPCCommand& command) {
                         return command.name == "getbeecreationtxid";
                     })};
    BOOST_REQUIRE(get_bee_creation_txid_command != high_value_rpc_commands.end());
    JSONRPCRequest bee_creation_txid_request;
    bee_creation_txid_request.context = &high_value_rpc_context;
    bee_creation_txid_request.strMethod = "getbeecreationtxid";
    bee_creation_txid_request.params = UniValue(UniValue::VARR);
    bee_creation_txid_request.params.push_back(accepted_block.vtx.front()->GetHash().GetHex());
    UniValue bee_creation_txid;
    BOOST_REQUIRE(get_bee_creation_txid_command->actor(
        bee_creation_txid_request, bee_creation_txid, true));
    BOOST_CHECK_EQUAL(bee_creation_txid.get_str(), created->tx->GetHash().GetHex());

    // Reorg the accepted Hive block out, then extend the same parent with a
    // regular block. The index must remove the Hive bonus and retain only the
    // replacement branch's base subsidy, including after reopening its DB.
    BlockValidationState reorg_state;
    BOOST_REQUIRE(chainman.ActiveChainstate().InvalidateBlock(reorg_state,
                                                               const_cast<CBlockIndex*>(stats_hive_tip)));
    BOOST_REQUIRE(hive_stats_index->BlockUntilSyncedToCurrentChain());
    const auto stats_after_reorg{hive_stats_index->LookUpStats(*stats_parent)};
    BOOST_REQUIRE(stats_after_reorg);
    BOOST_CHECK_EQUAL(stats_after_reorg->total_subsidy, stats_before->total_subsidy);
    BOOST_CHECK(stats_after_reorg->total_coinbase_amount == stats_before->total_coinbase_amount);
    BOOST_REQUIRE(stats_after_reorg->total_amount);
    BOOST_REQUIRE(stats_before->total_amount);
    BOOST_CHECK_EQUAL(*stats_after_reorg->total_amount, *stats_before->total_amount);

    const CBlock replacement_block{CreateAndProcessBlock(
        {}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()))};
    BOOST_REQUIRE(hive_stats_index->BlockUntilSyncedToCurrentChain());
    const CBlockIndex* replacement_tip;
    {
        LOCK(cs_main);
        replacement_tip = chainman.ActiveChain().Tip();
    }
    BOOST_REQUIRE(replacement_tip);
    BOOST_CHECK_EQUAL(replacement_tip->GetBlockHash(), replacement_block.GetHash());
    const auto replacement_stats{hive_stats_index->LookUpStats(*replacement_tip)};
    BOOST_REQUIRE(replacement_stats);
    const CAmount replacement_subsidy{GetBlockSubsidy(replacement_tip->nHeight, consensus)};
    BOOST_CHECK_EQUAL(replacement_stats->total_subsidy, stats_before->total_subsidy + replacement_subsidy);
    BOOST_CHECK(replacement_stats->total_coinbase_amount ==
                stats_before->total_coinbase_amount + arith_uint256{static_cast<uint64_t>(replacement_subsidy)});
    BOOST_REQUIRE(replacement_stats->total_amount);
    BOOST_CHECK_EQUAL(*replacement_stats->total_amount, *stats_before->total_amount + replacement_subsidy);

    chainman.ActiveChainstate().ForceFlushStateToDisk();
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    hive_stats_index->Stop();
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    hive_stats_index.reset();
    CoinStatsIndex reopened_stats_index{interfaces::MakeChain(m_node), 1_MiB, false, false};
    BOOST_REQUIRE(reopened_stats_index.Init());
    reopened_stats_index.Sync();
    const IndexSummary reopened_summary{reopened_stats_index.GetSummary()};
    BOOST_TEST_MESSAGE("reopened CoinStatsIndex sync=" << reopened_summary.synced
                       << " height=" << reopened_summary.best_block_height
                       << " hash=" << reopened_summary.best_block_hash.ToString());
    BOOST_REQUIRE_MESSAGE(reopened_stats_index.BlockUntilSyncedToCurrentChain(),
                          "reopened CoinStatsIndex did not sync to the active replacement tip");
    const auto persisted_replacement_stats{reopened_stats_index.LookUpStats(*replacement_tip)};
    BOOST_REQUIRE(persisted_replacement_stats);
    BOOST_CHECK_EQUAL(persisted_replacement_stats->total_subsidy, replacement_stats->total_subsidy);
    BOOST_CHECK(persisted_replacement_stats->total_coinbase_amount == replacement_stats->total_coinbase_amount);
    BOOST_CHECK(persisted_replacement_stats->total_amount == replacement_stats->total_amount);
    reopened_stats_index.Stop();
    wallet->SetBeeKeeperWakeCallback({});
}

BOOST_FIXTURE_TEST_CASE(MazaBeeKeeperNodeContinuationRejectsStaleTipAttempt, ListCoinsTestingSetup)
{
    auto& chainman{*Assert(m_node.chainman)};
    const auto* tip{chainman.ActiveChain().Tip()};
    BOOST_REQUIRE(tip);
    const int active_height{tip->nHeight};

    WalletContext context;
    context.chain = m_node.chain.get();
    context.args = Assert(m_node.args);
    {
        LOCK(context.wallets_mutex);
        context.wallets.emplace_back(wallet.get(), [](CWallet*) {});
    }
    node::InstallBeeKeeperWakeCallbacks(context);
    std::function<void(const CWallet::BeeKeeperAttempt&)> callback;
    {
        LOCK(wallet->cs_wallet);
        callback = wallet->m_beekeeper_wake_callback;
    }
    BOOST_REQUIRE(callback);

    CWallet::BeeKeeperAttempt stale_attempt;
    stale_attempt.tip_hash = uint256{1}.ToString();
    if (stale_attempt.tip_hash == tip->GetBlockHash().ToString()) {
        stale_attempt.tip_hash = uint256{2}.ToString();
    }
    {
        ASSERT_DEBUG_LOG("Maza BeeKeeper wake rejected attempt bound to stale tip height=");
        callback(stale_attempt);
        std::this_thread::sleep_for(std::chrono::milliseconds{100});
    }
    BOOST_CHECK_EQUAL(chainman.ActiveChain().Height(), active_height);
    wallet->SetBeeKeeperWakeCallback({});
}

BOOST_FIXTURE_TEST_CASE(MazaListUnspentPreservesAboveBitcoinLimitMazaOutput, ListCoinsTestingSetup)
{
    auto& chainman{*Assert(m_node.chainman)};
    constexpr CAmount output_value{30'000'000 * COIN};
    BOOST_REQUIRE_GT(output_value, MAX_MONEY);
    const auto destination{*Assert(wallet->GetNewDestination(OutputType::LEGACY, "maza-listunspent"))};
    CMutableTransaction funding_tx;
    funding_tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{17}), 0});
    funding_tx.vout.emplace_back(output_value, GetScriptForDestination(destination));
    funding_tx.vout.emplace_back(output_value, GetScriptForDestination(destination));
    const CTransactionRef funding{MakeTransactionRef(std::move(funding_tx))};
    {
        LOCK(cs_main);
        chainman.ActiveChainstate().CoinsTip().AddCoin(
            COutPoint{funding->GetHash(), 0},
            Coin{funding->vout.front(), chainman.ActiveChain().Height(), false}, false);
        chainman.ActiveChainstate().CoinsTip().AddCoin(
            COutPoint{funding->GetHash(), 1},
            Coin{funding->vout.at(1), chainman.ActiveChain().Height(), false}, false);
    }
    wallet->AddToWallet(funding, TxStateConfirmed{chainman.ActiveChain().Tip()->GetBlockHash(),
                                                  chainman.ActiveChain().Height(), 1});

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.args = Assert(m_node.args);
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet.get(), [](CWallet*) {});
    }
    const auto commands{GetWalletRPCCommands()};
    const auto command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "listunspent";
    })};
    BOOST_REQUIRE(command != commands.end());
    JSONRPCRequest request;
    request.context = &rpc_context;
    request.strMethod = "listunspent";
    request.params = UniValue::VARR;
    request.params.push_back(0);
    request.params.push_back(9999999);
    request.params.push_back(UniValue::VARR);
    request.params.push_back(true);
    request.params.push_back(UniValue::VOBJ);
    UniValue result;
    BOOST_REQUIRE(command->actor(request, result, true));
    const auto found{std::find_if(result.getValues().begin(), result.getValues().end(),
        [&](const UniValue& entry) { return entry["txid"].get_str() == funding->GetHash().GetHex(); })};
    BOOST_REQUIRE(found != result.getValues().end());
    BOOST_CHECK_EQUAL(std::count_if(result.getValues().begin(), result.getValues().end(),
        [&](const UniValue& entry) { return entry["txid"].get_str() == funding->GetHash().GetHex(); }), 2);
    BOOST_CHECK_EQUAL(AmountFromValue((*found)["amount"]), output_value);

    const auto gettransaction_command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "gettransaction";
    })};
    BOOST_REQUIRE(gettransaction_command != commands.end());
    JSONRPCRequest gettransaction_request;
    gettransaction_request.context = &rpc_context;
    gettransaction_request.strMethod = "gettransaction";
    gettransaction_request.params = UniValue{UniValue::VARR};
    gettransaction_request.params.push_back(funding->GetHash().GetHex());
    gettransaction_request.params.push_back(false);
    gettransaction_request.params.push_back(false);
    UniValue gettransaction_result;
    BOOST_REQUIRE(gettransaction_command->actor(gettransaction_request, gettransaction_result, true));
    BOOST_CHECK_EQUAL(AmountFromValue(gettransaction_result["amount"]), 2 * output_value);

    const auto listtransactions_command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "listtransactions";
    })};
    BOOST_REQUIRE(listtransactions_command != commands.end());
    JSONRPCRequest listtransactions_request;
    listtransactions_request.context = &rpc_context;
    listtransactions_request.strMethod = "listtransactions";
    listtransactions_request.params = UniValue{UniValue::VARR};
    listtransactions_request.params.push_back("*");
    listtransactions_request.params.push_back(10);
    listtransactions_request.params.push_back(0);
    listtransactions_request.params.push_back(false);
    UniValue listtransactions_result;
    BOOST_REQUIRE(listtransactions_command->actor(listtransactions_request, listtransactions_result, true));
    CAmount listed_total{0};
    size_t listed_count{0};
    for (const UniValue& entry : listtransactions_result.getValues()) {
        if (entry["txid"].get_str() != funding->GetHash().GetHex()) continue;
        listed_total += AmountFromValue(entry["amount"]);
        ++listed_count;
    }
    BOOST_CHECK_EQUAL(listed_count, 2U);
    BOOST_CHECK_EQUAL(listed_total, 2 * output_value);

    const auto listsinceblock_command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "listsinceblock";
    })};
    BOOST_REQUIRE(listsinceblock_command != commands.end());
    JSONRPCRequest listsinceblock_request;
    listsinceblock_request.context = &rpc_context;
    listsinceblock_request.strMethod = "listsinceblock";
    listsinceblock_request.params = UniValue{UniValue::VARR};
    for (int i{0}; i < 6; ++i) listsinceblock_request.params.push_back(UniValue{});
    UniValue listsinceblock_result;
    BOOST_REQUIRE(listsinceblock_command->actor(listsinceblock_request, listsinceblock_result, true));
    const auto& since_transactions{listsinceblock_result["transactions"].getValues()};
    CAmount since_total{0};
    size_t since_count{0};
    for (const UniValue& entry : since_transactions) {
        if (entry["txid"].get_str() != funding->GetHash().GetHex()) continue;
        since_total += AmountFromValue(entry["amount"]);
        ++since_count;
    }
    BOOST_CHECK_EQUAL(since_count, 2U);
    BOOST_CHECK_EQUAL(since_total, 2 * output_value);

    constexpr CAmount fee{1'000};
    const CAmount sent_amount{2 * output_value - fee};
    BOOST_CHECK_GT(sent_amount, MAX_MONEY);
    CMutableTransaction spend_tx;
    spend_tx.vin.emplace_back(COutPoint{funding->GetHash(), 0});
    spend_tx.vin.emplace_back(COutPoint{funding->GetHash(), 1});
    spend_tx.vout.emplace_back(sent_amount, CScript{} << OP_TRUE);
    const CTransactionRef spend{MakeTransactionRef(std::move(spend_tx))};
    BOOST_REQUIRE(wallet->AddToWallet(spend, TxStateInactive{}));

    JSONRPCRequest spend_request;
    spend_request.context = &rpc_context;
    spend_request.strMethod = "gettransaction";
    spend_request.params = UniValue{UniValue::VARR};
    spend_request.params.push_back(spend->GetHash().GetHex());
    spend_request.params.push_back(false);
    spend_request.params.push_back(false);
    UniValue spend_result;
    BOOST_REQUIRE(gettransaction_command->actor(spend_request, spend_result, true));
    BOOST_CHECK_EQUAL(spend_result["amount"].getValStr(), ValueFromAmount(-sent_amount).getValStr());
    BOOST_CHECK_EQUAL(spend_result["fee"].getValStr(), ValueFromAmount(-fee).getValStr());

    UniValue spend_listtransactions_result;
    BOOST_REQUIRE(listtransactions_command->actor(listtransactions_request, spend_listtransactions_result, true));
    const auto sent_entry{std::find_if(spend_listtransactions_result.getValues().begin(), spend_listtransactions_result.getValues().end(),
        [&](const UniValue& entry) { return entry["txid"].get_str() == spend->GetHash().GetHex(); })};
    BOOST_REQUIRE(sent_entry != spend_listtransactions_result.getValues().end());
    BOOST_CHECK_EQUAL((*sent_entry)["category"].get_str(), "send");
    BOOST_CHECK_EQUAL((*sent_entry)["amount"].getValStr(), ValueFromAmount(-sent_amount).getValStr());
    BOOST_CHECK_EQUAL((*sent_entry)["fee"].getValStr(), ValueFromAmount(-fee).getValStr());

    UniValue spend_listsinceblock_result;
    BOOST_REQUIRE(listsinceblock_command->actor(listsinceblock_request, spend_listsinceblock_result, true));
    const auto sent_since_entry{std::find_if(spend_listsinceblock_result["transactions"].getValues().begin(), spend_listsinceblock_result["transactions"].getValues().end(),
        [&](const UniValue& entry) { return entry["txid"].get_str() == spend->GetHash().GetHex(); })};
    BOOST_REQUIRE(sent_since_entry != spend_listsinceblock_result["transactions"].getValues().end());
    BOOST_CHECK_EQUAL((*sent_since_entry)["category"].get_str(), "send");
    BOOST_CHECK_EQUAL((*sent_since_entry)["amount"].getValStr(), ValueFromAmount(-sent_amount).getValStr());
    BOOST_CHECK_EQUAL((*sent_since_entry)["fee"].getValStr(), ValueFromAmount(-fee).getValStr());
}

BOOST_FIXTURE_TEST_CASE(MazaListUnspentAmountFiltersUseActiveMoneyRange, ListCoinsTestingSetup)
{
    auto& chainman{*Assert(m_node.chainman)};
    constexpr CAmount output_value{30'000'000 * COIN};
    const auto destination{*Assert(wallet->GetNewDestination(OutputType::LEGACY, "maza-listunspent-filter"))};
    CMutableTransaction funding_tx;
    funding_tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{18}), 0});
    funding_tx.vout.emplace_back(output_value, GetScriptForDestination(destination));
    funding_tx.vout.emplace_back(output_value, GetScriptForDestination(destination));
    const CTransactionRef funding{MakeTransactionRef(std::move(funding_tx))};
    {
        LOCK(cs_main);
        chainman.ActiveChainstate().CoinsTip().AddCoin(
            COutPoint{funding->GetHash(), 0},
            Coin{funding->vout.front(), chainman.ActiveChain().Height(), false}, false);
        chainman.ActiveChainstate().CoinsTip().AddCoin(
            COutPoint{funding->GetHash(), 1},
            Coin{funding->vout.at(1), chainman.ActiveChain().Height(), false}, false);
    }
    wallet->AddToWallet(funding, TxStateConfirmed{chainman.ActiveChain().Tip()->GetBlockHash(),
                                                  chainman.ActiveChain().Height(), 1});

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.args = Assert(m_node.args);
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet.get(), [](CWallet*) {});
    }
    const auto commands{GetWalletRPCCommands()};
    const auto command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "listunspent";
    })};
    BOOST_REQUIRE(command != commands.end());
    auto invoke = [&](CAmount min_amount, CAmount max_amount, CAmount min_sum) {
        JSONRPCRequest request;
        request.context = &rpc_context;
        request.strMethod = "listunspent";
        request.params = UniValue::VARR;
        request.params.push_back(0);
        request.params.push_back(9999999);
        request.params.push_back(UniValue::VARR);
        request.params.push_back(true);
        UniValue options{UniValue::VOBJ};
        options.pushKV("minimumAmount", ValueFromAmount(min_amount));
        options.pushKV("maximumAmount", ValueFromAmount(max_amount));
        options.pushKV("minimumSumAmount", ValueFromAmount(min_sum));
        request.params.push_back(options);
        UniValue result;
        BOOST_REQUIRE(command->actor(request, result, true));
        return result;
    };

    const auto exact{invoke(output_value, output_value, output_value)};
    BOOST_REQUIRE_EQUAL(exact.size(), 1U);
    BOOST_CHECK_EQUAL(exact[0]["txid"].get_str(), funding->GetHash().GetHex());
    BOOST_CHECK_EQUAL(AmountFromValue(exact[0]["amount"]), output_value);
    const auto too_high{invoke(output_value + 1, output_value + 1, output_value + 1)};
    BOOST_CHECK(too_high.empty());

    const CAmount expected_sum{2 * output_value};
    BOOST_CHECK_GT(expected_sum, MAX_MONEY);
    const auto cumulative{invoke(output_value, output_value, expected_sum)};
    BOOST_REQUIRE_EQUAL(cumulative.size(), 2U);
    CAmount cumulative_total{0};
    for (const UniValue& utxo : cumulative.getValues()) {
        cumulative_total += AmountFromValue(utxo["amount"]);
    }
    BOOST_CHECK_EQUAL(cumulative_total, expected_sum);
    BOOST_CHECK_LE(cumulative_total, Params().GetConsensus().max_money);

    const CAmount max_money{Params().GetConsensus().max_money};
    BOOST_CHECK_EXCEPTION(invoke(0, max_money, max_money + 1), UniValue,
        [](const UniValue& error) {
            return error.find_value("code").getInt<int>() == RPC_TYPE_ERROR &&
                error.find_value("message").get_str() == "Amount out of range";
        });
}

BOOST_FIXTURE_TEST_CASE(MazaWalletHighValueBctCollectorUsesGrossPopulation, ListCoinsTestingSetup)
{
    auto& chainman{*Assert(m_node.chainman)};
    auto& consensus{const_cast<Consensus::Params&>(chainman.GetConsensus())};
    auto& hive{consensus.maza.hive_gate};
    constexpr CAmount GROSS_BCT_COST{2'000'000'000LL * COIN};
    constexpr CAmount FUNDING_VALUE{2'100'000'000LL * COIN};
    // This test exercises high-value accounting and template wiring, not solve
    // probability. Keep a large funded population so the active Hive target
    // cannot make the fixture intermittently run out of passing bees.
    hive.bee_min_cost = 1'000'000 * COIN;

    const auto honey{*Assert(wallet->GetNewDestination(OutputType::LEGACY, "high-bct-collector-honey"))};
    const auto change{*Assert(wallet->GetNewDestination(OutputType::LEGACY, "high-bct-collector-change"))};
    const auto funding_destination{*Assert(wallet->GetNewDestination(OutputType::LEGACY, "high-bct-collector-funding"))};
    CMutableTransaction funding_tx;
    funding_tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{4}), 0});
    funding_tx.vout.emplace_back(FUNDING_VALUE, GetScriptForDestination(funding_destination));
    const CTransactionRef funding{MakeTransactionRef(std::move(funding_tx))};
    const COutPoint funding_outpoint{funding->GetHash(), 0};
    {
        LOCK(cs_main);
        chainman.ActiveChainstate().CoinsTip().AddCoin(
            funding_outpoint, Coin{funding->vout[0], chainman.ActiveChain().Height(), false}, false);
    }
    wallet->AddToWallet(funding, TxStateConfirmed{chainman.ActiveChain().Tip()->GetBlockHash(),
                                                  chainman.ActiveChain().Height(), 1});
    const auto payout{*Assert(wallet->GetHivePayoutScript(honey))};
    const CScript creation{hive.bee_creation_script.begin(), hive.bee_creation_script.end()};
    const auto bct_script{maza::BuildBctHoneyScript(creation, payout)};
    BOOST_REQUIRE(bct_script);
    const CAmount donation{maza::LegacyHiveContribution(GROSS_BCT_COST, hive.contribution_factor)};
    std::vector<CRecipient> outputs{
        CRecipient{CNoDestination{}, GROSS_BCT_COST - donation, false, *bct_script},
        CRecipient{CNoDestination{}, donation, false,
                   CScript(hive.donation_script.begin(), hive.donation_script.end())},
    };
    CCoinControl control;
    control.Select(funding_outpoint).SetTxOut(funding->vout[0]);
    control.destChange = change;
    const auto created{CreateTransaction(*wallet, outputs, /*change_pos=*/2, control, true)};
    BOOST_REQUIRE_MESSAGE(created, util::ErrorString(created).original);
    wallet->CommitTransaction(created->tx);
    const auto bct_block{CreateAndProcessBlock(
        {CMutableTransaction(*created->tx)}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()))};
    BOOST_CHECK_EQUAL(bct_block.vtx.at(1)->GetHash(), created->tx->GetHash());
    {
        LOCK(wallet->cs_wallet);
        wallet->SetLastBlockProcessed(chainman.ActiveChain().Height(),
                                      chainman.ActiveChain().Tip()->GetBlockHash());
        wallet->mapWallet.at(created->tx->GetHash()).m_state = TxStateConfirmed{
            chainman.ActiveChain().Tip()->GetBlockHash(), chainman.ActiveChain().Height(), 1};
    }
    const auto* bct_confirmation{std::get_if<TxStateConfirmed>(
        &wallet->mapWallet.at(created->tx->GetHash()).m_state)};
    BOOST_REQUIRE(bct_confirmation);
    BOOST_CHECK_EQUAL(bct_confirmation->confirmed_block_height,
                      chainman.ActiveChain().Height());
    BOOST_CHECK_EQUAL(wallet->GetTxDepthInMainChain(wallet->mapWallet.at(created->tx->GetHash())), 1);
    const auto bct_height{static_cast<uint32_t>(chainman.ActiveChain().Height())};
    for (int depth{0}; depth < hive.bee_gestation_blocks + 1; ++depth) {
        CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
        LOCK(wallet->cs_wallet);
        wallet->SetLastBlockProcessed(chainman.ActiveChain().Height(),
                                      chainman.ActiveChain().Tip()->GetBlockHash());
    }
    BOOST_CHECK_EQUAL(WITH_LOCK(wallet->cs_wallet, return wallet->GetTxDepthInMainChain(
                          wallet->mapWallet.at(created->tx->GetHash()))),
                      hive.bee_gestation_blocks + 2);
    const auto candidate{maza::CandidateFromWalletTx(
        *created->tx, bct_height, creation,
        CScript(hive.donation_script.begin(), hive.donation_script.end()), hive.contribution_factor)};
    BOOST_REQUIRE(candidate);
    const auto bee_count{maza::CheckBeeCount(
        {static_cast<int>(candidate->creation_height), candidate->value}, 0,
        maza::BeeCostParams{hive.bee_min_difficulty, hive.bee_halving_interval,
                            hive.bee_cost_factor, hive.bee_min_cost})};
    const auto mature{maza::CollectMatureBcts(
        std::span<const maza::HiveBctCandidate>{&*candidate, 1},
        chainman.ActiveChain().Height(),
        maza::BeeAgeLimits{hive.bee_gestation_blocks, hive.bee_lifespan_blocks},
        maza::BeeCostParams{hive.bee_min_difficulty, hive.bee_halving_interval,
                            hive.bee_cost_factor, hive.bee_min_cost})};
    BOOST_REQUIRE_EQUAL(mature.size(), 1U);
    BOOST_CHECK_EQUAL(candidate->value, GROSS_BCT_COST);
    BOOST_CHECK_GT(mature[0].window.count, 0U);
    BOOST_CHECK_EQUAL(mature[0].creation_height, bct_height);
    BOOST_CHECK_EQUAL(mature[0].window.count, bee_count.count);
    const auto selected{maza::SelectMatureBct(
        std::vector<maza::HiveBctCandidate>{*candidate}, chainman.ActiveChain().Height(),
        maza::BeeAgeLimits{hive.bee_gestation_blocks, hive.bee_lifespan_blocks},
        maza::BeeCostParams{hive.bee_min_difficulty, hive.bee_halving_interval,
                            hive.bee_cost_factor, hive.bee_min_cost})};
    BOOST_REQUIRE(selected);
    BOOST_CHECK_EQUAL(selected->window.txid_text, created->tx->GetHash().GetHex());
    BOOST_CHECK_EQUAL(selected->window.count, bee_count.count);
    const auto challenge{maza::HiveChallenge(*chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(challenge);
    const auto high_value_template{wallet->CreateHiveBlockTemplate(
        chainman.ActiveChainstate(), m_node.mempool.get(), honey,
        selected->window.offset, selected->creation_height,
        selected->community_contribution, selected->window.txid_text, *challenge)};
    BOOST_REQUIRE(high_value_template);
    BOOST_REQUIRE(!high_value_template->block.vtx.empty());
    const auto high_value_proof{maza::DecodeHiveProofScript(
        high_value_template->block.vtx.front()->vout.front().scriptPubKey,
        static_cast<uint32_t>(chainman.ActiveChain().Height() + 1),
        maza::HiveProofNetwork::REGTEST)};
    BOOST_REQUIRE(high_value_proof);
    BOOST_CHECK_EQUAL(high_value_proof->bct_txid_text, created->tx->GetHash().GetHex());
    BOOST_CHECK_EQUAL(high_value_proof->claimed_bct_height, bct_height);
    WalletContext beekeeper_context;
    beekeeper_context.chain = m_node.chain.get();
    beekeeper_context.args = Assert(m_node.args);
    {
        LOCK(beekeeper_context.wallets_mutex);
        beekeeper_context.wallets.emplace_back(wallet.get(), [](CWallet*) {});
    }
    node::InstallBeeKeeperWakeCallbacks(beekeeper_context);
    const int parent_height{chainman.ActiveChain().Height()};
    const auto node_wake_result{wallet->WakeBeeKeeperForTip()};
    BOOST_CHECK_EQUAL(static_cast<int>(node_wake_result), static_cast<int>(
        maza::BeeKeeperWakeState::GateResult::WAIT_CHAIN));
    // The production continuation is intentionally delayed/coalesced on its
    // worker so wallet notifications never block. Wait for that asynchronous
    // work instead of asserting against the tip synchronously.
    const auto accepted_deadline{std::chrono::steady_clock::now() + std::chrono::seconds{10}};
    while (chainman.ActiveChain().Height() == parent_height &&
           std::chrono::steady_clock::now() < accepted_deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds{10});
    }
    BOOST_CHECK_EQUAL(chainman.ActiveChain().Height(), parent_height + 1);
    const auto* hive_tip{chainman.ActiveChain().Tip()};
    BOOST_REQUIRE(hive_tip);
    const auto* hive_index{chainman.m_blockman.LookupBlockIndex(hive_tip->GetBlockHash())};
    BOOST_REQUIRE(hive_index);
    CBlock accepted_hive_block;
    BOOST_REQUIRE(chainman.m_blockman.ReadBlock(accepted_hive_block, *hive_index));
    BOOST_REQUIRE(!accepted_hive_block.vtx.empty());
    const auto accepted_high_value_proof{maza::DecodeHiveProofScript(
        accepted_hive_block.vtx.front()->vout.front().scriptPubKey,
        static_cast<uint32_t>(hive_tip->nHeight), maza::HiveProofNetwork::REGTEST)};
    BOOST_REQUIRE(accepted_high_value_proof);
    BOOST_CHECK_EQUAL(accepted_high_value_proof->bct_txid_text, created->tx->GetHash().GetHex());
    const auto immature{maza::CollectMatureBcts(
        std::span<const maza::HiveBctCandidate>{&*candidate, 1},
        static_cast<int>(bct_height + hive.bee_gestation_blocks),
        maza::BeeAgeLimits{hive.bee_gestation_blocks, hive.bee_lifespan_blocks},
        maza::BeeCostParams{hive.bee_min_difficulty, hive.bee_halving_interval,
                            hive.bee_cost_factor, hive.bee_min_cost})};
    BOOST_CHECK(immature.empty());
    const auto expired{maza::CollectMatureBcts(
        std::span<const maza::HiveBctCandidate>{&*candidate, 1},
        static_cast<int>(bct_height + hive.bee_gestation_blocks + hive.bee_lifespan_blocks + 1),
        maza::BeeAgeLimits{hive.bee_gestation_blocks, hive.bee_lifespan_blocks},
        maza::BeeCostParams{hive.bee_min_difficulty, hive.bee_halving_interval,
                            hive.bee_cost_factor, hive.bee_min_cost})};
    BOOST_CHECK(expired.empty());
}

struct MazaTestnetCreateBeesRpcSetup : TestingSetup
{
    MazaTestnetCreateBeesRpcSetup() : TestingSetup{ChainType::TESTNET} {}
};

BOOST_FIXTURE_TEST_CASE(MazaCreateBeesRpcRejectsInactiveAboveCutoffBranch, MazaTestnetCreateBeesRpcSetup)
{
    auto& chainman{*m_node.chainman};
    auto& consensus{const_cast<Consensus::Params&>(chainman.GetConsensus())};
    consensus.maza.hive_activation_height = 30;
    consensus.vDeployments[Consensus::DEPLOYMENT_MAZA_MINOTAURX].nStartTime =
        Consensus::BIP9Deployment::NEVER_ACTIVE;

    std::vector<CBlockIndex> inactive_branch(51);
    for (int height{0}; height < static_cast<int>(inactive_branch.size()); ++height) {
        auto& index{inactive_branch[height]};
        index.nHeight = height;
        index.pprev = height == 0 ? nullptr : &inactive_branch[height - 1];
        index.nTime = 1'700'000'000 + height * 600;
        index.nVersion = VERSIONBITS_TOP_BITS;
        index.nBits = 0x207fffff;
        index.BuildSkip();
    }
    BOOST_REQUIRE_GT(inactive_branch.back().nHeight + 1, consensus.maza.hive_activation_height);
    {
        LOCK(cs_main);
        chainman.ActiveChain().SetTip(inactive_branch.back());
        BOOST_CHECK_EQUAL(chainman.ActiveChain().Height(), inactive_branch.back().nHeight);
        BOOST_CHECK(chainman.ActiveChain().Tip() == &inactive_branch.back());
        BOOST_CHECK(!MazaCreateBeesAvailableAfter(
            chainman.ActiveChain().Tip(), consensus, chainman.m_versionbitscache));
    }

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.args = m_node.args;
    auto wallet{std::make_shared<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase())};
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet);
    }

    const auto commands{GetWalletRPCCommands()};
    const auto createbees{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& command) {
        return command.name == "createbees";
    })};
    BOOST_REQUIRE(createbees != commands.end());
    JSONRPCRequest request;
    request.context = &rpc_context;
    request.strMethod = "createbees";
    request.params = UniValue(UniValue::VARR);
    request.params.push_back(1);
    request.params.push_back(true);
    request.params.push_back(NullUniValue);
    request.params.push_back(NullUniValue);
    UniValue result;
    BOOST_CHECK_EXCEPTION(createbees->actor(request, result, true), UniValue,
        [](const UniValue& error) {
            return error.find_value("message").get_str() ==
                "createbees is not available before Hive activation";
        });
}

BOOST_FIXTURE_TEST_CASE(MazaCreateBeesOutputOrder, ListCoinsTestingSetup)
{
    const auto& hive{Assert(m_node.chainman)->GetParams().GetConsensus().maza.hive_gate};
    const auto cost{CalculateHiveBctCost(hive, /*height=*/100, /*bee_count=*/1, /*contribute=*/true)};
    BOOST_REQUIRE(cost);
    const auto output_values{HiveBctOutputsForCost(*cost, /*contribute=*/true, hive.contribution_factor)};
    BOOST_REQUIRE(output_values);
    const CAmount donation_amount{output_values->contribution};
    const CAmount bct_value{output_values->bct};

    const auto funding{*Assert(wallet->GetNewDestination(OutputType::LEGACY, "hive-funding"))};
    AddTx(CRecipient{funding, *cost + 2 * COIN, false, GetScriptForDestination(funding)});
    const auto bct{*Assert(wallet->GetNewDestination(OutputType::LEGACY, "hive-bct"))};
    const auto change{*Assert(wallet->GetNewDestination(OutputType::LEGACY, "hive-change"))};
    const CScript donation_script{CScript() << OP_HASH160 << std::vector<unsigned char>(20, 0x42) << OP_EQUAL};
    const std::vector<CRecipient> recipients{
        {CNoDestination{}, bct_value, false, GetScriptForDestination(bct)},
        {CNoDestination{}, donation_amount, false, donation_script},
    };
    CCoinControl coin_control;
    coin_control.destChange = change;
    const auto result{CreateTransaction(*wallet, recipients, recipients.size(), coin_control, true)};
    BOOST_REQUIRE(result);
    BOOST_REQUIRE_EQUAL(result->tx->vout.size(), recipients.size() + 1);
    BOOST_CHECK_EQUAL(HexStr(result->tx->vout[0].scriptPubKey), HexStr(GetScriptForDestination(bct)));
    BOOST_CHECK_EQUAL(result->tx->vout[0].nValue, bct_value);
    BOOST_CHECK_EQUAL(HexStr(result->tx->vout[1].scriptPubKey), HexStr(donation_script));
    BOOST_CHECK_EQUAL(result->tx->vout[1].nValue, donation_amount);
    BOOST_CHECK_EQUAL(HexStr(result->tx->vout.back().scriptPubKey), HexStr(GetScriptForDestination(change)));

    // The no-contribution form must keep the same invariant: the BCT remains
    // vout 0 and wallet change is appended after it, rather than being
    // inserted ahead of the consensus output by generic coin selection.
    const std::vector<CRecipient> no_contribution{{CNoDestination{}, COIN, false, GetScriptForDestination(bct)}};
    const auto no_contribution_result{CreateTransaction(*wallet, no_contribution, no_contribution.size(), coin_control, true)};
    BOOST_REQUIRE(no_contribution_result);
    BOOST_REQUIRE_EQUAL(no_contribution_result->tx->vout.size(), no_contribution.size() + 1);
    BOOST_CHECK_EQUAL(HexStr(no_contribution_result->tx->vout.front().scriptPubKey),
                      HexStr(GetScriptForDestination(bct)));
    BOOST_CHECK_EQUAL(no_contribution_result->tx->vout.front().nValue, COIN);
    BOOST_CHECK_EQUAL(HexStr(no_contribution_result->tx->vout.back().scriptPubKey),
                      HexStr(GetScriptForDestination(change)));
    BOOST_CHECK_EQUAL(HexStr(no_contribution_result->tx->vout[HiveBctConsensusOutputCount(false)].scriptPubKey),
                      HexStr(GetScriptForDestination(change)));
}

BOOST_FIXTURE_TEST_CASE(MazaHiveMiningScriptsTest, ListCoinsTestingSetup)
{
    const auto destination{Assert(wallet->GetNewDestination(OutputType::LEGACY, "hive-mining"))};
    const auto scripts{wallet->CreateHiveMiningScripts(
        *destination, /*bee_nonce=*/7, /*bct_height=*/123,
        /*community_contribution=*/true,
        "0000000000000000000000000000000000000000000000000000000000000000",
        "wallet-owned-hive-challenge")};
    BOOST_REQUIRE(scripts);

    std::vector<std::vector<unsigned char>> solutions;
    BOOST_CHECK_EQUAL(Solver(scripts->second, solutions), TxoutType::PUBKEYHASH);
    BOOST_CHECK(!scripts->first.empty());
    BOOST_CHECK_EQUAL(scripts->first[0], OP_RETURN);
}

BOOST_FIXTURE_TEST_CASE(MazaHiveMiningScriptsRequireBctBinding, ListCoinsTestingSetup)
{
    const auto destination{Assert(wallet->GetNewDestination(OutputType::LEGACY, "hive-binding"))};
    const std::string txid(64, '0');
    BOOST_CHECK(!wallet->CreateHiveMiningScripts(*destination, /*bee_nonce=*/7,
                                                  /*bct_height=*/123,
                                                  /*community_contribution=*/false,
                                                  /*bct_txid=*/"",
                                                  /*deterministic_challenge=*/"challenge"));
    BOOST_CHECK(!wallet->CreateHiveMiningScripts(*destination, /*bee_nonce=*/7,
                                                  /*bct_height=*/123,
                                                  /*community_contribution=*/false,
                                                  txid,
                                                  /*deterministic_challenge=*/""));
    BOOST_CHECK(!wallet->CreateHiveMiningScripts(*destination, /*bee_nonce=*/7,
                                                  /*bct_height=*/123,
                                                  /*community_contribution=*/false,
                                                  std::string(64, 'g'),
                                                  /*deterministic_challenge=*/"challenge"));
    BOOST_CHECK(!wallet->CreateHiveMiningScripts(*destination, /*bee_nonce=*/7,
                                                  /*bct_height=*/123,
                                                  /*community_contribution=*/false,
                                                  std::string(63, '0'),
                                                  /*deterministic_challenge=*/"challenge"));
}

BOOST_FIXTURE_TEST_CASE(MazaHiveMiningScriptsWalletSignsConfirmedBinding, ListCoinsTestingSetup)
{
    const auto destination{Assert(wallet->GetNewDestination(OutputType::LEGACY, "hive-proof"))};
    const auto* tip{Assert(m_node.chainman)->ActiveChain().Tip()};
    BOOST_REQUIRE(tip);
    const auto challenge{maza::HiveChallenge(*tip)};
    BOOST_REQUIRE(challenge);

    // This is the smallest positive wallet-owned proof fixture: the destination
    // is wallet-controlled, the BCT identity is canonical hex, and the signing
    // challenge is derived from the active chain.  Template/process acceptance
    // remains a separate maturity-and-consensus fixture.
    const auto scripts{wallet->CreateHiveMiningScripts(
        *destination, /*bee_nonce=*/7, static_cast<uint32_t>(tip->nHeight),
        /*community_contribution=*/false,
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        *challenge)};
    BOOST_REQUIRE(scripts);
    BOOST_REQUIRE(!scripts->first.empty());
    BOOST_CHECK(scripts->second == GetScriptForDestination(*destination));

    const auto proof{maza::DecodeHiveProofScript(
        std::span<const unsigned char>{scripts->first.data(), scripts->first.size()},
        static_cast<uint32_t>(tip->nHeight + 1), maza::HiveProofNetwork::REGTEST)};
    BOOST_REQUIRE(proof);
    BOOST_CHECK_EQUAL(proof->bee_nonce, 7U);
    BOOST_CHECK_EQUAL(proof->claimed_bct_height, static_cast<uint32_t>(tip->nHeight));
    BOOST_CHECK(!proof->community_contribution);
    BOOST_CHECK_EQUAL(proof->bct_txid_text,
                      "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
}

BOOST_FIXTURE_TEST_CASE(MazaHiveBlockTemplateWalletOwned, ListCoinsTestingSetup)
{
    const auto destination{Assert(wallet->GetNewDestination(OutputType::LEGACY, "hive-template"))};
    // A fabricated BCT binding must not produce a template: the internal
    // assembler validates the proof against chainstate before returning it.
    BOOST_CHECK_THROW(wallet->CreateHiveBlockTemplate(
        Assert(m_node.chainman)->ActiveChainstate(), m_node.mempool.get(), *destination,
        /*bee_nonce=*/7, /*bct_height=*/123, /*community_contribution=*/true,
        "0000000000000000000000000000000000000000000000000000000000000000",
        "wallet-owned-hive-challenge"), std::runtime_error);
}

BOOST_FIXTURE_TEST_CASE(MazaBeeKeeperUnlockConsumesOneLockedTipRetry, ListCoinsTestingSetup)
{
    auto& chainman{*m_node.chainman};
    auto& consensus{const_cast<Consensus::Params&>(chainman.GetConsensus())};
    consensus.maza.hive_activation_height = 0;
    consensus.vDeployments[Consensus::DEPLOYMENT_MAZA_MINOTAURX].nStartTime =
        Consensus::BIP9Deployment::ALWAYS_ACTIVE;
    chainman.m_versionbitscache.Clear();
    BOOST_REQUIRE(MazaMinotaurXStateAfter(
        chainman.ActiveChain().Tip(), consensus, chainman.m_versionbitscache).active_for_child);
    wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    wallet->SetupDescriptorScriptPubKeyMans();
    FlatSigningProvider provider;
    const auto key{GenerateRandomKey()};
    std::string error;
    auto descriptors{Parse("combo(" + EncodeSecret(key) + ")", provider, error,
                           /*require_checksum=*/false)};
    BOOST_REQUIRE_EQUAL(descriptors.size(), 1U);
    WalletDescriptor descriptor{std::move(descriptors.front()), 0, 0, 1, 1};
    BOOST_REQUIRE(wallet->AddWalletDescriptor(descriptor, provider, "", false));
    SecureString passphrase{"maza-beekeeper-active-hive-retry"};
    BOOST_REQUIRE(wallet->EncryptWallet(passphrase));
    wallet->m_beekeeper_wake_state.Reset();

    BOOST_CHECK_EQUAL(static_cast<int>(wallet->WakeBeeKeeperForTip()),
                      static_cast<int>(maza::BeeKeeperWakeState::GateResult::WAIT_WALLET));
    SecureString wrong_passphrase{"incorrect-maza-beekeeper-passphrase"};
    BOOST_CHECK(!wallet->Unlock(wrong_passphrase));
    BOOST_CHECK(wallet->IsLocked());
    // A failed unlock must not consume the one retry reserved for the unlock
    // transition. A subsequent locked wake still reports WAIT_WALLET, and the
    // successful unlock itself should use that retry for this current tip.
    BOOST_CHECK_EQUAL(static_cast<int>(wallet->WakeBeeKeeperForTip()),
                      static_cast<int>(maza::BeeKeeperWakeState::GateResult::WAIT_WALLET));
    BOOST_REQUIRE(wallet->Unlock(passphrase));
    BOOST_CHECK_EQUAL(static_cast<int>(wallet->WakeBeeKeeperForTip()),
                      static_cast<int>(maza::BeeKeeperWakeState::GateResult::WAIT_CHAIN));
    BOOST_CHECK_EQUAL(static_cast<int>(wallet->WakeBeeKeeperForTip()),
                      static_cast<int>(maza::BeeKeeperWakeState::GateResult::WAIT_CHAIN));
    BOOST_CHECK(!wallet->m_beekeeper_wake_state.RetryCurrentTip());
    BOOST_REQUIRE(wallet->Lock());
    BOOST_CHECK(wallet->IsLocked());
    BOOST_CHECK_EQUAL(static_cast<int>(wallet->WakeBeeKeeperForTip()),
                      static_cast<int>(maza::BeeKeeperWakeState::GateResult::WAIT_WALLET));
    BOOST_REQUIRE(wallet->Unlock(passphrase));
    BOOST_CHECK(!wallet->IsLocked());
    BOOST_CHECK_EQUAL(static_cast<int>(wallet->WakeBeeKeeperForTip()),
                      static_cast<int>(maza::BeeKeeperWakeState::GateResult::WAIT_CHAIN));
    BOOST_CHECK(!wallet->m_beekeeper_wake_state.RetryCurrentTip());
    BOOST_REQUIRE(wallet->Lock());
}

BOOST_FIXTURE_TEST_CASE(MazaWalletEncryptTemporarilyUnlockDoesNotWakeBeeKeeper, ListCoinsTestingSetup)
{
    auto& chainman{*m_node.chainman};
    auto& consensus{const_cast<Consensus::Params&>(chainman.GetConsensus())};
    consensus.maza.hive_activation_height = 0;
    consensus.vDeployments[Consensus::DEPLOYMENT_MAZA_MINOTAURX].nStartTime =
        Consensus::BIP9Deployment::ALWAYS_ACTIVE;
    chainman.m_versionbitscache.Clear();
    BOOST_REQUIRE(MazaMinotaurXStateAfter(
        chainman.ActiveChain().Tip(), consensus, chainman.m_versionbitscache).active_for_child);

    wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    wallet->SetupDescriptorScriptPubKeyMans();
    FlatSigningProvider provider;
    const auto key{GenerateRandomKey()};
    std::string error;
    auto descriptors{Parse("combo(" + EncodeSecret(key) + ")", provider, error,
                           /*require_checksum=*/false)};
    BOOST_REQUIRE_EQUAL(descriptors.size(), 1U);
    WalletDescriptor descriptor{std::move(descriptors.front()), 0, 0, 1, 1};
    BOOST_REQUIRE(wallet->AddWalletDescriptor(descriptor, provider, "", false));

    const auto destination{Assert(wallet->GetNewDestination(OutputType::LEGACY,
                                                             "hive-encrypt-temporary-unlock"))};
    const auto& hive{consensus.maza.hive_gate};
    const CScript creation_script{hive.bee_creation_script.begin(), hive.bee_creation_script.end()};
    const auto payout_script{wallet->GetHivePayoutScript(*destination)};
    BOOST_REQUIRE(payout_script);
    const auto bct_script{maza::BuildBctHoneyScript(creation_script, *payout_script)};
    BOOST_REQUIRE(bct_script);
    CWalletTx& bct{AddTxWithRecipients({
        CRecipient{CNoDestination{}, 1000 * COIN, /*subtract_fee=*/false, *bct_script},
    }, /*change_pos=*/1)};
    const auto* confirmed{std::get_if<TxStateConfirmed>(&bct.m_state)};
    BOOST_REQUIRE(confirmed);
    const auto bct_height{confirmed->confirmed_block_height};
    for (int i{0}; i < hive.bee_gestation_blocks + 1; ++i) {
        CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    }
    {
        LOCK(wallet->cs_wallet);
        LOCK(chainman.GetMutex());
        wallet->SetLastBlockProcessed(chainman.ActiveChain().Height(),
                                      chainman.ActiveChain().Tip()->GetBlockHash());
    }
    BOOST_REQUIRE_GT(wallet->GetTxDepthInMainChain(bct), hive.bee_gestation_blocks);

    std::atomic<unsigned int> callback_calls{0};
    wallet->SetBeeKeeperWakeCallback([&](const CWallet::BeeKeeperAttempt&) {
        callback_calls.fetch_add(1, std::memory_order_relaxed);
    });
    BOOST_CHECK_EQUAL(callback_calls.load(std::memory_order_relaxed), 1U);

    SecureString passphrase{"maza-encrypt-temporary-unlock"};
    BOOST_REQUIRE(wallet->EncryptWallet(passphrase));
    BOOST_CHECK(wallet->IsLocked());
    BOOST_CHECK_EQUAL(callback_calls.load(std::memory_order_relaxed), 1U);
    wallet->SetBeeKeeperWakeCallback({});
}

BOOST_FIXTURE_TEST_CASE(MazaBeeKeeperUnlockDispatchesMatureOwnedBct, ListCoinsTestingSetup)
{
    auto& chainman{*m_node.chainman};
    auto& consensus{const_cast<Consensus::Params&>(chainman.GetConsensus())};
    consensus.maza.hive_activation_height = 0;
    consensus.vDeployments[Consensus::DEPLOYMENT_MAZA_MINOTAURX].nStartTime =
        Consensus::BIP9Deployment::ALWAYS_ACTIVE;
    chainman.m_versionbitscache.Clear();
    BOOST_REQUIRE(MazaMinotaurXStateAfter(
        chainman.ActiveChain().Tip(), consensus, chainman.m_versionbitscache).active_for_child);

    wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    wallet->SetupDescriptorScriptPubKeyMans();
    FlatSigningProvider provider;
    const auto key{GenerateRandomKey()};
    std::string error;
    auto descriptors{Parse("combo(" + EncodeSecret(key) + ")", provider, error,
                           /*require_checksum=*/false)};
    BOOST_REQUIRE_EQUAL(descriptors.size(), 1U);
    WalletDescriptor descriptor{std::move(descriptors.front()), 0, 0, 1, 1};
    BOOST_REQUIRE(wallet->AddWalletDescriptor(descriptor, provider, "", false));

    const auto destination{Assert(wallet->GetNewDestination(OutputType::LEGACY,
                                                             "hive-unlock-mature-bct"))};
    const auto& hive{consensus.maza.hive_gate};
    const CScript creation_script{hive.bee_creation_script.begin(), hive.bee_creation_script.end()};
    const auto payout_script{wallet->GetHivePayoutScript(*destination)};
    BOOST_REQUIRE(payout_script);
    const auto bct_script{maza::BuildBctHoneyScript(creation_script, *payout_script)};
    BOOST_REQUIRE(bct_script);
    CWalletTx& bct{AddTxWithRecipients({
        CRecipient{CNoDestination{}, 1000 * COIN, /*subtract_fee=*/false, *bct_script},
    }, /*change_pos=*/1)};
    const auto* confirmed{std::get_if<TxStateConfirmed>(&bct.m_state)};
    BOOST_REQUIRE(confirmed);
    const uint32_t bct_height{static_cast<uint32_t>(confirmed->confirmed_block_height)};
    for (int i{0}; i < hive.bee_gestation_blocks + 1; ++i) {
        CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    }
    {
        LOCK(wallet->cs_wallet);
        LOCK(chainman.GetMutex());
        wallet->SetLastBlockProcessed(chainman.ActiveChain().Height(),
                                      chainman.ActiveChain().Tip()->GetBlockHash());
    }
    BOOST_REQUIRE_GT(wallet->GetTxDepthInMainChain(bct), hive.bee_gestation_blocks);

    SecureString passphrase{"maza-beekeeper-unlock-dispatch"};
    BOOST_REQUIRE(wallet->EncryptWallet(passphrase));
    BOOST_REQUIRE(wallet->IsLocked());
    std::mutex dispatch_mutex;
    std::condition_variable dispatch_changed;
    std::optional<CWallet::BeeKeeperAttempt> dispatched;
    unsigned int worker_calls{0};
    unsigned int callback_count{0};
    using WakeQueue = node::LatestTipWakeQueue<CWallet::BeeKeeperAttempt>;
    auto queue{std::make_shared<WakeQueue>([&](const CWallet::BeeKeeperAttempt& attempt,
                                               const WakeQueue::CancelFlag&, bool) {
        {
            std::lock_guard lock{dispatch_mutex};
            ++worker_calls;
            if (wallet->IsBeeKeeperEnabled()) {
                dispatched = attempt;
                ++callback_count;
            }
        }
        dispatch_changed.notify_all();
    })};
    wallet->SetBeeKeeperWakeCallback([queue](const CWallet::BeeKeeperAttempt& attempt) {
        queue->Enqueue(attempt, std::chrono::milliseconds{500}, true);
    });
    BOOST_REQUIRE(wallet->Unlock(passphrase));
    {
        std::unique_lock lock{dispatch_mutex};
        BOOST_REQUIRE(dispatch_changed.wait_for(lock, std::chrono::seconds{3},
                                                [&] { return worker_calls >= 1; }));
        BOOST_CHECK_EQUAL(callback_count, 1U);
        BOOST_REQUIRE(dispatched);
        BOOST_CHECK_EQUAL(dispatched->eligible_bcts.size(), 1U);
        BOOST_CHECK_EQUAL(dispatched->eligible_bcts.front().bct_txid, bct.GetHash().ToString());
        BOOST_CHECK_EQUAL(dispatched->eligible_bcts.front().bct_height, bct_height);
        BOOST_CHECK_EQUAL(dispatched->tip_hash,
                          chainman.ActiveChain().Tip()->GetBlockHash().ToString());
    }
    SecureString new_passphrase{"maza-beekeeper-active-hive-retry-rotated"};
    BOOST_CHECK(wallet->ChangeWalletPassphrase(passphrase, new_passphrase) ==
                CWallet::PassphraseChangeResult::SUCCESS);
    BOOST_CHECK(!wallet->IsLocked());
    {
        std::unique_lock lock{dispatch_mutex};
        BOOST_REQUIRE(dispatch_changed.wait_for(lock, std::chrono::seconds{3},
                                                [&] { return worker_calls >= 2; }));
        BOOST_CHECK_EQUAL(callback_count, 2U);
    }
    // The successful unlock consumed the single same-tip WAIT_WALLET retry.
    // Passphrase rotation must have reopened and consumed a fresh current-tip
    // attempt; an immediate repeat must not enqueue another mature-BCT attempt.
    BOOST_CHECK_EQUAL(static_cast<int>(wallet->WakeBeeKeeperForTip()),
                      static_cast<int>(maza::BeeKeeperWakeState::GateResult::WAIT_CHAIN));
    wallet->SetBeeKeeperEnabled(false);
    BOOST_CHECK(!wallet->IsBeeKeeperEnabled());
    wallet->SetBeeKeeperEnabled(true);
    BOOST_CHECK(wallet->IsBeeKeeperEnabled());
    // Disable again while the delayed current-tip job is pending. It may wake
    // once, but must not dispatch while disabled; re-enable must enqueue one
    // fresh current-tip attempt without requiring another block.
    wallet->SetBeeKeeperEnabled(false);
    {
        std::unique_lock lock{dispatch_mutex};
        BOOST_REQUIRE(dispatch_changed.wait_for(lock, std::chrono::seconds{3},
                                                [&] { return worker_calls >= 3; }));
        BOOST_CHECK_EQUAL(callback_count, 2U);
    }
    wallet->SetBeeKeeperEnabled(true);
    {
        std::unique_lock lock{dispatch_mutex};
        BOOST_REQUIRE(dispatch_changed.wait_for(lock, std::chrono::seconds{3},
                                                [&] { return worker_calls >= 4; }));
        BOOST_CHECK_EQUAL(callback_count, 3U);
        BOOST_REQUIRE(dispatched);
        BOOST_CHECK_EQUAL(dispatched->eligible_bcts.front().bct_txid, bct.GetHash().ToString());
        BOOST_CHECK_EQUAL(dispatched->tip_hash,
                          chainman.ActiveChain().Tip()->GetBlockHash().ToString());
    }
    wallet->SetBeeKeeperWakeCallback({});
    queue.reset();
    BOOST_REQUIRE(wallet->Lock());
}

BOOST_FIXTURE_TEST_CASE(MazaBeeKeeperDisableAndReenableCurrentTip, ListCoinsTestingSetup)
{
    BOOST_REQUIRE(wallet->IsBeeKeeperEnabled());
    BOOST_CHECK_NE(static_cast<int>(wallet->WakeBeeKeeperForTip()),
                   static_cast<int>(maza::BeeKeeperWakeState::GateResult::DISABLED));
    BOOST_REQUIRE(wallet->m_beekeeper_wake_state.LastTip());
    BOOST_CHECK(wallet->m_beekeeper_wake_state.RetryCurrentTip());
    BOOST_CHECK(!wallet->m_beekeeper_wake_state.RetryCurrentTip());
    wallet->SetBeeKeeperEnabled(false);
    BOOST_CHECK(!wallet->m_beekeeper_wake_state.LastTip());
    BOOST_CHECK(!wallet->IsBeeKeeperEnabled());
    BOOST_CHECK(wallet->IsWalletFlagSet(WALLET_FLAG_BEEKEEPER_DISABLED));
    BOOST_REQUIRE(wallet->LoadWalletFlags(wallet->GetWalletFlags()));
    BOOST_CHECK(!wallet->IsBeeKeeperEnabled());
    BOOST_CHECK_EQUAL(static_cast<int>(wallet->WakeBeeKeeperForTip()),
                      static_cast<int>(maza::BeeKeeperWakeState::GateResult::DISABLED));
    bool new_block{true};
    BlockValidationState state;
    BOOST_CHECK(!wallet->ProcessHiveBlock(*m_node.chainman, m_node.mempool.get(), CNoDestination(),
                                          0, 0, false, "", "", &new_block, &state));
    BOOST_CHECK(!new_block);

    wallet->SetBeeKeeperEnabled(true);
    BOOST_CHECK(wallet->IsBeeKeeperEnabled());
    BOOST_CHECK(!wallet->IsWalletFlagSet(WALLET_FLAG_BEEKEEPER_DISABLED));
    BOOST_REQUIRE(wallet->LoadWalletFlags(wallet->GetWalletFlags()));
    BOOST_CHECK(wallet->IsBeeKeeperEnabled());
    BOOST_CHECK_NE(static_cast<int>(wallet->WakeBeeKeeperForTip()),
                   static_cast<int>(maza::BeeKeeperWakeState::GateResult::DISABLED));
    // Re-enable must clear the previous bounded retry so a fresh retry budget
    // exists for the current tip, rather than carrying the old exhausted state.
    BOOST_CHECK(wallet->m_beekeeper_wake_state.RetryCurrentTip());
    BOOST_CHECK(!wallet->m_beekeeper_wake_state.RetryCurrentTip());
}

BOOST_FIXTURE_TEST_CASE(MazaBeeKeeperDisableStopsRunningWake, ListCoinsTestingSetup)
{
    std::mutex mutex;
    std::condition_variable changed;
    bool worker_started{false};
    bool release_solver{false};
    bool worker_stopped{false};
    bool callback_processed{false};
    bool abort_observed{false};
    CWallet* const wallet_ptr{wallet.get()};
    const std::vector<std::vector<maza::HiveBeeRange>> bins{{
        {std::string(64, '0'), 0, 1000000},
    }};
    auto queue{std::make_shared<node::LatestTipWakeQueue<CWallet::BeeKeeperAttempt>>(
        [wallet_ptr, bins, &mutex, &changed, &worker_started, &release_solver, &abort_observed,
         &worker_stopped, &callback_processed](
            const CWallet::BeeKeeperAttempt&,
            const node::LatestTipWakeQueue<CWallet::BeeKeeperAttempt>::CancelFlag& cancellation, bool) {
            const auto solution{maza::SolveHiveBeesThreaded(
                "active-disable-cancel", bins, 0, 1, [&] {
                    std::unique_lock lock{mutex};
                    worker_started = true;
                    changed.notify_all();
                    changed.wait(lock, [&] { return release_solver; });
                    abort_observed = cancellation->load(std::memory_order_relaxed) ||
                                     !wallet_ptr->IsBeeKeeperEnabled();
                    return abort_observed;
                })};
            std::lock_guard lock{mutex};
            callback_processed = solution.has_value();
            worker_stopped = true;
            changed.notify_all();
        })};
    wallet->SetBeeKeeperWakeCallback([queue](const CWallet::BeeKeeperAttempt& attempt) {
        queue->Enqueue(attempt, std::chrono::milliseconds{0}, false);
    });

    std::function<void(const CWallet::BeeKeeperAttempt&)> callback;
    {
        LOCK(wallet->cs_wallet);
        callback = wallet->m_beekeeper_wake_callback;
    }
    BOOST_REQUIRE(callback);
    callback(CWallet::BeeKeeperAttempt{});
    callback = {};
    {
        std::unique_lock lock{mutex};
        BOOST_REQUIRE(changed.wait_for(lock, std::chrono::seconds{5}, [&] { return worker_started; }));
    }

    wallet->SetBeeKeeperEnabled(false);
    {
        std::lock_guard lock{mutex};
        release_solver = true;
    }
    changed.notify_all();
    {
        std::unique_lock lock{mutex};
        BOOST_REQUIRE(changed.wait_for(lock, std::chrono::seconds{5}, [&] { return worker_stopped; }));
    }
    BOOST_CHECK(!callback_processed);
    BOOST_CHECK(abort_observed);
    wallet->SetBeeKeeperWakeCallback({});
}

BOOST_FIXTURE_TEST_CASE(MazaBeeKeeperDisableWaitsForProcessingGuard, ListCoinsTestingSetup)
{
    std::unique_lock processing_guard{wallet->m_beekeeper_state_mutex};
    auto disabling{std::async(std::launch::async, [&] {
        wallet->SetBeeKeeperEnabled(false);
    })};
    const auto disabled_deadline{std::chrono::steady_clock::now() + std::chrono::seconds{5}};
    while (wallet->IsBeeKeeperEnabled() && std::chrono::steady_clock::now() < disabled_deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    BOOST_REQUIRE(!wallet->IsBeeKeeperEnabled());
    BOOST_CHECK(disabling.wait_for(std::chrono::milliseconds{50}) == std::future_status::timeout);
    processing_guard.unlock();
    BOOST_REQUIRE(disabling.wait_for(std::chrono::seconds{5}) == std::future_status::ready);
    disabling.get();
    BOOST_CHECK(wallet->IsWalletFlagSet(WALLET_FLAG_BEEKEEPER_DISABLED));
}

BOOST_FIXTURE_TEST_CASE(MazaBeeKeeperLockWaitsBeforeClearingActiveProcessingKey, ListCoinsTestingSetup)
{
    SecureString passphrase{"maza-beekeeper-lock-processing-guard"};
    BOOST_REQUIRE(wallet->EncryptWallet(passphrase));
    BOOST_REQUIRE(wallet->IsLocked());
    BOOST_REQUIRE(wallet->Unlock(passphrase));
    BOOST_CHECK(!wallet->IsLocked());

    bool notification_received{false};
    bool notification_can_acquire_processing_guard{false};
    const btcsignals::connection notification{wallet->NotifyStatusChanged.connect([&](CWallet*) {
        notification_received = true;
        std::unique_lock lock{wallet->m_beekeeper_state_mutex, std::try_to_lock};
        notification_can_acquire_processing_guard = lock.owns_lock();
    })};
    std::unique_lock processing_guard{wallet->m_beekeeper_state_mutex};
    auto locking{std::async(std::launch::async, [&] { return wallet->Lock(); })};
    const auto lock_waiting{locking.wait_for(std::chrono::milliseconds{50}) == std::future_status::timeout};
    const bool key_still_available{!wallet->IsLocked()};
    processing_guard.unlock();

    BOOST_CHECK(lock_waiting);
    BOOST_REQUIRE(locking.wait_for(std::chrono::seconds{5}) == std::future_status::ready);
    BOOST_CHECK(locking.get());
    BOOST_CHECK(key_still_available);
    BOOST_CHECK(wallet->IsLocked());
    BOOST_CHECK(notification_received);
    BOOST_CHECK(notification_can_acquire_processing_guard);
}

BOOST_FIXTURE_TEST_CASE(MazaBeeKeeperPassphraseChangeReleasesWalletLockWhileDraining, ListCoinsTestingSetup)
{
    SecureString old_passphrase{"maza-beekeeper-passphrase-old"};
    SecureString new_passphrase{"maza-beekeeper-passphrase-new"};
    BOOST_REQUIRE(wallet->EncryptWallet(old_passphrase));
    BOOST_REQUIRE(wallet->IsLocked());

    std::unique_lock processing_guard{wallet->m_beekeeper_state_mutex};
    auto changing{std::async(std::launch::async, [&] {
        return wallet->ChangeWalletPassphrase(old_passphrase, new_passphrase) ==
               CWallet::PassphraseChangeResult::SUCCESS;
    })};

    const auto deadline{std::chrono::steady_clock::now() + std::chrono::seconds{5}};
    bool waiting_for_processing{false};
    while (std::chrono::steady_clock::now() < deadline) {
        std::unique_lock relock_probe{wallet->m_relock_mutex, std::try_to_lock};
        if (!relock_probe.owns_lock()) {
            waiting_for_processing = true;
            break;
        }
        if (changing.wait_for(std::chrono::milliseconds{1}) == std::future_status::ready) break;
    }
    BOOST_REQUIRE(waiting_for_processing);

    std::unique_lock wallet_probe{wallet->cs_wallet, std::try_to_lock};
    const bool wallet_lock_available_while_draining{wallet_probe.owns_lock()};
    if (wallet_probe.owns_lock()) wallet_probe.unlock();
    processing_guard.unlock();

    BOOST_REQUIRE(changing.wait_for(std::chrono::seconds{5}) == std::future_status::ready);
    BOOST_CHECK(wallet_lock_available_while_draining);
    BOOST_CHECK(changing.get());
    BOOST_CHECK(wallet->IsLocked());
    BOOST_CHECK(!wallet->Unlock(old_passphrase));
    BOOST_CHECK(wallet->Unlock(new_passphrase));
    BOOST_CHECK(wallet->Lock());
}

BOOST_FIXTURE_TEST_CASE(MazaBeeKeeperUnlockSerializesBehindProcessingDrain, ListCoinsTestingSetup)
{
    SecureString passphrase{"maza-beekeeper-unlock-processing-drain"};
    BOOST_REQUIRE(wallet->EncryptWallet(passphrase));
    BOOST_REQUIRE(wallet->Unlock(passphrase));

    std::unique_lock processing_guard{wallet->m_beekeeper_state_mutex};
    auto locking{std::async(std::launch::async, [&] { return wallet->Lock(); })};
    const auto deadline{std::chrono::steady_clock::now() + std::chrono::seconds{5}};
    bool lock_waiting_for_processing{false};
    while (std::chrono::steady_clock::now() < deadline) {
        std::unique_lock relock_probe{wallet->m_relock_mutex, std::try_to_lock};
        if (!relock_probe.owns_lock()) {
            lock_waiting_for_processing = true;
            break;
        }
        if (locking.wait_for(std::chrono::milliseconds{1}) == std::future_status::ready) break;
    }
    BOOST_REQUIRE(lock_waiting_for_processing);

    auto unlocking{std::async(std::launch::async, [&] { return wallet->Unlock(passphrase); })};
    const bool unlock_waited_for_lock{unlocking.wait_for(std::chrono::milliseconds{50}) == std::future_status::timeout};
    processing_guard.unlock();

    BOOST_REQUIRE(locking.wait_for(std::chrono::seconds{5}) == std::future_status::ready);
    BOOST_CHECK(locking.get());
    BOOST_REQUIRE(unlocking.wait_for(std::chrono::seconds{10}) == std::future_status::ready);
    BOOST_CHECK(unlock_waited_for_lock);
    BOOST_CHECK(unlocking.get());
    BOOST_CHECK(!wallet->IsLocked());
}

BOOST_FIXTURE_TEST_CASE(MazaBeeKeeperLockWaitsForActiveProcessHiveBlock, ListCoinsTestingSetup)
{
    SecureString passphrase{"maza-beekeeper-active-process-lock"};
    BOOST_REQUIRE(wallet->EncryptWallet(passphrase));
    BOOST_REQUIRE(wallet->Unlock(passphrase));

    std::unique_lock chain_guard{Assert(m_node.chainman)->GetMutex()};
    bool new_block{true};
    BlockValidationState validation_state;
    auto processing{std::async(std::launch::async, [&] {
        return wallet->ProcessHiveBlock(*m_node.chainman, m_node.mempool.get(), CNoDestination(),
                                        0, 0, false, "", "", &new_block, &validation_state);
    })};
    const auto processing_deadline{std::chrono::steady_clock::now() + std::chrono::seconds{5}};
    bool processing_guard_held{false};
    while (!processing_guard_held && std::chrono::steady_clock::now() < processing_deadline) {
        std::unique_lock probe{wallet->m_beekeeper_state_mutex, std::try_to_lock};
        processing_guard_held = !probe.owns_lock();
        if (!processing_guard_held) std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }

    auto locking{std::async(std::launch::async, [&] { return wallet->Lock(); })};
    const bool lock_waiting{locking.wait_for(std::chrono::milliseconds{50}) == std::future_status::timeout};
    const bool key_still_available{!wallet->IsLocked()};
    chain_guard.unlock();

    const bool process_completed{processing.wait_for(std::chrono::seconds{5}) == std::future_status::ready};
    if (process_completed) (void)processing.get();
    const bool lock_completed{locking.wait_for(std::chrono::seconds{5}) == std::future_status::ready};
    const bool lock_succeeded{lock_completed && locking.get()};
    BOOST_CHECK(processing_guard_held);
    BOOST_CHECK(lock_waiting);
    BOOST_CHECK(key_still_available);
    BOOST_CHECK(process_completed);
    BOOST_CHECK(lock_completed);
    BOOST_CHECK(lock_succeeded);
    BOOST_CHECK(wallet->IsLocked());
}

BOOST_FIXTURE_TEST_CASE(MazaBeeKeeperEncryptWaitsForActiveProcessHiveBlock, ListCoinsTestingSetup)
{
    std::unique_lock chain_guard{Assert(m_node.chainman)->GetMutex()};
    bool new_block{true};
    BlockValidationState validation_state;
    auto processing{std::async(std::launch::async, [&] {
        return wallet->ProcessHiveBlock(*m_node.chainman, m_node.mempool.get(), CNoDestination(),
                                        0, 0, false, "", "", &new_block, &validation_state);
    })};
    const auto processing_deadline{std::chrono::steady_clock::now() + std::chrono::seconds{5}};
    bool processing_guard_held{false};
    while (!processing_guard_held && std::chrono::steady_clock::now() < processing_deadline) {
        std::unique_lock probe{wallet->m_beekeeper_state_mutex, std::try_to_lock};
        processing_guard_held = !probe.owns_lock();
        if (!processing_guard_held) std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }

    SecureString passphrase{"maza-beekeeper-encrypt-processing-drain"};
    auto encrypting{std::async(std::launch::async, [&] { return wallet->EncryptWallet(passphrase); })};
    const auto encrypt_deadline{std::chrono::steady_clock::now() + std::chrono::seconds{5}};
    bool encrypt_waiting_for_processing{false};
    while (!encrypt_waiting_for_processing && std::chrono::steady_clock::now() < encrypt_deadline) {
        std::unique_lock probe{wallet->m_relock_mutex, std::try_to_lock};
        if (!probe.owns_lock()) {
            encrypt_waiting_for_processing = true;
            break;
        }
        if (encrypting.wait_for(std::chrono::milliseconds{1}) == std::future_status::ready) break;
    }
    std::unique_lock wallet_probe{wallet->cs_wallet, std::try_to_lock};
    const bool wallet_lock_available_while_draining{wallet_probe.owns_lock()};
    if (wallet_probe.owns_lock()) wallet_probe.unlock();
    chain_guard.unlock();

    const bool process_completed{processing.wait_for(std::chrono::seconds{5}) == std::future_status::ready};
    if (process_completed) (void)processing.get();
    const bool encrypt_completed{encrypting.wait_for(std::chrono::seconds{10}) == std::future_status::ready};
    const bool encrypt_succeeded{encrypt_completed && encrypting.get()};
    BOOST_CHECK(processing_guard_held);
    BOOST_CHECK(encrypt_waiting_for_processing);
    BOOST_CHECK(wallet_lock_available_while_draining);
    BOOST_CHECK(process_completed);
    BOOST_CHECK(encrypt_completed);
    BOOST_CHECK(encrypt_succeeded);
    BOOST_CHECK(wallet->IsLocked());
}

BOOST_FIXTURE_TEST_CASE(MazaBeeKeeperScheduledRelockWaitsForActiveProcessHiveBlock, ListCoinsTestingSetup)
{
    SecureString passphrase{"maza-beekeeper-scheduled-relock-drain"};
    BOOST_REQUIRE(wallet->EncryptWallet(passphrase));

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.scheduler = m_node.scheduler.get();
    rpc_context.args = Assert(m_node.args);
    BOOST_REQUIRE(rpc_context.scheduler);
    std::shared_ptr<CWallet> wallet_ref{wallet.get(), [](CWallet*) {}};
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet_ref);
    }
    const auto commands{GetWalletRPCCommands()};
    const auto passphrase_command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "walletpassphrase";
    })};
    BOOST_REQUIRE(passphrase_command != commands.end());
    JSONRPCRequest request;
    request.context = &rpc_context;
    request.strMethod = "walletpassphrase";
    request.params = UniValue(UniValue::VARR);
    request.params.push_back("maza-beekeeper-scheduled-relock-drain");
    request.params.push_back(2);
    UniValue result;
    BOOST_REQUIRE(passphrase_command->actor(request, result, true));
    BOOST_CHECK(!wallet->IsLocked());

    std::unique_lock chain_guard{Assert(m_node.chainman)->GetMutex()};
    bool new_block{true};
    BlockValidationState validation_state;
    auto processing{std::async(std::launch::async, [&] {
        return wallet->ProcessHiveBlock(*m_node.chainman, m_node.mempool.get(), CNoDestination(),
                                        0, 0, false, "", "", &new_block, &validation_state);
    })};
    const auto processing_deadline{std::chrono::steady_clock::now() + std::chrono::seconds{5}};
    bool processing_guard_held{false};
    while (!processing_guard_held && std::chrono::steady_clock::now() < processing_deadline) {
        std::unique_lock probe{wallet->m_beekeeper_state_mutex, std::try_to_lock};
        processing_guard_held = !probe.owns_lock();
        if (!processing_guard_held) std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    const auto relock_deadline{std::chrono::steady_clock::now() + std::chrono::seconds{6}};
    bool relock_waiting_for_processing{false};
    while (!relock_waiting_for_processing && std::chrono::steady_clock::now() < relock_deadline) {
        std::unique_lock probe{wallet->m_relock_mutex, std::try_to_lock};
        if (!probe.owns_lock()) {
            relock_waiting_for_processing = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    const bool key_available_while_relock_waits{!wallet->IsLocked()};
    chain_guard.unlock();

    const bool process_completed{processing.wait_for(std::chrono::seconds{5}) == std::future_status::ready};
    if (process_completed) (void)processing.get();
    const auto completion_deadline{std::chrono::steady_clock::now() + std::chrono::seconds{5}};
    while (!wallet->IsLocked() && std::chrono::steady_clock::now() < completion_deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    BOOST_CHECK(processing_guard_held);
    BOOST_CHECK(relock_waiting_for_processing);
    BOOST_CHECK(key_available_while_relock_waits);
    BOOST_CHECK(process_completed);
    BOOST_CHECK(wallet->IsLocked());
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_EQUAL(wallet->nRelockTime, 0);
    }
}

BOOST_FIXTURE_TEST_CASE(MazaWalletPassphraseReplacementRejectsStaleRelock, ListCoinsTestingSetup)
{
    SecureString passphrase{"maza-stale-relock-passphrase"};
    BOOST_REQUIRE(wallet->EncryptWallet(passphrase));

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.scheduler = m_node.scheduler.get();
    rpc_context.args = Assert(m_node.args);
    BOOST_REQUIRE(rpc_context.scheduler);
    std::shared_ptr<CWallet> wallet_ref{wallet.get(), [](CWallet*) {}};
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet_ref);
    }
    const auto commands{GetWalletRPCCommands()};
    const auto find_command = [&](std::string_view name) {
        return std::find_if(commands.begin(), commands.end(), [&](const CRPCCommand& candidate) {
            return candidate.name == name;
        });
    };
    const auto passphrase_command{find_command("walletpassphrase")};
    const auto lock_command{find_command("walletlock")};
    BOOST_REQUIRE(passphrase_command != commands.end());
    BOOST_REQUIRE(lock_command != commands.end());

    JSONRPCRequest request;
    request.context = &rpc_context;
    request.strMethod = "walletpassphrase";
    request.params = UniValue(UniValue::VARR);
    request.params.push_back("maza-stale-relock-passphrase");
    request.params.push_back(2);
    UniValue result;
    BOOST_REQUIRE(passphrase_command->actor(request, result, true));
    int64_t old_relock_time;
    {
        LOCK(wallet->cs_wallet);
        old_relock_time = wallet->nRelockTime;
    }

    request.params = UniValue(UniValue::VARR);
    request.params.push_back("maza-stale-relock-passphrase");
    request.params.push_back(20);
    BOOST_REQUIRE(passphrase_command->actor(request, result, true));
    {
        // Reproduce a same-second deadline collision deterministically: the old
        // scheduled callback sees its original timestamp again, but it must not
        // relock after a newer walletpassphrase request replaced it.
        LOCK2(wallet->m_relock_mutex, wallet->cs_wallet);
        wallet->nRelockTime = old_relock_time;
    }

    std::this_thread::sleep_for(std::chrono::seconds{3});
    const bool stale_callback_kept_wallet_unlocked{!wallet->IsLocked()};
    request.strMethod = "walletlock";
    request.params = UniValue(UniValue::VARR);
    BOOST_REQUIRE(lock_command->actor(request, result, true));
    BOOST_CHECK(stale_callback_kept_wallet_unlocked);
    BOOST_CHECK(wallet->IsLocked());
}

BOOST_FIXTURE_TEST_CASE(MazaWalletFailedPassphrasePreservesScheduledRelock, ListCoinsTestingSetup)
{
    SecureString passphrase{"maza-failed-passphrase-relock"};
    BOOST_REQUIRE(wallet->EncryptWallet(passphrase));

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.scheduler = m_node.scheduler.get();
    rpc_context.args = Assert(m_node.args);
    BOOST_REQUIRE(rpc_context.scheduler);
    std::shared_ptr<CWallet> wallet_ref{wallet.get(), [](CWallet*) {}};
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet_ref);
    }
    const auto commands{GetWalletRPCCommands()};
    const auto passphrase_command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "walletpassphrase";
    })};
    const auto lock_command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "walletlock";
    })};
    BOOST_REQUIRE(passphrase_command != commands.end());
    BOOST_REQUIRE(lock_command != commands.end());

    JSONRPCRequest request;
    request.context = &rpc_context;
    request.strMethod = "walletpassphrase";
    request.params = UniValue(UniValue::VARR);
    request.params.push_back("maza-failed-passphrase-relock");
    request.params.push_back(2);
    UniValue result;
    BOOST_REQUIRE(passphrase_command->actor(request, result, true));
    BOOST_CHECK(!wallet->IsLocked());

    request.params = UniValue(UniValue::VARR);
    request.params.push_back("incorrect-passphrase");
    request.params.push_back(20);
    BOOST_CHECK_THROW(passphrase_command->actor(request, result, true), UniValue);
    BOOST_CHECK(!wallet->IsLocked());

    std::this_thread::sleep_for(std::chrono::seconds{3});
    BOOST_CHECK(wallet->IsLocked());
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_EQUAL(wallet->nRelockTime, 0);
    }

    request.strMethod = "walletlock";
    request.params = UniValue(UniValue::VARR);
    BOOST_CHECK_NO_THROW(lock_command->actor(request, result, true));
}

BOOST_FIXTURE_TEST_CASE(MazaWalletMasterKeyWriteFailurePreservesScheduledRelock, ListCoinsTestingSetup)
{
    SecureString passphrase{"maza-failed-passchange-relock"};
    SecureString new_passphrase{"maza-failed-passchange-relock-new"};
    BOOST_REQUIRE(wallet->EncryptWallet(passphrase));
    CMasterKey original_master_key;
    {
        WalletBatch batch{wallet->GetDatabase()};
        BOOST_REQUIRE(batch.ReadMasterKey(1, original_master_key));
    }

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.scheduler = m_node.scheduler.get();
    rpc_context.args = Assert(m_node.args);
    BOOST_REQUIRE(rpc_context.scheduler);
    std::shared_ptr<CWallet> wallet_ref{wallet.get(), [](CWallet*) {}};
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet_ref);
    }
    const auto commands{GetWalletRPCCommands()};
    const auto find_command = [&](std::string_view name) {
        return std::find_if(commands.begin(), commands.end(), [&](const CRPCCommand& candidate) {
            return candidate.name == name;
        });
    };
    const auto unlock_command{find_command("walletpassphrase")};
    const auto change_command{find_command("walletpassphrasechange")};
    BOOST_REQUIRE(unlock_command != commands.end());
    BOOST_REQUIRE(change_command != commands.end());

    JSONRPCRequest unlock_request;
    unlock_request.context = &rpc_context;
    unlock_request.strMethod = "walletpassphrase";
    unlock_request.params = UniValue(UniValue::VARR);
    unlock_request.params.push_back("maza-failed-passchange-relock");
    unlock_request.params.push_back(1);
    UniValue result;
    BOOST_REQUIRE(unlock_command->actor(unlock_request, result, true));
    BOOST_CHECK(!wallet->IsLocked());

    JSONRPCRequest change_request;
    change_request.context = &rpc_context;
    change_request.strMethod = "walletpassphrasechange";
    change_request.params = UniValue(UniValue::VARR);
    change_request.params.push_back("maza-failed-passchange-relock");
    change_request.params.push_back("maza-failed-passchange-relock-new");
    MockableSQLiteBatch::fail_next_write = true;
    bool key_update_failure_reported{false};
    try {
        change_command->actor(change_request, result, true);
    } catch (const UniValue& error) {
        key_update_failure_reported = true;
        BOOST_CHECK_EQUAL(error["code"].getInt<int>(), RPC_WALLET_ERROR);
    }
    BOOST_CHECK(key_update_failure_reported);
    BOOST_CHECK(!MockableSQLiteBatch::fail_next_write.load());
    BOOST_CHECK(wallet->IsLocked());

    const auto relock_deadline{std::chrono::steady_clock::now() + std::chrono::seconds{5}};
    bool scheduled_relock_completed{false};
    while (!scheduled_relock_completed && std::chrono::steady_clock::now() < relock_deadline) {
        {
            LOCK(wallet->cs_wallet);
            scheduled_relock_completed = wallet->nRelockTime == 0;
        }
        if (!scheduled_relock_completed) std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    BOOST_CHECK(scheduled_relock_completed);
    BOOST_CHECK(wallet->IsLocked());
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_EQUAL(wallet->nRelockTime, 0);
    }
    CMasterKey persisted_master_key;
    {
        WalletBatch batch{wallet->GetDatabase()};
        BOOST_REQUIRE(batch.ReadMasterKey(1, persisted_master_key));
    }
    BOOST_CHECK(persisted_master_key.vchCryptedKey == original_master_key.vchCryptedKey);
    BOOST_CHECK_EQUAL(persisted_master_key.nDeriveIterations, original_master_key.nDeriveIterations);
    BOOST_CHECK(persisted_master_key.vchSalt == original_master_key.vchSalt);
    BOOST_CHECK(!wallet->Unlock(new_passphrase));
    BOOST_CHECK(wallet->Unlock(passphrase));
}

BOOST_FIXTURE_TEST_CASE(MazaWalletInvalidPassphraseChangePreservesScheduledRelock, ListCoinsTestingSetup)
{
    SecureString passphrase{"maza-invalid-passchange-relock"};
    BOOST_REQUIRE(wallet->EncryptWallet(passphrase));
    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.scheduler = m_node.scheduler.get();
    rpc_context.args = Assert(m_node.args);
    BOOST_REQUIRE(rpc_context.scheduler);
    std::shared_ptr<CWallet> wallet_ref{wallet.get(), [](CWallet*) {}};
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet_ref);
    }
    const auto commands{GetWalletRPCCommands()};
    const auto unlock_command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "walletpassphrase";
    })};
    const auto change_command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "walletpassphrasechange";
    })};
    BOOST_REQUIRE(unlock_command != commands.end());
    BOOST_REQUIRE(change_command != commands.end());

    JSONRPCRequest unlock_request;
    unlock_request.context = &rpc_context;
    unlock_request.strMethod = "walletpassphrase";
    unlock_request.params = UniValue(UniValue::VARR);
    unlock_request.params.push_back("maza-invalid-passchange-relock");
    unlock_request.params.push_back(3);
    UniValue result;
    BOOST_REQUIRE(unlock_command->actor(unlock_request, result, true));
    int64_t relock_time;
    {
        LOCK(wallet->cs_wallet);
        relock_time = wallet->nRelockTime;
    }
    BOOST_REQUIRE_GT(relock_time, GetTime());

    JSONRPCRequest change_request;
    change_request.context = &rpc_context;
    change_request.strMethod = "walletpassphrasechange";
    change_request.params = UniValue(UniValue::VARR);
    change_request.params.push_back("maza-invalid-passchange-relock");
    change_request.params.push_back("");
    BOOST_CHECK_THROW(change_command->actor(change_request, result, true), UniValue);
    change_request.params = UniValue(UniValue::VARR);
    change_request.params.push_back("");
    change_request.params.push_back("maza-invalid-passchange-relock-new");
    BOOST_CHECK_THROW(change_command->actor(change_request, result, true), UniValue);
    change_request.params = UniValue(UniValue::VARR);
    change_request.params.push_back(7);
    change_request.params.push_back("maza-invalid-passchange-relock-new");
    BOOST_CHECK_THROW(change_command->actor(change_request, result, true), UniValue);
    BOOST_CHECK(!wallet->IsLocked());
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_EQUAL(wallet->nRelockTime, relock_time);
    }

    const auto relock_deadline{std::chrono::steady_clock::now() + std::chrono::seconds{5}};
    bool scheduled_relock_completed{false};
    while (!scheduled_relock_completed && std::chrono::steady_clock::now() < relock_deadline) {
        {
            LOCK(wallet->cs_wallet);
            scheduled_relock_completed = wallet->nRelockTime == 0;
        }
        if (!scheduled_relock_completed) std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    BOOST_CHECK(scheduled_relock_completed);
    BOOST_CHECK(wallet->IsLocked());
    SecureString new_passphrase{"maza-invalid-passchange-relock-new"};
    BOOST_CHECK(!wallet->Unlock(new_passphrase));
    BOOST_CHECK(wallet->Unlock(passphrase));
}

BOOST_FIXTURE_TEST_CASE(MazaWalletNulPassphraseChangeFailurePreservesScheduledRelock, ListCoinsTestingSetup)
{
    SecureString passphrase{"maza-nul-passchange-relock"};
    SecureString nul_old_passphrase{"maza-nul-passchange-relock"};
    nul_old_passphrase.push_back('\0');
    nul_old_passphrase += "suffix";
    BOOST_REQUIRE(wallet->EncryptWallet(passphrase));

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.scheduler = m_node.scheduler.get();
    rpc_context.args = Assert(m_node.args);
    BOOST_REQUIRE(rpc_context.scheduler);
    std::shared_ptr<CWallet> wallet_ref{wallet.get(), [](CWallet*) {}};
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet_ref);
    }
    const auto commands{GetWalletRPCCommands()};
    const auto unlock_command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "walletpassphrase";
    })};
    const auto change_command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "walletpassphrasechange";
    })};
    BOOST_REQUIRE(unlock_command != commands.end());
    BOOST_REQUIRE(change_command != commands.end());

    JSONRPCRequest unlock_request;
    unlock_request.context = &rpc_context;
    unlock_request.strMethod = "walletpassphrase";
    unlock_request.params = UniValue(UniValue::VARR);
    unlock_request.params.push_back("maza-nul-passchange-relock");
    unlock_request.params.push_back(3);
    UniValue result;
    BOOST_REQUIRE(unlock_command->actor(unlock_request, result, true));
    int64_t relock_time;
    {
        LOCK(wallet->cs_wallet);
        relock_time = wallet->nRelockTime;
    }
    BOOST_REQUIRE_GT(relock_time, GetTime());

    JSONRPCRequest change_request;
    change_request.context = &rpc_context;
    change_request.strMethod = "walletpassphrasechange";
    change_request.params = UniValue(UniValue::VARR);
    change_request.params.push_back(std::string_view{nul_old_passphrase.data(), nul_old_passphrase.size()});
    change_request.params.push_back("maza-nul-passchange-relock-replacement");
    bool nul_error_reported{false};
    try {
        change_command->actor(change_request, result, true);
        BOOST_FAIL("walletpassphrasechange accepted an old passphrase containing an embedded NUL");
    } catch (const UniValue& error) {
        nul_error_reported = true;
        BOOST_CHECK_EQUAL(error["code"].getInt<int>(), RPC_WALLET_PASSPHRASE_INCORRECT);
        BOOST_CHECK(error["message"].get_str().find("It contains a null character") != std::string::npos);
        BOOST_CHECK(error["message"].get_str().find("prior to 25.0") != std::string::npos);
    }
    BOOST_CHECK(nul_error_reported);
    BOOST_CHECK(wallet->IsLocked());

    const auto relock_deadline{std::chrono::steady_clock::now() + std::chrono::seconds{5}};
    bool scheduled_relock_completed{false};
    while (!scheduled_relock_completed && std::chrono::steady_clock::now() < relock_deadline) {
        {
            LOCK(wallet->cs_wallet);
            scheduled_relock_completed = wallet->nRelockTime == 0;
        }
        if (!scheduled_relock_completed) std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    BOOST_CHECK(scheduled_relock_completed);
    BOOST_CHECK(wallet->IsLocked());
    SecureString replacement{"maza-nul-passchange-relock-replacement"};
    BOOST_CHECK(!wallet->Unlock(replacement));
    BOOST_CHECK(wallet->Unlock(passphrase));
}

BOOST_FIXTURE_TEST_CASE(MazaWalletInvalidTimeoutPreservesScheduledRelock, ListCoinsTestingSetup)
{
    SecureString passphrase{"maza-invalid-timeout-relock"};
    BOOST_REQUIRE(wallet->EncryptWallet(passphrase));

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.scheduler = m_node.scheduler.get();
    rpc_context.args = Assert(m_node.args);
    BOOST_REQUIRE(rpc_context.scheduler);
    std::shared_ptr<CWallet> wallet_ref{wallet.get(), [](CWallet*) {}};
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet_ref);
    }
    const auto commands{GetWalletRPCCommands()};
    const auto passphrase_command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "walletpassphrase";
    })};
    BOOST_REQUIRE(passphrase_command != commands.end());

    JSONRPCRequest request;
    request.context = &rpc_context;
    request.strMethod = "walletpassphrase";
    request.params = UniValue(UniValue::VARR);
    request.params.push_back("maza-invalid-timeout-relock");
    request.params.push_back(2);
    UniValue result;
    BOOST_REQUIRE(passphrase_command->actor(request, result, true));
    BOOST_CHECK(!wallet->IsLocked());

    request.params = UniValue(UniValue::VARR);
    request.params.push_back("maza-invalid-timeout-relock");
    request.params.push_back(-1);
    BOOST_CHECK_THROW(passphrase_command->actor(request, result, true), UniValue);
    BOOST_CHECK(!wallet->IsLocked());

    request.params = UniValue(UniValue::VARR);
    request.params.push_back("maza-invalid-timeout-relock");
    request.params.push_back("two");
    BOOST_CHECK_THROW(passphrase_command->actor(request, result, true), UniValue);
    BOOST_CHECK(!wallet->IsLocked());

    request.params = UniValue(UniValue::VARR);
    request.params.push_back("");
    request.params.push_back(20);
    BOOST_CHECK_THROW(passphrase_command->actor(request, result, true), UniValue);
    BOOST_CHECK(!wallet->IsLocked());

    std::this_thread::sleep_for(std::chrono::seconds{3});
    BOOST_CHECK(wallet->IsLocked());
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_EQUAL(wallet->nRelockTime, 0);
    }
}

BOOST_FIXTURE_TEST_CASE(MazaWalletZeroTimeoutRelocksImmediately, ListCoinsTestingSetup)
{
    SecureString passphrase{"maza-zero-timeout-relock"};
    BOOST_REQUIRE(wallet->EncryptWallet(passphrase));

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.scheduler = m_node.scheduler.get();
    rpc_context.args = Assert(m_node.args);
    BOOST_REQUIRE(rpc_context.scheduler);
    std::shared_ptr<CWallet> wallet_ref{wallet.get(), [](CWallet*) {}};
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet_ref);
    }
    const auto commands{GetWalletRPCCommands()};
    const auto passphrase_command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "walletpassphrase";
    })};
    BOOST_REQUIRE(passphrase_command != commands.end());

    JSONRPCRequest request;
    request.context = &rpc_context;
    request.strMethod = "walletpassphrase";
    request.params = UniValue(UniValue::VARR);
    request.params.push_back("maza-zero-timeout-relock");
    request.params.push_back(0);
    UniValue result;
    BOOST_REQUIRE(passphrase_command->actor(request, result, true));

    const auto relock_deadline{std::chrono::steady_clock::now() + std::chrono::seconds{5}};
    while (!wallet->IsLocked() && std::chrono::steady_clock::now() < relock_deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    BOOST_CHECK(wallet->IsLocked());
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_EQUAL(wallet->nRelockTime, 0);
    }
}

BOOST_FIXTURE_TEST_CASE(MazaWalletPassphraseChangePreservesPendingRelock, ListCoinsTestingSetup)
{
    auto& chainman{*m_node.chainman};
    auto& consensus{const_cast<Consensus::Params&>(chainman.GetConsensus())};
    consensus.maza.hive_activation_height = 0;
    consensus.vDeployments[Consensus::DEPLOYMENT_MAZA_MINOTAURX].nStartTime =
        Consensus::BIP9Deployment::ALWAYS_ACTIVE;
    chainman.m_versionbitscache.Clear();
    BOOST_REQUIRE(MazaMinotaurXStateAfter(
        chainman.ActiveChain().Tip(), consensus, chainman.m_versionbitscache).active_for_child);
    wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    wallet->SetupDescriptorScriptPubKeyMans();
    FlatSigningProvider provider;
    const auto key{GenerateRandomKey()};
    std::string descriptor_error;
    auto descriptors{Parse("combo(" + EncodeSecret(key) + ")", provider,
                           descriptor_error, /*require_checksum=*/false)};
    BOOST_REQUIRE_EQUAL(descriptors.size(), 1U);
    WalletDescriptor descriptor{std::move(descriptors.front()), 0, 0, 1, 1};
    BOOST_REQUIRE(wallet->AddWalletDescriptor(descriptor, provider, "", false));

    SecureString old_passphrase{"maza-pending-change-old"};
    SecureString new_passphrase{"maza-pending-change-new"};

    const auto honey_destination{Assert(wallet->GetNewDestination(
        OutputType::LEGACY, "passphrase-change-hive-wake"))};
    auto& hive{consensus.maza.hive_gate};
    hive.bee_lifespan_blocks = hive.bee_gestation_blocks;
    const CScript creation_script{hive.bee_creation_script.begin(),
                                  hive.bee_creation_script.end()};
    const auto payout_script{wallet->GetHivePayoutScript(*honey_destination)};
    BOOST_REQUIRE(payout_script);
    const auto bct_script{maza::BuildBctHoneyScript(creation_script, *payout_script)};
    BOOST_REQUIRE(bct_script);
    CWalletTx& bct{AddTxWithRecipients({
        CRecipient{CNoDestination{}, 1000 * COIN, /*subtract_fee=*/false, *bct_script},
    }, /*change_pos=*/1)};
    const auto* confirmed{std::get_if<TxStateConfirmed>(&bct.m_state)};
    BOOST_REQUIRE(confirmed);
    for (int i{0}; i < hive.bee_gestation_blocks; ++i) {
        CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    }
    CWalletTx& eligible_bct{AddTxWithRecipients({
        CRecipient{CNoDestination{}, 1000 * COIN, /*subtract_fee=*/false, *bct_script},
    }, /*change_pos=*/1)};
    const auto* eligible_confirmed{std::get_if<TxStateConfirmed>(&eligible_bct.m_state)};
    BOOST_REQUIRE(eligible_confirmed);
    for (int i{0}; i < hive.bee_gestation_blocks + 1; ++i) {
        CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    }
    {
        LOCK(wallet->cs_wallet);
        LOCK(chainman.GetMutex());
        wallet->SetLastBlockProcessed(chainman.ActiveChain().Height(),
                                      chainman.ActiveChain().Tip()->GetBlockHash());
    }
    const int current_height{chainman.ActiveChain().Height()};
    BOOST_REQUIRE_GT(wallet->GetTxDepthInMainChain(bct),
                     hive.bee_gestation_blocks + hive.bee_lifespan_blocks);
    BOOST_REQUIRE_GT(wallet->GetTxDepthInMainChain(eligible_bct), hive.bee_gestation_blocks);
    BOOST_REQUIRE(maza::BeeKeeperWakeState::IsBctWithinLifetime(
        current_height, eligible_confirmed->confirmed_block_height,
        hive.bee_gestation_blocks, hive.bee_lifespan_blocks));
    BOOST_CHECK(!maza::BeeKeeperWakeState::IsBctWithinLifetime(
        current_height, confirmed->confirmed_block_height,
        hive.bee_gestation_blocks, hive.bee_lifespan_blocks));
    BOOST_REQUIRE(wallet->EncryptWallet(old_passphrase));

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.scheduler = m_node.scheduler.get();
    rpc_context.args = Assert(m_node.args);
    BOOST_REQUIRE(rpc_context.scheduler);
    std::shared_ptr<CWallet> wallet_ref{wallet.get(), [](CWallet*) {}};
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet_ref);
    }
    const auto commands{GetWalletRPCCommands()};
    const auto passphrase_command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "walletpassphrase";
    })};
    const auto change_command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "walletpassphrasechange";
    })};
    BOOST_REQUIRE(passphrase_command != commands.end());
    BOOST_REQUIRE(change_command != commands.end());

    JSONRPCRequest request;
    request.context = &rpc_context;
    request.strMethod = "walletpassphrase";
    request.params = UniValue(UniValue::VARR);
    request.params.push_back("maza-pending-change-old");
    request.params.push_back(3);
    UniValue result;
    BOOST_REQUIRE(passphrase_command->actor(request, result, true));
    BOOST_CHECK(!wallet->IsLocked());

    std::atomic<unsigned int> wake_calls{0};
    std::string attempted_bct;
    wallet->SetBeeKeeperWakeCallback([&](const CWallet::BeeKeeperAttempt& attempt) {
        if (!attempt.eligible_bcts.empty()) attempted_bct = attempt.bct_txid;
        wake_calls.fetch_add(1, std::memory_order_relaxed);
    });
    BOOST_CHECK_EQUAL(wake_calls.load(std::memory_order_relaxed), 1U);
    BOOST_CHECK_EQUAL(attempted_bct, eligible_bct.GetTx()->GetHash().ToString());

    request.strMethod = "walletpassphrasechange";
    request.params = UniValue(UniValue::VARR);
    request.params.push_back("maza-pending-change-old");
    request.params.push_back("maza-pending-change-new");
    BOOST_REQUIRE_NO_THROW(change_command->actor(request, result, true));
    BOOST_CHECK(!wallet->IsLocked());
    BOOST_CHECK_EQUAL(wake_calls.load(std::memory_order_relaxed), 2U);
    BOOST_CHECK_EQUAL(attempted_bct, eligible_bct.GetTx()->GetHash().ToString());

    request.params = UniValue(UniValue::VARR);
    request.params.push_back("maza-pending-change-old");
    request.params.push_back("maza-pending-change-invalid-replacement");
    BOOST_CHECK_THROW(change_command->actor(request, result, true), UniValue);
    // A syntactically valid but incorrect old passphrase follows the existing
    // wallet behavior: it locks keys, leaves the scheduled deadline intact,
    // and must not dispatch another BeeKeeper attempt.
    BOOST_CHECK(wallet->IsLocked());
    BOOST_CHECK_EQUAL(wake_calls.load(std::memory_order_relaxed), 2U);
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_GT(wallet->nRelockTime, GetTime());
    }
    request.strMethod = "walletpassphrase";
    request.params = UniValue(UniValue::VARR);
    request.params.push_back("maza-pending-change-wrong-unlock");
    request.params.push_back(3);
    BOOST_CHECK_THROW(passphrase_command->actor(request, result, true), UniValue);
    BOOST_CHECK(wallet->IsLocked());
    BOOST_CHECK_EQUAL(wake_calls.load(std::memory_order_relaxed), 2U);
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_GT(wallet->nRelockTime, GetTime());
    }
    wallet->SetBeeKeeperWakeCallback({});
    CMasterKey persisted_master_key;
    {
        WalletBatch batch{wallet->GetDatabase()};
        BOOST_REQUIRE(batch.ReadMasterKey(1, persisted_master_key));
    }
    CCrypter old_crypter;
    BOOST_REQUIRE(old_crypter.SetKeyFromPassphrase(old_passphrase, persisted_master_key.vchSalt,
                                                   persisted_master_key.nDeriveIterations,
                                                   persisted_master_key.nDerivationMethod));
    CKeyingMaterial decrypted_master_key;
    BOOST_CHECK(!old_crypter.Decrypt(persisted_master_key.vchCryptedKey, decrypted_master_key));
    CCrypter new_crypter;
    BOOST_REQUIRE(new_crypter.SetKeyFromPassphrase(new_passphrase, persisted_master_key.vchSalt,
                                                   persisted_master_key.nDeriveIterations,
                                                   persisted_master_key.nDerivationMethod));
    BOOST_CHECK(new_crypter.Decrypt(persisted_master_key.vchCryptedKey, decrypted_master_key));

    std::this_thread::sleep_for(std::chrono::seconds{4});
    BOOST_CHECK(wallet->IsLocked());
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_EQUAL(wallet->nRelockTime, 0);
    }
    std::atomic<unsigned int> post_relock_wake_calls{0};
    std::string post_relock_bct;
    wallet->SetBeeKeeperWakeCallback([&](const CWallet::BeeKeeperAttempt& attempt) {
        if (!attempt.eligible_bcts.empty()) post_relock_bct = attempt.bct_txid;
        post_relock_wake_calls.fetch_add(1, std::memory_order_relaxed);
    });
    BOOST_CHECK_EQUAL(post_relock_wake_calls.load(std::memory_order_relaxed), 0U);
    BOOST_CHECK(!wallet->Unlock(old_passphrase));
    BOOST_CHECK(wallet->Unlock(new_passphrase));
    BOOST_CHECK_EQUAL(post_relock_wake_calls.load(std::memory_order_relaxed), 1U);
    BOOST_CHECK_EQUAL(post_relock_bct, eligible_bct.GetTx()->GetHash().ToString());
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_EQUAL(wallet->nRelockTime, 0);
    }
}

BOOST_FIXTURE_TEST_CASE(MazaWalletPassphraseChangeAcceptsNulReplacementDuringPendingRelock, ListCoinsTestingSetup)
{
    SecureString old_passphrase{"maza-nul-replacement-old"};
    SecureString new_passphrase{"maza-nul-replacement"};
    new_passphrase.push_back('\0');
    new_passphrase += "suffix";
    BOOST_REQUIRE(wallet->EncryptWallet(old_passphrase));

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.scheduler = m_node.scheduler.get();
    rpc_context.args = Assert(m_node.args);
    BOOST_REQUIRE(rpc_context.scheduler);
    std::shared_ptr<CWallet> wallet_ref{wallet.get(), [](CWallet*) {}};
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet_ref);
    }
    const auto commands{GetWalletRPCCommands()};
    const auto unlock_command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "walletpassphrase";
    })};
    const auto change_command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "walletpassphrasechange";
    })};
    BOOST_REQUIRE(unlock_command != commands.end());
    BOOST_REQUIRE(change_command != commands.end());

    JSONRPCRequest request;
    request.context = &rpc_context;
    request.strMethod = "walletpassphrase";
    request.params = UniValue(UniValue::VARR);
    request.params.push_back("maza-nul-replacement-old");
    request.params.push_back(3);
    UniValue result;
    BOOST_REQUIRE(unlock_command->actor(request, result, true));

    request.strMethod = "walletpassphrasechange";
    request.params = UniValue(UniValue::VARR);
    request.params.push_back("maza-nul-replacement-old");
    request.params.push_back(std::string_view{new_passphrase.data(), new_passphrase.size()});
    BOOST_REQUIRE_NO_THROW(change_command->actor(request, result, true));
    BOOST_CHECK(!wallet->IsLocked());

    std::this_thread::sleep_for(std::chrono::seconds{4});
    BOOST_CHECK(wallet->IsLocked());
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_EQUAL(wallet->nRelockTime, 0);
    }
    BOOST_CHECK(!wallet->Unlock(old_passphrase));
    request.strMethod = "walletpassphrasechange";
    request.params = UniValue(UniValue::VARR);
    request.params.push_back(std::string_view{new_passphrase.data(), new_passphrase.size()});
    request.params.push_back("maza-nul-replacement-final");
    BOOST_REQUIRE_NO_THROW(change_command->actor(request, result, true));
    BOOST_CHECK(wallet->IsLocked());
    BOOST_CHECK(!wallet->Unlock(new_passphrase));
    SecureString final_passphrase{"maza-nul-replacement-final"};
    BOOST_CHECK(wallet->Unlock(final_passphrase));
}

BOOST_FIXTURE_TEST_CASE(MazaWalletPassphraseChangeSkipsUnusableMasterKeyDuringPendingRelock, ListCoinsTestingSetup)
{
    SecureString old_passphrase{"maza-masterkey-skip-old"};
    SecureString new_passphrase{"maza-masterkey-skip-new"};
    BOOST_REQUIRE(wallet->EncryptWallet(old_passphrase));
    {
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->mapMasterKeys.find(0) == wallet->mapMasterKeys.end());
        wallet->mapMasterKeys.emplace(0, CMasterKey{});
    }

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.scheduler = m_node.scheduler.get();
    rpc_context.args = Assert(m_node.args);
    BOOST_REQUIRE(rpc_context.scheduler);
    std::shared_ptr<CWallet> wallet_ref{wallet.get(), [](CWallet*) {}};
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet_ref);
    }
    const auto commands{GetWalletRPCCommands()};
    const auto unlock_command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "walletpassphrase";
    })};
    const auto change_command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "walletpassphrasechange";
    })};
    BOOST_REQUIRE(unlock_command != commands.end());
    BOOST_REQUIRE(change_command != commands.end());

    JSONRPCRequest request;
    request.context = &rpc_context;
    request.strMethod = "walletpassphrase";
    request.params = UniValue(UniValue::VARR);
    request.params.push_back("maza-masterkey-skip-old");
    request.params.push_back(3);
    UniValue result;
    BOOST_REQUIRE(unlock_command->actor(request, result, true));

    request.strMethod = "walletpassphrasechange";
    request.params = UniValue(UniValue::VARR);
    request.params.push_back("maza-masterkey-skip-old");
    request.params.push_back("maza-masterkey-skip-new");
    BOOST_REQUIRE_NO_THROW(change_command->actor(request, result, true));

    std::this_thread::sleep_for(std::chrono::seconds{4});
    BOOST_CHECK(wallet->IsLocked());
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_EQUAL(wallet->nRelockTime, 0);
    }
    BOOST_CHECK(!wallet->Unlock(old_passphrase));
    request.strMethod = "walletpassphrasechange";
    request.params = UniValue(UniValue::VARR);
    request.params.push_back("maza-masterkey-skip-wrong");
    request.params.push_back("maza-masterkey-skip-rejected");
    BOOST_CHECK_THROW(change_command->actor(request, result, true), UniValue);
    BOOST_CHECK(wallet->IsLocked());
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_EQUAL(wallet->nRelockTime, 0);
    }
    BOOST_CHECK(!wallet->Unlock(old_passphrase));
    BOOST_CHECK(wallet->Unlock(new_passphrase));
}

BOOST_FIXTURE_TEST_CASE(MazaWalletPassphraseChangeSkipsDecryptableWrongMasterKeyDuringPendingRelock, ListCoinsTestingSetup)
{
    SecureString old_passphrase{"maza-wrong-masterkey-old"};
    SecureString new_passphrase{"maza-wrong-masterkey-new"};
    BOOST_REQUIRE(wallet->EncryptWallet(old_passphrase));

    CMasterKey wrong_master_key;
    {
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE_EQUAL(wallet->mapMasterKeys.size(), 1U);
        wrong_master_key = wallet->mapMasterKeys.begin()->second;
    }
    CKeyingMaterial wrong_master_key_data(32, 0x42);
    CCrypter crypter;
    BOOST_REQUIRE(crypter.SetKeyFromPassphrase(old_passphrase, wrong_master_key.vchSalt,
                                                wrong_master_key.nDeriveIterations, wrong_master_key.nDerivationMethod));
    BOOST_REQUIRE(crypter.Encrypt(wrong_master_key_data, wrong_master_key.vchCryptedKey));
    {
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->mapMasterKeys.find(0) == wallet->mapMasterKeys.end());
        wallet->mapMasterKeys.emplace(0, wrong_master_key);
    }

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.scheduler = m_node.scheduler.get();
    rpc_context.args = Assert(m_node.args);
    BOOST_REQUIRE(rpc_context.scheduler);
    std::shared_ptr<CWallet> wallet_ref{wallet.get(), [](CWallet*) {}};
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet_ref);
    }
    const auto commands{GetWalletRPCCommands()};
    const auto unlock_command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "walletpassphrase";
    })};
    const auto change_command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "walletpassphrasechange";
    })};
    BOOST_REQUIRE(unlock_command != commands.end());
    BOOST_REQUIRE(change_command != commands.end());

    JSONRPCRequest request;
    request.context = &rpc_context;
    request.strMethod = "walletpassphrase";
    request.params = UniValue(UniValue::VARR);
    request.params.push_back("maza-wrong-masterkey-old");
    request.params.push_back(3);
    UniValue result;
    BOOST_REQUIRE(unlock_command->actor(request, result, true));

    request.strMethod = "walletpassphrasechange";
    request.params = UniValue(UniValue::VARR);
    request.params.push_back("maza-wrong-masterkey-old");
    request.params.push_back("maza-wrong-masterkey-new");
    BOOST_REQUIRE_NO_THROW(change_command->actor(request, result, true));

    std::this_thread::sleep_for(std::chrono::seconds{4});
    BOOST_CHECK(wallet->IsLocked());
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_EQUAL(wallet->nRelockTime, 0);
    }
    request.strMethod = "walletpassphrasechange";
    request.params = UniValue(UniValue::VARR);
    request.params.push_back("maza-wrong-masterkey-old");
    request.params.push_back("maza-wrong-masterkey-rejected");
    BOOST_CHECK_THROW(change_command->actor(request, result, true), UniValue);
    BOOST_CHECK(wallet->IsLocked());
    BOOST_CHECK(!wallet->Unlock(old_passphrase));
    BOOST_CHECK(wallet->Unlock(new_passphrase));
}

BOOST_FIXTURE_TEST_CASE(MazaWalletPassphraseChangeDatabaseWriteFailureKeepsOriginalKey, ListCoinsTestingSetup)
{
    SecureString old_passphrase{"maza-persist-failure-old"};
    SecureString new_passphrase{"maza-persist-failure-new"};
    BOOST_REQUIRE(wallet->EncryptWallet(old_passphrase));

    CMasterKey original_master_key;
    {
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE_EQUAL(wallet->mapMasterKeys.size(), 1U);
        original_master_key = wallet->mapMasterKeys.begin()->second;
    }

    BOOST_REQUIRE(wallet->Unlock(old_passphrase));
    BOOST_CHECK(!wallet->IsLocked());
    MockableSQLiteBatch::fail_next_write = true;
    BOOST_CHECK(wallet->ChangeWalletPassphrase(old_passphrase, new_passphrase) ==
                CWallet::PassphraseChangeResult::UPDATE_FAILED);
    BOOST_CHECK(!MockableSQLiteBatch::fail_next_write.load());
    BOOST_CHECK(wallet->IsLocked());
    CMasterKey persisted_master_key;
    {
        WalletBatch batch{wallet->GetDatabase()};
        BOOST_REQUIRE(batch.ReadMasterKey(1, persisted_master_key));
    }
    BOOST_CHECK(persisted_master_key.vchCryptedKey == original_master_key.vchCryptedKey);
    BOOST_CHECK_EQUAL(persisted_master_key.nDeriveIterations, original_master_key.nDeriveIterations);
    BOOST_CHECK(persisted_master_key.vchSalt == original_master_key.vchSalt);
    {
        LOCK(wallet->cs_wallet);
        const CMasterKey& current_master_key{wallet->mapMasterKeys.begin()->second};
        BOOST_CHECK(current_master_key.vchCryptedKey == original_master_key.vchCryptedKey);
        BOOST_CHECK_EQUAL(current_master_key.nDeriveIterations, original_master_key.nDeriveIterations);
        BOOST_CHECK(current_master_key.vchSalt == original_master_key.vchSalt);
    }
    BOOST_CHECK(!wallet->Unlock(new_passphrase));
    BOOST_CHECK(wallet->Unlock(old_passphrase));
}

BOOST_FIXTURE_TEST_CASE(MazaWalletPassphraseChangeRotatesFirstUsableMasterKeyOnly, ListCoinsTestingSetup)
{
    SecureString old_passphrase{"maza-multikey-old"};
    SecureString new_passphrase{"maza-multikey-new"};
    BOOST_REQUIRE(wallet->EncryptWallet(old_passphrase));

    CMasterKey first_master_key;
    {
        WalletBatch batch{wallet->GetDatabase()};
        BOOST_REQUIRE(batch.ReadMasterKey(1, first_master_key));
        BOOST_REQUIRE(batch.WriteMasterKey(2, first_master_key));
    }
    {
        LOCK(wallet->cs_wallet);
        wallet->mapMasterKeys.emplace(2, first_master_key);
    }

    BOOST_REQUIRE(wallet->ChangeWalletPassphrase(old_passphrase, new_passphrase) ==
                  CWallet::PassphraseChangeResult::SUCCESS);

    CMasterKey persisted_first;
    CMasterKey persisted_second;
    {
        WalletBatch batch{wallet->GetDatabase()};
        BOOST_REQUIRE(batch.ReadMasterKey(1, persisted_first));
        BOOST_REQUIRE(batch.ReadMasterKey(2, persisted_second));
    }
    const auto decrypts = [](const SecureString& passphrase, const CMasterKey& master_key) {
        CCrypter crypter;
        if (!crypter.SetKeyFromPassphrase(passphrase, master_key.vchSalt,
                                          master_key.nDeriveIterations,
                                          master_key.nDerivationMethod)) {
            return false;
        }
        CKeyingMaterial plain_master_key;
        return crypter.Decrypt(master_key.vchCryptedKey, plain_master_key);
    };
    BOOST_CHECK(decrypts(new_passphrase, persisted_first));
    BOOST_CHECK(!decrypts(old_passphrase, persisted_first));
    BOOST_CHECK(decrypts(old_passphrase, persisted_second));
    BOOST_CHECK(!decrypts(new_passphrase, persisted_second));
    BOOST_CHECK(wallet->Unlock(old_passphrase));
    BOOST_CHECK(!wallet->IsLocked());
    wallet->Lock();
    BOOST_CHECK(wallet->Unlock(new_passphrase));
}

BOOST_FIXTURE_TEST_CASE(MazaWalletConcurrentUnlockSupersedesDueRelock, ListCoinsTestingSetup)
{
    SecureString passphrase{"maza-concurrent-relock"};
    BOOST_REQUIRE(wallet->EncryptWallet(passphrase));
    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.scheduler = m_node.scheduler.get();
    rpc_context.args = Assert(m_node.args);
    std::shared_ptr<CWallet> wallet_ref{wallet.get(), [](CWallet*) {}};
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet_ref);
    }
    const auto commands{GetWalletRPCCommands()};
    const auto passphrase_command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "walletpassphrase";
    })};
    BOOST_REQUIRE(passphrase_command != commands.end());

    JSONRPCRequest request;
    request.context = &rpc_context;
    request.strMethod = "walletpassphrase";
    request.params = UniValue(UniValue::VARR);
    request.params.push_back("maza-concurrent-relock");
    request.params.push_back(1);
    UniValue result;
    BOOST_REQUIRE(passphrase_command->actor(request, result, true));

    std::unique_lock relock_guard{wallet->m_relock_mutex};
    auto replacement_unlock{std::async(std::launch::async, [&] {
        JSONRPCRequest replacement{request};
        replacement.params = UniValue(UniValue::VARR);
        replacement.params.push_back("maza-concurrent-relock");
        replacement.params.push_back(20);
        UniValue replacement_result;
        return passphrase_command->actor(replacement, replacement_result, true);
    })};
    std::this_thread::sleep_for(std::chrono::milliseconds{1300});
    BOOST_CHECK(replacement_unlock.wait_for(std::chrono::milliseconds{0}) == std::future_status::timeout);
    relock_guard.unlock();

    BOOST_REQUIRE(replacement_unlock.wait_for(std::chrono::seconds{5}) == std::future_status::ready);
    BOOST_CHECK(replacement_unlock.get());
    BOOST_CHECK(!wallet->IsLocked());
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_GT(wallet->nRelockTime, GetTime());
    }
    std::this_thread::sleep_for(std::chrono::seconds{1});
    BOOST_CHECK(!wallet->IsLocked());
}

BOOST_FIXTURE_TEST_CASE(MazaWalletConcurrentLockInvalidatesDueRelock, ListCoinsTestingSetup)
{
    SecureString passphrase{"maza-concurrent-lock-relock"};
    BOOST_REQUIRE(wallet->EncryptWallet(passphrase));
    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.scheduler = m_node.scheduler.get();
    rpc_context.args = Assert(m_node.args);
    std::shared_ptr<CWallet> wallet_ref{wallet.get(), [](CWallet*) {}};
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet_ref);
    }
    const auto commands{GetWalletRPCCommands()};
    const auto find_command = [&](std::string_view name) {
        return std::find_if(commands.begin(), commands.end(), [&](const CRPCCommand& candidate) {
            return candidate.name == name;
        });
    };
    const auto passphrase_command{find_command("walletpassphrase")};
    const auto lock_command{find_command("walletlock")};
    BOOST_REQUIRE(passphrase_command != commands.end());
    BOOST_REQUIRE(lock_command != commands.end());
    JSONRPCRequest request;
    request.context = &rpc_context;
    request.strMethod = "walletpassphrase";
    request.params = UniValue(UniValue::VARR);
    request.params.push_back("maza-concurrent-lock-relock");
    request.params.push_back(1);
    UniValue result;
    BOOST_REQUIRE(passphrase_command->actor(request, result, true));

    std::unique_lock relock_guard{wallet->m_relock_mutex};
    auto manual_lock{std::async(std::launch::async, [&] {
        JSONRPCRequest lock_request{request};
        lock_request.strMethod = "walletlock";
        lock_request.params = UniValue(UniValue::VARR);
        UniValue lock_result;
        return lock_command->actor(lock_request, lock_result, true);
    })};
    std::this_thread::sleep_for(std::chrono::milliseconds{1300});
    BOOST_CHECK(manual_lock.wait_for(std::chrono::milliseconds{0}) == std::future_status::timeout);
    relock_guard.unlock();

    BOOST_REQUIRE(manual_lock.wait_for(std::chrono::seconds{5}) == std::future_status::ready);
    BOOST_CHECK(manual_lock.get());
    BOOST_CHECK(wallet->IsLocked());
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_EQUAL(wallet->nRelockTime, 0);
    }
}

BOOST_FIXTURE_TEST_CASE(MazaWalletPassphraseChangeWaitsForActiveBeeKeeperProcessing, ListCoinsTestingSetup)
{
    SecureString old_passphrase{"maza-passchange-process-old"};
    SecureString new_passphrase{"maza-passchange-process-new"};
    BOOST_REQUIRE(wallet->EncryptWallet(old_passphrase));
    BOOST_REQUIRE(wallet->Unlock(old_passphrase));

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.scheduler = m_node.scheduler.get();
    rpc_context.args = Assert(m_node.args);
    std::shared_ptr<CWallet> wallet_ref{wallet.get(), [](CWallet*) {}};
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet_ref);
    }
    const auto commands{GetWalletRPCCommands()};
    const auto change_command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "walletpassphrasechange";
    })};
    BOOST_REQUIRE(change_command != commands.end());

    std::unique_lock chain_guard{Assert(m_node.chainman)->GetMutex()};
    bool new_block{true};
    BlockValidationState validation_state;
    auto processing{std::async(std::launch::async, [&] {
        return wallet->ProcessHiveBlock(*m_node.chainman, m_node.mempool.get(), CNoDestination(),
                                        0, 0, false, "", "", &new_block, &validation_state);
    })};
    const auto processing_deadline{std::chrono::steady_clock::now() + std::chrono::seconds{5}};
    bool processing_guard_held{false};
    while (!processing_guard_held && std::chrono::steady_clock::now() < processing_deadline) {
        std::unique_lock probe{wallet->m_beekeeper_state_mutex, std::try_to_lock};
        processing_guard_held = !probe.owns_lock();
        if (!processing_guard_held) std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }

    JSONRPCRequest request;
    request.context = &rpc_context;
    request.strMethod = "walletpassphrasechange";
    request.params = UniValue(UniValue::VARR);
    request.params.push_back("maza-passchange-process-old");
    request.params.push_back("maza-passchange-process-new");
    auto changing{std::async(std::launch::async, [&] {
        UniValue result;
        return change_command->actor(request, result, true);
    })};
    const bool change_waiting_for_processing{
        changing.wait_for(std::chrono::milliseconds{50}) == std::future_status::timeout};
    const bool wallet_lock_available_while_draining{[&] {
        std::unique_lock probe{wallet->cs_wallet, std::try_to_lock};
        return probe.owns_lock();
    }()};
    const bool key_available_while_draining{!wallet->IsLocked()};
    const auto lock_command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "walletlock";
    })};
    BOOST_REQUIRE(lock_command != commands.end());
    JSONRPCRequest lock_request;
    lock_request.context = &rpc_context;
    lock_request.strMethod = "walletlock";
    lock_request.params = UniValue(UniValue::VARR);
    auto locking{std::async(std::launch::async, [&] {
        UniValue result;
        return lock_command->actor(lock_request, result, true);
    })};
    const bool lock_waiting_for_rotation{
        locking.wait_for(std::chrono::milliseconds{50}) == std::future_status::timeout};
    chain_guard.unlock();

    const bool process_completed{processing.wait_for(std::chrono::seconds{5}) == std::future_status::ready};
    if (process_completed) (void)processing.get();
    const bool change_completed{changing.wait_for(std::chrono::seconds{10}) == std::future_status::ready};
    if (change_completed) BOOST_CHECK_NO_THROW(changing.get());
    const bool lock_completed{locking.wait_for(std::chrono::seconds{10}) == std::future_status::ready};
    if (lock_completed) BOOST_CHECK_NO_THROW(locking.get());
    BOOST_CHECK(processing_guard_held);
    BOOST_CHECK(change_waiting_for_processing);
    BOOST_CHECK(wallet_lock_available_while_draining);
    BOOST_CHECK(key_available_while_draining);
    BOOST_CHECK(lock_waiting_for_rotation);
    BOOST_CHECK(process_completed);
    BOOST_CHECK(change_completed);
    BOOST_CHECK(lock_completed);
    BOOST_CHECK(wallet->IsLocked());
    BOOST_CHECK(!wallet->m_beekeeper_wake_state.LastTip());
    BOOST_CHECK(!wallet->Unlock(old_passphrase));
    BOOST_CHECK(wallet->Unlock(new_passphrase));
}

BOOST_FIXTURE_TEST_CASE(MazaWalletPassphraseUnlockDoesNotInvertBeeKeeperLockOrder, ListCoinsTestingSetup)
{
    SecureString passphrase{"maza-passphrase-wake-lock-order"};
    BOOST_REQUIRE(wallet->EncryptWallet(passphrase));
    BOOST_REQUIRE(wallet->IsLocked());

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.scheduler = m_node.scheduler.get();
    rpc_context.args = Assert(m_node.args);
    BOOST_REQUIRE(rpc_context.scheduler);
    std::shared_ptr<CWallet> wallet_ref{wallet.get(), [](CWallet*) {}};
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet_ref);
    }
    const auto commands{GetWalletRPCCommands()};
    const auto unlock_command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "walletpassphrase";
    })};
    BOOST_REQUIRE(unlock_command != commands.end());

    std::unique_lock chain_guard{Assert(m_node.chainman)->GetMutex()};
    bool new_block{true};
    BlockValidationState validation_state;
    auto processing{std::async(std::launch::async, [&] {
        return wallet->ProcessHiveBlock(*m_node.chainman, m_node.mempool.get(), CNoDestination(),
                                        0, 0, false, "", "", &new_block, &validation_state);
    })};
    const auto processing_deadline{std::chrono::steady_clock::now() + std::chrono::seconds{5}};
    bool processing_guard_held{false};
    while (!processing_guard_held && std::chrono::steady_clock::now() < processing_deadline) {
        std::unique_lock probe{wallet->m_beekeeper_state_mutex, std::try_to_lock};
        processing_guard_held = !probe.owns_lock();
        if (!processing_guard_held) std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }

    JSONRPCRequest request;
    request.context = &rpc_context;
    request.strMethod = "walletpassphrase";
    request.params = UniValue(UniValue::VARR);
    request.params.push_back("maza-passphrase-wake-lock-order");
    request.params.push_back(30);
    auto unlocking{std::async(std::launch::async, [&] {
        UniValue result;
        return unlock_command->actor(request, result, true);
    })};
    const bool unlock_waiting_for_processing{
        unlocking.wait_for(std::chrono::milliseconds{50}) == std::future_status::timeout};
    chain_guard.unlock();

    const bool process_completed{processing.wait_for(std::chrono::seconds{5}) == std::future_status::ready};
    if (process_completed) (void)processing.get();
    const bool unlock_completed{unlocking.wait_for(std::chrono::seconds{5}) == std::future_status::ready};
    if (unlock_completed) BOOST_CHECK_NO_THROW(unlocking.get());
    BOOST_CHECK(processing_guard_held);
    BOOST_CHECK(unlock_waiting_for_processing);
    BOOST_CHECK(process_completed);
    BOOST_CHECK(unlock_completed);
    BOOST_CHECK(!wallet->IsLocked());
    BOOST_CHECK(wallet->Lock());
}

BOOST_FIXTURE_TEST_CASE(MazaWalletPassphraseChangePreservesDueRelockDuringBeeKeeperDrain, ListCoinsTestingSetup)
{
    SecureString old_passphrase{"maza-passchange-due-relock-old"};
    SecureString new_passphrase{"maza-passchange-due-relock-new"};
    BOOST_REQUIRE(wallet->EncryptWallet(old_passphrase));

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.scheduler = m_node.scheduler.get();
    rpc_context.args = Assert(m_node.args);
    BOOST_REQUIRE(rpc_context.scheduler);
    std::shared_ptr<CWallet> wallet_ref{wallet.get(), [](CWallet*) {}};
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet_ref);
    }
    const auto commands{GetWalletRPCCommands()};
    const auto find_command = [&](std::string_view name) {
        return std::find_if(commands.begin(), commands.end(), [&](const CRPCCommand& candidate) {
            return candidate.name == name;
        });
    };
    const auto unlock_command{find_command("walletpassphrase")};
    const auto change_command{find_command("walletpassphrasechange")};
    BOOST_REQUIRE(unlock_command != commands.end());
    BOOST_REQUIRE(change_command != commands.end());

    JSONRPCRequest unlock_request;
    unlock_request.context = &rpc_context;
    unlock_request.strMethod = "walletpassphrase";
    unlock_request.params = UniValue(UniValue::VARR);
    unlock_request.params.push_back("maza-passchange-due-relock-old");
    constexpr int64_t relock_timeout{10};
    unlock_request.params.push_back(relock_timeout);
    UniValue result;
    BOOST_REQUIRE(unlock_command->actor(unlock_request, result, true));
    const auto scheduled_relock_due_at{std::chrono::steady_clock::now() +
                                       std::chrono::seconds{relock_timeout}};

    std::unique_lock chain_guard{Assert(m_node.chainman)->GetMutex()};
    bool new_block{true};
    BlockValidationState validation_state;
    auto processing{std::async(std::launch::async, [&] {
        return wallet->ProcessHiveBlock(*m_node.chainman, m_node.mempool.get(), CNoDestination(),
                                        0, 0, false, "", "", &new_block, &validation_state);
    })};
    const auto processing_deadline{std::chrono::steady_clock::now() + std::chrono::seconds{5}};
    bool processing_guard_held{false};
    while (!processing_guard_held && std::chrono::steady_clock::now() < processing_deadline) {
        std::unique_lock probe{wallet->m_beekeeper_state_mutex, std::try_to_lock};
        processing_guard_held = !probe.owns_lock();
        if (!processing_guard_held) std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }

    JSONRPCRequest change_request;
    change_request.context = &rpc_context;
    change_request.strMethod = "walletpassphrasechange";
    change_request.params = UniValue(UniValue::VARR);
    change_request.params.push_back("maza-passchange-due-relock-old");
    change_request.params.push_back("maza-passchange-due-relock-new");
    auto changing{std::async(std::launch::async, [&] {
        UniValue change_result;
        return change_command->actor(change_request, change_result, true);
    })};
    const auto relock_deadline{std::chrono::steady_clock::now() + std::chrono::seconds{5}};
    bool passphrase_change_holds_relock_mutex{false};
    while (!passphrase_change_holds_relock_mutex && std::chrono::steady_clock::now() < relock_deadline) {
        std::unique_lock probe{wallet->m_relock_mutex, std::try_to_lock};
        passphrase_change_holds_relock_mutex = !probe.owns_lock();
        if (!passphrase_change_holds_relock_mutex && changing.wait_for(std::chrono::milliseconds{1}) ==
                                                     std::future_status::ready) break;
    }
    const auto scheduled_due_deadline{scheduled_relock_due_at + std::chrono::seconds{5}};
    while (std::chrono::steady_clock::now() < scheduled_relock_due_at &&
           std::chrono::steady_clock::now() < scheduled_due_deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds{10});
    }
    const bool scheduled_relock_due{std::chrono::steady_clock::now() >= scheduled_relock_due_at};
    std::this_thread::sleep_for(std::chrono::milliseconds{100});
    const bool wallet_stays_unlocked_until_processing_drains{!wallet->IsLocked()};
    const bool relock_still_waits_for_passphrase_change{[&] {
        std::unique_lock probe{wallet->m_relock_mutex, std::try_to_lock};
        return !probe.owns_lock();
    }()};
    chain_guard.unlock();

    const bool process_completed{processing.wait_for(std::chrono::seconds{5}) == std::future_status::ready};
    if (process_completed) (void)processing.get();
    const bool change_completed{changing.wait_for(std::chrono::seconds{10}) == std::future_status::ready};
    if (change_completed) BOOST_CHECK_NO_THROW(changing.get());
    const auto locked_deadline{std::chrono::steady_clock::now() + std::chrono::seconds{5}};
    while (!wallet->IsLocked() && std::chrono::steady_clock::now() < locked_deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }

    BOOST_CHECK(processing_guard_held);
    BOOST_CHECK(passphrase_change_holds_relock_mutex);
    BOOST_CHECK(scheduled_relock_due);
    BOOST_CHECK(wallet_stays_unlocked_until_processing_drains);
    BOOST_CHECK(relock_still_waits_for_passphrase_change);
    BOOST_CHECK(process_completed);
    BOOST_CHECK(change_completed);
    BOOST_CHECK(wallet->IsLocked());
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_EQUAL(wallet->nRelockTime, 0);
    }
    BOOST_CHECK(!wallet->Unlock(old_passphrase));
    BOOST_CHECK(wallet->Unlock(new_passphrase));
}

BOOST_FIXTURE_TEST_CASE(MazaWalletMasterKeyWriteFailureWaitsForBeeKeeperDrain, ListCoinsTestingSetup)
{
    SecureString passphrase{"maza-failed-passchange-due-relock"};
    SecureString new_passphrase{"maza-failed-passchange-replacement"};
    BOOST_REQUIRE(wallet->EncryptWallet(passphrase));
    CMasterKey original_master_key;
    {
        WalletBatch batch{wallet->GetDatabase()};
        BOOST_REQUIRE(batch.ReadMasterKey(1, original_master_key));
    }

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.scheduler = m_node.scheduler.get();
    rpc_context.args = Assert(m_node.args);
    BOOST_REQUIRE(rpc_context.scheduler);
    std::shared_ptr<CWallet> wallet_ref{wallet.get(), [](CWallet*) {}};
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet_ref);
    }
    const auto commands{GetWalletRPCCommands()};
    const auto find_command = [&](std::string_view name) {
        return std::find_if(commands.begin(), commands.end(), [&](const CRPCCommand& candidate) {
            return candidate.name == name;
        });
    };
    const auto unlock_command{find_command("walletpassphrase")};
    const auto change_command{find_command("walletpassphrasechange")};
    BOOST_REQUIRE(unlock_command != commands.end());
    BOOST_REQUIRE(change_command != commands.end());

    JSONRPCRequest unlock_request;
    unlock_request.context = &rpc_context;
    unlock_request.strMethod = "walletpassphrase";
    unlock_request.params = UniValue(UniValue::VARR);
    unlock_request.params.push_back("maza-failed-passchange-due-relock");
    constexpr int64_t relock_timeout{10};
    unlock_request.params.push_back(relock_timeout);
    UniValue result;
    BOOST_REQUIRE(unlock_command->actor(unlock_request, result, true));
    const auto scheduled_relock_due_at{std::chrono::steady_clock::now() +
                                       std::chrono::seconds{relock_timeout}};

    std::unique_lock chain_guard{Assert(m_node.chainman)->GetMutex()};
    bool new_block{true};
    BlockValidationState validation_state;
    auto processing{std::async(std::launch::async, [&] {
        return wallet->ProcessHiveBlock(*m_node.chainman, m_node.mempool.get(), CNoDestination(),
                                        0, 0, false, "", "", &new_block, &validation_state);
    })};
    const auto processing_deadline{std::chrono::steady_clock::now() + std::chrono::seconds{5}};
    bool processing_guard_held{false};
    while (!processing_guard_held && std::chrono::steady_clock::now() < processing_deadline) {
        std::unique_lock probe{wallet->m_beekeeper_state_mutex, std::try_to_lock};
        processing_guard_held = !probe.owns_lock();
        if (!processing_guard_held) std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }

    JSONRPCRequest change_request;
    change_request.context = &rpc_context;
    change_request.strMethod = "walletpassphrasechange";
    change_request.params = UniValue(UniValue::VARR);
    change_request.params.push_back("maza-failed-passchange-due-relock");
    change_request.params.push_back("maza-failed-passchange-replacement");
    MockableSQLiteBatch::fail_next_write = true;
    auto changing{std::async(std::launch::async, [&] {
        UniValue change_result;
        return change_command->actor(change_request, change_result, true);
    })};
    const auto relock_deadline{std::chrono::steady_clock::now() + std::chrono::seconds{5}};
    bool failed_change_holds_relock_mutex{false};
    while (!failed_change_holds_relock_mutex && std::chrono::steady_clock::now() < relock_deadline) {
        std::unique_lock probe{wallet->m_relock_mutex, std::try_to_lock};
        failed_change_holds_relock_mutex = !probe.owns_lock();
        if (!failed_change_holds_relock_mutex && changing.wait_for(std::chrono::milliseconds{1}) ==
                                                 std::future_status::ready) break;
    }
    const auto scheduled_due_deadline{scheduled_relock_due_at + std::chrono::seconds{5}};
    while (std::chrono::steady_clock::now() < scheduled_relock_due_at &&
           std::chrono::steady_clock::now() < scheduled_due_deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds{10});
    }
    const bool scheduled_relock_due{std::chrono::steady_clock::now() >= scheduled_relock_due_at};
    std::this_thread::sleep_for(std::chrono::milliseconds{100});
    const bool wallet_stays_unlocked_until_processing_drains{!wallet->IsLocked()};
    const bool relock_still_waits_for_failed_change{[&] {
        std::unique_lock probe{wallet->m_relock_mutex, std::try_to_lock};
        return !probe.owns_lock();
    }()};
    chain_guard.unlock();

    const bool process_completed{processing.wait_for(std::chrono::seconds{5}) == std::future_status::ready};
    if (process_completed) (void)processing.get();
    const bool change_completed{changing.wait_for(std::chrono::seconds{10}) == std::future_status::ready};
    bool database_write_failure_rejected{false};
    if (change_completed) {
        try {
            (void)changing.get();
        } catch (const UniValue&) {
            database_write_failure_rejected = true;
        }
    }
    const auto locked_deadline{std::chrono::steady_clock::now() + std::chrono::seconds{5}};
    while (!wallet->IsLocked() && std::chrono::steady_clock::now() < locked_deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }

    BOOST_CHECK(processing_guard_held);
    BOOST_CHECK(failed_change_holds_relock_mutex);
    BOOST_CHECK(scheduled_relock_due);
    BOOST_CHECK(wallet_stays_unlocked_until_processing_drains);
    BOOST_CHECK(relock_still_waits_for_failed_change);
    BOOST_CHECK(process_completed);
    BOOST_CHECK(change_completed);
    BOOST_CHECK(database_write_failure_rejected);
    BOOST_CHECK(!MockableSQLiteBatch::fail_next_write.load());
    BOOST_CHECK(wallet->IsLocked());
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_EQUAL(wallet->nRelockTime, 0);
    }
    CMasterKey persisted_master_key;
    {
        WalletBatch batch{wallet->GetDatabase()};
        BOOST_REQUIRE(batch.ReadMasterKey(1, persisted_master_key));
    }
    BOOST_CHECK(persisted_master_key.vchCryptedKey == original_master_key.vchCryptedKey);
    BOOST_CHECK_EQUAL(persisted_master_key.nDeriveIterations, original_master_key.nDeriveIterations);
    BOOST_CHECK(persisted_master_key.vchSalt == original_master_key.vchSalt);
    BOOST_CHECK(!wallet->Unlock(new_passphrase));
    BOOST_CHECK(wallet->Unlock(passphrase));
}

BOOST_FIXTURE_TEST_CASE(MazaBeeKeeperDisableWaitsForActiveProcessHiveBlock, ListCoinsTestingSetup)
{
    wallet->SetBeeKeeperEnabled(true);
    std::unique_lock chain_guard{Assert(m_node.chainman)->GetMutex()};
    bool new_block{true};
    BlockValidationState validation_state;
    auto processing{std::async(std::launch::async, [&] {
        const bool processed{wallet->ProcessHiveBlock(*m_node.chainman, m_node.mempool.get(),
                                                       CNoDestination(), 0, 0, false, "", "",
                                                       &new_block, &validation_state)};
        return std::pair{processed, new_block};
    })};
    const auto processing_deadline{std::chrono::steady_clock::now() + std::chrono::seconds{5}};
    bool processing_guard_held{false};
    while (!processing_guard_held && std::chrono::steady_clock::now() < processing_deadline) {
        std::unique_lock probe{wallet->m_beekeeper_state_mutex, std::try_to_lock};
        processing_guard_held = !probe.owns_lock();
        if (!processing_guard_held) std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }

    auto disabling{std::async(std::launch::async, [&] { wallet->SetBeeKeeperEnabled(false); })};
    const auto disabled_deadline{std::chrono::steady_clock::now() + std::chrono::seconds{5}};
    while (wallet->IsBeeKeeperEnabled() && std::chrono::steady_clock::now() < disabled_deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    const bool disable_waiting{disabling.wait_for(std::chrono::milliseconds{50}) == std::future_status::timeout};
    chain_guard.unlock();

    const bool process_completed{processing.wait_for(std::chrono::seconds{5}) == std::future_status::ready};
    const auto process_result{process_completed ? processing.get() : std::pair{false, true}};
    const bool disable_completed{disabling.wait_for(std::chrono::seconds{5}) == std::future_status::ready};
    if (disable_completed) disabling.get();
    BOOST_CHECK(processing_guard_held);
    BOOST_CHECK(!wallet->IsBeeKeeperEnabled());
    BOOST_CHECK(disable_waiting);
    BOOST_CHECK(process_completed);
    BOOST_CHECK(disable_completed);
    BOOST_CHECK(!process_result.first);
    BOOST_CHECK(!process_result.second);
    BOOST_CHECK(wallet->IsWalletFlagSet(WALLET_FLAG_BEEKEEPER_DISABLED));
}

BOOST_FIXTURE_TEST_CASE(MazaBeeKeeperReenableWaitsForAdmittedProcessHiveBlock, ListCoinsTestingSetup)
{
    wallet->SetBeeKeeperEnabled(true);
    std::unique_lock chain_guard{Assert(m_node.chainman)->GetMutex()};
    bool new_block{true};
    BlockValidationState validation_state;
    auto processing{std::async(std::launch::async, [&] {
        return wallet->ProcessHiveBlock(*m_node.chainman, m_node.mempool.get(),
                                        CNoDestination(), 0, 0, false, "", "",
                                        &new_block, &validation_state);
    })};

    const auto processing_deadline{std::chrono::steady_clock::now() + std::chrono::seconds{5}};
    bool processing_guard_held{false};
    while (!processing_guard_held && std::chrono::steady_clock::now() < processing_deadline) {
        std::unique_lock probe{wallet->m_beekeeper_state_mutex, std::try_to_lock};
        processing_guard_held = !probe.owns_lock();
        if (!processing_guard_held) std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    BOOST_REQUIRE(processing_guard_held);

    auto disabling{std::async(std::launch::async, [&] { wallet->SetBeeKeeperEnabled(false); })};
    const auto disabled_deadline{std::chrono::steady_clock::now() + std::chrono::seconds{5}};
    while (wallet->IsBeeKeeperEnabled() && std::chrono::steady_clock::now() < disabled_deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    BOOST_REQUIRE(!wallet->IsBeeKeeperEnabled());
    const bool disable_waiting{disabling.wait_for(std::chrono::milliseconds{50}) == std::future_status::timeout};

    auto enabling{std::async(std::launch::async, [&] { wallet->SetBeeKeeperEnabled(true); })};
    const bool enable_waiting{enabling.wait_for(std::chrono::milliseconds{50}) == std::future_status::timeout};
    chain_guard.unlock();

    const bool process_completed{processing.wait_for(std::chrono::seconds{5}) == std::future_status::ready};
    const bool disable_completed{disabling.wait_for(std::chrono::seconds{5}) == std::future_status::ready};
    if (disable_completed) disabling.get();
    const bool enable_completed{enabling.wait_for(std::chrono::seconds{5}) == std::future_status::ready};
    if (enable_completed) enabling.get();

    BOOST_CHECK(process_completed);
    BOOST_CHECK(disable_waiting);
    BOOST_CHECK(enable_waiting);
    BOOST_CHECK(disable_completed);
    BOOST_CHECK(enable_completed);
    if (process_completed) BOOST_CHECK(!processing.get());
    BOOST_CHECK(!new_block);
    BOOST_CHECK(validation_state.IsValid());
    BOOST_CHECK(wallet->IsBeeKeeperEnabled());
    BOOST_CHECK(!wallet->IsWalletFlagSet(WALLET_FLAG_BEEKEEPER_DISABLED));
}

BOOST_FIXTURE_TEST_CASE(MazaBeeKeeperCallbackClearDrainsActiveProcessHiveBlock, ListCoinsTestingSetup)
{
    std::mutex callback_mutex;
    std::condition_variable callback_changed;
    bool worker_finished{false};
    bool process_accepted{true};
    bool new_block{true};
    CWallet* const wallet_ptr{wallet.get()};
    ChainstateManager* const chainman{m_node.chainman.get()};
    const CTxMemPool* const mempool{m_node.mempool.get()};
    using WakeQueue = node::LatestTipWakeQueue<CWallet::BeeKeeperAttempt>;
    auto queue{std::make_shared<WakeQueue>([&](const CWallet::BeeKeeperAttempt&,
                                               const WakeQueue::CancelFlag&, bool) {
        BlockValidationState state;
        const bool accepted{wallet_ptr->ProcessHiveBlock(*chainman, mempool, CNoDestination(),
                                                          0, 0, false, "", "", &new_block, &state)};
        std::lock_guard lock{callback_mutex};
        process_accepted = accepted;
        worker_finished = true;
        callback_changed.notify_all();
    })};
    wallet->SetBeeKeeperWakeCallback([queue](const CWallet::BeeKeeperAttempt& attempt) {
        queue->Enqueue(attempt, std::chrono::milliseconds{0}, false);
    });

    std::unique_lock chain_guard{Assert(m_node.chainman)->GetMutex()};
    std::function<void(const CWallet::BeeKeeperAttempt&)> callback;
    {
        LOCK(wallet->cs_wallet);
        callback = wallet->m_beekeeper_wake_callback;
    }
    BOOST_REQUIRE(callback);
    callback(CWallet::BeeKeeperAttempt{});
    callback = {};
    queue.reset();

    const auto processing_deadline{std::chrono::steady_clock::now() + std::chrono::seconds{5}};
    bool processing_guard_held{false};
    while (!processing_guard_held && std::chrono::steady_clock::now() < processing_deadline) {
        std::unique_lock probe{wallet->m_beekeeper_state_mutex, std::try_to_lock};
        processing_guard_held = !probe.owns_lock();
        if (!processing_guard_held) std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }

    auto clearing{std::async(std::launch::async, [&] {
        wallet->SetBeeKeeperWakeCallback({});
    })};
    const bool clear_waiting{clearing.wait_for(std::chrono::milliseconds{50}) == std::future_status::timeout};
    bool callback_removed{false};
    {
        LOCK(wallet->cs_wallet);
        callback_removed = !wallet->m_beekeeper_wake_callback;
    }
    chain_guard.unlock();
    const bool worker_drained{clearing.wait_for(std::chrono::seconds{5}) == std::future_status::ready};
    if (worker_drained) clearing.get();
    bool process_finished{false};
    {
        std::unique_lock lock{callback_mutex};
        process_finished = callback_changed.wait_for(lock, std::chrono::seconds{5},
                                                      [&] { return worker_finished; });
    }
    BOOST_CHECK(processing_guard_held);
    BOOST_CHECK(clear_waiting);
    BOOST_CHECK(callback_removed);
    BOOST_CHECK(worker_drained);
    BOOST_CHECK(process_finished);
    BOOST_CHECK(!process_accepted);
    BOOST_CHECK(!new_block);
}

BOOST_FIXTURE_TEST_CASE(MazaBeeKeeperConcurrentTogglePreservesPersistedState, ListCoinsTestingSetup)
{
    std::unique_lock processing_guard{wallet->m_beekeeper_state_mutex};
    auto disabling{std::async(std::launch::async, [&] {
        wallet->SetBeeKeeperEnabled(false);
    })};
    const auto disabled_deadline{std::chrono::steady_clock::now() + std::chrono::seconds{5}};
    while (wallet->IsBeeKeeperEnabled() && std::chrono::steady_clock::now() < disabled_deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    BOOST_REQUIRE(!wallet->IsBeeKeeperEnabled());

    auto enabling{std::async(std::launch::async, [&] {
        wallet->SetBeeKeeperEnabled(true);
    })};
    BOOST_CHECK(enabling.wait_for(std::chrono::milliseconds{50}) == std::future_status::timeout);
    processing_guard.unlock();
    BOOST_REQUIRE(disabling.wait_for(std::chrono::seconds{5}) == std::future_status::ready);
    disabling.get();
    BOOST_REQUIRE(enabling.wait_for(std::chrono::seconds{5}) == std::future_status::ready);
    enabling.get();
    BOOST_CHECK(wallet->IsBeeKeeperEnabled());
    BOOST_CHECK(!wallet->IsWalletFlagSet(WALLET_FLAG_BEEKEEPER_DISABLED));
}

BOOST_FIXTURE_TEST_CASE(MazaBeeKeeperToggleDatabaseFailurePreservesRuntimeState, ListCoinsTestingSetup)
{
    BOOST_REQUIRE(wallet->IsBeeKeeperEnabled());
    BOOST_CHECK(!wallet->IsWalletFlagSet(WALLET_FLAG_BEEKEEPER_DISABLED));

    MockableSQLiteBatch::fail_next_write = true;
    BOOST_CHECK_THROW(wallet->SetBeeKeeperEnabled(false), std::runtime_error);
    BOOST_CHECK(!MockableSQLiteBatch::fail_next_write.load());
    BOOST_CHECK(wallet->IsBeeKeeperEnabled());
    BOOST_CHECK(!wallet->IsWalletFlagSet(WALLET_FLAG_BEEKEEPER_DISABLED));

    wallet->SetBeeKeeperEnabled(false);
    BOOST_CHECK(!wallet->IsBeeKeeperEnabled());
    BOOST_CHECK(wallet->IsWalletFlagSet(WALLET_FLAG_BEEKEEPER_DISABLED));

    MockableSQLiteBatch::fail_next_write = true;
    BOOST_CHECK_THROW(wallet->SetBeeKeeperEnabled(true), std::runtime_error);
    BOOST_CHECK(!MockableSQLiteBatch::fail_next_write.load());
    BOOST_CHECK(!wallet->IsBeeKeeperEnabled());
    BOOST_CHECK(wallet->IsWalletFlagSet(WALLET_FLAG_BEEKEEPER_DISABLED));
}

BOOST_FIXTURE_TEST_CASE(MazaBeeKeeperRemoveWalletClearsCallback, ListCoinsTestingSetup)
{
    WalletContext context;
    context.chain = m_node.chain.get();
    context.args = Assert(m_node.args);
    auto loaded_wallet{std::make_shared<CWallet>(m_node.chain.get(), "unload-test",
                                                  CreateMockableWalletDatabase())};
    auto callback_owner{std::make_shared<int>(1)};
    std::weak_ptr<int> weak_owner{callback_owner};
    loaded_wallet->SetBeeKeeperWakeCallback(
        [captured = callback_owner](const CWallet::BeeKeeperAttempt&) { (void)captured; });
    callback_owner.reset();
    {
        LOCK(context.wallets_mutex);
        context.wallets.emplace_back(loaded_wallet);
    }

    BOOST_REQUIRE(wallet::RemoveWallet(context, loaded_wallet, std::nullopt));
    BOOST_CHECK(weak_owner.expired());
    {
        LOCK(context.wallets_mutex);
        BOOST_CHECK(context.wallets.empty());
    }
    loaded_wallet.reset();
}

BOOST_FIXTURE_TEST_CASE(MazaBeeKeeperRemoveWalletDrainsRunningCallback, ListCoinsTestingSetup)
{
    WalletContext context;
    context.chain = m_node.chain.get();
    context.args = Assert(m_node.args);
    auto loaded_wallet{std::make_shared<CWallet>(m_node.chain.get(), "unload-drain-test",
                                                  CreateMockableWalletDatabase())};
    loaded_wallet->m_chain_notifications_handler = m_node.chain->handleNotifications(
        {loaded_wallet.get(), [](CWallet*) {}});
    std::mutex mutex;
    std::condition_variable changed;
    bool worker_started{false};
    bool release_worker{false};
    bool cancellation_seen{false};
    std::vector<std::string> delivered_challenges;
    auto queue{std::make_shared<node::LatestTipWakeQueue<CWallet::BeeKeeperAttempt>>(
        [&](const CWallet::BeeKeeperAttempt& attempt,
            const node::LatestTipWakeQueue<CWallet::BeeKeeperAttempt>::CancelFlag& cancel, bool) {
            std::unique_lock lock{mutex};
            delivered_challenges.push_back(attempt.deterministic_challenge);
            worker_started = true;
            changed.notify_all();
            changed.wait(lock, [&] { return release_worker; });
            cancellation_seen = cancel->load(std::memory_order_relaxed);
        })};
    loaded_wallet->SetBeeKeeperWakeCallback([queue](const CWallet::BeeKeeperAttempt& attempt) {
        queue->Enqueue(attempt, std::chrono::milliseconds{0}, false);
    });
    {
        LOCK(context.wallets_mutex);
        context.wallets.emplace_back(loaded_wallet);
    }
    queue.reset();
    CWallet::BeeKeeperAttempt attempt;
    std::function<void(const CWallet::BeeKeeperAttempt&)> callback;
    {
        LOCK(loaded_wallet->cs_wallet);
        callback = loaded_wallet->m_beekeeper_wake_callback;
    }
    BOOST_REQUIRE(callback);
    callback(attempt);
    callback = {};
    bool started{false};
    {
        std::unique_lock lock{mutex};
        started = changed.wait_for(lock, std::chrono::seconds{5}, [&] { return worker_started; });
    }
    if (!started) {
        {
            std::lock_guard lock{mutex};
            release_worker = true;
        }
        changed.notify_all();
        loaded_wallet->SetBeeKeeperWakeCallback({});
        BOOST_FAIL("callback queue worker did not start before timeout");
    }

    CWallet::BeeKeeperAttempt intermediate_attempt;
    intermediate_attempt.deterministic_challenge = "remove-intermediate";
    CWallet::BeeKeeperAttempt latest_attempt{intermediate_attempt};
    latest_attempt.deterministic_challenge = "remove-latest";
    {
        LOCK(loaded_wallet->cs_wallet);
        callback = loaded_wallet->m_beekeeper_wake_callback;
    }
    BOOST_REQUIRE(callback);
    callback(intermediate_attempt);
    callback(latest_attempt);
    callback = {};

    m_node.chain->waitForNotifications();
    std::unique_lock chain_guard{Assert(m_node.chainman)->GetMutex()};
    const CBlockIndex* const tip{m_node.chainman->ActiveChain().Tip()};
    BOOST_REQUIRE(tip);
    m_node.validation_signals->UpdatedBlockTip(tip, tip, false);
    const auto notification_deadline{std::chrono::steady_clock::now() + std::chrono::seconds{5}};
    while (m_node.validation_signals->CallbacksPending() == 0 &&
           std::chrono::steady_clock::now() < notification_deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    const bool notification_pending{m_node.validation_signals->CallbacksPending() > 0};
    auto unload{std::async(std::launch::async, [&] {
        return wallet::RemoveWallet(context, loaded_wallet, std::nullopt);
    })};
    const bool unload_waits_for_notification{
        unload.wait_for(std::chrono::milliseconds{50}) == std::future_status::timeout};
    chain_guard.unlock();
    const auto notification_finish_deadline{std::chrono::steady_clock::now() + std::chrono::seconds{5}};
    while (m_node.validation_signals->CallbacksPending() != 0 &&
           std::chrono::steady_clock::now() < notification_finish_deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    const bool notification_drained{m_node.validation_signals->CallbacksPending() == 0};
    const bool unload_waits_for_queue{unload.wait_for(std::chrono::milliseconds{50}) == std::future_status::timeout};
    {
        LOCK(context.wallets_mutex);
        BOOST_CHECK_EQUAL(context.wallets.size(), 1U);
    }
    {
        std::lock_guard lock{mutex};
        release_worker = true;
    }
    changed.notify_all();
    BOOST_REQUIRE(unload.wait_for(std::chrono::seconds{5}) == std::future_status::ready);
    BOOST_CHECK(unload.get());
    BOOST_CHECK(notification_pending);
    BOOST_CHECK(unload_waits_for_notification);
    BOOST_CHECK(notification_drained);
    BOOST_CHECK(unload_waits_for_queue);
    BOOST_CHECK(!loaded_wallet->m_chain_notifications_handler);
    BOOST_CHECK(cancellation_seen);
    loaded_wallet->SetBeeKeeperWakeCallback([&](const CWallet::BeeKeeperAttempt&) {
        BOOST_FAIL("unloaded wallet accepted a BeeKeeper callback");
    });
    BOOST_CHECK(!loaded_wallet->SetBeeKeeperWakeCallbackIfUnset(
        [&](const CWallet::BeeKeeperAttempt&) { BOOST_FAIL("unloaded wallet accepted install-if-unset"); }));
    {
        LOCK(loaded_wallet->cs_wallet);
        BOOST_CHECK(!loaded_wallet->m_beekeeper_wake_callback);
        BOOST_CHECK(loaded_wallet->m_beekeeper_wake_callbacks_closed);
    }
    loaded_wallet->SetBeeKeeperEnabled(false);
    BOOST_CHECK(!loaded_wallet->IsBeeKeeperEnabled());
    loaded_wallet->SetBeeKeeperEnabled(true);
    BOOST_CHECK(loaded_wallet->IsBeeKeeperEnabled());
    {
        LOCK(loaded_wallet->cs_wallet);
        BOOST_CHECK(!loaded_wallet->m_beekeeper_wake_callback);
        BOOST_CHECK(loaded_wallet->m_beekeeper_wake_callbacks_closed);
    }
    loaded_wallet->updatedBlockTip();
    {
        std::lock_guard lock{mutex};
        BOOST_REQUIRE_EQUAL(delivered_challenges.size(), 1U);
        BOOST_CHECK(delivered_challenges.front().empty());
    }
    {
        LOCK(context.wallets_mutex);
        BOOST_CHECK(context.wallets.empty());
    }
    loaded_wallet.reset();
}

BOOST_FIXTURE_TEST_CASE(MazaBeeKeeperRemoveWalletWaitsForAdmittedProcessHiveBlock, ListCoinsTestingSetup)
{
    WalletContext context;
    context.chain = m_node.chain.get();
    context.args = Assert(m_node.args);
    auto loaded_wallet{std::make_shared<CWallet>(m_node.chain.get(), "unload-admitted-process-test",
                                                  CreateMockableWalletDatabase())};
    std::mutex mutex;
    std::condition_variable changed;
    bool worker_finished{false};
    bool processed{true};
    bool new_block{true};
    BlockValidationState validation_state;
    using WakeQueue = node::LatestTipWakeQueue<CWallet::BeeKeeperAttempt>;
    auto queue{std::make_shared<WakeQueue>([&](const CWallet::BeeKeeperAttempt&,
                                               const WakeQueue::CancelFlag&, bool) {
        processed = loaded_wallet->ProcessHiveBlock(*m_node.chainman, m_node.mempool.get(),
                                                     CNoDestination(), 0, 0, false, "", "",
                                                     &new_block, &validation_state);
        {
            std::lock_guard lock{mutex};
            worker_finished = true;
        }
        changed.notify_all();
    })};
    loaded_wallet->SetBeeKeeperWakeCallback([queue](const CWallet::BeeKeeperAttempt& attempt) {
        queue->Enqueue(attempt, std::chrono::milliseconds{0}, false);
    });
    {
        LOCK(context.wallets_mutex);
        context.wallets.emplace_back(loaded_wallet);
    }

    std::unique_lock chain_guard{Assert(m_node.chainman)->GetMutex()};
    std::function<void(const CWallet::BeeKeeperAttempt&)> callback;
    {
        LOCK(loaded_wallet->cs_wallet);
        callback = loaded_wallet->m_beekeeper_wake_callback;
    }
    BOOST_REQUIRE(callback);
    callback(CWallet::BeeKeeperAttempt{});
    callback = {};
    queue.reset();

    const auto processing_deadline{std::chrono::steady_clock::now() + std::chrono::seconds{5}};
    bool processing_guard_held{false};
    while (!processing_guard_held && std::chrono::steady_clock::now() < processing_deadline) {
        std::unique_lock probe{loaded_wallet->m_beekeeper_state_mutex, std::try_to_lock};
        processing_guard_held = !probe.owns_lock();
        if (!processing_guard_held) std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }

    auto unloading{std::async(std::launch::async, [&] {
        return wallet::RemoveWallet(context, loaded_wallet, std::nullopt);
    })};
    const bool unload_waiting{unloading.wait_for(std::chrono::milliseconds{50}) == std::future_status::timeout};
    chain_guard.unlock();
    const bool unload_completed{unloading.wait_for(std::chrono::seconds{5}) == std::future_status::ready};
    if (unload_completed) BOOST_CHECK(unloading.get());
    bool process_finished{false};
    {
        std::unique_lock lock{mutex};
        process_finished = changed.wait_for(lock, std::chrono::seconds{5}, [&] { return worker_finished; });
    }
    BOOST_CHECK(processing_guard_held);
    BOOST_CHECK(unload_waiting);
    BOOST_CHECK(unload_completed);
    BOOST_CHECK(process_finished);
    BOOST_CHECK(!processed);
    BOOST_CHECK(!new_block);
    BOOST_CHECK(validation_state.IsValid());
    {
        LOCK(loaded_wallet->cs_wallet);
        BOOST_CHECK(loaded_wallet->m_beekeeper_wake_callbacks_closed);
        BOOST_CHECK(!loaded_wallet->m_beekeeper_wake_callback);
    }
    loaded_wallet.reset();
}

BOOST_FIXTURE_TEST_CASE(MazaBeeKeeperRemoveWalletCancelsPendingRetry, ListCoinsTestingSetup)
{
    WalletContext context;
    context.chain = m_node.chain.get();
    context.args = Assert(m_node.args);
    auto loaded_wallet{std::make_shared<CWallet>(m_node.chain.get(), "unload-pending-retry-test",
                                                  CreateMockableWalletDatabase())};
    std::atomic<unsigned int> retry_count{0};
    auto queue{std::make_shared<node::LatestTipWakeQueue<CWallet::BeeKeeperAttempt>>(
        [&](const CWallet::BeeKeeperAttempt&, const auto&, bool) {
            retry_count.fetch_add(1, std::memory_order_release);
        })};
    loaded_wallet->SetBeeKeeperWakeCallback([queue](const CWallet::BeeKeeperAttempt& attempt) {
        queue->Enqueue(attempt, std::chrono::seconds{1}, true);
    });
    {
        LOCK(context.wallets_mutex);
        context.wallets.emplace_back(loaded_wallet);
    }
    queue.reset();

    std::function<void(const CWallet::BeeKeeperAttempt&)> callback;
    {
        LOCK(loaded_wallet->cs_wallet);
        callback = loaded_wallet->m_beekeeper_wake_callback;
    }
    BOOST_REQUIRE(callback);
    CWallet::BeeKeeperAttempt first_retry;
    first_retry.deterministic_challenge = "remove-retry-first";
    CWallet::BeeKeeperAttempt latest_retry{first_retry};
    latest_retry.deterministic_challenge = "remove-retry-latest";
    callback(first_retry);
    callback(latest_retry);
    callback = {};

    BOOST_REQUIRE(wallet::RemoveWallet(context, loaded_wallet, std::nullopt));
    BOOST_CHECK_EQUAL(retry_count.load(std::memory_order_acquire), 0U);
    {
        LOCK(context.wallets_mutex);
        BOOST_CHECK(context.wallets.empty());
    }
    loaded_wallet.reset();
}

BOOST_FIXTURE_TEST_CASE(MazaBeeKeeperTestUnloadWaitsForRunningCallback, TestChain100Setup)
{
    WalletContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    auto wallet{TestCreateWallet(context)};
    std::mutex mutex;
    std::condition_variable changed;
    bool worker_started{false};
    bool release_worker{false};
    bool cancellation_seen{false};
    std::vector<std::string> delivered_challenges;
    auto queue{std::make_shared<node::LatestTipWakeQueue<CWallet::BeeKeeperAttempt>>(
        [&](const CWallet::BeeKeeperAttempt& attempt,
            const node::LatestTipWakeQueue<CWallet::BeeKeeperAttempt>::CancelFlag& cancel, bool) {
            std::unique_lock lock{mutex};
            delivered_challenges.push_back(attempt.deterministic_challenge);
            worker_started = true;
            changed.notify_all();
            changed.wait(lock, [&] { return release_worker; });
            cancellation_seen = cancel->load(std::memory_order_relaxed);
        })};
    wallet->SetBeeKeeperWakeCallback([queue](const CWallet::BeeKeeperAttempt& attempt) {
        queue->Enqueue(attempt, std::chrono::milliseconds{0}, false);
    });
    queue.reset();
    std::function<void(const CWallet::BeeKeeperAttempt&)> callback;
    {
        LOCK(wallet->cs_wallet);
        callback = wallet->m_beekeeper_wake_callback;
    }
    BOOST_REQUIRE(callback);
    callback(CWallet::BeeKeeperAttempt{});
    callback = {};
    bool started{false};
    {
        std::unique_lock lock{mutex};
        started = changed.wait_for(lock, std::chrono::seconds{5}, [&] { return worker_started; });
    }
    if (!started) {
        {
            std::lock_guard lock{mutex};
            release_worker = true;
        }
        changed.notify_all();
        wallet->SetBeeKeeperWakeCallback({});
        BOOST_FAIL("callback queue worker did not start before timeout");
    }

    CWallet::BeeKeeperAttempt pending_attempt;
    pending_attempt.deterministic_challenge = "test-unload-pending";
    {
        LOCK(wallet->cs_wallet);
        callback = wallet->m_beekeeper_wake_callback;
    }
    BOOST_REQUIRE(callback);
    callback(pending_attempt);
    callback = {};

    auto unload{std::async(std::launch::async, [wallet = std::move(wallet)]() mutable {
        TestUnloadWallet(std::move(wallet));
    })};
    BOOST_CHECK(unload.wait_for(std::chrono::milliseconds{50}) == std::future_status::timeout);
    {
        std::lock_guard lock{mutex};
        release_worker = true;
    }
    changed.notify_all();
    BOOST_REQUIRE(unload.wait_for(std::chrono::seconds{5}) == std::future_status::ready);
    unload.get();
    BOOST_CHECK(cancellation_seen);
    {
        std::lock_guard lock{mutex};
        BOOST_REQUIRE_EQUAL(delivered_challenges.size(), 1U);
        BOOST_CHECK(delivered_challenges.front().empty());
    }
}

BOOST_FIXTURE_TEST_CASE(MazaBeeKeeperWalletWakeRejectsInactiveMinotaurX, ListCoinsTestingSetup)
{
    auto& chainman{*m_node.chainman};
    auto& consensus{const_cast<Consensus::Params&>(chainman.GetConsensus())};
    // Avoid the Maza-only regtest genesis-active shortcut so this fixture
    // exercises the parent-branch deployment state used on public networks.
    consensus.maza.hive_activation_height = 30;
    consensus.vDeployments[Consensus::DEPLOYMENT_MAZA_MINOTAURX].nStartTime =
        Consensus::BIP9Deployment::NEVER_ACTIVE;
    chainman.m_versionbitscache.Clear();

    const auto* active_tip{chainman.ActiveChain().Tip()};
    BOOST_REQUIRE(active_tip);
    const auto activation{MazaMinotaurXStateAfter(
        active_tip, consensus, chainman.m_versionbitscache)};
    BOOST_REQUIRE(!activation.active_for_child);
    BOOST_REQUIRE(!m_node.chain->isInitialBlockDownload());
    BOOST_REQUIRE(m_node.chain->isReadyToBroadcast());
    BOOST_REQUIRE(chainman.m_best_header);
    BOOST_REQUIRE_EQUAL(chainman.m_best_header->nHeight, active_tip->nHeight);

    int callback_count{0};
    wallet->m_beekeeper_wake_state.Reset();
    const auto result{wallet->WakeBeeKeeperForTip()};
    wallet->SetBeeKeeperWakeCallback([&](const CWallet::BeeKeeperAttempt&) {
        ++callback_count;
    });
    wallet->SetBeeKeeperWakeCallback({});

    BOOST_CHECK_EQUAL(static_cast<int>(result), static_cast<int>(
        maza::BeeKeeperWakeState::GateResult::WAIT_HIVE_INACTIVE));
    BOOST_CHECK_EQUAL(callback_count, 0);
}

BOOST_FIXTURE_TEST_CASE(MazaBeeKeeperProcessRejectsInactiveMinotaurX, ListCoinsTestingSetup)
{
    auto& chainman{*m_node.chainman};
    auto& consensus{const_cast<Consensus::Params&>(chainman.GetConsensus())};
    consensus.maza.hive_activation_height = 30;
    consensus.vDeployments[Consensus::DEPLOYMENT_MAZA_MINOTAURX].nStartTime =
        Consensus::BIP9Deployment::NEVER_ACTIVE;
    chainman.m_versionbitscache.Clear();

    const auto* tip{chainman.ActiveChain().Tip()};
    BOOST_REQUIRE(tip);
    BOOST_REQUIRE(!MazaMinotaurXStateAfter(
        tip, consensus, chainman.m_versionbitscache).active_for_child);
    BOOST_REQUIRE_GE(tip->nHeight,
                     consensus.maza.hive_gate.bee_gestation_blocks);
    const auto tip_hash{tip->GetBlockHash()};
    const auto destination{Assert(wallet->GetNewDestination(OutputType::LEGACY,
                                                             "hive-inactive-process"))};
    bool new_block{true};
    BlockValidationState validation_state;
    validation_state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "stale-test-state");

    ASSERT_DEBUG_LOG("Wallet BeeKeeper Hive attempt rejected by lifecycle gate");
    const bool processed{wallet->ProcessHiveBlock(
        chainman, m_node.mempool.get(), *destination, /*bee_nonce=*/0,
        /*bct_height=*/0, /*community_contribution=*/false,
        std::string(64, '0'), std::string(64, '0'), &new_block, &validation_state)};

    BOOST_CHECK(!processed);
    BOOST_CHECK(!new_block);
    BOOST_CHECK(validation_state.IsValid());
    BOOST_CHECK_EQUAL(chainman.ActiveChain().Tip()->GetBlockHash(), tip_hash);
}

BOOST_FIXTURE_TEST_CASE(MazaBeeKeeperProcessRejectsExpiredBctBeforeTemplate, ListCoinsTestingSetup)
{
    auto& chainman{*m_node.chainman};
    auto& consensus{const_cast<Consensus::Params&>(chainman.GetConsensus())};
    const int old_gestation{consensus.maza.hive_gate.bee_gestation_blocks};
    const int old_lifespan{consensus.maza.hive_gate.bee_lifespan_blocks};
    struct RestoreHiveAge {
        Consensus::Params& consensus;
        int gestation;
        int lifespan;
        ~RestoreHiveAge()
        {
            consensus.maza.hive_gate.bee_gestation_blocks = gestation;
            consensus.maza.hive_gate.bee_lifespan_blocks = lifespan;
        }
    } restore_age{consensus, old_gestation, old_lifespan};
    consensus.maza.hive_gate.bee_gestation_blocks = 0;
    consensus.maza.hive_gate.bee_lifespan_blocks = 1;

    const auto* tip{chainman.ActiveChain().Tip()};
    BOOST_REQUIRE(tip);
    BOOST_REQUIRE_GE(tip->nHeight, 2);
    const auto destination{Assert(wallet->GetNewDestination(OutputType::LEGACY,
                                                             "hive-expired-process"))};
    bool new_block{true};
    BlockValidationState validation_state;

    ASSERT_DEBUG_LOG("Wallet BeeKeeper Hive attempt rejected: BCT is beyond its block-count lifespan");
    const bool processed{wallet->ProcessHiveBlock(
        chainman, m_node.mempool.get(), *destination, /*bee_nonce=*/0,
        static_cast<uint32_t>(tip->nHeight - 2), /*community_contribution=*/false,
        std::string(64, '0'), std::string(64, '0'), &new_block, &validation_state)};

    BOOST_CHECK(!processed);
    BOOST_CHECK(!new_block);
    BOOST_CHECK(validation_state.IsValid());
    BOOST_CHECK_EQUAL(chainman.ActiveChain().Tip()->GetBlockHash(), tip->GetBlockHash());
}

BOOST_FIXTURE_TEST_CASE(MazaHiveBlockTemplateGestationBoundary, ListCoinsTestingSetup)
{
    const auto destination{Assert(wallet->GetNewDestination(OutputType::LEGACY, "hive-gestation-boundary"))};
    auto& chainstate{Assert(m_node.chainman)->ActiveChainstate()};
    const auto* tip{chainstate.m_chain.Tip()};
    BOOST_REQUIRE(tip);
    const auto gestation{chainstate.m_chainman.GetParams().GetConsensus().maza.hive_gate.bee_gestation_blocks};
    BOOST_REQUIRE_GE(tip->nHeight, static_cast<int>(gestation));

    // At exactly the consensus gestation boundary the age guard must not be
    // the rejecting condition. The fabricated binding is intentionally
    // rejected by the downstream BCT/proof validation seam.
    const auto bct_height{static_cast<uint32_t>(tip->nHeight - gestation)};
    BOOST_CHECK_THROW(wallet->CreateHiveBlockTemplate(
        chainstate, m_node.mempool.get(), *destination, /*bee_nonce=*/7,
        bct_height, /*community_contribution=*/true, std::string(64, '0'),
        "wallet-owned-hive-challenge"), std::runtime_error);
}

BOOST_FIXTURE_TEST_CASE(MazaNetworkHiveInfoExcludesInvalidBctContribution, ListCoinsTestingSetup)
{
    const auto& hive{m_node.chainman->GetConsensus().maza.hive_gate};
    const auto honey{Assert(wallet->GetNewDestination(OutputType::LEGACY, "network-hive-invalid-donation"))};
    const CScript creation{hive.bee_creation_script.begin(), hive.bee_creation_script.end()};
    const auto payout{wallet->GetHivePayoutScript(*honey)};
    BOOST_REQUIRE(payout);
    const auto bct_script{maza::BuildBctHoneyScript(creation, *payout)};
    BOOST_REQUIRE(bct_script);
    const CScript donation_script{hive.donation_script.begin(), hive.donation_script.end()};
    constexpr CAmount GROSS_BCT_COST{1000 * COIN};

    CWalletTx& valid_bct{AddTxWithRecipients({
        CRecipient{CNoDestination{}, GROSS_BCT_COST, false, *bct_script},
    }, /*change_pos=*/1)};
    const int valid_contribution_height{WITH_LOCK(
        Assert(m_node.chainman)->GetMutex(),
        return m_node.chainman->ActiveChain().Height() + 1)};
    const auto minotaurx_active{m_node.chain->mazaMinotaurXEnabledAt(valid_contribution_height)};
    BOOST_REQUIRE(minotaurx_active);
    CAmount valid_donation{GROSS_BCT_COST / hive.contribution_factor};
    if (*minotaurx_active) valid_donation += valid_donation >> 1;
    CWalletTx& valid_contribution_bct{AddTxWithRecipients({
        CRecipient{CNoDestination{}, GROSS_BCT_COST - valid_donation, false, *bct_script},
        CRecipient{CNoDestination{}, valid_donation, false, donation_script},
    }, /*change_pos=*/2)};
    constexpr CAmount INVALID_DONATION{COIN};
    CWalletTx& invalid_donation_bct{AddTxWithRecipients({
        CRecipient{CNoDestination{}, GROSS_BCT_COST - INVALID_DONATION, false, *bct_script},
        CRecipient{CNoDestination{}, INVALID_DONATION, false, donation_script},
    }, /*change_pos=*/2)};
    BOOST_REQUIRE_NE(valid_bct.GetHash(), valid_contribution_bct.GetHash());
    BOOST_REQUIRE_NE(valid_contribution_bct.GetHash(), invalid_donation_bct.GetHash());

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.args = Assert(m_node.args);
    JSONRPCRequest request;
    request.context = &rpc_context;
    request.strMethod = "getnetworkhiveinfo";
    request.params = UniValue(UniValue::VARR);
    request.params.push_back(false);
    const auto commands{GetWalletRPCCommands()};
    const auto command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& rpc) {
        return rpc.name == "getnetworkhiveinfo";
    })};
    BOOST_REQUIRE(command != commands.end());
    UniValue result;
    BOOST_REQUIRE(command->actor(request, result, true));
    BOOST_CHECK_EQUAL(result.find_value("immature_bct_count").getInt<int>(), 2);

    const auto expected_bee_count{[&](const CWalletTx& bct, bool contributes) {
        const auto* confirmed{std::get_if<TxStateConfirmed>(&bct.m_state)};
        BOOST_REQUIRE(confirmed);
        const auto cost{CalculateHiveBctCost(hive, confirmed->confirmed_block_height, 1, contributes)};
        BOOST_REQUIRE(cost);
        int count{0};
        BOOST_REQUIRE(InferHiveBeeCount(GROSS_BCT_COST, *cost, count));
        return count;
    }};
    const int expected_bees{expected_bee_count(valid_bct, false) +
                            expected_bee_count(valid_contribution_bct, true)};
    BOOST_CHECK_EQUAL(result.find_value("immature_bee_count").getInt<int>(), expected_bees);
}

BOOST_FIXTURE_TEST_CASE(MazaHiveBlockTemplateMatureWalletBct, ListCoinsTestingSetup)
{
    const auto destination{Assert(wallet->GetNewDestination(OutputType::LEGACY, "hive-mature-bct"))};
    auto& chainstate{Assert(m_node.chainman)->ActiveChainstate()};
    const auto& hive{chainstate.m_chainman.GetParams().GetConsensus().maza.hive_gate};

    // Create a contribution-enabled BCT using the pinned legacy gross-cost
    // split, then confirm it before advancing the fixture chain. This drives
    // the donation clause through the wallet-owned and live ConnectBlock paths.
    const CScript creation_script{hive.bee_creation_script.begin(), hive.bee_creation_script.end()};
    const auto payout_script{wallet->GetHivePayoutScript(*destination)};
    BOOST_REQUIRE(payout_script);
    const auto bct_script{maza::BuildBctHoneyScript(creation_script, *payout_script)};
    BOOST_REQUIRE(bct_script);
    BOOST_CHECK(maza::IsBctHoneyEnvelope(*bct_script, creation_script));
    BOOST_CHECK(maza::MatchesBctHoney(*payout_script, *bct_script, creation_script));
    // One base unit beyond the round amount forces the production RPC path to
    // preserve legacy integer-quotient bee counting for non-divisible gross.
    constexpr CAmount BCT_AMOUNT{1000 * COIN + 1};
    BOOST_REQUIRE_GT(hive.contribution_factor, 0);
    const CAmount contribution_amount{maza::LegacyHiveContribution(BCT_AMOUNT, hive.contribution_factor)};
    BOOST_REQUIRE_GT(contribution_amount, 0);
    const CScript donation_script{hive.donation_script.begin(), hive.donation_script.end()};
    // This transaction is wallet-confirmed and mature by the time the template
    // assertions run, but its change precedes the BCT. Consensus only recognizes
    // output zero as the BCT, so the template seam must reject it before block
    // assembly rather than treating any matching output as a BCT.
    CWalletTx& shifted_bct{AddTxWithRecipients({
        CRecipient{CNoDestination{}, BCT_AMOUNT, false, *bct_script},
    }, /*change_pos=*/0)};
    BOOST_REQUIRE_GE(shifted_bct.GetTx()->vout.size(), 2U);
    BOOST_CHECK(!maza::BctHoneyScript(shifted_bct.GetTx()->vout[0].scriptPubKey,
                                      creation_script));
    BOOST_CHECK(maza::BctHoneyScript(shifted_bct.GetTx()->vout[1].scriptPubKey,
                                     creation_script));
    const auto shifted_bct_txid{shifted_bct.GetHash().ToString()};
    const auto* shifted_confirmed{std::get_if<TxStateConfirmed>(&shifted_bct.m_state)};
    BOOST_REQUIRE(shifted_confirmed);
    const uint32_t shifted_bct_height{static_cast<uint32_t>(shifted_confirmed->confirmed_block_height)};

    // RPC population reporting must obey the same canonical BCT output rule as
    // consensus and wallet selection; this confirmed transaction has its BCT
    // envelope only at vout 1 and must not count as a BCT.
    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.args = Assert(m_node.args);
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet.get(), [](CWallet*) {});
    }
    JSONRPCRequest hive_info_request;
    hive_info_request.context = &rpc_context;
    hive_info_request.strMethod = "gethiveinfo";
    hive_info_request.params = UniValue(UniValue::VARR);
    hive_info_request.params.push_back(false);
    hive_info_request.params.push_back(1);
    const auto wallet_rpc_commands{GetWalletRPCCommands()};
    const auto hive_info_command{std::find_if(wallet_rpc_commands.begin(), wallet_rpc_commands.end(),
                                               [](const CRPCCommand& command) {
                                                   return command.name == "gethiveinfo";
                                               })};
    BOOST_REQUIRE(hive_info_command != wallet_rpc_commands.end());
    const auto network_hive_info_command{
        std::find_if(wallet_rpc_commands.begin(), wallet_rpc_commands.end(),
                     [](const CRPCCommand& command) {
                         return command.name == "getnetworkhiveinfo";
                     })};
    BOOST_REQUIRE(network_hive_info_command != wallet_rpc_commands.end());
    JSONRPCRequest network_hive_info_request;
    network_hive_info_request.context = &rpc_context;
    network_hive_info_request.strMethod = "getnetworkhiveinfo";
    network_hive_info_request.params = UniValue(UniValue::VARR);
    network_hive_info_request.params.push_back(false);
    UniValue network_hive_info;
    BOOST_REQUIRE(network_hive_info_command->actor(
        network_hive_info_request, network_hive_info, true));
    const auto& hive_consensus{chainstate.m_chainman.GetParams().GetConsensus()};
    const CAmount legacy_hive_reward{
        GetMazaBlockReward(chainstate.m_chain.Height(), 0, hive_consensus, true)};
    BOOST_CHECK_EQUAL(AmountFromValue(network_hive_info.find_value("honey_pot")),
                      CalculateHiveHoneyPot(hive.bee_lifespan_blocks, legacy_hive_reward,
                                            hive.hive_block_spacing_typical));
    const auto check_invalid_hive_info_args{[&](UniValue invalid_params) {
        JSONRPCRequest malformed_hive_info_request;
        malformed_hive_info_request.context = &rpc_context;
        malformed_hive_info_request.strMethod = "gethiveinfo";
        malformed_hive_info_request.params = invalid_params;
        UniValue malformed_hive_info;
        BOOST_CHECK_EXCEPTION(
            hive_info_command->actor(malformed_hive_info_request, malformed_hive_info, true), UniValue,
            [](const UniValue& error) {
                return error.find_value("message").get_str().find("Wrong type passed:") == 0;
            });
    }};
    UniValue invalid_include_dead_params{UniValue::VARR};
    invalid_include_dead_params.push_back(0);
    invalid_include_dead_params.push_back(1);
    check_invalid_hive_info_args(std::move(invalid_include_dead_params));
    UniValue invalid_min_honey_confirms_params{UniValue::VARR};
    invalid_min_honey_confirms_params.push_back(false);
    invalid_min_honey_confirms_params.push_back("1");
    check_invalid_hive_info_args(std::move(invalid_min_honey_confirms_params));
    JSONRPCRequest fractional_min_honey_confirms_request;
    fractional_min_honey_confirms_request.context = &rpc_context;
    fractional_min_honey_confirms_request.strMethod = "gethiveinfo";
    fractional_min_honey_confirms_request.params = UniValue(UniValue::VARR);
    fractional_min_honey_confirms_request.params.push_back(false);
    fractional_min_honey_confirms_request.params.push_back(1.5);
    UniValue fractional_min_honey_confirms_result;
    BOOST_CHECK_EXCEPTION(
        hive_info_command->actor(fractional_min_honey_confirms_request,
                                 fractional_min_honey_confirms_result, true),
        std::runtime_error,
        [](const std::runtime_error& error) {
            return std::string{error.what()} == "JSON integer out of range";
        });
    UniValue hive_info;
    try {
        BOOST_REQUIRE(hive_info_command->actor(hive_info_request, hive_info, true));
    } catch (const UniValue& error) {
        throw std::runtime_error(error.find_value("message").get_str());
    }
    BOOST_CHECK_EQUAL(hive_info.find_value("bct_count").getInt<int>(), 0);
    const auto bct_info_command{std::find_if(wallet_rpc_commands.begin(), wallet_rpc_commands.end(),
                                              [](const CRPCCommand& command) {
                                                  return command.name == "getbctinfo";
                                              })};
    BOOST_REQUIRE(bct_info_command != wallet_rpc_commands.end());
    JSONRPCRequest bct_info_request;
    bct_info_request.context = &rpc_context;
    bct_info_request.strMethod = "getbctinfo";
    bct_info_request.params = UniValue(UniValue::VARR);
    bct_info_request.params.push_back(shifted_bct_txid);
    BOOST_CHECK_EXCEPTION(
        bct_info_command->actor(bct_info_request, hive_info, true), UniValue,
        [](const UniValue& error) {
            return error.find_value("message").get_str() == "Transaction is not a wallet BCT";
        });

    CWalletTx& bct{AddTxWithRecipients({
        CRecipient{CNoDestination{}, BCT_AMOUNT - contribution_amount, false, *bct_script},
        CRecipient{CNoDestination{}, contribution_amount, false, donation_script},
    }, /*change_pos=*/2)};
    BOOST_REQUIRE_EQUAL(bct.GetTx()->vout.size(), 3U);
    BOOST_CHECK_EQUAL(HexStr(bct.GetTx()->vout[0].scriptPubKey), HexStr(*bct_script));
    BOOST_CHECK_EQUAL(bct.GetTx()->vout[0].nValue, BCT_AMOUNT - contribution_amount);
    BOOST_CHECK_EQUAL(bct.GetTx()->vout[1].nValue, contribution_amount);
    BOOST_CHECK(bct.GetTx()->vout[1].scriptPubKey == donation_script);
    // AddTx confirms the fixture transaction before returning.  Capture the
    // wallet's actual confirmation height rather than the pre-confirmation tip
    // height; the BeeKeeper path deliberately binds the request to this value.
    const auto* confirmed{std::get_if<TxStateConfirmed>(&bct.m_state)};
    BOOST_REQUIRE(confirmed);
    const uint32_t bct_height{static_cast<uint32_t>(confirmed->confirmed_block_height)};
    const std::string bct_txid{bct.GetHash().ToString()};
    BOOST_REQUIRE_EQUAL(bct_txid.size(), 64U);
    BOOST_REQUIRE_EQUAL(wallet->GetTxDepthInMainChain(bct), 1);

    // Exercise the registered wallet RPC against the confirmed, wallet-owned
    // canonical BCT, not only the amount helpers in wallet_rpc_tests.
    JSONRPCRequest owned_bct_info_request;
    owned_bct_info_request.context = &rpc_context;
    owned_bct_info_request.strMethod = "getbctinfo";
    owned_bct_info_request.params = UniValue(UniValue::VARR);
    owned_bct_info_request.params.push_back(bct_txid);
    UniValue owned_bct_info;
    BOOST_REQUIRE(bct_info_command->actor(owned_bct_info_request, owned_bct_info, true));
    BOOST_CHECK_EQUAL(owned_bct_info.find_value("txid").get_str(), bct_txid);
    BOOST_CHECK_EQUAL(owned_bct_info.find_value("time").getInt<int64_t>(),
                      m_node.chainman->ActiveChain()[bct_height]->GetBlockTime());
    BOOST_CHECK_EQUAL(owned_bct_info.find_value("confirmations").getInt<int>(), 1);
    BOOST_CHECK_EQUAL(owned_bct_info.find_value("bee_status").get_str(), "immature");
    BOOST_CHECK_EQUAL(owned_bct_info.find_value("lifespan_blocks").getInt<int>(),
                      hive.bee_lifespan_blocks);
    BOOST_CHECK_EQUAL(owned_bct_info.find_value("blocks_left").getInt<int>(),
                      hive.bee_gestation_blocks + hive.bee_lifespan_blocks);
    BOOST_CHECK_EQUAL(AmountFromValue(owned_bct_info.find_value("bct_value")), BCT_AMOUNT - contribution_amount);
    BOOST_CHECK(owned_bct_info.find_value("community_contrib").get_bool());
    BOOST_CHECK_EQUAL(AmountFromValue(owned_bct_info.find_value("contribution_value")), contribution_amount);
    BOOST_CHECK_EQUAL(AmountFromValue(owned_bct_info.find_value("rewards_paid")), 0);
    BOOST_CHECK_EQUAL(owned_bct_info.find_value("blocks_found").getInt<int>(), 0);
    BOOST_CHECK_EQUAL(owned_bct_info.find_value("profit").get_real(),
                      -static_cast<double>(BCT_AMOUNT) / COIN);
    const auto bct_cost_height{LegacyHiveBctCostHeight(static_cast<int>(bct_height))};
    BOOST_REQUIRE(bct_cost_height);
    const auto cost_per_bee{CalculateHiveBctCost(hive, *bct_cost_height, 1, true)};
    int expected_bee_count{0};
    BOOST_REQUIRE(cost_per_bee);
    BOOST_CHECK_NE(BCT_AMOUNT % *cost_per_bee, 0);
    BOOST_REQUIRE(InferHiveBeeCount(BCT_AMOUNT, *cost_per_bee, expected_bee_count));
    BOOST_CHECK_EQUAL(owned_bct_info.find_value("bee_count").getInt<int>(), expected_bee_count);

    // At a subsidy boundary, GetBCT historically prices a confirmed BCT at
    // its parent height (`tip - confirmations`), not its inclusion height.
    {
        auto& mutable_hive{const_cast<Consensus::Params&>(Params().GetConsensus()).maza.hive_gate};
        const int original_halving_interval{mutable_hive.bee_halving_interval};
        const CAmount original_minimum_cost{mutable_hive.bee_min_cost};
        struct RestoreBeeCostParams {
            Consensus::Params::Maza::HiveGate& hive;
            int halving_interval;
            CAmount minimum_cost;
            ~RestoreBeeCostParams()
            {
                hive.bee_halving_interval = halving_interval;
                hive.bee_min_cost = minimum_cost;
            }
        } restore{mutable_hive, original_halving_interval, original_minimum_cost};
        BOOST_REQUIRE_GT(bct_height, 10U);
        mutable_hive.bee_halving_interval = static_cast<int>(bct_height) - 10;
        mutable_hive.bee_min_cost = 1;
        const auto parent_cost_height{LegacyHiveBctCostHeight(static_cast<int>(bct_height))};
        BOOST_REQUIRE(parent_cost_height);
        const auto parent_height_cost{CalculateHiveBctCost(hive, *parent_cost_height, 1, true)};
        const auto inclusion_height_cost{CalculateHiveBctCost(hive, static_cast<int>(bct_height), 1, true)};
        BOOST_REQUIRE(parent_height_cost);
        BOOST_REQUIRE(inclusion_height_cost);
        BOOST_REQUIRE_NE(*parent_height_cost, *inclusion_height_cost);
        int parent_height_bee_count{0};
        BOOST_REQUIRE(InferHiveBeeCount(BCT_AMOUNT, *parent_height_cost, parent_height_bee_count));
        UniValue boundary_bct_info;
        BOOST_REQUIRE(bct_info_command->actor(owned_bct_info_request, boundary_bct_info, true));
        BOOST_CHECK_EQUAL(boundary_bct_info.find_value("bee_count").getInt<int>(), parent_height_bee_count);
    }

    const auto second_destination{Assert(wallet->GetNewDestination(
        OutputType::LEGACY, "hive-mature-bct-second"))};
    const auto second_payout{wallet->GetHivePayoutScript(*second_destination)};
    BOOST_REQUIRE(second_payout);
    const auto second_bct_script{maza::BuildBctHoneyScript(creation_script, *second_payout)};
    BOOST_REQUIRE(second_bct_script);
    CWalletTx& second_owned_bct{AddTxWithRecipients({
        CRecipient{CNoDestination{}, BCT_AMOUNT, false, *second_bct_script},
    }, /*change_pos=*/1)};
    const auto* second_owned_confirmed{std::get_if<TxStateConfirmed>(&second_owned_bct.m_state)};
    BOOST_REQUIRE(second_owned_confirmed);
    const std::string second_owned_txid{second_owned_bct.GetHash().GetHex()};
    const std::string first_owned_bct_txid{std::min(bct_txid, second_owned_txid)};
    const std::string last_owned_bct_txid{std::max(bct_txid, second_owned_txid)};

    // Add a canonical BCT whose honey belongs to a different key. Force its
    // txid to sort before at least one wallet-owned BCT so collection must
    // filter ownership before ranking, rather than putting it into the solver and
    // waiting forever at the later template ownership check.
    const CTxDestination external_honey{PKHash{uint160{}}};
    BOOST_CHECK(!wallet->IsMine(external_honey));
    const CScript external_payout{GetScriptForDestination(external_honey)};
    const auto external_bct_script{maza::BuildBctHoneyScript(creation_script, external_payout)};
    BOOST_REQUIRE(external_bct_script);
    bool earlier_external_bct{false};
    int external_bct_count{0};
    std::vector<std::pair<int, CAmount>> external_bcts;
    for (int attempt{0}; attempt < 128 && !earlier_external_bct; ++attempt) {
        const int external_height{chainstate.m_chain.Height() + 1};
        const auto external_cost{CalculateHiveBctCost(hive, external_height, 1, false)};
        BOOST_REQUIRE(external_cost);
        CWalletTx& external_bct{AddTxWithRecipients({
            CRecipient{CNoDestination{}, *external_cost, false, *external_bct_script},
        }, /*change_pos=*/1)};
        BOOST_REQUIRE_EQUAL(external_bct.GetTx()->vout.size(), 2U);
        BOOST_REQUIRE(maza::BctHoneyScript(external_bct.GetTx()->vout[0].scriptPubKey,
                                            creation_script));
        const auto* external_confirmed{std::get_if<TxStateConfirmed>(&external_bct.m_state)};
        BOOST_REQUIRE(external_confirmed);
        ++external_bct_count;
        const std::string external_txid{external_bct.GetHash().GetHex()};
        external_bcts.emplace_back(external_confirmed->confirmed_block_height, *external_cost);
        earlier_external_bct = external_txid < last_owned_bct_txid;
    }
    BOOST_REQUIRE(earlier_external_bct);

    // Maturity is a consensus block count, not wall-clock time. The miner-side
    // collector is stricter than the validator gate: mature strictly after
    // gestation depth (BctMaturityAt). Candidate transactions above have
    // advanced the chain, so keep all wallet-owned BCTs strictly mature beyond it.
    for (int i = 0; i < hive.bee_gestation_blocks + 1; ++i) {
        CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    }
    BOOST_CHECK_EQUAL(chainstate.m_chain.Height() - static_cast<int>(bct_height),
                      static_cast<int>(hive.bee_gestation_blocks + 2 + external_bct_count));
    {
        LOCK(wallet->cs_wallet);
        LOCK(m_node.chainman->GetMutex());
        wallet->SetLastBlockProcessed(chainstate.m_chain.Height(),
                                      chainstate.m_chain.Tip()->GetBlockHash());
    }
    const int mature_confirmations{wallet->GetTxDepthInMainChain(bct)};
    BOOST_REQUIRE_GT(mature_confirmations, hive.bee_gestation_blocks);
    JSONRPCRequest mature_bct_info_request;
    mature_bct_info_request.context = &rpc_context;
    mature_bct_info_request.strMethod = "getbctinfo";
    mature_bct_info_request.params = UniValue(UniValue::VARR);
    mature_bct_info_request.params.push_back(bct_txid);
    UniValue mature_bct_info;
    BOOST_REQUIRE(bct_info_command->actor(mature_bct_info_request, mature_bct_info, true));
    BOOST_CHECK_EQUAL(mature_bct_info.find_value("bee_status").get_str(), "mature");
    BOOST_CHECK_EQUAL(mature_bct_info.find_value("blocks_left").getInt<int>(),
                      std::max<int64_t>(0, static_cast<int64_t>(hive.bee_gestation_blocks) +
                                              hive.bee_lifespan_blocks - mature_confirmations + 1));
    const auto second_cost_height{LegacyHiveBctCostHeight(second_owned_confirmed->confirmed_block_height)};
    BOOST_REQUIRE(second_cost_height);
    const auto second_bee_cost{CalculateHiveBctCost(hive, *second_cost_height, 1, false)};
    BOOST_REQUIRE(second_bee_cost);
    int second_expected_bee_count{0};
    BOOST_REQUIRE(InferHiveBeeCount(BCT_AMOUNT, *second_bee_cost, second_expected_bee_count));
    int external_expected_bee_count{0};
    CAmount external_expected_fee{0};
    for (const auto& [external_height, external_fee] : external_bcts) {
        const auto external_cost_height{LegacyHiveBctCostHeight(external_height)};
        BOOST_REQUIRE(external_cost_height);
        const auto external_bee_cost{CalculateHiveBctCost(hive, *external_cost_height, 1, false)};
        BOOST_REQUIRE(external_bee_cost);
        int external_bees{0};
        BOOST_REQUIRE(InferHiveBeeCount(external_fee, *external_bee_cost, external_bees));
        external_expected_bee_count += external_bees;
        external_expected_fee += external_fee;
    }

    JSONRPCRequest mature_hive_info_request;
    mature_hive_info_request.context = &rpc_context;
    mature_hive_info_request.strMethod = "gethiveinfo";
    mature_hive_info_request.params = UniValue(UniValue::VARR);
    mature_hive_info_request.params.push_back(false);
    mature_hive_info_request.params.push_back(1);
    UniValue mature_hive_info;
    const CAmount aggregate_test_max_money{BCT_AMOUNT + BCT_AMOUNT / 2};
    {
        auto& rpc_consensus{const_cast<Consensus::Params&>(Params().GetConsensus())};
        const CAmount original_max_money{rpc_consensus.max_money};
        struct RestoreRpcMoneyRange {
            Consensus::Params& consensus;
            CAmount max_money;
            ~RestoreRpcMoneyRange() { consensus.max_money = max_money; }
        } restore_rpc_money_range{rpc_consensus, original_max_money};
        rpc_consensus.max_money = aggregate_test_max_money;
        BOOST_REQUIRE_LT(BCT_AMOUNT, rpc_consensus.max_money);
        BOOST_REQUIRE_GT(2 * BCT_AMOUNT, rpc_consensus.max_money);
        BOOST_REQUIRE(hive_info_command->actor(mature_hive_info_request, mature_hive_info, true));
    }
    // These additional BCTs are still funded by this wallet, so legacy
    // GetBCTs reports them even though their honey destinations are external.
    BOOST_CHECK_EQUAL(mature_hive_info.find_value("bct_count").getInt<int>(), 2 + external_bct_count);
    BOOST_CHECK_EQUAL(mature_hive_info.find_value("mature_bct_count").getInt<int>(), 2 + external_bct_count);
    BOOST_CHECK_EQUAL(mature_hive_info.find_value("immature_bct_count").getInt<int>(), 0);
    BOOST_CHECK_EQUAL(mature_hive_info.find_value("dead_bct_count").getInt<int>(), 0);
    const UniValue& hive_summary{mature_hive_info.find_value("summary")};
    const UniValue& hive_bees{mature_hive_info.find_value("bees")};
    BOOST_REQUIRE(hive_summary.isObject());
    BOOST_REQUIRE(hive_bees.isArray());
    BOOST_REQUIRE_EQUAL(hive_bees.size(), static_cast<size_t>(2 + external_bct_count));
    BOOST_CHECK_EQUAL(hive_summary.find_value("bee_count").getInt<int>(),
                      expected_bee_count + second_expected_bee_count + external_expected_bee_count);
    BOOST_CHECK_EQUAL(hive_summary.find_value("mature_bees").getInt<int>(),
                      expected_bee_count + second_expected_bee_count + external_expected_bee_count);
    BOOST_CHECK_EQUAL(hive_summary.find_value("immature_bees").getInt<int>(), 0);
    BOOST_CHECK_EQUAL(hive_summary.find_value("blocks_found").getInt<int>(), 0);
    BOOST_CHECK_EQUAL(hive_summary.find_value("bee_fee_paid").get_real(),
                      (2 * static_cast<double>(BCT_AMOUNT) + static_cast<double>(external_expected_fee)) / COIN);
    BOOST_CHECK_GT(hive_summary.find_value("bee_fee_paid").get_real(),
                   static_cast<double>(aggregate_test_max_money) / COIN);
    BOOST_CHECK_EQUAL(AmountFromValue(hive_summary.find_value("rewards_paid")), 0);
    BOOST_CHECK_EQUAL(hive_summary.find_value("profit").get_real(),
                      -(2 * static_cast<double>(BCT_AMOUNT) + static_cast<double>(external_expected_fee)) / COIN);
    BOOST_CHECK_LT(hive_summary.find_value("profit").get_real(),
                   -static_cast<double>(aggregate_test_max_money) / COIN);
    BOOST_CHECK_EQUAL(hive_summary.find_value("warnings").get_str(), "");
    BOOST_CHECK(hive_bees[0].find_value("txid").isStr());
    BOOST_CHECK(hive_bees[0].find_value("time").isNum());
    BOOST_CHECK(hive_bees[0].find_value("bee_count").isNum());
    BOOST_CHECK(hive_bees[0].find_value("bee_status").isStr());
    BOOST_CHECK(hive_bees[0].find_value("rewards_paid").isNum());
    BOOST_CHECK(hive_bees[0].find_value("blocks_left").isNum());
    for (size_t i{0}; i < hive_bees.size(); ++i) {
        for (const char* field : {"txid", "time", "bee_count", "community_contrib", "bee_status",
                                  "honey_address", "bee_fee_paid", "rewards_paid", "profit",
                                  "blocks_found", "blocks_left"}) {
            BOOST_CHECK(hive_bees[i].exists(field));
        }
    }

    {
        auto& rpc_consensus{const_cast<Consensus::Params&>(Params().GetConsensus())};
        const int original_gestation{rpc_consensus.maza.hive_gate.bee_gestation_blocks};
        const int original_lifespan{rpc_consensus.maza.hive_gate.bee_lifespan_blocks};
        struct RestoreRpcHiveAge {
            Consensus::Params& consensus;
            int gestation;
            int lifespan;
            ~RestoreRpcHiveAge()
            {
                consensus.maza.hive_gate.bee_gestation_blocks = gestation;
                consensus.maza.hive_gate.bee_lifespan_blocks = lifespan;
            }
        } restore_rpc_age{rpc_consensus, original_gestation, original_lifespan};
        // Legacy GetBCT remains immature at exactly the gestation depth.
        rpc_consensus.maza.hive_gate.bee_gestation_blocks = mature_confirmations;
        rpc_consensus.maza.hive_gate.bee_lifespan_blocks = 100000;
        JSONRPCRequest gestation_boundary_hive_info_request;
        gestation_boundary_hive_info_request.context = &rpc_context;
        gestation_boundary_hive_info_request.strMethod = "gethiveinfo";
        gestation_boundary_hive_info_request.params = UniValue(UniValue::VARR);
        gestation_boundary_hive_info_request.params.push_back(true);
        gestation_boundary_hive_info_request.params.push_back(1);
        UniValue gestation_boundary_hive_info;
        BOOST_REQUIRE(hive_info_command->actor(
            gestation_boundary_hive_info_request, gestation_boundary_hive_info, true));
        BOOST_CHECK_EQUAL(gestation_boundary_hive_info.find_value("bct_count").getInt<int>(),
                          2 + external_bct_count);
        BOOST_CHECK_EQUAL(gestation_boundary_hive_info.find_value("mature_bct_count").getInt<int>(), 0);
        BOOST_CHECK_EQUAL(gestation_boundary_hive_info.find_value("immature_bct_count").getInt<int>(),
                          2 + external_bct_count);
        BOOST_CHECK_EQUAL(gestation_boundary_hive_info.find_value("dead_bct_count").getInt<int>(), 0);

        CMutableTransaction unconfirmed_bct_tx;
        unconfirmed_bct_tx.vout.emplace_back(BCT_AMOUNT, *bct_script);
        {
            LOCK(wallet->cs_wallet);
            BOOST_REQUIRE(wallet->AddToWallet(MakeTransactionRef(unconfirmed_bct_tx), TxStateInactive{}));
        }
        rpc_consensus.maza.hive_gate.bee_gestation_blocks = 0;
        rpc_consensus.maza.hive_gate.bee_lifespan_blocks = 100000;
        JSONRPCRequest confirmed_only_hive_info_request;
        confirmed_only_hive_info_request.context = &rpc_context;
        confirmed_only_hive_info_request.strMethod = "gethiveinfo";
        confirmed_only_hive_info_request.params = UniValue(UniValue::VARR);
        confirmed_only_hive_info_request.params.push_back(true);
        confirmed_only_hive_info_request.params.push_back(1);
        UniValue confirmed_only_hive_info;
        BOOST_REQUIRE(hive_info_command->actor(
            confirmed_only_hive_info_request, confirmed_only_hive_info, true));
        BOOST_CHECK_EQUAL(confirmed_only_hive_info.find_value("bct_count").getInt<int>(),
                          2 + external_bct_count);
        BOOST_CHECK_EQUAL(confirmed_only_hive_info.find_value("mature_bct_count").getInt<int>(),
                          2 + external_bct_count);
        BOOST_CHECK_EQUAL(confirmed_only_hive_info.find_value("immature_bct_count").getInt<int>(), 0);

        JSONRPCRequest negative_reward_confirms_request;
        negative_reward_confirms_request.context = &rpc_context;
        negative_reward_confirms_request.strMethod = "gethiveinfo";
        negative_reward_confirms_request.params = UniValue(UniValue::VARR);
        negative_reward_confirms_request.params.push_back(true);
        negative_reward_confirms_request.params.push_back(-1);
        UniValue negative_reward_confirms_info;
        BOOST_REQUIRE(hive_info_command->actor(
            negative_reward_confirms_request, negative_reward_confirms_info, true));
        BOOST_CHECK_EQUAL(negative_reward_confirms_info.find_value("mature_bct_count").getInt<int>(),
                          2 + external_bct_count);
        BOOST_CHECK_EQUAL(negative_reward_confirms_info.find_value("immature_bct_count").getInt<int>(), 0);

        rpc_consensus.maza.hive_gate.bee_gestation_blocks = 0;
        rpc_consensus.maza.hive_gate.bee_lifespan_blocks = 100000;
        JSONRPCRequest maturity_independent_of_reward_confirms_request;
        maturity_independent_of_reward_confirms_request.context = &rpc_context;
        maturity_independent_of_reward_confirms_request.strMethod = "gethiveinfo";
        maturity_independent_of_reward_confirms_request.params = UniValue(UniValue::VARR);
        maturity_independent_of_reward_confirms_request.params.push_back(true);
        maturity_independent_of_reward_confirms_request.params.push_back(mature_confirmations + 1);
        UniValue maturity_independent_of_reward_confirms;
        BOOST_REQUIRE(hive_info_command->actor(
            maturity_independent_of_reward_confirms_request,
            maturity_independent_of_reward_confirms, true));
        BOOST_CHECK_EQUAL(maturity_independent_of_reward_confirms.find_value("mature_bct_count").getInt<int>(),
                          2 + external_bct_count);
        BOOST_CHECK_EQUAL(maturity_independent_of_reward_confirms.find_value("immature_bct_count").getInt<int>(), 0);

        // At depth == gestation + lifespan, legacy GetBCT reports the final
        // live block (one block left), not an expired BCT.
        rpc_consensus.maza.hive_gate.bee_lifespan_blocks = mature_confirmations;
        JSONRPCRequest final_live_hive_info_request;
        final_live_hive_info_request.context = &rpc_context;
        final_live_hive_info_request.strMethod = "gethiveinfo";
        final_live_hive_info_request.params = UniValue(UniValue::VARR);
        final_live_hive_info_request.params.push_back(true);
        final_live_hive_info_request.params.push_back(1);
        UniValue final_live_hive_info;
        BOOST_REQUIRE(hive_info_command->actor(final_live_hive_info_request, final_live_hive_info, true));
        BOOST_CHECK_EQUAL(final_live_hive_info.find_value("bct_count").getInt<int>(),
                          2 + external_bct_count);
        BOOST_CHECK_EQUAL(final_live_hive_info.find_value("mature_bct_count").getInt<int>(),
                          2 + external_bct_count);
        BOOST_CHECK_EQUAL(final_live_hive_info.find_value("immature_bct_count").getInt<int>(), 0);
        BOOST_CHECK_EQUAL(final_live_hive_info.find_value("dead_bct_count").getInt<int>(), 0);

        rpc_consensus.maza.hive_gate.bee_lifespan_blocks = 1;
        JSONRPCRequest expired_hive_info_request;
        expired_hive_info_request.context = &rpc_context;
        expired_hive_info_request.strMethod = "gethiveinfo";
        expired_hive_info_request.params = UniValue(UniValue::VARR);
        expired_hive_info_request.params.push_back(true);
        expired_hive_info_request.params.push_back(1);
        UniValue expired_hive_info;
        BOOST_REQUIRE(hive_info_command->actor(expired_hive_info_request, expired_hive_info, true));
        BOOST_CHECK_EQUAL(expired_hive_info.find_value("bct_count").getInt<int>(),
                          2 + external_bct_count);
        BOOST_CHECK_EQUAL(expired_hive_info.find_value("mature_bct_count").getInt<int>(), 0);
        BOOST_CHECK_EQUAL(expired_hive_info.find_value("immature_bct_count").getInt<int>(), 0);
        BOOST_CHECK_EQUAL(expired_hive_info.find_value("dead_bct_count").getInt<int>(),
                          2 + external_bct_count);
        const UniValue& expired_bees{expired_hive_info.find_value("bees")};
        BOOST_REQUIRE(expired_bees.isArray());
        BOOST_REQUIRE_EQUAL(expired_bees.size(), static_cast<size_t>(2 + external_bct_count));
        // Legacy GetBCT's wire value is "expired"; its RPC help calls these bees dead.
        for (size_t i{0}; i < expired_bees.size(); ++i) {
            BOOST_CHECK_EQUAL(expired_bees[i].find_value("bee_status").get_str(), "expired");
        }

        JSONRPCRequest expired_bct_info_request;
        expired_bct_info_request.context = &rpc_context;
        expired_bct_info_request.strMethod = "getbctinfo";
        expired_bct_info_request.params = UniValue(UniValue::VARR);
        expired_bct_info_request.params.push_back(bct_txid);
        UniValue expired_bct_info;
        BOOST_REQUIRE(bct_info_command->actor(expired_bct_info_request, expired_bct_info, true));
        BOOST_CHECK_EQUAL(expired_bct_info.find_value("bee_status").get_str(), "expired");
        BOOST_CHECK_EQUAL(expired_bct_info.find_value("lifespan_blocks").getInt<int>(), 1);
        BOOST_CHECK_EQUAL(expired_bct_info.find_value("blocks_left").getInt<int>(), 0);

        JSONRPCRequest hidden_expired_hive_info_request;
        hidden_expired_hive_info_request.context = &rpc_context;
        hidden_expired_hive_info_request.strMethod = "gethiveinfo";
        hidden_expired_hive_info_request.params = UniValue(UniValue::VARR);
        hidden_expired_hive_info_request.params.push_back(false);
        hidden_expired_hive_info_request.params.push_back(1);
        UniValue hidden_expired_hive_info;
        BOOST_REQUIRE(hive_info_command->actor(
            hidden_expired_hive_info_request, hidden_expired_hive_info, true));
        BOOST_CHECK_EQUAL(hidden_expired_hive_info.find_value("bct_count").getInt<int>(), 0);
        BOOST_CHECK_EQUAL(hidden_expired_hive_info.find_value("mature_bct_count").getInt<int>(), 0);
        BOOST_CHECK_EQUAL(hidden_expired_hive_info.find_value("immature_bct_count").getInt<int>(), 0);
        BOOST_CHECK_EQUAL(hidden_expired_hive_info.find_value("dead_bct_count").getInt<int>(),
                          2 + external_bct_count);
    }

    // Install the production node continuation while the wallet is locked.
    // The unlock wake must carry the mature BCT into the real node-owned path.
    wallet->SetBeeKeeperWakeCallback({});
    wallet->m_beekeeper_wake_state.Reset();
    SecureString beekeeper_passphrase{"maza-ready-bct-unlock"};
    BOOST_REQUIRE(wallet->EncryptWallet(beekeeper_passphrase));
    BOOST_CHECK(wallet->IsLocked());
    BOOST_CHECK_EQUAL(static_cast<int>(wallet->WakeBeeKeeperForTip()),
                      static_cast<int>(maza::BeeKeeperWakeState::GateResult::WAIT_WALLET));
    const int continuation_parent_height{chainstate.m_chain.Height()};
    const uint256 continuation_parent_hash{chainstate.m_chain.Tip()->GetBlockHash()};
    const auto continuation_challenge{maza::HiveChallenge(*chainstate.m_chain.Tip())};
    BOOST_REQUIRE(continuation_challenge);
    std::vector<maza::HiveBctCandidate> expected_candidates;
    const auto first_candidate{maza::CandidateFromWalletTx(
        *bct.GetTx(), bct_height, creation_script, donation_script, hive.contribution_factor)};
    const auto second_candidate{maza::CandidateFromWalletTx(
        *second_owned_bct.GetTx(), second_owned_confirmed->confirmed_block_height,
        creation_script, donation_script, hive.contribution_factor)};
    BOOST_REQUIRE(first_candidate);
    BOOST_REQUIRE(second_candidate);
    expected_candidates.push_back(*first_candidate);
    expected_candidates.push_back(*second_candidate);
    const auto expected_mature{maza::CollectMatureBcts(
        expected_candidates, continuation_parent_height,
        maza::BeeAgeLimits{hive.bee_gestation_blocks, hive.bee_lifespan_blocks},
        maza::BeeCostParams{hive.bee_min_difficulty, hive.bee_halving_interval,
                            hive.bee_cost_factor, hive.bee_min_cost})};
    BOOST_REQUIRE_EQUAL(expected_mature.size(), 2U);
    const auto requested_bct_window{std::find_if(
        expected_mature.begin(), expected_mature.end(),
        [&](const maza::MatureHiveBct& candidate) {
            return candidate.window.txid_text == bct_txid;
        })};
    BOOST_REQUIRE(requested_bct_window != expected_mature.end());
    wallet::WalletContext wake_context;
    wake_context.chain = m_node.chain.get();
    wake_context.args = Assert(m_node.args);
    {
        LOCK(wake_context.wallets_mutex);
        wake_context.wallets.emplace_back(wallet.get(), [](CWallet*) {});
    }
    struct ContinuationBarrierState {
        std::mutex mutex;
        std::condition_variable changed;
        unsigned int solver_attempts{0};
        bool first_solver_paused{false};
        bool release_first_solver{false};
        bool first_submission_finished{false};
        bool first_submission_cancelled{false};
        bool first_retry_reserved{false};
        bool shutdown_solver_paused{false};
        bool release_shutdown_solver{false};
        bool replacement_processed{false};
    };
    const auto barrier_state{std::make_shared<ContinuationBarrierState>()};
    CWallet* const wallet_ptr{wallet.get()};
    auto continuation_hooks{std::make_shared<node::BeeKeeperWakeContinuationHooks>()};
    continuation_hooks->after_solver_before_submit = [barrier_state, wallet_ptr] {
        unsigned int solver_attempt;
        {
            std::lock_guard lock{barrier_state->mutex};
            solver_attempt = ++barrier_state->solver_attempts;
        }
        if (solver_attempt == 1) {
            wallet_ptr->Lock();
            std::unique_lock lock{barrier_state->mutex};
            barrier_state->first_solver_paused = true;
            barrier_state->changed.notify_all();
            barrier_state->changed.wait(lock, [&] { return barrier_state->release_first_solver; });
        } else if (solver_attempt == 2) {
            std::unique_lock lock{barrier_state->mutex};
            barrier_state->shutdown_solver_paused = true;
            barrier_state->changed.notify_all();
            barrier_state->changed.wait(lock, [&] { return barrier_state->release_shutdown_solver; });
        }
    };
    continuation_hooks->after_submission = [barrier_state](
        const node::BeeKeeperSubmissionResult& result, bool wallet_retry_reserved) {
        std::lock_guard lock{barrier_state->mutex};
        if (!barrier_state->first_submission_finished) {
            barrier_state->first_submission_finished = true;
            barrier_state->first_submission_cancelled = result.cancelled;
            barrier_state->first_retry_reserved = wallet_retry_reserved;
        } else if (result.processed) {
            barrier_state->replacement_processed = true;
        }
        barrier_state->changed.notify_all();
    };
    node::InstallBeeKeeperWakeCallbacks(wake_context, continuation_hooks);
    BOOST_CHECK_EQUAL(chainstate.m_chain.Height(), continuation_parent_height);
    BOOST_REQUIRE(wallet->Unlock(beekeeper_passphrase));
    {
        std::unique_lock lock{barrier_state->mutex};
        BOOST_REQUIRE_MESSAGE(
            barrier_state->changed.wait_for(lock, std::chrono::seconds{30}, [&] {
                return barrier_state->first_solver_paused;
            }), "ready BeeKeeper solver did not reach the deterministic lock barrier");
    }
    BOOST_CHECK(wallet->IsLocked());
    BOOST_CHECK_EQUAL(chainstate.m_chain.Height(), continuation_parent_height);
    {
        std::lock_guard lock{barrier_state->mutex};
        barrier_state->release_first_solver = true;
    }
    barrier_state->changed.notify_all();
    {
        std::unique_lock lock{barrier_state->mutex};
        BOOST_REQUIRE_MESSAGE(
            barrier_state->changed.wait_for(lock, std::chrono::seconds{30}, [&] {
                return barrier_state->first_submission_finished;
            }), "cancelled ready-BCT continuation did not finish its submit gate");
        BOOST_CHECK(barrier_state->first_submission_cancelled);
        BOOST_CHECK(barrier_state->first_retry_reserved);
    }
    BOOST_REQUIRE(wallet->Unlock(beekeeper_passphrase));
    {
        std::unique_lock lock{barrier_state->mutex};
        BOOST_REQUIRE_MESSAGE(
            barrier_state->changed.wait_for(lock, std::chrono::seconds{30}, [&] {
                return barrier_state->shutdown_solver_paused;
            }), "re-armed mature-BCT solver did not reach callback teardown barrier");
    }
    std::promise<void> callback_clear_started;
    auto callback_clear_started_future{callback_clear_started.get_future()};
    auto callback_clear{std::async(
        std::launch::async,
        [wallet_ptr, started = std::move(callback_clear_started)]() mutable {
            started.set_value();
            wallet_ptr->SetBeeKeeperWakeCallback({});
        })};
    callback_clear_started_future.wait();
    bool callback_cleared_while_worker_paused{false};
    const auto callback_clear_deadline{std::chrono::steady_clock::now() + std::chrono::seconds{5}};
    while (std::chrono::steady_clock::now() < callback_clear_deadline) {
        {
            LOCK(wallet_ptr->cs_wallet);
            callback_cleared_while_worker_paused = !wallet_ptr->m_beekeeper_wake_callback;
        }
        if (callback_cleared_while_worker_paused) break;
        std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    const auto callback_clear_before_release{callback_clear.wait_for(std::chrono::milliseconds{50})};
    {
        std::lock_guard lock{barrier_state->mutex};
        barrier_state->release_shutdown_solver = true;
    }
    barrier_state->changed.notify_all();
    BOOST_CHECK(callback_cleared_while_worker_paused);
    BOOST_CHECK(callback_clear_before_release == std::future_status::timeout);
    BOOST_REQUIRE_MESSAGE(callback_clear.wait_for(std::chrono::seconds{30}) == std::future_status::ready,
                          "callback teardown did not drain the paused mature-BCT continuation");
    callback_clear.get();
    BOOST_CHECK_EQUAL(chainstate.m_chain.Height(), continuation_parent_height);
    BOOST_CHECK(!barrier_state->replacement_processed);
    wake_context.beekeeper_wallet_added_handler.reset();
    node::InstallBeeKeeperWakeCallbacks(wake_context, continuation_hooks);
    // Re-installing the production callback after the drained attempt must
    // still permit the READY BCT to build and submit its internal block.
    const auto continuation_deadline{std::chrono::steady_clock::now() + std::chrono::seconds{30}};
    bool continuation_accepted{false};
    while (std::chrono::steady_clock::now() < continuation_deadline) {
        {
            LOCK(cs_main);
            continuation_accepted = chainstate.m_chain.Height() > continuation_parent_height;
        }
        if (continuation_accepted) break;
        std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    BOOST_REQUIRE_MESSAGE(continuation_accepted,
                          "asynchronous BeeKeeper continuation did not accept its block");
    {
        std::unique_lock lock{barrier_state->mutex};
        BOOST_REQUIRE_MESSAGE(
            barrier_state->changed.wait_for(lock, std::chrono::seconds{30}, [&] {
                return barrier_state->replacement_processed;
            }), "accepted replacement block did not reach the continuation completion hook");
        BOOST_CHECK_EQUAL(barrier_state->solver_attempts, 3U);
    }
    BOOST_CHECK_EQUAL(chainstate.m_chain.Height(), continuation_parent_height + 1);
    wallet->SetBeeKeeperEnabled(false);
    const auto* accepted_tip{chainstate.m_chain.Tip()};
    BOOST_REQUIRE(accepted_tip);
    CBlock accepted_block;
    const auto* accepted_index{m_node.chainman->m_blockman.LookupBlockIndex(
        accepted_tip->GetBlockHash())};
    BOOST_REQUIRE(accepted_index);
    BOOST_REQUIRE(m_node.chainman->m_blockman.ReadBlock(accepted_block, *accepted_index));
    BOOST_REQUIRE(!accepted_block.vtx.empty());
    const auto& accepted_consensus{m_node.chainman->GetConsensus()};
    BOOST_CHECK_EQUAL(accepted_block.nNonce, accepted_consensus.maza.hive_nonce_marker);
    BOOST_REQUIRE(accepted_tip->pprev);
    const auto accepted_parent_activation{MazaMinotaurXStateAfter(
        accepted_tip->pprev, accepted_consensus, m_node.chainman->m_versionbitscache)};
    BOOST_REQUIRE(accepted_parent_activation.active_for_child);
    const auto accepted_hive_bits{maza::GetNextHiveWorkRequiredSMA(
        accepted_tip->pprev,
        maza::HiveSmaParams{UintToArith256(accepted_consensus.maza.hive_gate.hive_sma_pow_limit),
                            accepted_consensus.maza.hive_nonce_marker,
                            accepted_consensus.maza.hive_gate.hive_sma_window,
                            accepted_consensus.maza.hive_gate.hive_sma_spacing},
        accepted_parent_activation.first_active_parent_height)};
    BOOST_CHECK_EQUAL(accepted_block.nBits, accepted_hive_bits);
    const auto& accepted_coinbase{*accepted_block.vtx.front()};
    BOOST_REQUIRE_GE(accepted_coinbase.vout.size(), 2U);
    const auto accepted_proof{maza::DecodeHiveProofScript(
        accepted_coinbase.vout[0].scriptPubKey,
        static_cast<uint32_t>(accepted_tip->nHeight), maza::HiveProofNetwork::REGTEST)};
    BOOST_REQUIRE(accepted_proof);
    const auto winning_bct{std::find_if(
        expected_mature.begin(), expected_mature.end(),
        [&](const maza::MatureHiveBct& candidate) {
            return candidate.window.txid_text == accepted_proof->bct_txid_text;
        })};
    BOOST_REQUIRE(winning_bct != expected_mature.end());
    BOOST_CHECK_EQUAL(accepted_proof->claimed_bct_height, winning_bct->creation_height);
    BOOST_CHECK_EQUAL(accepted_proof->community_contribution,
                      winning_bct->community_contribution);
    BOOST_CHECK_GE(static_cast<uint64_t>(accepted_proof->bee_nonce),
                   static_cast<uint64_t>(winning_bct->window.offset));
    BOOST_CHECK_LT(static_cast<uint64_t>(accepted_proof->bee_nonce),
                   static_cast<uint64_t>(winning_bct->window.offset) +
                       winning_bct->window.count);
    const auto winning_destination{accepted_proof->bct_txid_text == bct_txid
        ? std::optional<CTxDestination>{*destination}
        : accepted_proof->bct_txid_text == second_owned_txid
            ? std::optional<CTxDestination>{*second_destination}
            : std::nullopt};
    BOOST_REQUIRE(winning_destination);
    // Drive the production wallet block-notification path; do not manually
    // advance wallet height or inject the Hive coinbase into wallet state.
    wallet->blockConnected(kernel::ChainstateRole{},
                           kernel::MakeBlockInfo(accepted_tip, &accepted_block));
    BOOST_CHECK_EQUAL(wallet->GetLastBlockHeight(), accepted_tip->nHeight);
    BOOST_CHECK(wallet->mapWallet.contains(accepted_block.vtx.front()->GetHash()));
    JSONRPCRequest winning_bct_info_request;
    winning_bct_info_request.context = &rpc_context;
    winning_bct_info_request.strMethod = "getbctinfo";
    winning_bct_info_request.params = UniValue(UniValue::VARR);
    winning_bct_info_request.params.push_back(accepted_proof->bct_txid_text);
    UniValue winning_bct_info;
    BOOST_REQUIRE(bct_info_command->actor(winning_bct_info_request, winning_bct_info, true));
    BOOST_CHECK_EQUAL(winning_bct_info.find_value("blocks_found").getInt<int>(), 1);
    BOOST_CHECK_EQUAL(AmountFromValue(winning_bct_info.find_value("rewards_paid")),
                      accepted_coinbase.vout[1].nValue);
    JSONRPCRequest winning_hive_info_request;
    winning_hive_info_request.context = &rpc_context;
    winning_hive_info_request.strMethod = "gethiveinfo";
    winning_hive_info_request.params = UniValue(UniValue::VARR);
    winning_hive_info_request.params.push_back(false);
    winning_hive_info_request.params.push_back(1);
    UniValue winning_hive_info;
    BOOST_REQUIRE(hive_info_command->actor(winning_hive_info_request, winning_hive_info, true));
    const UniValue& winning_hive_summary{winning_hive_info.find_value("summary")};
    BOOST_REQUIRE(winning_hive_summary.isObject());
    BOOST_CHECK_EQUAL(winning_hive_summary.find_value("blocks_found").getInt<int>(), 1);
    BOOST_CHECK_EQUAL(AmountFromValue(winning_hive_summary.find_value("rewards_paid")),
                      accepted_coinbase.vout[1].nValue);
    bool reward_bct_found{false};
    const UniValue& winning_bees{winning_hive_info.find_value("bees")};
    BOOST_REQUIRE(winning_bees.isArray());
    for (size_t i{0}; i < winning_bees.size(); ++i) {
        const auto& bee{winning_bees[i]};
        if (bee.find_value("txid").get_str() == accepted_proof->bct_txid_text) {
            reward_bct_found = true;
            BOOST_CHECK_EQUAL(bee.find_value("blocks_found").getInt<int>(), 1);
            BOOST_CHECK_EQUAL(AmountFromValue(bee.find_value("rewards_paid")),
                              accepted_coinbase.vout[1].nValue);
        }
    }
    BOOST_CHECK(reward_bct_found);
    JSONRPCRequest min_confirmations_bct_info_request;
    min_confirmations_bct_info_request.context = &rpc_context;
    min_confirmations_bct_info_request.strMethod = "getbctinfo";
    min_confirmations_bct_info_request.params = UniValue(UniValue::VARR);
    min_confirmations_bct_info_request.params.push_back(accepted_proof->bct_txid_text);
    min_confirmations_bct_info_request.params.push_back(2);
    UniValue min_confirmations_bct_info;
    BOOST_REQUIRE(bct_info_command->actor(
        min_confirmations_bct_info_request, min_confirmations_bct_info, true));
    BOOST_CHECK_EQUAL(AmountFromValue(min_confirmations_bct_info.find_value("rewards_paid")), 0);
    BOOST_CHECK_EQUAL(min_confirmations_bct_info.find_value("blocks_found").getInt<int>(), 0);
    const CScript winning_payout_script{GetScriptForDestination(*winning_destination)};
    BOOST_CHECK(accepted_coinbase.vout[1].scriptPubKey == winning_payout_script);
    BOOST_CHECK(maza::BeeSelectionPass(
        maza::BeeSelectionHash(*continuation_challenge,
                               accepted_proof->bct_txid_text, accepted_proof->bee_nonce),
        accepted_hive_bits));
    const std::vector<unsigned char> accepted_signature{
        accepted_proof->compact_signature.begin(), accepted_proof->compact_signature.end()};
    BOOST_CHECK_EQUAL(maza::CheckBinding(
                          winning_payout_script, maza::ChallengeHash(*continuation_challenge),
                          accepted_signature),
                      maza::Binding::ACCEPT);

    // The contribution-enabled BCT is chain-confirmed and mature. Use the
    // active chain's reconstructed challenge to exercise the positive
    // wallet-owned template path and the live donation lookup.
    const auto challenge{maza::HiveChallenge(*chainstate.m_chain.Tip())};
    BOOST_REQUIRE(challenge);
    // A mature BCT must be bound to the block that actually confirmed it;
    // an age-valid but fabricated height must not reach BeeKeeper.
    BOOST_CHECK_THROW(wallet->CreateHiveBlockTemplate(
        chainstate, m_node.mempool.get(), *destination, /*bee_nonce=*/7,
        bct_height + 1, /*community_contribution=*/true, bct_txid,
        *challenge), std::runtime_error);
    // The mature fixture must carry the persisted BCT honey into the wallet-owned
    // coinbase.  This is the positive acceptance milestone: template assembly
    // and internal processing, not an external submitblock surrogate.
    const auto template_result{wallet->CreateHiveBlockTemplate(
        chainstate, m_node.mempool.get(), *destination, /*bee_nonce=*/7,
        bct_height, /*community_contribution=*/true, bct_txid,
        *challenge)};
    BOOST_REQUIRE(template_result);

    // Template construction may search forward from its requested starting
    // nonce, but it must stop at this wallet BCT's population rather than
    // scanning toward UINT32_MAX and signing a bee the BCT never funded.
    const auto* template_tip{chainstate.m_chain.Tip()};
    BOOST_REQUIRE(template_tip);
    const auto& template_consensus{chainstate.m_chainman.GetParams().GetConsensus()};
    const auto activation{MazaMinotaurXStateAfter(
        template_tip, template_consensus, m_node.chainman->m_versionbitscache)};
    BOOST_REQUIRE(activation.active_for_child);
    const uint32_t template_hive_bits{maza::GetNextHiveWorkRequiredSMA(
        template_tip,
        maza::HiveSmaParams{UintToArith256(hive.hive_sma_pow_limit),
                            template_consensus.maza.hive_nonce_marker,
                            hive.hive_sma_window, hive.hive_sma_spacing},
        activation.first_active_parent_height)};
    const auto bee_passes{[&](uint32_t candidate) {
        return maza::BeeSelectionPass(
            maza::BeeSelectionHash(*challenge, bct_txid, candidate),
            template_hive_bits);
    }};
    const uint64_t scan_end{std::min<uint64_t>(
        static_cast<uint64_t>(requested_bct_window->window.count) + 100'000,
        uint64_t{1} << 32)};
    std::optional<uint32_t> out_of_range_passing_bee;
    for (uint64_t candidate{requested_bct_window->window.count}; candidate < scan_end; ++candidate) {
        if (bee_passes(static_cast<uint32_t>(candidate))) {
            out_of_range_passing_bee = static_cast<uint32_t>(candidate);
            break;
        }
    }
    BOOST_REQUIRE(out_of_range_passing_bee);
    BOOST_CHECK_GE(*out_of_range_passing_bee, requested_bct_window->window.count);
    std::string out_of_range_error;
    BOOST_CHECK_EXCEPTION(wallet->CreateHiveBlockTemplate(
                              chainstate, m_node.mempool.get(), *destination,
                              *out_of_range_passing_bee, bct_height,
                              /*community_contribution=*/true, bct_txid,
                              *challenge),
                          std::runtime_error,
                          [&](const std::runtime_error& error) {
                              out_of_range_error = error.what();
                              return out_of_range_error ==
                                     "Hive BeeKeeper bee nonce is outside the BCT population";
                          });
    BOOST_TEST_MESSAGE("Out-of-range template result: " << out_of_range_error);

    // Model the real headers-first stall: best-known headers descend from the
    // active tip but are one block ahead of its validated body chain. The
    // production wallet entry point must stop before template submission.
    CBlockIndex header_ahead;
    bool header_gate_new_block{true};
    BlockValidationState header_gate_state;
    auto* original_best_header{m_node.chainman->m_best_header};
    auto* active_tip_before_header_gate{chainstate.m_chain.Tip()};
    BOOST_REQUIRE(active_tip_before_header_gate);
    header_ahead.pprev = active_tip_before_header_gate;
    header_ahead.nHeight = active_tip_before_header_gate->nHeight + 1;
    WITH_LOCK(cs_main, m_node.chainman->m_best_header = &header_ahead);
    const bool header_lag_attempted{wallet->ProcessHiveBlock(
        *m_node.chainman, m_node.mempool.get(), *destination, /*bee_nonce=*/7,
        bct_height, /*community_contribution=*/true, bct_txid, *challenge,
        &header_gate_new_block, &header_gate_state)};
    BOOST_TEST_MESSAGE("BeeKeeper production header-lag gate state: "
                       << header_gate_state.ToString());
    BOOST_CHECK(!header_lag_attempted);
    BOOST_CHECK(!header_gate_new_block);
    BOOST_CHECK(header_gate_state.IsValid());
    BOOST_CHECK(chainstate.m_chain.Tip() == active_tip_before_header_gate);
    std::string template_header_gate_error;
    BOOST_CHECK_EXCEPTION(
        wallet->CreateHiveBlockTemplate(chainstate, m_node.mempool.get(), *destination,
                                        /*bee_nonce=*/7, bct_height,
                                        /*community_contribution=*/true,
                                        bct_txid, *challenge),
        std::runtime_error,
        [&](const std::runtime_error& error) {
            template_header_gate_error = error.what();
            return template_header_gate_error ==
                   "Hive template requires synchronized headers";
        });
    BOOST_TEST_MESSAGE("Direct Hive template header gate: " << template_header_gate_error);
    WITH_LOCK(cs_main, m_node.chainman->m_best_header = original_best_header);
    BOOST_CHECK(m_node.chainman->m_best_header == original_best_header);
    BOOST_CHECK_EXCEPTION(
        wallet->CreateHiveBlockTemplate(chainstate, m_node.mempool.get(), *destination,
                                        /*bee_nonce=*/7, shifted_bct_height,
                                        /*community_contribution=*/false,
                                        shifted_bct_txid, *challenge),
        std::runtime_error,
        [](const std::runtime_error& error) {
            return std::string{error.what()}.find("no canonical wallet-owned BCT output") !=
                   std::string::npos;
        });

    // Keep the exact bytes crossing the wallet/node boundary visible.  The
    // consensus gate compares the candidate coinbase payout with the BCT's
    // persisted honey suffix, so a destination-level comparison alone cannot
    // diagnose a serialization or template-assembly mismatch.
    const auto& candidate_coinbase{*template_result->block.vtx.front()};
    BOOST_REQUIRE_GE(candidate_coinbase.vout.size(), 2U);
    const CTxOut* persisted_bct_output{nullptr};
    for (const auto& output : bct.GetTx()->vout) {
        if (maza::BctHoneyScript(output.scriptPubKey, creation_script)) {
            persisted_bct_output = &output;
            break;
        }
    }
    BOOST_REQUIRE(persisted_bct_output);
    const auto persisted_honey{maza::BctHoneyScript(persisted_bct_output->scriptPubKey,
                                                     creation_script)};
    BOOST_REQUIRE(persisted_honey);
    BOOST_CHECK_EQUAL_COLLECTIONS(candidate_coinbase.vout[1].scriptPubKey.begin(),
                                  candidate_coinbase.vout[1].scriptPubKey.end(),
                                  persisted_honey->begin(), persisted_honey->end());
    BOOST_CHECK_EQUAL_COLLECTIONS(candidate_coinbase.vout[1].scriptPubKey.begin(),
                                  candidate_coinbase.vout[1].scriptPubKey.end(),
                                  payout_script->begin(), payout_script->end());

    // The first coinbase output is the wallet-signed BeeKeeper proof. Decode
    // it through the same consensus boundary used by internal processing and
    // bind the result to the confirmed wallet BCT, rather than accepting only
    // a structurally plausible script.
    const auto decoded_proof{maza::DecodeHiveProofScript(
        candidate_coinbase.vout.front().scriptPubKey,
        static_cast<uint32_t>(chainstate.m_chain.Height() + 1),
        maza::HiveProofNetwork::REGTEST)};
    BOOST_REQUIRE(decoded_proof);
    BOOST_CHECK_EQUAL(decoded_proof->claimed_bct_height, bct_height);
    BOOST_CHECK_EQUAL(decoded_proof->bct_txid_text, bct_txid);
    BOOST_CHECK(decoded_proof->community_contribution);
    BOOST_CHECK(std::any_of(decoded_proof->compact_signature.begin(),
                            decoded_proof->compact_signature.end(),
                            [](unsigned char byte) { return byte != 0; }));
    const std::vector<unsigned char> compact_signature{decoded_proof->compact_signature.begin(),
                                                       decoded_proof->compact_signature.end()};
    BOOST_CHECK_EQUAL(maza::CheckBinding(*payout_script, maza::ChallengeHash(*challenge),
                                         compact_signature), maza::Binding::ACCEPT);
    auto tampered_signature{compact_signature};
    tampered_signature.back() ^= 0x01;
    BOOST_CHECK_NE(maza::CheckBinding(*payout_script, maza::ChallengeHash(*challenge),
                                      tampered_signature), maza::Binding::ACCEPT);

    // The consensus lookup reads the active coin view, not the wallet's
    // transaction cache.  Assert that both views expose the same BCT output so
    // a live-gate mismatch cannot be misattributed to wallet serialization.
    std::optional<Coin> active_bct_coin;
    for (unsigned int output{0}; output < bct.GetTx()->vout.size(); ++output) {
        const auto candidate{chainstate.CoinsTip().GetCoin(
            COutPoint(Txid::FromUint256(bct.GetHash().ToUint256()), output))};
        if (candidate && maza::BctHoneyScript(candidate->out.scriptPubKey, creation_script)) {
            active_bct_coin = candidate;
            break;
        }
    }
    BOOST_REQUIRE(active_bct_coin);
    BOOST_REQUIRE(!active_bct_coin->IsSpent());
    BOOST_CHECK_EQUAL(active_bct_coin->out.nValue, persisted_bct_output->nValue);
    BOOST_CHECK_EQUAL_COLLECTIONS(active_bct_coin->out.scriptPubKey.begin(),
                                  active_bct_coin->out.scriptPubKey.end(),
                                  persisted_bct_output->scriptPubKey.begin(),
                                  persisted_bct_output->scriptPubKey.end());

    // The wallet-owned block must be novel before it crosses the internal
    // ProcessNewBlock boundary; otherwise a valid state with new_block=false
    // is the generic duplicate/already-have result, not Hive acceptance.
    BOOST_CHECK(!m_node.chainman->m_blockman.LookupBlockIndex(template_result->block.GetHash()));
    BOOST_CHECK_EQUAL(template_result->block.hashMerkleRoot,
                      BlockMerkleRoot(template_result->block));
    const auto preflight_state{TestBlockValidity(chainstate, template_result->block,
                                                 /*check_pow=*/false,
                                                 /*check_merkle_root=*/true)};
    BOOST_TEST_MESSAGE("BeeKeeper contribution TestBlockValidity state: " << preflight_state.ToString());
    BOOST_CHECK(preflight_state.IsValid());

    // Force both canonical BCT outputs out of the active coin view while
    // retaining their confirmed block data. The production live gate must
    // recover the same BCT tuple through its indexed historical-disk path.
    const COutPoint historical_bct_outpoint{
        Txid::FromUint256(bct.GetHash().ToUint256()), maza::BCT_OUTPUT_INDEX};
    const COutPoint historical_contribution_outpoint{
        Txid::FromUint256(bct.GetHash().ToUint256()), maza::CONTRIBUTION_OUTPUT_INDEX};
    std::optional<Coin> original_disk_bct_coin;
    std::optional<Coin> original_disk_contribution_coin;
    {
        LOCK(cs_main);
        original_disk_bct_coin = chainstate.CoinsTip().GetCoin(historical_bct_outpoint);
        original_disk_contribution_coin = chainstate.CoinsTip().GetCoin(historical_contribution_outpoint);
    }
    BOOST_REQUIRE(original_disk_bct_coin);
    BOOST_REQUIRE(original_disk_contribution_coin);
    BOOST_CHECK_EQUAL(original_disk_bct_coin->out.nValue,
                      persisted_bct_output->nValue);
    BOOST_CHECK_EQUAL(original_disk_contribution_coin->out.nValue,
                      contribution_amount);
    {
        struct RestoreDiskLookupCoins {
            CCoinsViewCache& view;
            COutPoint historical_bct_outpoint;
            COutPoint historical_contribution_outpoint;
            Coin bct_coin;
            Coin contribution_coin;
            ~RestoreDiskLookupCoins()
            {
                LOCK(cs_main);
                (void)view.SpendCoin(historical_bct_outpoint);
                view.AddCoin(historical_bct_outpoint, std::move(bct_coin),
                             /*possible_overwrite=*/true);
                (void)view.SpendCoin(historical_contribution_outpoint);
                view.AddCoin(historical_contribution_outpoint, std::move(contribution_coin),
                             /*possible_overwrite=*/true);
            }
        } restore{chainstate.CoinsTip(), historical_bct_outpoint,
                  historical_contribution_outpoint,
                  *original_disk_bct_coin, *original_disk_contribution_coin};
        {
            LOCK(cs_main);
            BOOST_REQUIRE(chainstate.CoinsTip().SpendCoin(historical_bct_outpoint));
            BOOST_REQUIRE(chainstate.CoinsTip().SpendCoin(historical_contribution_outpoint));
            BOOST_CHECK(!chainstate.CoinsTip().GetCoin(historical_bct_outpoint));
            BOOST_CHECK(!chainstate.CoinsTip().GetCoin(historical_contribution_outpoint));
        }
        const auto disk_lookup_state{TestBlockValidity(
            chainstate, template_result->block, /*check_pow=*/false,
            /*check_merkle_root=*/true)};
        BOOST_TEST_MESSAGE("BeeKeeper historical BCT lookup TestBlockValidity state: "
                           << disk_lookup_state.ToString());
        BOOST_CHECK(disk_lookup_state.IsValid());
    }
    {
        LOCK(cs_main);
        const auto restored_bct_coin{
            chainstate.CoinsTip().GetCoin(historical_bct_outpoint)};
        const auto restored_contribution_coin{
            chainstate.CoinsTip().GetCoin(historical_contribution_outpoint)};
        BOOST_REQUIRE(restored_bct_coin);
        BOOST_REQUIRE(restored_contribution_coin);
        BOOST_CHECK_EQUAL(restored_bct_coin->out.nValue,
                          original_disk_bct_coin->out.nValue);
        BOOST_CHECK(restored_bct_coin->out.scriptPubKey ==
                    original_disk_bct_coin->out.scriptPubKey);
        BOOST_CHECK_EQUAL(restored_contribution_coin->out.nValue,
                          original_disk_contribution_coin->out.nValue);
        BOOST_CHECK(restored_contribution_coin->out.scriptPubKey ==
                    donation_script);
    }

    // Exercise the separate legacy fallback where output zero is available
    // in the active UTXO set but the community output is absent. The live gate
    // must fetch the confirmed BCT transaction to validate output one.
    {
        struct RestoreContributionLookupCoin {
            CCoinsViewCache& view;
            COutPoint outpoint;
            Coin coin;
            ~RestoreContributionLookupCoin()
            {
                LOCK(cs_main);
                (void)view.SpendCoin(outpoint);
                view.AddCoin(outpoint, std::move(coin),
                             /*possible_overwrite=*/true);
            }
        } restore{chainstate.CoinsTip(), historical_contribution_outpoint,
                  *original_disk_contribution_coin};
        {
            LOCK(cs_main);
            const auto active_bct_coin{
                chainstate.CoinsTip().GetCoin(historical_bct_outpoint)};
            BOOST_REQUIRE(active_bct_coin);
            BOOST_CHECK_EQUAL(active_bct_coin->out.nValue,
                              persisted_bct_output->nValue);
            BOOST_REQUIRE(chainstate.CoinsTip().SpendCoin(
                historical_contribution_outpoint));
            BOOST_CHECK(!chainstate.CoinsTip().GetCoin(
                historical_contribution_outpoint));
        }
        const auto contribution_disk_lookup_state{TestBlockValidity(
            chainstate, template_result->block, /*check_pow=*/false,
            /*check_merkle_root=*/true)};
        BOOST_TEST_MESSAGE("BeeKeeper historical community-output lookup "
                           "TestBlockValidity state: "
                           << contribution_disk_lookup_state.ToString());
        BOOST_CHECK(contribution_disk_lookup_state.IsValid());
    }
    {
        LOCK(cs_main);
        const auto restored_contribution_coin{
            chainstate.CoinsTip().GetCoin(historical_contribution_outpoint)};
        BOOST_REQUIRE(restored_contribution_coin);
        BOOST_CHECK_EQUAL(restored_contribution_coin->out.nValue,
                          original_disk_contribution_coin->out.nValue);
        BOOST_CHECK(restored_contribution_coin->out.scriptPubKey ==
                    donation_script);
    }

    // Exercise the pinned CheckHiveProof contribution equation against the
    // live active UTXO reader. Keep the BCT envelope and proof valid, but
    // temporarily zero its confirmed community output; restore the coin view
    // before this fixture advances or accepts the positive candidate.
    const COutPoint contribution_outpoint{
        Txid::FromUint256(bct.GetHash().ToUint256()), maza::CONTRIBUTION_OUTPUT_INDEX};
    std::optional<Coin> original_contribution_coin;
    {
        LOCK(cs_main);
        original_contribution_coin = chainstate.CoinsTip().GetCoin(contribution_outpoint);
    }
    BOOST_REQUIRE(original_contribution_coin);
    BOOST_CHECK(original_contribution_coin->out.scriptPubKey == donation_script);
    BOOST_REQUIRE_GT(original_contribution_coin->out.nValue, 0);
    BOOST_REQUIRE_GT(maza::LegacyHiveContribution(
                         bct.GetTx()->vout[maza::BCT_OUTPUT_INDEX].nValue,
                         hive.contribution_factor), 0);
    {
        struct RestoreContributionCoin {
            CCoinsViewCache& view;
            COutPoint outpoint;
            Coin original;
            ~RestoreContributionCoin()
            {
                LOCK(cs_main);
                (void)view.SpendCoin(outpoint);
                view.AddCoin(outpoint, std::move(original), /*possible_overwrite=*/true);
            }
        } restore{chainstate.CoinsTip(), contribution_outpoint,
                  *original_contribution_coin};
        {
            LOCK(cs_main);
            BOOST_REQUIRE(chainstate.CoinsTip().SpendCoin(contribution_outpoint));
            Coin zero_contribution_coin{*original_contribution_coin};
            zero_contribution_coin.out.nValue = 0;
            chainstate.CoinsTip().AddCoin(contribution_outpoint,
                                          std::move(zero_contribution_coin),
                                          /*possible_overwrite=*/true);
        }

        // Change only the coinbase version so this otherwise-valid proof has
        // a distinct block hash and cannot poison the later positive block.
        CBlock bad_contribution_block{template_result->block};
        CMutableTransaction bad_contribution_coinbase{*bad_contribution_block.vtx.front()};
        ++bad_contribution_coinbase.version;
        bad_contribution_block.vtx.front() = MakeTransactionRef(std::move(bad_contribution_coinbase));
        bad_contribution_block.hashMerkleRoot = BlockMerkleRoot(bad_contribution_block);
        const auto bad_contribution_connect_state{TestBlockValidity(
            chainstate, bad_contribution_block, /*check_pow=*/false,
            /*check_merkle_root=*/true)};
        BOOST_TEST_MESSAGE("BeeKeeper incorrect contribution TestBlockValidity state: "
                           << bad_contribution_connect_state.ToString());
        BOOST_CHECK(!bad_contribution_connect_state.IsValid());
        BOOST_CHECK_EQUAL(bad_contribution_connect_state.GetRejectReason(), "bad-hive-proof");
        BOOST_CHECK(bad_contribution_connect_state.ToString().find("donation-amount") !=
                    std::string::npos);

        const auto tip_before_bad_contribution{chainstate.m_chain.Tip()->GetBlockHash()};
        bool bad_contribution_new_block{true};
        BlockValidationState bad_contribution_process_state;
        const bool bad_contribution_accepted{m_node.chainman->ProcessNewBlock(
            std::make_shared<const CBlock>(bad_contribution_block),
            /*force_processing=*/true, /*min_pow_checked=*/true,
            &bad_contribution_new_block, &bad_contribution_process_state)};
        BOOST_TEST_MESSAGE("BeeKeeper incorrect contribution ProcessNewBlock state: "
                           << bad_contribution_process_state.ToString());
        BOOST_CHECK(!bad_contribution_accepted);
        BOOST_CHECK(!bad_contribution_new_block);
        BOOST_CHECK_EQUAL(bad_contribution_process_state.GetRejectReason(), "bad-hive-proof");
        BOOST_CHECK(bad_contribution_process_state.ToString().find("donation-amount") !=
                    std::string::npos);
        const auto* bad_contribution_index{
            m_node.chainman->m_blockman.LookupBlockIndex(bad_contribution_block.GetHash())};
        BOOST_REQUIRE(bad_contribution_index);
        BOOST_CHECK((bad_contribution_index->nStatus & BLOCK_HAVE_DATA) == 0);
        BOOST_CHECK((bad_contribution_index->nStatus & BLOCK_FAILED_VALID) != 0);
        BOOST_CHECK_EQUAL(bad_contribution_index->nTx, 0U);
        BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() == tip_before_bad_contribution);
    }
    {
        LOCK(cs_main);
        const auto restored_contribution_coin{
            chainstate.CoinsTip().GetCoin(contribution_outpoint)};
        BOOST_REQUIRE(restored_contribution_coin);
        BOOST_CHECK_EQUAL(restored_contribution_coin->out.nValue,
                          original_contribution_coin->out.nValue);
        BOOST_CHECK(restored_contribution_coin->out.scriptPubKey == donation_script);
    }

    // Keep the BCT envelope, contribution amount, and signed proof valid, but
    // corrupt only the active community-output script. The live gate must
    // reject the legacy CheckHiveProof script mismatch before block storage.
    {
        const CScript incorrect_donation_script{CScript{} << OP_TRUE};
        BOOST_REQUIRE(incorrect_donation_script != donation_script);
        struct RestoreContributionScriptCoin {
            CCoinsViewCache& view;
            COutPoint outpoint;
            Coin original;
            ~RestoreContributionScriptCoin()
            {
                LOCK(cs_main);
                (void)view.SpendCoin(outpoint);
                view.AddCoin(outpoint, std::move(original),
                             /*possible_overwrite=*/true);
            }
        } restore{chainstate.CoinsTip(), contribution_outpoint,
                  *original_contribution_coin};
        {
            LOCK(cs_main);
            BOOST_REQUIRE(chainstate.CoinsTip().SpendCoin(contribution_outpoint));
            Coin incorrect_script_coin{*original_contribution_coin};
            incorrect_script_coin.out.scriptPubKey = incorrect_donation_script;
            chainstate.CoinsTip().AddCoin(contribution_outpoint,
                                          std::move(incorrect_script_coin),
                                          /*possible_overwrite=*/true);
            const auto changed_coin{
                chainstate.CoinsTip().GetCoin(contribution_outpoint)};
            BOOST_REQUIRE(changed_coin);
            BOOST_CHECK_EQUAL(changed_coin->out.nValue,
                              original_contribution_coin->out.nValue);
            BOOST_CHECK(changed_coin->out.scriptPubKey ==
                        incorrect_donation_script);
        }

        // Use a distinct block identity from the amount-rejection candidate.
        CBlock bad_contribution_script_block{template_result->block};
        CMutableTransaction bad_contribution_script_coinbase{
            *bad_contribution_script_block.vtx.front()};
        bad_contribution_script_coinbase.version += 2;
        bad_contribution_script_block.vtx.front() = MakeTransactionRef(
            std::move(bad_contribution_script_coinbase));
        bad_contribution_script_block.hashMerkleRoot =
            BlockMerkleRoot(bad_contribution_script_block);
        BOOST_CHECK(!m_node.chainman->m_blockman.LookupBlockIndex(
            bad_contribution_script_block.GetHash()));

        const auto bad_contribution_script_connect_state{TestBlockValidity(
            chainstate, bad_contribution_script_block, /*check_pow=*/false,
            /*check_merkle_root=*/true)};
        BOOST_TEST_MESSAGE("BeeKeeper incorrect contribution script "
                           "TestBlockValidity state: "
                           << bad_contribution_script_connect_state.ToString());
        BOOST_CHECK(!bad_contribution_script_connect_state.IsValid());
        BOOST_CHECK_EQUAL(bad_contribution_script_connect_state.GetRejectReason(),
                          "bad-hive-proof");
        BOOST_CHECK(bad_contribution_script_connect_state.ToString().find(
                        "donation-script") != std::string::npos);

        const auto tip_before_bad_contribution_script{
            chainstate.m_chain.Tip()->GetBlockHash()};
        bool bad_contribution_script_new_block{true};
        BlockValidationState bad_contribution_script_process_state;
        const bool bad_contribution_script_accepted{
            m_node.chainman->ProcessNewBlock(
                std::make_shared<const CBlock>(bad_contribution_script_block),
                /*force_processing=*/true, /*min_pow_checked=*/true,
                &bad_contribution_script_new_block,
                &bad_contribution_script_process_state)};
        BOOST_TEST_MESSAGE("BeeKeeper incorrect contribution script "
                           "ProcessNewBlock state: "
                           << bad_contribution_script_process_state.ToString());
        BOOST_CHECK(!bad_contribution_script_accepted);
        BOOST_CHECK(!bad_contribution_script_new_block);
        BOOST_CHECK_EQUAL(bad_contribution_script_process_state.GetRejectReason(),
                          "bad-hive-proof");
        BOOST_CHECK(bad_contribution_script_process_state.ToString().find(
                        "donation-script") != std::string::npos);
        const auto* bad_contribution_script_index{
            m_node.chainman->m_blockman.LookupBlockIndex(
                bad_contribution_script_block.GetHash())};
        BOOST_REQUIRE(bad_contribution_script_index);
        BOOST_CHECK((bad_contribution_script_index->nStatus & BLOCK_HAVE_DATA) == 0);
        BOOST_CHECK((bad_contribution_script_index->nStatus & BLOCK_FAILED_VALID) != 0);
        BOOST_CHECK_EQUAL(bad_contribution_script_index->nTx, 0U);
        BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() ==
                    tip_before_bad_contribution_script);
    }
    {
        LOCK(cs_main);
        const auto restored_contribution_coin{
            chainstate.CoinsTip().GetCoin(contribution_outpoint)};
        BOOST_REQUIRE(restored_contribution_coin);
        BOOST_CHECK_EQUAL(restored_contribution_coin->out.nValue,
                          original_contribution_coin->out.nValue);
        BOOST_CHECK(restored_contribution_coin->out.scriptPubKey ==
                    donation_script);
    }

    // Force the production gate to recover contribution output 1 from the
    // confirmed transaction on disk, then make only the expected community
    // script disagree. This covers the pinned historical CheckHiveProof
    // script-rejection branch through both live validation entry points.
    auto& historical_consensus{const_cast<Consensus::Params&>(
        chainstate.m_chainman.GetConsensus())};
    const auto original_historical_donation_script{
        historical_consensus.maza.hive_gate.donation_script};
    {
        const CScript incorrect_donation_script{CScript{} << OP_TRUE};
        const std::vector<unsigned char> incorrect_donation_bytes{
            incorrect_donation_script.begin(), incorrect_donation_script.end()};
        BOOST_REQUIRE(incorrect_donation_bytes !=
                      original_historical_donation_script);

        const auto active_bct_coin{
            chainstate.CoinsTip().GetCoin(historical_bct_outpoint)};
        const auto active_contribution_coin{
            chainstate.CoinsTip().GetCoin(historical_contribution_outpoint)};
        BOOST_REQUIRE(active_bct_coin);
        BOOST_REQUIRE(active_contribution_coin);
        BOOST_CHECK(active_contribution_coin->out.scriptPubKey == donation_script);

        struct RestoreHistoricalScriptMismatch {
            CCoinsViewCache& view;
            COutPoint outpoint;
            Coin contribution_coin;
            Consensus::Params& consensus;
            std::vector<unsigned char> donation_script;
            ~RestoreHistoricalScriptMismatch()
            {
                consensus.maza.hive_gate.donation_script =
                    std::move(donation_script);
                LOCK(cs_main);
                (void)view.SpendCoin(outpoint);
                view.AddCoin(outpoint, std::move(contribution_coin),
                             /*possible_overwrite=*/true);
            }
        } restore{chainstate.CoinsTip(), historical_contribution_outpoint,
                  *active_contribution_coin, historical_consensus,
                  original_historical_donation_script};

        historical_consensus.maza.hive_gate.donation_script =
            incorrect_donation_bytes;
        {
            LOCK(cs_main);
            BOOST_REQUIRE(chainstate.CoinsTip().SpendCoin(
                historical_contribution_outpoint));
            BOOST_CHECK(!chainstate.CoinsTip().GetCoin(
                historical_contribution_outpoint));
            BOOST_CHECK(chainstate.CoinsTip().GetCoin(historical_bct_outpoint));
        }

        CBlock bad_historical_script_block{template_result->block};
        CMutableTransaction bad_historical_script_coinbase{
            *bad_historical_script_block.vtx.front()};
        bad_historical_script_coinbase.version += 3;
        bad_historical_script_block.vtx.front() = MakeTransactionRef(
            std::move(bad_historical_script_coinbase));
        bad_historical_script_block.hashMerkleRoot =
            BlockMerkleRoot(bad_historical_script_block);
        BOOST_CHECK(!m_node.chainman->m_blockman.LookupBlockIndex(
            bad_historical_script_block.GetHash()));

        const auto bad_historical_script_connect_state{TestBlockValidity(
            chainstate, bad_historical_script_block, /*check_pow=*/false,
            /*check_merkle_root=*/true)};
        BOOST_TEST_MESSAGE("BeeKeeper historical contribution script "
                           "TestBlockValidity state: "
                           << bad_historical_script_connect_state.ToString());
        BOOST_CHECK(!bad_historical_script_connect_state.IsValid());
        BOOST_CHECK_EQUAL(bad_historical_script_connect_state.GetRejectReason(),
                          "bad-hive-proof");
        BOOST_CHECK(bad_historical_script_connect_state.ToString().find(
                        "donation-script") != std::string::npos);

        const auto tip_before_bad_historical_script{
            chainstate.m_chain.Tip()->GetBlockHash()};
        bool bad_historical_script_new_block{true};
        BlockValidationState bad_historical_script_process_state;
        const bool bad_historical_script_accepted{
            m_node.chainman->ProcessNewBlock(
                std::make_shared<const CBlock>(bad_historical_script_block),
                /*force_processing=*/true, /*min_pow_checked=*/true,
                &bad_historical_script_new_block,
                &bad_historical_script_process_state)};
        BOOST_TEST_MESSAGE("BeeKeeper historical contribution script "
                           "ProcessNewBlock state: "
                           << bad_historical_script_process_state.ToString());
        BOOST_CHECK(!bad_historical_script_accepted);
        BOOST_CHECK(!bad_historical_script_new_block);
        BOOST_CHECK_EQUAL(bad_historical_script_process_state.GetRejectReason(),
                          "bad-hive-proof");
        BOOST_CHECK(bad_historical_script_process_state.ToString().find(
                        "donation-script") != std::string::npos);
        const auto* bad_historical_script_index{
            m_node.chainman->m_blockman.LookupBlockIndex(
                bad_historical_script_block.GetHash())};
        BOOST_REQUIRE(bad_historical_script_index);
        BOOST_CHECK((bad_historical_script_index->nStatus & BLOCK_HAVE_DATA) == 0);
        BOOST_CHECK((bad_historical_script_index->nStatus & BLOCK_FAILED_VALID) != 0);
        BOOST_CHECK_EQUAL(bad_historical_script_index->nTx, 0U);
        BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() ==
                    tip_before_bad_historical_script);
    }
    {
        LOCK(cs_main);
        const auto restored_bct_coin{
            chainstate.CoinsTip().GetCoin(historical_bct_outpoint)};
        const auto restored_contribution_coin{
            chainstate.CoinsTip().GetCoin(historical_contribution_outpoint)};
        BOOST_REQUIRE(restored_bct_coin);
        BOOST_REQUIRE(restored_contribution_coin);
        BOOST_CHECK(restored_contribution_coin->out.scriptPubKey ==
                    donation_script);
        BOOST_CHECK_EQUAL(restored_contribution_coin->out.nValue,
                          original_disk_contribution_coin->out.nValue);
        BOOST_CHECK(historical_consensus.maza.hive_gate.donation_script ==
                    original_historical_donation_script);
    }

    // A correctly signed, correctly looked-up BCT must still be rejected by
    // the live ConnectBlock gate when the configured consensus age window has
    // expired. Shrink only this fixture's bounds so the real confirmed BCT is
    // beyond expiry without manufacturing an invalid lookup or proof.
    {
        auto& consensus{const_cast<Consensus::Params&>(chainstate.m_chainman.GetConsensus())};
        const int old_gestation{consensus.maza.hive_gate.bee_gestation_blocks};
        const int old_lifespan{consensus.maza.hive_gate.bee_lifespan_blocks};
        struct RestoreHiveAge {
            Consensus::Params& consensus;
            int gestation;
            int lifespan;
            ~RestoreHiveAge()
            {
                consensus.maza.hive_gate.bee_gestation_blocks = gestation;
                consensus.maza.hive_gate.bee_lifespan_blocks = lifespan;
            }
        } restore_age{consensus, old_gestation, old_lifespan};
        const int candidate_height{chainstate.m_chain.Height() + 1};
        const int bct_age{candidate_height - static_cast<int>(bct_height)};
        BOOST_REQUIRE_GT(bct_age, 1);
        consensus.maza.hive_gate.bee_gestation_blocks = 0;
        // The block-level ancestry bound is intentionally inclusive at this
        // point, so exact expiry+1 reaches CheckHiveProof's age clause below.
        consensus.maza.hive_gate.bee_lifespan_blocks = bct_age - 1;

        const auto expired_bct_age_state{TestBlockValidity(
            chainstate, template_result->block, /*check_pow=*/false,
            /*check_merkle_root=*/true)};
        BOOST_TEST_MESSAGE("BeeKeeper expired BCT age TestBlockValidity state: "
                           << expired_bct_age_state.ToString());
        BOOST_CHECK(!expired_bct_age_state.IsValid());
        BOOST_CHECK_EQUAL(expired_bct_age_state.GetRejectReason(), "bad-hive-proof");
        BOOST_CHECK(expired_bct_age_state.ToString().find("bad-bee-age") !=
                    std::string::npos);
        BOOST_CHECK(!m_node.chainman->m_blockman.LookupBlockIndex(
            template_result->block.GetHash()));
    }

    // The proof and signature above are valid for the candidate parent, but
    // the block header must carry exactly that parent's Hive SMA target. Keep
    // this negative control on the production ConnectBlock path so target
    // drift cannot be hidden by otherwise-valid wallet proof material.
    CBlock wrong_hive_target_block{template_result->block};
    wrong_hive_target_block.nBits ^= 1;
    BOOST_CHECK_NE(wrong_hive_target_block.nBits, template_result->block.nBits);
    BOOST_CHECK(!m_node.chainman->m_blockman.LookupBlockIndex(wrong_hive_target_block.GetHash()));
    const auto wrong_hive_target_state{TestBlockValidity(
        chainstate, wrong_hive_target_block, /*check_pow=*/false,
        /*check_merkle_root=*/true)};
    BOOST_TEST_MESSAGE("BeeKeeper altered Hive target TestBlockValidity state: "
                       << wrong_hive_target_state.ToString());
    BOOST_CHECK(!wrong_hive_target_state.IsValid());
    // Contextual header validation rejects the altered compact target before
    // ConnectBlock's Hive-specific gate; preserve that earlier consensus guard.
    BOOST_CHECK_EQUAL(wrong_hive_target_state.GetRejectReason(), "bad-diffbits");
    BOOST_CHECK(wrong_hive_target_state.ToString().find("incorrect proof of work") !=
                std::string::npos);

    // Pinned 0.16.4 only reads the community-contribution output when the
    // proof flag is true. This BCT has a valid output one, but a false flag
    // must continue to validate from canonical output zero alone.
    CBlock unflagged_contribution_block{template_result->block};
    CMutableTransaction unflagged_coinbase{*unflagged_contribution_block.vtx.front()};
    BOOST_REQUIRE_GT(unflagged_coinbase.vout.front().scriptPubKey.size(), 12U);
    auto& proof_script{unflagged_coinbase.vout.front().scriptPubKey};
    proof_script[12] = OP_0;
    const auto unflagged_proof{maza::DecodeHiveProofScript(
        proof_script, static_cast<uint32_t>(chainstate.m_chain.Height() + 1),
        maza::HiveProofNetwork::REGTEST)};
    BOOST_REQUIRE(unflagged_proof);
    BOOST_CHECK(!unflagged_proof->community_contribution);
    BOOST_CHECK_EQUAL(unflagged_proof->bct_txid_text, bct_txid);
    unflagged_contribution_block.vtx.front() = MakeTransactionRef(std::move(unflagged_coinbase));
    unflagged_contribution_block.hashMerkleRoot = BlockMerkleRoot(unflagged_contribution_block);
    const auto unflagged_contribution_state{TestBlockValidity(
        chainstate, unflagged_contribution_block, /*check_pow=*/false,
        /*check_merkle_root=*/true)};
    BOOST_TEST_MESSAGE("BeeKeeper no-contribution flag ignores output 1 TestBlockValidity state: "
                       << unflagged_contribution_state.ToString());
    BOOST_CHECK(unflagged_contribution_state.IsValid());

    // Preserve a structurally valid, correctly signed proof whose bee nonce
    // fails the parent's Minotaur selection target.
    uint32_t invalid_bee_nonce{decoded_proof->bee_nonce};
    do {
        BOOST_REQUIRE_NE(invalid_bee_nonce, 0xffffffffU);
        ++invalid_bee_nonce;
    } while (maza::BeeSelectionPass(
        maza::BeeSelectionHash(*challenge, decoded_proof->bct_txid_text,
                               invalid_bee_nonce),
        template_result->block.nBits));
    BOOST_CHECK(!maza::BeeSelectionPass(
        maza::BeeSelectionHash(*challenge, decoded_proof->bct_txid_text,
                               invalid_bee_nonce),
        template_result->block.nBits));

    CBlock invalid_selection_block{template_result->block};
    CMutableTransaction invalid_selection_coinbase{*invalid_selection_block.vtx.front()};
    auto invalid_selection_proof{maza::DecodeHiveProofScript(
        invalid_selection_coinbase.vout.front().scriptPubKey,
        static_cast<uint32_t>(chainstate.m_chain.Height() + 1),
        maza::HiveProofNetwork::REGTEST)};
    BOOST_REQUIRE(invalid_selection_proof);
    invalid_selection_proof->bee_nonce = invalid_bee_nonce;
    const auto invalid_selection_signature{
        std::vector<unsigned char>{invalid_selection_proof->compact_signature.begin(),
                                   invalid_selection_proof->compact_signature.end()}};
    BOOST_CHECK_EQUAL(maza::CheckBinding(
                          *payout_script, maza::ChallengeHash(*challenge),
                          invalid_selection_signature),
                      maza::Binding::ACCEPT);
    const auto invalid_selection_script{
        maza::EncodeHiveProofScript(*invalid_selection_proof)};
    BOOST_REQUIRE(invalid_selection_script);
    invalid_selection_coinbase.vout.front().scriptPubKey = CScript(
        invalid_selection_script->begin(), invalid_selection_script->end());
    invalid_selection_block.vtx.front() = MakeTransactionRef(std::move(invalid_selection_coinbase));
    invalid_selection_block.hashMerkleRoot = BlockMerkleRoot(invalid_selection_block);
    BOOST_CHECK(!m_node.chainman->m_blockman.LookupBlockIndex(invalid_selection_block.GetHash()));
    const auto tip_before_invalid_selection{chainstate.m_chain.Tip()->GetBlockHash()};
    const auto invalid_selection_connect_state{TestBlockValidity(
        chainstate, invalid_selection_block, /*check_pow=*/false,
        /*check_merkle_root=*/true)};
    BOOST_TEST_MESSAGE("BeeKeeper bee-selection failure TestBlockValidity state: "
                       << invalid_selection_connect_state.ToString());
    BOOST_CHECK(!invalid_selection_connect_state.IsValid());
    BOOST_CHECK_EQUAL(invalid_selection_connect_state.GetRejectReason(), "bad-hive-proof");
    BOOST_CHECK(invalid_selection_connect_state.ToString().find("bee-selection") !=
                std::string::npos);
    bool invalid_selection_new_block{true};
    BlockValidationState invalid_selection_process_state;
    const bool invalid_selection_accepted{m_node.chainman->ProcessNewBlock(
        std::make_shared<const CBlock>(invalid_selection_block),
        /*force_processing=*/true, /*min_pow_checked=*/true,
        &invalid_selection_new_block, &invalid_selection_process_state)};
    BOOST_TEST_MESSAGE("BeeKeeper bee-selection rejection ProcessNewBlock state: "
                       << invalid_selection_process_state.ToString());
    BOOST_CHECK(!invalid_selection_accepted);
    BOOST_CHECK(!invalid_selection_new_block);
    BOOST_CHECK_EQUAL(invalid_selection_process_state.GetRejectReason(), "bad-hive-proof");
    BOOST_CHECK(invalid_selection_process_state.ToString().find("bee-selection") !=
                std::string::npos);
    const auto* invalid_selection_index{
        m_node.chainman->m_blockman.LookupBlockIndex(invalid_selection_block.GetHash())};
    BOOST_REQUIRE(invalid_selection_index);
    BOOST_CHECK((invalid_selection_index->nStatus & BLOCK_HAVE_DATA) == 0);
    BOOST_CHECK_EQUAL(invalid_selection_index->nTx, 0U);
    BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() == tip_before_invalid_selection);

    // Cross the next legacy gate with a nonce that passes Minotaur selection
    // but lies exactly at the purchased bee-count boundary.
    const CAmount effective_bct_value{
        active_bct_coin->out.nValue + bct.GetTx()->vout[1].nValue};
    const maza::BeeCostParams bee_cost{
        hive.bee_min_difficulty, hive.bee_halving_interval,
        hive.bee_cost_factor, hive.bee_min_cost};
    const auto bct_bee_count{maza::CheckBeeCount(
        {static_cast<int>(bct_height), effective_bct_value}, 0, bee_cost)};
    BOOST_CHECK(bct_bee_count.status == maza::BeeCountStatus::ACCEPT);
    BOOST_REQUIRE_GT(bct_bee_count.count, decoded_proof->bee_nonce);
    uint32_t out_of_range_bee_nonce{bct_bee_count.count};
    while (!maza::BeeSelectionPass(
        maza::BeeSelectionHash(*challenge, bct_txid, out_of_range_bee_nonce),
        template_result->block.nBits)) {
        BOOST_REQUIRE_NE(out_of_range_bee_nonce, 0xffffffffU);
        ++out_of_range_bee_nonce;
    }
    BOOST_CHECK(maza::BeeSelectionPass(
        maza::BeeSelectionHash(*challenge, bct_txid, out_of_range_bee_nonce),
        template_result->block.nBits));
    const auto out_of_range_check{maza::CheckBeeCount(
        {static_cast<int>(bct_height), effective_bct_value},
        out_of_range_bee_nonce, bee_cost)};
    BOOST_CHECK(out_of_range_check.status == maza::BeeCountStatus::NONCE_OUT_OF_RANGE);

    CBlock invalid_bee_count_block{template_result->block};
    CMutableTransaction invalid_bee_count_coinbase{*invalid_bee_count_block.vtx.front()};
    auto out_of_range_proof{maza::DecodeHiveProofScript(
        invalid_bee_count_coinbase.vout.front().scriptPubKey,
        static_cast<uint32_t>(chainstate.m_chain.Height() + 1),
        maza::HiveProofNetwork::REGTEST)};
    BOOST_REQUIRE(out_of_range_proof);
    out_of_range_proof->bee_nonce = out_of_range_bee_nonce;
    const auto out_of_range_signature{
        std::vector<unsigned char>{out_of_range_proof->compact_signature.begin(),
                                   out_of_range_proof->compact_signature.end()}};
    BOOST_CHECK_EQUAL(maza::CheckBinding(
                          *payout_script, maza::ChallengeHash(*challenge),
                          out_of_range_signature),
                      maza::Binding::ACCEPT);
    const auto out_of_range_script{maza::EncodeHiveProofScript(*out_of_range_proof)};
    BOOST_REQUIRE(out_of_range_script);
    invalid_bee_count_coinbase.vout.front().scriptPubKey = CScript(
        out_of_range_script->begin(), out_of_range_script->end());
    invalid_bee_count_block.vtx.front() = MakeTransactionRef(std::move(invalid_bee_count_coinbase));
    invalid_bee_count_block.hashMerkleRoot = BlockMerkleRoot(invalid_bee_count_block);
    BOOST_CHECK(!m_node.chainman->m_blockman.LookupBlockIndex(invalid_bee_count_block.GetHash()));
    const auto tip_before_invalid_bee_count{chainstate.m_chain.Tip()->GetBlockHash()};
    const auto invalid_bee_count_connect_state{TestBlockValidity(
        chainstate, invalid_bee_count_block, /*check_pow=*/false,
        /*check_merkle_root=*/true)};
    BOOST_TEST_MESSAGE("BeeKeeper bee-count failure TestBlockValidity state: "
                       << invalid_bee_count_connect_state.ToString());
    BOOST_CHECK(!invalid_bee_count_connect_state.IsValid());
    BOOST_CHECK_EQUAL(invalid_bee_count_connect_state.GetRejectReason(), "bad-hive-proof");
    BOOST_CHECK(invalid_bee_count_connect_state.ToString().find("bad-bee-count") !=
                std::string::npos);
    bool invalid_bee_count_new_block{true};
    BlockValidationState invalid_bee_count_process_state;
    const bool invalid_bee_count_accepted{m_node.chainman->ProcessNewBlock(
        std::make_shared<const CBlock>(invalid_bee_count_block),
        /*force_processing=*/true, /*min_pow_checked=*/true,
        &invalid_bee_count_new_block, &invalid_bee_count_process_state)};
    BOOST_TEST_MESSAGE("BeeKeeper bee-count rejection ProcessNewBlock state: "
                       << invalid_bee_count_process_state.ToString());
    BOOST_CHECK(!invalid_bee_count_accepted);
    BOOST_CHECK(!invalid_bee_count_new_block);
    BOOST_CHECK_EQUAL(invalid_bee_count_process_state.GetRejectReason(), "bad-hive-proof");
    BOOST_CHECK(invalid_bee_count_process_state.ToString().find("bad-bee-count") !=
                std::string::npos);
    const auto* invalid_bee_count_index{
        m_node.chainman->m_blockman.LookupBlockIndex(invalid_bee_count_block.GetHash())};
    BOOST_REQUIRE(invalid_bee_count_index);
    BOOST_CHECK((invalid_bee_count_index->nStatus & BLOCK_HAVE_DATA) == 0);
    BOOST_CHECK_EQUAL(invalid_bee_count_index->nTx, 0U);
    BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() == tip_before_invalid_bee_count);

    // A known BCT txid cannot be paired with a fabricated confirmation
    // height, even when selection and the wallet signature remain valid.
    CBlock wrong_bct_height_block{template_result->block};
    CMutableTransaction wrong_bct_height_coinbase{*wrong_bct_height_block.vtx.front()};
    auto wrong_bct_height_proof{maza::DecodeHiveProofScript(
        wrong_bct_height_coinbase.vout.front().scriptPubKey,
        static_cast<uint32_t>(chainstate.m_chain.Height() + 1),
        maza::HiveProofNetwork::REGTEST)};
    BOOST_REQUIRE(wrong_bct_height_proof);
    wrong_bct_height_proof->claimed_bct_height = bct_height + 1;
    BOOST_CHECK_EQUAL(wrong_bct_height_proof->bct_txid_text, bct_txid);
    BOOST_CHECK(maza::BeeSelectionPass(
        maza::BeeSelectionHash(*challenge, bct_txid, decoded_proof->bee_nonce),
        wrong_bct_height_block.nBits));
    const auto wrong_bct_height_signature{
        std::vector<unsigned char>{wrong_bct_height_proof->compact_signature.begin(),
                                   wrong_bct_height_proof->compact_signature.end()}};
    BOOST_CHECK_EQUAL(maza::CheckBinding(
                          *payout_script, maza::ChallengeHash(*challenge),
                          wrong_bct_height_signature),
                      maza::Binding::ACCEPT);
    const auto wrong_bct_height_script{
        maza::EncodeHiveProofScript(*wrong_bct_height_proof)};
    BOOST_REQUIRE(wrong_bct_height_script);
    wrong_bct_height_coinbase.vout.front().scriptPubKey = CScript(
        wrong_bct_height_script->begin(), wrong_bct_height_script->end());
    wrong_bct_height_block.vtx.front() = MakeTransactionRef(std::move(wrong_bct_height_coinbase));
    wrong_bct_height_block.hashMerkleRoot = BlockMerkleRoot(wrong_bct_height_block);
    BOOST_CHECK(!m_node.chainman->m_blockman.LookupBlockIndex(wrong_bct_height_block.GetHash()));
    const auto tip_before_wrong_bct_height{chainstate.m_chain.Tip()->GetBlockHash()};
    const auto wrong_bct_height_connect_state{TestBlockValidity(
        chainstate, wrong_bct_height_block, /*check_pow=*/false,
        /*check_merkle_root=*/true)};
    BOOST_TEST_MESSAGE("BeeKeeper wrong claimed BCT height TestBlockValidity state: "
                       << wrong_bct_height_connect_state.ToString());
    BOOST_CHECK(!wrong_bct_height_connect_state.IsValid());
    BOOST_CHECK_EQUAL(wrong_bct_height_connect_state.GetRejectReason(), "bad-hive-proof");
    BOOST_CHECK(wrong_bct_height_connect_state.ToString().find("wrong-height") !=
                std::string::npos);
    bool wrong_bct_height_new_block{true};
    BlockValidationState wrong_bct_height_process_state;
    const bool wrong_bct_height_accepted{m_node.chainman->ProcessNewBlock(
        std::make_shared<const CBlock>(wrong_bct_height_block),
        /*force_processing=*/true, /*min_pow_checked=*/true,
        &wrong_bct_height_new_block, &wrong_bct_height_process_state)};
    BOOST_TEST_MESSAGE("BeeKeeper wrong claimed BCT height ProcessNewBlock state: "
                       << wrong_bct_height_process_state.ToString());
    BOOST_CHECK(!wrong_bct_height_accepted);
    BOOST_CHECK(!wrong_bct_height_new_block);
    BOOST_CHECK_EQUAL(wrong_bct_height_process_state.GetRejectReason(), "bad-hive-proof");
    BOOST_CHECK(wrong_bct_height_process_state.ToString().find("wrong-height") !=
                std::string::npos);
    const auto* wrong_bct_height_index{
        m_node.chainman->m_blockman.LookupBlockIndex(wrong_bct_height_block.GetHash())};
    BOOST_REQUIRE(wrong_bct_height_index);
    BOOST_CHECK((wrong_bct_height_index->nStatus & BLOCK_HAVE_DATA) == 0);
    BOOST_CHECK_EQUAL(wrong_bct_height_index->nTx, 0U);
    BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() == tip_before_wrong_bct_height);

    // Exercise the ConnectBlock reward boundary with a validated fee total at
    // MAX_MONEY. Legacy treats subsidy+fees as a ceiling, not an output, so a
    // coinbase paying exactly MAX_MONEY remains valid even though the ceiling
    // is larger. The synthetic OP_TRUE coin is isolated to this just-check.
    const COutPoint high_fee_outpoint{Txid::FromUint256(uint256::ONE), 0};
    {
        LOCK(cs_main);
        chainstate.CoinsTip().AddCoin(
            high_fee_outpoint,
            Coin{CTxOut{MAX_MONEY, CScript{OP_TRUE}}, chainstate.m_chain.Height(), /*coinbase=*/false},
            /*possible_overwrite=*/false);
    }
    CBlock high_fee_hive_block{template_result->block};
    CMutableTransaction high_fee_coinbase{*high_fee_hive_block.vtx.front()};
    BOOST_REQUIRE_GE(high_fee_coinbase.vout.size(), 2U);
    CAmount other_coinbase_outputs{0};
    for (size_t output{0}; output < high_fee_coinbase.vout.size(); ++output) {
        if (output != maza::HIVE_PAYOUT_OUTPUT_INDEX) {
            other_coinbase_outputs += high_fee_coinbase.vout[output].nValue;
        }
    }
    BOOST_REQUIRE_LE(other_coinbase_outputs, MAX_MONEY);
    high_fee_coinbase.vout[maza::HIVE_PAYOUT_OUTPUT_INDEX].nValue = MAX_MONEY - other_coinbase_outputs;
    high_fee_hive_block.vtx.front() = MakeTransactionRef(std::move(high_fee_coinbase));
    CMutableTransaction max_fee_tx;
    max_fee_tx.vin.emplace_back(high_fee_outpoint);
    max_fee_tx.vout.emplace_back(0, CScript{OP_RETURN});
    high_fee_hive_block.vtx.push_back(MakeTransactionRef(std::move(max_fee_tx)));
    high_fee_hive_block.hashMerkleRoot = BlockMerkleRoot(high_fee_hive_block);
    const auto high_fee_state{TestBlockValidity(chainstate, high_fee_hive_block,
                                                /*check_pow=*/false,
                                                /*check_merkle_root=*/true)};
    BOOST_TEST_MESSAGE("BeeKeeper MAX_MONEY-fee reward state: " << high_fee_state.ToString());
    BOOST_CHECK(high_fee_state.IsValid());

    // Maza's per-output cap is 2.4B MAZA, not Bitcoin's MAX_MONEY. Exercise
    // that limit through the real coinbase and transaction validators using a
    // synthetic, isolated UTXO rather than asking the upstream-funded fixture
    // wallet to manufacture an impossible 30M transaction.
    constexpr CAmount HIGH_MAZA_AMOUNT{30'000'000 * COIN};
    const COutPoint high_maza_outpoint{Txid::FromUint256(uint256{2}), 0};
    {
        LOCK(cs_main);
        chainstate.CoinsTip().AddCoin(
            high_maza_outpoint,
            Coin{CTxOut{HIGH_MAZA_AMOUNT, CScript{OP_TRUE}}, chainstate.m_chain.Height(), /*coinbase=*/false},
            /*possible_overwrite=*/false);
    }
    CBlock high_maza_block{template_result->block};
    CMutableTransaction high_maza_coinbase{*high_maza_block.vtx.front()};
    BOOST_REQUIRE_GE(high_maza_coinbase.vout.size(), 2U);
    // The synthetic fee input contributes 30M MAZA to the coinbase ceiling;
    // the preceding block subsidy/Hive bonus is already represented by the
    // wallet template and must remain in addition to the full fee amount.
    CAmount high_maza_other_outputs{0};
    for (size_t output{0}; output < high_maza_coinbase.vout.size(); ++output) {
        if (output != maza::HIVE_PAYOUT_OUTPUT_INDEX) {
            high_maza_other_outputs += high_maza_coinbase.vout[output].nValue;
        }
    }
    BOOST_REQUIRE_LT(high_maza_other_outputs, HIGH_MAZA_AMOUNT);
    high_maza_coinbase.vout[maza::HIVE_PAYOUT_OUTPUT_INDEX].nValue += HIGH_MAZA_AMOUNT;
    high_maza_block.vtx.front() = MakeTransactionRef(std::move(high_maza_coinbase));
    CMutableTransaction high_maza_spend;
    high_maza_spend.vin.emplace_back(high_maza_outpoint);
    high_maza_spend.vout.emplace_back(0, CScript{OP_RETURN});
    high_maza_block.vtx.push_back(MakeTransactionRef(std::move(high_maza_spend)));
    high_maza_block.hashMerkleRoot = BlockMerkleRoot(high_maza_block);
    const auto high_maza_state{TestBlockValidity(chainstate, high_maza_block,
                                                 /*check_pow=*/false,
                                                 /*check_merkle_root=*/true)};
    BOOST_TEST_MESSAGE("BeeKeeper 30M-MAZA coinbase/transaction state: " << high_maza_state.ToString());
    BOOST_CHECK(high_maza_state.IsValid());
    {
        LOCK(cs_main);
        BOOST_REQUIRE(chainstate.CoinsTip().SpendCoin(high_fee_outpoint));
    }

    BOOST_REQUIRE_EQUAL(template_result->block.vtx.front()->vout.size(), 3U);
    // Pinned 0.16.4 CheckHiveProof accepts exactly two or three coinbase
    // outputs. This wallet template is at the valid upper boundary; a zero-
    // value OP_RETURN must not let a fourth output bypass that limit in the
    // live ConnectBlock gate.
    CBlock overfull_coinbase_block{template_result->block};
    CMutableTransaction overfull_coinbase{*overfull_coinbase_block.vtx.front()};
    overfull_coinbase.vout.emplace_back(0, CScript{OP_RETURN});
    overfull_coinbase_block.vtx.front() = MakeTransactionRef(std::move(overfull_coinbase));
    overfull_coinbase_block.hashMerkleRoot = BlockMerkleRoot(overfull_coinbase_block);
    const auto overfull_coinbase_state{TestBlockValidity(chainstate, overfull_coinbase_block,
                                                         /*check_pow=*/false,
                                                         /*check_merkle_root=*/true)};
    BOOST_TEST_MESSAGE("BeeKeeper overfull coinbase TestBlockValidity state: "
                       << overfull_coinbase_state.ToString());
    BOOST_CHECK(!overfull_coinbase_state.IsValid());
    BOOST_CHECK_EQUAL(overfull_coinbase_state.GetRejectReason(), "bad-hive-proof");
    BOOST_CHECK(overfull_coinbase_state.ToString().find("hive proof decode failed") != std::string::npos);

    // The pinned legacy CheckHiveProof runs while checking the received block,
    // before it is written to block storage. Preserve that early rejection in
    // addition to the later ConnectBlock defense above.
    bool stored_invalid_hive_block{false};
    BlockValidationState early_hive_state;
    const auto tip_before_overfull_coinbase{chainstate.m_chain.Tip()->GetBlockHash()};
    const bool early_hive_accepted{m_node.chainman->ProcessNewBlock(
        std::make_shared<const CBlock>(overfull_coinbase_block), /*force_processing=*/true,
        /*min_pow_checked=*/true, &stored_invalid_hive_block, &early_hive_state)};
    BOOST_TEST_MESSAGE("BeeKeeper early Hive block acceptance: " << early_hive_state.ToString());
    BOOST_CHECK(!early_hive_accepted);
    BOOST_CHECK(!stored_invalid_hive_block);
    BOOST_CHECK_EQUAL(early_hive_state.GetRejectReason(), "bad-hive-proof");
    const auto* overfull_coinbase_index{
        m_node.chainman->m_blockman.LookupBlockIndex(overfull_coinbase_block.GetHash())};
    BOOST_REQUIRE(overfull_coinbase_index);
    BOOST_CHECK((overfull_coinbase_index->nStatus & BLOCK_HAVE_DATA) == 0);
    BOOST_CHECK((overfull_coinbase_index->nStatus & BLOCK_FAILED_VALID) != 0);
    BOOST_CHECK_EQUAL(overfull_coinbase_index->nTx, 0U);
    BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() == tip_before_overfull_coinbase);

    // Legacy CheckHiveProof binds the honey key to the output script but does
    // not require a positive output amount. Preserve that consensus behavior
    // for externally received blocks; the separate wallet submission seam
    // still requires a positive payout before creating a Hive block.
    CBlock zero_honey_block{template_result->block};
    CMutableTransaction zero_honey_coinbase{*zero_honey_block.vtx.front()};
    zero_honey_coinbase.vout[1].nValue = 0;
    zero_honey_block.vtx.front() = MakeTransactionRef(std::move(zero_honey_coinbase));
    zero_honey_block.hashMerkleRoot = BlockMerkleRoot(zero_honey_block);
    const auto zero_honey_state{TestBlockValidity(chainstate, zero_honey_block,
                                                  /*check_pow=*/false,
                                                  /*check_merkle_root=*/true)};
    BOOST_TEST_MESSAGE("BeeKeeper zero-value honey consensus state: " << zero_honey_state.ToString());
    BOOST_CHECK(zero_honey_state.IsValid());

    // Pinned legacy 0.16.4 pow.cpp:595-602 rejects any follower BCT in a Hive
    // block inside CheckHiveProof. Exercise the same rule through block
    // validation before the already-spent BCT input is checked; the port now
    // rejects at AcceptBlock and retains the ConnectBlock defense in depth.
    CBlock follower_bct_block{template_result->block};
    follower_bct_block.vtx.push_back(bct.GetTx());
    follower_bct_block.hashMerkleRoot = BlockMerkleRoot(follower_bct_block);
    const auto follower_bct_state{TestBlockValidity(chainstate, follower_bct_block,
                                                     /*check_pow=*/false,
                                                     /*check_merkle_root=*/true)};
    BOOST_TEST_MESSAGE("BeeKeeper legacy follower-BCT parity state: " << follower_bct_state.ToString());
    BOOST_CHECK(!follower_bct_state.IsValid());
    BOOST_CHECK_EQUAL(follower_bct_state.GetRejectReason(), "bad-hive-proof");
    BOOST_CHECK(follower_bct_state.ToString().find("follower-bct") != std::string::npos);
    const auto tip_before_follower_bct{chainstate.m_chain.Tip()->GetBlockHash()};
    bool follower_bct_new_block{true};
    BlockValidationState follower_bct_process_state;
    const bool follower_bct_accepted{m_node.chainman->ProcessNewBlock(
        std::make_shared<const CBlock>(follower_bct_block),
        /*force_processing=*/true, /*min_pow_checked=*/true,
        &follower_bct_new_block, &follower_bct_process_state)};
    BOOST_TEST_MESSAGE("BeeKeeper follower-BCT ProcessNewBlock state: "
                       << follower_bct_process_state.ToString());
    BOOST_CHECK(!follower_bct_accepted);
    BOOST_CHECK(!follower_bct_new_block);
    BOOST_CHECK_EQUAL(follower_bct_process_state.GetRejectReason(), "bad-hive-proof");
    BOOST_CHECK(follower_bct_process_state.ToString().find("follower-bct") !=
                std::string::npos);
    const auto* follower_bct_index{
        m_node.chainman->m_blockman.LookupBlockIndex(follower_bct_block.GetHash())};
    BOOST_REQUIRE(follower_bct_index);
    BOOST_CHECK((follower_bct_index->nStatus & BLOCK_HAVE_DATA) == 0);
    BOOST_CHECK((follower_bct_index->nStatus & BLOCK_FAILED_VALID) != 0);
    BOOST_CHECK_EQUAL(follower_bct_index->nTx, 0U);
    BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() == tip_before_follower_bct);

    // Healthy twin: keep the same spent-input transaction but replace its BCT
    // envelope with an ordinary payout script. The Hive gate must allow it
    // through, so validation should reach the later spent-input check instead
    // of falsely classifying every follower transaction as a BCT.
    CMutableTransaction ordinary_follower{*bct.GetTx()};
    ordinary_follower.vout[0].scriptPubKey = *payout_script;
    CBlock ordinary_follower_block{template_result->block};
    ordinary_follower_block.vtx.push_back(MakeTransactionRef(std::move(ordinary_follower)));
    ordinary_follower_block.hashMerkleRoot = BlockMerkleRoot(ordinary_follower_block);
    const auto ordinary_follower_state{TestBlockValidity(chainstate, ordinary_follower_block,
                                                           /*check_pow=*/false,
                                                           /*check_merkle_root=*/true)};
    BOOST_TEST_MESSAGE("BeeKeeper ordinary-follower control state: " << ordinary_follower_state.ToString());
    BOOST_CHECK(!ordinary_follower_state.IsValid());
    BOOST_CHECK_EQUAL(ordinary_follower_state.GetRejectReason(), "bad-txns-inputs-missingorspent");
    BOOST_CHECK(ordinary_follower_state.ToString().find("follower-bct") == std::string::npos);

    // Exercise the production ConnectBlock reward gate with the same valid
    // wallet-owned Hive proof, changing only its payout by one base unit.
    // Recompute the coinbase txid and merkle root so rejection is attributable
    // to the reward bound rather than a stale commitment.
    CBlock overclaim_block{template_result->block};
    CMutableTransaction overclaim_coinbase{*overclaim_block.vtx.front()};
    overclaim_coinbase.vout[1].nValue += 1;
    overclaim_block.vtx.front() = MakeTransactionRef(std::move(overclaim_coinbase));
    overclaim_block.hashMerkleRoot = BlockMerkleRoot(overclaim_block);
    const auto overclaim_state{TestBlockValidity(chainstate, overclaim_block,
                                                  /*check_pow=*/false,
                                                  /*check_merkle_root=*/true)};
    BOOST_CHECK(!overclaim_state.IsValid());
    BOOST_CHECK_EQUAL(overclaim_state.GetRejectReason(), "bad-cb-amount");

    // TestBlockValidity above exercises ConnectBlock. Also carry the same
    // no-contribution candidate through normal block admission: its BCT still
    // has output one, but CheckHiveProof must not consume it when the flag is
    // false.
    BOOST_CHECK(unflagged_contribution_block.hashPrevBlock ==
                chainstate.m_chain.Tip()->GetBlockHash());
    BOOST_CHECK(!m_node.chainman->m_blockman.LookupBlockIndex(
        unflagged_contribution_block.GetHash()));

    CBlock two_output_block{unflagged_contribution_block};
    CMutableTransaction two_output_coinbase{*two_output_block.vtx.front()};
    BOOST_REQUIRE_EQUAL(two_output_coinbase.vout.size(), 3U);
    two_output_coinbase.vout.pop_back();
    two_output_block.vtx.front() = MakeTransactionRef(std::move(two_output_coinbase));
    two_output_block.hashMerkleRoot = BlockMerkleRoot(two_output_block);
    const auto two_output_state{TestBlockValidity(
        chainstate, two_output_block, /*check_pow=*/false,
        /*check_merkle_root=*/true)};
    BOOST_TEST_MESSAGE("BeeKeeper two-output Hive coinbase TestBlockValidity state: "
                       << two_output_state.ToString());
    BOOST_CHECK(two_output_state.IsValid());

    CBlock one_output_block{two_output_block};
    CMutableTransaction one_output_coinbase{*one_output_block.vtx.front()};
    BOOST_REQUIRE_EQUAL(one_output_coinbase.vout.size(), 2U);
    one_output_coinbase.vout.pop_back();
    one_output_block.vtx.front() = MakeTransactionRef(std::move(one_output_coinbase));
    one_output_block.hashMerkleRoot = BlockMerkleRoot(one_output_block);
    const auto one_output_connect_state{TestBlockValidity(
        chainstate, one_output_block, /*check_pow=*/false,
        /*check_merkle_root=*/true)};
    BOOST_CHECK(!one_output_connect_state.IsValid());
    BOOST_CHECK_EQUAL(one_output_connect_state.GetRejectReason(), "bad-hive-proof");
    const auto tip_before_one_output{chainstate.m_chain.Tip()->GetBlockHash()};
    bool one_output_new_block{false};
    BlockValidationState one_output_process_state;
    const bool one_output_accepted{m_node.chainman->ProcessNewBlock(
        std::make_shared<const CBlock>(one_output_block),
        /*force_processing=*/true, /*min_pow_checked=*/true,
        &one_output_new_block, &one_output_process_state)};
    BOOST_TEST_MESSAGE("BeeKeeper one-output Hive coinbase ProcessNewBlock state: "
                       << one_output_process_state.ToString()
                       << ", new_block=" << one_output_new_block);
    BOOST_CHECK(!one_output_accepted);
    BOOST_CHECK(!one_output_new_block);
    BOOST_CHECK_EQUAL(one_output_process_state.GetRejectReason(), "bad-hive-proof");
    const auto* one_output_index{
        m_node.chainman->m_blockman.LookupBlockIndex(one_output_block.GetHash())};
    // AcceptBlockHeader indexes the valid header before the Hive body gate;
    // the rejected body must not be written or marked as received data.
    BOOST_REQUIRE(one_output_index);
    BOOST_CHECK((one_output_index->nStatus & BLOCK_HAVE_DATA) == 0);
    BOOST_CHECK_EQUAL(one_output_index->nTx, 0U);
    BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() == tip_before_one_output);

    // Pinned 0.16.4 rejects proof scripts shorter than 144 bytes. Keep the
    // 143-byte candidate otherwise unchanged and verify rejection both at
    // ConnectBlock and before ProcessNewBlock writes the body.
    CBlock short_hive_proof_block{template_result->block};
    CMutableTransaction short_proof_coinbase{*short_hive_proof_block.vtx.front()};
    auto& short_hive_proof_script{short_proof_coinbase.vout.front().scriptPubKey};
    BOOST_REQUIRE_GE(short_hive_proof_script.size(), 144U);
    short_hive_proof_script.resize(143);
    short_hive_proof_block.vtx.front() = MakeTransactionRef(std::move(short_proof_coinbase));
    short_hive_proof_block.hashMerkleRoot = BlockMerkleRoot(short_hive_proof_block);
    const auto short_proof_connect_state{TestBlockValidity(
        chainstate, short_hive_proof_block, /*check_pow=*/false,
        /*check_merkle_root=*/true)};
    BOOST_TEST_MESSAGE("BeeKeeper 143-byte Hive proof TestBlockValidity state: "
                       << short_proof_connect_state.ToString());
    BOOST_CHECK(!short_proof_connect_state.IsValid());
    BOOST_CHECK_EQUAL(short_proof_connect_state.GetRejectReason(), "bad-hive-proof");

    const auto tip_before_short_proof{chainstate.m_chain.Tip()->GetBlockHash()};
    bool short_proof_new_block{false};
    BlockValidationState short_proof_process_state;
    const bool short_proof_accepted{m_node.chainman->ProcessNewBlock(
        std::make_shared<const CBlock>(short_hive_proof_block),
        /*force_processing=*/true, /*min_pow_checked=*/true,
        &short_proof_new_block, &short_proof_process_state)};
    BOOST_TEST_MESSAGE("BeeKeeper 143-byte Hive proof ProcessNewBlock state: "
                       << short_proof_process_state.ToString()
                       << ", new_block=" << short_proof_new_block);
    BOOST_CHECK(!short_proof_accepted);
    BOOST_CHECK(!short_proof_new_block);
    BOOST_CHECK_EQUAL(short_proof_process_state.GetRejectReason(), "bad-hive-proof");
    const auto* short_proof_index{
        m_node.chainman->m_blockman.LookupBlockIndex(short_hive_proof_block.GetHash())};
    BOOST_REQUIRE(short_proof_index);
    BOOST_CHECK((short_proof_index->nStatus & BLOCK_HAVE_DATA) == 0);
    BOOST_CHECK_EQUAL(short_proof_index->nTx, 0U);
    BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() == tip_before_short_proof);

    // Hive classification is carried by the header nonce marker. Corrupt only
    // the second proof-prefix byte to prove the block gate still rejects a
    // Hive candidate whose coinbase script no longer starts OP_RETURN OP_BEE.
    CBlock invalid_prefix_hive_block{template_result->block};
    CMutableTransaction invalid_prefix_coinbase{*invalid_prefix_hive_block.vtx.front()};
    auto& invalid_prefix_script{invalid_prefix_coinbase.vout.front().scriptPubKey};
    BOOST_REQUIRE_GE(invalid_prefix_script.size(), 2U);
    BOOST_REQUIRE_EQUAL(invalid_prefix_script[0], OP_RETURN);
    invalid_prefix_script[1] = OP_0;
    invalid_prefix_hive_block.vtx.front() = MakeTransactionRef(std::move(invalid_prefix_coinbase));
    invalid_prefix_hive_block.hashMerkleRoot = BlockMerkleRoot(invalid_prefix_hive_block);
    BOOST_CHECK(IsMazaHiveBlock(invalid_prefix_hive_block, m_node.chainman->GetConsensus()));
    const auto invalid_prefix_connect_state{TestBlockValidity(
        chainstate, invalid_prefix_hive_block, /*check_pow=*/false,
        /*check_merkle_root=*/true)};
    BOOST_TEST_MESSAGE("BeeKeeper bad-prefix Hive proof TestBlockValidity state: "
                       << invalid_prefix_connect_state.ToString());
    BOOST_CHECK(!invalid_prefix_connect_state.IsValid());
    BOOST_CHECK_EQUAL(invalid_prefix_connect_state.GetRejectReason(), "bad-hive-proof");

    const auto tip_before_invalid_prefix{chainstate.m_chain.Tip()->GetBlockHash()};
    bool invalid_prefix_new_block{false};
    BlockValidationState invalid_prefix_process_state;
    const bool invalid_prefix_accepted{m_node.chainman->ProcessNewBlock(
        std::make_shared<const CBlock>(invalid_prefix_hive_block),
        /*force_processing=*/true, /*min_pow_checked=*/true,
        &invalid_prefix_new_block, &invalid_prefix_process_state)};
    BOOST_TEST_MESSAGE("BeeKeeper bad-prefix Hive proof ProcessNewBlock state: "
                       << invalid_prefix_process_state.ToString()
                       << ", new_block=" << invalid_prefix_new_block);
    BOOST_CHECK(!invalid_prefix_accepted);
    BOOST_CHECK(!invalid_prefix_new_block);
    BOOST_CHECK_EQUAL(invalid_prefix_process_state.GetRejectReason(), "bad-hive-proof");
    const auto* invalid_prefix_index{
        m_node.chainman->m_blockman.LookupBlockIndex(invalid_prefix_hive_block.GetHash())};
    BOOST_REQUIRE(invalid_prefix_index);
    BOOST_CHECK((invalid_prefix_index->nStatus & BLOCK_HAVE_DATA) == 0);
    BOOST_CHECK_EQUAL(invalid_prefix_index->nTx, 0U);
    BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() == tip_before_invalid_prefix);

    // Corrupt only byte 0 of the proof prefix; byte 1 remains OP_BEE and the
    // nonce marker keeps this on the Hive validation path.
    CBlock invalid_return_hive_block{template_result->block};
    CMutableTransaction invalid_return_coinbase{*invalid_return_hive_block.vtx.front()};
    auto& invalid_return_script{invalid_return_coinbase.vout.front().scriptPubKey};
    BOOST_REQUIRE_GE(invalid_return_script.size(), 2U);
    BOOST_REQUIRE_EQUAL(invalid_return_script[1], 0xbe);
    invalid_return_script[0] = OP_0;
    invalid_return_hive_block.vtx.front() = MakeTransactionRef(std::move(invalid_return_coinbase));
    invalid_return_hive_block.hashMerkleRoot = BlockMerkleRoot(invalid_return_hive_block);
    BOOST_CHECK(IsMazaHiveBlock(invalid_return_hive_block, m_node.chainman->GetConsensus()));
    const auto invalid_return_connect_state{TestBlockValidity(
        chainstate, invalid_return_hive_block, /*check_pow=*/false,
        /*check_merkle_root=*/true)};
    BOOST_TEST_MESSAGE("BeeKeeper bad-return Hive proof TestBlockValidity state: "
                       << invalid_return_connect_state.ToString());
    BOOST_CHECK(!invalid_return_connect_state.IsValid());
    BOOST_CHECK_EQUAL(invalid_return_connect_state.GetRejectReason(), "bad-hive-proof");

    const auto tip_before_invalid_return{chainstate.m_chain.Tip()->GetBlockHash()};
    bool invalid_return_new_block{false};
    BlockValidationState invalid_return_process_state;
    const bool invalid_return_accepted{m_node.chainman->ProcessNewBlock(
        std::make_shared<const CBlock>(invalid_return_hive_block),
        /*force_processing=*/true, /*min_pow_checked=*/true,
        &invalid_return_new_block, &invalid_return_process_state)};
    BOOST_TEST_MESSAGE("BeeKeeper bad-return Hive proof ProcessNewBlock state: "
                       << invalid_return_process_state.ToString()
                       << ", new_block=" << invalid_return_new_block);
    BOOST_CHECK(!invalid_return_accepted);
    BOOST_CHECK(!invalid_return_new_block);
    BOOST_CHECK_EQUAL(invalid_return_process_state.GetRejectReason(), "bad-hive-proof");
    const auto* invalid_return_index{
        m_node.chainman->m_blockman.LookupBlockIndex(invalid_return_hive_block.GetHash())};
    BOOST_REQUIRE(invalid_return_index);
    BOOST_CHECK((invalid_return_index->nStatus & BLOCK_HAVE_DATA) == 0);
    BOOST_CHECK_EQUAL(invalid_return_index->nTx, 0U);
    BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() == tip_before_invalid_return);

    // Keep the proof structurally decodable but alter a signature-body byte.
    // RecoverCompact masks header bits, so a header-only mutation is not a
    // reliable negative control.
    CBlock invalid_signature_hive_block{template_result->block};
    CMutableTransaction invalid_signature_coinbase{*invalid_signature_hive_block.vtx.front()};
    auto& invalid_signature_script{invalid_signature_coinbase.vout.front().scriptPubKey};
    BOOST_REQUIRE_GE(invalid_signature_script.size(), 144U);
    invalid_signature_script[143] ^= 0x01;
    const auto invalid_signature_decoded{maza::DecodeHiveProofScript(
        invalid_signature_script, static_cast<uint32_t>(chainstate.m_chain.Height() + 1),
        maza::HiveProofNetwork::REGTEST)};
    BOOST_REQUIRE(invalid_signature_decoded);
    const std::vector<unsigned char> invalid_compact_signature{
        invalid_signature_decoded->compact_signature.begin(),
        invalid_signature_decoded->compact_signature.end()};
    BOOST_CHECK_NE(maza::CheckBinding(*payout_script, maza::ChallengeHash(*challenge),
                                     invalid_compact_signature),
                   maza::Binding::ACCEPT);
    invalid_signature_hive_block.vtx.front() = MakeTransactionRef(std::move(invalid_signature_coinbase));
    invalid_signature_hive_block.hashMerkleRoot = BlockMerkleRoot(invalid_signature_hive_block);
    BOOST_CHECK(IsMazaHiveBlock(invalid_signature_hive_block,
                                m_node.chainman->GetConsensus()));
    const auto invalid_signature_connect_state{TestBlockValidity(
        chainstate, invalid_signature_hive_block, /*check_pow=*/false,
        /*check_merkle_root=*/true)};
    BOOST_TEST_MESSAGE("BeeKeeper invalid-signature Hive proof TestBlockValidity state: "
                       << invalid_signature_connect_state.ToString());
    BOOST_CHECK(!invalid_signature_connect_state.IsValid());
    BOOST_CHECK_EQUAL(invalid_signature_connect_state.GetRejectReason(), "bad-hive-proof");

    const auto tip_before_invalid_signature{chainstate.m_chain.Tip()->GetBlockHash()};
    bool invalid_signature_new_block{false};
    BlockValidationState invalid_signature_process_state;
    const bool invalid_signature_accepted{m_node.chainman->ProcessNewBlock(
        std::make_shared<const CBlock>(invalid_signature_hive_block),
        /*force_processing=*/true, /*min_pow_checked=*/true,
        &invalid_signature_new_block, &invalid_signature_process_state)};
    BOOST_TEST_MESSAGE("BeeKeeper invalid-signature Hive proof ProcessNewBlock state: "
                       << invalid_signature_process_state.ToString()
                       << ", new_block=" << invalid_signature_new_block);
    BOOST_CHECK(!invalid_signature_accepted);
    BOOST_CHECK(!invalid_signature_new_block);
    BOOST_CHECK_EQUAL(invalid_signature_process_state.GetRejectReason(), "bad-hive-proof");
    const auto* invalid_signature_index{
        m_node.chainman->m_blockman.LookupBlockIndex(invalid_signature_hive_block.GetHash())};
    BOOST_REQUIRE(invalid_signature_index);
    BOOST_CHECK((invalid_signature_index->nStatus & BLOCK_HAVE_DATA) == 0);
    BOOST_CHECK_EQUAL(invalid_signature_index->nTx, 0U);
    BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() == tip_before_invalid_signature);

    // Preserve the valid compact signature but change one byte of its
    // P2PKH payout key-hash. Recovery must succeed, then fail key binding.
    CBlock wrong_key_hive_block{template_result->block};
    CMutableTransaction wrong_key_coinbase{*wrong_key_hive_block.vtx.front()};
    auto& wrong_key_payout{wrong_key_coinbase.vout[1].scriptPubKey};
    std::vector<std::vector<unsigned char>> wrong_key_solutions;
    BOOST_REQUIRE_EQUAL(Solver(wrong_key_payout, wrong_key_solutions), TxoutType::PUBKEYHASH);
    BOOST_REQUIRE_GE(wrong_key_payout.size(), 25U);
    wrong_key_payout[3] ^= 0x01;
    BOOST_CHECK_EQUAL(Solver(wrong_key_payout, wrong_key_solutions), TxoutType::PUBKEYHASH);
    BOOST_CHECK_EQUAL(maza::CheckBinding(wrong_key_payout, maza::ChallengeHash(*challenge),
                                        compact_signature),
                      maza::Binding::KEY_MISMATCH);
    wrong_key_hive_block.vtx.front() = MakeTransactionRef(std::move(wrong_key_coinbase));
    wrong_key_hive_block.hashMerkleRoot = BlockMerkleRoot(wrong_key_hive_block);
    BOOST_CHECK(IsMazaHiveBlock(wrong_key_hive_block, m_node.chainman->GetConsensus()));
    const auto wrong_key_connect_state{TestBlockValidity(
        chainstate, wrong_key_hive_block, /*check_pow=*/false,
        /*check_merkle_root=*/true)};
    BOOST_TEST_MESSAGE("BeeKeeper wrong-key Hive proof TestBlockValidity state: "
                       << wrong_key_connect_state.ToString());
    BOOST_CHECK(!wrong_key_connect_state.IsValid());
    BOOST_CHECK_EQUAL(wrong_key_connect_state.GetRejectReason(), "bad-hive-proof");

    const auto tip_before_wrong_key{chainstate.m_chain.Tip()->GetBlockHash()};
    bool wrong_key_new_block{false};
    BlockValidationState wrong_key_process_state;
    const bool wrong_key_accepted{m_node.chainman->ProcessNewBlock(
        std::make_shared<const CBlock>(wrong_key_hive_block),
        /*force_processing=*/true, /*min_pow_checked=*/true,
        &wrong_key_new_block, &wrong_key_process_state)};
    BOOST_TEST_MESSAGE("BeeKeeper wrong-key Hive proof ProcessNewBlock state: "
                       << wrong_key_process_state.ToString()
                       << ", new_block=" << wrong_key_new_block);
    BOOST_CHECK(!wrong_key_accepted);
    BOOST_CHECK(!wrong_key_new_block);
    BOOST_CHECK_EQUAL(wrong_key_process_state.GetRejectReason(), "bad-hive-proof");
    const auto* wrong_key_index{
        m_node.chainman->m_blockman.LookupBlockIndex(wrong_key_hive_block.GetHash())};
    BOOST_REQUIRE(wrong_key_index);
    BOOST_CHECK((wrong_key_index->nStatus & BLOCK_HAVE_DATA) == 0);
    BOOST_CHECK_EQUAL(wrong_key_index->nTx, 0U);
    BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() == tip_before_wrong_key);

    // Preserve the valid signature but wrap the committed payout key hash in
    // P2SH. Legacy CheckHiveProof accepts only a CKeyID honey destination.
    CBlock p2sh_hive_block{template_result->block};
    CMutableTransaction p2sh_coinbase{*p2sh_hive_block.vtx.front()};
    auto& p2sh_payout{p2sh_coinbase.vout[1].scriptPubKey};
    const auto p2sh_hash{Hash160(*payout_script)};
    p2sh_payout = CScript() << OP_HASH160 << p2sh_hash << OP_EQUAL;
    std::vector<std::vector<unsigned char>> p2sh_solutions;
    BOOST_REQUIRE_EQUAL(Solver(p2sh_payout, p2sh_solutions), TxoutType::SCRIPTHASH);
    BOOST_CHECK_EQUAL(maza::CheckBinding(p2sh_payout, maza::ChallengeHash(*challenge),
                                        compact_signature),
                      maza::Binding::NOT_KEY_ID);
    p2sh_hive_block.vtx.front() = MakeTransactionRef(std::move(p2sh_coinbase));
    p2sh_hive_block.hashMerkleRoot = BlockMerkleRoot(p2sh_hive_block);
    BOOST_CHECK(IsMazaHiveBlock(p2sh_hive_block, m_node.chainman->GetConsensus()));
    const auto p2sh_connect_state{TestBlockValidity(
        chainstate, p2sh_hive_block, /*check_pow=*/false,
        /*check_merkle_root=*/true)};
    BOOST_TEST_MESSAGE("BeeKeeper P2SH Hive proof TestBlockValidity state: "
                       << p2sh_connect_state.ToString());
    BOOST_CHECK(!p2sh_connect_state.IsValid());
    BOOST_CHECK_EQUAL(p2sh_connect_state.GetRejectReason(), "bad-hive-proof");

    const auto tip_before_p2sh{chainstate.m_chain.Tip()->GetBlockHash()};
    bool p2sh_new_block{false};
    BlockValidationState p2sh_process_state;
    const bool p2sh_accepted{m_node.chainman->ProcessNewBlock(
        std::make_shared<const CBlock>(p2sh_hive_block),
        /*force_processing=*/true, /*min_pow_checked=*/true,
        &p2sh_new_block, &p2sh_process_state)};
    BOOST_TEST_MESSAGE("BeeKeeper P2SH Hive proof ProcessNewBlock state: "
                       << p2sh_process_state.ToString()
                       << ", new_block=" << p2sh_new_block);
    BOOST_CHECK(!p2sh_accepted);
    BOOST_CHECK(!p2sh_new_block);
    BOOST_CHECK_EQUAL(p2sh_process_state.GetRejectReason(), "bad-hive-proof");
    const auto* p2sh_index{
        m_node.chainman->m_blockman.LookupBlockIndex(p2sh_hive_block.GetHash())};
    BOOST_REQUIRE(p2sh_index);
    BOOST_CHECK((p2sh_index->nStatus & BLOCK_HAVE_DATA) == 0);
    BOOST_CHECK_EQUAL(p2sh_index->nTx, 0U);
    BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() == tip_before_p2sh);

    // Preserve the same key hash and valid signature, but encode the payout as
    // native P2WPKH. The legacy honey gate still requires a CKeyID destination.
    std::vector<std::vector<unsigned char>> witness_source_solutions;
    BOOST_REQUIRE_EQUAL(Solver(*payout_script, witness_source_solutions), TxoutType::PUBKEYHASH);
    BOOST_REQUIRE_GE(payout_script->size(), 25U);
    std::vector<unsigned char> witness_key_hash(payout_script->begin() + 3, payout_script->begin() + 23);
    CScript witness_payout;
    witness_payout << OP_0 << witness_key_hash;
    std::vector<std::vector<unsigned char>> witness_solutions;
    BOOST_REQUIRE_EQUAL(Solver(witness_payout, witness_solutions), TxoutType::WITNESS_V0_KEYHASH);
    BOOST_CHECK_EQUAL(maza::CheckBinding(witness_payout, maza::ChallengeHash(*challenge),
                                        compact_signature),
                      maza::Binding::NOT_KEY_ID);
    CBlock witness_hive_block{template_result->block};
    CMutableTransaction witness_coinbase{*witness_hive_block.vtx.front()};
    witness_coinbase.vout[1].scriptPubKey = witness_payout;
    witness_hive_block.vtx.front() = MakeTransactionRef(std::move(witness_coinbase));
    witness_hive_block.hashMerkleRoot = BlockMerkleRoot(witness_hive_block);
    BOOST_CHECK(IsMazaHiveBlock(witness_hive_block, m_node.chainman->GetConsensus()));
    const auto witness_connect_state{TestBlockValidity(
        chainstate, witness_hive_block, /*check_pow=*/false,
        /*check_merkle_root=*/true)};
    BOOST_TEST_MESSAGE("BeeKeeper native-witness Hive proof TestBlockValidity state: "
                       << witness_connect_state.ToString());
    BOOST_CHECK(!witness_connect_state.IsValid());
    BOOST_CHECK_EQUAL(witness_connect_state.GetRejectReason(), "bad-hive-proof");

    const auto tip_before_witness{chainstate.m_chain.Tip()->GetBlockHash()};
    bool witness_new_block{false};
    BlockValidationState witness_process_state;
    const bool witness_accepted{m_node.chainman->ProcessNewBlock(
        std::make_shared<const CBlock>(witness_hive_block),
        /*force_processing=*/true, /*min_pow_checked=*/true,
        &witness_new_block, &witness_process_state)};
    BOOST_TEST_MESSAGE("BeeKeeper native-witness Hive proof ProcessNewBlock state: "
                       << witness_process_state.ToString()
                       << ", new_block=" << witness_new_block);
    BOOST_CHECK(!witness_accepted);
    BOOST_CHECK(!witness_new_block);
    BOOST_CHECK_EQUAL(witness_process_state.GetRejectReason(), "bad-hive-proof");
    const auto* witness_index{
        m_node.chainman->m_blockman.LookupBlockIndex(witness_hive_block.GetHash())};
    BOOST_REQUIRE(witness_index);
    BOOST_CHECK((witness_index->nStatus & BLOCK_HAVE_DATA) == 0);
    BOOST_CHECK_EQUAL(witness_index->nTx, 0U);
    BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() == tip_before_witness);

    // Wrap the same valid native P2WPKH redeem script in P2SH. This remains a
    // script-hash destination, not the legacy CKeyID honey destination.
    const auto wrapped_witness_hash{Hash160(witness_payout)};
    CScript wrapped_witness_payout;
    wrapped_witness_payout << OP_HASH160 << wrapped_witness_hash << OP_EQUAL;
    std::vector<std::vector<unsigned char>> wrapped_witness_solutions;
    BOOST_REQUIRE_EQUAL(Solver(wrapped_witness_payout, wrapped_witness_solutions), TxoutType::SCRIPTHASH);
    BOOST_CHECK_EQUAL(Solver(witness_payout, witness_solutions), TxoutType::WITNESS_V0_KEYHASH);
    BOOST_CHECK_EQUAL(maza::CheckBinding(wrapped_witness_payout, maza::ChallengeHash(*challenge),
                                        compact_signature),
                      maza::Binding::NOT_KEY_ID);
    CBlock wrapped_witness_hive_block{template_result->block};
    CMutableTransaction wrapped_witness_coinbase{*wrapped_witness_hive_block.vtx.front()};
    wrapped_witness_coinbase.vout[1].scriptPubKey = wrapped_witness_payout;
    wrapped_witness_hive_block.vtx.front() = MakeTransactionRef(std::move(wrapped_witness_coinbase));
    wrapped_witness_hive_block.hashMerkleRoot = BlockMerkleRoot(wrapped_witness_hive_block);
    BOOST_CHECK(IsMazaHiveBlock(wrapped_witness_hive_block, m_node.chainman->GetConsensus()));
    const auto wrapped_witness_connect_state{TestBlockValidity(
        chainstate, wrapped_witness_hive_block, /*check_pow=*/false,
        /*check_merkle_root=*/true)};
    BOOST_TEST_MESSAGE("BeeKeeper wrapped-witness Hive proof TestBlockValidity state: "
                       << wrapped_witness_connect_state.ToString());
    BOOST_CHECK(!wrapped_witness_connect_state.IsValid());
    BOOST_CHECK_EQUAL(wrapped_witness_connect_state.GetRejectReason(), "bad-hive-proof");

    const auto tip_before_wrapped_witness{chainstate.m_chain.Tip()->GetBlockHash()};
    bool wrapped_witness_new_block{false};
    BlockValidationState wrapped_witness_process_state;
    const bool wrapped_witness_accepted{m_node.chainman->ProcessNewBlock(
        std::make_shared<const CBlock>(wrapped_witness_hive_block),
        /*force_processing=*/true, /*min_pow_checked=*/true,
        &wrapped_witness_new_block, &wrapped_witness_process_state)};
    BOOST_TEST_MESSAGE("BeeKeeper wrapped-witness Hive proof ProcessNewBlock state: "
                       << wrapped_witness_process_state.ToString()
                       << ", new_block=" << wrapped_witness_new_block);
    BOOST_CHECK(!wrapped_witness_accepted);
    BOOST_CHECK(!wrapped_witness_new_block);
    BOOST_CHECK_EQUAL(wrapped_witness_process_state.GetRejectReason(), "bad-hive-proof");
    const auto* wrapped_witness_index{
        m_node.chainman->m_blockman.LookupBlockIndex(wrapped_witness_hive_block.GetHash())};
    BOOST_REQUIRE(wrapped_witness_index);
    BOOST_CHECK((wrapped_witness_index->nStatus & BLOCK_HAVE_DATA) == 0);
    BOOST_CHECK_EQUAL(wrapped_witness_index->nTx, 0U);
    BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() == tip_before_wrapped_witness);

    // Legacy ExtractDestination maps bare P2PK to the same CKeyID as its
    // P2PKH form. Preserve that supported destination through the live gate.
    CPubKey recovered_honey_key;
    BOOST_REQUIRE(recovered_honey_key.RecoverCompact(maza::ChallengeHash(*challenge),
                                                     compact_signature));
    CScript p2pk_payout{GetScriptForRawPubKey(recovered_honey_key)};
    std::vector<std::vector<unsigned char>> p2pk_solutions;
    BOOST_REQUIRE_EQUAL(Solver(p2pk_payout, p2pk_solutions), TxoutType::PUBKEY);
    BOOST_CHECK_EQUAL(maza::CheckBinding(p2pk_payout, maza::ChallengeHash(*challenge),
                                        compact_signature),
                      maza::Binding::ACCEPT);
    BOOST_CHECK(maza::MatchesBctHoney(p2pk_payout, persisted_bct_output->scriptPubKey,
                                      creation_script));
    CBlock p2pk_hive_block{template_result->block};
    CMutableTransaction p2pk_coinbase{*p2pk_hive_block.vtx.front()};
    p2pk_coinbase.vout[1].scriptPubKey = p2pk_payout;
    p2pk_hive_block.vtx.front() = MakeTransactionRef(std::move(p2pk_coinbase));
    p2pk_hive_block.hashMerkleRoot = BlockMerkleRoot(p2pk_hive_block);
    BOOST_CHECK(IsMazaHiveBlock(p2pk_hive_block, m_node.chainman->GetConsensus()));
    const auto p2pk_connect_state{TestBlockValidity(
        chainstate, p2pk_hive_block, /*check_pow=*/false,
        /*check_merkle_root=*/true)};
    BOOST_TEST_MESSAGE("BeeKeeper P2PK Hive proof TestBlockValidity state: "
                       << p2pk_connect_state.ToString());
    BOOST_CHECK(p2pk_connect_state.IsValid());

    // Submit the wallet's unmodified P2PKH Hive template through the real
    // block path before admitting any equal-work sibling.
    std::vector<std::vector<unsigned char>> template_payout_solutions;
    BOOST_REQUIRE_EQUAL(
        Solver(template_result->block.vtx.front()->vout[1].scriptPubKey,
               template_payout_solutions),
        TxoutType::PUBKEYHASH);
    const auto tip_before_template{chainstate.m_chain.Tip()->GetBlockHash()};
    BOOST_CHECK(tip_before_template == template_result->block.hashPrevBlock);
    BOOST_CHECK(!m_node.chainman->m_blockman.LookupBlockIndex(template_result->block.GetHash()));
    bool template_new_block{false};
    BlockValidationState template_process_state;
    const bool template_process_accepted{m_node.chainman->ProcessNewBlock(
        std::make_shared<const CBlock>(template_result->block),
        /*force_processing=*/true, /*min_pow_checked=*/true,
        &template_new_block, &template_process_state)};
    BOOST_TEST_MESSAGE("BeeKeeper wallet P2PKH Hive template ProcessNewBlock state: "
                       << template_process_state.ToString()
                       << ", new_block=" << template_new_block);
    BOOST_CHECK(template_process_accepted);
    BOOST_CHECK(template_new_block);
    BOOST_CHECK(template_process_state.IsValid());
    const auto* template_index{
        m_node.chainman->m_blockman.LookupBlockIndex(template_result->block.GetHash())};
    BOOST_REQUIRE(template_index);
    BOOST_CHECK((template_index->nStatus & BLOCK_HAVE_DATA) != 0);
    BOOST_CHECK_EQUAL(template_index->nTx, template_result->block.vtx.size());
    BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() == template_result->block.GetHash());

    bool unflagged_new_block{false};
    const auto tip_before_unflagged{chainstate.m_chain.Tip()->GetBlockHash()};
    BlockValidationState unflagged_process_state;
    const bool unflagged_contribution_accepted{m_node.chainman->ProcessNewBlock(
        std::make_shared<const CBlock>(unflagged_contribution_block),
        /*force_processing=*/true, /*min_pow_checked=*/true,
        &unflagged_new_block, &unflagged_process_state)};
    BOOST_TEST_MESSAGE("BeeKeeper no-contribution flag accepted by ProcessNewBlock: "
                       << unflagged_process_state.ToString()
                       << ", new_block=" << unflagged_new_block);
    BOOST_CHECK(unflagged_contribution_accepted);
    BOOST_CHECK(unflagged_new_block);
    BOOST_CHECK(unflagged_process_state.IsValid());
    const auto* unflagged_index{
        m_node.chainman->m_blockman.LookupBlockIndex(unflagged_contribution_block.GetHash())};
    BOOST_REQUIRE(unflagged_index);
    BOOST_CHECK((unflagged_index->nStatus & BLOCK_HAVE_DATA) != 0);
    BOOST_CHECK_EQUAL(unflagged_index->nTx, unflagged_contribution_block.vtx.size());
    BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() == tip_before_unflagged);

    // Accept the P2PK candidate as a same-work sibling and prove its body is
    // stored. Do not infer active-chain selection from equal-work admission.
    const auto tip_before_p2pk{chainstate.m_chain.Tip()->GetBlockHash()};
    bool p2pk_new_block{false};
    BlockValidationState p2pk_process_state;
    const bool p2pk_accepted{m_node.chainman->ProcessNewBlock(
        std::make_shared<const CBlock>(p2pk_hive_block),
        /*force_processing=*/true, /*min_pow_checked=*/true,
        &p2pk_new_block, &p2pk_process_state)};
    BOOST_TEST_MESSAGE("BeeKeeper P2PK Hive proof ProcessNewBlock state: "
                       << p2pk_process_state.ToString()
                       << ", new_block=" << p2pk_new_block);
    BOOST_CHECK(p2pk_accepted);
    BOOST_CHECK(p2pk_new_block);
    BOOST_CHECK(p2pk_process_state.IsValid());
    const auto* p2pk_index{
        m_node.chainman->m_blockman.LookupBlockIndex(p2pk_hive_block.GetHash())};
    BOOST_REQUIRE(p2pk_index);
    BOOST_CHECK((p2pk_index->nStatus & BLOCK_HAVE_DATA) != 0);
    BOOST_CHECK_EQUAL(p2pk_index->nTx, p2pk_hive_block.vtx.size());
    BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() == tip_before_p2pk);

    // The pinned legacy proof gate binds the honey key, not a positive payout
    // amount. Submit the zero-value sibling through normal block admission and
    // verify that the body is retained even though its active-chain choice is
    // independent of this equal-work candidate.
    BOOST_CHECK_EQUAL(zero_honey_block.vtx.front()->vout[1].nValue, 0);
    BOOST_CHECK(!m_node.chainman->m_blockman.LookupBlockIndex(zero_honey_block.GetHash()));
    bool zero_honey_new_block{false};
    BlockValidationState zero_honey_process_state;
    const bool zero_honey_accepted{m_node.chainman->ProcessNewBlock(
        std::make_shared<const CBlock>(zero_honey_block),
        /*force_processing=*/true, /*min_pow_checked=*/true,
        &zero_honey_new_block, &zero_honey_process_state)};
    BOOST_TEST_MESSAGE("BeeKeeper zero-value honey ProcessNewBlock state: "
                       << zero_honey_process_state.ToString()
                       << ", new_block=" << zero_honey_new_block);
    BOOST_CHECK(zero_honey_accepted);
    BOOST_CHECK(zero_honey_new_block);
    BOOST_CHECK(zero_honey_process_state.IsValid());
    const auto* zero_honey_index{
        m_node.chainman->m_blockman.LookupBlockIndex(zero_honey_block.GetHash())};
    BOOST_REQUIRE(zero_honey_index);
    BOOST_CHECK((zero_honey_index->nStatus & BLOCK_HAVE_DATA) != 0);
    BOOST_CHECK_EQUAL(zero_honey_index->nTx, zero_honey_block.vtx.size());

    // A freshly confirmed wallet BCT has a real txid, matching honey key, a
    // valid signed proof, in-range bee nonce and passing selection, but is too
    // young for the candidate block. Assemble without the template's early
    // validity check so the live block gate must reject it for age.
    CWalletTx& immature_bct{AddTxWithRecipients({
        CRecipient{CNoDestination{}, BCT_AMOUNT - contribution_amount, false, *bct_script},
        CRecipient{CNoDestination{}, contribution_amount, false, donation_script},
    }, /*change_pos=*/2)};
    BOOST_REQUIRE_GE(immature_bct.GetTx()->vout.size(), 2U);
    const auto* immature_confirmed{std::get_if<TxStateConfirmed>(&immature_bct.m_state)};
    BOOST_REQUIRE(immature_confirmed);
    const uint32_t immature_bct_confirmation_height{
        static_cast<uint32_t>(immature_confirmed->confirmed_block_height)};
    const std::string immature_bct_txid{immature_bct.GetHash().ToString()};
    const uint32_t immature_bct_candidate_height{
        static_cast<uint32_t>(chainstate.m_chain.Height() + 1)};
    BOOST_CHECK(immature_bct_candidate_height - immature_bct_confirmation_height <
                static_cast<uint32_t>(hive.bee_gestation_blocks));
    const auto immature_challenge{maza::HiveChallenge(*chainstate.m_chain.Tip())};
    BOOST_REQUIRE(immature_challenge);
    const auto& consensus{chainstate.m_chainman.GetParams().GetConsensus()};
    const auto& hive_params{consensus.maza.hive_gate};
    const maza::BeeCostParams immature_cost_params{
        hive_params.bee_min_difficulty, hive_params.bee_halving_interval,
        hive_params.bee_cost_factor, hive_params.bee_min_cost};
    const CAmount immature_bct_value{
        immature_bct.GetTx()->vout[0].nValue + immature_bct.GetTx()->vout[1].nValue};
    const auto immature_bee_count{maza::CheckBeeCount(
        {static_cast<int>(immature_bct_confirmation_height), immature_bct_value},
        /*nonce=*/0, immature_cost_params)};
    BOOST_CHECK(immature_bee_count.status == maza::BeeCountStatus::ACCEPT);
    BOOST_REQUIRE_GT(immature_bee_count.count, 0U);

    node::BlockCreateOptions immature_options;
    immature_options.use_mempool = false;
    immature_options.test_block_validity = false;
    node::BlockAssembler immature_assembler{chainstate, /*mempool=*/nullptr,
                                            immature_options};
    const auto initial_immature_scripts{wallet->CreateHiveMiningScripts(
        *destination, /*bee_nonce=*/0, immature_bct_confirmation_height,
        /*community_contribution=*/true, immature_bct_txid, *immature_challenge)};
    BOOST_REQUIRE(initial_immature_scripts);
    const auto initial_immature_template{immature_assembler.CreateNewBlock(
        initial_immature_scripts->first, initial_immature_scripts->second)};
    BOOST_REQUIRE(initial_immature_template);
    uint32_t immature_bee_nonce{0};
    while (immature_bee_nonce < immature_bee_count.count &&
           !maza::BeeSelectionPass(
               maza::BeeSelectionHash(*immature_challenge, immature_bct_txid,
                                      immature_bee_nonce),
               initial_immature_template->block.nBits)) {
        ++immature_bee_nonce;
    }
    BOOST_REQUIRE_LT(immature_bee_nonce, immature_bee_count.count);
    const auto immature_scripts{wallet->CreateHiveMiningScripts(
        *destination, immature_bee_nonce, immature_bct_confirmation_height,
        /*community_contribution=*/true, immature_bct_txid, *immature_challenge)};
    BOOST_REQUIRE(immature_scripts);
    const auto immature_template{immature_assembler.CreateNewBlock(
        immature_scripts->first, immature_scripts->second)};
    BOOST_REQUIRE(immature_template);
    CBlock immature_bct_block{immature_template->block};
    immature_bct_block.hashMerkleRoot = BlockMerkleRoot(immature_bct_block);
    const auto immature_proof{maza::DecodeHiveProofScript(
        immature_bct_block.vtx.front()->vout.front().scriptPubKey,
        immature_bct_candidate_height, maza::HiveProofNetwork::REGTEST)};
    BOOST_REQUIRE(immature_proof);
    BOOST_CHECK_EQUAL(immature_proof->claimed_bct_height,
                      immature_bct_confirmation_height);
    BOOST_CHECK_EQUAL(immature_proof->bct_txid_text, immature_bct_txid);
    BOOST_CHECK(maza::BeeSelectionPass(
        maza::BeeSelectionHash(*immature_challenge, immature_bct_txid,
                               immature_proof->bee_nonce),
        immature_bct_block.nBits));
    const auto immature_count_check{maza::CheckBeeCount(
        {static_cast<int>(immature_bct_confirmation_height), immature_bct_value},
        immature_proof->bee_nonce, immature_cost_params)};
    BOOST_CHECK(immature_count_check.status == maza::BeeCountStatus::ACCEPT);
    const std::vector<unsigned char> immature_signature{
        immature_proof->compact_signature.begin(), immature_proof->compact_signature.end()};
    BOOST_CHECK_EQUAL(maza::CheckBinding(
                          *payout_script, maza::ChallengeHash(*immature_challenge),
                          immature_signature),
                      maza::Binding::ACCEPT);

    const auto tip_before_immature_bct{chainstate.m_chain.Tip()->GetBlockHash()};
    const auto immature_bct_connect_state{TestBlockValidity(
        chainstate, immature_bct_block, /*check_pow=*/false,
        /*check_merkle_root=*/true)};
    BOOST_TEST_MESSAGE("MazaHiveImmatureBctAge TestBlockValidity state: "
                       << immature_bct_connect_state.ToString());
    BOOST_CHECK(!immature_bct_connect_state.IsValid());
    BOOST_CHECK_EQUAL(immature_bct_connect_state.GetRejectReason(), "bad-hive-proof");
    BOOST_CHECK(immature_bct_connect_state.ToString().find("bad-bee-age") !=
                std::string::npos);
    bool immature_bct_new_block{true};
    BlockValidationState immature_bct_process_state;
    const bool immature_bct_accepted{m_node.chainman->ProcessNewBlock(
        std::make_shared<const CBlock>(immature_bct_block),
        /*force_processing=*/true, /*min_pow_checked=*/true,
        &immature_bct_new_block, &immature_bct_process_state)};
    BOOST_TEST_MESSAGE("MazaHiveImmatureBctAge ProcessNewBlock state: "
                       << immature_bct_process_state.ToString());
    BOOST_CHECK(!immature_bct_accepted);
    BOOST_CHECK(!immature_bct_new_block);
    BOOST_CHECK_EQUAL(immature_bct_process_state.GetRejectReason(), "bad-hive-proof");
    BOOST_CHECK(immature_bct_process_state.ToString().find("bad-bee-age") !=
                std::string::npos);
    const auto* immature_bct_index{
        m_node.chainman->m_blockman.LookupBlockIndex(immature_bct_block.GetHash())};
    BOOST_REQUIRE(immature_bct_index);
    BOOST_CHECK((immature_bct_index->nStatus & BLOCK_HAVE_DATA) == 0);
    BOOST_CHECK_EQUAL(immature_bct_index->nTx, 0U);
    BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() == tip_before_immature_bct);

    // The next legacy proof check binds the claimed honey destination to the
    // confirmed BCT. Keep the mature BCT, txid, height, contribution, signature,
    // selection, and bee count valid; only the signed payout key is different.
    const auto wrong_bct_honey_destination{
        wallet->GetNewDestination(OutputType::LEGACY, "hive-wrong-bct-honey")};
    BOOST_REQUIRE(wrong_bct_honey_destination);
    const auto wrong_bct_honey_payout{
        wallet->GetHivePayoutScript(*wrong_bct_honey_destination)};
    BOOST_REQUIRE(wrong_bct_honey_payout);
    BOOST_CHECK(maza::MatchesBctHoney(
        *payout_script, bct.GetTx()->vout[0].scriptPubKey, creation_script));
    BOOST_CHECK(!maza::MatchesBctHoney(
        *wrong_bct_honey_payout, bct.GetTx()->vout[0].scriptPubKey, creation_script));
    const auto wrong_bct_honey_challenge{maza::HiveChallenge(*chainstate.m_chain.Tip())};
    BOOST_REQUIRE(wrong_bct_honey_challenge);
    const CAmount mature_bct_effective_value{
        bct.GetTx()->vout[0].nValue + bct.GetTx()->vout[1].nValue};
    const auto mature_bct_bee_count{maza::CheckBeeCount(
        {static_cast<int>(bct_height), mature_bct_effective_value},
        /*nonce=*/0, immature_cost_params)};
    BOOST_CHECK(mature_bct_bee_count.status == maza::BeeCountStatus::ACCEPT);
    BOOST_REQUIRE_GT(mature_bct_bee_count.count, 0U);
    node::BlockAssembler wrong_bct_honey_assembler{
        chainstate, /*mempool=*/nullptr, immature_options};
    const auto initial_wrong_bct_honey_scripts{wallet->CreateHiveMiningScripts(
        *wrong_bct_honey_destination, /*bee_nonce=*/0, bct_height,
        /*community_contribution=*/true, bct_txid, *wrong_bct_honey_challenge)};
    BOOST_REQUIRE(initial_wrong_bct_honey_scripts);
    const auto initial_wrong_bct_honey_template{wrong_bct_honey_assembler.CreateNewBlock(
        initial_wrong_bct_honey_scripts->first, initial_wrong_bct_honey_scripts->second)};
    BOOST_REQUIRE(initial_wrong_bct_honey_template);
    uint32_t wrong_bct_honey_nonce{0};
    while (wrong_bct_honey_nonce < mature_bct_bee_count.count &&
           !maza::BeeSelectionPass(
               maza::BeeSelectionHash(*wrong_bct_honey_challenge, bct_txid,
                                      wrong_bct_honey_nonce),
               initial_wrong_bct_honey_template->block.nBits)) {
        ++wrong_bct_honey_nonce;
    }
    BOOST_REQUIRE_LT(wrong_bct_honey_nonce, mature_bct_bee_count.count);
    const auto wrong_bct_honey_scripts{wallet->CreateHiveMiningScripts(
        *wrong_bct_honey_destination, wrong_bct_honey_nonce, bct_height,
        /*community_contribution=*/true, bct_txid, *wrong_bct_honey_challenge)};
    BOOST_REQUIRE(wrong_bct_honey_scripts);
    const auto wrong_bct_honey_template{wrong_bct_honey_assembler.CreateNewBlock(
        wrong_bct_honey_scripts->first, wrong_bct_honey_scripts->second)};
    BOOST_REQUIRE(wrong_bct_honey_template);
    CBlock wrong_bct_honey_block{wrong_bct_honey_template->block};
    wrong_bct_honey_block.hashMerkleRoot = BlockMerkleRoot(wrong_bct_honey_block);
    const uint32_t wrong_bct_honey_candidate_height{
        static_cast<uint32_t>(chainstate.m_chain.Height() + 1)};
    BOOST_CHECK(wrong_bct_honey_candidate_height - bct_height >=
                static_cast<uint32_t>(hive.bee_gestation_blocks));
    BOOST_CHECK(wrong_bct_honey_candidate_height - bct_height <=
                static_cast<uint32_t>(hive.bee_gestation_blocks + hive.bee_lifespan_blocks));
    const auto wrong_bct_honey_proof{maza::DecodeHiveProofScript(
        wrong_bct_honey_block.vtx.front()->vout.front().scriptPubKey,
        wrong_bct_honey_candidate_height, maza::HiveProofNetwork::REGTEST)};
    BOOST_REQUIRE(wrong_bct_honey_proof);
    BOOST_CHECK_EQUAL(wrong_bct_honey_proof->claimed_bct_height, bct_height);
    BOOST_CHECK_EQUAL(wrong_bct_honey_proof->bct_txid_text, bct_txid);
    BOOST_CHECK(maza::BeeSelectionPass(
        maza::BeeSelectionHash(*wrong_bct_honey_challenge, bct_txid,
                               wrong_bct_honey_proof->bee_nonce),
        wrong_bct_honey_block.nBits));
    const auto wrong_bct_honey_count_check{maza::CheckBeeCount(
        {static_cast<int>(bct_height), mature_bct_effective_value},
        wrong_bct_honey_proof->bee_nonce, immature_cost_params)};
    BOOST_CHECK(wrong_bct_honey_count_check.status == maza::BeeCountStatus::ACCEPT);
    const std::vector<unsigned char> wrong_bct_honey_signature{
        wrong_bct_honey_proof->compact_signature.begin(),
        wrong_bct_honey_proof->compact_signature.end()};
    BOOST_CHECK_EQUAL(maza::CheckBinding(
                          *wrong_bct_honey_payout,
                          maza::ChallengeHash(*wrong_bct_honey_challenge),
                          wrong_bct_honey_signature),
                      maza::Binding::ACCEPT);

    const auto tip_before_wrong_bct_honey{chainstate.m_chain.Tip()->GetBlockHash()};
    const auto wrong_bct_honey_connect_state{TestBlockValidity(
        chainstate, wrong_bct_honey_block, /*check_pow=*/false,
        /*check_merkle_root=*/true)};
    BOOST_TEST_MESSAGE("MazaHiveWrongBctHoney TestBlockValidity state: "
                       << wrong_bct_honey_connect_state.ToString());
    BOOST_CHECK(!wrong_bct_honey_connect_state.IsValid());
    BOOST_CHECK_EQUAL(wrong_bct_honey_connect_state.GetRejectReason(), "bad-hive-proof");
    BOOST_CHECK(wrong_bct_honey_connect_state.ToString().find("wrong-bct-honey") !=
                std::string::npos);
    bool wrong_bct_honey_new_block{true};
    BlockValidationState wrong_bct_honey_process_state;
    const bool wrong_bct_honey_accepted{m_node.chainman->ProcessNewBlock(
        std::make_shared<const CBlock>(wrong_bct_honey_block),
        /*force_processing=*/true, /*min_pow_checked=*/true,
        &wrong_bct_honey_new_block, &wrong_bct_honey_process_state)};
    BOOST_TEST_MESSAGE("MazaHiveWrongBctHoney ProcessNewBlock state: "
                       << wrong_bct_honey_process_state.ToString());
    BOOST_CHECK(!wrong_bct_honey_accepted);
    BOOST_CHECK(!wrong_bct_honey_new_block);
    BOOST_CHECK_EQUAL(wrong_bct_honey_process_state.GetRejectReason(), "bad-hive-proof");
    BOOST_CHECK(wrong_bct_honey_process_state.ToString().find("wrong-bct-honey") !=
                std::string::npos);
    const auto* wrong_bct_honey_index{
        m_node.chainman->m_blockman.LookupBlockIndex(wrong_bct_honey_block.GetHash())};
    BOOST_REQUIRE(wrong_bct_honey_index);
    BOOST_CHECK((wrong_bct_honey_index->nStatus & BLOCK_HAVE_DATA) == 0);
    BOOST_CHECK_EQUAL(wrong_bct_honey_index->nTx, 0U);
    BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() == tip_before_wrong_bct_honey);

    // Admit the high-value sibling only after all tests that require the
    // original active parent and its equal-work controls have completed.
    bool high_maza_new_block{false};
    BlockValidationState high_maza_process_state;
    const bool high_maza_accepted{m_node.chainman->ProcessNewBlock(
        std::make_shared<const CBlock>(high_maza_block),
        /*force_processing=*/true, /*min_pow_checked=*/true,
        &high_maza_new_block, &high_maza_process_state)};
    BOOST_TEST_MESSAGE("BeeKeeper 30M-MAZA ProcessNewBlock state: "
                       << high_maza_process_state.ToString()
                       << ", new_block=" << high_maza_new_block);
    BOOST_CHECK(high_maza_accepted);
    BOOST_CHECK(high_maza_new_block);
    BOOST_CHECK(high_maza_process_state.IsValid());
    const auto* high_maza_index{
        m_node.chainman->m_blockman.LookupBlockIndex(high_maza_block.GetHash())};
    BOOST_REQUIRE(high_maza_index);
    BOOST_CHECK((high_maza_index->nStatus & BLOCK_HAVE_DATA) != 0);
    BOOST_CHECK_EQUAL(high_maza_index->nTx, high_maza_block.vtx.size());

}

BOOST_FIXTURE_TEST_CASE(SimulateRawTransactionEnforcesSequentialMazaAmountRanges, ListCoinsTestingSetup)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    const CAmount parent_value{max_money / 2 + 1};
    CMutableTransaction first_parent;
    first_parent.nLockTime = 9476;
    first_parent.vout.emplace_back(parent_value, CScript{OP_RETURN});
    const auto owned_destination{*Assert(wallet->GetNewDestination(OutputType::LEGACY, "simulated-owned-parent"))};
    CMutableTransaction second_parent;
    second_parent.nLockTime = 9477;
    second_parent.vout.emplace_back(parent_value, GetScriptForDestination(owned_destination));
    const CTransactionRef first_parent_ref{MakeTransactionRef(first_parent)};
    const CTransactionRef second_parent_ref{MakeTransactionRef(second_parent)};

    CMutableTransaction nonwallet_child;
    nonwallet_child.nLockTime = 9478;
    nonwallet_child.vin.emplace_back(COutPoint{first_parent_ref->GetHash(), 0});
    nonwallet_child.vout.emplace_back(0, CScript{OP_RETURN});
    CMutableTransaction owned_child;
    owned_child.nLockTime = 9479;
    owned_child.vin.emplace_back(COutPoint{second_parent_ref->GetHash(), 0});
    owned_child.vout.emplace_back(0, CScript{OP_RETURN});
    CMutableTransaction overrange_child{nonwallet_child};
    overrange_child.nLockTime = 9480;
    overrange_child.vin.emplace_back(COutPoint{second_parent_ref->GetHash(), 0});

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.args = Assert(m_node.args);
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet.get(), [](CWallet*) {});
    }
    const auto commands{GetWalletRPCCommands()};
    const auto command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "simulaterawtransaction";
    })};
    BOOST_REQUIRE(command != commands.end());

    const auto simulate_batch = [&](const CMutableTransaction& child) {
        UniValue raw_transactions{UniValue::VARR};
        raw_transactions.push_back(EncodeHexTx(*first_parent_ref));
        raw_transactions.push_back(EncodeHexTx(*second_parent_ref));
        raw_transactions.push_back(EncodeHexTx(CTransaction{child}));
        JSONRPCRequest request;
        request.context = &rpc_context;
        request.strMethod = "simulaterawtransaction";
        request.params = UniValue{UniValue::VARR};
        request.params.push_back(raw_transactions);
        UniValue result;
        BOOST_REQUIRE(command->actor(request, result, true));
        return result;
    };
    BOOST_CHECK_EQUAL(simulate_batch(nonwallet_child).find_value("balance_change").getValStr(), FormatMoney(parent_value));
    BOOST_CHECK_EQUAL(simulate_batch(owned_child).find_value("balance_change").getValStr(), "0.00000000");
    BOOST_CHECK_THROW(simulate_batch(overrange_child), UniValue);

    CMutableTransaction overrange_outputs;
    overrange_outputs.nLockTime = 9481;
    overrange_outputs.vout.emplace_back(parent_value, CScript{OP_RETURN});
    overrange_outputs.vout.emplace_back(parent_value, CScript{OP_RETURN});
    UniValue raw_transactions{UniValue::VARR};
    raw_transactions.push_back(EncodeHexTx(CTransaction{overrange_outputs}));
    JSONRPCRequest request;
    request.context = &rpc_context;
    request.strMethod = "simulaterawtransaction";
    request.params = UniValue{UniValue::VARR};
    request.params.push_back(raw_transactions);
    UniValue result;
    BOOST_CHECK_THROW(command->actor(request, result, true), UniValue);
}

BOOST_FIXTURE_TEST_CASE(MazaDescriptorSpendabilitySurvivesWalletLock, ListCoinsTestingSetup)
{
    const auto destination{Assert(wallet->GetNewDestination(OutputType::LEGACY,
                                                            "maza-locked-spendability"))};
    CMutableTransaction funding_tx;
    funding_tx.nLockTime = 9488;
    funding_tx.vout.emplace_back(COIN, GetScriptForDestination(*destination));
    const CTransactionRef funding{MakeTransactionRef(std::move(funding_tx))};
    const COutPoint funding_outpoint{funding->GetHash(), 0};
    BOOST_REQUIRE(wallet->AddToWallet(funding, TxStateInactive{}));

    const CKey partial_key{GenerateRandomKey()};
    const CKey partial_watch_key{GenerateRandomKey()};
    const std::vector<CPubKey> partial_pubkeys{partial_key.GetPubKey(), partial_watch_key.GetPubKey()};
    const CScript partial_redeem_script{GetScriptForMultisig(2, partial_pubkeys)};
    const CScript partial_script{GetScriptForDestination(ScriptHash{partial_redeem_script})};
    const CKey watch_key{GenerateRandomKey()};
    const CTxDestination watch_destination{PKHash{watch_key.GetPubKey().GetID()}};
    const CScript watch_script{GetScriptForDestination(watch_destination)};
    {
        LOCK(wallet->cs_wallet);
        FlatSigningProvider partial_provider;
        partial_provider.keys.emplace(partial_key.GetPubKey().GetID(), partial_key);
        std::string error;
        auto descriptors{Parse("sh(multi(2," + HexStr(partial_pubkeys[0]) + "," +
                                   HexStr(partial_pubkeys[1]) + "))",
                               partial_provider, error, /*require_checksum=*/false)};
        BOOST_REQUIRE_MESSAGE(descriptors.size() == 1, error);
        WalletDescriptor partial_descriptor{std::move(descriptors.front()), 0, 0, 0, 0};
        BOOST_REQUIRE(wallet->AddWalletDescriptor(partial_descriptor, partial_provider, "", false));

        FlatSigningProvider watch_provider;
        auto watch_descriptors{Parse("addr(" + EncodeDestination(watch_destination) + ")",
                                     watch_provider, error, /*require_checksum=*/false)};
        BOOST_REQUIRE_MESSAGE(watch_descriptors.size() == 1, error);
        WalletDescriptor watch_descriptor{std::move(watch_descriptors.front()), 0, 0, 0, 0};
        BOOST_REQUIRE(wallet->AddWalletDescriptor(watch_descriptor, watch_provider, "", false));
    }
    CMutableTransaction partial_funding_mutable;
    partial_funding_mutable.nLockTime = 9489;
    partial_funding_mutable.vout.emplace_back(COIN, partial_script);
    const CTransactionRef partial_funding{MakeTransactionRef(std::move(partial_funding_mutable))};
    const COutPoint partial_outpoint{partial_funding->GetHash(), 0};
    BOOST_REQUIRE(wallet->AddToWallet(partial_funding, TxStateInactive{}));
    CMutableTransaction watch_funding_mutable;
    watch_funding_mutable.nLockTime = 9490;
    watch_funding_mutable.vout.emplace_back(COIN, watch_script);
    const CTransactionRef watch_funding{MakeTransactionRef(std::move(watch_funding_mutable))};
    const COutPoint watch_outpoint{watch_funding->GetHash(), 0};
    BOOST_REQUIRE(wallet->AddToWallet(watch_funding, TxStateInactive{}));
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK(wallet->IsSpendable(funding_outpoint));
        BOOST_CHECK(!wallet->IsSpendable(partial_outpoint));
        BOOST_CHECK(!wallet->IsSpendable(watch_outpoint));
    }

    SecureString passphrase{"maza-locked-spendability-test"};
    BOOST_REQUIRE(wallet->EncryptWallet(passphrase));
    BOOST_CHECK(wallet->IsLocked());
    {
        LOCK(wallet->cs_wallet);
        const auto spendable_managers{wallet->GetScriptPubKeyMans(funding->vout[0].scriptPubKey)};
        BOOST_REQUIRE_EQUAL(spendable_managers.size(), 1U);
        const auto* spendable_manager{*spendable_managers.begin()};
        BOOST_CHECK(spendable_manager->HavePrivateKeys());
        BOOST_CHECK(spendable_manager->HaveCryptedKeys());
        BOOST_CHECK_MESSAGE(wallet->IsSpendable(funding_outpoint),
                            "Encrypted manager must still recognize its descriptor-derived key; private="
                                << spendable_manager->HavePrivateKeys() << ", encrypted="
                                << spendable_manager->HaveCryptedKeys());
        BOOST_CHECK(!wallet->IsSpendable(partial_outpoint));
        BOOST_CHECK(!wallet->IsSpendable(watch_outpoint));
    }
}

BOOST_AUTO_TEST_CASE(MazaDescriptorSpendabilitySurvivesWalletReloadWhileLocked)
{
    auto* const context{m_wallet_loader->context()};
    BOOST_REQUIRE(context);
    const std::string wallet_name{"maza-locked-reload-spendability"};
    SecureString passphrase{"maza-locked-reload-spendability-test"};
    std::vector<bilingual_str> warnings;
    auto created{m_wallet_loader->createWallet(wallet_name, SecureString{}, WALLET_FLAG_DESCRIPTORS, warnings)};
    BOOST_REQUIRE_MESSAGE(created, util::ErrorString(created).original);
    auto wallet_interface{std::move(created.value())};
    CWallet* const created_wallet{wallet_interface->wallet()};
    BOOST_REQUIRE(created_wallet);
    const auto destination{Assert(created_wallet->GetNewDestination(OutputType::LEGACY,
                                                                    "maza-locked-reload-spendability"))};

    const CScript script_pubkey{GetScriptForDestination(*destination)};
    const CKey partial_key{GenerateRandomKey()};
    const CKey partial_watch_key{GenerateRandomKey()};
    const std::vector<CPubKey> partial_pubkeys{partial_key.GetPubKey(), partial_watch_key.GetPubKey()};
    const CScript partial_redeem_script{GetScriptForMultisig(2, partial_pubkeys)};
    const CScript partial_script{GetScriptForDestination(ScriptHash{partial_redeem_script})};
    const CKey watch_key{GenerateRandomKey()};
    const CTxDestination watch_destination{PKHash{watch_key.GetPubKey().GetID()}};
    const CScript watch_script{GetScriptForDestination(watch_destination)};
    {
        LOCK(created_wallet->cs_wallet);
        FlatSigningProvider partial_provider;
        partial_provider.keys.emplace(partial_key.GetPubKey().GetID(), partial_key);
        std::string error;
        auto descriptors{Parse("sh(multi(2," + HexStr(partial_pubkeys[0]) + "," +
                                   HexStr(partial_pubkeys[1]) + "))",
                               partial_provider, error, /*require_checksum=*/false)};
        BOOST_REQUIRE_MESSAGE(descriptors.size() == 1, error);
        WalletDescriptor partial_descriptor{std::move(descriptors.front()), 0, 0, 0, 0};
        BOOST_REQUIRE(created_wallet->AddWalletDescriptor(partial_descriptor, partial_provider, "", false));

        FlatSigningProvider watch_provider;
        auto watch_descriptors{Parse("addr(" + EncodeDestination(watch_destination) + ")",
                                     watch_provider, error, /*require_checksum=*/false)};
        BOOST_REQUIRE_MESSAGE(watch_descriptors.size() == 1, error);
        WalletDescriptor watch_descriptor{std::move(watch_descriptors.front()), 0, 0, 0, 0};
        BOOST_REQUIRE(created_wallet->AddWalletDescriptor(watch_descriptor, watch_provider, "", false));
    }
    {
        LOCK(created_wallet->cs_wallet);
        for (const auto& [script, expected] : {std::pair{script_pubkey, true},
                                               std::pair{partial_script, false},
                                               std::pair{watch_script, false}}) {
            const auto managers{created_wallet->GetScriptPubKeyMans(script)};
            BOOST_REQUIRE_EQUAL(managers.size(), 1U);
            BOOST_CHECK_EQUAL((*managers.begin())->IsSpendable(script), expected);
        }
    }

    BOOST_REQUIRE(created_wallet->EncryptWallet(passphrase));
    BOOST_CHECK(created_wallet->IsLocked());
    wallet_interface.reset();
    auto loaded{GetWallet(*context, wallet_name)};
    BOOST_REQUIRE(loaded);
    BOOST_REQUIRE(RemoveWallet(*context, loaded, std::nullopt, warnings));
    loaded.reset();

    auto reloaded{m_wallet_loader->loadWallet(wallet_name, warnings)};
    BOOST_REQUIRE_MESSAGE(reloaded, util::ErrorString(reloaded).original);
    auto reloaded_interface{std::move(reloaded.value())};
    CWallet* const reloaded_wallet{reloaded_interface->wallet()};
    BOOST_REQUIRE(reloaded_wallet);
    BOOST_CHECK(reloaded_wallet->IsLocked());
    {
        LOCK(reloaded_wallet->cs_wallet);
        for (const auto& [script, expected] : {std::pair{script_pubkey, true},
                                               std::pair{partial_script, false},
                                               std::pair{watch_script, false}}) {
            const auto managers{reloaded_wallet->GetScriptPubKeyMans(script)};
            BOOST_REQUIRE_EQUAL(managers.size(), 1U);
            if (script != watch_script) BOOST_CHECK((*managers.begin())->HaveCryptedKeys());
            BOOST_CHECK_EQUAL((*managers.begin())->IsSpendable(script), expected);
        }
    }
    const std::vector<CScript> funding_scripts{script_pubkey, partial_script, watch_script};
    std::vector<COutPoint> funding_outpoints;
    for (size_t i{0}; i < funding_scripts.size(); ++i) {
        CMutableTransaction funding_tx;
        funding_tx.nLockTime = 9491 + i;
        funding_tx.vout.emplace_back(COIN, funding_scripts[i]);
        const CTransactionRef funding{MakeTransactionRef(std::move(funding_tx))};
        BOOST_REQUIRE(reloaded_wallet->AddToWallet(funding, TxStateInactive{}));
        funding_outpoints.emplace_back(funding->GetHash(), 0);
        LOCK(reloaded_wallet->cs_wallet);
        BOOST_CHECK_EQUAL(reloaded_wallet->IsSpendable(funding_outpoints.back()), i == 0);
    }
    SecureString wrong_passphrase{"maza-locked-reload-wrong-passphrase"};
    BOOST_CHECK(!reloaded_wallet->Unlock(wrong_passphrase));
    BOOST_CHECK(reloaded_wallet->IsLocked());
    {
        LOCK(reloaded_wallet->cs_wallet);
        for (size_t i{0}; i < funding_scripts.size(); ++i) {
            const auto managers{reloaded_wallet->GetScriptPubKeyMans(funding_scripts[i])};
            BOOST_REQUIRE_EQUAL(managers.size(), 1U);
            BOOST_CHECK_EQUAL((*managers.begin())->IsSpendable(funding_scripts[i]), i == 0);
            BOOST_CHECK_EQUAL(reloaded_wallet->IsSpendable(funding_outpoints[i]), i == 0);
        }
    }
    BOOST_REQUIRE(reloaded_wallet->Unlock(passphrase));
    BOOST_CHECK(!reloaded_wallet->IsLocked());
    {
        LOCK(reloaded_wallet->cs_wallet);
        for (size_t i{0}; i < funding_scripts.size(); ++i) {
            const auto managers{reloaded_wallet->GetScriptPubKeyMans(funding_scripts[i])};
            BOOST_REQUIRE_EQUAL(managers.size(), 1U);
            BOOST_CHECK_EQUAL((*managers.begin())->IsSpendable(funding_scripts[i]), i == 0);
            BOOST_CHECK_EQUAL(reloaded_wallet->IsSpendable(funding_outpoints[i]), i == 0);
        }
    }
    reloaded_wallet->Lock();
    BOOST_CHECK(reloaded_wallet->IsLocked());
    {
        LOCK(reloaded_wallet->cs_wallet);
        for (size_t i{0}; i < funding_scripts.size(); ++i) {
            const auto managers{reloaded_wallet->GetScriptPubKeyMans(funding_scripts[i])};
            BOOST_REQUIRE_EQUAL(managers.size(), 1U);
            BOOST_CHECK_EQUAL((*managers.begin())->IsSpendable(funding_scripts[i]), i == 0);
            BOOST_CHECK_EQUAL(reloaded_wallet->IsSpendable(funding_outpoints[i]), i == 0);
        }
    }
    SecureString new_passphrase{"maza-locked-reload-rotated-passphrase"};
    BOOST_REQUIRE(reloaded_wallet->ChangeWalletPassphrase(passphrase, new_passphrase) ==
                  CWallet::PassphraseChangeResult::SUCCESS);
    BOOST_CHECK(reloaded_wallet->IsLocked());
    BOOST_CHECK(!reloaded_wallet->Unlock(passphrase));
    BOOST_CHECK(reloaded_wallet->IsLocked());
    BOOST_REQUIRE(reloaded_wallet->Unlock(new_passphrase));
    {
        LOCK(reloaded_wallet->cs_wallet);
        for (size_t i{0}; i < funding_scripts.size(); ++i) {
            const auto managers{reloaded_wallet->GetScriptPubKeyMans(funding_scripts[i])};
            BOOST_REQUIRE_EQUAL(managers.size(), 1U);
            BOOST_CHECK_EQUAL((*managers.begin())->IsSpendable(funding_scripts[i]), i == 0);
            BOOST_CHECK_EQUAL(reloaded_wallet->IsSpendable(funding_outpoints[i]), i == 0);
        }
    }
    SecureString second_passphrase{"maza-locked-reload-second-rotation"};
    BOOST_REQUIRE(reloaded_wallet->ChangeWalletPassphrase(new_passphrase, second_passphrase) ==
                  CWallet::PassphraseChangeResult::SUCCESS);
    BOOST_CHECK(!reloaded_wallet->IsLocked());
    BOOST_CHECK(!reloaded_wallet->Unlock(new_passphrase));
    BOOST_CHECK(!reloaded_wallet->IsLocked());
    {
        LOCK(reloaded_wallet->cs_wallet);
        for (size_t i{0}; i < funding_scripts.size(); ++i) {
            const auto managers{reloaded_wallet->GetScriptPubKeyMans(funding_scripts[i])};
            BOOST_REQUIRE_EQUAL(managers.size(), 1U);
            BOOST_CHECK_EQUAL((*managers.begin())->IsSpendable(funding_scripts[i]), i == 0);
            BOOST_CHECK_EQUAL(reloaded_wallet->IsSpendable(funding_outpoints[i]), i == 0);
        }
    }
    BOOST_REQUIRE(reloaded_wallet->Lock());
    BOOST_CHECK(reloaded_wallet->IsLocked());
    BOOST_CHECK(!reloaded_wallet->Unlock(new_passphrase));
    BOOST_CHECK(reloaded_wallet->IsLocked());
    BOOST_REQUIRE(reloaded_wallet->Unlock(second_passphrase));
    BOOST_CHECK(!reloaded_wallet->IsLocked());
    {
        LOCK(reloaded_wallet->cs_wallet);
        for (size_t i{0}; i < funding_scripts.size(); ++i) {
            const auto managers{reloaded_wallet->GetScriptPubKeyMans(funding_scripts[i])};
            BOOST_REQUIRE_EQUAL(managers.size(), 1U);
            BOOST_CHECK_EQUAL((*managers.begin())->IsSpendable(funding_scripts[i]), i == 0);
            BOOST_CHECK_EQUAL(reloaded_wallet->IsSpendable(funding_outpoints[i]), i == 0);
        }
    }
    BOOST_REQUIRE(reloaded_wallet->Lock());
    BOOST_CHECK(reloaded_wallet->IsLocked());
    // Exercise the registered RPC actor as well as the wallet method: callers
    // must preserve the same encrypted descriptor spendability semantics.
    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.args = Assert(m_node.args);
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(reloaded_wallet, [](CWallet*) {});
    }
    const auto commands{GetWalletRPCCommands()};
    const auto change_command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "walletpassphrasechange";
    })};
    BOOST_REQUIRE(change_command != commands.end());
    JSONRPCRequest request;
    request.context = &rpc_context;
    request.strMethod = "walletpassphrasechange";
    request.params = UniValue(UniValue::VARR);
    request.params.push_back("maza-locked-reload-second-rotation");
    request.params.push_back("maza-locked-reload-rpc-rotation");
    UniValue result;
    BOOST_REQUIRE(change_command->actor(request, result, true));
    BOOST_CHECK(reloaded_wallet->IsLocked());
    BOOST_CHECK(!reloaded_wallet->Unlock(second_passphrase));
    SecureString rpc_passphrase{"maza-locked-reload-rpc-rotation"};
    BOOST_REQUIRE(reloaded_wallet->Unlock(rpc_passphrase));
    BOOST_CHECK(!reloaded_wallet->IsLocked());
    request.params = UniValue(UniValue::VARR);
    request.params.push_back("maza-locked-reload-rpc-rotation");
    request.params.push_back("maza-locked-reload-rpc-unlocked-rotation");
    BOOST_REQUIRE(change_command->actor(request, result, true));
    BOOST_CHECK(!reloaded_wallet->IsLocked());
    request.params = UniValue(UniValue::VARR);
    request.params.push_back("maza-locked-reload-rpc-rotation");
    request.params.push_back("maza-locked-reload-rpc-invalid-rotation");
    BOOST_CHECK_THROW(change_command->actor(request, result, true), UniValue);
    // Legacy ChangeWalletPassphrase locks before attempting decryption; a
    // rejected old passphrase therefore leaves the wallet locked.
    BOOST_CHECK(reloaded_wallet->IsLocked());
    BOOST_CHECK(!reloaded_wallet->Unlock(rpc_passphrase));
    BOOST_CHECK(reloaded_wallet->IsLocked());
    {
        LOCK(reloaded_wallet->cs_wallet);
        for (size_t i{0}; i < funding_scripts.size(); ++i) {
            const auto managers{reloaded_wallet->GetScriptPubKeyMans(funding_scripts[i])};
            BOOST_REQUIRE_EQUAL(managers.size(), 1U);
            BOOST_CHECK_EQUAL((*managers.begin())->IsSpendable(funding_scripts[i]), i == 0);
            BOOST_CHECK_EQUAL(reloaded_wallet->IsSpendable(funding_outpoints[i]), i == 0);
        }
    }
    SecureString rpc_unlocked_passphrase{"maza-locked-reload-rpc-unlocked-rotation"};
    BOOST_REQUIRE(reloaded_wallet->Lock());
    BOOST_CHECK(!reloaded_wallet->Unlock(rpc_passphrase));
    BOOST_CHECK(reloaded_wallet->IsLocked());
    BOOST_REQUIRE(reloaded_wallet->Unlock(rpc_unlocked_passphrase));
    BOOST_CHECK(!reloaded_wallet->IsLocked());
    {
        LOCK(reloaded_wallet->cs_wallet);
        for (size_t i{0}; i < funding_scripts.size(); ++i) {
            const auto managers{reloaded_wallet->GetScriptPubKeyMans(funding_scripts[i])};
            BOOST_REQUIRE_EQUAL(managers.size(), 1U);
            BOOST_CHECK_EQUAL((*managers.begin())->IsSpendable(funding_scripts[i]), i == 0);
            BOOST_CHECK_EQUAL(reloaded_wallet->IsSpendable(funding_outpoints[i]), i == 0);
        }
    }
    reloaded_interface.reset();
    auto reloaded_wallet_handle{GetWallet(*context, wallet_name)};
    BOOST_REQUIRE(reloaded_wallet_handle);
    BOOST_REQUIRE(RemoveWallet(*context, reloaded_wallet_handle, std::nullopt, warnings));
    reloaded_wallet_handle.reset();
}

BOOST_FIXTURE_TEST_CASE(MazaGetHiveInfoReportsLockedWalletWarning, ListCoinsTestingSetup)
{
    SecureString passphrase{"maza-gethiveinfo-lock-test"};
    BOOST_REQUIRE(wallet->EncryptWallet(passphrase));
    BOOST_CHECK(wallet->IsLocked());

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.args = Assert(m_node.args);
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet.get(), [](CWallet*) {});
    }
    const auto commands{GetWalletRPCCommands()};
    const auto command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "gethiveinfo";
    })};
    BOOST_REQUIRE(command != commands.end());
    JSONRPCRequest request;
    request.context = &rpc_context;
    request.strMethod = "gethiveinfo";
    request.params = UniValue(UniValue::VARR);
    request.params.push_back(false);
    request.params.push_back(1);
    UniValue result;
    BOOST_REQUIRE(command->actor(request, result, true));
    BOOST_CHECK_EQUAL(result.find_value("summary").find_value("warnings").get_str(),
                      "Wallet is locked and must be unlocked to mine");
}

BOOST_FIXTURE_TEST_CASE(MazaListReceivedByAddressIncludeEmptyPreservesRangeGuard, ListCoinsTestingSetup)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    const auto received_destination{Assert(wallet->GetNewDestination(OutputType::LEGACY, "list-received-empty-range"))};
    const auto empty_destination{Assert(wallet->GetNewDestination(OutputType::LEGACY, "list-received-empty-range"))};
    const CScript received_script{GetScriptForDestination(*received_destination)};
    CMutableTransaction first_received;
    first_received.nLockTime = 9480;
    first_received.vout.emplace_back(max_money / 2, received_script);
    BOOST_REQUIRE(wallet->AddToWallet(MakeTransactionRef(first_received), TxStateInactive{}));
    CMutableTransaction second_received;
    second_received.nLockTime = 9481;
    second_received.vout.emplace_back(max_money - max_money / 2, received_script);
    BOOST_REQUIRE(wallet->AddToWallet(MakeTransactionRef(second_received), TxStateInactive{}));

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.args = Assert(m_node.args);
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet.get(), [](CWallet*) {});
    }
    const auto commands{GetWalletRPCCommands()};
    const auto command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "listreceivedbyaddress";
    })};
    BOOST_REQUIRE(command != commands.end());
    const auto list_received = [&](const bool include_empty) {
        JSONRPCRequest request;
        request.context = &rpc_context;
        request.strMethod = "listreceivedbyaddress";
        request.params = UniValue{UniValue::VARR};
        request.params.push_back(0);
        request.params.push_back(include_empty);
        request.params.push_back(false);
        request.params.push_back(UniValue{});
        request.params.push_back(false);
        UniValue result;
        BOOST_REQUIRE(command->actor(request, result, true));
        return result;
    };
    const UniValue nonempty{list_received(false)};
    BOOST_REQUIRE_EQUAL(nonempty.size(), 1);
    BOOST_CHECK_EQUAL(nonempty[0].find_value("amount").getValStr(), ValueFromAmount(max_money).getValStr());
    const UniValue including_empty{list_received(true)};
    BOOST_REQUIRE_GT(including_empty.size(), nonempty.size());
    const auto& received_values{including_empty.getValues()};
    const auto empty_entry{std::find_if(received_values.begin(), received_values.end(),
        [&](const UniValue& value) { return value.find_value("address").get_str() == EncodeDestination(*empty_destination); })};
    BOOST_REQUIRE(empty_entry != received_values.end());
    BOOST_CHECK_EQUAL(empty_entry->find_value("amount").getValStr(), "0.00000000");

    CMutableTransaction overrange_received;
    overrange_received.nLockTime = 9482;
    overrange_received.vout.emplace_back(1, received_script);
    BOOST_REQUIRE(wallet->AddToWallet(MakeTransactionRef(overrange_received), TxStateInactive{}));
    BOOST_CHECK_THROW(list_received(true), UniValue);
}

BOOST_FIXTURE_TEST_CASE(MazaGetReceivedByAddressUsesActiveMoneyRange, ListCoinsTestingSetup)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    const auto destination{Assert(wallet->GetNewDestination(OutputType::LEGACY, "received-maza-range"))};
    const CScript received_script{GetScriptForDestination(*destination)};

    CMutableTransaction first_received;
    first_received.nLockTime = 9482;
    first_received.vout.emplace_back(max_money / 2, received_script);
    BOOST_REQUIRE(wallet->AddToWallet(MakeTransactionRef(first_received), TxStateInactive{}));

    CMutableTransaction second_received;
    second_received.nLockTime = 9483;
    second_received.vout.emplace_back(max_money - max_money / 2, received_script);
    BOOST_REQUIRE(wallet->AddToWallet(MakeTransactionRef(second_received), TxStateInactive{}));

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.args = Assert(m_node.args);
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet.get(), [](CWallet*) {});
    }
    const auto commands{GetWalletRPCCommands()};
    const auto command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "getreceivedbyaddress";
    })};
    BOOST_REQUIRE(command != commands.end());
    const auto get_received = [&] {
        JSONRPCRequest request;
        request.context = &rpc_context;
        request.strMethod = "getreceivedbyaddress";
        request.params = UniValue{UniValue::VARR};
        request.params.push_back(EncodeDestination(*destination));
        request.params.push_back(0);
        request.params.push_back(false);
        UniValue result;
        BOOST_REQUIRE(command->actor(request, result, true));
        return result;
    };
    BOOST_CHECK_EQUAL(get_received().getValStr(), ValueFromAmount(max_money).getValStr());
    BOOST_CHECK_GT(max_money, MAX_MONEY);

    CMutableTransaction overrange_received;
    overrange_received.nLockTime = 9484;
    overrange_received.vout.emplace_back(1, received_script);
    BOOST_REQUIRE(wallet->AddToWallet(MakeTransactionRef(overrange_received), TxStateInactive{}));
    BOOST_CHECK_THROW(get_received(), UniValue);
}

BOOST_FIXTURE_TEST_CASE(MazaGetReceivedByLabelAggregatesAddressesWithinActiveMoneyRange, ListCoinsTestingSetup)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    const auto first_destination{Assert(wallet->GetNewDestination(OutputType::LEGACY, "received-label-range"))};
    const auto second_destination{Assert(wallet->GetNewDestination(OutputType::LEGACY, "received-label-range"))};
    CMutableTransaction first_received;
    first_received.nLockTime = 9484;
    first_received.vout.emplace_back(max_money / 4, GetScriptForDestination(*first_destination));
    first_received.vout.emplace_back(max_money / 4, GetScriptForDestination(*second_destination));
    BOOST_REQUIRE(wallet->AddToWallet(MakeTransactionRef(first_received), TxStateInactive{}));
    CMutableTransaction second_received;
    second_received.nLockTime = 9485;
    second_received.vout.emplace_back(max_money - max_money / 2, GetScriptForDestination(*second_destination));
    BOOST_REQUIRE(wallet->AddToWallet(MakeTransactionRef(second_received), TxStateInactive{}));

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.args = Assert(m_node.args);
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet.get(), [](CWallet*) {});
    }
    const auto commands{GetWalletRPCCommands()};
    const auto command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "getreceivedbylabel";
    })};
    BOOST_REQUIRE(command != commands.end());
    const auto get_received = [&] {
        JSONRPCRequest request;
        request.context = &rpc_context;
        request.strMethod = "getreceivedbylabel";
        request.params = UniValue{UniValue::VARR};
        request.params.push_back("received-label-range");
        request.params.push_back(0);
        request.params.push_back(false);
        UniValue result;
        BOOST_REQUIRE(command->actor(request, result, true));
        return result;
    };
    BOOST_CHECK_EQUAL(get_received().getValStr(), ValueFromAmount(max_money).getValStr());

    CMutableTransaction overrange_received;
    overrange_received.nLockTime = 9486;
    overrange_received.vout.emplace_back(1, GetScriptForDestination(*first_destination));
    BOOST_REQUIRE(wallet->AddToWallet(MakeTransactionRef(overrange_received), TxStateInactive{}));
    BOOST_CHECK_THROW(get_received(), UniValue);
}

BOOST_FIXTURE_TEST_CASE(MazaListReceivedByLabelAggregatesAddressesWithinActiveMoneyRange, ListCoinsTestingSetup)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    const auto first_destination{Assert(wallet->GetNewDestination(OutputType::LEGACY, "list-received-label-range"))};
    const auto second_destination{Assert(wallet->GetNewDestination(OutputType::LEGACY, "list-received-label-range"))};
    CMutableTransaction first_received;
    first_received.nLockTime = 9487;
    first_received.vout.emplace_back(max_money / 4, GetScriptForDestination(*first_destination));
    first_received.vout.emplace_back(max_money / 4, GetScriptForDestination(*second_destination));
    BOOST_REQUIRE(wallet->AddToWallet(MakeTransactionRef(first_received), TxStateInactive{}));
    CMutableTransaction second_received;
    second_received.nLockTime = 9488;
    second_received.vout.emplace_back(max_money - max_money / 2, GetScriptForDestination(*second_destination));
    BOOST_REQUIRE(wallet->AddToWallet(MakeTransactionRef(second_received), TxStateInactive{}));

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.args = Assert(m_node.args);
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet.get(), [](CWallet*) {});
    }
    const auto commands{GetWalletRPCCommands()};
    const auto command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "listreceivedbylabel";
    })};
    BOOST_REQUIRE(command != commands.end());
    const auto list_received = [&] {
        JSONRPCRequest request;
        request.context = &rpc_context;
        request.strMethod = "listreceivedbylabel";
        request.params = UniValue{UniValue::VARR};
        request.params.push_back(0);
        request.params.push_back(false);
        request.params.push_back(false);
        request.params.push_back(false);
        UniValue result;
        BOOST_REQUIRE(command->actor(request, result, true));
        return result;
    };
    UniValue received{list_received()};
    BOOST_REQUIRE_EQUAL(received.size(), 1);
    BOOST_CHECK_EQUAL(received[0].find_value("amount").getValStr(), ValueFromAmount(max_money).getValStr());

    CMutableTransaction overrange_received;
    overrange_received.nLockTime = 9489;
    overrange_received.vout.emplace_back(1, GetScriptForDestination(*first_destination));
    BOOST_REQUIRE(wallet->AddToWallet(MakeTransactionRef(overrange_received), TxStateInactive{}));
    BOOST_CHECK_THROW(list_received(), UniValue);
}

BOOST_FIXTURE_TEST_CASE(MazaListReceivedByAddressUsesActiveMoneyRange, ListCoinsTestingSetup)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    const auto destination{Assert(wallet->GetNewDestination(OutputType::LEGACY, "list-received-address-range"))};
    const CScript received_script{GetScriptForDestination(*destination)};
    CMutableTransaction first_received;
    first_received.nLockTime = 9490;
    first_received.vout.emplace_back(max_money / 2, received_script);
    BOOST_REQUIRE(wallet->AddToWallet(MakeTransactionRef(first_received), TxStateInactive{}));

    CMutableTransaction second_received;
    second_received.nLockTime = 9491;
    second_received.vout.emplace_back(max_money - max_money / 2, received_script);
    BOOST_REQUIRE(wallet->AddToWallet(MakeTransactionRef(second_received), TxStateInactive{}));

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.args = Assert(m_node.args);
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet.get(), [](CWallet*) {});
    }
    const auto commands{GetWalletRPCCommands()};
    const auto command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "listreceivedbyaddress";
    })};
    BOOST_REQUIRE(command != commands.end());
    const auto list_received = [&] {
        JSONRPCRequest request;
        request.context = &rpc_context;
        request.strMethod = "listreceivedbyaddress";
        request.params = UniValue{UniValue::VARR};
        request.params.push_back(0);
        request.params.push_back(false);
        request.params.push_back(false);
        request.params.push_back(UniValue{});
        request.params.push_back(false);
        UniValue result;
        BOOST_REQUIRE(command->actor(request, result, true));
        return result;
    };
    UniValue received{list_received()};
    BOOST_REQUIRE_EQUAL(received.size(), 1);
    BOOST_CHECK_EQUAL(received[0].find_value("amount").getValStr(), ValueFromAmount(max_money).getValStr());
    BOOST_CHECK_GT(max_money, MAX_MONEY);

    CMutableTransaction overrange_received;
    overrange_received.nLockTime = 9492;
    overrange_received.vout.emplace_back(1, received_script);
    BOOST_REQUIRE(wallet->AddToWallet(MakeTransactionRef(overrange_received), TxStateInactive{}));
    BOOST_CHECK_THROW(list_received(), UniValue);
}

BOOST_FIXTURE_TEST_CASE(MazaGetHiveInfoAllowsAggregateFeeAboveMazaRange, ListCoinsTestingSetup)
{
    const auto destination{Assert(wallet->GetNewDestination(OutputType::LEGACY, "hive-range"))};
    auto& rpc_consensus{const_cast<Consensus::Params&>(Params().GetConsensus())};
    auto& hive{rpc_consensus.maza.hive_gate};
    const CAmount original_minimum_cost{hive.bee_min_cost};
    struct RestoreMinimumCost {
        CAmount& value;
        CAmount original;
        ~RestoreMinimumCost() { value = original; }
    } restore_minimum_cost{hive.bee_min_cost, original_minimum_cost};
    const CScript creation{hive.bee_creation_script.begin(), hive.bee_creation_script.end()};
    const auto payout{wallet->GetHivePayoutScript(*destination)};
    BOOST_REQUIRE(payout);
    const auto bct_script{maza::BuildBctHoneyScript(creation, *payout)};
    BOOST_REQUIRE(bct_script);
    const auto* tip{m_node.chainman->ActiveChain().Tip()};
    BOOST_REQUIRE(tip);
    const CAmount max_money{Params().GetConsensus().max_money};
    hive.bee_min_cost = max_money / 3 + 1;
    const auto cost_per_bee{CalculateHiveBctCost(hive, tip->nHeight, 1, false)};
    BOOST_REQUIRE(cost_per_bee);
    BOOST_REQUIRE_EQUAL(*cost_per_bee, hive.bee_min_cost);
    const CAmount gross_bct_fee{*cost_per_bee};
    BOOST_REQUIRE_GT(gross_bct_fee, max_money / 3);
    BOOST_REQUIRE_LE(gross_bct_fee, max_money / 2);
    BOOST_REQUIRE_LE(gross_bct_fee, max_money);

    const uint256 tip_hash{tip->GetBlockHash()};
    const TxStateConfirmed confirmed_state{tip_hash, tip->nHeight, /*index=*/1};
    for (int i{0}; i < 3; ++i) {
        CMutableTransaction mutable_tx;
        mutable_tx.nLockTime = static_cast<uint32_t>(i + 1);
        mutable_tx.vin.emplace_back(COutPoint{m_coinbase_txns.front()->GetHash(), 0});
        mutable_tx.vout.emplace_back(gross_bct_fee, *bct_script);
        CTransactionRef tx{MakeTransactionRef(mutable_tx)};
        CWalletTx wallet_tx{tx, confirmed_state};
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->mapWallet.emplace(tx->GetHash(), std::move(wallet_tx)).second);
    }

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.args = Assert(m_node.args);
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet.get(), [](CWallet*) {});
    }
    const auto commands{GetWalletRPCCommands()};
    const auto command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "gethiveinfo";
    })};
    BOOST_REQUIRE(command != commands.end());
    JSONRPCRequest request;
    request.context = &rpc_context;
    request.strMethod = "gethiveinfo";
    request.params = UniValue(UniValue::VARR);
    request.params.push_back(false);
    request.params.push_back(1);
    UniValue result;
    BOOST_REQUIRE(command->actor(request, result, true));
    const UniValue& summary{result.find_value("summary")};
    BOOST_REQUIRE(summary.isObject());
    BOOST_CHECK_EQUAL(summary.find_value("bee_fee_paid").getValStr(),
                      ValueFromAmount(3 * gross_bct_fee).getValStr());
    BOOST_CHECK_GT(3 * gross_bct_fee, max_money);
}

BOOST_FIXTURE_TEST_CASE(MazaGetBctInfoIgnoresNonzeroHiveProofOutput, ListCoinsTestingSetup)
{
    const auto destination{Assert(wallet->GetNewDestination(OutputType::LEGACY, "hive-proof-output-value"))};
    auto& hive{const_cast<Consensus::Params&>(Params().GetConsensus()).maza.hive_gate};
    const int original_gestation{hive.bee_gestation_blocks};
    const int original_lifespan{hive.bee_lifespan_blocks};
    struct RestoreHiveAge {
        Consensus::Params::Maza::HiveGate& hive;
        int gestation;
        int lifespan;
        ~RestoreHiveAge()
        {
            hive.bee_gestation_blocks = gestation;
            hive.bee_lifespan_blocks = lifespan;
        }
    } restore{hive, original_gestation, original_lifespan};
    hive.bee_gestation_blocks = 0;
    hive.bee_lifespan_blocks = 100;
    const CScript creation{hive.bee_creation_script.begin(), hive.bee_creation_script.end()};
    const auto payout{wallet->GetHivePayoutScript(*destination)};
    BOOST_REQUIRE(payout);
    const auto bct_script{maza::BuildBctHoneyScript(creation, *payout)};
    BOOST_REQUIRE(bct_script);
    const auto* tip{m_node.chainman->ActiveChain().Tip()};
    BOOST_REQUIRE(tip);
    const auto cost_per_bee{CalculateHiveBctCost(hive, tip->nHeight, 1, false)};
    BOOST_REQUIRE(cost_per_bee);

    const TxStateConfirmed confirmed_state{tip->GetBlockHash(), tip->nHeight, /*index=*/1};
    CMutableTransaction bct_mutable;
    bct_mutable.nLockTime = 1;
    bct_mutable.vout.emplace_back(*cost_per_bee, *bct_script);
    CTransactionRef bct_tx{MakeTransactionRef(bct_mutable)};
    const std::string bct_txid{bct_tx->GetHash().GetHex()};
    {
        CWalletTx bct_wallet_tx{bct_tx, confirmed_state};
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->mapWallet.emplace(bct_tx->GetHash(), std::move(bct_wallet_tx)).second);
    }

    const maza::HiveProofFields proof_fields{
        /*bee_nonce=*/0, static_cast<uint32_t>(tip->nHeight),
        /*community_contribution=*/false, bct_txid, {}};
    const auto proof_bytes{maza::EncodeHiveProofScript(proof_fields)};
    BOOST_REQUIRE(proof_bytes);
    for (const CAmount proof_output_value : {CAmount{0}, CAmount{1}}) {
        CMutableTransaction coinbase_mutable;
        coinbase_mutable.nLockTime = static_cast<uint32_t>(proof_output_value + 2);
        coinbase_mutable.vin.emplace_back();
        coinbase_mutable.vout.emplace_back(
            proof_output_value, CScript{proof_bytes->begin(), proof_bytes->end()});
        coinbase_mutable.vout.emplace_back(7 * COIN, *payout);
        CWalletTx coinbase_wallet_tx{MakeTransactionRef(coinbase_mutable), confirmed_state};
        const auto coinbase_txid{coinbase_wallet_tx.GetHash()};
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->mapWallet.emplace(
            coinbase_txid, std::move(coinbase_wallet_tx)).second);
    }

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.args = Assert(m_node.args);
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet.get(), [](CWallet*) {});
    }
    const auto commands{GetWalletRPCCommands()};
    const auto command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "getbctinfo";
    })};
    BOOST_REQUIRE(command != commands.end());
    JSONRPCRequest request;
    request.context = &rpc_context;
    request.strMethod = "getbctinfo";
    request.params = UniValue(UniValue::VARR);
    request.params.push_back(bct_txid);
    UniValue result;
    BOOST_REQUIRE(command->actor(request, result, true));
    BOOST_CHECK_EQUAL(result.find_value("blocks_found").getInt<int>(), 1);
    BOOST_CHECK_EQUAL(result.find_value("rewards_paid").getValStr(),
                      ValueFromAmount(7 * COIN).getValStr());
}

BOOST_FIXTURE_TEST_CASE(MazaGetBctInfoReportsBeeCountForUnconfirmedBct, ListCoinsTestingSetup)
{
    const auto destination{Assert(wallet->GetNewDestination(OutputType::LEGACY, "unconfirmed-hive-bct"))};
    const auto& hive{Params().GetConsensus().maza.hive_gate};
    const CScript creation{hive.bee_creation_script.begin(), hive.bee_creation_script.end()};
    const auto payout{wallet->GetHivePayoutScript(*destination)};
    BOOST_REQUIRE(payout);
    const auto bct_script{maza::BuildBctHoneyScript(creation, *payout)};
    BOOST_REQUIRE(bct_script);
    const auto* tip{m_node.chainman->ActiveChain().Tip()};
    BOOST_REQUIRE(tip);
    const auto cost_per_bee{CalculateHiveBctCost(hive, tip->nHeight, 1, false)};
    BOOST_REQUIRE(cost_per_bee);
    constexpr int expected_bee_count{7};
    CMutableTransaction bct_mutable;
    bct_mutable.nLockTime = 1;
    bct_mutable.vout.emplace_back(expected_bee_count * *cost_per_bee, *bct_script);
    CTransactionRef bct_tx{MakeTransactionRef(bct_mutable)};
    const std::string bct_txid{bct_tx->GetHash().GetHex()};
    {
        CWalletTx bct_wallet_tx{bct_tx, TxStateInactive{}};
        bct_wallet_tx.nTimeReceived = 1700000000;
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->mapWallet.emplace(bct_tx->GetHash(), std::move(bct_wallet_tx)).second);
    }

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.args = Assert(m_node.args);
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet.get(), [](CWallet*) {});
    }
    const auto commands{GetWalletRPCCommands()};
    const auto command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "getbctinfo";
    })};
    BOOST_REQUIRE(command != commands.end());
    JSONRPCRequest request;
    request.context = &rpc_context;
    request.strMethod = "getbctinfo";
    request.params = UniValue(UniValue::VARR);
    request.params.push_back(bct_txid);
    UniValue result;
    BOOST_REQUIRE(command->actor(request, result, true));
    BOOST_CHECK_EQUAL(result.find_value("confirmations").getInt<int>(), 0);
    BOOST_CHECK_EQUAL(result.find_value("time").getInt<int64_t>(), 0);
    BOOST_CHECK_EQUAL(result.find_value("bee_status").get_str(), "immature");
    BOOST_CHECK_EQUAL(result.find_value("blocks_left").getInt<int64_t>(),
                      hive.bee_gestation_blocks + hive.bee_lifespan_blocks + 1);
    BOOST_REQUIRE(!result.find_value("bee_count").isNull());
    BOOST_CHECK_EQUAL(result.find_value("bee_count").getInt<int>(), expected_bee_count);
}

BOOST_FIXTURE_TEST_CASE(MazaGetBctInfoUsesParentHeightAcrossSubsidyBoundary, ListCoinsTestingSetup)
{
    auto& chainman{*Assert(m_node.chainman)};
    auto& hive{const_cast<Consensus::Params&>(chainman.GetConsensus()).maza.hive_gate};
    const int original_interval{hive.bee_halving_interval};
    const CAmount original_minimum_cost{hive.bee_min_cost};
    struct RestoreCostParams {
        Consensus::Params::Maza::HiveGate& hive;
        int interval;
        CAmount minimum_cost;
        ~RestoreCostParams()
        {
            hive.bee_halving_interval = interval;
            hive.bee_min_cost = minimum_cost;
        }
    } restore{hive, original_interval, original_minimum_cost};
    const auto destination{Assert(wallet->GetNewDestination(OutputType::LEGACY, "hive-bct-parent-height"))};
    const CScript creation{hive.bee_creation_script.begin(), hive.bee_creation_script.end()};
    const auto payout{wallet->GetHivePayoutScript(*destination)};
    BOOST_REQUIRE(payout);
    const auto bct_script{maza::BuildBctHoneyScript(creation, *payout)};
    BOOST_REQUIRE(bct_script);

    const auto* tip{m_node.chainman->ActiveChain().Tip()};
    BOOST_REQUIRE(tip);
    const int tip_height{chainman.ActiveChain().Height()};
    const int drop_height{hive.bee_min_difficulty ? 10 : 100000};
    BOOST_REQUIRE_GT(tip_height, drop_height);
    hive.bee_halving_interval = tip_height + 1 - drop_height;
    hive.bee_min_cost = 1;
    const auto legacy_cost{CalculateHiveBctCost(hive, tip_height, 1, false)};
    const auto inclusion_cost{CalculateHiveBctCost(hive, tip_height + 1, 1, false)};
    BOOST_REQUIRE(legacy_cost);
    BOOST_REQUIRE(inclusion_cost);
    BOOST_REQUIRE_NE(*legacy_cost, *inclusion_cost);
    const int inclusion_height{tip_height + 1};
    const TxStateConfirmed confirmed_state{tip->GetBlockHash(), inclusion_height, /*index=*/1};
    CMutableTransaction bct_mutable;
    bct_mutable.nLockTime = 1;
    constexpr int bee_count{7};
    bct_mutable.vout.emplace_back(bee_count * *legacy_cost, *bct_script);
    CTransactionRef bct_tx{MakeTransactionRef(bct_mutable)};
    const auto bct_txid{bct_tx->GetHash().GetHex()};
    {
        CWalletTx bct_wallet_tx{bct_tx, confirmed_state};
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->mapWallet.emplace(bct_tx->GetHash(), std::move(bct_wallet_tx)).second);
    }

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.args = Assert(m_node.args);
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet.get(), [](CWallet*) {});
    }
    const auto commands{GetWalletRPCCommands()};
    const auto command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "getbctinfo";
    })};
    BOOST_REQUIRE(command != commands.end());
    JSONRPCRequest request;
    request.context = &rpc_context;
    request.strMethod = "getbctinfo";
    request.params = UniValue{UniValue::VARR};
    request.params.push_back(bct_txid);
    UniValue result;
    BOOST_REQUIRE(command->actor(request, result, true));
    BOOST_REQUIRE(!result.find_value("bee_count").isNull());
    BOOST_CHECK_EQUAL(result.find_value("bee_count").getInt<int>(), bee_count);
    int inclusion_height_bee_count{0};
    BOOST_REQUIRE(InferHiveBeeCount(bee_count * *legacy_cost, *inclusion_cost,
                                    inclusion_height_bee_count));
    BOOST_CHECK_NE(inclusion_height_bee_count, bee_count);
}

BOOST_FIXTURE_TEST_CASE(MazaGetHiveInfoIncludesWalletBctWithExternalHoneyDestination, ListCoinsTestingSetup)
{
    const auto* tip{m_node.chainman->ActiveChain().Tip()};
    BOOST_REQUIRE(tip);
    const auto& hive{Params().GetConsensus().maza.hive_gate};
    const CScript creation{hive.bee_creation_script.begin(), hive.bee_creation_script.end()};
    const CTxDestination external_honey{PKHash{uint160{std::vector<unsigned char>(20, 0x42)}}};
    BOOST_CHECK(!wallet->IsMine(external_honey));
    const CScript honey_script{GetScriptForDestination(external_honey)};
    const auto bct_script{maza::BuildBctHoneyScript(creation, honey_script)};
    BOOST_REQUIRE(bct_script);
    const auto cost{CalculateHiveBctCost(hive, tip->nHeight, 1, false)};
    BOOST_REQUIRE(cost);
    constexpr int bee_count{5};
    CMutableTransaction bct_mutable;
    bct_mutable.nLockTime = 867;
    bct_mutable.vin.emplace_back(COutPoint{m_coinbase_txns.front()->GetHash(), 0});
    bct_mutable.vout.emplace_back(bee_count * *cost, *bct_script);
    CTransactionRef bct_tx{MakeTransactionRef(bct_mutable)};
    const auto bct_txid{bct_tx->GetHash().GetHex()};
    {
        CWalletTx wallet_tx{bct_tx, TxStateConfirmed{tip->GetBlockHash(), tip->nHeight, /*index=*/1}};
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->mapWallet.emplace(bct_tx->GetHash(), std::move(wallet_tx)).second);
    }
    CMutableTransaction foreign_bct_mutable;
    foreign_bct_mutable.nLockTime = 868;
    foreign_bct_mutable.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{1}), 0});
    foreign_bct_mutable.vout.emplace_back(bee_count * *cost, *bct_script);
    CTransactionRef foreign_bct_tx{MakeTransactionRef(foreign_bct_mutable)};
    {
        CWalletTx foreign_wallet_tx{foreign_bct_tx,
            TxStateConfirmed{tip->GetBlockHash(), tip->nHeight, /*index=*/2}};
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->mapWallet.emplace(
            foreign_bct_tx->GetHash(), std::move(foreign_wallet_tx)).second);
    }
    CMutableTransaction mixed_bct_mutable;
    mixed_bct_mutable.nLockTime = 869;
    mixed_bct_mutable.vin.emplace_back(COutPoint{m_coinbase_txns.front()->GetHash(), 0});
    mixed_bct_mutable.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{2}), 0});
    mixed_bct_mutable.vout.emplace_back(bee_count * *cost, *bct_script);
    CTransactionRef mixed_bct_tx{MakeTransactionRef(mixed_bct_mutable)};
    {
        CWalletTx mixed_wallet_tx{mixed_bct_tx,
            TxStateConfirmed{tip->GetBlockHash(), tip->nHeight, /*index=*/3}};
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->mapWallet.emplace(
            mixed_bct_tx->GetHash(), std::move(mixed_wallet_tx)).second);
    }
    const CKey watch_key{GenerateRandomKey()};
    const CTxDestination watch_destination{PKHash{watch_key.GetPubKey().GetID()}};
    const CScript watch_script{GetScriptForDestination(watch_destination)};
    {
        LOCK(wallet->cs_wallet);
        FlatSigningProvider watch_provider;
        std::string error;
        auto descriptors{Parse("addr(" + EncodeDestination(watch_destination) + ")",
                               watch_provider, error, /*require_checksum=*/false)};
        BOOST_REQUIRE_MESSAGE(descriptors.size() == 1, error);
        WalletDescriptor watch_descriptor{std::move(descriptors.front()), 0, 0, 0, 0};
        BOOST_REQUIRE(wallet->AddWalletDescriptor(watch_descriptor, watch_provider, "", false));
    }
    CMutableTransaction watch_funding_mutable;
    watch_funding_mutable.nLockTime = 870;
    watch_funding_mutable.vout.emplace_back(COIN, watch_script);
    CTransactionRef watch_funding_tx{MakeTransactionRef(watch_funding_mutable)};
    {
        CWalletTx watch_funding_wallet_tx{watch_funding_tx,
            TxStateConfirmed{tip->GetBlockHash(), tip->nHeight, /*index=*/4}};
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->mapWallet.emplace(
            watch_funding_tx->GetHash(), std::move(watch_funding_wallet_tx)).second);
        BOOST_REQUIRE(wallet->IsMine(COutPoint{watch_funding_tx->GetHash(), 0}));
        BOOST_CHECK(!wallet->IsSpendable(COutPoint{watch_funding_tx->GetHash(), 0}));
    }
    CMutableTransaction watch_bct_mutable;
    watch_bct_mutable.nLockTime = 871;
    watch_bct_mutable.vin.emplace_back(COutPoint{m_coinbase_txns.front()->GetHash(), 0});
    watch_bct_mutable.vin.emplace_back(COutPoint{watch_funding_tx->GetHash(), 0});
    watch_bct_mutable.vout.emplace_back(bee_count * *cost, *bct_script);
    CTransactionRef watch_bct_tx{MakeTransactionRef(watch_bct_mutable)};
    {
        CWalletTx watch_bct_wallet_tx{watch_bct_tx,
            TxStateConfirmed{tip->GetBlockHash(), tip->nHeight, /*index=*/5}};
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->mapWallet.emplace(
            watch_bct_tx->GetHash(), std::move(watch_bct_wallet_tx)).second);
    }
    const CKey partial_key_a{GenerateRandomKey()};
    const CKey partial_key_b{GenerateRandomKey()};
    const std::vector<CPubKey> partial_pubkeys{partial_key_a.GetPubKey(), partial_key_b.GetPubKey()};
    const CScript partial_redeem_script{GetScriptForMultisig(2, partial_pubkeys)};
    const CScript partial_script{GetScriptForDestination(ScriptHash{partial_redeem_script})};
    {
        LOCK(wallet->cs_wallet);
        FlatSigningProvider partial_provider;
        partial_provider.keys.emplace(partial_key_a.GetPubKey().GetID(), partial_key_a);
        std::string error;
        auto descriptors{Parse("sh(multi(2," + HexStr(partial_pubkeys[0]) + "," +
                                   HexStr(partial_pubkeys[1]) + "))",
                               partial_provider, error, /*require_checksum=*/false)};
        BOOST_REQUIRE_MESSAGE(descriptors.size() == 1, error);
        WalletDescriptor partial_descriptor{std::move(descriptors.front()), 0, 0, 0, 0};
        BOOST_REQUIRE(wallet->AddWalletDescriptor(partial_descriptor, partial_provider, "", false));
    }
    CMutableTransaction partial_funding_mutable;
    partial_funding_mutable.nLockTime = 872;
    partial_funding_mutable.vout.emplace_back(COIN, partial_script);
    CTransactionRef partial_funding_tx{MakeTransactionRef(partial_funding_mutable)};
    {
        CWalletTx partial_funding_wallet_tx{partial_funding_tx,
            TxStateConfirmed{tip->GetBlockHash(), tip->nHeight, /*index=*/6}};
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->mapWallet.emplace(
            partial_funding_tx->GetHash(), std::move(partial_funding_wallet_tx)).second);
        BOOST_REQUIRE(wallet->IsMine(COutPoint{partial_funding_tx->GetHash(), 0}));
        BOOST_CHECK(!wallet->IsSpendable(COutPoint{partial_funding_tx->GetHash(), 0}));
    }
    CMutableTransaction partial_bct_mutable;
    partial_bct_mutable.nLockTime = 873;
    partial_bct_mutable.vin.emplace_back(COutPoint{m_coinbase_txns.front()->GetHash(), 0});
    partial_bct_mutable.vin.emplace_back(COutPoint{partial_funding_tx->GetHash(), 0});
    partial_bct_mutable.vout.emplace_back(bee_count * *cost, *bct_script);
    CTransactionRef partial_bct_tx{MakeTransactionRef(partial_bct_mutable)};
    {
        CWalletTx partial_bct_wallet_tx{partial_bct_tx,
            TxStateConfirmed{tip->GetBlockHash(), tip->nHeight, /*index=*/7}};
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->mapWallet.emplace(
            partial_bct_tx->GetHash(), std::move(partial_bct_wallet_tx)).second);
    }

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.args = Assert(m_node.args);
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet.get(), [](CWallet*) {});
    }
    const auto commands{GetWalletRPCCommands()};
    const auto command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "gethiveinfo";
    })};
    BOOST_REQUIRE(command != commands.end());
    JSONRPCRequest request;
    request.context = &rpc_context;
    request.strMethod = "gethiveinfo";
    request.params = UniValue{UniValue::VARR};
    request.params.push_back(false);
    request.params.push_back(1);
    UniValue result;
    BOOST_REQUIRE(command->actor(request, result, true));
    BOOST_CHECK_EQUAL(result.find_value("bct_count").getInt<int>(), 1);
    BOOST_REQUIRE_EQUAL(result.find_value("bees").size(), 1U);
    BOOST_CHECK_EQUAL(result.find_value("bees")[0].find_value("txid").get_str(), bct_txid);
    BOOST_CHECK_EQUAL(result.find_value("bees")[0].find_value("honey_address").get_str(),
                      EncodeDestination(external_honey));
}

BOOST_FIXTURE_TEST_CASE(MazaGetBctInfoUsesOnlyCanonicalCommunityContributionOutput, ListCoinsTestingSetup)
{
    auto& hive{const_cast<Consensus::Params&>(Params().GetConsensus()).maza.hive_gate};
    const CAmount original_minimum_cost{hive.bee_min_cost};
    const int original_cost_factor{hive.bee_cost_factor};
    const int original_contribution_factor{hive.contribution_factor};
    struct RestoreHiveCostParams {
        Consensus::Params::Maza::HiveGate& hive;
        CAmount minimum_cost;
        int cost_factor;
        int contribution_factor;
        ~RestoreHiveCostParams()
        {
            hive.bee_min_cost = minimum_cost;
            hive.bee_cost_factor = cost_factor;
            hive.contribution_factor = contribution_factor;
        }
    } restore{hive, original_minimum_cost, original_cost_factor, original_contribution_factor};
    hive.bee_min_cost = COIN;
    hive.bee_cost_factor = std::numeric_limits<int>::max();
    hive.contribution_factor = 3;
    const auto destination{Assert(wallet->GetNewDestination(OutputType::LEGACY, "hive-contribution-position"))};
    const CScript creation{hive.bee_creation_script.begin(), hive.bee_creation_script.end()};
    const CScript donation{hive.donation_script.begin(), hive.donation_script.end()};
    const auto payout{wallet->GetHivePayoutScript(*destination)};
    BOOST_REQUIRE(payout);
    const auto bct_script{maza::BuildBctHoneyScript(creation, *payout)};
    BOOST_REQUIRE(bct_script);
    const auto* tip{m_node.chainman->ActiveChain().Tip()};
    BOOST_REQUIRE(tip);
    const auto cost{CalculateHiveBctCost(hive, tip->nHeight, 6, false)};
    BOOST_REQUIRE(cost);
    BOOST_CHECK_EQUAL(*cost, 6 * COIN);
    const CAmount contribution{maza::LegacyHiveContribution(*cost, hive.contribution_factor)};
    BOOST_CHECK_EQUAL(contribution, 3 * COIN);
    const CAmount bct_value{*cost - contribution};
    const TxStateConfirmed confirmed{tip->GetBlockHash(), tip->nHeight, /*index=*/1};
    std::array<std::string, 2> txids;
    for (int test_case{0}; test_case < 2; ++test_case) {
        CMutableTransaction tx;
        tx.nLockTime = static_cast<uint32_t>(890 + test_case);
        tx.vout.emplace_back(bct_value, *bct_script);
        if (test_case == 0) {
            tx.vout.emplace_back(contribution, donation);
        } else {
            tx.vout.emplace_back(contribution, *payout);
            tx.vout.emplace_back(contribution, donation);
        }
        CTransactionRef tx_ref{MakeTransactionRef(tx)};
        txids[test_case] = tx_ref->GetHash().GetHex();
        CWalletTx wallet_tx{tx_ref, confirmed};
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->mapWallet.emplace(tx_ref->GetHash(), std::move(wallet_tx)).second);
    }

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.args = Assert(m_node.args);
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet.get(), [](CWallet*) {});
    }
    const auto commands{GetWalletRPCCommands()};
    const auto command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "getbctinfo";
    })};
    BOOST_REQUIRE(command != commands.end());
    for (int test_case{0}; test_case < 2; ++test_case) {
        JSONRPCRequest request;
        request.context = &rpc_context;
        request.strMethod = "getbctinfo";
        request.params = UniValue{UniValue::VARR};
        request.params.push_back(txids[test_case]);
        UniValue result;
        BOOST_REQUIRE(command->actor(request, result, true));
        BOOST_CHECK_EQUAL(result.find_value("community_contrib").get_bool(), test_case == 0);
        BOOST_CHECK_EQUAL(AmountFromValue(result.find_value("contribution_value")),
                          test_case == 0 ? contribution : 0);
        if (test_case == 0) BOOST_CHECK_EQUAL(result.find_value("bee_count").getInt<int>(), 6);
    }
}

BOOST_FIXTURE_TEST_CASE(MazaGetHiveInfoAggregatesContributedBctsAtParentHeight, ListCoinsTestingSetup)
{
    auto& consensus{const_cast<Consensus::Params&>(Params().GetConsensus())};
    auto& hive{consensus.maza.hive_gate};
    const int original_interval{hive.bee_halving_interval};
    const CAmount original_minimum_cost{hive.bee_min_cost};
    struct RestoreCostParams {
        Consensus::Params::Maza::HiveGate& hive;
        int interval;
        CAmount minimum_cost;
        ~RestoreCostParams() { hive.bee_halving_interval = interval; hive.bee_min_cost = minimum_cost; }
    } restore{hive, original_interval, original_minimum_cost};

    const int tip_height{m_node.chainman->ActiveChain().Height()};
    BOOST_REQUIRE_GT(tip_height, 10);
    hive.bee_min_cost = 1;
    std::optional<int> boundary_interval;
    for (int interval{1}; interval <= tip_height && !boundary_interval; ++interval) {
        hive.bee_halving_interval = interval;
        const auto before{CalculateHiveBctCost(hive, tip_height - 1, 1, false)};
        const auto after{CalculateHiveBctCost(hive, tip_height, 1, false)};
        if (before && after && *before != *after) boundary_interval = interval;
    }
    BOOST_REQUIRE(boundary_interval);
    hive.bee_halving_interval = *boundary_interval;
    const auto parent_cost{CalculateHiveBctCost(hive, tip_height - 1, 1, false)};
    const auto inclusion_cost{CalculateHiveBctCost(hive, tip_height, 1, false)};
    BOOST_REQUIRE(parent_cost);
    BOOST_REQUIRE(inclusion_cost);
    BOOST_REQUIRE_NE(*parent_cost, *inclusion_cost);

    const auto destination{Assert(wallet->GetNewDestination(OutputType::LEGACY, "hive-parent-summary"))};
    const CScript creation{hive.bee_creation_script.begin(), hive.bee_creation_script.end()};
    const CScript donation{hive.donation_script.begin(), hive.donation_script.end()};
    const auto payout{wallet->GetHivePayoutScript(*destination)};
    BOOST_REQUIRE(payout);
    const auto bct_script{maza::BuildBctHoneyScript(creation, *payout)};
    BOOST_REQUIRE(bct_script);
    constexpr int bees{7};
    const CAmount gross{bees * *parent_cost};
    const CAmount contribution{maza::LegacyHiveContribution(gross, hive.contribution_factor)};
    const CAmount bct_amount{gross - contribution};
    const auto* tip{m_node.chainman->ActiveChain().Tip()};
    BOOST_REQUIRE(tip);
    const TxStateConfirmed state{tip->GetBlockHash(), tip_height, /*index=*/1};
    for (int i{0}; i < 2; ++i) {
        CMutableTransaction tx;
        tx.nLockTime = static_cast<uint32_t>(910 + i);
        tx.vin.emplace_back(COutPoint{m_coinbase_txns.front()->GetHash(), 0});
        tx.vout.emplace_back(i == 0 ? bct_amount : gross, *bct_script);
        if (i == 0) tx.vout.emplace_back(contribution, donation);
        CTransactionRef tx_ref{MakeTransactionRef(tx)};
        CWalletTx wallet_tx{tx_ref, state};
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->mapWallet.emplace(tx_ref->GetHash(), std::move(wallet_tx)).second);
    }

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.args = Assert(m_node.args);
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet.get(), [](CWallet*) {});
    }
    const auto commands{GetWalletRPCCommands()};
    const auto command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "gethiveinfo";
    })};
    BOOST_REQUIRE(command != commands.end());
    JSONRPCRequest request;
    request.context = &rpc_context;
    request.strMethod = "gethiveinfo";
    request.params = UniValue{UniValue::VARR};
    request.params.push_back(false);
    request.params.push_back(1);
    UniValue result;
    BOOST_REQUIRE(command->actor(request, result, true));
    BOOST_CHECK_EQUAL(result.find_value("bct_count").getInt<int>(), 2);
    BOOST_REQUIRE_EQUAL(result.find_value("bees").size(), 2U);
    BOOST_CHECK_EQUAL(result.find_value("summary").find_value("bee_count").getInt<int>(), 2 * bees);
    BOOST_CHECK_EQUAL(AmountFromValue(result.find_value("summary").find_value("bee_fee_paid")), 2 * gross);
    int contributed{0};
    const UniValue& bee_entries{result.find_value("bees")};
    for (size_t i{0}; i < bee_entries.size(); ++i) {
        const UniValue& entry{bee_entries[i]};
        if (entry.find_value("community_contrib").get_bool()) ++contributed;
        BOOST_CHECK_EQUAL(AmountFromValue(entry.find_value("bee_fee_paid")), gross);
    }
    BOOST_CHECK_EQUAL(contributed, 1);
}

BOOST_FIXTURE_TEST_CASE(MazaGetHiveInfoHonorsZeroHoneyConfirmations, ListCoinsTestingSetup)
{
    auto& hive{const_cast<Consensus::Params&>(Params().GetConsensus()).maza.hive_gate};
    const int original_gestation{hive.bee_gestation_blocks};
    struct RestoreHiveGestation {
        Consensus::Params::Maza::HiveGate& hive;
        int gestation;
        ~RestoreHiveGestation() { hive.bee_gestation_blocks = gestation; }
    } restore{hive, original_gestation};
    hive.bee_gestation_blocks = 0;
    const auto destination{Assert(wallet->GetNewDestination(OutputType::LEGACY, "hive-zero-conf"))};
    const CScript creation{hive.bee_creation_script.begin(), hive.bee_creation_script.end()};
    const auto payout{wallet->GetHivePayoutScript(*destination)};
    BOOST_REQUIRE(payout);
    const auto bct_script{maza::BuildBctHoneyScript(creation, *payout)};
    BOOST_REQUIRE(bct_script);
    const auto* tip{m_node.chainman->ActiveChain().Tip()};
    BOOST_REQUIRE(tip);
    const auto cost{CalculateHiveBctCost(hive, tip->nHeight, 1, false)};
    BOOST_REQUIRE(cost);

    CMutableTransaction bct_mutable;
    bct_mutable.vin.emplace_back(COutPoint{m_coinbase_txns.front()->GetHash(), 0});
    bct_mutable.vout.emplace_back(*cost, *bct_script);
    CTransactionRef bct_tx{MakeTransactionRef(bct_mutable)};
    const std::string bct_txid{bct_tx->GetHash().GetHex()};
    {
        CWalletTx bct_wallet_tx{bct_tx,
            TxStateConfirmed{tip->GetBlockHash(), tip->nHeight, /*index=*/1}};
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->mapWallet.emplace(bct_tx->GetHash(), std::move(bct_wallet_tx)).second);
    }

    const maza::HiveProofFields proof_fields{0, static_cast<uint32_t>(tip->nHeight), false, bct_txid, {}};
    const auto proof{maza::EncodeHiveProofScript(proof_fields)};
    BOOST_REQUIRE(proof);
    CMutableTransaction unconfirmed_hive_coinbase;
    unconfirmed_hive_coinbase.vin.emplace_back();
    unconfirmed_hive_coinbase.vout.emplace_back(0, CScript{proof->begin(), proof->end()});
    unconfirmed_hive_coinbase.vout.emplace_back(COIN, *payout);
    {
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->AddToWallet(MakeTransactionRef(unconfirmed_hive_coinbase), TxStateInactive{}));
    }

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.args = Assert(m_node.args);
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet.get(), [](CWallet*) {});
    }
    const auto commands{GetWalletRPCCommands()};
    const auto command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "gethiveinfo";
    })};
    BOOST_REQUIRE(command != commands.end());

    const auto get_hive_info{[&](int min_confirms, UniValue& result) {
        JSONRPCRequest request;
        request.context = &rpc_context;
        request.strMethod = "gethiveinfo";
        request.params = UniValue{UniValue::VARR};
        request.params.push_back(false);
        request.params.push_back(min_confirms);
        return command->actor(request, result, true);
    }};
    UniValue default_confirms;
    BOOST_REQUIRE(get_hive_info(1, default_confirms));
    BOOST_CHECK_EQUAL(default_confirms.find_value("summary").find_value("blocks_found").getInt<int>(), 0);
    BOOST_CHECK_EQUAL(AmountFromValue(default_confirms.find_value("summary").find_value("rewards_paid")), 0);

    UniValue zero_confirms;
    BOOST_REQUIRE(get_hive_info(0, zero_confirms));
    BOOST_CHECK_EQUAL(zero_confirms.find_value("summary").find_value("blocks_found").getInt<int>(), 1);
    BOOST_CHECK_EQUAL(AmountFromValue(zero_confirms.find_value("summary").find_value("rewards_paid")), COIN);

    UniValue negative_confirms;
    BOOST_REQUIRE(get_hive_info(-1, negative_confirms));
    BOOST_CHECK_EQUAL(negative_confirms.find_value("summary").find_value("blocks_found").getInt<int>(), 1);
    BOOST_CHECK_EQUAL(AmountFromValue(negative_confirms.find_value("summary").find_value("rewards_paid")), COIN);
}

BOOST_FIXTURE_TEST_CASE(MazaGetHiveInfoExcludesImmatureBctRewards, ListCoinsTestingSetup)
{
    const ChainType original_chain{Params().GetChainType()};
    auto& hive{const_cast<Consensus::Params&>(Params().GetConsensus()).maza.hive_gate};
    const int original_gestation{hive.bee_gestation_blocks};
    const int original_lifespan{hive.bee_lifespan_blocks};
    struct RestoreHiveAge {
        ChainType chain;
        int gestation;
        int lifespan;
        ~RestoreHiveAge()
        {
            SelectParams(chain);
            auto& hive{const_cast<Consensus::Params&>(Params().GetConsensus()).maza.hive_gate};
            hive.bee_gestation_blocks = gestation;
            hive.bee_lifespan_blocks = lifespan;
        }
    } restore{original_chain, original_gestation, original_lifespan};
    hive.bee_gestation_blocks = 2;
    hive.bee_lifespan_blocks = 100;

    const auto destination{Assert(wallet->GetNewDestination(OutputType::LEGACY, "hive-immature-reward"))};
    const CScript creation{hive.bee_creation_script.begin(), hive.bee_creation_script.end()};
    const auto payout{wallet->GetHivePayoutScript(*destination)};
    BOOST_REQUIRE(payout);
    const auto bct_script{maza::BuildBctHoneyScript(creation, *payout)};
    BOOST_REQUIRE(bct_script);
    const auto* tip{m_node.chainman->ActiveChain().Tip()};
    BOOST_REQUIRE(tip);
    const auto cost{CalculateHiveBctCost(hive, tip->nHeight, 1, false)};
    BOOST_REQUIRE(cost);

    CMutableTransaction bct_mutable;
    bct_mutable.vin.emplace_back(COutPoint{m_coinbase_txns.front()->GetHash(), 0});
    bct_mutable.vout.emplace_back(*cost, *bct_script);
    CTransactionRef bct_tx{MakeTransactionRef(bct_mutable)};
    const std::string bct_txid{bct_tx->GetHash().GetHex()};
    {
        CWalletTx bct_wallet_tx{bct_tx,
            TxStateConfirmed{tip->GetBlockHash(), tip->nHeight, /*index=*/1}};
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->mapWallet.emplace(bct_tx->GetHash(), std::move(bct_wallet_tx)).second);
    }

    const maza::HiveProofFields proof_fields{0, static_cast<uint32_t>(tip->nHeight), false, bct_txid, {}};
    const auto proof{maza::EncodeHiveProofScript(proof_fields)};
    BOOST_REQUIRE(proof);
    CMutableTransaction hive_coinbase;
    hive_coinbase.vin.emplace_back();
    hive_coinbase.vout.emplace_back(0, CScript{proof->begin(), proof->end()});
    hive_coinbase.vout.emplace_back(COIN, *payout);
    // Later outputs can reuse the honey script, but legacy GetBCT reads only
    // canonical vout[1] for the Hive reward amount.
    hive_coinbase.vout.emplace_back(2 * COIN, *payout);
    {
        CWalletTx hive_coinbase_wallet_tx{MakeTransactionRef(hive_coinbase),
            TxStateConfirmed{tip->GetBlockHash(), tip->nHeight, /*index=*/2}};
        const auto hive_coinbase_txid{hive_coinbase_wallet_tx.GetHash()};
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->mapWallet.emplace(
            hive_coinbase_txid, std::move(hive_coinbase_wallet_tx)).second);
    }
    CMutableTransaction zero_reward_hive_coinbase;
    zero_reward_hive_coinbase.vin.emplace_back();
    zero_reward_hive_coinbase.vout.emplace_back(0, CScript{proof->begin(), proof->end()});
    zero_reward_hive_coinbase.vout.emplace_back(0, *payout);
    {
        CWalletTx zero_reward_wallet_tx{MakeTransactionRef(zero_reward_hive_coinbase),
            TxStateConfirmed{tip->GetBlockHash(), tip->nHeight, /*index=*/3}};
        const auto zero_reward_txid{zero_reward_wallet_tx.GetHash()};
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->mapWallet.emplace(
            zero_reward_txid, std::move(zero_reward_wallet_tx)).second);
    }
    const CTxDestination alternate_destination{PKHash{uint160{std::vector<unsigned char>(20, 0x43)}}};
    const CScript alternate_payout{GetScriptForDestination(alternate_destination)};
    BOOST_REQUIRE(alternate_payout != *payout);
    CMutableTransaction alternate_payout_hive_coinbase;
    alternate_payout_hive_coinbase.vin.emplace_back();
    alternate_payout_hive_coinbase.vout.emplace_back(0, CScript{proof->begin(), proof->end()});
    alternate_payout_hive_coinbase.vout.emplace_back(2 * COIN, alternate_payout);
    {
        CWalletTx alternate_payout_wallet_tx{MakeTransactionRef(alternate_payout_hive_coinbase),
            TxStateConfirmed{tip->GetBlockHash(), tip->nHeight, /*index=*/4}};
        const auto alternate_payout_txid{alternate_payout_wallet_tx.GetHash()};
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->mapWallet.emplace(
            alternate_payout_txid, std::move(alternate_payout_wallet_tx)).second);
    }
    auto mixed_case_proof{*proof};
    bool mixed_case_txid{false};
    for (std::size_t i{0}; i < bct_txid.size(); ++i) {
        const unsigned char ch{static_cast<unsigned char>(bct_txid[i])};
        if (ch >= 'a' && ch <= 'f') {
            mixed_case_proof[14 + i] = static_cast<unsigned char>(ch - ('a' - 'A'));
            mixed_case_txid = true;
            break;
        }
    }
    BOOST_REQUIRE(mixed_case_txid);
    CMutableTransaction mixed_case_hive_coinbase;
    mixed_case_hive_coinbase.vin.emplace_back();
    mixed_case_hive_coinbase.vout.emplace_back(0, CScript{mixed_case_proof.begin(), mixed_case_proof.end()});
    mixed_case_hive_coinbase.vout.emplace_back(5 * COIN, *payout);
    {
        CWalletTx mixed_case_wallet_tx{MakeTransactionRef(mixed_case_hive_coinbase),
            TxStateConfirmed{tip->GetBlockHash(), tip->nHeight, /*index=*/5}};
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->mapWallet.emplace(
            mixed_case_wallet_tx.GetHash(), std::move(mixed_case_wallet_tx)).second);
    }

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.args = Assert(m_node.args);
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet.get(), [](CWallet*) {});
    }
    const auto commands{GetWalletRPCCommands()};
    const auto command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "gethiveinfo";
    })};
    BOOST_REQUIRE(command != commands.end());
    JSONRPCRequest request;
    request.context = &rpc_context;
    request.strMethod = "gethiveinfo";
    request.params = UniValue{UniValue::VARR};
    request.params.push_back(false);
    request.params.push_back(1);
    UniValue result;
    BOOST_REQUIRE(command->actor(request, result, true));
    const UniValue& bees{result.find_value("bees")};
    BOOST_REQUIRE(bees.isArray());
    BOOST_REQUIRE_EQUAL(bees.size(), 1U);
    BOOST_CHECK_EQUAL(bees[0].find_value("bee_status").get_str(), "immature");
    BOOST_CHECK_EQUAL(bees[0].find_value("blocks_found").getInt<int>(), 0);
    BOOST_CHECK_EQUAL(AmountFromValue(bees[0].find_value("rewards_paid")), 0);
    BOOST_CHECK_EQUAL(result.find_value("summary").find_value("blocks_found").getInt<int>(), 0);
    BOOST_CHECK_EQUAL(AmountFromValue(result.find_value("summary").find_value("rewards_paid")), 0);

    // Expired BCTs remain reward-scannable when requested, while the default
    // gethiveinfo view hides the expired entry and its reward totals.
    hive.bee_gestation_blocks = 0;
    hive.bee_lifespan_blocks = 0;
    const auto get_hive_info{[&](bool include_dead) {
        JSONRPCRequest age_request;
        age_request.context = &rpc_context;
        age_request.strMethod = "gethiveinfo";
        age_request.params = UniValue{UniValue::VARR};
        age_request.params.push_back(include_dead);
        age_request.params.push_back(1);
        UniValue age_result;
        BOOST_REQUIRE(command->actor(age_request, age_result, true));
        return age_result;
    }};
    const UniValue included_expired{get_hive_info(true)};
    const UniValue& expired_bees{included_expired.find_value("bees")};
    BOOST_REQUIRE(expired_bees.isArray());
    BOOST_REQUIRE_EQUAL(expired_bees.size(), 1U);
    BOOST_CHECK_EQUAL(expired_bees[0].find_value("bee_status").get_str(), "expired");
    BOOST_CHECK_EQUAL(expired_bees[0].find_value("blocks_found").getInt<int>(), 3);
    BOOST_CHECK_EQUAL(AmountFromValue(expired_bees[0].find_value("rewards_paid")), 3 * COIN);
    BOOST_CHECK_EQUAL(included_expired.find_value("summary").find_value("blocks_found").getInt<int>(), 3);
    BOOST_CHECK_EQUAL(AmountFromValue(included_expired.find_value("summary").find_value("rewards_paid")), 3 * COIN);

    const auto bct_info_command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "getbctinfo";
    })};
    BOOST_REQUIRE(bct_info_command != commands.end());
    JSONRPCRequest bct_info_request;
    bct_info_request.context = &rpc_context;
    bct_info_request.strMethod = "getbctinfo";
    bct_info_request.params = UniValue{UniValue::VARR};
    bct_info_request.params.push_back(bct_txid);
    UniValue bct_info;
    BOOST_REQUIRE(bct_info_command->actor(bct_info_request, bct_info, true));
    BOOST_CHECK_EQUAL(bct_info.find_value("blocks_found").getInt<int>(), 3);
    BOOST_CHECK_EQUAL(AmountFromValue(bct_info.find_value("rewards_paid")), 3 * COIN);

    const UniValue hidden_expired{get_hive_info(false)};
    BOOST_CHECK_EQUAL(hidden_expired.find_value("bees").size(), 0U);
    BOOST_CHECK_EQUAL(hidden_expired.find_value("dead_bct_count").getInt<int>(), 1);
    BOOST_CHECK_EQUAL(hidden_expired.find_value("summary").find_value("blocks_found").getInt<int>(), 0);
    BOOST_CHECK_EQUAL(AmountFromValue(hidden_expired.find_value("summary").find_value("rewards_paid")), 0);

    const auto sibling_destination{Assert(wallet->GetNewDestination(OutputType::LEGACY, "hive-sibling-bct"))};
    const auto sibling_payout{wallet->GetHivePayoutScript(*sibling_destination)};
    BOOST_REQUIRE(sibling_payout);
    const auto sibling_bct_script{maza::BuildBctHoneyScript(creation, *sibling_payout)};
    BOOST_REQUIRE(sibling_bct_script);
    CMutableTransaction sibling_bct_mutable;
    sibling_bct_mutable.nLockTime = 99;
    sibling_bct_mutable.vout.emplace_back(*cost, *sibling_bct_script);
    CTransactionRef sibling_bct_tx{MakeTransactionRef(sibling_bct_mutable)};
    const std::string sibling_bct_txid{sibling_bct_tx->GetHash().GetHex()};
    {
        CWalletTx sibling_bct_wallet_tx{sibling_bct_tx,
            TxStateConfirmed{tip->GetBlockHash(), tip->nHeight, /*index=*/5}};
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->mapWallet.emplace(
            sibling_bct_tx->GetHash(), std::move(sibling_bct_wallet_tx)).second);
    }
    const maza::HiveProofFields sibling_proof_fields{
        0, static_cast<uint32_t>(tip->nHeight), false, sibling_bct_txid, {}};
    const auto sibling_proof{maza::EncodeHiveProofScript(sibling_proof_fields)};
    BOOST_REQUIRE(sibling_proof);
    CMutableTransaction sibling_hive_coinbase;
    sibling_hive_coinbase.vin.emplace_back();
    sibling_hive_coinbase.vout.emplace_back(0, CScript{sibling_proof->begin(), sibling_proof->end()});
    sibling_hive_coinbase.vout.emplace_back(4 * COIN, *sibling_payout);
    {
        CWalletTx sibling_coinbase_wallet_tx{MakeTransactionRef(sibling_hive_coinbase),
            TxStateConfirmed{tip->GetBlockHash(), tip->nHeight, /*index=*/6}};
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->mapWallet.emplace(
            sibling_coinbase_wallet_tx.GetHash(), std::move(sibling_coinbase_wallet_tx)).second);
    }
    const auto read_bct_info{[&](const std::string& query_txid) {
        JSONRPCRequest sibling_request;
        sibling_request.context = &rpc_context;
        sibling_request.strMethod = "getbctinfo";
        sibling_request.params = UniValue{UniValue::VARR};
        sibling_request.params.push_back(query_txid);
        UniValue sibling_result;
        BOOST_REQUIRE(bct_info_command->actor(sibling_request, sibling_result, true));
        return sibling_result;
    }};
    const UniValue primary_after_sibling{read_bct_info(bct_txid)};
    BOOST_CHECK_EQUAL(primary_after_sibling.find_value("blocks_found").getInt<int>(), 3);
    BOOST_CHECK_EQUAL(AmountFromValue(primary_after_sibling.find_value("rewards_paid")), 3 * COIN);
    const UniValue sibling_info{read_bct_info(sibling_bct_txid)};
    BOOST_CHECK_EQUAL(sibling_info.find_value("blocks_found").getInt<int>(), 1);
    BOOST_CHECK_EQUAL(AmountFromValue(sibling_info.find_value("rewards_paid")), 4 * COIN);

    {
    SelectParams(ChainType::MAIN);
    auto& main_hive{const_cast<Consensus::Params&>(Params().GetConsensus()).maza.hive_gate};
    struct RestoreMainHiveParams {
        ChainType chain;
        int gestation;
        int lifespan;
        ~RestoreMainHiveParams()
        {
            auto& hive{const_cast<Consensus::Params&>(Params().GetConsensus()).maza.hive_gate};
            hive.bee_gestation_blocks = gestation;
            hive.bee_lifespan_blocks = lifespan;
            SelectParams(chain);
        }
    } restore_main_params{original_chain, main_hive.bee_gestation_blocks, main_hive.bee_lifespan_blocks};
    main_hive.bee_gestation_blocks = 0;
    main_hive.bee_lifespan_blocks = 0;

    const CScript main_creation{main_hive.bee_creation_script.begin(), main_hive.bee_creation_script.end()};
    const auto main_bct_script{maza::BuildBctHoneyScript(main_creation, *sibling_payout)};
    BOOST_REQUIRE(main_bct_script);
    const auto main_cost{CalculateHiveBctCost(main_hive, tip->nHeight, 1, false)};
    BOOST_REQUIRE(main_cost);
    CMutableTransaction main_bct_mutable;
    main_bct_mutable.vout.emplace_back(*main_cost, *main_bct_script);
    CTransactionRef main_bct_tx;
    std::string main_bct_txid;
    for (uint32_t lock_time{0}; lock_time < 100000; ++lock_time) {
        main_bct_mutable.nLockTime = lock_time;
        auto candidate{MakeTransactionRef(main_bct_mutable)};
        const std::string candidate_txid{candidate->GetHash().GetHex()};
        if (candidate_txid.starts_with("00")) {
            main_bct_tx = std::move(candidate);
            main_bct_txid = candidate_txid;
            break;
        }
    }
    BOOST_REQUIRE(main_bct_tx);
    const std::string main_alias{"0x" + main_bct_txid.substr(2)};
    BOOST_REQUIRE_EQUAL(main_alias.size(), main_bct_txid.size());
    {
        CWalletTx main_bct_wallet_tx{main_bct_tx,
            TxStateConfirmed{tip->GetBlockHash(), tip->nHeight, /*index=*/7}};
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->mapWallet.emplace(
            main_bct_tx->GetHash(), std::move(main_bct_wallet_tx)).second);
    }
    const maza::HiveProofFields main_proof_fields{
        0, static_cast<uint32_t>(tip->nHeight), false, main_bct_txid, {}};
    const auto main_proof{maza::EncodeHiveProofScript(main_proof_fields)};
    BOOST_REQUIRE(main_proof);
    auto main_alias_proof{*main_proof};
    for (std::size_t i{0}; i < main_alias.size(); ++i) {
        main_alias_proof[14 + i] = static_cast<unsigned char>(main_alias[i]);
    }
    CMutableTransaction main_matching_coinbase;
    main_matching_coinbase.vin.emplace_back();
    main_matching_coinbase.vout.emplace_back(0, CScript{main_proof->begin(), main_proof->end()});
    main_matching_coinbase.vout.emplace_back(4 * COIN, *sibling_payout);
    CMutableTransaction main_alias_coinbase;
    main_alias_coinbase.vin.emplace_back();
    main_alias_coinbase.vout.emplace_back(0, CScript{main_alias_proof.begin(), main_alias_proof.end()});
    main_alias_coinbase.vout.emplace_back(6 * COIN, *sibling_payout);
    {
        LOCK(wallet->cs_wallet);
        for (const auto* candidate : {&main_matching_coinbase, &main_alias_coinbase}) {
            CWalletTx hive_coinbase_wallet_tx{MakeTransactionRef(*candidate),
                TxStateConfirmed{tip->GetBlockHash(), tip->nHeight, /*index=*/8}};
            BOOST_REQUIRE(wallet->mapWallet.emplace(
                hive_coinbase_wallet_tx.GetHash(), std::move(hive_coinbase_wallet_tx)).second);
        }
    }
    const UniValue main_info{read_bct_info(main_bct_txid)};
    BOOST_CHECK_EQUAL(main_info.find_value("blocks_found").getInt<int>(), 1);
    BOOST_CHECK_EQUAL(AmountFromValue(main_info.find_value("rewards_paid")), 4 * COIN);
    }
    BOOST_CHECK(Params().GetChainType() == original_chain);
}

BOOST_FIXTURE_TEST_CASE(MazaGetHiveInfoAllowsAggregateRewardsAboveMazaRange, ListCoinsTestingSetup)
{
    const auto destination{Assert(wallet->GetNewDestination(OutputType::LEGACY, "hive-reward-range"))};
    const auto& hive{Params().GetConsensus().maza.hive_gate};
    const CScript creation{hive.bee_creation_script.begin(), hive.bee_creation_script.end()};
    const auto payout{wallet->GetHivePayoutScript(*destination)};
    BOOST_REQUIRE(payout);
    const auto bct_script{maza::BuildBctHoneyScript(creation, *payout)};
    BOOST_REQUIRE(bct_script);
    const auto* tip{m_node.chainman->ActiveChain().Tip()};
    BOOST_REQUIRE(tip);
    const CAmount max_money{Params().GetConsensus().max_money};
    const CAmount reward_per_bct{max_money / 3 + 1};
    BOOST_REQUIRE_GT(reward_per_bct, max_money / 3);
    BOOST_REQUIRE_LE(reward_per_bct, max_money);
    BOOST_REQUIRE_GT(tip->nHeight, hive.bee_gestation_blocks);
    const int bct_height{tip->nHeight - hive.bee_gestation_blocks};
    const auto* bct_block{m_node.chainman->ActiveChain()[bct_height]};
    BOOST_REQUIRE(bct_block);
    const auto cost_height{LegacyHiveBctCostHeight(bct_height)};
    BOOST_REQUIRE(cost_height);
    const auto cost_per_bee{CalculateHiveBctCost(hive, *cost_height, 1, false)};
    BOOST_REQUIRE(cost_per_bee);
    BOOST_REQUIRE_GT(*cost_per_bee, 0);
    BOOST_REQUIRE_LE(*cost_per_bee, max_money / 3);

    const TxStateConfirmed bct_state{bct_block->GetBlockHash(), bct_height, /*index=*/1};
    const TxStateConfirmed hive_state{tip->GetBlockHash(), tip->nHeight, /*index=*/2};
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK(wallet->IsSpendable(COutPoint{m_coinbase_txns.front()->GetHash(), 0}));
    }
    std::vector<std::string> bct_txids;
    for (int i{0}; i < 3; ++i) {
        CMutableTransaction bct_mutable;
        bct_mutable.nLockTime = static_cast<uint32_t>(i + 1);
        bct_mutable.vin.emplace_back(COutPoint{m_coinbase_txns.front()->GetHash(), 0});
        bct_mutable.vout.emplace_back(*cost_per_bee, *bct_script);
        CTransactionRef bct_tx{MakeTransactionRef(bct_mutable)};
        const std::string bct_txid{bct_tx->GetHash().GetHex()};
        CWalletTx bct_wallet_tx{bct_tx, bct_state};
        {
            LOCK(wallet->cs_wallet);
            BOOST_REQUIRE(wallet->mapWallet.emplace(bct_tx->GetHash(), std::move(bct_wallet_tx)).second);
        }
        bct_txids.push_back(bct_txid);

        // getbctinfo matches the canonical Maza proof envelope and BCT txid;
        // consensus signature validation is intentionally outside this RPC-total test.
        const maza::HiveProofFields proof_fields{
            /*bee_nonce=*/0, static_cast<uint32_t>(tip->nHeight),
            /*community_contribution=*/false, bct_txid, {}};
        const auto proof_bytes{maza::EncodeHiveProofScript(proof_fields)};
        BOOST_REQUIRE(proof_bytes);
        for (int reward_index{0}; reward_index < 4; ++reward_index) {
            CMutableTransaction coinbase_mutable;
            coinbase_mutable.nLockTime = static_cast<uint32_t>(i * 3 + reward_index + 101);
            coinbase_mutable.vin.emplace_back();
            coinbase_mutable.vout.emplace_back(
                0, CScript{proof_bytes->begin(), proof_bytes->end()});
            coinbase_mutable.vout.emplace_back(reward_index == 3 ? 0 : reward_per_bct, *payout);
            if (reward_index == 0) coinbase_mutable.vout.emplace_back(1, *payout);
            CWalletTx coinbase_wallet_tx{MakeTransactionRef(coinbase_mutable), hive_state};
            const auto coinbase_txid{coinbase_wallet_tx.GetHash()};
            {
                LOCK(wallet->cs_wallet);
                BOOST_REQUIRE(wallet->mapWallet.emplace(
                    coinbase_txid, std::move(coinbase_wallet_tx)).second);
            }
        }
    }

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.args = Assert(m_node.args);
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet.get(), [](CWallet*) {});
    }
    const auto commands{GetWalletRPCCommands()};
    const auto bct_info_command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "getbctinfo";
    })};
    const auto hive_info_command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "gethiveinfo";
    })};
    BOOST_REQUIRE(bct_info_command != commands.end());
    BOOST_REQUIRE(hive_info_command != commands.end());
    for (const auto& txid : bct_txids) {
        JSONRPCRequest request;
        request.context = &rpc_context;
        request.strMethod = "getbctinfo";
        request.params = UniValue(UniValue::VARR);
        request.params.push_back(txid);
        UniValue result;
        BOOST_REQUIRE(bct_info_command->actor(request, result, true));
        BOOST_CHECK_EQUAL(result.find_value("blocks_found").getInt<int>(), 4);
        BOOST_CHECK_EQUAL(result.find_value("rewards_paid").getValStr(),
                          ValueFromAmount(3 * reward_per_bct).getValStr());
    }

    JSONRPCRequest summary_request;
    summary_request.context = &rpc_context;
    summary_request.strMethod = "gethiveinfo";
    summary_request.params = UniValue(UniValue::VARR);
    summary_request.params.push_back(false);
    summary_request.params.push_back(1);
    UniValue summary;
    BOOST_REQUIRE(hive_info_command->actor(summary_request, summary, true));
    const UniValue& summary_object{summary.find_value("summary")};
    BOOST_REQUIRE(summary_object.isObject());
    BOOST_CHECK_EQUAL(summary_object.find_value("rewards_paid").getValStr(),
                      ValueFromAmount(9 * reward_per_bct).getValStr());
    BOOST_CHECK_EQUAL(summary_object.find_value("blocks_found").getInt<int>(), 12);
    BOOST_CHECK_GT(9 * reward_per_bct, max_money);
}

BOOST_FIXTURE_TEST_CASE(MazaHiveProcessRejectClearsResult, ListCoinsTestingSetup)
{
    const auto destination{Assert(wallet->GetNewDestination(OutputType::LEGACY, "hive-reject"))};
    bool new_block{true};
    BlockValidationState validation_state;
    validation_state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "stale-test-state");

    // A malformed/unknown BCT must fail before internal block processing and
    // must not leak a caller's previous success or validation state into the
    // wallet-owned BeeKeeper result.
    BOOST_CHECK(!wallet->ProcessHiveBlock(
        *m_node.chainman, m_node.mempool.get(), *destination, /*bee_nonce=*/0,
        /*bct_height=*/0, /*community_contribution=*/false,
        std::string(64, '0'), "invalid-hive-challenge", &new_block,
        &validation_state));
    BOOST_CHECK(!new_block);
    BOOST_CHECK(validation_state.IsValid());
}

BOOST_FIXTURE_TEST_CASE(MazaBeeKeeperDisabledProcessClearsResult, ListCoinsTestingSetup)
{
    wallet->SetBeeKeeperEnabled(false);
    bool new_block{true};
    BlockValidationState validation_state;
    validation_state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "stale-disabled-state");

    BOOST_CHECK(!wallet->ProcessHiveBlock(
        *m_node.chainman, m_node.mempool.get(), CNoDestination(), /*bee_nonce=*/0,
        /*bct_height=*/0, /*community_contribution=*/false,
        std::string(64, '0'), "disabled-hive-challenge", &new_block, &validation_state));
    BOOST_CHECK(!new_block);
    BOOST_CHECK(validation_state.IsValid());
}

BOOST_FIXTURE_TEST_CASE(MazaHiveProcessRejectAllowsOmittedResults, ListCoinsTestingSetup)
{
    const auto destination{Assert(wallet->GetNewDestination(OutputType::LEGACY, "hive-reject-null"))};

    // The wallet-owned entry point is also callable by an internal BeeKeeper
    // worker that does not need caller result storage.  A rejected request must
    // remain a normal false return rather than dereferencing optional outputs.
    BOOST_CHECK(!wallet->ProcessHiveBlock(
        *m_node.chainman, m_node.mempool.get(), *destination, /*bee_nonce=*/0,
        /*bct_height=*/0, /*community_contribution=*/false,
        std::string(64, '0'), "invalid-hive-challenge", nullptr, nullptr));
}

BOOST_FIXTURE_TEST_CASE(MazaHiveProcessRejectsStaleChallenge, ListCoinsTestingSetup)
{
    const auto destination{Assert(wallet->GetNewDestination(OutputType::LEGACY, "hive-stale-challenge"))};
    const int parent_height{m_node.chainman->ActiveChain().Height()};
    bool new_block{true};
    BlockValidationState validation_state;
    validation_state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "stale-state");

    // A wallet-owned BeeKeeper request must reject a challenge that does not
    // match the active tip before template assembly, and must not leak either
    // stale caller state or a false-positive new-block result.
    BOOST_CHECK(!wallet->ProcessHiveBlock(
        *m_node.chainman, m_node.mempool.get(), *destination, /*bee_nonce=*/7,
        /*bct_height=*/123, /*community_contribution=*/false,
        std::string(64, '0'), "stale-challenge", &new_block, &validation_state));
    BOOST_CHECK(!new_block);
    BOOST_CHECK(validation_state.IsValid());
    BOOST_CHECK_EQUAL(m_node.chainman->ActiveChain().Height(), parent_height);
}

void TestCoinsResult(ListCoinsTest& context, OutputType out_type, CAmount amount,
                     std::map<OutputType, size_t>& expected_coins_sizes)
{
    LOCK(context.wallet->cs_wallet);
    util::Result<CTxDestination> dest = Assert(context.wallet->GetNewDestination(out_type, ""));
    CWalletTx& wtx = context.AddTx(CRecipient{*dest, amount, /*fSubtractFeeFromAmount=*/true});
    CoinFilterParams filter;
    filter.skip_locked = false;
    CoinsResult available_coins = AvailableCoins(*context.wallet, nullptr, std::nullopt, filter);
    // Lock outputs so they are not spent in follow-up transactions
    for (uint32_t i = 0; i < wtx.GetTx()->vout.size(); i++) context.wallet->LockCoin({wtx.GetHash(), i}, /*persist=*/false);
    for (const auto& [type, size] : expected_coins_sizes) BOOST_CHECK_EQUAL(size, available_coins.coins[type].size());
}

BOOST_FIXTURE_TEST_CASE(BasicOutputTypesTest, ListCoinsTest)
{
    std::map<OutputType, size_t> expected_coins_sizes;
    for (const auto& out_type : OUTPUT_TYPES) { expected_coins_sizes[out_type] = 0U; }

    // Verify our wallet has one usable coinbase UTXO before starting
    // This UTXO is a P2PK, so it should show up in the Other bucket
    expected_coins_sizes[OutputType::UNKNOWN] = 1U;
    CoinsResult available_coins = WITH_LOCK(wallet->cs_wallet, return AvailableCoins(*wallet));
    BOOST_CHECK_EQUAL(available_coins.Size(), expected_coins_sizes[OutputType::UNKNOWN]);
    BOOST_CHECK_EQUAL(available_coins.coins[OutputType::UNKNOWN].size(), expected_coins_sizes[OutputType::UNKNOWN]);

    // We will create a self transfer for each of the OutputTypes and
    // verify it is put in the correct bucket after running GetAvailablecoins
    //
    // For each OutputType, We expect 2 UTXOs in our wallet following the self transfer:
    //   1. One UTXO as the recipient
    //   2. One UTXO from the change, due to payment address matching logic

    for (const auto& out_type : OUTPUT_TYPES) {
        if (out_type == OutputType::UNKNOWN) continue;
        if (out_type == OutputType::BECH32M && Params().GetConsensus().maza.enabled) {
            LOCK(wallet->cs_wallet);
            const auto dest = wallet->GetNewDestination(out_type, "");
            BOOST_CHECK(!dest);
            BOOST_CHECK(util::ErrorString(dest).original.find("Taproot (bech32m) addresses are not available") != std::string::npos);
            continue;
        }
        expected_coins_sizes[out_type] = 2U;
        TestCoinsResult(*this, out_type, 1 * COIN, expected_coins_sizes);
    }
}

BOOST_AUTO_TEST_CASE(MazaCoinFilterDefaultSupportsFullMoneyRange)
{
    const CoinFilterParams filter{};
    BOOST_CHECK_GT(filter.max_amount, MAX_MONEY);
    BOOST_CHECK_EQUAL(filter.max_amount, std::numeric_limits<CAmount>::max());
    BOOST_CHECK(!filter.min_sum_amount.has_value());

    auto exact_upstream_limit{filter};
    exact_upstream_limit.min_sum_amount = MAX_MONEY;
    BOOST_REQUIRE(exact_upstream_limit.min_sum_amount.has_value());
    BOOST_CHECK_EQUAL(*exact_upstream_limit.min_sum_amount, MAX_MONEY);
}

BOOST_FIXTURE_TEST_CASE(MazaWalletMoneyRangeUsesActiveConsensusLimit, TestChain100Setup)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    BOOST_CHECK_EQUAL(max_money, maza::MAX_OUTPUT_TOTAL);
    BOOST_CHECK(WalletMoneyRange(CAmount{22'000'000} * COIN));
    BOOST_CHECK(WalletMoneyRange(max_money));
    BOOST_CHECK(!WalletMoneyRange(max_money + 1));
}

BOOST_FIXTURE_TEST_CASE(MazaAddressBalanceRejectsAggregateAboveActiveMoneyRange, ListCoinsTestingSetup)
{
    const auto destination{PKHash{coinbaseKey.GetPubKey().GetID()}};
    AddTxWithRecipients({CRecipient{destination, COIN, /*subtract_fee=*/false, std::nullopt},
                         CRecipient{destination, COIN, /*subtract_fee=*/false, std::nullopt}});
    const CTxDestination address{destination};
    BOOST_CHECK_EQUAL(GetAddressBalances(*wallet).at(address), 2 * COIN);

    auto& consensus{const_cast<Consensus::Params&>(Params().GetConsensus())};
    const CAmount original_max_money{consensus.max_money};
    consensus.max_money = COIN + COIN / 2;
    BOOST_CHECK_THROW(GetAddressBalances(*wallet), std::overflow_error);
    consensus.max_money = original_max_money;
}

BOOST_FIXTURE_TEST_CASE(MazaListAddressGroupingsUsesActiveMoneyRange, ListCoinsTestingSetup)
{
    const CTxDestination destination{PKHash{coinbaseKey.GetPubKey().GetID()}};
    AddTxWithRecipients({CRecipient{destination, COIN, /*subtract_fee=*/false, std::nullopt}});

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.args = Assert(m_node.args);
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet.get(), [](CWallet*) {});
    }
    const auto commands{GetWalletRPCCommands()};
    const auto command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "listaddressgroupings";
    })};
    BOOST_REQUIRE(command != commands.end());
    const auto list_groupings = [&] {
        JSONRPCRequest request;
        request.context = &rpc_context;
        request.strMethod = "listaddressgroupings";
        request.params = UniValue{UniValue::VARR};
        UniValue result;
        BOOST_REQUIRE(command->actor(request, result, true));
        return result;
    };
    UniValue groupings{list_groupings()};
    BOOST_REQUIRE_GT(groupings.size(), 0);

    auto& consensus{const_cast<Consensus::Params&>(Params().GetConsensus())};
    const CAmount original_max_money{consensus.max_money};
    consensus.max_money = COIN - 1;
    bool wallet_error{false};
    try {
        list_groupings();
    } catch (const UniValue& error) {
        wallet_error = error["code"].getInt<int>() == RPC_WALLET_ERROR;
    }
    BOOST_CHECK(wallet_error);
    consensus.max_money = original_max_money;
}

BOOST_FIXTURE_TEST_CASE(MazaBalanceRPCsReturnWalletErrorsForOutOfRangeBalances, ListCoinsTestingSetup)
{
    const CAmount trusted_balance{GetBalance(*wallet).m_mine_trusted};
    BOOST_REQUIRE_GT(trusted_balance, 0);
    auto& consensus{const_cast<Consensus::Params&>(Params().GetConsensus())};
    const CAmount original_max_money{consensus.max_money};
    consensus.max_money = trusted_balance - 1;
    struct RestoreMoneyLimit {
        CAmount& value;
        CAmount original;
        ~RestoreMoneyLimit() { value = original; }
    } restore_money_limit{consensus.max_money, original_max_money};

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.args = Assert(m_node.args);
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet.get(), [](CWallet*) {});
    }
    const auto commands{GetWalletRPCCommands()};
    const auto getbalance_command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "getbalance";
    })};
    const auto getbalances_command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "getbalances";
    })};
    const auto getunconfirmedbalance_command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "getunconfirmedbalance";
    })};
    const auto getwalletinfo_command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "getwalletinfo";
    })};
    BOOST_REQUIRE(getbalance_command != commands.end());
    BOOST_REQUIRE(getbalances_command != commands.end());
    BOOST_REQUIRE(getunconfirmedbalance_command != commands.end());
    BOOST_REQUIRE(getwalletinfo_command != commands.end());

    JSONRPCRequest getbalance_request;
    getbalance_request.context = &rpc_context;
    getbalance_request.strMethod = "getbalance";
    getbalance_request.params = UniValue{UniValue::VARR};
    getbalance_request.params.push_back("*");
    getbalance_request.params.push_back(0);
    getbalance_request.params.push_back(false);
    getbalance_request.params.push_back(false);
    UniValue getbalance_result;
    bool getbalance_wallet_error{false};
    try {
        getbalance_command->actor(getbalance_request, getbalance_result, true);
    } catch (const UniValue& error) {
        getbalance_wallet_error = error["code"].getInt<int>() == RPC_WALLET_ERROR;
    }
    BOOST_CHECK(getbalance_wallet_error);

    JSONRPCRequest getunconfirmedbalance_request;
    getunconfirmedbalance_request.context = &rpc_context;
    getunconfirmedbalance_request.strMethod = "getunconfirmedbalance";
    getunconfirmedbalance_request.params = UniValue{UniValue::VARR};
    consensus.max_money = -1;
    UniValue getunconfirmedbalance_result;
    bool getunconfirmedbalance_wallet_error{false};
    try {
        getunconfirmedbalance_command->actor(getunconfirmedbalance_request, getunconfirmedbalance_result, true);
    } catch (const UniValue& error) {
        getunconfirmedbalance_wallet_error = error["code"].getInt<int>() == RPC_WALLET_ERROR;
    }
    BOOST_CHECK(getunconfirmedbalance_wallet_error);

    JSONRPCRequest getbalances_request;
    getbalances_request.context = &rpc_context;
    getbalances_request.strMethod = "getbalances";
    getbalances_request.params = UniValue{UniValue::VARR};
    UniValue getbalances_result;
    bool getbalances_wallet_error{false};
    try {
        getbalances_command->actor(getbalances_request, getbalances_result, true);
    } catch (const UniValue& error) {
        getbalances_wallet_error = error["code"].getInt<int>() == RPC_WALLET_ERROR;
    }
    BOOST_CHECK(getbalances_wallet_error);

    JSONRPCRequest getwalletinfo_request;
    getwalletinfo_request.context = &rpc_context;
    getwalletinfo_request.strMethod = "getwalletinfo";
    getwalletinfo_request.params = UniValue{UniValue::VARR};
    UniValue getwalletinfo_result;
    bool getwalletinfo_wallet_error{false};
    try {
        getwalletinfo_command->actor(getwalletinfo_request, getwalletinfo_result, true);
    } catch (const UniValue& error) {
        getwalletinfo_wallet_error = error["code"].getInt<int>() == RPC_WALLET_ERROR;
    }
    BOOST_CHECK(getwalletinfo_wallet_error);
}

BOOST_FIXTURE_TEST_CASE(MazaBalanceRPCsPreserveExactMazaMoneyLimit, ListCoinsTestingSetup)
{
    auto& chainman{*Assert(m_node.chainman)};
    const CAmount max_money{chainman.GetConsensus().max_money};
    const CAmount trusted_baseline{GetBalance(*wallet).m_mine_trusted};
    BOOST_REQUIRE_GT(trusted_baseline, 0);
    const CAmount funding_amount{max_money - trusted_baseline};
    BOOST_REQUIRE_GT(funding_amount, MAX_MONEY);

    CMutableTransaction funding_tx;
    funding_tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{uint8_t{248}}), 0});
    funding_tx.vout.emplace_back(funding_amount, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    const CTransactionRef funding{MakeTransactionRef(std::move(funding_tx))};
    const COutPoint funded_outpoint{funding->GetHash(), 0};
    const auto tip{chainman.ActiveChain().Tip()};
    {
        LOCK(cs_main);
        chainman.ActiveChainstate().CoinsTip().AddCoin(
            funded_outpoint, Coin{funding->vout[0], tip->nHeight, /*coinbase=*/false},
            /*possible_overwrite=*/false);
    }
    wallet->AddToWallet(funding, TxStateConfirmed{tip->GetBlockHash(), tip->nHeight, /*index=*/1});
    BOOST_REQUIRE_EQUAL(GetBalance(*wallet).m_mine_trusted, max_money);

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.args = Assert(m_node.args);
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet.get(), [](CWallet*) {});
    }
    const auto commands{GetWalletRPCCommands()};
    const auto find_command = [&commands](const std::string& name) {
        return std::find_if(commands.begin(), commands.end(), [&](const CRPCCommand& candidate) {
            return candidate.name == name;
        });
    };
    const auto getbalance_command{find_command("getbalance")};
    const auto getbalances_command{find_command("getbalances")};
    const auto getwalletinfo_command{find_command("getwalletinfo")};
    BOOST_REQUIRE(getbalance_command != commands.end());
    BOOST_REQUIRE(getbalances_command != commands.end());
    BOOST_REQUIRE(getwalletinfo_command != commands.end());

    JSONRPCRequest getbalance_request;
    getbalance_request.context = &rpc_context;
    getbalance_request.strMethod = "getbalance";
    getbalance_request.params = UniValue{UniValue::VARR};
    getbalance_request.params.push_back("*");
    getbalance_request.params.push_back(0);
    getbalance_request.params.push_back(false);
    getbalance_request.params.push_back(false);
    UniValue getbalance_result;
    BOOST_REQUIRE(getbalance_command->actor(getbalance_request, getbalance_result, true));
    BOOST_CHECK_EQUAL(AmountFromValue(getbalance_result), max_money);

    JSONRPCRequest getbalances_request;
    getbalances_request.context = &rpc_context;
    getbalances_request.strMethod = "getbalances";
    getbalances_request.params = UniValue{UniValue::VARR};
    UniValue getbalances_result;
    BOOST_REQUIRE(getbalances_command->actor(getbalances_request, getbalances_result, true));
    BOOST_CHECK_EQUAL(AmountFromValue(getbalances_result["mine"]["trusted"]), max_money);

    JSONRPCRequest getwalletinfo_request;
    getwalletinfo_request.context = &rpc_context;
    getwalletinfo_request.strMethod = "getwalletinfo";
    getwalletinfo_request.params = UniValue{UniValue::VARR};
    UniValue getwalletinfo_result;
    BOOST_REQUIRE(getwalletinfo_command->actor(getwalletinfo_request, getwalletinfo_result, true));
    BOOST_CHECK_EQUAL(AmountFromValue(getwalletinfo_result["balance"]), max_money);
}

BOOST_FIXTURE_TEST_CASE(MazaListTransactionsReturnsWalletErrorForOutOfRangeOutput, ListCoinsTestingSetup)
{
    CMutableTransaction transaction;
    transaction.nLockTime = 9494;
    transaction.vout.emplace_back(Params().GetConsensus().max_money + 1, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    const CTransactionRef tx{MakeTransactionRef(transaction)};
    BOOST_REQUIRE(wallet->AddToWallet(tx, TxStateInactive{}));

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.args = Assert(m_node.args);
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet.get(), [](CWallet*) {});
    }
    const auto commands{GetWalletRPCCommands()};
    const auto command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "listtransactions";
    })};
    BOOST_REQUIRE(command != commands.end());

    JSONRPCRequest request;
    request.context = &rpc_context;
    request.strMethod = "listtransactions";
    request.params = UniValue{UniValue::VARR};
    request.params.push_back("*");
    request.params.push_back(10);
    request.params.push_back(0);
    request.params.push_back(false);
    UniValue result;
    auto expect_wallet_error = [](const CRPCCommand& rpc_command, JSONRPCRequest& rpc_request, UniValue& rpc_result) {
        bool wallet_error{false};
        try {
            rpc_command.actor(rpc_request, rpc_result, true);
        } catch (const UniValue& error) {
            wallet_error = error["code"].getInt<int>() == RPC_WALLET_ERROR;
        }
        BOOST_CHECK(wallet_error);
    };
    expect_wallet_error(*command, request, result);

    const auto gettransaction_command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "gettransaction";
    })};
    BOOST_REQUIRE(gettransaction_command != commands.end());
    JSONRPCRequest gettransaction_request;
    gettransaction_request.context = &rpc_context;
    gettransaction_request.strMethod = "gettransaction";
    gettransaction_request.params = UniValue{UniValue::VARR};
    gettransaction_request.params.push_back(tx->GetHash().GetHex());
    gettransaction_request.params.push_back(false);
    gettransaction_request.params.push_back(false);
    UniValue gettransaction_result;
    expect_wallet_error(*gettransaction_command, gettransaction_request, gettransaction_result);

    const auto listsinceblock_command{std::find_if(commands.begin(), commands.end(), [](const CRPCCommand& candidate) {
        return candidate.name == "listsinceblock";
    })};
    BOOST_REQUIRE(listsinceblock_command != commands.end());
    JSONRPCRequest listsinceblock_request;
    listsinceblock_request.context = &rpc_context;
    listsinceblock_request.strMethod = "listsinceblock";
    listsinceblock_request.params = UniValue{UniValue::VARR};
    for (int i{0}; i < 6; ++i) listsinceblock_request.params.push_back(UniValue{});
    UniValue listsinceblock_result;
    expect_wallet_error(*listsinceblock_command, listsinceblock_request, listsinceblock_result);
}

BOOST_FIXTURE_TEST_CASE(MazaWalletBalanceRejectsBucketAboveActiveMoneyRange, ListCoinsTestingSetup)
{
    const CAmount base_balance{GetBalance(*wallet).m_mine_trusted};
    BOOST_REQUIRE_GT(base_balance, 0);

    auto& consensus{const_cast<Consensus::Params&>(Params().GetConsensus())};
    const CAmount original_max_money{consensus.max_money};
    consensus.max_money = base_balance - 1;
    BOOST_CHECK_THROW(GetBalance(*wallet), std::overflow_error);
    consensus.max_money = original_max_money;
}

BOOST_FIXTURE_TEST_CASE(MazaWalletBalancesRejectOutOfRangeIndividualOutputs, ListCoinsTestingSetup)
{
    const auto owned_destination{*Assert(wallet->GetNewDestination(OutputType::LEGACY, "bad-output-test"))};
    const CScript owned_script{GetScriptForDestination(owned_destination)};
    for (const auto& [lock_time, amount] : {std::pair{9473U, 2 * COIN}, std::pair{9474U, -COIN}}) {
        CMutableTransaction transaction;
        transaction.nLockTime = lock_time;
        transaction.vout.emplace_back(amount, owned_script);
        const auto tx{MakeTransactionRef(transaction)};
        wallet->AddToWallet(tx, TxStateInMempool{});
        LOCK(wallet->cs_wallet);
        wallet->mapWallet.at(tx->GetHash()).m_cached_from_me = true;
    }
    wallet->m_spend_zero_conf_change = true;

    BOOST_CHECK_THROW(GetBalance(*wallet), std::overflow_error);
    BOOST_CHECK_THROW(GetAddressBalances(*wallet), std::overflow_error);
}

BOOST_FIXTURE_TEST_CASE(MazaAvailableCoinsRejectsOutputAboveActiveMoneyRange, ListCoinsTestingSetup)
{
    const auto destination{*Assert(wallet->GetNewDestination(OutputType::LEGACY, "overrange-coin"))};
    const CAmount invalid_value{Params().GetConsensus().max_money + 1};
    CMutableTransaction transaction;
    transaction.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{static_cast<uint8_t>(9475)}), 0});
    transaction.vout.emplace_back(invalid_value, GetScriptForDestination(destination));
    const CTransactionRef tx{MakeTransactionRef(std::move(transaction))};
    const COutPoint outpoint{tx->GetHash(), 0};
    const auto tip{WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain().Tip())};
    {
        LOCK(cs_main);
        Assert(m_node.chainman)->ActiveChainstate().CoinsTip().AddCoin(
            outpoint, Coin{tx->vout[0], tip->nHeight, /*coinbase=*/false}, /*possible_overwrite=*/false);
    }
    wallet->AddToWallet(tx, TxStateConfirmed{tip->GetBlockHash(), tip->nHeight, /*index=*/1});

    const auto available{WITH_LOCK(wallet->cs_wallet, return AvailableCoins(*wallet).All())};
    BOOST_CHECK(std::none_of(available.begin(), available.end(),
                             [&](const COutput& output) { return output.outpoint == outpoint; }));
}

BOOST_FIXTURE_TEST_CASE(MazaNonMempoolBalanceDebitUsesActiveMoneyRange, ListCoinsTestingSetup)
{
    auto& consensus{const_cast<Consensus::Params&>(Params().GetConsensus())};
    const CAmount original_max_money{consensus.max_money};
    consensus.max_money = 100;

    CAmount nonmempool_balance{-90};
    BOOST_CHECK(AddNonMempoolDebit(nonmempool_balance, 10));
    BOOST_CHECK_EQUAL(nonmempool_balance, -100);
    BOOST_CHECK(!AddNonMempoolDebit(nonmempool_balance, 1));
    BOOST_CHECK_EQUAL(nonmempool_balance, -100);
    BOOST_CHECK(!AddNonMempoolDebit(nonmempool_balance, -1));
    BOOST_CHECK_EQUAL(nonmempool_balance, -100);

    consensus.max_money = original_max_money;
}

BOOST_FIXTURE_TEST_CASE(MazaNonMempoolWalletBalancePreservesAboveBitcoinMoneyLimit, ListCoinsTestingSetup)
{
    auto& chainman{*Assert(m_node.chainman)};
    constexpr CAmount output_value{30'000'000 * COIN};
    BOOST_REQUIRE_GT(output_value, MAX_MONEY);
    BOOST_REQUIRE_LE(output_value, chainman.GetConsensus().max_money);

    const CAmount trusted_baseline{GetBalance(*wallet).m_mine_trusted};
    const CAmount nonmempool_baseline{GetBalance(
        *wallet, /*min_depth=*/0, /*avoid_reuse=*/false, /*include_nonmempool=*/true).m_mine_nonmempool};
    const auto destination{*Assert(wallet->GetNewDestination(OutputType::LEGACY, "nonmempool-high-maza"))};
    CMutableTransaction funding_tx;
    funding_tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{uint8_t{248}}), 0});
    funding_tx.vout.emplace_back(output_value, GetScriptForDestination(destination));
    const CTransactionRef funding{MakeTransactionRef(std::move(funding_tx))};
    const COutPoint funded_outpoint{funding->GetHash(), 0};
    const auto tip{chainman.ActiveChain().Tip()};
    {
        LOCK(cs_main);
        chainman.ActiveChainstate().CoinsTip().AddCoin(
            funded_outpoint, Coin{funding->vout[0], tip->nHeight, /*coinbase=*/false},
            /*possible_overwrite=*/false);
    }
    wallet->AddToWallet(funding, TxStateConfirmed{tip->GetBlockHash(), tip->nHeight, /*index=*/1});

    const CKey external_key{GenerateRandomKey()};
    CMutableTransaction inactive_spend;
    inactive_spend.vin.emplace_back(funded_outpoint);
    inactive_spend.vout.emplace_back(output_value - 1000,
                                     GetScriptForRawPubKey(external_key.GetPubKey()));
    const CTransactionRef inactive_spend_ref{MakeTransactionRef(std::move(inactive_spend))};
    wallet->AddToWallet(inactive_spend_ref, TxStateInactive{});
    {
        LOCK(wallet->cs_wallet);
        wallet->mapWallet.at(inactive_spend_ref->GetHash()).m_cached_from_me = true;
    }

    const auto balances{GetBalance(
        *wallet, /*min_depth=*/0, /*avoid_reuse=*/false, /*include_nonmempool=*/true)};
    BOOST_CHECK_EQUAL(balances.m_mine_trusted - trusted_baseline, output_value);
    const CAmount nonmempool_delta{balances.m_mine_nonmempool - nonmempool_baseline};
    BOOST_CHECK_EQUAL(nonmempool_delta, -output_value);
    BOOST_CHECK_LT(nonmempool_delta, -MAX_MONEY);
    BOOST_CHECK_GE(nonmempool_delta, -chainman.GetConsensus().max_money);

    WalletContext rpc_context;
    rpc_context.chain = m_node.chain.get();
    rpc_context.args = Assert(m_node.args);
    {
        LOCK(rpc_context.wallets_mutex);
        rpc_context.wallets.emplace_back(wallet.get(), [](CWallet*) {});
    }
    const auto commands{GetWalletRPCCommands()};
    const auto getbalances_command{std::find_if(commands.begin(), commands.end(),
        [](const CRPCCommand& candidate) { return candidate.name == "getbalances"; })};
    BOOST_REQUIRE(getbalances_command != commands.end());
    JSONRPCRequest request;
    request.context = &rpc_context;
    request.strMethod = "getbalances";
    request.params = UniValue{UniValue::VARR};
    UniValue result;
    bool rpc_success{false};
    std::string rpc_error;
    try {
        rpc_success = getbalances_command->actor(request, result, true);
    } catch (const UniValue& error) {
        rpc_error = error.write();
    }
    BOOST_REQUIRE_MESSAGE(rpc_success, "getbalances failed: " << rpc_error);
    BOOST_CHECK_EQUAL(result["mine"]["nonmempool"].getValStr(), ValueFromAmount(nonmempool_delta).getValStr());
}

BOOST_FIXTURE_TEST_CASE(MazaTransactionChangeUsesActiveMoneyRange, ListCoinsTestingSetup)
{
    auto& consensus{const_cast<Consensus::Params&>(Params().GetConsensus())};
    const CAmount original_max_money{consensus.max_money};
    consensus.max_money = COIN + COIN / 2;
    const CScript change_script{GetScriptForRawPubKey(coinbaseKey.GetPubKey())};

    CMutableTransaction exact_limit;
    exact_limit.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{7}), 0});
    exact_limit.vout.emplace_back(consensus.max_money, change_script);
    BOOST_CHECK_EQUAL(TxGetChange(*wallet, CTransaction{exact_limit}), consensus.max_money);

    CMutableTransaction over_limit;
    over_limit.vout.emplace_back(COIN, change_script);
    over_limit.vout.emplace_back(COIN, change_script);
    BOOST_CHECK_THROW(TxGetChange(*wallet, CTransaction{over_limit}), std::runtime_error);

    CWalletTx cached_change{MakeTransactionRef(CTransaction{exact_limit}), TxStateInactive{}};
    cached_change.fChangeCached = true;
    cached_change.nChangeCached = consensus.max_money + 1;
    BOOST_CHECK_THROW(CachedTxGetChange(*wallet, cached_change), std::runtime_error);

    CWalletTx cached_debit_credit{MakeTransactionRef(CTransaction{exact_limit}), TxStateInactive{}};
    cached_debit_credit.m_amounts[CWalletTx::DEBIT].Set(/*avoid_reuse=*/false, consensus.max_money + 1);
    cached_debit_credit.m_amounts[CWalletTx::CREDIT].Set(/*avoid_reuse=*/false, consensus.max_money + 1);
    BOOST_CHECK_THROW(WITH_LOCK(wallet->cs_wallet, return CachedTxGetDebit(*wallet, cached_debit_credit, false)), std::runtime_error);
    BOOST_CHECK_THROW(WITH_LOCK(wallet->cs_wallet, return CachedTxGetCredit(*wallet, cached_debit_credit, false)), std::runtime_error);

    consensus.max_money = original_max_money;
}

BOOST_FIXTURE_TEST_CASE(MazaTransactionChangePreservesFullMazaRange, ListCoinsTestingSetup)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    constexpr CAmount high_value{30'000'000 * COIN};
    BOOST_REQUIRE_EQUAL(max_money, maza::MAX_OUTPUT_TOTAL);
    BOOST_REQUIRE_GT(high_value, MAX_MONEY);
    const CScript change_script{GetScriptForRawPubKey(coinbaseKey.GetPubKey())};

    CMutableTransaction high_value_tx;
    high_value_tx.vout.emplace_back(high_value, change_script);
    BOOST_CHECK_EQUAL(TxGetChange(*wallet, CTransaction{high_value_tx}), high_value);

    CWalletTx cached_high_value{MakeTransactionRef(CTransaction{high_value_tx}), TxStateInactive{}};
    cached_high_value.fChangeCached = true;
    cached_high_value.nChangeCached = high_value;
    BOOST_CHECK_EQUAL(CachedTxGetChange(*wallet, cached_high_value), high_value);

    CMutableTransaction exact_cap_tx;
    exact_cap_tx.vout.emplace_back(max_money, change_script);
    BOOST_CHECK_EQUAL(TxGetChange(*wallet, CTransaction{exact_cap_tx}), max_money);

    CMutableTransaction over_cap_tx;
    over_cap_tx.vout.emplace_back(max_money, change_script);
    over_cap_tx.vout.emplace_back(1, change_script);
    BOOST_CHECK_THROW(TxGetChange(*wallet, CTransaction{over_cap_tx}), std::runtime_error);
}

BOOST_FIXTURE_TEST_CASE(MazaCreateTransactionRejectsAggregateOneUnitOverCap, ListCoinsTestingSetup)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    BOOST_REQUIRE_EQUAL(max_money, maza::MAX_OUTPUT_TOTAL);
    BOOST_REQUIRE_GT(max_money, MAX_MONEY);

    const CScript output_script{GetScriptForRawPubKey(coinbaseKey.GetPubKey())};
    const std::vector<CRecipient> recipients{
        CRecipient{CNoDestination{}, max_money, false, output_script},
        CRecipient{CNoDestination{}, 1, false, output_script},
    };
    CCoinControl coin_control;
    const auto created{CreateTransaction(*wallet, recipients, std::nullopt, coin_control, false)};
    BOOST_REQUIRE(!created);
    BOOST_CHECK_EQUAL(util::ErrorString(created).original,
                      "Total transaction amount exceeds the active network money range");
}

BOOST_FIXTURE_TEST_CASE(wallet_disableprivkeys, TestChain100Setup)
{
    const std::shared_ptr<CWallet> wallet = std::make_shared<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    LOCK(wallet->cs_wallet);
    wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    wallet->SetWalletFlag(WALLET_FLAG_DISABLE_PRIVATE_KEYS);
    BOOST_CHECK(!wallet->GetNewDestination(OutputType::BECH32, ""));
}

// Explicit calculation which is used to test the wallet constant
// We get the same virtual size due to rounding(weight/4) for both use_max_sig values
static size_t CalculateNestedKeyhashInputSize(bool use_max_sig)
{
    // Generate ephemeral valid pubkey
    CKey key = GenerateRandomKey();
    CPubKey pubkey = key.GetPubKey();

    // Generate pubkey hash
    uint160 key_hash(Hash160(pubkey));

    // Create inner-script to enter into keystore. Key hash can't be 0...
    CScript inner_script = CScript() << OP_0 << std::vector<unsigned char>(key_hash.begin(), key_hash.end());

    // Create outer P2SH script for the output
    uint160 script_id(Hash160(inner_script));
    CScript script_pubkey = CScript() << OP_HASH160 << std::vector<unsigned char>(script_id.begin(), script_id.end()) << OP_EQUAL;

    // Add inner-script to key store and key to watchonly
    FillableSigningProvider keystore;
    keystore.AddCScript(inner_script);
    keystore.AddKeyPubKey(key, pubkey);

    // Fill in dummy signatures for fee calculation.
    SignatureData sig_data;

    if (!ProduceSignature(keystore, use_max_sig ? DUMMY_MAXIMUM_SIGNATURE_CREATOR : DUMMY_SIGNATURE_CREATOR, script_pubkey, sig_data)) {
        // We're hand-feeding it correct arguments; shouldn't happen
        assert(false);
    }

    CTxIn tx_in;
    UpdateInput(tx_in, sig_data);
    return (size_t)GetVirtualTransactionInputSize(tx_in);
}

BOOST_FIXTURE_TEST_CASE(dummy_input_size_test, TestChain100Setup)
{
    BOOST_CHECK_EQUAL(CalculateNestedKeyhashInputSize(false), DUMMY_NESTED_P2WPKH_INPUT_SIZE);
    BOOST_CHECK_EQUAL(CalculateNestedKeyhashInputSize(true), DUMMY_NESTED_P2WPKH_INPUT_SIZE);
}

bool malformed_descriptor(std::ios_base::failure e)
{
    std::string s(e.what());
    return s.find("Missing checksum") != std::string::npos;
}

BOOST_FIXTURE_TEST_CASE(wallet_descriptor_test, BasicTestingSetup)
{
    std::vector<unsigned char> malformed_record;
    VectorWriter vw{malformed_record, 0};
    vw << std::string("notadescriptor");
    vw << uint64_t{0};
    vw << int32_t{0};
    vw << int32_t{0};
    vw << int32_t{1};

    SpanReader vr{malformed_record};
    std::optional<WalletDescriptor> w_desc;
    BOOST_CHECK_EXCEPTION(w_desc.emplace(WalletDescriptor::FromStream(deserialize, vr)), std::ios_base::failure, malformed_descriptor);
}

//! Test CWallet::CreateNew() and its behavior handling potential race
//! conditions if it's called the same time an incoming transaction shows up in
//! the mempool or a new block.
//!
//! It isn't possible to verify there aren't race condition in every case, so
//! this test just checks two specific cases and ensures that timing of
//! notifications in these cases doesn't prevent the wallet from detecting
//! transactions.
//!
//! In the first case, block and mempool transactions are created before the
//! wallet is loaded, but notifications about these transactions are delayed
//! until after it is loaded. The notifications are superfluous in this case, so
//! the test verifies the transactions are detected before they arrive.
//!
//! In the second case, block and mempool transactions are created after the
//! wallet rescan and notifications are immediately synced, to verify the wallet
//! must already have a handler in place for them, and there's no gap after
//! rescanning where new transactions in new blocks could be lost.
BOOST_FIXTURE_TEST_CASE(CreateWallet, TestChain100Setup)
{
    m_args.ForceSetArg("-unsafesqlitesync", "1");
    // Create new wallet with known key and unload it.
    WalletContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    auto wallet = TestCreateWallet(context);
    CKey key = GenerateRandomKey();
    AddKey(*wallet, key);
    TestUnloadWallet(std::move(wallet));


    // Add log hook to detect AddToWallet events from rescans, blockConnected,
    // and transactionAddedToMempool notifications
    int addtx_count = 0;
    DebugLogHelper addtx_counter("[default wallet] AddToWallet", [&](const std::string* s) {
        if (s) ++addtx_count;
        return false;
    });


    bool rescan_completed = false;
    DebugLogHelper rescan_check("[default wallet] Rescan completed", [&](const std::string* s) {
        if (s) rescan_completed = true;
        return false;
    });


    // Block the queue to prevent the wallet receiving blockConnected and
    // transactionAddedToMempool notifications, and create block and mempool
    // transactions paying to the wallet
    std::promise<void> promise;
    m_node.validation_signals->CallFunctionInValidationInterfaceQueue([&promise] {
        promise.get_future().wait();
    });
    std::string error;
    m_coinbase_txns.push_back(CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx[0]);
    auto block_tx = TestSimpleSpend(*m_coinbase_txns[0], 0, coinbaseKey, GetScriptForRawPubKey(key.GetPubKey()));
    m_coinbase_txns.push_back(CreateAndProcessBlock({block_tx}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx[0]);
    auto mempool_tx = TestSimpleSpend(*m_coinbase_txns[1], 0, coinbaseKey, GetScriptForRawPubKey(key.GetPubKey()));
    BOOST_CHECK(m_node.chain->broadcastTransaction(MakeTransactionRef(mempool_tx), DEFAULT_TRANSACTION_MAXFEE, node::TxBroadcast::MEMPOOL_NO_BROADCAST, error));


    // Reload wallet and make sure new transactions are detected despite events
    // being blocked
    // Loading will also ask for current mempool transactions
    wallet = TestLoadWallet(context);
    BOOST_CHECK(rescan_completed);
    // AddToWallet events for block_tx and mempool_tx (x2)
    BOOST_CHECK_EQUAL(addtx_count, 3);
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK(wallet->mapWallet.contains(block_tx.GetHash()));
        BOOST_CHECK(wallet->mapWallet.contains(mempool_tx.GetHash()));
    }


    // Unblock notification queue and make sure stale blockConnected and
    // transactionAddedToMempool events are processed
    promise.set_value();
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    // AddToWallet events for block_tx and mempool_tx events are counted a
    // second time as the notification queue is processed
    BOOST_CHECK_EQUAL(addtx_count, 5);


    TestUnloadWallet(std::move(wallet));


    // Load wallet again, this time creating new block and mempool transactions
    // paying to the wallet as the wallet finishes loading and syncing the
    // queue so the events have to be handled immediately. Releasing the wallet
    // lock during the sync is a little artificial but is needed to avoid a
    // deadlock during the sync and simulates a new block notification happening
    // as soon as possible.
    addtx_count = 0;
    auto handler = HandleLoadWallet(context, [&](std::unique_ptr<interfaces::Wallet> wallet) {
            BOOST_CHECK(rescan_completed);
            m_coinbase_txns.push_back(CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx[0]);
            block_tx = TestSimpleSpend(*m_coinbase_txns[2], 0, coinbaseKey, GetScriptForRawPubKey(key.GetPubKey()));
            m_coinbase_txns.push_back(CreateAndProcessBlock({block_tx}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx[0]);
            mempool_tx = TestSimpleSpend(*m_coinbase_txns[3], 0, coinbaseKey, GetScriptForRawPubKey(key.GetPubKey()));
            BOOST_CHECK(m_node.chain->broadcastTransaction(MakeTransactionRef(mempool_tx), DEFAULT_TRANSACTION_MAXFEE, node::TxBroadcast::MEMPOOL_NO_BROADCAST, error));
            m_node.validation_signals->SyncWithValidationInterfaceQueue();
        });
    wallet = TestLoadWallet(context);
    // Since mempool transactions are requested at the end of loading, there will
    // be 2 additional AddToWallet calls, one from the previous test, and a duplicate for mempool_tx
    BOOST_CHECK_EQUAL(addtx_count, 2 + 2);
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK(wallet->mapWallet.contains(block_tx.GetHash()));
        BOOST_CHECK(wallet->mapWallet.contains(mempool_tx.GetHash()));
    }


    TestUnloadWallet(std::move(wallet));
}

BOOST_FIXTURE_TEST_CASE(CreateWalletWithoutChain, BasicTestingSetup)
{
    WalletContext context;
    context.args = &m_args;
    auto wallet = TestCreateWallet(context);
    BOOST_CHECK(wallet);
    WaitForDeleteWallet(std::move(wallet));
}

BOOST_FIXTURE_TEST_CASE(RemoveTxs, TestChain100Setup)
{
    m_args.ForceSetArg("-unsafesqlitesync", "1");
    WalletContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    auto wallet = TestCreateWallet(context);
    CKey key = GenerateRandomKey();
    AddKey(*wallet, key);

    m_coinbase_txns.push_back(CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx[0]);
    auto block_tx = TestSimpleSpend(*m_coinbase_txns[0], 0, coinbaseKey, GetScriptForRawPubKey(key.GetPubKey()));
    CreateAndProcessBlock({block_tx}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));

    m_node.validation_signals->SyncWithValidationInterfaceQueue();

    {
        auto block_hash = block_tx.GetHash();
        auto prev_tx = m_coinbase_txns[0];

        LOCK(wallet->cs_wallet);
        BOOST_CHECK(wallet->HasWalletSpend(prev_tx));
        BOOST_CHECK(wallet->mapWallet.contains(block_hash));

        std::vector<Txid> vHashIn{ block_hash };
        BOOST_CHECK(wallet->RemoveTxs(vHashIn));

        BOOST_CHECK(!wallet->HasWalletSpend(prev_tx));
        BOOST_CHECK(!wallet->mapWallet.contains(block_hash));
    }

    TestUnloadWallet(std::move(wallet));
}

//! R5 (Maza): native SegWit must be the default receive and change address type.
//! Maza chains have no taproot deployment (signalling starts 2027-04-08 and
//! BECH32M generation/imports are refused on Maza chains), so the only valid
//! default witness type is BECH32 (P2WPKH). This pins the upstream defaults
//! the port relies on so a future edit cannot silently move Maza defaults to
//! legacy or taproot.
BOOST_FIXTURE_TEST_CASE(maza_segwit_defaults, TestChain100Setup)
{
    // Default receive address type is native SegWit (BIP-173).
    BOOST_CHECK_EQUAL(static_cast<int>(DEFAULT_ADDRESS_TYPE), static_cast<int>(OutputType::BECH32));

    m_args.ForceSetArg("-unsafesqlitesync", "1");
    WalletContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    auto wallet = TestCreateWallet(context);
    BOOST_CHECK_EQUAL(static_cast<int>(wallet->m_default_address_type), static_cast<int>(OutputType::BECH32));

    // Default change type for native-SegWit recipients is native SegWit.
    std::vector<CRecipient> recipients{
        CRecipient{WitnessV0KeyHash{uint160{}}, CENT, /*subtract_fee=*/false}};
    BOOST_CHECK_EQUAL(static_cast<int>(wallet->TransactionChangeType(/*change_type=*/std::nullopt, recipients)),
                      static_cast<int>(OutputType::BECH32));
    // An explicit -changetype is always honoured.
    BOOST_CHECK_EQUAL(static_cast<int>(wallet->TransactionChangeType(OutputType::P2SH_SEGWIT, recipients)),
                      static_cast<int>(OutputType::P2SH_SEGWIT));
    // BECH32M change is only selected for taproot recipients (impossible on
    // Maza chains: generation and imports are refused there); with only
    // witness-v0 recipients it must never be chosen.
    BOOST_CHECK_NE(static_cast<int>(wallet->TransactionChangeType(/*change_type=*/std::nullopt, recipients)),
                   static_cast<int>(OutputType::BECH32M));

    // Default transaction version matches Maza legacy (0.16.4) wallets: v2.
    // Relay policy caps standardness at v2 as well (TX_MAX_STANDARD_VERSION,
    // src/policy/policy.h) for 0.16.4 peer compat.
    BOOST_CHECK_EQUAL(static_cast<int>(CTransaction::CURRENT_VERSION), 2);
    CCoinControl default_cc;
    BOOST_CHECK_EQUAL(default_cc.m_version, CTransaction::CURRENT_VERSION);

    TestUnloadWallet(std::move(wallet));
}

BOOST_FIXTURE_TEST_CASE(maza_script_flags_follow_historical_activation, TestChain100Setup)
{
    auto& chainman{*Assert(m_node.chainman)};
    const auto* tip{chainman.ActiveChain().Tip()};
    BOOST_REQUIRE(tip);
    const auto flags{GetBlockScriptFlags(*tip, chainman)};
    const bool segwit_active{DeploymentActiveAt(*tip, chainman, Consensus::DEPLOYMENT_SEGWIT)};
    BOOST_CHECK_EQUAL(bool(flags & SCRIPT_VERIFY_WITNESS), segwit_active);
    BOOST_CHECK_EQUAL(bool(flags & SCRIPT_VERIFY_NULLDUMMY), segwit_active);
    // The Maza signalling schedule is not an activation. There is no Maza
    // Taproot deployment, so historical validation must not enable BIP341.
    BOOST_CHECK(!(flags & SCRIPT_VERIFY_TAPROOT));
}

BOOST_FIXTURE_TEST_CASE(maza_script_flags_deployment_matrix, TestChain100Setup)
{
    auto& chainman{*Assert(m_node.chainman)};
    const auto* tip{chainman.ActiveChain().Tip()};
    BOOST_REQUIRE(tip);
    const auto& params{chainman.GetConsensus()};

    const auto before_segwit{GetBlockScriptFlagsForDeployments(*tip, params,
        /*dersig_active=*/false, /*cltv_active=*/false, /*csv_active=*/false,
        /*segwit_active=*/false)};
    const auto after_segwit{GetBlockScriptFlagsForDeployments(*tip, params,
        /*dersig_active=*/false, /*cltv_active=*/false, /*csv_active=*/false,
        /*segwit_active=*/true)};
    BOOST_CHECK(!(before_segwit & SCRIPT_VERIFY_WITNESS));
    BOOST_CHECK(!(before_segwit & SCRIPT_VERIFY_NULLDUMMY));
    BOOST_CHECK(after_segwit & SCRIPT_VERIFY_WITNESS);
    BOOST_CHECK(after_segwit & SCRIPT_VERIFY_NULLDUMMY);
    BOOST_CHECK(!(before_segwit & SCRIPT_VERIFY_TAPROOT));
    BOOST_CHECK(!(after_segwit & SCRIPT_VERIFY_TAPROOT));
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet
