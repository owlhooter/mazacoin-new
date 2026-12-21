// Distributed under the MIT software license, see COPYING.
#ifndef BITCOIN_CONSENSUS_MAZA_HIVE_BUSYBEES_H
#define BITCOIN_CONSENSUS_MAZA_HIVE_BUSYBEES_H

// Hive mining Step 4: the port equivalent of legacy BusyBees' pre-gates and
// bee binning/threading (miner.cpp ~697-900), minus everything that needs the
// wallet or node singletons. The pure gate decision takes the facts the node
// would query (peers, IBD, tip), the binning mirrors the legacy ceil-split
// loop exactly, and the threaded solver keeps the legacy race semantics (each
// bin scans its ranges in order; the first passing bee found by any thread
// wins) while every returned bee is by construction acceptable to
// CheckArchivedHiveGate, because the scan hashes exactly what validation
// hashes (BeeSelectionHash/BeeSelectionPass).

#include <consensus/maza_hive_bct_collector.h> // MatureHiveBct (Step 3 bins)
#include <consensus/maza_hive_solver.h>       // HiveBeeRange, SolveHiveBees

#include <algorithm>
#include <atomic>
#include <functional>
#include <mutex>
#include <optional>
#include <span>
#include <thread>
#include <vector>

namespace maza {

/** Why legacy BusyBees skipped the Hive attempt (miner.cpp ~697-760). */
enum class BusyBeesSkip {
    NONE,                 //!< all pre-gates passed
    HIVE_DISABLED,        //!< Hive not enabled at the tip
    NO_PEERS,             //!< no connman or zero connections
    INITIAL_DOWNLOAD,     //!< still in IBD
    MAX_CONSECUTIVE_HIVE, //!< max consecutive Hive blocks without a PoW block
};

/** The BusyBees pre-gates as a pure decision over the facts the node supplies.
 * Mirrors legacy order: enabled -> connman -> peers -> IBD -> consecutive-Hive
 * walk (count consecutive hive-marked ancestors of the tip; skip when the
 * count reaches max_consecutive_hive_blocks). Legacy's else branch ("Hive
 * block must follow a POW block") sits under `if (IsMinotaurXEnabled(...))`
 * that can never be false there, so it is dead on Maza chains and omitted;
 * the streak itself is enforced at validation by HiveStreakAllowsChild. */
inline BusyBeesSkip BusyBeesPreGates(bool hive_enabled, bool have_connman, size_t peer_count,
                                     bool initial_download, const CBlockIndex* tip,
                                     int max_consecutive_hive_blocks, uint32_t hive_nonce_marker)
{
    if (!hive_enabled) return BusyBeesSkip::HIVE_DISABLED;
    if (!have_connman || peer_count == 0) return BusyBeesSkip::NO_PEERS;
    if (initial_download) return BusyBeesSkip::INITIAL_DOWNLOAD;
    int hive_blocks_at_tip{0};
    const CBlockIndex* p{tip};
    while (p != nullptr && p->nNonce == hive_nonce_marker) {
        p = p->pprev;
        ++hive_blocks_at_tip;
    }
    if (hive_blocks_at_tip >= max_consecutive_hive_blocks) return BusyBeesSkip::MAX_CONSECUTIVE_HIVE;
    return BusyBeesSkip::NONE;
}

/** Legacy binning (miner.cpp 805-850): bees_per_bin = ceil(total / threads);
 * walk the mature BCTs in order, filling the current bin from each BCT's
 * remaining window — the whole remainder when it fits, otherwise space_left
 * bees and the rest goes to the next bin. A thread_count < 1 is clamped to 1
 * (legacy clamps to 1 after its core-count normalization). */
inline std::vector<std::vector<HiveBeeRange>> BinHiveBees(std::span<const MatureHiveBct> bcts, int thread_count)
{
    if (thread_count < 1) thread_count = 1;
    std::vector<std::vector<HiveBeeRange>> bins;
    int64_t total_bees{0};
    for (const auto& bct : bcts) total_bees += bct.window.count;
    if (total_bees == 0) return bins;

    const int64_t bees_per_bin{(total_bees + thread_count - 1) / thread_count};
    int64_t bees_in_bin{0};
    bins.emplace_back();
    for (const auto& bct : bcts) {
        int64_t offset{0};
        while (offset < bct.window.count) {
            const int64_t space_left{bees_per_bin - bees_in_bin};
            const int64_t remaining{bct.window.count - offset};
            if (remaining <= space_left) {
                bins.back().push_back({bct.window.txid_text,
                                       uint32_t(bct.window.offset + offset), uint32_t(remaining)});
                bees_in_bin += remaining;
                offset = bct.window.count;
            } else {
                bins.back().push_back({bct.window.txid_text,
                                       uint32_t(bct.window.offset + offset), uint32_t(space_left)});
                offset += space_left;
                bees_in_bin = 0;
                bins.emplace_back();
            }
        }
    }
    return bins;
}

/** Resolve legacy -hivecheckthreads values against the process-visible cores. */
inline int ResolveHiveThreadCount(int64_t requested, int available_cores)
{
    const int cores{std::max(1, available_cores)};
    if (requested == -2) return std::max(1, cores - 1);
    if (requested < 0) return cores; // -1 means all; other negatives match legacy fallback.
    if (requested == 0) return 1;
    return static_cast<int>(std::min<int64_t>(requested, cores));
}

namespace detail {
struct HiveThreadedHit {
    size_t bin{0};
    size_t range{0};
    uint32_t bee{0};
};
} // namespace detail

/** Threaded miner over the binned bees (legacy CheckBinMinotaur threads):
 * up to thread_count workers, each owning a strided subset of the bins; every
 * bin is scanned by exactly one worker in ascending bee order — the same
 * order the sequential reference uses inside that bin — and the first
 * passing bee found by any thread wins (legacy writes the winner under a
 * mutex and sets the shared stop flag). Unlike the nondeterministic first
 * winner across threads, EVERY winner is a genuine bee selection pass, so any
 * result is acceptable to the gate. With one thread the result equals
 * SolveHiveBees on the flattened ranges (bins in order, bees ascending). */
inline std::optional<detail::HiveThreadedHit> SolveHiveBeesThreaded(const std::string& challenge,
                                                                    const std::vector<std::vector<HiveBeeRange>>& bins,
                                                                    uint32_t bee_target_bits, int thread_count,
                                                                    const std::function<bool()>& abort_requested = {})
{
    if (thread_count < 1) thread_count = 1;
    if (bins.empty()) return std::nullopt;
    const size_t workers{std::min<size_t>(size_t(thread_count), bins.size())};

    std::mutex result_mutex;
    std::optional<detail::HiveThreadedHit> winner;
    std::atomic<bool> stop{false};
    std::atomic<uint64_t> checked{0};

    // Worker w owns bins w, w+workers, w+2*workers, ... so every bin is
    // scanned exactly once, in its own ascending bee order.
    auto scan_bins = [&](size_t worker) {
        for (size_t bin_index = worker; bin_index < bins.size(); bin_index += workers) {
        if (stop.load(std::memory_order_relaxed)) return;
        const auto& ranges{bins[bin_index]};
        for (size_t r = 0; r < ranges.size() && !stop.load(std::memory_order_relaxed); ++r) {
            const HiveBeeRange& range{ranges[r]};
            const uint64_t end{uint64_t{range.offset} + range.count};
            for (uint64_t bee = range.offset; bee < end; ++bee) {
                if (stop.load(std::memory_order_relaxed)) return;
                if ((checked.fetch_add(1, std::memory_order_relaxed) % 1000 == 0) &&
                    abort_requested && abort_requested()) {
                    stop.store(true, std::memory_order_relaxed);
                    return;
                }
                if (BeeSelectionPass(BeeSelectionHash(challenge, range.txid_text, uint32_t(bee)), bee_target_bits)) {
                    const std::lock_guard<std::mutex> lock(result_mutex);
                    if (!winner.has_value()) {
                        winner = detail::HiveThreadedHit{bin_index, r, uint32_t(bee)};
                    }
                    stop.store(true, std::memory_order_relaxed);
                    return;
                }
            }
        }
        }
    };

    std::vector<std::thread> threads;
    threads.reserve(workers);
    for (size_t i = 0; i < workers; ++i) threads.emplace_back(scan_bins, i);
    for (auto& t : threads) t.join();

    return winner;
}

} // namespace maza

#endif // BITCOIN_CONSENSUS_MAZA_HIVE_BUSYBEES_H
