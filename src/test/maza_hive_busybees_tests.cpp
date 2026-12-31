// Distributed under the MIT software license, see COPYING.
// Hive mining Step 4 tests: BusyBees pre-gates (pure decision), the legacy
// ceil binning of mature BCT windows, and the threaded solver wrapper (first
// passing bee across bins, every winner a genuine bee selection pass).
#include <chain.h>
#include <consensus/maza_hive_bct_collector.h>
#include <consensus/maza_hive_busybees.h>
#include <consensus/maza_hive_bee_selection.h>
#include <consensus/maza_hive_solver.h>

#include <atomic>
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

using maza::BinHiveBees;
using maza::BusyBeesPreGates;
using maza::BusyBeesSkip;
using maza::HiveBeeRange;
using maza::ResolveHiveThreadCount;
using maza::BeeSelectionHash;
using maza::BeeSelectionPass;
using maza::MatureHiveBct;
using maza::SolveHiveBees;
using maza::SolveHiveBeesThreaded;

namespace {
constexpr uint32_t HIVE_NONCE{192};
constexpr uint32_t BITS{0x207fffff}; // Easy target, like the solver tests.

struct Chain {
    const uint256 hash{};
    std::vector<CBlockIndex> blocks;
    explicit Chain(int size) : blocks(size)
    {
        for (int h = 0; h < size; ++h) {
            blocks[h].nHeight = h;
            blocks[h].pprev = h ? &blocks[h - 1] : nullptr;
            blocks[h].nNonce = HIVE_NONCE + 1; // not a hive marker
        }
    }
    void Hive(int h) { blocks[h].nNonce = HIVE_NONCE; }
};

MatureHiveBct Bct(const std::string& txid, uint32_t count)
{
    return MatureHiveBct{HiveBeeRange{txid, 0, count}, 0, 100};
}
} // namespace

int main()
{
    int failures{0};
    const auto check = [&](const char* name, bool ok) {
        std::cout << name << ": " << ok << '\n';
        failures += !ok;
    };

    // ---- 1. Pre-gates -------------------------------------------------------
    Chain chain(6);
    chain.Hive(4);
    chain.Hive(5); // two consecutive Hive at the tip
    const CBlockIndex* tip{&chain.blocks.back()};

    check("gates pass on a healthy tip",
          BusyBeesPreGates(true, true, 3, false, tip, 3, HIVE_NONCE) == BusyBeesSkip::NONE);
    check("gates: hive disabled",
          BusyBeesPreGates(false, true, 3, false, tip, 3, HIVE_NONCE) == BusyBeesSkip::HIVE_DISABLED);
    check("gates: no connman",
          BusyBeesPreGates(true, false, 0, false, tip, 3, HIVE_NONCE) == BusyBeesSkip::NO_PEERS);
    check("gates: zero peers",
          BusyBeesPreGates(true, true, 0, false, tip, 3, HIVE_NONCE) == BusyBeesSkip::NO_PEERS);
    check("gates: IBD",
          BusyBeesPreGates(true, true, 3, true, tip, 3, HIVE_NONCE) == BusyBeesSkip::INITIAL_DOWNLOAD);
    check("gates: max consecutive hive reached",
          BusyBeesPreGates(true, true, 3, false, tip, 2, HIVE_NONCE) == BusyBeesSkip::MAX_CONSECUTIVE_HIVE);
    // Streak walk must count only CONSECUTIVE hive-marked ancestors: the run
    // at 4-5 is length 2, so a limit of 3 still allows the attempt.
    check("gates: non-consecutive markers do not stack",
          BusyBeesPreGates(true, true, 3, false, tip, 3, HIVE_NONCE) == BusyBeesSkip::NONE);
    Chain pow_chain(4);
    pow_chain.blocks[2].nNonce = HIVE_NONCE; // lone marker below a PoW tip
    check("gates: pow tip breaks the streak",
          BusyBeesPreGates(true, true, 3, false, &pow_chain.blocks.back(), 1, HIVE_NONCE) ==
              BusyBeesSkip::NONE);

    // ---- 2. Binning ---------------------------------------------------------
    const std::vector<MatureHiveBct> bcts{Bct("aa", 5), Bct("bb", 3), Bct("cc", 4)};
    const auto bins{BinHiveBees(bcts, 2)}; // total 12, ceil(12/2) = 6 per bin
    check("bin count is threads (2)", bins.size() == 2);
    int64_t total{0};
    for (const auto& bin : bins) {
        for (const auto& r : bin) total += r.count;
    }
    check("binning conserves bees", total == 12);
    // Bin 0: aa[0..6) -> aa 5 + bb 1; bin 1: bb[1..3) + cc[0..4).
    check("bin0 shape", bins[0].size() == 2 && bins[0][0].txid_text == "aa" &&
                            bins[0][0].offset == 0 && bins[0][0].count == 5 &&
                            bins[0][1].txid_text == "bb" && bins[0][1].offset == 0 &&
                            bins[0][1].count == 1);
    check("bin1 shape", bins[1].size() == 2 && bins[1][0].txid_text == "bb" &&
                            bins[1][0].offset == 1 && bins[1][0].count == 2 &&
                            bins[1][1].txid_text == "cc" && bins[1][1].offset == 0 &&
                            bins[1][1].count == 4);

    const auto one_thread{BinHiveBees(bcts, 1)};
    check("one thread: one bin", one_thread.size() == 1);
    check("one thread: offsets preserved",
          one_thread[0].size() == 3 && one_thread[0][1].txid_text == "bb" &&
              one_thread[0][1].offset == 0 && one_thread[0][1].count == 3);

    const auto wide{BinHiveBees(bcts, 12)}; // more threads than bees
    check("wide threads: ceil makes single-bee bins", wide.size() == 12);
    int64_t wide_total{0};
    for (const auto& bin : wide) {
        for (const auto& r : bin) wide_total += r.count;
    }
    check("wide threads conserves bees", wide_total == 12);

    check("empty input: no bins", BinHiveBees({}, 4).empty());
    const std::vector<MatureHiveBct> zero_bcts{Bct("dd", 0)};
    check("zero-count input: no bins", BinHiveBees(zero_bcts, 4).empty());
    check("thread clamp", BinHiveBees(bcts, 0).size() == 1);
    check("thread setting: all cores", ResolveHiveThreadCount(-1, 8) == 8);
    check("thread setting: all but one core", ResolveHiveThreadCount(-2, 8) == 7);
    check("thread setting: positive count", ResolveHiveThreadCount(3, 8) == 3);
    check("thread setting: capped at core count", ResolveHiveThreadCount(12, 8) == 8);
    check("thread setting: zero clamps to one", ResolveHiveThreadCount(0, 8) == 1);

    // A single BCT larger than one bin is split with advancing offsets.
    const std::vector<MatureHiveBct> single_bct{Bct("ee", 7)};
    const auto split{BinHiveBees(single_bct, 2)};
    check("split bin count", split.size() == 2);
    check("split offsets", split[0][0].offset == 0 && split[0][0].count == 4 &&
                               split[1][0].offset == 4 && split[1][0].count == 3);

    // ---- 3. Threaded solver -------------------------------------------------
    const std::string challenge(64, 'a');
    const std::string txid_a = std::string(62, '0') + "aB";
    const std::string txid_b = std::string(62, '0') + "ab";
    const auto first_pass = [&](const std::string& txid, uint32_t start) {
        for (uint32_t bee = start;; ++bee) {
            if (BeeSelectionPass(BeeSelectionHash(challenge, txid, bee), BITS)) return bee;
        }
    };
    const uint32_t f0{first_pass(txid_a, 0)};
    const uint32_t f1{first_pass(txid_a, f0 + 1)};
    const uint32_t g{first_pass(txid_b, 1000000)};

    // Single thread over the bins must equal the sequential reference on the
    // flattened ranges: bin0 exhausts before f0, bin1 holds txid_b's winner.
    const std::vector<std::vector<HiveBeeRange>> binned{
        {{txid_a, 0, f0}},
        {{txid_b, g, 1}},
    };
    const auto seq{SolveHiveBees(challenge, {binned[0][0], binned[1][0]}, BITS)};
    const auto single{SolveHiveBeesThreaded(challenge, binned, BITS, 1)};
    check("threaded(1) finds a winner", single.has_value());
    if (single && seq) {
        check("threaded(1) == sequential reference",
              single->bin == seq->range_index && single->bee == seq->bee);
    }

    // Multithreaded: the winner may be any thread's first pass, but it must be
    // a genuine bee selection pass inside its bin (gate-valid by construction).
    const std::vector<std::vector<HiveBeeRange>> race_bins{
        {{txid_a, 0, f1}}, // contains f0 and f1
        {{txid_b, g, 1}},
    };
    const auto raced{SolveHiveBeesThreaded(challenge, race_bins, BITS, 2)};
    check("threaded(2) finds a winner", raced.has_value());
    if (raced) {
        const auto& r{race_bins[raced->bin][raced->range]};
        check("winner inside its range", raced->bee >= r.offset && raced->bee < r.offset + r.count);
        check("winner hash passes target",
              BeeSelectionPass(BeeSelectionHash(challenge, r.txid_text, raced->bee), BITS));
    }

    // Repeat the race: every outcome must still be a passing bee.
    bool all_valid{true};
    for (int i = 0; i < 16; ++i) {
        const auto hit{SolveHiveBeesThreaded(challenge, race_bins, BITS, 2)};
        if (!hit.has_value()) { all_valid = false; break; }
        const auto& r{race_bins[hit->bin][hit->range]};
        all_valid = all_valid && hit->bee >= r.offset && hit->bee < r.offset + r.count &&
                    BeeSelectionPass(BeeSelectionHash(challenge, r.txid_text, hit->bee), BITS);
    }
    check("16 race repeats all gate-valid", all_valid);

    // Impossible target / empty inputs.
    check("threaded impossible target",
          !SolveHiveBeesThreaded(challenge, race_bins, 0, 2).has_value());
    std::atomic<int> abort_checks{0};
    const auto cancelled{SolveHiveBeesThreaded(
        challenge, race_bins, 0, 2, [&] {
            abort_checks.fetch_add(1, std::memory_order_relaxed);
            return true;
        })};
    check("threaded early-out cancels the scan", !cancelled.has_value() && abort_checks.load() > 0);
    std::atomic<int> reorg_checks{0};
    const int attempt_tip{1};
    const int active_tip_after_reorg{2};
    const auto reorg_cancelled{SolveHiveBeesThreaded(
        challenge, race_bins, 0, 2, [&] {
            reorg_checks.fetch_add(1, std::memory_order_relaxed);
            return active_tip_after_reorg != attempt_tip;
        })};
    check("active solver callback cancels after a tip reorg",
          !reorg_cancelled.has_value() && reorg_checks.load() > 0);
    check("threaded empty bins", !SolveHiveBeesThreaded(challenge, {}, BITS, 2).has_value());
    check("threaded clamp", SolveHiveBeesThreaded(challenge, binned, BITS, 0).has_value());

    std::cout << (failures == 0 ? "ALL PASS" : "FAILURES") << ": " << failures << '\n';
    return failures != 0;
}
