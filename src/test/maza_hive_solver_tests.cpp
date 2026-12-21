// Distributed under the MIT software license, see COPYING.
#include <arith_uint256.h>
#include <consensus/maza_hive_bee_selection.h>
#include <consensus/maza_hive_solver.h>

#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

using maza::HiveBeeRange;
using maza::HiveSolution;
using maza::BeeSelectionHash;
using maza::BeeSelectionPass;
using maza::SolveHiveBees;

int main()
{
    int failures{0};
    const auto check = [&](const char* name, bool ok) {
        std::cout << name << ": " << ok << '\n';
        failures += !ok;
    };

    // Same easy target the bee selection tests use, so BeeSelectionHash is exercised
    // exactly as validation calls it. Its pass density is high, so the
    // fixtures below never ASSUME which bees pass: every expected winner is
    // located first by a direct bee selection scan, and failing windows are built
    // from the scan's proven facts.
    constexpr uint32_t BITS{0x207fffff};

    const std::string challenge(64, 'a');
    const std::string txid_a = std::string(62, '0') + "aB";
    const std::string txid_b = std::string(62, '0') + "ab";

    const auto scan_first_passing = [&](const std::string& txid, uint32_t start) {
        for (uint32_t bee = start;; ++bee) {
            if (BeeSelectionPass(BeeSelectionHash(challenge, txid, bee), BITS)) return bee;
        }
    };

    // Facts from direct scans (independent of the solver under test):
    // f0 = first passing bee of txid_a from 0, so bees [0, f0) all FAIL.
    // f1 = first passing bee of txid_a at or after f0+1.
    // g  = first passing bee of txid_b from a disjoint index.
    const uint32_t f0{scan_first_passing(txid_a, 0)};
    const uint32_t f1{scan_first_passing(txid_a, f0 + 1)};
    const uint32_t g{scan_first_passing(txid_b, 1000000)};

    // 1. First bin wins: bin0 contains f0, bin1 contains f1 (a later-index
    //    passer). Scan order must pick (bin 0, f0), never the later bee.
    const std::vector<HiveBeeRange> bins_first{
        {txid_a, 0, f1},          // covers f0 and f1
        {txid_a, f1, 1},
    };
    const auto sol_first{SolveHiveBees(challenge, bins_first, BITS)};
    check("first-bin winner found", sol_first.has_value());
    if (sol_first) {
        check("first-bin winner bin", sol_first->range_index == 0);
        check("first-bin winner bee", sol_first->bee == f0);
        check("winner hash passes target", BeeSelectionPass(BeeSelectionHash(challenge, sol_first->txid_text, sol_first->bee), BITS));
    }

    // 2. Exhausted first bin defers to the second: bin0's window ends BEFORE
    //    f0 (proven all-fail by the scan), bin1 holds the first txid_b passer.
    const std::vector<HiveBeeRange> bins_second{
        {txid_a, 0, f0},   // [0, f0): every bee fails (scan-proven)
        {txid_b, g, 1},
    };
    const auto sol_second{SolveHiveBees(challenge, bins_second, BITS)};
    check("second-bin winner found", sol_second.has_value());
    if (sol_second) {
        check("second-bin winner bin", sol_second->range_index == 1);
        check("second-bin winner bee", sol_second->bee == g);
        check("second-bin winner txid", sol_second->txid_text == txid_b);
    }

    // 3. Single bin, offset window: winner is the first passer inside it.
    const std::vector<HiveBeeRange> bins_single{{txid_a, f0, f1 - f0 + 1}};
    const auto sol_single{SolveHiveBees(challenge, bins_single, BITS)};
    check("single-bin winner", sol_single.has_value() && sol_single->bee == f0);

    // 4. Impossible target / empty inputs.
    check("impossible target", !SolveHiveBees(challenge, bins_first, 0).has_value());
    check("empty bins", !SolveHiveBees(challenge, {}, BITS).has_value());
    check("zero-count bin", !SolveHiveBees(challenge, {{txid_a, 5, 0}}, BITS).has_value());

    // A difficulty transition must feed the candidate SMA target to the
    // solver.  Locate a bee that passes the candidate target but not the
    // preceding (harder) target, then prove the exact one-bee window is
    // accepted only under the candidate target.
    constexpr uint32_t PRECEDING_BITS{0x1f0fffff};
    uint32_t transition_bee{0};
    for (;; ++transition_bee) {
        const auto hash{BeeSelectionHash(challenge, txid_a, transition_bee)};
        if (BeeSelectionPass(hash, BITS) && !BeeSelectionPass(hash, PRECEDING_BITS)) break;
    }
    const std::vector<HiveBeeRange> transition_bin{{txid_a, transition_bee, 1}};
    check("candidate SMA target accepts transition bee",
          SolveHiveBees(challenge, transition_bin, BITS).has_value());
    check("preceding target rejects transition bee",
          !SolveHiveBees(challenge, transition_bin, PRECEDING_BITS).has_value());

    // 5. Window touching the top of the bee index space must not wrap: the
    //    solver may only return one of the two real top bees, and must stop.
    const std::vector<HiveBeeRange> bins_top{{txid_a, 0xfffffffeU, 3}};
    const auto sol_top{SolveHiveBees(challenge, bins_top, BITS)};
    check("top-of-range window terminates without wrap", [&] {
        if (!sol_top.has_value()) return true;
        return sol_top->bee == 0xffffffffU || sol_top->bee == 0xfffffffeU;
    }());

    // 6. Golden pin: the solver's winner hash for a fixed single-bee fixture
    //    equals the directly computed golden from the bee selection tests
    //    (challenge 'a'*64, txid '0'*62+"aB", bee 4294967295).
    constexpr uint32_t GOLDEN_BEE{4294967295U};
    const std::vector<HiveBeeRange> bins_golden{{txid_a, GOLDEN_BEE, 1}};
    const auto sol_g{SolveHiveBees(challenge, bins_golden, BITS)};
    check("golden bee found", sol_g.has_value() && sol_g->bee == GOLDEN_BEE);
    if (sol_g) {
        const arith_uint256 golden_hash{BeeSelectionHash(challenge, txid_a, GOLDEN_BEE)};
        check("golden hash pin", golden_hash.GetHex() ==
                                     "4b68e055478865ec0d55db5f802749633317eb0db93e7fa312a13f35d8e9780a");
    }

    std::cout << (failures == 0 ? "ALL PASS" : "FAILURES") << ": " << failures << '\n';
    return failures != 0;
}
