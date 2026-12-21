// Distributed under the MIT software license, see COPYING.
#include <consensus/maza_hive_streak.h>

#include <array>
#include <cstdio>

int main()
{
    using maza::HiveStreakAllowsChild;
    std::array<CBlockIndex, 5> chain{};
    for (int i = 0; i < 5; ++i) {
        chain[i].nHeight = i;
        chain[i].nNonce = i == 0 ? 448 : 192; // Same low byte does not identify a Hive block.
        chain[i].pprev = i ? &chain[i - 1] : nullptr;
    }
    for (int i = 0; i < 5; ++i) {
        for (bool active : {false, true}) {
            const bool expected{active && (chain[i].nNonce != 192 || i < 2)};
            if (HiveStreakAllowsChild(chain[i], active) != expected) {
                std::fprintf(stderr, "wrong Hive eligibility after %d Hive parents, active=%d\n", i, int(active));
                return 1;
            }
        }
    }
    // Competing PoW tip interrupts the run; its first Hive child can also be extended.
    CBlockIndex side, child;
    side.pprev = &chain[3];
    side.nHeight = 4;
    side.nNonce = 0;
    child.pprev = &side;
    child.nHeight = 5;
    child.nNonce = 192;
    if (!HiveStreakAllowsChild(side, true) || !HiveStreakAllowsChild(child, true)) return 1;
    child.pprev = nullptr;
    if (HiveStreakAllowsChild(child, true)) return 1;
    child.pprev = &chain[0];
    if (HiveStreakAllowsChild(child, true)) return 1;
    return 0;
}
