// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <consensus/maza_hive_age.h>

#include <cstdint>
#include <iostream>
#include <limits>

int main()
{
    constexpr uint32_t found{4'000'000};
    struct Case {
        maza::BeeAgeLimits limits;
        int depth;
        uint32_t claimed;
        bool expected;
    };
    using namespace maza;
    constexpr BeeAgeLimits extreme_limits{std::numeric_limits<int>::max(),
                                          std::numeric_limits<int>::max()};
    if (MaxBeeAgeDepth(extreme_limits) != int64_t{std::numeric_limits<int>::max()} * 2 ||
        !CheckBeeCreationAge(std::numeric_limits<int>::max(), 0, 0, extreme_limits)) {
        std::cerr << "Bee age depth sum overflowed int before widening\n";
        return 1;
    }
    if (IsValidBeeAgeLimits({-1, 10}) || IsValidBeeAgeLimits({10, -1}) ||
        CheckBeeCreationAge(5, 0, 0, {-1, 10}) ||
        CheckBeeCreationAge(5, 0, 0, {0, -1})) {
        std::cerr << "Negative Hive age parameters did not fail closed\n";
        return 1;
    }
    // Keep subtraction in the widened domain at the signed-height boundary.
    // A wrapped candidate depth could otherwise appear mature on malformed
    // block-index input even though normal chain heights are nonnegative.
    if (CheckBeeCreationAge(std::numeric_limits<int>::min(), found, found,
                            TESTNET_BEE_AGE)) {
        std::cerr << "Extreme negative candidate height passed Hive maturity\n";
        return 1;
    }
    constexpr Case cases[]{
        {MAIN_BEE_AGE, 719, found, false}, {MAIN_BEE_AGE, 720, found, true},
        {MAIN_BEE_AGE, 721, found, true}, {MAIN_BEE_AGE, 10799, found, true},
        {MAIN_BEE_AGE, 10800, found, true}, {MAIN_BEE_AGE, 10801, found, false},
        {TESTNET_BEE_AGE, 39, found, false}, {TESTNET_BEE_AGE, 40, found, true},
        {TESTNET_BEE_AGE, 41, found, true}, {TESTNET_BEE_AGE, 16167, found, true},
        {TESTNET_BEE_AGE, 16168, found, true}, {TESTNET_BEE_AGE, 16169, found, false},
        {MAIN_BEE_AGE, 721, found + 1, false}, {TESTNET_BEE_AGE, 41, found - 1, false},
        {MAIN_BEE_AGE, -1, found, false}, {TESTNET_BEE_AGE, 0, found, false},
    };
    bool success{true};
    for (const auto& c : cases) {
        const int candidate_height{static_cast<int>(found) + c.depth};
        const bool result{CheckBeeCreationAge(candidate_height, c.claimed, found, c.limits)};
        if (result != c.expected) {
            std::cerr << "Unexpected age result at depth " << c.depth << " claimed " << c.claimed << '\n';
            success = false;
        }
    }
    return success ? 0 : 1;
}
