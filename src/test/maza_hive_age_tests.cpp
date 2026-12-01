// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <consensus/maza_hive_age.h>

#include <cstdint>
#include <iostream>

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
