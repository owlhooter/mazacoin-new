// Distributed under the MIT software license, see COPYING.
#include <test/util/maza_hive_bee_count.h>
#ifdef MAZA_BEE_COUNT_ORACLE
#include <maza_hive_bee_count_oracle.inc>
#endif

#include <cstdio>
#include <limits>

using namespace maza::test;

int main()
{
    constexpr BeeCostParams MAIN{false, 950000, 2500, 10000};
    constexpr BeeCostParams TESTNET{true, 950000, 2500, 10000};
    constexpr BeeCostParams SYNTHETIC{false, 950000, 5000000, 10000};
    constexpr uint32_t LAST{std::numeric_limits<uint32_t>::max()};
    constexpr CAmount WRAP_VALUE{42949672960000LL};
    using enum BeeCountStatus;
    int failures{0};
    const auto check = [&](const char* name, const BeeCostParams& params, int height, CAmount amount,
                           uint32_t nonce, CAmount cost, uint32_t count, BeeCountStatus status) {
#ifdef MAZA_BEE_COUNT_ORACLE
        const auto result = LegacyBeeCount({height, amount}, nonce, params);
#else
        const auto result = CheckBeeCount({height, amount}, nonce, params);
#endif
        std::printf("%s: cost=%lld count=%u status=%d\n", name, static_cast<long long>(result.cost),
                    result.count, static_cast<int>(result.status));
        if (result.cost != cost || result.count != count || result.status != status) {
            std::fprintf(stderr, "FAIL: %s\n", name);
            ++failures;
        }
    };

    // Hold candidate context fixed outside this slice: only verified BCT height can price bees.
    check("creation before mainnet subsidy boundary", MAIN, 4849999, 2500000, 1, 2500000, 1, NONCE_OUT_OF_RANGE);
    check("creation at mainnet subsidy boundary", MAIN, 4850000, 2500000, 1, 1250000, 2, ACCEPT);
    check("testnet initial subsidy", TESTNET, 9, 200000000, 0, 200000000, 1, ACCEPT);
    check("testnet subsidy drop", TESTNET, 10, 200000000, 4, 40000000, 5, ACCEPT);
    check("negative amount", SYNTHETIC, 100000, -1, 0, 20000, 0, BELOW_MINIMUM);
    check("zero amount", SYNTHETIC, 100000, 0, 0, 20000, 0, BELOW_MINIMUM);
    check("one below minimum", SYNTHETIC, 100000, 9999, 0, 20000, 0, BELOW_MINIMUM);
    check("at minimum but below cost", SYNTHETIC, 100000, 10000, 0, 20000, 0, BELOW_COST);
    check("one below cost", SYNTHETIC, 100000, 19999, 0, 20000, 0, BELOW_COST);
    check("exact cost nonce zero", SYNTHETIC, 100000, 20000, 0, 20000, 1, ACCEPT);
    check("exact cost nonce one", SYNTHETIC, 100000, 20000, 1, 20000, 1, NONCE_OUT_OF_RANGE);
    check("change does not buy a second bee", SYNTHETIC, 100000, 39999, 1, 20000, 1, NONCE_OUT_OF_RANGE);
    check("exact two bees nonce one", SYNTHETIC, 100000, 40000, 1, 20000, 2, ACCEPT);
    check("exact two bees nonce two", SYNTHETIC, 100000, 40000, 2, 20000, 2, NONCE_OUT_OF_RANGE);
    check("cost clamped at floor", SYNTHETIC, 1050000, 10000, 0, 10000, 1, ACCEPT);
    check("last pre-wrap quotient", SYNTHETIC, 2000000, WRAP_VALUE - 1, LAST - 1, 10000, LAST, ACCEPT);
    check("largest nonce still excluded", SYNTHETIC, 2000000, WRAP_VALUE - 1, LAST, 10000, LAST, NONCE_OUT_OF_RANGE);
    check("quotient wraps to zero", SYNTHETIC, 2000000, WRAP_VALUE, 0, 10000, 0, NONCE_OUT_OF_RANGE);
    check("quotient wraps to one", SYNTHETIC, 2000000, WRAP_VALUE + 10000, 0, 10000, 1, ACCEPT);
    check("wrapped count equals nonce", SYNTHETIC, 2000000, WRAP_VALUE + 10000, 1, 10000, 1, NONCE_OUT_OF_RANGE);
    check("mainnet base subsidy floor", MAIN, 10550000, 40000, 0, 40000, 1, ACCEPT);
    check("mainnet parameters wrap at subsidy floor", MAIN, 10550000, 4 * WRAP_VALUE, 0, 40000, 0, NONCE_OUT_OF_RANGE);
    return failures != 0;
}
