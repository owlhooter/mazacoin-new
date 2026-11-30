// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <pow.h>
#include <uint256.h>

#include <array>
#include <cstdint>
#include <utility>
#include <vector>

#include <boost/test/unit_test.hpp>

namespace {
constexpr maza::SHA256DifficultyParams MAIN_PARAMS{
    .pow_limit = uint256{"00000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},
    .starting_target = uint256{"00000003ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},
    .target_spacing = 120,
    .target_timespan = 480,
    .dgw_height = 100000,
    .allow_min_difficulty = false,
    .no_retargeting = false,
};
constexpr uint32_t POW_LIMIT{0x1e0fffff};
constexpr uint32_t STARTING_BITS{0x1d03ffff};

std::vector<CBlockIndex> History(int first_height, int last_height, uint32_t bits)
{
    std::vector<CBlockIndex> blocks(last_height - first_height + 1);
    for (int i = 0; i <= last_height - first_height; ++i) {
        blocks[i].nHeight = first_height + i;
        blocks[i].nTime = 3'000'000'000U + 120 * i;
        blocks[i].nBits = bits;
        if (i != 0) blocks[i].pprev = &blocks[i - 1];
    }
    return blocks;
}
} // namespace

BOOST_AUTO_TEST_SUITE(maza_sha256_pow_tests)

BOOST_AUTO_TEST_CASE(pre_dgw_start_and_first_retarget)
{
    auto history{History(0, 80, 0x1c0ac141)};
    auto params{MAIN_PARAMS};
    params.allow_min_difficulty = true;
    BOOST_CHECK_EQUAL(maza::GetNextWorkRequiredPreDGW(nullptr, 0, params), POW_LIMIT);
    BOOST_CHECK_EQUAL(maza::GetNextWorkRequiredPreDGW(&history[3], history[3].nTime, params), STARTING_BITS);
    // Starting target takes precedence even if the new timestamp is far ahead.
    BOOST_CHECK_EQUAL(maza::GetNextWorkRequiredPreDGW(&history[78], history[78].nTime + 1'000, params), STARTING_BITS);
    // Block 80 uses the tip's bits, and measures height 79 back to height 0.
    history[0].nBits = 0x1c028000;
    history[79].nTime = history[0].nTime + 9'000;
    BOOST_CHECK_EQUAL(maza::GetNextWorkRequiredPreDGW(&history[79], history[79].nTime + 1'000, params), 0x1c0a152cU);
    BOOST_CHECK_EQUAL(maza::GetNextWorkRequiredPreDGW(&history[80], history[80].nTime, params), history[80].nBits);
}

BOOST_AUTO_TEST_CASE(pre_dgw_clamps_and_no_retarget)
{
    auto history{History(4, 83, 0x1c0ac141)};
    auto& tip{history.back()};
    const auto first_time{history.front().nTime};
    // Expected compact values from the legacy clamp vectors (dca0ef429f).
    tip.nTime = first_time - 1;
    tip.nBits = 0x1b075cf1;
    BOOST_CHECK_EQUAL(maza::GetNextWorkRequiredPreDGW(&tip, tip.nTime, MAIN_PARAMS), 0x1b064233U);
    tip.nTime = first_time + 15'000;
    tip.nBits = 0x1b015318;
    BOOST_CHECK_EQUAL(maza::GetNextWorkRequiredPreDGW(&tip, tip.nTime, MAIN_PARAMS), 0x1b0196e9U);
    tip.nTime = first_time + 11'000;
    tip.nBits = 0x1e0ffff0;
    BOOST_CHECK_EQUAL(maza::GetNextWorkRequiredPreDGW(&tip, tip.nTime, MAIN_PARAMS), POW_LIMIT);
    auto params{MAIN_PARAMS};
    params.no_retargeting = true;
    BOOST_CHECK_EQUAL(maza::GetNextWorkRequiredPreDGW(&tip, tip.nTime, params), tip.nBits);
}

BOOST_AUTO_TEST_CASE(pre_dgw_minimum_difficulty_snapback)
{
    auto history{History(79, 86, POW_LIMIT)};
    constexpr uint32_t older_bits{0x1d023456};
    history[0].nBits = older_bits;
    auto params{MAIN_PARAMS};
    params.allow_min_difficulty = true;
    auto& tip{history.back()};
    BOOST_CHECK_EQUAL(maza::GetNextWorkRequiredPreDGW(&tip, tip.nTime + 241, params), POW_LIMIT);
    // Exactly two spacings is not late, and the walk stops at height 84
    // even though that interval boundary itself happens to have limit bits.
    BOOST_CHECK_EQUAL(maza::GetNextWorkRequiredPreDGW(&tip, tip.nTime + 240, params), POW_LIMIT);
    history[5].nBits = older_bits; // height 84
    BOOST_CHECK_EQUAL(maza::GetNextWorkRequiredPreDGW(&tip, tip.nTime + 240, params), older_bits);
    constexpr uint32_t recent_bits{0x1d012345};
    history[6].nBits = recent_bits; // height 85 (before reaching the boundary)
    BOOST_CHECK_EQUAL(maza::GetNextWorkRequiredPreDGW(&tip, tip.nTime + 240, params), recent_bits);
    BOOST_CHECK_EQUAL(maza::GetNextWorkRequiredPreDGW(&tip, tip.nTime + 241, params), POW_LIMIT);
    tip.nBits = recent_bits;
    BOOST_CHECK_EQUAL(maza::GetNextWorkRequiredPreDGW(&tip, tip.nTime + 241, MAIN_PARAMS), recent_bits);
}

BOOST_AUTO_TEST_CASE(pre_dgw_clamp_edges)
{
    auto history{History(4, 83, 0x1e012345)};
    auto& tip{history.back()};
    const auto first_time{history.front().nTime};
    constexpr std::array<std::pair<uint32_t, uint32_t>, 6> vectors{{
        {8159, 0x1e00f794}, {8160, 0x1e00f794}, {8161, 0x1e00f79c},
        {11519, 0x1e015d7e}, {11520, 0x1e015d86}, {11521, 0x1e015d86},
    }};
    for (const auto& [elapsed, expected] : vectors) {
        BOOST_TEST_CONTEXT("elapsed = " << elapsed) {
            tip.nTime = first_time + elapsed;
            BOOST_CHECK_EQUAL(maza::GetNextWorkRequiredPreDGW(&tip, tip.nTime, MAIN_PARAMS), expected);
        }
    }

    // Preserve the original fixed 120 seconds in the average, even with a
    // different configured spacing that leaves the four-block interval intact.
    auto params{MAIN_PARAMS};
    params.target_spacing = 121;
    params.target_timespan = 484;
    tip.nTime = first_time + 9600;
    BOOST_CHECK_EQUAL(maza::GetNextWorkRequiredPreDGW(&tip, tip.nTime, params), 0x1e012345U);
}

// DGW literals were obtained by compiling legacy src/pow.cpp at dca0ef429f.
BOOST_AUTO_TEST_CASE(dgw_short_history)
{
    const auto history{History(0, 24, 0x1e012345)};
    BOOST_CHECK_EQUAL(maza::DarkGravityWave(nullptr, MAIN_PARAMS), POW_LIMIT);
    BOOST_CHECK_EQUAL(maza::DarkGravityWave(&history[23], MAIN_PARAMS), POW_LIMIT);
    // 24 targets but only 23 timestamp gaps, scaled against 24 spacings.
    BOOST_CHECK_EQUAL(maza::DarkGravityWave(&history[24], MAIN_PARAMS), 0x1e011722U);
}

BOOST_AUTO_TEST_CASE(dgw_time_clamps)
{
    auto history{History(0, 24, 0x1e012345)};
    auto params{MAIN_PARAMS};
    params.allow_min_difficulty = true;
    params.no_retargeting = true; // Neither pre-DGW flag changes DGW retargeting.
    constexpr std::array<std::pair<int, uint32_t>, 9> vectors{{
        {-1, 0x1d611700}, {959, 0x1d611700}, {960, 0x1d611700}, {961, 0x1d6130e4},
        {2761, 0x1e01173c}, {8639, 0x1e0369b5}, {8640, 0x1e0369cf}, {8641, 0x1e0369cf},
        {10'000, 0x1e0369cf},
    }};
    for (const auto& [elapsed, expected] : vectors) {
        BOOST_TEST_CONTEXT("elapsed = " << elapsed) {
            history.back().nTime = static_cast<uint32_t>(history[1].GetBlockTime() + elapsed);
            BOOST_CHECK_EQUAL(maza::DarkGravityWave(&history.back(), params), expected);
        }
    }

    for (auto& block : history) block.nBits = POW_LIMIT;
    BOOST_CHECK_EQUAL(maza::DarkGravityWave(&history.back(), params), POW_LIMIT);
}

BOOST_AUTO_TEST_CASE(dgw_weighting_and_integer_arithmetic)
{
    auto history{History(0, 24, POW_LIMIT)};
    auto& tip{history.back()};
    history[0].nTime -= 60'000; // Not part of the 24-block window.
    for (int i = 0; i < 24; ++i) history[24 - i].nBits = 0x1d123450 + i * 0x123;
    tip.nTime = history[1].nTime + 2761;
    BOOST_CHECK_EQUAL(maza::DarkGravityWave(&tip, MAIN_PARAMS), 0x1d117fc8U);
    // Reversing the order changes the weighted recurrence, not the mean.
    for (int i = 0; i < 24; ++i) history[24 - i].nBits = 0x1d123450 + (23 - i) * 0x123;
    BOOST_CHECK_EQUAL(maza::DarkGravityWave(&tip, MAIN_PARAMS), 0x1d1180c8U);

    auto params{MAIN_PARAMS};
    params.target_spacing = 121;
    for (int i = 0; i < 24; ++i) history[24 - i].nBits = 0x1d123450 + i * 0x123;
    tip.nTime = history[1].nTime + 2783;
    BOOST_CHECK_EQUAL(maza::DarkGravityWave(&tip, params), 0x1d117e28U);

    // Small targets make the effect of truncating each intermediate average visible.
    for (int i = 0; i < 24; ++i) history[24 - i].nBits = i % 2 ? 0x01020000 : 0x01070000;
    tip.nTime = history[1].nTime + 2881;
    BOOST_CHECK_EQUAL(maza::DarkGravityWave(&tip, MAIN_PARAMS), 0x01020000U);

    // Legacy target multiplication wraps at 256 bits before division and capping.
    params = MAIN_PARAMS;
    params.pow_limit = uint256{"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"};
    for (auto& block : history) block.nBits = 0x207fffff;
    tip.nTime = history[1].nTime + 10'000;
    BOOST_CHECK_EQUAL(maza::DarkGravityWave(&tip, params), 0x1f123156U);
}

BOOST_AUTO_TEST_CASE(historical_dgw_activation)
{
    const auto history{History(99'920, 100'000, 0x1e012345)};
    BOOST_CHECK_EQUAL(maza::GetNextWorkRequiredSHA256(nullptr, 0, MAIN_PARAMS), POW_LIMIT);
    // Legacy dispatches on the candidate's height, not on the tip's height.
    BOOST_CHECK_EQUAL(maza::GetNextWorkRequiredSHA256(&history[78], history[78].nTime, MAIN_PARAMS), 0x1e012345U);
    BOOST_CHECK_EQUAL(maza::GetNextWorkRequiredSHA256(&history[79], history[79].nTime, MAIN_PARAMS), 0x1e011722U);
    BOOST_CHECK_EQUAL(maza::GetNextWorkRequiredSHA256(&history[80], history[80].nTime, MAIN_PARAMS), 0x1e011722U);
}

BOOST_AUTO_TEST_CASE(historical_testnet_dgw_fallback)
{
    const auto history{History(0, 24, 0x1e012345)};
    auto params{MAIN_PARAMS};
    params.dgw_height = 10;
    params.allow_min_difficulty = true;
    BOOST_CHECK_EQUAL(maza::GetNextWorkRequiredSHA256(&history[8], history[8].nTime, params), STARTING_BITS);
    // The DGW early-history fallback is the limit, not the pre-DGW starting bits.
    BOOST_CHECK_EQUAL(maza::GetNextWorkRequiredSHA256(&history[9], history[9].nTime, params), POW_LIMIT);
    BOOST_CHECK_EQUAL(maza::GetNextWorkRequiredSHA256(&history[23], history[23].nTime, params), POW_LIMIT);
    // No delayed-candidate min-difficulty rule once DGW has enough history.
    BOOST_CHECK_EQUAL(maza::GetNextWorkRequiredSHA256(&history[24], history[24].nTime + 9000, params), 0x1e011722U);
}

BOOST_AUTO_TEST_SUITE_END()
