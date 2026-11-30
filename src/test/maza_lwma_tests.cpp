// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <pow.h>

#include <cstdint>
#include <cstdio>
#include <vector>

int main()
{
    using maza::GetNextWorkRequiredLWMA;
    using enum maza::LWMAAlgorithm;
    constexpr uint32_t SHA_LIMIT{0x1e0fffff};
    constexpr uint32_t MX_LIMIT{0x1f0fffff};
    constexpr uint32_t BASE{3'000'000'000};
    int failures{0};
    const auto check = [&](const char* name, uint32_t actual, uint32_t expected) {
        if (actual != expected) {
            std::fprintf(stderr, "%s: got %08x, want %08x\n", name, actual, expected);
            ++failures;
        } else {
            std::printf("%s: %08x\n", name, actual);
        }
    };

    std::vector<CBlockIndex> history(361);
    for (int i = 0; i < 361; ++i) {
        history[i].nHeight = 2'200'000 + i;
        if (i != 0) history[i].pprev = &history[i - 1];
    }
    history[0].nVersion = 0x20000000;
    for (int i = 0; i < 90; ++i) {
        auto* row{&history[1 + 4 * i]};
        const uint32_t time{BASE + 240U * i};
        row[0].nVersion = i == 0 ? -0x70000000 : 0x10000007;
        row[0].nBits = i % 2 ? 0x1d02abcd : 0x1d063421;
        row[0].nTime = i == 2 ? BASE + 200 : i == 3 ? BASE + 240 : i == 40 ? time + 3000 : time;
        row[0].nNonce = 0x1c0; // Only the exact nonce 192 marks Hive.
        row[1].nVersion = 0x10010007;
        row[1].nBits = i % 2 ? 0x1e075abc : 0x1e012345;
        row[1].nTime = time + 70;
        row[2].nVersion = 0x10110007; // Unknown algorithm; the whole byte matters.
        row[2].nBits = MX_LIMIT;
        row[2].nTime = time + 100;
        row[3].nVersion = i % 2 ? row[1].nVersion : 0x10000007;
        row[3].nBits = 0x200fffff;
        row[3].nTime = time + 130;
        row[3].nNonce = 192;
    }
    const auto* tip{&history.back()}; // Testnet measures from the actual tip, even if Hive.
    const int64_t threshold{tip->GetBlockTime() + 2400};
    // Independent vectors: weighted times 889118 (SHA) and 982559 (MX),
    // with each compact target expanded and divided by 88452000 before summing.
    check("mixed SHA256d, backward times and long gap", GetNextWorkRequiredLWMA(tip, threshold + 1, SHA256D, false), 0x1d0403ae);
    check("mixed MinotaurX, testnet exact threshold", GetNextWorkRequiredLWMA(tip, threshold, MINOTAURX, true), 0x1e043ebc);
    check("testnet above threshold", GetNextWorkRequiredLWMA(tip, threshold + 1, MINOTAURX, true), MX_LIMIT);

    history[1].nVersion = 0x20000000;
    history[1].nNonce = 192;
    history[0].nVersion = 0; // Would complete the window if the forkpoint were skipped as Hive.
    check("forkpoint before Hive filtering", GetNextWorkRequiredLWMA(tip, threshold, SHA256D, false), SHA_LIMIT);
    history[0].nNonce = 192;
    history[1].nVersion = 0;
    check("truncated offline history", GetNextWorkRequiredLWMA(tip, threshold, SHA256D, false), SHA_LIMIT);

    for (int i = 0; i < 90; ++i) {
        history[i].nHeight = i;
        history[i].nVersion = 0;
        history[i].nNonce = 0;
        history[i].nTime = BASE + 1441U * i;
        history[i].nBits = 0x1d063421;
    }
    check("height below window even with 90 matches", GetNextWorkRequiredLWMA(&history[89], BASE, SHA256D, false), SHA_LIMIT);
    for (int i = 0; i < 90; ++i) {
        ++history[i].nHeight;
        history[i].nBits = SHA_LIMIT;
    }
    check("retarget capped at algorithm limit", GetNextWorkRequiredLWMA(&history[89], BASE, SHA256D, false), SHA_LIMIT);
    for (int i = 0; i < 90; ++i) {
        history[i].nTime = BASE + 240U * i;
        history[i].nBits = 0x05010000;
    }
    // The first eligible height must retarget, dividing each sample before summing.
    // Summing targets first and then dividing the sum would yield 0x0500ffed.
    check("height 90 and per-sample target truncation", GetNextWorkRequiredLWMA(&history[89], BASE, SHA256D, false), 0x0500fd00);
    return failures != 0;
}
