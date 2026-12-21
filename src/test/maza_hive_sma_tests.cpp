// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>

#ifdef MAZA_HIVE_LEGACY_ORACLE
#include <pow.h>
#include <versionbits.h>
#else
#include <consensus/maza_hive_sma.h>
#endif

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <optional>
#include <vector>

#ifdef MAZA_HIVE_LEGACY_ORACLE
// Same deployment query as validation.cpp, with an isolated, single-threaded cache.
bool IsMinotaurXEnabled(const CBlockIndex* parent, const Consensus::Params& params)
{
    VersionBitsCache cache;
    return VersionBitsState(parent, params, Consensus::DEPLOYMENT_MINOTAURX, cache) == THRESHOLD_ACTIVE;
}
#endif

namespace {
constexpr uint32_t FORK_TIME{1644645600};
constexpr uint32_t HIVE_NONCE{192};
constexpr uint32_t LIMIT_BITS{0x200fffff};
const arith_uint256 LIMIT{~arith_uint256{0} >> 4};

// Small signalling periods exercise the real legacy BIP9 transitions. If
// signalled, ACTIVE first applies to the child at height 12 (parent 11).
struct History {
    const uint256 hash{};
    std::vector<CBlockIndex> blocks;

    explicit History(int size, bool signal = true) : blocks(size)
    {
        for (int h = 0; h < size; ++h) {
            auto& block = blocks[h];
            block.nHeight = h;
            block.pprev = h ? &blocks[h - 1] : nullptr;
            block.phashBlock = &hash;
            block.nVersion = signal && h >= 4 && h <= 7 ? 0x10000080 : 0x10000000;
            block.nTime = FORK_TIME + 1 + h;
            block.nNonce = HIVE_NONCE + 256; // Not a match on the low byte.
            block.nBits = 0x1d00ffff;
        }
    }

    void Hive(int h, uint32_t bits, uint32_t marker = HIVE_NONCE)
    {
        blocks[h].nNonce = marker;
        blocks[h].nBits = bits;
    }
};

uint32_t Retarget(const CBlockIndex* tip, std::optional<int> active_parent,
                  uint32_t window, uint32_t spacing, const arith_uint256& limit,
                  uint32_t marker)
{
#ifdef MAZA_HIVE_LEGACY_ORACLE
    Consensus::Params params{};
    params.powLimitHive = ArithToUint256(limit);
    params.hiveNonceMarker = marker;
    params.hiveDifficultyWindow = window;
    params.hiveBlockSpacingTarget = spacing;
    params.powForkTime = FORK_TIME;
    params.nMinerConfirmationWindow = 4;
    params.nRuleChangeActivationThreshold = 3;
    auto& deployment = params.vDeployments[Consensus::DEPLOYMENT_MINOTAURX];
    deployment.bit = 7;
    deployment.nStartTime = active_parent == -1 ? Consensus::BIP9Deployment::ALWAYS_ACTIVE : FORK_TIME;
    deployment.nTimeout = FORK_TIME + 10000;
    VersionBitsCache cache;
    if (tip) {
        const bool active = IsMinotaurXEnabled(tip, params);
        if (active != (active_parent && tip->nHeight >= *active_parent) ||
            (active && VersionBitsStateSinceHeight(tip, params, Consensus::DEPLOYMENT_MINOTAURX, cache) - 1 != *active_parent)) {
            std::fputs("incorrect activation fixture\n", stderr);
            std::abort();
        }
    }
    return GetNextHiveWorkRequired(tip, params);
#else
    return maza::GetNextHiveWorkRequiredSMA(tip, {limit, marker, window, spacing}, active_parent);
#endif
}
} // namespace

int main()
{
    int failed{0};
    const auto check = [&](const char* name, uint32_t expected, const CBlockIndex* tip,
                           std::optional<int> active_parent, uint32_t window = 3,
                           uint32_t spacing = 2, const arith_uint256& limit = LIMIT,
                           uint32_t marker = HIVE_NONCE) {
        const uint32_t got = Retarget(tip, active_parent, window, spacing, limit, marker);
        std::printf("%s: %08x\n", name, got);
        if (got != expected) {
            std::fprintf(stderr, "%s: expected %08x\n", name, expected);
            ++failed;
        }
    };

    History mixed{19};
    mixed.Hive(10, 0x01090000); // LOCKED_IN; must not complete the window.
    mixed.Hive(11, 0x01040000); // First parent for which the state is ACTIVE.
    mixed.Hive(14, 0x01060000);
    mixed.Hive(17, 0x01070000);
    mixed.blocks[11].nVersion = 0x20000000; // The PoW LWMA cutoff is not the Hive cutoff.
    mixed.blocks[17].nTime = 1; // ACTIVE does not compare a sample's raw time.
    check("candidate SMA target, not preceding block nBits", 0x01050000, &mixed.blocks[17], 11);
    check("trailing PoW counts in spacing", 0x01060000, &mixed.blocks[18], 11);
    check("do not cross LOCKED_IN parent", LIMIT_BITS, &mixed.blocks[16], 11);
    check("cap after scaling", 0x01040000, &mixed.blocks[17], 11, 3, 2, arith_uint256{4});

    History unsignalled{19, false};
    for (int h : {10, 11, 14, 17}) unsignalled.Hive(h, mixed.blocks[h].nBits);
    unsignalled.blocks[11].nVersion = mixed.blocks[11].nVersion;
    unsignalled.blocks[17].nTime = mixed.blocks[17].nTime;
    check("same heights and times on branch without activation", LIMIT_BITS, &unsignalled.blocks[17], std::nullopt);

    History genesis{2};
    genesis.Hive(0, 0x01040000, 42);
    genesis.Hive(1, 0x01080000, 42);
    check("custom marker and spacing", 0x01020000, &genesis.blocks[1], -1, 1, 4, LIMIT, 42);
    check("never sample root even if always active", LIMIT_BITS, &genesis.blocks[1], -1, 2, 2, LIMIT, 42);

    History wide{84};
    for (int h = 12; h <= 82; h += 2) wide.Hive(h, LIMIT_BITS);
    check("36 Hive samples and uint256 wrap", 0x2001c71b, &wide.blocks[83], 11, 36);
#ifndef MAZA_HIVE_LEGACY_ORACLE
    check("empty offline history", LIMIT_BITS, nullptr, -1);
    check("zero window fails closed", LIMIT_BITS, &mixed.blocks[17], 11, 0, 2);
    check("zero spacing fails closed", LIMIT_BITS, &mixed.blocks[17], 11, 3, 0);
#endif
    return failed != 0;
}
