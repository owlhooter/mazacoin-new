// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>

#ifdef MAZA_HIVE_LEGACY_ORACLE
#include <chainparams.h>
#include <versionbits.h>
#else
#include <consensus/maza_hive_chainwork.h>
#endif

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <optional>
#include <vector>

namespace {
constexpr uint32_t FORK_TIME{1644645600};
constexpr uint32_t MARKER{192};
#ifdef MAZA_HIVE_LEGACY_ORACLE
struct Weights {
    uint32_t nonce_marker, min_hive_weight, max_hive_weight, max_pow_weight;
    double max_hive_difficulty, pow_split1, pow_split2;
};
struct OracleParams : CChainParams {
    using CChainParams::consensus;
} oracle_params;
#else
using Weights = maza::HiveChainworkParams;
#endif
constexpr Weights MAIN{MARKER, 2, 16, 5, 0.006, 0.005, 0.0025};
constexpr Weights TEST{MARKER, 2, 10, 5, 0.002, 0.001, 0.0005};
} // namespace

#ifdef MAZA_HIVE_LEGACY_ORACLE
static CChain empty_chain;
CChain& chainActive = empty_chain; // Required by legacy GetDifficulty; never populated.
const CChainParams& Params() { return oracle_params; }
bool IsMinotaurXEnabled(const CBlockIndex* parent, const Consensus::Params& params)
{
    VersionBitsCache cache;
    return VersionBitsState(parent, params, Consensus::DEPLOYMENT_MINOTAURX, cache) == THRESHOLD_ACTIVE;
}
#endif

namespace {
std::optional<arith_uint256> Work(const CBlockIndex& block, const Weights& weights, bool active_for_child)
{
#ifdef MAZA_HIVE_LEGACY_ORACLE
    auto& p = oracle_params.consensus;
    p.hiveNonceMarker = weights.nonce_marker;
    p.minK = weights.min_hive_weight;
    p.maxK = weights.max_hive_weight;
    p.maxKPow = weights.max_pow_weight;
    p.maxHiveDiff = weights.max_hive_difficulty;
    p.powSplit1 = weights.pow_split1;
    p.powSplit2 = weights.pow_split2;
    p.powForkTime = FORK_TIME;
    p.nMinerConfirmationWindow = 4;
    p.nRuleChangeActivationThreshold = 3;
    p.vDeployments[Consensus::DEPLOYMENT_MINOTAURX] = {7, FORK_TIME, FORK_TIME + 10000};
    if (IsMinotaurXEnabled(&block, p) != active_for_child) std::abort();
    return GetBlockProof(block);
#else
    return maza::GetHiveWeightedBlockProof(block, weights, active_for_child);
#endif
}

struct History {
    const uint256 hash{};
    std::vector<CBlockIndex> blocks;
    explicit History(bool signal = true) : blocks(17)
    {
        for (int h = 0; h < 17; ++h) {
            auto& b = blocks[h];
            b.nHeight = h;
            b.pprev = h ? &blocks[h - 1] : nullptr;
            b.phashBlock = &hash;
            b.nVersion = signal && h >= 4 && h <= 7 ? 0x10000080 : 0x10000000;
            b.nTime = FORK_TIME + 1 + h;
            b.nNonce = MARKER + 256;
            b.nBits = 0x207fffff; // Base work 2.
        }
    }
    void Hive(int h, uint32_t bits) { blocks[h].nBits = bits; blocks[h].nNonce = MARKER; }
};
} // namespace

int main()
{
    History a, b{false};
    int failures{0};
    const auto check = [&](const char* name, std::optional<arith_uint256> expected, const CBlockIndex& block,
                           bool active, const Weights& weights = MAIN) {
        const auto got = Work(block, weights, active);
        std::printf("%s: %s\n", name, got ? got->GetHex().c_str() : "missing history");
        if (got != expected) {
            std::fprintf(stderr, "%s: wrong result\n", name);
            ++failures;
        }
    };
    const auto integer = [](uint64_t n) { return std::optional<arith_uint256>{n}; };

    // Mirror legacy index insertion and reindex: each block inherits work
    // from its own parent, not the best tip at the time of insertion.
    History pow, mixed;
    mixed.blocks[11].pprev = &pow.blocks[10];
    mixed.Hive(11, 0x200fffff);
    const auto accumulate = [&](CBlockIndex& block) {
        const auto proof = Work(block, MAIN, block.nHeight >= 11);
        if (!proof) std::abort();
        block.nChainWork = (block.pprev ? block.pprev->nChainWork : arith_uint256{}) + *proof;
    };
    for (auto& block : pow.blocks) accumulate(block);
    accumulate(mixed.blocks[11]);
    accumulate(mixed.blocks[12]);
    for (const auto* block : {&pow.blocks[10], &mixed.blocks[12], &pow.blocks[16]}) {
        std::printf("fork height %d cumulative work: %s\n", block->nHeight, block->nChainWork.GetHex().c_str());
    }
    if (pow.blocks[10].nChainWork != 22 || mixed.blocks[12].nChainWork != 60 || pow.blocks[16].nChainWork != 34) ++failures;

    check("PoW before activation", integer(2), a.blocks[10], false);
    check("active PoW with no recent Hive", integer(2), a.blocks[11], true);
    a.blocks[8].nBits = 0x203fffff; // Base work 4.
    a.Hive(9, 0x201fffff); // Base work 8, must be skipped as predecessor.
    a.Hive(10, 0x200fffff); // Base work 16.
    a.Hive(11, 0x200fffff);
    check("inactive Hive still adds latest PoW", integer(20), a.blocks[10], false);
    check("first active parent has Hive bonus", integer(40), a.blocks[11], true);
    a.Hive(11, 0x1e01ffff);
    check("mainnet fractional Hive scale floors", integer(50332056), a.blocks[11], true);
    check("testnet fractional Hive scale floors", integer(75498084), a.blocks[11], true, TEST);
    a.Hive(11, 0x1d00ffff);
    check("Hive scale saturates", integer(68720525392ULL), a.blocks[11], true);
    a.blocks[8].nBits = 0x2080ffff;
    check("invalid PoW ancestor zeros Hive work", integer(0), a.blocks[11], true);
    a.blocks[8].nBits = 0x203fffff;

    a.blocks[11].nNonce = MARKER + 256;
    a.blocks[11].nBits = 0x207fffff;
    a.Hive(10, 0x1d00ffff);
    b.Hive(10, 0x1d00ffff);
    check("same candidate and recent Hive on inactive branch", integer(2), b.blocks[11], false);
    check("immediate Hive gets full PoW scale", integer(10), a.blocks[11], true);
    check("PoW discount with distance", integer(4), a.blocks[14], true);
    check("Hive outside PoW lookback", integer(2), a.blocks[16], true);
    Weights splits = MAIN;
    splits.pow_split1 = splits.pow_split2 = 1.0;
    check("equality does not halve at either threshold", integer(10), a.blocks[11], true, splits);
    splits.pow_split1 = 2.0;
    check("one strict half with odd multiplier", integer(4), a.blocks[11], true, splits);
    a.blocks[12].nBits = 0x01010000; // Base work 2^255, multiplied by 4.
    check("uint256 wrap on PoW scaling", integer(0), a.blocks[12], true);
    a.Hive(9, 0x1d00ffff);
    a.Hive(10, 0x1e020000);
    check("nearest Hive wins; two halves and minimum scale", integer(2), a.blocks[11], true);
    a.Hive(10, 0x1d80ffff); // PoW uses the raw difficulty; it does not validate this ancestor target.
    splits.pow_split1 = 0.02;
    splits.pow_split2 = 0.001;
    check("PoW difficulty includes the compact sign bit", integer(4), a.blocks[11], true, splits);
    for (uint32_t bits : {0U, 0x1d80ffffU, 0x23010000U}) {
        a.blocks[11].nBits = bits;
        check("bad current compact target", integer(0), a.blocks[11], true);
    }
    a.blocks[8].nBits = 0x01010000;
    a.Hive(11, 0x01010000);
    check("uint256 wrap on Hive and predecessor sum", integer(0), a.blocks[11], true);

    History zero_mantissa;
    zero_mantissa.Hive(10, 0x1d000000);
    check("zero Hive mantissa does not discount PoW", integer(10), zero_mantissa.blocks[11], true);
#ifndef MAZA_HIVE_LEGACY_ORACLE
    a.blocks[11].pprev = nullptr;
    check("missing Hive predecessor is not zero work", std::nullopt, a.blocks[11], true);
    a.blocks[11].nNonce = 0;
    check("truncated active PoW history is not zero work", std::nullopt, a.blocks[11], true);

    History truncated;
    truncated.blocks[6].pprev = nullptr; // Fifth non-Hive miss; legacy asserts on this predecessor.
    check("truncated history on the final PoW lookback miss", std::nullopt, truncated.blocks[11], true);
#endif
    return failures != 0;
}
