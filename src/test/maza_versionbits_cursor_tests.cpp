// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/maza_versionbits_replay.h>

#include <chain.h>
#include <versionbits.h>

#include <array>
#include <bit>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <deque>

using namespace maza::test;
using enum ReplayState;

namespace {
#include <maza_cursor_oracle_params.inc>

constexpr std::array LEGACY{Consensus::DEPLOYMENT_CSV, Consensus::DEPLOYMENT_SEGWIT,
                            Consensus::DEPLOYMENT_MINOTAURX};

ReplayState Convert(ThresholdState state)
{
    switch (state) {
    case THRESHOLD_DEFINED: return DEFINED;
    case THRESHOLD_STARTED: return STARTED;
    case THRESHOLD_LOCKED_IN: return LOCKED_IN;
    case THRESHOLD_ACTIVE: return ACTIVE;
    case THRESHOLD_FAILED: return FAILED;
    }
    std::abort();
}

struct Fixture {
    const Consensus::Params params;
    // Stable addresses, including both forks, for the real legacy cache.
    std::deque<CBlockIndex> blocks;
    VersionBitsCache cache;
    std::size_t checks{0};

    struct Branch {
        ReplayVersionBitsCursor cursor;
        CBlockIndex* tip{nullptr};
    };

    explicit Fixture(ReplayNetwork network) : params(OracleParams(network)) {}

    void Check(const Branch& branch)
    {
        assert(branch.cursor.NextHeight() == (branch.tip ? std::size_t{1} + branch.tip->nHeight : 0));
        for (std::size_t i = 0; i < LEGACY.size(); ++i) {
            const ReplayResult want{Convert(VersionBitsState(branch.tip, params, LEGACY[i], cache)),
                static_cast<std::size_t>(VersionBitsStateSinceHeight(branch.tip, params, LEGACY[i], cache))};
            const auto got = branch.cursor.Next(static_cast<ReplayDeployment>(i));
            if (got != want) {
                std::fprintf(stderr, "window %d, next height %zu, deployment %zu: got (%d, %zu), want (%d, %zu)\n",
                             params.nMinerConfirmationWindow, branch.cursor.NextHeight(), i,
                             int(got.state), got.since_height, int(want.state), want.since_height);
                std::abort();
            }
            ++checks;
        }
    }

    void Add(Branch& branch, ReplayHeader header)
    {
        auto& block = blocks.emplace_back();
        block.pprev = branch.tip;
        block.nHeight = branch.tip ? branch.tip->nHeight + 1 : 0;
        block.nVersion = std::bit_cast<int32_t>(header.version);
        block.nTime = header.time;
        block.BuildSkip();
        branch.tip = &block;
        branch.cursor.Append(header);
        Check(branch);
    }
};

std::size_t Run(ReplayNetwork network, std::size_t i)
{
    Fixture f{network};
    const auto deployment = static_cast<ReplayDeployment>(i);
    const auto& d = f.params.vDeployments[LEGACY[i]];
    const auto start = static_cast<uint32_t>(d.nStartTime);
    const auto timeout = static_cast<uint32_t>(d.nTimeout);
    const auto cutoff = f.params.powForkTime;
    const auto vote = uint32_t{1} << d.bit;
    const int w = f.params.nMinerConfirmationWindow;
    const int threshold = f.params.nRuleChangeActivationThreshold;
    Fixture::Branch branch{ReplayVersionBitsCursor{network}};
    const auto expect = [&](const Fixture::Branch& b, ReplayState state, int height) {
        assert((b.cursor.Next(deployment) == ReplayResult{state, static_cast<std::size_t>(height)}));
    };
    f.Check(branch);
    expect(branch, DEFINED, 0);
    // A strictly increasing prefix with last raw time at start but median below it.
    for (int j = 0; j < w; ++j) f.Add(branch, {start - w + 1 + j, 0});
    assert(branch.tip->GetBlockTime() == start);
    assert(branch.tip->GetMedianTimePast() < start);
    expect(branch, DEFINED, 0);
    // Synthetic timestamps isolate the upper/lower median and vote rules;
    // boundary MTP is nondecreasing, but not every raw time passes header validation.
    for (int j = 0; j < w; ++j) f.Add(branch, {start - (j == w - 1), 0});
    assert(branch.tip->GetBlockTime() < start);
    assert(branch.tip->GetMedianTimePast() == start);
    expect(branch, STARTED, 2 * w);

    auto expires = branch;
    for (int j = 0; j < w; ++j) {
        const auto time = j >= w - 6 ? timeout : cutoff + 1;
        f.Add(expires, {time, vote});
    }
    expect(expires, FAILED, 3 * w); // timeout takes precedence over enough votes

    for (int j = 0; j < w - 1; ++j) {
        if (j < threshold - 2) f.Add(branch, {cutoff + 1, 0x80000000 | vote});
        else if (j == threshold - 2) f.Add(branch, {cutoff - 1, 0x20000000 | vote});
        else if (j == threshold - 1) f.Add(branch, {cutoff - 1, vote});
        else f.Add(branch, {cutoff + 1, 0});
    }
    expect(branch, STARTED, 2 * w);
    auto misses = branch;
    auto post_cutoff = branch;
    f.Add(misses, {cutoff, 0x60000000 | vote});
    f.Add(branch, {cutoff, 0x20000000 | vote});
    f.Add(post_cutoff, {cutoff + 1, 0x60000000 | vote});
    expect(misses, STARTED, 2 * w);
    expect(branch, LOCKED_IN, 3 * w);
    expect(post_cutoff, LOCKED_IN, 3 * w);

    auto resets = misses;
    for (int j = 0; j < w; ++j) f.Add(resets, {timeout - 1, j == 0 ? vote : 0});
    expect(resets, STARTED, 2 * w); // threshold - 1 plus one cannot combine across periods

    for (int j = 0; j < 2 * w; ++j) {
        const auto time = timeout + j;
        f.Add(branch, {time, 0});
        f.Add(misses, {time, vote});
        f.Add(expires, {time, vote});
        if (j == w - 2) expect(branch, LOCKED_IN, 3 * w);
        if (j == w - 1) expect(branch, ACTIVE, 4 * w);
    }
    expect(branch, ACTIVE, 4 * w);
    expect(misses, FAILED, 4 * w);
    expect(expires, FAILED, 3 * w);

    // A separate strictly increasing sequence satisfies the MTP timestamp
    // constraint. Voting starts only after the opening window closes.
    Fixture::Branch increasing{ReplayVersionBitsCursor{network}};
    for (int j = 0; j < w; ++j) f.Add(increasing, {start + j, vote | 0x20000000});
    expect(increasing, STARTED, w);
    // Testnet CSV starts before the cutoff, so even a strictly increasing
    // timestamp sequence can cross the mask switch during its voting period.
    const auto first_vote = start + w < cutoff ? cutoff - 1 : cutoff + w;
    for (int j = 0; j < w; ++j) {
        const auto time = first_vote + j;
        const auto version = j < threshold ? vote | (time <= cutoff ? 0x20000000 : 0) : 0;
        f.Add(increasing, {time, version});
    }
    expect(increasing, LOCKED_IN, 2 * w);
    for (int j = 0; j < w; ++j) f.Add(increasing, {cutoff + 2 * w + j, 0});
    expect(increasing, ACTIVE, 3 * w);

    Fixture::Branch late{ReplayVersionBitsCursor{network}};
    for (int j = 0; j < w; ++j) f.Add(late, {timeout + j, vote});
    expect(late, FAILED, w);
    return f.checks;
}
} // namespace

int main()
{
    for (auto network : {ReplayNetwork::MAINNET, ReplayNetwork::TESTNET}) {
        std::size_t checks{0};
        for (std::size_t i = 0; i < LEGACY.size(); ++i) checks += Run(network, i);
        std::printf("%s: %zu state/since-height pairs match pinned versionbits\n",
                    network == ReplayNetwork::MAINNET ? "mainnet" : "testnet", checks);
    }
}
