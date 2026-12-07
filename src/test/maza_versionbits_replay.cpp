// Copyright (c) 2016-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/maza_versionbits_replay.h>

#include <algorithm>
#include <array>

namespace maza::test {
namespace {
struct Schedule {
    uint32_t bit, start, timeout;
};

struct Rules {
    std::size_t window, threshold;
    uint32_t fork_time;
    std::array<Schedule, 3> deployments; // CSV, SegWit, MinotaurX/Hive 1.2
};

// Maza 0.16.4 (03e8f72746757b603d9855d3130cbffcd5100430), src/chainparams.cpp.
constexpr Rules MAIN{8064, 6048, 1644645600, {{
    {0, 1644645600, 1644645600 + 31536000},
    {1, 1644645600, 1644645600 + 31536000},
    {7, 1644645600, 1644645600 + 31536000},
}}};
constexpr Rules TEST{20, 15, 1639094400, {{
    {0, 1639090000, 1639090000 + 315360},
    {1, 1639094400, 1639094400 + 315360},
    {7, 1639094400, 1639094400 + 31536000},
}}};

const Rules& NetworkRules(ReplayNetwork network)
{
    return network == ReplayNetwork::MAINNET ? MAIN : TEST;
}

bool Signals(ReplayHeader header, uint32_t mask, uint32_t fork_time)
{
    // At equality the old top-bit pattern is still required. The switch
    // uses each voting header's nTime, not the boundary MTP.
    return (header.version & mask) != 0 &&
           (header.time > fork_time || (header.version & 0xe0000000) == 0x20000000);
}

// end is one past a completed period (at least 20 headers on both networks).
uint32_t MedianTimePast(std::span<const ReplayHeader> history, std::size_t end)
{
    std::array<uint32_t, 11> times;
    for (std::size_t i = 0; i < times.size(); ++i) times[i] = history[end - times.size() + i].time;
    std::ranges::sort(times);
    return times[times.size() / 2];
}
} // namespace

ReplayResult ReplayVersionBits(std::span<const ReplayHeader> history, ReplayNetwork network, ReplayDeployment deployment)
{
    using enum ReplayState;
    const auto& rules = NetworkRules(network);
    const auto& schedule = rules.deployments.at(static_cast<std::size_t>(deployment));
    const uint32_t mask = uint32_t{1} << schedule.bit;
    const auto completed = history.size() - history.size() % rules.window;
    auto end = completed;
    // Like the legacy checker with a fresh cache, seed at the latest boundary
    // below start, or at genesis. A partial window never changes the state.
    while (end != 0 && MedianTimePast(history, end) >= schedule.start) end -= rules.window;
    ReplayResult result{DEFINED, 0};
    while (end < completed) {
        const auto window = history.subspan(end, rules.window);
        end += rules.window;
        if (result.state == LOCKED_IN) return {ACTIVE, end};
        // Expiry takes precedence over both starting and counting signals.
        if (MedianTimePast(history, end) >= schedule.timeout) return {FAILED, end};
        if (result.state == DEFINED) {
            result = {STARTED, end};
            continue;
        }
        const auto count = std::ranges::count_if(window, [&](const ReplayHeader& header) {
            return Signals(header, mask, rules.fork_time);
        });
        if (static_cast<std::size_t>(count) >= rules.threshold) result = {LOCKED_IN, end};
    }
    return result;
}

void ReplayVersionBitsCursor::Append(ReplayHeader header)
{
    using enum ReplayState;
    const auto& rules = NetworkRules(m_network);
    m_times[m_height % m_times.size()] = header.time;
    ++m_height;
    for (std::size_t i = 0; i < m_results.size(); ++i) {
        if (m_results[i].state == STARTED &&
            Signals(header, uint32_t{1} << rules.deployments[i].bit, rules.fork_time)) ++m_votes[i];
    }
    if (m_height % rules.window != 0) return;

    // Both historical windows exceed the MTP ring size. At a boundary the
    // ring contains exactly the last 11 times, regardless of their order.
    auto times = m_times;
    std::ranges::sort(times);
    const auto mtp = times[times.size() / 2];
    for (std::size_t i = 0; i < m_results.size(); ++i) {
        auto& result = m_results[i];
        const auto& schedule = rules.deployments[i];
        auto next = result.state;
        switch (result.state) {
        case DEFINED:
            if (mtp >= schedule.timeout) next = FAILED;
            else if (mtp >= schedule.start) next = STARTED;
            break;
        case STARTED:
            if (mtp >= schedule.timeout) next = FAILED;
            else if (m_votes[i] >= rules.threshold) next = LOCKED_IN;
            break;
        case LOCKED_IN: next = ACTIVE; break;
        case ACTIVE:
        case FAILED: break;
        }
        if (next != result.state) result = {next, m_height};
    }
    m_votes.fill(0);
}

ReplayResult ReplayVersionBitsCursor::Next(ReplayDeployment deployment) const
{
    return m_results.at(static_cast<std::size_t>(deployment));
}
} // namespace maza::test
