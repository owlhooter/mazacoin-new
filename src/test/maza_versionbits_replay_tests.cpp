// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/maza_versionbits_replay.h>

#include <algorithm>
#include <cstdio>
#include <vector>

int main()
{
    using namespace maza;
    using enum ReplayState;
    struct Vector {
        const char* name;
        ReplayNetwork network;
        ReplayDeployment deployment;
        std::size_t window, threshold;
        uint32_t start, timeout, fork, bit;
    };
    constexpr Vector vectors[]{
        {"mainnet CSV", ReplayNetwork::MAINNET, ReplayDeployment::CSV, 8064, 6048, 1644645600, 1676181600, 1644645600, 0x01},
        {"mainnet SegWit", ReplayNetwork::MAINNET, ReplayDeployment::SEGWIT, 8064, 6048, 1644645600, 1676181600, 1644645600, 0x02},
        {"mainnet MinotaurX", ReplayNetwork::MAINNET, ReplayDeployment::MINOTAURX, 8064, 6048, 1644645600, 1676181600, 1644645600, 0x80},
        {"testnet CSV", ReplayNetwork::TESTNET, ReplayDeployment::CSV, 20, 15, 1639090000, 1639405360, 1639094400, 0x01},
        {"testnet SegWit", ReplayNetwork::TESTNET, ReplayDeployment::SEGWIT, 20, 15, 1639094400, 1639409760, 1639094400, 0x02},
        {"testnet MinotaurX", ReplayNetwork::TESTNET, ReplayDeployment::MINOTAURX, 20, 15, 1639094400, 1670630400, 1639094400, 0x80},
    };
    unsigned checks{0}, failures{0};
    for (const auto& v : vectors) {
        const auto w{v.window};
        std::vector<ReplayHeader> headers(5 * w, {v.start, 0x20000000 | v.bit});
        const auto check = [&](const char* name, std::size_t size, ReplayResult expected) {
            ++checks;
            const auto actual = ReplayVersionBits(std::span{headers}.first(size), v.network, v.deployment);
            if (actual != expected) {
                ++failures;
                std::fprintf(stderr, "%s / %s: got (%d, %zu), want (%d, %zu)\n", v.name, name,
                             int(actual.state), actual.since_height, int(expected.state), expected.since_height);
            }
        };
        check("genesis", 0, {DEFINED, 0});
        check("incomplete first window", w - 1, {DEFINED, 0});
        headers[w - 1].time = v.start - 1;
        check("MTP equals start despite lower last timestamp; no first-window tally", w, {STARTED, w});
        std::fill_n(headers.begin(), w, ReplayHeader{v.start - 1, 0});
        headers[w - 1].time = v.start;
        check("last timestamp at start, but MTP below", w, {DEFINED, 0});
        std::fill_n(headers.begin(), w, ReplayHeader{v.start, 0});

        // Deliberately combine raw times on both sides of the mask switch in one window.
        std::fill(headers.begin() + w, headers.end(), ReplayHeader{v.fork + 1, 0x83 & ~v.bit});
        std::fill_n(headers.begin() + w, v.threshold - 2, ReplayHeader{v.fork + 1, 0x00010000 | v.bit});
        headers[w + v.threshold - 2] = {v.fork - 1, 0x20000000 | v.bit};
        auto& edge{headers[w + v.threshold - 1]};
        edge = {v.fork, 0x60000000 | v.bit};
        headers[w + v.threshold] = {v.fork - 1, 0x00010000 | v.bit};
        check("at fork time wrong top mask does not count", 2 * w, {STARTED, w});
        edge.version = 0x20000000 | v.bit;
        check("at fork time exact top mask counts", 2 * w, {LOCKED_IN, 2 * w});
        edge = {v.fork + 1, 0x00010000 | v.bit};
        check("strictly after fork time PoW version counts", 2 * w, {LOCKED_IN, 2 * w});
        check("partial signaling window cannot lock in", 2 * w - 1, {STARTED, w});
        std::fill(headers.begin() + 2 * w, headers.end(), ReplayHeader{v.timeout, 0});
        check("lock-in holds for one window", 3 * w - 1, {LOCKED_IN, 2 * w});
        check("locked in activates even at timeout", 3 * w, {ACTIVE, 3 * w});
        check("active terminal", 5 * w, {ACTIVE, 3 * w});

        for (auto& header : std::span{headers}.subspan(w, w)) header.time = v.timeout - 1;
        check("threshold one second before timeout", 2 * w, {LOCKED_IN, 2 * w});
        std::fill_n(headers.begin() + 2 * w - 6, 6, ReplayHeader{v.timeout, v.bit});
        check("timeout equality wins over threshold", 2 * w, {FAILED, 2 * w});
        std::fill(headers.begin() + 2 * w, headers.end(), ReplayHeader{v.timeout + 1, v.bit});
        check("failed terminal despite signaling", 5 * w, {FAILED, 2 * w});
        std::fill_n(headers.begin(), w, ReplayHeader{v.timeout, v.bit});
        check("first boundary at timeout goes directly to failed", w, {FAILED, w});

        // The live replay path is incremental; compare it with the bounded
        // historical replay at every boundary so cursor state cannot drift
        // from the pinned legacy result.
        ReplayVersionBitsCursor cursor{v.network};
        for (std::size_t height = 0; height < headers.size(); ++height) {
            cursor.Append(headers[height]);
            ++checks;
            const auto batch{ReplayVersionBits(std::span{headers}.first(height + 1), v.network, v.deployment)};
            const auto incremental{cursor.Next(v.deployment)};
            if (incremental != batch) {
                ++failures;
                std::fprintf(stderr, "%s / cursor height %zu: got (%d, %zu), want (%d, %zu)\n", v.name,
                             height + 1, int(incremental.state), incremental.since_height,
                             int(batch.state), batch.since_height);
            }
        }
    }
    std::printf("%u/%u historical versionbits checks passed\n", checks - failures, checks);
    return failures != 0;
}
