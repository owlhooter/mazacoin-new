// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/maza_versionbits_replay.h>

#include <array>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <sstream>
#include <string_view>

namespace {
using maza::test::ReplayDeployment;
using maza::test::ReplayNetwork;
using maza::test::ReplayState;
using maza::test::ReplayVersionBitsCursor;

struct Column {
    ReplayDeployment deployment;
    std::string_view name;
};
constexpr std::array COLUMNS{
    Column{ReplayDeployment::CSV, "CSV"},
    Column{ReplayDeployment::SEGWIT, "SEGWIT"},
    Column{ReplayDeployment::MINOTAURX, "MINOTAURX"},
};

std::string_view StateName(ReplayState state)
{
    switch (state) {
    case ReplayState::DEFINED: return "DEFINED";
    case ReplayState::STARTED: return "STARTED";
    case ReplayState::LOCKED_IN: return "LOCKED_IN";
    case ReplayState::ACTIVE: return "ACTIVE";
    case ReplayState::FAILED: return "FAILED";
    }
    std::abort();
}

uint32_t ReadLE32(const unsigned char* p)
{
    return uint32_t{p[0]} | (uint32_t{p[1]} << 8) | (uint32_t{p[2]} << 16) | (uint32_t{p[3]} << 24);
}

int Run(ReplayNetwork network)
{
    ReplayVersionBitsCursor cursor{network};
    // Each deployment can transition only three times. Stage these few
    // rows until EOF so a truncated stream never leaves a plausible report.
    std::ostringstream report;
    std::array<unsigned char, 80> header;
    while (true) {
        const auto bytes = std::fread(header.data(), 1, header.size(), stdin);
        if (bytes != header.size()) {
            if (std::ferror(stdin) || !std::feof(stdin)) {
                std::cerr << "stdin read error at height " << cursor.NextHeight() << '\n';
                return 1;
            }
            if (bytes != 0) {
                std::cerr << "truncated header at height " << cursor.NextHeight()
                          << ": got " << bytes << " of " << header.size() << " bytes\n";
                return 1;
            }
            if (cursor.NextHeight() == 0) {
                std::cerr << "empty stream: no genesis header\n";
                return 1;
            }
            break;
        }

        std::array<ReplayState, COLUMNS.size()> before;
        for (std::size_t i = 0; i < COLUMNS.size(); ++i) before[i] = cursor.Next(COLUMNS[i].deployment).state;
        // Legacy CBlockHeader: nVersion at byte 0, nTime after the two 32-byte hashes.
        cursor.Append({ReadLE32(header.data() + 68), ReadLE32(header.data())});
        for (std::size_t i = 0; i < COLUMNS.size(); ++i) {
            const auto& [deployment, name] = COLUMNS[i];
            const auto result = cursor.Next(deployment);
            if (result.state != before[i]) {
                report << cursor.NextHeight() << '\t' << name << '\t' << StateName(result.state)
                          << '\t' << result.since_height << '\n';
            }
        }
    }
    std::cout << report.str();
    if (!std::cout.flush()) {
        std::cerr << "stdout write error\n";
        return 1;
    }
    return 0;
}
} // namespace

int main(int argc, char* argv[])
{
    if (argc == 3 && std::string_view{argv[1]} == "--network") {
        const std::string_view network{argv[2]};
        if (network == "mainnet") return Run(ReplayNetwork::MAINNET);
        if (network == "testnet") return Run(ReplayNetwork::TESTNET);
    }
    std::cerr << "usage: maza-deployment-report --network mainnet|testnet < verified-headers.bin\n";
    return 2;
}
