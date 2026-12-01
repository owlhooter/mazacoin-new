// Distributed under the MIT software license, see COPYING.
#include <chain.h>
#include <maza_pow_validation.h>
#include <streams.h>
#include <test/maza_versionbits_replay.h>
#include <util/chaintype.h>

#include <array>
#include <cstdio>
#include <deque>
#include <limits>
#include <string_view>

namespace {
using namespace maza;
using namespace maza::test;

const char* Describe(HeaderPoWResult result)
{
    using enum HeaderPoWResult;
    switch (result) {
    case WRONG_GENESIS: return "wrong genesis";
    case WRONG_PREVIOUS_BLOCK: return "wrong predecessor";
    case HIVE_NOT_CHECKED: return "Hive proof requires block and BCT context";
    case WRONG_DIFFICULTY: return "incorrect difficulty";
    case INVALID_PROOF: return "insufficient proof";
    case UNKNOWN_ALGORITHM: return "unknown algorithm";
    case UNSUPPORTED_CHAIN: return "unsupported chain";
    case VALID: return "valid";
    }
    return "unknown result";
}

int Run(bool testnet)
{
    const auto chain = testnet ? ChainType::TESTNET : ChainType::MAIN;
    ReplayVersionBitsCursor deployments{testnet ? ReplayNetwork::TESTNET : ReplayNetwork::MAINNET};
    // Stable pointers for the existing ancestry-based retarget routines. The
    // file is one finite, externally identified branch; never consult a node.
    struct Entry {
        uint256 hash;
        CBlockIndex index;
        explicit Entry(const CBlockHeader& header) : hash{header.GetHash()}, index{header} { index.phashBlock = &hash; }
    };
    std::deque<Entry> history;
    CBlockIndex* parent{nullptr};
    std::array<unsigned char, 80> raw;
    for (;;) {
        const auto bytes = std::fread(raw.data(), 1, raw.size(), stdin);
        if (bytes != raw.size()) {
            if (bytes == 0 && !history.empty() && std::feof(stdin) && !std::ferror(stdin)) break;
            std::fprintf(stderr, "empty, truncated or unreadable header at height %zu\n", history.size());
            return 1;
        }
        if (history.size() >= std::numeric_limits<int>::max()) return 1;
        CBlockHeader header;
        SpanReader{raw} >> header;
        const auto era = deployments.Next(ReplayDeployment::MINOTAURX).state == ReplayState::ACTIVE ? MiningEra::LWMA : MiningEra::HISTORICAL_SHA256;
        const auto result = CheckArchivedHeaderPoW(header, parent, chain, era);
        if (result != HeaderPoWResult::VALID) {
            std::fprintf(stderr, "height %zu: %s\n", history.size(), Describe(result));
            return 1;
        }
        auto& block = history.emplace_back(header).index;
        block.nHeight = static_cast<int>(deployments.NextHeight());
        block.pprev = parent;
        parent = &block;
        deployments.Append({header.nTime, static_cast<uint32_t>(header.nVersion)});
    }
    return std::printf("genesis-and-pow-only\theight=%d\ttip=%s\n", parent->nHeight, parent->GetBlockHash().GetHex().c_str()) < 0 || std::fflush(stdout) != 0;
}
} // namespace

int main(int argc, char** argv)
{
    if (argc == 3 && std::string_view{argv[1]} == "--network") {
        if (std::string_view{argv[2]} == "mainnet") return Run(false);
        if (std::string_view{argv[2]} == "testnet") return Run(true);
    }
    std::fprintf(stderr, "usage: maza-archive-pow --network mainnet|testnet < checked-headers.bin\n");
    return 2;
}
