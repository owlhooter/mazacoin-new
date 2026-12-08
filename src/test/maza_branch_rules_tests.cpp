// Distributed under the MIT software license, see COPYING.
#include <consensus/maza_header_context.h>
#include <kernel/chainparams.h>
#include <consensus/maza_versionbits_replay.h>
#include <test/util/maza_legacy_script_flags.h>
#include <util/chaintype.h>

#include <cstdio>
#include <vector>

int main()
{
    using namespace maza;
    using namespace maza::test;
    using enum maza::HeaderContextResult;
    constexpr auto testnet = ReplayNetwork::TESTNET;
    const auto params = CChainParams::MazaPublic(ChainType::TESTNET);
    const auto& consensus = params->GetConsensus();
    // 20-block periods. Five branches differ only in the final threshold vote.
    // Synthetic histories exercise transitions, not actual activation heights.
    constexpr uint32_t start{1639094400};
    std::vector<ReplayHeader> history(60);
    for (uint32_t i = 0; i < history.size(); ++i) {
        history[i] = {start + i, 0x20000004U | (i >= 20 && i < 34 ? 0x83U : 0U)};
    }
    int failures{0};
    ReplayVersionBitsCursor fork{testnet};
    for (const auto& block : std::span{history}.first(34)) fork.Append(block);
    for (uint32_t vote : {0U, 0x01U, 0x02U, 0x80U, 0x83U}) {
        history[34].version = 0x20000004U | vote;
        auto cursor = fork;
        for (int n : {59, 60}) {
            const auto parent = std::span{history}.first(n);
            while (cursor.NextHeight() < parent.size()) cursor.Append(parent[cursor.NextHeight()]);
            const auto active = [&](ReplayDeployment dep) {
                const auto state = cursor.Next(dep);
                if (state != ReplayVersionBits(parent, testnet, dep)) ++failures;
                return state.state == ReplayState::ACTIVE;
            };
            const bool csv{active(ReplayDeployment::CSV)}, wit{active(ReplayDeployment::SEGWIT)}, mx{active(ReplayDeployment::MINOTAURX)};
            const auto flags = LegacyBlockScriptFlags(n, {0, consensus.BIP66Height, consensus.BIP65Height}, csv, wit);
            const bool want_csv = n == 60 && (vote & 1);
            const bool want_wit = n == 60 && (vote & 2);
            const bool want_mx = n == 60 && (vote & 128);
            script_verify_flags expected_flags{SCRIPT_VERIFY_P2SH};
            if (want_csv) expected_flags |= SCRIPT_VERIFY_CHECKSEQUENCEVERIFY;
            if (want_wit) expected_flags |= SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_NULLDUMMY;
            // On these strictly increasing times, the median of the last 11 is at n-6.
            const int64_t mtp = history[n - 6].time, now = history[n - 1].time;
            CBlockHeader header;
            header.nVersion = 4;
            header.nTime = now + 1;
            const auto decision = [&] { return maza::CheckArchivedTimeAndVersion(header, n, consensus, mtp, now, mx, wit); };
            const auto simple = decision();
            header.nVersion = 0x20000004;
            const auto top_bits = decision();
            header.nTime = now + 1351;
            if (flags != expected_flags || simple != (!want_mx && want_wit ? BAD_VERSION : PASS) ||
                top_bits != (want_mx ? OLD_VERSIONBITS : PASS) || decision() != (want_mx ? TIME_TOO_NEW : PASS)) {
                std::fprintf(stderr, "wrong branch rules for child height %d, vote=%u\n", n, vote);
                ++failures;
            }
        }
    }
    return failures != 0;
}
