// Distributed under the MIT software license, see COPYING.
#include <consensus/maza_header_context.h>
#include <kernel/chainparams.h>
#include <util/chaintype.h>

#include <cstdio>

int main()
{
    using enum maza::HeaderContextResult;
    int failures{0};
    for (const auto network : {ChainType::MAIN, ChainType::TESTNET}) {
        const auto params = CChainParams::MazaPublic(network);
        const auto& consensus = params->GetConsensus();
        constexpr uint32_t now{1800000000};
        const auto check = [&](int h, int32_t v, uint32_t t, bool mx, bool witness, maza::HeaderContextResult expected) {
            CBlockHeader header;
            header.nVersion = v;
            header.nTime = t;
            if (maza::CheckArchivedTimeAndVersion(header, h, consensus, now - 10, now, mx, witness) != expected) {
                ++failures;
                std::fprintf(stderr, "unexpected header decision: height=%d version=%d time=%u mx=%d witness=%d\n", h, v, t, int(mx), int(witness));
            }
        };
        check(consensus.BIP34Height, 1, now, false, false, BAD_VERSION);
        check(consensus.BIP34Height, 2, now, false, false, PASS);
        check(consensus.BIP66Height - 1, 2, now, false, false, PASS);
        check(consensus.BIP66Height, 2, now, false, false, BAD_VERSION);
        check(consensus.BIP65Height - 1, 3, now, false, false, PASS);
        check(consensus.BIP65Height, 3, now, false, false, BAD_VERSION);
        const int h = consensus.BIP65Height + 1;
        check(h, 4, now, false, true, BAD_VERSION);
        check(h, 0x1fffffff, now, false, true, BAD_VERSION);
        check(h, 0x20000000, now, false, true, PASS);
        check(h, 0x40000000, now, false, true, PASS); // Signed lower bound, not a versionbits mask.
        check(h, -1, now, false, true, BAD_VERSION);
        check(h, 0, now, true, true, PASS);
        check(h, 0x1ffff, now, true, true, PASS);
        check(h, 0x20000, now, true, false, BAD_BLOCK_TYPE);
        check(h, 0x01020000, now, true, false, OLD_VERSIONBITS);
        check(h, -1, now, true, true, OLD_VERSIONBITS);
        for (bool mx : {false, true}) {
            const unsigned window = mx ? 1350 : 7200;
            check(h, -1, now - 10, mx, false, TIME_TOO_OLD); // Time checked before version.
            check(h, 4, now - 9, mx, false, PASS);
            check(h, 4, now + window, mx, false, PASS);
            check(h, -1, now + window + 1, mx, false, TIME_TOO_NEW);
        }
    }
    return failures != 0;
}
