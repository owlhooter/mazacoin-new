// Distributed under the MIT software license, see COPYING.
#include <test/util/maza_hive_challenge.h>

#include <tinyformat.h>

#include <vector>

namespace {
std::string HashText(int height, bool fork)
{
    // strprintf instead of snprintf/std::to_string: lint-locale-dependence-safe
    // and identical output to the legacy "%064x" formatting.
    return strprintf("%064x", static_cast<unsigned>(height + (fork ? 0xabc000 : 0xdef000)));
}
} // namespace

int main()
{
    constexpr int DEPTH{12105}, FORK{200};
    std::vector<CBlockIndex> chain(DEPTH), branch(DEPTH);
    std::vector<uint256> hashes(DEPTH), alt(DEPTH);
    for (int h = 0; h < DEPTH; ++h) {
        hashes[h] = uint256::FromHex(HashText(h, false)).value();
        chain[h].nHeight = h;
        chain[h].phashBlock = &hashes[h];
        chain[h].pprev = h ? &chain[h - 1] : nullptr;
        if (h < FORK) continue;
        alt[h] = uint256::FromHex(HashText(h, true)).value();
        branch[h].nHeight = h;
        branch[h].phashBlock = &alt[h];
        branch[h].pprev = h == FORK ? &chain[h - 1] : &branch[h - 1];
    }
    for (int h : {0, 1, 12, 13, 14, 172, 173, 174, 470, 471, 472, 1362, 1363, 1364, 12102, 12103, 12104}) {
        for (bool fork : {false, true}) {
            const auto& tip = fork && h >= FORK ? branch[h] : chain[h];
            std::string expected;
            for (int offset : {0, 13, 173, 471, 1363, 12103}) {
                if (h >= offset) expected += HashText(h - offset, fork && h - offset >= FORK);
            }
            if (maza::test::HiveChallenge(tip) != expected) {
                std::fprintf(stderr, "wrong challenge at height %d, fork=%d\n", h, int(fork));
                return 1;
            }
        }
    }
    // A truncated link or a missing sampled hash cannot stand in for a real branch.
    chain[0].phashBlock = nullptr;
    if (maza::test::HiveChallenge(chain[13])) return 1;
    chain[13].pprev = nullptr;
    if (maza::test::HiveChallenge(chain[13])) return 1;
    chain[13].pprev = &chain[11];
    if (maza::test::HiveChallenge(chain[13])) return 1;
    return 0;
}
