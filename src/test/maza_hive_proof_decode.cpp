// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#include <test/maza_hive_proof_decode.h>

#include <crypto/common.h>

#include <algorithm>
#include <cstdlib>

namespace maza::test {
namespace {
// Legacy script.h defines OP_BEE; it is not an upstream Bitcoin opcode.
constexpr unsigned char OP_BEE_BYTE{0xbe};
constexpr unsigned char OP_RETURN_BYTE{0x6a};
constexpr unsigned char OP_TRUE_BYTE{0x51};

// Maza 0.16.4 chainparams.cpp:141,276,371 (03e8f72746757b603d9855d3130cbffcd5100430).
uint32_t CanonicalBctHeight(HiveProofNetwork network)
{
    switch (network) {
    case HiveProofNetwork::MAINNET: return 4520000;
    case HiveProofNetwork::TESTNET: return 886290;
    case HiveProofNetwork::REGTEST: return 0;
    }
    std::abort();
}
} // namespace

std::optional<HiveProofFields> DecodeHiveProofScript(std::span<const unsigned char> script, uint32_t candidate_height, HiveProofNetwork network)
{
    // Legacy CheckHiveProof reads fixed byte offsets, not script pushes. It
    // checks neither length markers nor trailing bytes before using the fields.
    if (script.size() < 144 || script[0] != OP_RETURN_BYTE || script[1] != OP_BEE_BYTE) return std::nullopt;
    const auto txid = script.subspan<14, 64>();
    if (candidate_height >= CanonicalBctHeight(network) &&
        !std::ranges::all_of(txid, [](unsigned char ch) {
            return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
        })) return std::nullopt;

    HiveProofFields result{ReadLE32(script.data() + 3), ReadLE32(script.data() + 8),
                           script[12] == OP_TRUE_BYTE, {txid.begin(), txid.end()}, {}};
    std::ranges::copy(script.subspan<79, 65>(), result.compact_signature.begin());
    return result;
}
} // namespace maza::test
