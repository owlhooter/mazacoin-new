// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#include <consensus/maza_hive_proof_decode.h>

#include <crypto/common.h>
#include <hash.h>
#include <serialize.h>

#include <algorithm>
#include <cstdlib>

namespace maza {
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

std::optional<std::vector<unsigned char>> EncodeHiveProofScript(const HiveProofFields& fields)
{
    if (fields.bct_txid_text.size() != 64) return std::nullopt;
    const bool canonical = std::ranges::all_of(fields.bct_txid_text, [](unsigned char ch) {
        return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
    });
    if (!canonical) return std::nullopt;
    std::vector<unsigned char> script{OP_RETURN_BYTE, OP_BEE_BYTE, 4};
    for (unsigned shift = 0; shift < 32; shift += 8) script.push_back((fields.bee_nonce >> shift) & 0xff);
    script.push_back(4);
    for (unsigned shift = 0; shift < 32; shift += 8) script.push_back((fields.claimed_bct_height >> shift) & 0xff);
    script.push_back(fields.community_contribution ? OP_TRUE_BYTE : 0);
    script.push_back(64);
    script.insert(script.end(), fields.bct_txid_text.begin(), fields.bct_txid_text.end());
    script.push_back(65);
    script.insert(script.end(), fields.compact_signature.begin(), fields.compact_signature.end());
    return script;
}

std::optional<std::vector<unsigned char>> EncodeSignedHiveProofScript(
    uint32_t bee_nonce, uint32_t claimed_bct_height, bool community_contribution,
    std::string bct_txid_text, std::span<const unsigned char> compact_signature)
{
    if (compact_signature.size() != 65) return std::nullopt;
    HiveProofFields fields{bee_nonce, claimed_bct_height, community_contribution,
                           std::move(bct_txid_text), {}};
    std::ranges::copy(compact_signature, fields.compact_signature.begin());
    return EncodeHiveProofScript(fields);
}

std::array<unsigned char, 32> BuildHiveSigningChallenge(std::string_view deterministic_random_string)
{
    HashWriter stream;
    stream << std::string{deterministic_random_string};
    const uint256 hash{stream.GetHash()};
    std::array<unsigned char, 32> result{};
    std::copy(hash.begin(), hash.end(), result.begin());
    return result;
}
} // namespace maza
