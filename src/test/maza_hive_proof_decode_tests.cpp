// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#include <consensus/maza_hive_proof_decode.h>

#include <hash.h>
#include <serialize.h>

#include <cstdio>
#include <string_view>
#include <utility>
#include <vector>

#ifdef MAZA_HIVE_LEGACY_ORACLE
std::vector<unsigned char> LegacySerializeHiveProof(const maza::HiveProofFields& fields);
#endif

int main()
{
    using namespace maza;
    using enum HiveProofNetwork;
    const std::string id{"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"};
    HiveProofFields fields{0xfedcba98, 0x87654321, true, id, {}};
    for (unsigned i = 0; i < fields.compact_signature.size(); ++i) fields.compact_signature[i] = 0x80 + i;
    std::vector<unsigned char> script{0x6a, 0xbe, 4, 0x98, 0xba, 0xdc, 0xfe, 4, 0x21, 0x43, 0x65, 0x87, 0x51, 64};
    script.insert(script.end(), id.begin(), id.end());
    script.push_back(65);
    script.insert(script.end(), fields.compact_signature.begin(), fields.compact_signature.end());
    unsigned checks{0}, failures{0};
    const auto check = [&](std::string_view name, bool passed) {
        ++checks;
        if (!passed) {
            ++failures;
            std::fprintf(stderr, "FAIL: %.*s\n", int(name.size()), name.data());
        }
    };
    check("encoder reproduces legacy fixed-offset script", EncodeHiveProofScript(fields) == script);
    auto encoded = EncodeHiveProofScript(fields);
    check("signed helper reproduces encoder", EncodeSignedHiveProofScript(
        fields.bee_nonce, fields.claimed_bct_height, fields.community_contribution,
        fields.bct_txid_text, fields.compact_signature) == encoded);
    check("signed helper rejects truncated signature", !EncodeSignedHiveProofScript(
        fields.bee_nonce, fields.claimed_bct_height, fields.community_contribution,
        fields.bct_txid_text, std::span<const unsigned char>(fields.compact_signature.data(), 64)));
    check("encoder output decodes to the original proof", encoded &&
        DecodeHiveProofScript(*encoded, /*candidate_height=*/900000, HiveProofNetwork::TESTNET) == fields);
    check("wallet honey lookup returns embedded BCT id", encoded &&
        DecodeHiveProofScript(*encoded, /*candidate_height=*/900000, HiveProofNetwork::TESTNET)->bct_txid_text == id);
    const std::string zero_prefixed_id{"0" + std::string(63, '1')};
    const auto zero_prefixed_hash{uint256::FromHex(zero_prefixed_id)};
    check("legacy pre-fork SetHex keeps leading-space encoding of a zero-prefixed txid",
          zero_prefixed_hash && ParseHiveBctTxid(" " + zero_prefixed_id.substr(1),
              4519999, MAINNET) == zero_prefixed_hash);
    const std::string two_zero_prefixed_id{"00" + std::string(62, '1')};
    const auto two_zero_prefixed_hash{uint256::FromHex(two_zero_prefixed_id)};
    check("legacy pre-fork SetHex keeps 0x-prefixed txid encoding",
          two_zero_prefixed_hash && ParseHiveBctTxid("0x" + two_zero_prefixed_id.substr(2),
              4519999, MAINNET) == two_zero_prefixed_hash);
    check("canonical txid gate rejects legacy alternate encoding",
          !ParseHiveBctTxid(" " + zero_prefixed_id.substr(1), 4520000, MAINNET));
    check("testnet keeps the legacy alias immediately before its fork",
          ParseHiveBctTxid(" " + zero_prefixed_id.substr(1), 886289, TESTNET) == zero_prefixed_hash);
    check("testnet rejects the legacy alias at its exact fork height",
          !ParseHiveBctTxid(" " + zero_prefixed_id.substr(1), 886290, TESTNET));
    check("testnet accepts canonical txid at its exact fork height",
          ParseHiveBctTxid(zero_prefixed_id, 886290, TESTNET) == zero_prefixed_hash);
    check("regtest requires canonical txid from genesis height zero",
          !ParseHiveBctTxid(" " + zero_prefixed_id.substr(1), 0, REGTEST) &&
          ParseHiveBctTxid(zero_prefixed_id, 0, REGTEST) == zero_prefixed_hash);
    auto bad_id = fields;
    bad_id.bct_txid_text[0] = 'A';
    check("encoder rejects noncanonical txid", !EncodeHiveProofScript(bad_id));
    auto short_id = fields;
    short_id.bct_txid_text.resize(63);
    check("encoder rejects short txid", !EncodeHiveProofScript(short_id));
    const std::string challenge_input{"legacy-deterministic-rand"};
    HashWriter reference;
    reference << challenge_input;
    const uint256 reference_hash{reference.GetHash()};
    const auto challenge{BuildHiveSigningChallenge(challenge_input)};
    check("signing challenge matches legacy hash serialization", std::equal(
        challenge.begin(), challenge.end(), reference_hash.begin()));
#ifdef MAZA_HIVE_LEGACY_ORACLE
    check("fixture matches legacy CScript serialization byte for byte", LegacySerializeHiveProof(fields) == script);
#endif
    for (const auto& [network, boundary] : {std::pair{MAINNET, 4520000U}, std::pair{TESTNET, 886290U}, std::pair{REGTEST, 0U}}) {
        for (std::size_t len = 0; len < script.size(); ++len) {
            check("short script rejected", !DecodeHiveProofScript(std::span{script}.first(len), boundary, network));
        }
        check("all fields at exact minimum length", script.size() == 144 && DecodeHiveProofScript(script, boundary, network) == fields);
        check("canonical ID accepted after boundary", DecodeHiveProofScript(script, boundary + 1, network) == fields);
        for (const auto offset : {0, 1}) {
            auto bad = script;
            bad[offset] = 0;
            check("bad prefix rejected", !DecodeHiveProofScript(bad, boundary, network));
        }

        auto loose = script;
        for (const auto offset : {2, 7, 13, 78}) loose[offset] = 0xff;
        loose.push_back(0xff);
        check("markers and trailing bytes ignored", DecodeHiveProofScript(loose, boundary, network) == fields);
        auto no_contrib = fields;
        no_contrib.community_contribution = false;
        for (const auto flag : {0, 1, 0x52, 0xff}) {
            loose[12] = flag;
            check("only OP_TRUE means true", DecodeHiveProofScript(loose, boundary, network) == no_contrib);
        }
        for (const auto byte : {'A', 'g', ' ', '\0'}) {
            auto bad = script;
            bad[24] = byte;
            auto historical = fields;
            historical.bct_txid_text[10] = byte;
            if (boundary != 0) check("raw pre-fork ID bytes preserved", DecodeHiveProofScript(bad, boundary - 1, network) == historical);
            check("noncanonical ID rejected at boundary", !DecodeHiveProofScript(bad, boundary, network));
            check("noncanonical ID rejected after boundary", !DecodeHiveProofScript(bad, boundary + 1, network));
        }
    }
    std::printf("%u/%u Hive proof script checks passed\n", checks - failures, checks);
    return failures != 0;
}
