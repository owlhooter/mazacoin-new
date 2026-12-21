// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#ifndef BITCOIN_CONSENSUS_MAZA_HIVE_PROOF_DECODE_H
#define BITCOIN_CONSENSUS_MAZA_HIVE_PROOF_DECODE_H

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include <uint256.h>

namespace maza {
enum class HiveProofNetwork { MAINNET, TESTNET, REGTEST };

struct HiveProofFields {
    uint32_t bee_nonce;
    uint32_t claimed_bct_height;
    bool community_contribution;
    std::string bct_txid_text;
    std::array<unsigned char, 65> compact_signature;
    bool operator==(const HiveProofFields&) const = default;
};

/** Decode only legacy coinbase vout[0]'s Hive proof bytes, not the transaction
 * or proof. candidate_height is the height of the containing block (not its parent).
 */
std::optional<HiveProofFields> DecodeHiveProofScript(std::span<const unsigned char> script, uint32_t candidate_height, HiveProofNetwork network);
/** Parse the proof's txid with legacy SetHex semantics before canonicalization,
 * and strict canonical lowercase hex at/after the network fork height. */
std::optional<uint256> ParseHiveBctTxid(std::string_view txid, uint32_t candidate_height, HiveProofNetwork network);
/** Serialize the legacy fixed-offset Hive proof script consumed by consensus. */
std::optional<std::vector<unsigned char>> EncodeHiveProofScript(const HiveProofFields& fields);
/** Hash the legacy deterministic BusyBees challenge before wallet signing. */
std::array<unsigned char, 32> BuildHiveSigningChallenge(std::string_view deterministic_random_string);
/** Build the exact proof envelope after the wallet has compact-signed the
 * deterministic BusyBees challenge. */
std::optional<std::vector<unsigned char>> EncodeSignedHiveProofScript(uint32_t bee_nonce,
                                                                      uint32_t claimed_bct_height,
                                                                      bool community_contribution,
                                                                      std::string bct_txid_text,
                                                                      std::span<const unsigned char> compact_signature);
} // namespace maza

#endif // BITCOIN_CONSENSUS_MAZA_HIVE_PROOF_DECODE_H
