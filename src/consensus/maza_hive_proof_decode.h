// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#ifndef BITCOIN_CONSENSUS_MAZA_HIVE_PROOF_DECODE_H
#define BITCOIN_CONSENSUS_MAZA_HIVE_PROOF_DECODE_H

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>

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
} // namespace maza

#endif // BITCOIN_CONSENSUS_MAZA_HIVE_PROOF_DECODE_H
