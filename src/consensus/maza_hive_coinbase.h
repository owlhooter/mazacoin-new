// Distributed under the MIT software license, see COPYING.
#ifndef BITCOIN_CONSENSUS_MAZA_HIVE_COINBASE_H
#define BITCOIN_CONSENSUS_MAZA_HIVE_COINBASE_H

#include <primitives/transaction.h>
#include <consensus/maza_hive_proof_decode.h>

namespace maza {
/** Select the proof bytes from the actual candidate coinbase. No signature,
 * reward, witness commitment, or creation-transaction lookup is implied. */
inline std::optional<HiveProofFields> DecodeHiveCoinbase(const CTransaction& tx, uint32_t height, HiveProofNetwork network)
{
    if (!tx.IsCoinBase() || tx.vout.size() < 2 || tx.vout.size() > 3) return std::nullopt;
    const auto& proof = tx.vout.front().scriptPubKey;
    return DecodeHiveProofScript({proof.data(), proof.size()}, height, network);
}
} // namespace maza

#endif // BITCOIN_CONSENSUS_MAZA_HIVE_COINBASE_H
