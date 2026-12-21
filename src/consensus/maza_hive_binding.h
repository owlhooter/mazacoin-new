// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_MAZA_HIVE_BINDING_H
#define BITCOIN_CONSENSUS_MAZA_HIVE_BINDING_H

// Live-path Hive payout binding, extracted from the pinned-legacy
// CheckHiveProof semantics (audit-validated by the signature fixture corpus
// and the six-leg audit families). The pinned-legacy oracle fixture
// <test/maza_hive_signature_tests.cpp> keeps its own dual-mode copies for
// compilation against the reference tree; the definitions here are the port's
// reviewed upstream implementations and must stay behaviorally identical.

#include <hash.h>
#include <addresstype.h>
#include <consensus/maza_hive_bct_script.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/solver.h>


#include <optional>
#include <string>
#include <vector>

namespace maza {

enum class Binding { ACCEPT, NO_DESTINATION, NOT_KEY_ID, RECOVERY_FAILED, KEY_MISMATCH };

inline bool IsLegacyHiveKeyDestination(const CTxDestination& destination)
{
    // Pinned Maza 0.16.4 CheckHiveProof accepts only CKeyID destinations;
    // witness, script-hash and other destination forms are not equivalent.
    return std::holds_alternative<PKHash>(destination);
}

inline uint256 ChallengeHash(const std::string& challenge)
{
    HashWriter writer;
    writer << challenge;
    return writer.GetHash();
}

inline Binding PayoutKey(const CScript& payout, std::optional<CKeyID>& key_id)
{
    key_id.reset();
    // Upstream represents bare P2PK as PubKeyDestination, not a CKeyID.
    // Map it explicitly to the legacy Hive destination semantics.
    std::vector<std::vector<unsigned char>> solutions;
    switch (Solver(payout, solutions)) {
    case TxoutType::PUBKEY: {
        const CPubKey key(solutions[0]);
        if (!key.IsValid()) return Binding::NO_DESTINATION;
        key_id = key.GetID();
        break;
    }
    case TxoutType::PUBKEYHASH:
        key_id = CKeyID(uint160{solutions[0]});
        break;
    case TxoutType::NONSTANDARD:
    case TxoutType::NULL_DATA:
    case TxoutType::MULTISIG:
        return Binding::NO_DESTINATION;
    default:
        break;
    }
    return key_id ? Binding::ACCEPT : Binding::NOT_KEY_ID;
}

inline Binding CheckBinding(const CScript& payout, const uint256& digest, const std::vector<unsigned char>& signature)
{
    std::optional<CKeyID> key_id;
    const auto status = PayoutKey(payout, key_id);
    if (status != Binding::ACCEPT) return status;
    CPubKey recovered;
    if (!recovered.RecoverCompact(digest, signature)) return Binding::RECOVERY_FAILED;
    return recovered.GetID() == *key_id ? Binding::ACCEPT : Binding::KEY_MISMATCH;
}

inline bool MatchesBctHoney(const CScript& payout, const CScript& bct, const CScript& creation)
{
    const auto honey = BctHoneyScript(bct, creation);
    if (!honey) return false;
    const CScript honey_script{honey->begin(), honey->end()};
    std::optional<CKeyID> payout_key, bct_key;
    if (PayoutKey(payout, payout_key) != Binding::ACCEPT ||
        PayoutKey(honey_script, bct_key) != Binding::ACCEPT) return false;
    // The legacy BCT contract binds the exact P2PKH script embedded in the
    // envelope. Check canonical bytes after enforcing the legacy CKeyID class;
    // destination decoding is only a compatibility fallback for equivalent
    // key scripts such as bare P2PK. Unsupported scripts must not pass merely
    // because the same non-key script appears on both sides.
    if (payout == honey_script) return true;
    return payout_key == bct_key;
}

} // namespace maza

#endif // BITCOIN_CONSENSUS_MAZA_HIVE_BINDING_H
