// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <hash.h>
#include <primitives/transaction.h>
#include <pubkey.h>

#ifdef MAZA_HIVE_LEGACY_ORACLE
#include <script/standard.h>
#include <utilstrencodings.h>
#else
#include <script/solver.h>
#include <test/util/maza_hive_bct_script.h>
#include <test/util/maza_hive_coinbase.h>
#include <util/strencodings.h>
#endif

#include <algorithm>
#include <cstdio>
#include <optional>
#include <string>
#include <vector>

namespace {
using Bytes = std::vector<unsigned char>;
enum class Binding { ACCEPT, NO_DESTINATION, NOT_KEY_ID, RECOVERY_FAILED, KEY_MISMATCH };

uint256 ChallengeHash(const std::string& challenge)
{
#ifdef MAZA_HIVE_LEGACY_ORACLE
    CHashWriter writer(SER_GETHASH, 0);
#else
    HashWriter writer;
#endif
    writer << challenge;
    return writer.GetHash();
}

Binding PayoutKey(const CScript& payout, std::optional<CKeyID>& key_id)
{
    key_id.reset();
#ifdef MAZA_HIVE_LEGACY_ORACLE
    CTxDestination destination;
    if (!ExtractDestination(payout, destination) || !IsValidDestination(destination)) return Binding::NO_DESTINATION;
    if (const auto* id = boost::get<CKeyID>(&destination)) key_id = *id;
#else
    // Upstream represents bare P2PK as PubKeyDestination, not a CKeyID.
    // Map it explicitly to the legacy Hive destination semantics.
    std::vector<Bytes> solutions;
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
#endif
    return key_id ? Binding::ACCEPT : Binding::NOT_KEY_ID;
}

Binding CheckBinding(const CScript& payout, const uint256& digest, const Bytes& signature)
{
    std::optional<CKeyID> key_id;
    const auto status = PayoutKey(payout, key_id);
    if (status != Binding::ACCEPT) return status;
    CPubKey recovered;
    if (!recovered.RecoverCompact(digest, signature)) return Binding::RECOVERY_FAILED;
    return recovered.GetID() == *key_id ? Binding::ACCEPT : Binding::KEY_MISMATCH;
}

CScript PayToKeyHash(const Bytes& id)
{
    return CScript() << OP_DUP << OP_HASH160 << id << OP_EQUALVERIFY << OP_CHECKSIG;
}

bool MatchesBctHoney(const CScript& payout, const CScript& bct, const CScript& creation)
{
#ifdef MAZA_HIVE_LEGACY_ORACLE
    CScript honey;
    CTxDestination coinbase_dest, bct_dest;
    return CScript::IsBCTScript(bct, creation, &honey) && ExtractDestination(payout, coinbase_dest) &&
           boost::get<CKeyID>(&coinbase_dest) && ExtractDestination(honey, bct_dest) && coinbase_dest == bct_dest;
#else
    const auto honey = maza::test::BctHoneyScript(bct, creation);
    std::optional<CKeyID> payout_key, bct_key;
    return honey && PayoutKey(payout, payout_key) == Binding::ACCEPT &&
           PayoutKey(CScript(honey->begin(), honey->end()), bct_key) == Binding::ACCEPT && payout_key == bct_key;
#endif
}
} // namespace

int main()
{
#ifdef MAZA_HIVE_LEGACY_ORACLE
    ECCVerifyHandle verify_handle;
#endif
    using enum Binding;
    unsigned total{0}, failed{0};
    const auto check = [&](const char* label, bool ok) {
        ++total;
        if (!ok) {
            ++failed;
            std::fprintf(stderr, "FAIL: %s\n", label);
        }
    };
    std::string challenge;
    for (char c : std::string{"abcdef"}) challenge.append(64, c);
    const auto check_digest = [&](const char* label, const uint256& digest, const char* hex) {
        const auto expected = ParseHex(hex);
        check(label, std::equal(expected.begin(), expected.end(), digest.begin(), digest.end()));
    };
    check_digest("192-byte challenge, one-byte CompactSize", ChallengeHash(challenge.substr(0, 192)),
                 "422152731b6b466ba2935ed37bbb6e40d97830fa119cbbcd488d51d19f9f1c29");
    check_digest("256-byte challenge, three-byte CompactSize", ChallengeHash(challenge.substr(0, 256)),
                 "d9f7f2cb7660d388ab6e2ec820fc84ff84e63d2e75d6a15132193eb5e0f8b208");
    const auto digest = ChallengeHash(challenge);
    check_digest("384-byte challenge, digest byte order", digest,
                 "5c273694325332f49936ff739845aa97ff2fe752cbef663fee4e3a02890c7a33");

    // Fixed synthetic ECDSA vector (private scalar and nonce both 1, test only).
    const auto sig = ParseHex("1f79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
                              "d5e59d132c2feea0eed7620966ccb59f01cbe42df9bd8f194840bb5da00491cb");
    const auto compressed_id = ParseHex("751e76e8199196d454941c45d1b3a323f1433bd6");
    const auto uncompressed_id = ParseHex("91b24bf9f5288532960ac687abb035127b1d28a5");
    const auto compressed = PayToKeyHash(compressed_id);
    const auto uncompressed = PayToKeyHash(uncompressed_id);
    const auto pubkey = ParseHex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
    check("65 bytes, matching compressed P2PKH", CheckBinding(compressed, digest, sig) == ACCEPT);
    check("legacy bare P2PK maps to the same key ID", CheckBinding(CScript() << pubkey << OP_CHECKSIG, digest, sig) == ACCEPT);
    check("same digest and signature, wrong payout", CheckBinding(uncompressed, digest, sig) == KEY_MISMATCH);
    const auto changed = ChallengeHash(challenge + '0');
    check("changed challenge recovers a different key", CheckBinding(compressed, changed, sig) == KEY_MISMATCH);

    auto mutated = sig;
    mutated.front() -= 4;
    check("matching uncompressed P2PKH", CheckBinding(uncompressed, digest, mutated) == ACCEPT);
    check("compression bit changes the key ID", CheckBinding(compressed, digest, mutated) == KEY_MISMATCH);
    mutated = sig;
    mutated.front() += 8;
    check("legacy ignores compact header bits above the low three", CheckBinding(compressed, digest, mutated) == ACCEPT);
    mutated = sig;
    mutated.pop_back();
    check("64 bytes", CheckBinding(compressed, digest, mutated) == RECOVERY_FAILED);
    mutated = sig;
    mutated.push_back(0);
    check("66 bytes", CheckBinding(compressed, digest, mutated) == RECOVERY_FAILED);
    mutated = sig;
    std::fill(mutated.begin() + 1, mutated.end(), 0);
    check("zero r and s cannot recover", CheckBinding(compressed, digest, mutated) == RECOVERY_FAILED);
    check("P2SH is not a key ID", CheckBinding(CScript() << OP_HASH160 << compressed_id << OP_EQUAL, digest, sig) == NOT_KEY_ID);
    check("P2WPKH is not a legacy key ID", CheckBinding(CScript() << OP_0 << compressed_id, digest, sig) == NOT_KEY_ID);
    check("OP_RETURN has no destination", CheckBinding(CScript() << OP_RETURN, digest, sig) == NO_DESTINATION);

    const CScript creation = PayToKeyHash(Bytes(20, 0x11));
    CScript bct = creation;
    bct << OP_RETURN << static_cast<opcodetype>(0xbe);
    bct.insert(bct.end(), compressed.begin(), compressed.end());
    check("matching BCT honey P2PKH", MatchesBctHoney(compressed, bct, creation));
    check("P2PK payout matches P2PKH honey by destination", MatchesBctHoney(CScript() << pubkey << OP_CHECKSIG, bct, creation));
    check("signed payout does not authorize a different BCT", !MatchesBctHoney(uncompressed, bct, creation));
    check("wrong creation prefix", !MatchesBctHoney(compressed, bct, uncompressed));
    bct[27] = OP_NOP;
    check("opaque suffix classifies as BCT but does not authorize payout", !MatchesBctHoney(compressed, bct, creation));
    bct[27] = compressed[0];
    bct[26] = OP_NOP;
    check("wrong BCT delimiter", !MatchesBctHoney(compressed, bct, creation));

    // Compose the original coinbase shape and byte offsets with recovery;
    // the optional third output is not interpreted by this particular gate.
    const auto signed_coinbase = [&](int outputs, bool coinbase, int proof_index, bool corrupt) {
        CMutableTransaction tx;
        tx.vin.resize(1);
        tx.vin[0].prevout.SetNull();
        tx.vin[0].scriptSig << OP_1 << OP_1;
        if (!coinbase) tx.vin[0].prevout.n = 0;
        tx.vout.resize(outputs);
        for (auto& out : tx.vout) out.nValue = 0;
        CScript proof;
        proof.resize(144);
        proof[0] = OP_RETURN;
        proof[1] = 0xbe;
        proof[2] = proof[7] = 4;
        proof[13] = 64;
        proof[78] = 65;
        std::fill_n(proof.begin() + 14, 64, '0');
        std::copy(sig.begin(), sig.end(), proof.begin() + 79);
        if (corrupt) std::fill(proof.begin() + 80, proof.end(), 0);
        if (outputs > 1) tx.vout[1].scriptPubKey = compressed;
        if (outputs > proof_index) tx.vout[proof_index].scriptPubKey = proof;
        const CTransaction immutable{tx};
#ifdef MAZA_HIVE_LEGACY_ORACLE
        if (!immutable.IsCoinBase() || immutable.vout.size() < 2 || immutable.vout.size() > 3) return false;
        const auto& bytes = immutable.vout[0].scriptPubKey;
        if (bytes.size() < 144 || bytes[0] != OP_RETURN || bytes[1] != OP_BEE) return false;
        const Bytes recovered_sig(bytes.begin() + 79, bytes.begin() + 144);
#else
        const auto decoded = maza::test::DecodeHiveCoinbase(immutable, 4520000, maza::test::HiveProofNetwork::MAINNET);
        if (!decoded) return false;
        const Bytes recovered_sig(decoded->compact_signature.begin(), decoded->compact_signature.end());
#endif
        return CheckBinding(immutable.vout[1].scriptPubKey, digest, recovered_sig) == ACCEPT;
    };
    for (int count = 0; count <= 4; ++count) {
        check("coinbase output count", signed_coinbase(count, true, 0, false) == (count == 2 || count == 3));
    }
    check("non-coinbase with signed proof", !signed_coinbase(2, false, 0, false));
    check("proof in wrong output", !signed_coinbase(3, true, 2, false));
    check("bad signature in correct slot", !signed_coinbase(2, true, 0, true));

    std::printf("%u/%u Hive compact signature binding checks passed\n", total - failed, total);
    return failed != 0;
}
