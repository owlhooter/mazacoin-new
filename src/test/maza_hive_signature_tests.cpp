// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <hash.h>
#include <key.h>
#include <primitives/transaction.h>
#include <pubkey.h>

#ifdef MAZA_HIVE_LEGACY_ORACLE
#include <script/standard.h>
#include <utilstrencodings.h>
#else
#include <consensus/maza_hive_challenge.h>
#include <consensus/maza_hive_binding.h>
#include <script/solver.h>
#include <consensus/maza_hive_bct_script.h>
#include <consensus/maza_hive_coinbase.h>
#include <consensus/maza_hive_binding.h>
#include <util/strencodings.h>
#endif

#include <algorithm>
#include <array>
#include <cstdio>
#include <optional>
#include <string>
#include <vector>

namespace {
using Bytes = std::vector<unsigned char>;
enum class Binding { ACCEPT, NO_DESTINATION, NOT_KEY_ID, RECOVERY_FAILED, KEY_MISMATCH };
constexpr Binding ACCEPT{Binding::ACCEPT};
constexpr Binding NO_DESTINATION{Binding::NO_DESTINATION};
constexpr Binding NOT_KEY_ID{Binding::NOT_KEY_ID};
constexpr Binding RECOVERY_FAILED{Binding::RECOVERY_FAILED};
constexpr Binding KEY_MISMATCH{Binding::KEY_MISMATCH};

bool IsLegacyHiveKeyDestination(const CTxDestination& destination)
{
#ifdef MAZA_HIVE_LEGACY_ORACLE
    return boost::get<CKeyID>(&destination) != nullptr;
#else
    return std::holds_alternative<PKHash>(destination);
#endif
}

uint256 HashText(const std::string& text)
{
#ifdef MAZA_HIVE_LEGACY_ORACLE
    return Hash(text.begin(), text.end());
#else
    return Hash(text);
#endif
}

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
    const auto honey = maza::BctHoneyScript(bct, creation);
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
#else
    ECC_Context ecc_context;
#endif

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

    // Official Maza 0.16.4 commit 03e8f72746757b603d9855d3130cbffcd5100430
    // key_tests.cpp signature (detsig); addr1 decodes to the expected key ID below.
    const std::string legacy_message{"Very deterministic message"};
    const uint256 legacy_digest{HashText(legacy_message)};
    const auto legacy_signature = ParseHex(
        "1c5dbbddda71772d95ce91cd2d14b592cfbc1dd0aabd6a394b6c2d377bbe59d31d14ddda21494a4e221f0824f0b8b924c43fa43c0ad57dccdaa11f81a6bd4582f6");
    const auto legacy_key_id = ParseHex("ff197b14e502ab41f3bc8ccb48c4abac9eab35bc");
    CPubKey legacy_recovered;
    const bool legacy_recovery_ok = legacy_recovered.RecoverCompact(legacy_digest, legacy_signature);
    const auto legacy_recovered_id = legacy_recovered.GetID();
    check("official 0.16.4 compact-signature recovery vector", legacy_recovery_ok &&
          std::equal(legacy_key_id.begin(), legacy_key_id.end(),
                     legacy_recovered_id.begin(), legacy_recovered_id.end()));
    CPubKey changed_recovered;
    const auto changed_legacy_message = legacy_message.substr(0, legacy_message.size() - 1);
    const auto changed_legacy_digest = HashText(changed_legacy_message);
    check("official compact signature binds the complete challenge",
          changed_recovered.RecoverCompact(changed_legacy_digest, legacy_signature) &&
          changed_recovered.GetID() != legacy_recovered_id);

    // Fixed synthetic ECDSA vector (private scalar and nonce both 1, test only).
    const auto sig = ParseHex("1f79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
                              "d5e59d132c2feea0eed7620966ccb59f01cbe42df9bd8f194840bb5da00491cb");
    const auto compressed_id = ParseHex("751e76e8199196d454941c45d1b3a323f1433bd6");
    const auto uncompressed_id = ParseHex("91b24bf9f5288532960ac687abb035127b1d28a5");
    const auto compressed = PayToKeyHash(compressed_id);
    const auto uncompressed = PayToKeyHash(uncompressed_id);
    const auto pubkey = ParseHex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
#ifndef MAZA_HIVE_LEGACY_ORACLE
    // Match official CheckHiveProof's CHashWriter << deterministicRandString
    // path (pow.cpp:608-610; string CompactSize serialization at serialize.h:555-559)
    // using the pinned ancestry vector from maza_hive_challenge_tests.cpp:48-55.
    const std::string pinned_hive_challenge =
        "0000000000000000000000000000000000000000000000000000000000abc554"
        "0000000000000000000000000000000000000000000000000000000000abc547"
        "0000000000000000000000000000000000000000000000000000000000abc4a7"
        "0000000000000000000000000000000000000000000000000000000000abc37d"
        "0000000000000000000000000000000000000000000000000000000000def001";
    std::vector<CBlockIndex> hive_branch(1365);
    std::vector<uint256> hive_hashes(1365);
    for (int height = 0; height < static_cast<int>(hive_branch.size()); ++height) {
        hive_branch[height].nHeight = height;
        hive_branch[height].phashBlock = &hive_hashes[height];
        hive_branch[height].pprev = height ? &hive_branch[height - 1] : nullptr;
    }
    hive_hashes[1364] = uint256::FromHex("0000000000000000000000000000000000000000000000000000000000abc554").value();
    hive_hashes[1351] = uint256::FromHex("0000000000000000000000000000000000000000000000000000000000abc547").value();
    hive_hashes[1191] = uint256::FromHex("0000000000000000000000000000000000000000000000000000000000abc4a7").value();
    hive_hashes[893] = uint256::FromHex("0000000000000000000000000000000000000000000000000000000000abc37d").value();
    hive_hashes[1] = uint256::FromHex("0000000000000000000000000000000000000000000000000000000000def001").value();
    const auto hive_challenge_opt = maza::HiveChallenge(hive_branch.back());
    check("pinned branch derives the official Hive challenge",
          hive_challenge_opt && *hive_challenge_opt == pinned_hive_challenge);
    const std::string hive_challenge = hive_challenge_opt.value_or("");
    const uint256 hive_digest = maza::ChallengeHash(hive_challenge);
    check_digest("official CheckHiveProof challenge digest", hive_digest,
                 "06d77256bef4bf01de1f641717abb78942ae411efaeb4fbc3903154f737605a7");
    check("pinned challenge hash matches the signature-oracle serialization",
          hive_digest == ChallengeHash(hive_challenge));
    const auto wallet_challenge_digest = maza::BuildHiveSigningChallenge(hive_challenge);
    check("wallet challenge builder matches CheckHiveProof serialization",
          std::equal(wallet_challenge_digest.begin(), wallet_challenge_digest.end(),
                     hive_digest.begin(), hive_digest.end()));

    std::array<unsigned char, 32> scalar_one{};
    scalar_one.back() = 1;
    CKey hive_signer;
    hive_signer.Set(scalar_one.begin(), scalar_one.end(), true);
    std::vector<unsigned char> hive_signature;
    const bool hive_signature_created = hive_signer.IsValid() && hive_signer.SignCompact(hive_digest, hive_signature);
    check("scalar-one signer signs the pinned ancestry digest", hive_signature_created);
    Bytes hive_payout_id;
    if (hive_signature_created) {
        const auto signer_id = hive_signer.GetPubKey().GetID();
        hive_payout_id.assign(signer_id.begin(), signer_id.end());
    }
    const CScript hive_payout = PayToKeyHash(hive_payout_id);
    check("pinned CheckHiveProof digest recovers its honey payout key",
          hive_signature_created && maza::CheckBinding(hive_payout, hive_digest, hive_signature) == maza::Binding::ACCEPT);
    const auto sibling_hash = hive_hashes[1351];
    hive_hashes[1351] = uint256::FromHex("0000000000000000000000000000000000000000000000000000000000abc546").value();
    const auto sibling_challenge = maza::HiveChallenge(hive_branch.back());
    const uint256 sibling_digest = maza::ChallengeHash(sibling_challenge.value_or(""));
    hive_hashes[1351] = sibling_hash;
    check("compact signature is branch-bound to sampled ancestry",
          hive_signature_created && sibling_challenge && sibling_digest != hive_digest &&
              maza::CheckBinding(hive_payout, sibling_digest, hive_signature) == maza::Binding::KEY_MISMATCH);
    check("compact signature rejects a different honey payout",
          hive_signature_created && maza::CheckBinding(uncompressed, hive_digest, hive_signature) == maza::Binding::KEY_MISMATCH);

    const auto signed_proof = maza::EncodeSignedHiveProofScript(
        7, 123, false, std::string(64, '0'), hive_signature);
    check("CheckHiveProof compact signature fits the legacy proof script",
          signed_proof && signed_proof->size() == 144);
    bool decoded_signature_binds{false};
    bool payout_matches_bct_honey{false};
    if (signed_proof) {
        CMutableTransaction mutable_coinbase;
        mutable_coinbase.vin.resize(1);
        mutable_coinbase.vin[0].prevout.SetNull();
        mutable_coinbase.vin[0].scriptSig << OP_1 << OP_1;
        mutable_coinbase.vout.resize(2);
        mutable_coinbase.vout[0].scriptPubKey = CScript(signed_proof->begin(), signed_proof->end());
        mutable_coinbase.vout[1].nValue = 1;
        mutable_coinbase.vout[1].scriptPubKey = hive_payout;
        const CTransaction hive_coinbase{mutable_coinbase};
        const auto decoded = maza::DecodeHiveCoinbase(
            hive_coinbase, 1365, maza::HiveProofNetwork::REGTEST);
        if (decoded) {
            const Bytes recovered_signature{decoded->compact_signature.begin(), decoded->compact_signature.end()};
            decoded_signature_binds = maza::CheckBinding(
                hive_coinbase.vout[1].scriptPubKey, hive_digest, recovered_signature) == maza::Binding::ACCEPT;
            CScript creation = PayToKeyHash(Bytes(20, 0x11));
            CScript bct = creation;
            bct << OP_RETURN << static_cast<opcodetype>(0xbe);
            bct.insert(bct.end(), hive_payout.begin(), hive_payout.end());
            payout_matches_bct_honey = maza::MatchesBctHoney(hive_payout, bct, creation) &&
                                        !maza::MatchesBctHoney(uncompressed, bct, creation);
        }
    }
    check("decoded legacy coinbase proof preserves challenge-bound payout signature", decoded_signature_binds);
    check("signed payout matches the BCT honey destination", payout_matches_bct_honey);
#endif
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
    const auto witness_program{CScript() << OP_0 << compressed_id};
    const auto wrapped_witness_hash{Hash160(witness_program)};
    const Bytes wrapped_witness_id{wrapped_witness_hash.begin(), wrapped_witness_hash.end()};
    const auto wrapped_witness{CScript() << OP_HASH160 << wrapped_witness_id << OP_EQUAL};
    check("P2SH-wrapped P2WPKH is not a legacy key ID", CheckBinding(wrapped_witness, digest, sig) == NOT_KEY_ID);
    check("legacy destination predicate accepts P2PKH key id", [&] {
        CTxDestination destination;
        return ExtractDestination(compressed, destination) && IsLegacyHiveKeyDestination(destination);
    }());
    check("legacy destination predicate rejects P2SH destination", [&] {
        CTxDestination destination;
        const CScript p2sh{CScript() << OP_HASH160 << compressed_id << OP_EQUAL};
        return ExtractDestination(p2sh, destination) && !IsLegacyHiveKeyDestination(destination);
    }());
    check("legacy destination predicate rejects native witness destination", [&] {
        CTxDestination destination;
        const CScript p2wpkh{CScript() << OP_0 << compressed_id};
        return ExtractDestination(p2wpkh, destination) && !IsLegacyHiveKeyDestination(destination);
    }());
    CScript wrapped_witness_bct;
    wrapped_witness_bct << OP_RETURN << static_cast<opcodetype>(0xbe);
    wrapped_witness_bct.insert(wrapped_witness_bct.end(), wrapped_witness.begin(), wrapped_witness.end());
    check("BCT honey destination rejects P2SH-wrapped witness program",
          !MatchesBctHoney(wrapped_witness, wrapped_witness_bct, {}));
    check("OP_RETURN has no destination", CheckBinding(CScript() << OP_RETURN, digest, sig) == NO_DESTINATION);

    const CScript creation = PayToKeyHash(Bytes(20, 0x11));
    CScript bct = creation;
    bct << OP_RETURN << static_cast<opcodetype>(0xbe);
    bct.insert(bct.end(), compressed.begin(), compressed.end());
    check("matching BCT honey P2PKH", MatchesBctHoney(compressed, bct, creation));
    check("P2PK payout matches P2PKH honey by destination", MatchesBctHoney(CScript() << pubkey << OP_CHECKSIG, bct, creation));
    check("signed payout does not authorize a different BCT", !MatchesBctHoney(uncompressed, bct, creation));
    CScript non_key_honey;
    for (int i = 0; i < 25; ++i) non_key_honey << OP_NOP;
    CScript non_key_bct{creation};
    non_key_bct << OP_RETURN << static_cast<opcodetype>(0xbe);
    non_key_bct.insert(non_key_bct.end(), non_key_honey.begin(), non_key_honey.end());
    check("identical non-key scripts cannot bypass legacy BCT key binding",
          !MatchesBctHoney(non_key_honey, non_key_bct, creation));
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
        const auto decoded = maza::DecodeHiveCoinbase(immutable, 4520000, maza::HiveProofNetwork::MAINNET);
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
