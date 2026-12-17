// Copyright (c) 2026 The Maza developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

//! Maza: atomic-swap HTLC primitives - cross-implementation vector contract.
//!
//! The vectors here are the contract with the MazaPay engine
//! (mazapay/tests/test_swaps.py) and the mobile wallet
//! (android/src/com/mazawallet/crypto/SelfTest.java): all three assert the
//! same values. If this test changes, an escrow funded by one implementation
//! could become unspendable by another, so keep all three in step.

#include <chainparams.h>
#include <crypto/sha256.h>
#include <pubkey.h>
#include <script/script.h>
#include <swap/htlc.h>
#include <util/chaintype.h>
#include <util/strencodings.h>

#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

void Check(bool condition, std::string_view description)
{
    if (!condition) throw std::runtime_error{std::string{description}};
}

std::vector<unsigned char> Sha256Of(const std::vector<unsigned char>& in)
{
    std::vector<unsigned char> out(32);
    CSHA256().Write(in.data(), in.size()).Finalize(out.data());
    return out;
}

std::vector<unsigned char> Sha256Of(const std::string& in)
{
    return Sha256Of(std::vector<unsigned char>(in.begin(), in.end()));
}

std::vector<unsigned char> CompressedKey(unsigned char header, unsigned char fill)
{
    std::vector<unsigned char> key(33, fill);
    key[0] = header;
    return key;
}

struct Fixture {
    Fixture()
    {
        secret = Sha256Of(std::string("preimage"));
        hash = Sha256Of(secret);
        claim_pub = CPubKey(CompressedKey(0x02, 0xaa));
        refund_pub = CPubKey(CompressedKey(0x03, 0xbb));
        redeem = htlc::BuildRedeemScript(hash, claim_pub, refund_pub, 900000);
    }

    std::vector<unsigned char> secret;
    std::vector<unsigned char> hash;
    CPubKey claim_pub;
    CPubKey refund_pub;
    CScript redeem;
};

template <typename Fn>
bool ThrowsInvalidArgument(Fn&& fn)
{
    try {
        fn();
    } catch (const std::invalid_argument&) {
        return true;
    }
    return false;
}

} // anonymous namespace

int main()
{
    try {
        // The address vector below is MAZA mainnet. Fail loudly if the default
        // chain ever stops being a Maza public chain, instead of silently
        // encoding a Bitcoin P2SH address.
        SelectParams(ChainType::MAIN);
        Check(Params().Base58Prefix(CChainParams::SCRIPT_ADDRESS) == std::vector<unsigned char>{9},
              "Maza mainnet P2SH prefix is 9");

        const Fixture f;

        // --- cross-implementation vectors -----------------------------------
        Check(HexStr(f.secret) == "107661134f21fc7c02223d50ab9eb3600bc3ffc3712423a1e47bb1f9a9dbf55f",
              "preimage digest");
        Check(HexStr(f.hash) == "6c60f404f8167a38fc70eaf8aa17ac351023bef86bcb9d1086a19afe95bd5333",
              "secret hash");

        const std::string redeem_hex{HexStr(f.redeem)};
        Check(redeem_hex == "63a8206c60f404f8167a38fc70eaf8aa17ac351023bef86bcb9d1086a19afe95"
                            "bd5333882102aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                            "aaaaaaaaaaaaac6703a0bb0db1752103bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbac68",
              "redeem script bytes");
        // The locktime must be the minimal script number for 900000.
        Check(redeem_hex.find("6703a0bb0db175") != std::string::npos, "minimal locktime encoding");

        Check(htlc::P2SHAddress(f.redeem) == "525scWhzWCxfzpQyLuhhyfJJWQTULbGXh3", "P2SH address");

        const CScript spk{htlc::P2SHScriptPubKey(f.redeem)};
        const std::string spk_hex{HexStr(spk)};
        Check(spk_hex == "a914fcc13870bd14e4f218596def48a758c9ff7771a987", "P2SH scriptPubKey");
        // P2SH is a914<20>87. The P2PKH shape 76a914<20>88ac would silently
        // send funds to an unspendable script, so assert it cannot appear here.
        Check(spk.size() == 23, "P2SH scriptPubKey length");
        Check(spk_hex.substr(0, 4) == "a914", "P2SH opcode prefix");
        Check(spk_hex.substr(spk_hex.size() - 2) == "87", "P2SH opcode suffix");
        Check(spk_hex.find("76a914") == std::string::npos, "no P2PKH shape");

        // --- claim branch reveals the secret -------------------------------
        const std::vector<unsigned char> sig(70, 0x45);
        const CScript claim_sig{htlc::ClaimScriptSig(sig, f.secret, f.redeem)};

        std::vector<unsigned char> extracted;
        Check(htlc::ExtractClaimSecret(claim_sig, f.hash, extracted), "claim parses");
        Check(extracted == f.secret, "claim reveals the preimage");

        // A spend against a different hash reveals nothing.
        std::vector<unsigned char> wrong_hash{f.hash};
        wrong_hash[0] ^= 0xff;
        Check(!htlc::ExtractClaimSecret(claim_sig, wrong_hash, extracted), "wrong hash reveals nothing");

        // A tampered preimage does not satisfy the hash.
        std::vector<unsigned char> tampered{f.secret};
        tampered[5] ^= 0x01;
        Check(!htlc::ExtractClaimSecret(htlc::ClaimScriptSig(sig, tampered, f.redeem), f.hash, extracted),
              "tampered preimage rejected");

        // --- refund branch is distinguished --------------------------------
        const CScript refund_sig{htlc::RefundScriptSig(sig, f.redeem)};
        Check(htlc::IsRefundSpend(refund_sig, f.redeem), "refund parses");
        Check(!htlc::IsRefundSpend(claim_sig, f.redeem), "claim is not a refund");
        Check(!htlc::ExtractClaimSecret(refund_sig, f.hash, extracted), "refund reveals nothing");

        // A refund of a different escrow is not this escrow's refund.
        const CScript other{htlc::BuildRedeemScript(f.hash, f.refund_pub, f.claim_pub, 900000)};
        Check(!htlc::IsRefundSpend(refund_sig, other), "refund of another escrow rejected");

        // --- selector position regression ----------------------------------
        // The selector used to be pushed first, which makes OP_IF test the
        // signature instead of the selector and fails OP_EQUALVERIFY on chain.
        // Both parsers must reject that layout rather than describe it as a
        // valid claim or refund.
        CScript legacy_claim;
        legacy_claim << OP_1 << sig << f.secret << ToByteVector(f.redeem);
        Check(!htlc::ExtractClaimSecret(legacy_claim, f.hash, extracted), "legacy claim layout rejected");
        Check(!htlc::IsRefundSpend(legacy_claim, f.redeem), "legacy claim is not a refund");

        CScript legacy_refund;
        legacy_refund << OP_0 << sig << ToByteVector(f.redeem);
        Check(!htlc::IsRefundSpend(legacy_refund, f.redeem), "legacy refund layout rejected");
        Check(!htlc::ExtractClaimSecret(legacy_refund, f.hash, extracted), "legacy refund reveals nothing");

        // --- truncated and malformed scripts -------------------------------
        // A false positive here would let a wallet record a spend it cannot see.
        const CScript empty;
        Check(!htlc::ExtractClaimSecret(empty, f.hash, extracted), "empty script is not a claim");
        Check(!htlc::IsRefundSpend(empty, f.redeem), "empty script is not a refund");

        const CScript good_claim{htlc::ClaimScriptSig(std::vector<unsigned char>(70, 0x45), f.secret, f.redeem)};
        const CScript truncated(good_claim.begin(), good_claim.begin() + good_claim.size() / 2);
        Check(!htlc::ExtractClaimSecret(truncated, f.hash, extracted), "truncated claim rejected");

        // A valid prefix plus a truncated trailing push is malformed. The
        // parser must not stop at the failure and call the leading pushes a
        // clean script.
        std::vector<unsigned char> bytes(good_claim.begin(), good_claim.end());
        bytes.push_back(0x05); // push 5 bytes...
        bytes.push_back(0xaa); // ...but only 2 follow
        bytes.push_back(0xbb);
        const CScript bad_tail(bytes.begin(), bytes.end());
        Check(!htlc::ExtractClaimSecret(bad_tail, f.hash, extracted), "truncated trailing push rejected");

        const CScript good_refund{htlc::RefundScriptSig(std::vector<unsigned char>(70, 0x45), f.redeem)};
        std::vector<unsigned char> refund_bytes(good_refund.begin(), good_refund.end());
        refund_bytes.push_back(0x4c); // OP_PUSHDATA1 with no length byte
        const CScript bad_refund_tail(refund_bytes.begin(), refund_bytes.end());
        Check(!htlc::IsRefundSpend(bad_refund_tail, f.redeem), "OP_PUSHDATA1 without length rejected");

        // --- malformed escrows are refused ---------------------------------
        Check(ThrowsInvalidArgument([&] {
                  htlc::BuildRedeemScript(std::vector<unsigned char>(31, 0x11), f.claim_pub, f.refund_pub, 900000);
              }),
              "31-byte secret hash rejected");
        Check(ThrowsInvalidArgument([&] {
                  htlc::BuildRedeemScript(f.hash, CPubKey(std::vector<unsigned char>(65, 0x04)), f.refund_pub, 900000);
              }),
              "uncompressed claim pubkey rejected");
        Check(ThrowsInvalidArgument([&] {
                  htlc::BuildRedeemScript(f.hash, f.claim_pub, f.refund_pub, 0);
              }),
              "zero locktime rejected");
        Check(ThrowsInvalidArgument([&] {
                  htlc::ClaimScriptSig(std::vector<unsigned char>(70, 0x45), std::vector<unsigned char>(16, 0x01), f.redeem);
              }),
              "16-byte secret rejected");

        std::cout << "maza swap htlc: all vector checks passed\n";
        return EXIT_SUCCESS;
    } catch (const std::exception& error) {
        std::cerr << "maza swap htlc: " << error.what() << '\n';
        return EXIT_FAILURE;
    }
}
