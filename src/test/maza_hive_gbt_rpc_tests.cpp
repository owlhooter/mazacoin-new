// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

//! Maza: Hive mining Step 5 tests — getblocktemplate Hive mode wiring.
//!
//! The template_request accepts an optional "hive" object (hex proof_script +
//! payout_script) which routes through BlockCreateOptions into the
//! BlockAssembler Hive path. The positive path requires a Maza chain past
//! hive_activation_height, which regtest fixtures do not provide, so here we
//! verify (1) a plain template request is unchanged and carries no hivemined
//! marker, (2) malformed hive requests are rejected before any template work,
//! (3) the Hive request fails closed with the legacy gate error, and (4) a
//! failed Hive request does not poison the gbt template cache.
//!
//! NOTE: all gbt calls stay inside ONE test case on purpose — the RPC keeps
//! function-local static template-cache state (pindexPrev) that would dangle
//! across per-test-case fixtures.

#include <boost/test/unit_test.hpp>

#include <interfaces/mining.h>
#include <node/context.h>
#include <node/mining_types.h>
#include <rpc/server.h>
#include <script/script.h>
#include <test/util/setup_common.h>
#include <univalue.h>

#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

class GBTRPCTestingSetup : public TestingSetup
{
public:
    // The gbt RPC resolves the Mining interface via NodeContext::mining, which
    // init.cpp populates in a real node; test fixtures must do it explicitly.
    // Regtest chain: gbt's !isTestChain() branch (connman/IBD gates) is skipped.
    GBTRPCTestingSetup() : TestingSetup{ChainType::REGTEST}
    {
        m_node.mining = interfaces::MakeMining(m_node);
    }

    UniValue CallGBT(const UniValue& template_request)
    {
        JSONRPCRequest request;
        request.context = &m_node;
        request.strMethod = "getblocktemplate";
        request.params = UniValue(UniValue::VARR);
        request.params.push_back(template_request);
        if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
        try {
            return tableRPC.execute(request);
        } catch (const UniValue& objError) {
            throw std::runtime_error(objError.find_value("message").get_str());
        }
    }
};

BOOST_FIXTURE_TEST_SUITE(maza_hive_gbt_rpc_tests, GBTRPCTestingSetup)

namespace {

// Legacy proof layout: OP_RETURN OP_BEE <nonce:4> <bctHeight:4>
// <communityFlag> <txid:64> <sig:65> (see maza_hive_proof_decode.cpp).
std::string MakeHiveProofScriptHex(uint32_t nonce)
{
    std::vector<unsigned char> script(144);
    script[0] = 0x6a; // OP_RETURN
    script[1] = 0xbe; // OP_BEE
    script[2] = 0x00;
    script[3] = nonce & 0xff;
    script[4] = (nonce >> 8) & 0xff;
    script[5] = (nonce >> 16) & 0xff;
    script[6] = (nonce >> 24) & 0xff;
    script[12] = 0x51; // OP_TRUE: community contribution
    for (int i = 14; i < 78; ++i) script[i] = static_cast<unsigned char>('a' + (i % 6));
    for (int i = 79; i < 144; ++i) script[i] = 0x11;
    return HexStr(script);
}

UniValue HiveRequest(const std::string& proof_hex, const std::string& payout_hex)
{
    UniValue hive(UniValue::VOBJ);
    hive.pushKV("proof_script", proof_hex);
    hive.pushKV("payout_script", payout_hex);
    UniValue req(UniValue::VOBJ);
    UniValue rules(UniValue::VARR);
    rules.push_back("segwit");
    req.pushKV("rules", rules);
    req.pushKV("hive", hive);
    return req;
}

UniValue PowRequest()
{
    UniValue req(UniValue::VOBJ);
    UniValue rules(UniValue::VARR);
    rules.push_back("segwit");
    req.pushKV("rules", rules);
    return req;
}

void CheckPowTemplate(const UniValue& result)
{
    BOOST_CHECK(!result.exists("hivemined"));
    BOOST_CHECK(result.exists("version"));
    BOOST_CHECK(result.exists("height"));
    BOOST_CHECK(result.exists("previousblockhash"));
    BOOST_CHECK(result.exists("coinbasevalue"));
}

} // namespace

BOOST_AUTO_TEST_CASE(gbt_hive_mode_wiring)
{
    // (1) A plain PoW template request is unchanged.
    CheckPowTemplate(CallGBT(PowRequest()));

    // (2) Malformed hive requests are rejected with parameter errors before
    // any template work.
    UniValue req_bad_type(UniValue::VOBJ);
    UniValue rules(UniValue::VARR);
    rules.push_back("segwit");
    req_bad_type.pushKV("rules", rules);
    req_bad_type.pushKV("hive", "notanobject");
    BOOST_CHECK_EXCEPTION(CallGBT(req_bad_type), std::runtime_error, [](const std::runtime_error& e) {
        return std::string(e.what()).find("hive must be an object") != std::string::npos;
    });

    UniValue hive_missing(UniValue::VOBJ);
    hive_missing.pushKV("proof_script", "6abe");
    UniValue req_missing(UniValue::VOBJ);
    req_missing.pushKV("rules", rules);
    req_missing.pushKV("hive", hive_missing);
    BOOST_CHECK_EXCEPTION(CallGBT(req_missing), std::runtime_error, [](const std::runtime_error& e) {
        return std::string(e.what()).find("hive requires hex proof_script and payout_script strings") !=
               std::string::npos;
    });

    // Empty hex decodes to nothing.
    BOOST_CHECK_EXCEPTION(
        CallGBT(HiveRequest("", "51")), std::runtime_error, [](const std::runtime_error& e) {
            return std::string(e.what()).find("hive scripts must be non-empty hex") != std::string::npos;
        });

    // (3) A well-formed Hive request now reaches the live Hive gate on regtest
    // (regtest IS the Maza regression chain with immediate activation,
    // operator directive 2026-12-09). A wallet-free fixture has no real BCT,
    // so the fabricated proof is rejected by the gate through
    // TestBlockValidity (bad-hive-proof) - the wiring itself is what this
    // pins; full positive acceptance needs a chain with a real BCT.
    BOOST_CHECK_EXCEPTION(
        CallGBT(HiveRequest(MakeHiveProofScriptHex(1), "51")), std::runtime_error,
        [](const std::runtime_error& e) {
            return std::string(e.what()).find("bad-hive-proof") != std::string::npos;
        });

    // (4) The failed Hive request must not poison the gbt template cache: a
    // follow-up PoW request still returns a valid (non-Hive) template.
    CheckPowTemplate(CallGBT(PowRequest()));
}

BOOST_AUTO_TEST_SUITE_END()
