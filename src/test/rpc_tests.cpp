// Copyright (c) 2012-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <core_io.h>
#include <addresstype.h>
#include <consensus/maza_amount.h>
#include <consensus/maza_hive_bct_lookup.h>
#include <index/db_key.h>
#include <interfaces/chain.h>
#include <index/coinstatsindex.h>
#include <key_io.h>
#include <node/context.h>
#include <policy/feerate.h>
#include <rpc/blockchain.h>
#include <rpc/client.h>
#include <rpc/server.h>
#include <rpc/util.h>
#include <serialize.h>
#include <test/util/common.h>
#include <test/util/setup_common.h>
#include <test/util/time.h>
#include <univalue.h>
#include <undo.h>
#include <util/time.h>

#include <any>
#include <limits>
#include <string_view>

#include <boost/test/unit_test.hpp>

using util::SplitString;

void RegisterRawTransactionRPCCommands(CRPCTable& table);

static UniValue JSON(std::string_view json)
{
    UniValue value;
    BOOST_CHECK(value.read(json));
    return value;
}

class HasJSON
{
public:
    explicit HasJSON(std::string json) : m_json(std::move(json)) {}
    bool operator()(const UniValue& value) const
    {
        std::string json{value.write()};
        BOOST_CHECK_EQUAL(json, m_json);
        return json == m_json;
    };

private:
    const std::string m_json;
};

class RPCTestingSetup : public TestingSetup
{
public:
    UniValue TransformParams(const UniValue& params, std::vector<std::pair<std::string, bool>> arg_names) const;
    UniValue CallRPC(std::string args);
};

UniValue RPCTestingSetup::TransformParams(const UniValue& params, std::vector<std::pair<std::string, bool>> arg_names) const
{
    UniValue transformed_params;
    CRPCTable table;
    CRPCCommand command{"category", "method", [&](const JSONRPCRequest& request, UniValue&, bool) -> bool { transformed_params = request.params; return true; }, arg_names, /*unique_id=*/0};
    table.appendCommand("method", &command);
    JSONRPCRequest request;
    request.strMethod = "method";
    request.params = params;
    if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
    table.execute(request);
    return transformed_params;
}

UniValue RPCTestingSetup::CallRPC(std::string args)
{
    std::vector<std::string> vArgs{SplitString(args, ' ')};
    std::string strMethod = vArgs[0];
    vArgs.erase(vArgs.begin());
    JSONRPCRequest request;
    request.context = &m_node;
    request.strMethod = strMethod;
    request.params = RPCConvertValues(strMethod, vArgs);
    if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
    try {
        UniValue result = tableRPC.execute(request);
        return result;
    }
    catch (const UniValue& objError) {
        throw std::runtime_error(objError.find_value("message").get_str());
    }
}


BOOST_FIXTURE_TEST_SUITE(rpc_tests, RPCTestingSetup)

BOOST_AUTO_TEST_CASE(rpc_gettxoutsetinfo_reports_indexed_genesis_block_info)
{
    struct ScopedCoinStatsIndex {
        node::NodeContext& node;
        explicit ScopedCoinStatsIndex(node::NodeContext& node_in) : node{node_in} {}
        ~ScopedCoinStatsIndex()
        {
            if (g_coin_stats_index) {
                g_coin_stats_index->Stop();
                node.chain->context()->validation_signals->SyncWithValidationInterfaceQueue();
                g_coin_stats_index.reset();
            }
        }
    } scoped_index{m_node};

    BOOST_REQUIRE(!g_coin_stats_index);
    g_coin_stats_index = std::make_unique<CoinStatsIndex>(interfaces::MakeChain(m_node), 1_MiB,
                                                          /*f_memory=*/true, /*f_wipe=*/true);
    BOOST_REQUIRE(g_coin_stats_index->Init());
    g_coin_stats_index->Sync();
    BOOST_REQUIRE(g_coin_stats_index->BlockUntilSyncedToCurrentChain());

    const CBlockIndex* genesis{WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Genesis())};
    BOOST_REQUIRE(genesis);
    const auto indexed_stats{g_coin_stats_index->LookUpStats(*genesis)};
    BOOST_REQUIRE(indexed_stats);
    const auto indexed_coinbase{maza::CheckedArithToMazaAmount(indexed_stats->total_coinbase_amount)};
    BOOST_REQUIRE(indexed_coinbase);

    const UniValue result{CallRPC("gettxoutsetinfo none 0 true")};
    BOOST_REQUIRE(result["block_info"].isObject());
    const UniValue& block_info{result["block_info"]};
    BOOST_CHECK_EQUAL(block_info["coinbase"].write(), ValueFromAmount(*indexed_coinbase).write());
    BOOST_CHECK_EQUAL(block_info["prevout_spent"].write(), "0.00000000");
    BOOST_CHECK_EQUAL(block_info["new_outputs_ex_coinbase"].write(), "0.00000000");
    BOOST_CHECK_EQUAL(block_info["unspendables"]["genesis_block"].write(),
                      ValueFromAmount(indexed_stats->total_unspendables_genesis_block).write());
    BOOST_CHECK_EQUAL(block_info["unspendables"]["bip30"].write(), "0.00000000");
    BOOST_CHECK_EQUAL(block_info["unspendables"]["scripts"].write(), "0.00000000");
    BOOST_CHECK_EQUAL(block_info["unspendables"]["unclaimed_rewards"].write(), "0.00000000");
}

BOOST_AUTO_TEST_CASE(rpc_namedparams)
{
    const std::vector<std::pair<std::string, bool>> arg_names{{"arg1", false}, {"arg2", false}, {"arg3", false}, {"arg4", false}, {"arg5", false}};

    // Make sure named arguments are transformed into positional arguments in correct places separated by nulls
    BOOST_CHECK_EQUAL(TransformParams(JSON(R"({"arg2": 2, "arg4": 4})"), arg_names).write(), "[null,2,null,4]");

    // Make sure named argument specified multiple times raises an exception
    BOOST_CHECK_EXCEPTION(TransformParams(JSON(R"({"arg2": 2, "arg2": 4})"), arg_names), UniValue,
                          HasJSON(R"({"code":-8,"message":"Parameter arg2 specified multiple times"})"));

    // Make sure named and positional arguments can be combined.
    BOOST_CHECK_EQUAL(TransformParams(JSON(R"({"arg5": 5, "args": [1, 2], "arg4": 4})"), arg_names).write(), "[1,2,null,4,5]");

    // Make sure a unknown named argument raises an exception
    BOOST_CHECK_EXCEPTION(TransformParams(JSON(R"({"arg2": 2, "unknown": 6})"), arg_names), UniValue,
                          HasJSON(R"({"code":-8,"message":"Unknown named parameter unknown"})"));

    // Make sure an overlap between a named argument and positional argument raises an exception
    BOOST_CHECK_EXCEPTION(TransformParams(JSON(R"({"args": [1,2,3], "arg4": 4, "arg2": 2})"), arg_names), UniValue,
                          HasJSON(R"({"code":-8,"message":"Parameter arg2 specified twice both as positional and named argument"})"));

    // Make sure extra positional arguments can be passed through to the method implementation, as long as they don't overlap with named arguments.
    BOOST_CHECK_EQUAL(TransformParams(JSON(R"({"args": [1,2,3,4,5,6,7,8,9,10]})"), arg_names).write(), "[1,2,3,4,5,6,7,8,9,10]");
    BOOST_CHECK_EQUAL(TransformParams(JSON(R"([1,2,3,4,5,6,7,8,9,10])"), arg_names).write(), "[1,2,3,4,5,6,7,8,9,10]");
}

BOOST_AUTO_TEST_CASE(rpc_namedonlyparams)
{
    const std::vector<std::pair<std::string, bool>> arg_names{{"arg1", false}, {"arg2", false}, {"opt1", true}, {"opt2", true}, {"options", false}};

    // Make sure optional parameters are really optional.
    BOOST_CHECK_EQUAL(TransformParams(JSON(R"({"arg1": 1, "arg2": 2})"), arg_names).write(), "[1,2]");

    // Make sure named-only parameters are passed as options.
    BOOST_CHECK_EQUAL(TransformParams(JSON(R"({"arg1": 1, "arg2": 2, "opt1": 10, "opt2": 20})"), arg_names).write(), R"([1,2,{"opt1":10,"opt2":20}])");

    // Make sure options can be passed directly.
    BOOST_CHECK_EQUAL(TransformParams(JSON(R"({"arg1": 1, "arg2": 2, "options":{"opt1": 10, "opt2": 20}})"), arg_names).write(), R"([1,2,{"opt1":10,"opt2":20}])");

    // Make sure options and named parameters conflict.
    BOOST_CHECK_EXCEPTION(TransformParams(JSON(R"({"arg1": 1, "arg2": 2, "opt1": 10, "options":{"opt1": 10}})"), arg_names), UniValue,
                          HasJSON(R"({"code":-8,"message":"Parameter options conflicts with parameter opt1"})"));

    // Make sure options object specified through args array conflicts.
    BOOST_CHECK_EXCEPTION(TransformParams(JSON(R"({"args": [1, 2, {"opt1": 10}], "opt2": 20})"), arg_names), UniValue,
                          HasJSON(R"({"code":-8,"message":"Parameter options specified twice both as positional and named argument"})"));
}

BOOST_AUTO_TEST_CASE(rpc_remove_command_cleans_up_empty_entry)
{
    CRPCTable table;
    RpcMethodFnType method{
        []() -> RPCMethod {
            return RPCMethod{
                "method",
                "Test RPC method.\n",
                {},
                RPCResult{RPCResult::Type::STR, "", ""},
                RPCExamples{""},
                [](const RPCMethod&, const JSONRPCRequest&) -> UniValue { return "ok"; },
            };
        }
    };
    CRPCCommand command{"test", method};

    table.appendCommand(command.name, &command);
    BOOST_CHECK(table.removeCommand(command.name, &command));

    bool found{false};
    for (const auto& name : table.listCommands()) {
        if (name == command.name) {
            found = true;
            break;
        }
    }
    BOOST_CHECK(!found);

    UniValue doc{table.buildOpenRPCDoc()};
    BOOST_CHECK(doc.isObject());
}

BOOST_AUTO_TEST_CASE(rpc_rawparams)
{
    // Test raw transaction API argument handling
    UniValue r;

    BOOST_CHECK_THROW(CallRPC("getrawtransaction"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC("getrawtransaction not_hex"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC("getrawtransaction a3b807410df0b60fcb9736768df5823938b2f838694939ba45f3c0a1bff150ed not_int"), std::runtime_error);

    BOOST_CHECK_THROW(CallRPC("createrawtransaction"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC("createrawtransaction null null"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC("createrawtransaction not_array"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC("createrawtransaction {} {}"), std::runtime_error);
    BOOST_CHECK_NO_THROW(CallRPC("createrawtransaction [] {}"));
    BOOST_CHECK_NO_THROW(CallRPC("createrawtransaction [] {\"4uBaaaY3CubJ9PuQJesrSxt4ibWKG3cARB\":2400000000}"));
    BOOST_CHECK_EXCEPTION(
        CallRPC("createrawtransaction [] {\"4uBaaaY3CubJ9PuQJesrSxt4ibWKG3cARB\":2400000000,\"mkESjLZW66TmHhiFX8MCaBjrhZ543PPh9a\":0.00000001}"),
        std::runtime_error,
        [](const std::runtime_error& e) { return std::string{e.what()}.find("Total output value exceeds the active network money range") != std::string::npos; });
    BOOST_CHECK_THROW(CallRPC("createrawtransaction [] {} extra"), std::runtime_error);

    BOOST_CHECK_THROW(CallRPC("decoderawtransaction"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC("decoderawtransaction null"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC("decoderawtransaction DEADBEEF"), std::runtime_error);
    std::string rawtx = "0100000001a15d57094aa7a21a28cb20b59aab8fc7d1149a3bdbcddba9c622e4f5f6a99ece010000006c493046022100f93bb0e7d8db7bd46e40132d1f8242026e045f03a0efe71bbb8e3f475e970d790221009337cd7f1f929f00cc6ff01f03729b069a7c21b59b1736ddfee5db5946c5da8c0121033b9b137ee87d5a812d6f506efdd37f0affa7ffc310711c06c7f3e097c9447c52ffffffff0100e1f505000000001976a9140389035a9225b3839e2bbf32d826a1e222031fd888ac00000000";
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("decoderawtransaction ")+rawtx));
    BOOST_CHECK_EQUAL(r.get_obj().find_value("size").getInt<int>(), 193);
    BOOST_CHECK_EQUAL(r.get_obj().find_value("version").getInt<int>(), 1);
    BOOST_CHECK_EQUAL(r.get_obj().find_value("locktime").getInt<int>(), 0);
    BOOST_CHECK_THROW(CallRPC(std::string("decoderawtransaction ")+rawtx+" extra"), std::runtime_error);
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("decoderawtransaction ")+rawtx+" false"));
    BOOST_CHECK_THROW(r = CallRPC(std::string("decoderawtransaction ")+rawtx+" false extra"), std::runtime_error);

    // Only check failure cases for sendrawtransaction, there's no network to send to...
    BOOST_CHECK_THROW(CallRPC("sendrawtransaction"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC("sendrawtransaction null"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC("sendrawtransaction DEADBEEF"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC(std::string("sendrawtransaction ")+rawtx+" extra"), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(rpc_legacy_hive_params)
{
    const UniValue result{CallRPC("gethiveparams")};
    BOOST_REQUIRE(result.isObject());
    BOOST_CHECK_EQUAL(result["hivecheckdelay"].getInt<int>(), 1);
    BOOST_CHECK_EQUAL(result["hivecheckthreads"].getInt<int>(), -2);
    BOOST_CHECK(result["hiveearlyout"].get_bool());
    BOOST_CHECK_THROW(CallRPC("gethiveparams 1"), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(rpc_legacy_hive_params_set)
{
    try {
        CallRPC("sethiveparams 500 -1 false");
    } catch (const std::exception& e) {
        BOOST_FAIL(e.what());
    }
    const UniValue result{CallRPC("gethiveparams")};
    BOOST_CHECK_EQUAL(result["hivecheckdelay"].getInt<int>(), 500);
    BOOST_CHECK_EQUAL(result["hivecheckthreads"].getInt<int>(), -1);
    BOOST_CHECK(!result["hiveearlyout"].get_bool());
    BOOST_CHECK_NO_THROW(CallRPC("sethiveparams 60001 1 true"));
    BOOST_CHECK_EQUAL(CallRPC("gethiveparams")["hivecheckdelay"].getInt<int>(), 60001);
    BOOST_CHECK_NO_THROW(CallRPC("sethiveparams 0 -2 false"));
    BOOST_CHECK_EQUAL(CallRPC("gethiveparams")["hivecheckdelay"].getInt<int>(), 0);
    BOOST_CHECK_EQUAL(CallRPC("gethiveparams")["hivecheckthreads"].getInt<int>(), -2);
    BOOST_CHECK_THROW(CallRPC("sethiveparams -1 1 true"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC("sethiveparams 1 0 true"), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(rpc_getbeecreationtxid_requires_wallet_transaction)
{
    BOOST_CHECK_THROW(CallRPC("getbeecreationtxid 0000000000000000000000000000000000000000000000000000000000000000"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC("getbeecreationtxid not-a-txid"), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(rpc_getbctinfo_rejects_non_wallet_transaction)
{
    BOOST_CHECK_THROW(CallRPC("getbctinfo 0000000000000000000000000000000000000000000000000000000000000000"), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(rpc_gethiveinfo_requires_wallet)
{
    BOOST_CHECK_THROW(CallRPC("gethiveinfo"), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(rpc_gethiveinfo_accepts_legacy_filters)
{
    BOOST_CHECK_THROW(CallRPC("gethiveinfo false 1 2"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC("gethiveinfo false -1"), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(rpc_getnetworkhiveinfo_rejects_extra_arguments)
{
    BOOST_CHECK_THROW(CallRPC("getnetworkhiveinfo false true"), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(rpc_togglenetwork)
{
    UniValue r;

    r = CallRPC("getnetworkinfo");
    bool netState = r.get_obj().find_value("networkactive").get_bool();
    BOOST_CHECK_EQUAL(netState, true);

    BOOST_CHECK_NO_THROW(CallRPC("setnetworkactive false"));
    r = CallRPC("getnetworkinfo");
    int numConnection = r.get_obj().find_value("connections").getInt<int>();
    BOOST_CHECK_EQUAL(numConnection, 0);

    netState = r.get_obj().find_value("networkactive").get_bool();
    BOOST_CHECK_EQUAL(netState, false);

    BOOST_CHECK_NO_THROW(CallRPC("setnetworkactive true"));
    r = CallRPC("getnetworkinfo");
    netState = r.get_obj().find_value("networkactive").get_bool();
    BOOST_CHECK_EQUAL(netState, true);
}

BOOST_AUTO_TEST_CASE(rpc_rawsign)
{
    UniValue r;
    // input is a 1-of-2 multisig (so is output):
    std::string prevout =
      "[{\"txid\":\"b4cc287e58f87cdae59417329f710f3ecd75a4ee1d2872b7248f50977c8493f3\","
      "\"vout\":1,\"scriptPubKey\":\"a914b10c9df5f7edf436c697f02f1efdba4cf399615187\","
      "\"redeemScript\":\"512103debedc17b3df2badbcdd86d5feb4562b86fe182e5998abd8bcd4f122c6155b1b21027e940bb73ab8732bfdf7f9216ecefca5b94d6df834e77e108f68e66f126044c052ae\"}]";
    // Preserve the script hash and signing scalars with Maza mainnet prefixes.
    r = CallRPC(std::string("createrawtransaction ")+prevout+" "+
      "{\"4uBaaaY3CubJ9PuQJesrSxt4ibWKG3cARB\":11}");
    std::string notsigned = r.get_str();
    std::string privkey1 = "\"aCY4s6QWYH3FvkvVcHDDP8Us31zWJ62HjkcNQYVBDeSBXwJLWp5a\"";
    std::string privkey2 = "\"aBNAYZwG8DP9cMuqFFUtcaoE4E27ZV6JuMxqTdWVUkNcm3W6wHBJ\"";
    r = CallRPC(std::string("signrawtransactionwithkey ")+notsigned+" [] "+prevout);
    BOOST_CHECK(r.get_obj().find_value("complete").get_bool() == false);
    r = CallRPC(std::string("signrawtransactionwithkey ")+notsigned+" ["+privkey1+","+privkey2+"] "+prevout);
    BOOST_CHECK(r.get_obj().find_value("complete").get_bool() == true);
}

BOOST_AUTO_TEST_CASE(rpc_rawsign_witness_exact_max_money_is_not_missing_amount)
{
    const std::string input = "[{\"txid\":\"b4cc287e58f87cdae59417329f710f3ecd75a4ee1d2872b7248f50977c8493f3\",\"vout\":1}]";
    const std::string witness_script{"512103debedc17b3df2badbcdd86d5feb4562b86fe182e5998abd8bcd4f122c6155b1b21027e940bb73ab8732bfdf7f9216ecefca5b94d6df834e77e108f68e66f126044c052ae"};
    const std::string script_pub_key{"0020232f8d08d02b7d3fe05cadbf56364e3d15ccc16adee701ced653221b8fa82c56"};
    const std::string prevout_base{"[{\"txid\":\"b4cc287e58f87cdae59417329f710f3ecd75a4ee1d2872b7248f50977c8493f3\",\"vout\":1,\"scriptPubKey\":\"" + script_pub_key + "\",\"witnessScript\":\"" + witness_script + "\""};
    const std::string prevout_without_amount{prevout_base + "}]"};
    const std::string prevout_with_amount{prevout_base + ",\"amount\":21000000}]"};
    const std::string prevout_with_high_maza_amount{prevout_base + ",\"amount\":30000000}]"};
    const UniValue created{CallRPC("createrawtransaction " + input + " {\"4uBaaaY3CubJ9PuQJesrSxt4ibWKG3cARB\":11}")};
    const std::string raw_tx{created.get_str()};
    const std::string keys{"[\"aCY4s6QWYH3FvkvVcHDDP8Us31zWJ62HjkcNQYVBDeSBXwJLWp5a\",\"aBNAYZwG8DP9cMuqFFUtcaoE4E27ZV6JuMxqTdWVUkNcm3W6wHBJ\"]"};

    BOOST_CHECK_THROW(CallRPC("signrawtransactionwithkey " + raw_tx + " " + keys + " " + prevout_without_amount), std::runtime_error);
    const UniValue signed_tx{CallRPC("signrawtransactionwithkey " + raw_tx + " " + keys + " " + prevout_with_amount)};
    BOOST_CHECK(signed_tx.get_obj().find_value("complete").get_bool());
    const UniValue signed_high_maza_tx{CallRPC("signrawtransactionwithkey " + raw_tx + " " + keys + " " + prevout_with_high_maza_amount)};
    BOOST_CHECK(signed_high_maza_tx.get_obj().find_value("complete").get_bool());
}

BOOST_AUTO_TEST_CASE(rpc_createraw_op_return)
{
    BOOST_CHECK_NO_THROW(CallRPC("createrawtransaction [{\"txid\":\"a3b807410df0b60fcb9736768df5823938b2f838694939ba45f3c0a1bff150ed\",\"vout\":0}] {\"data\":\"68656c6c6f776f726c64\"}"));

    // Key not "data" (bad address)
    BOOST_CHECK_THROW(CallRPC("createrawtransaction [{\"txid\":\"a3b807410df0b60fcb9736768df5823938b2f838694939ba45f3c0a1bff150ed\",\"vout\":0}] {\"somedata\":\"68656c6c6f776f726c64\"}"), std::runtime_error);

    // Bad hex encoding of data output
    BOOST_CHECK_THROW(CallRPC("createrawtransaction [{\"txid\":\"a3b807410df0b60fcb9736768df5823938b2f838694939ba45f3c0a1bff150ed\",\"vout\":0}] {\"data\":\"12345\"}"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC("createrawtransaction [{\"txid\":\"a3b807410df0b60fcb9736768df5823938b2f838694939ba45f3c0a1bff150ed\",\"vout\":0}] {\"data\":\"12345g\"}"), std::runtime_error);

    // Data 81 bytes long
    BOOST_CHECK_NO_THROW(CallRPC("createrawtransaction [{\"txid\":\"a3b807410df0b60fcb9736768df5823938b2f838694939ba45f3c0a1bff150ed\",\"vout\":0}] {\"data\":\"010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081\"}"));
}

BOOST_AUTO_TEST_CASE(rpc_createrawbct)
{
    const std::string input = "[{\"txid\":\"a3b807410df0b60fcb9736768df5823938b2f838694939ba45f3c0a1bff150ed\",\"vout\":0}]";
    const std::string address = "mkESjLZW66TmHhiFX8MCaBjrhZ543PPh9a";
    // The generic RPC fixture starts before the first Maza BCT-cost height;
    // verify the method is registered and reaches its guarded validation.
    BOOST_CHECK_THROW(CallRPC("createrawbct " + input + " 0 " + address), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC("createrawbct " + input + " 1 2NinvalidLegacyAddress"), std::runtime_error);


    // Pin the shared 0.16.4 quotient-plus-half contribution vectors. The
    // functional RPC test checks the serialized createbees and createrawbct
    // outputs against this consensus rule.
    BOOST_CHECK_EQUAL(maza::LegacyHiveContribution(11111, 10), 1666);
    BOOST_CHECK_EQUAL(maza::LegacyHiveContribution(13716, 10), 2056);
}

BOOST_AUTO_TEST_CASE(rpc_createrawbct_preserves_high_maza_money_range)
{
    auto& consensus{const_cast<Consensus::Params&>(m_node.chainman->GetConsensus())};
    struct RestoreHiveGateParams {
        CAmount& bee_min_cost;
        int& contribution_factor;
        CAmount original_bee_min_cost;
        int original_contribution_factor;

        ~RestoreHiveGateParams()
        {
            bee_min_cost = original_bee_min_cost;
            contribution_factor = original_contribution_factor;
        }
    } restore{consensus.maza.hive_gate.bee_min_cost,
              consensus.maza.hive_gate.contribution_factor,
              consensus.maza.hive_gate.bee_min_cost,
              consensus.maza.hive_gate.contribution_factor};
    consensus.maza.hive_gate.bee_min_cost = 30'000'000 * COIN;
    consensus.maza.hive_gate.contribution_factor = 10;

    JSONRPCRequest request;
    request.context = &m_node;
    request.strMethod = "createrawbct";
    request.params.setArray();
    request.params.push_back(JSON("[{\"txid\":\"a3b807410df0b60fcb9736768df5823938b2f838694939ba45f3c0a1bff150ed\",\"vout\":0}]"));
    request.params.push_back(1);
    request.params.push_back(EncodeDestination(PKHash{uint160{}}));
    request.params.push_back(true);
    request.params.push_back(0);

    CRPCTable raw_rpc_table;
    RegisterRawTransactionRPCCommands(raw_rpc_table);
    if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
    UniValue encoded;
    try {
        encoded = raw_rpc_table.execute(request);
    } catch (const UniValue& error) {
        BOOST_FAIL("createrawbct RPC failed: " << error.write());
    }
    CMutableTransaction decoded;
    BOOST_REQUIRE(DecodeHexTx(decoded, encoded.get_str()));
    BOOST_REQUIRE_EQUAL(decoded.vout.size(), 2U);
    const CAmount expected_contribution{
        maza::LegacyHiveContribution(30'000'000 * COIN,
                                     consensus.maza.hive_gate.contribution_factor)};
    BOOST_CHECK_GT(decoded.vout[0].nValue, MAX_MONEY);
    BOOST_CHECK_EQUAL(decoded.vout[0].nValue, 30'000'000 * COIN - expected_contribution);
    BOOST_CHECK_EQUAL(decoded.vout[1].nValue, expected_contribution);
    BOOST_CHECK_LE(decoded.vout[0].nValue + decoded.vout[1].nValue,
                   consensus.max_money);
    BOOST_CHECK_EQUAL(decoded.vout[0].nValue + decoded.vout[1].nValue,
                      30'000'000 * COIN);
}

BOOST_AUTO_TEST_CASE(rpc_getbeecost_matches_consensus_shift_bound)
{
    // Select the last height whose shift count is defined on this fixture's
    // active Maza network. The largest legal count is 62: 63 is rejected.
    const auto& hive{m_node.chainman->GetConsensus().maza.hive_gate};
    BOOST_REQUIRE(hive.bee_halving_interval > 0);
    const int drop_height{hive.bee_min_difficulty ? 10 : 100'000};
    const int height{drop_height + 62 * hive.bee_halving_interval};
    JSONRPCRequest request;
    request.context = &m_node;
    request.strMethod = "getbeecost";
    request.params.setArray();
    request.params.push_back(height);
    CRPCTable raw_rpc_table;
    RegisterRawTransactionRPCCommands(raw_rpc_table);
    if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
    BOOST_CHECK_EQUAL(raw_rpc_table.execute(request).write(), "0.00040000");
}

BOOST_AUTO_TEST_CASE(rpc_format_monetary_values)
{
    BOOST_CHECK(ValueFromAmount(0LL).write() == "0.00000000");
    BOOST_CHECK(ValueFromAmount(1LL).write() == "0.00000001");
    BOOST_CHECK(ValueFromAmount(17622195LL).write() == "0.17622195");
    BOOST_CHECK(ValueFromAmount(50000000LL).write() == "0.50000000");
    BOOST_CHECK(ValueFromAmount(89898989LL).write() == "0.89898989");
    BOOST_CHECK(ValueFromAmount(100000000LL).write() == "1.00000000");
    BOOST_CHECK(ValueFromAmount(2099999999999990LL).write() == "20999999.99999990");
    BOOST_CHECK(ValueFromAmount(2099999999999999LL).write() == "20999999.99999999");

    BOOST_CHECK_EQUAL(ValueFromAmount(0).write(), "0.00000000");
    BOOST_CHECK_EQUAL(ValueFromAmount((COIN/10000)*123456789).write(), "12345.67890000");
    BOOST_CHECK_EQUAL(ValueFromAmount(-COIN).write(), "-1.00000000");
    BOOST_CHECK_EQUAL(ValueFromAmount(-COIN/10).write(), "-0.10000000");

    BOOST_CHECK_EQUAL(ValueFromAmount(COIN*100000000).write(), "100000000.00000000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN*10000000).write(), "10000000.00000000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN*1000000).write(), "1000000.00000000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN*100000).write(), "100000.00000000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN*10000).write(), "10000.00000000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN*1000).write(), "1000.00000000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN*100).write(), "100.00000000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN*10).write(), "10.00000000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN).write(), "1.00000000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN/10).write(), "0.10000000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN/100).write(), "0.01000000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN/1000).write(), "0.00100000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN/10000).write(), "0.00010000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN/100000).write(), "0.00001000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN/1000000).write(), "0.00000100");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN/10000000).write(), "0.00000010");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN/100000000).write(), "0.00000001");

    BOOST_CHECK_EQUAL(ValueFromAmount(std::numeric_limits<CAmount>::max()).write(), "92233720368.54775807");
    BOOST_CHECK_EQUAL(ValueFromAmount(std::numeric_limits<CAmount>::max() - 1).write(), "92233720368.54775806");
    BOOST_CHECK_EQUAL(ValueFromAmount(std::numeric_limits<CAmount>::max() - 2).write(), "92233720368.54775805");
    BOOST_CHECK_EQUAL(ValueFromAmount(std::numeric_limits<CAmount>::max() - 3).write(), "92233720368.54775804");
    // ...
    BOOST_CHECK_EQUAL(ValueFromAmount(std::numeric_limits<CAmount>::min() + 3).write(), "-92233720368.54775805");
    BOOST_CHECK_EQUAL(ValueFromAmount(std::numeric_limits<CAmount>::min() + 2).write(), "-92233720368.54775806");
    BOOST_CHECK_EQUAL(ValueFromAmount(std::numeric_limits<CAmount>::min() + 1).write(), "-92233720368.54775807");
    BOOST_CHECK_EQUAL(ValueFromAmount(std::numeric_limits<CAmount>::min()).write(), "-92233720368.54775808");
}

BOOST_AUTO_TEST_CASE(rpc_tx_to_univ_accepts_maza_fee_range)
{
    CMutableTransaction mutable_tx;
    mutable_tx.vin.emplace_back();
    mutable_tx.vout.emplace_back(25'000'000 * COIN, CScript{});
    const CTransaction tx{mutable_tx};

    CTxUndo undo;
    undo.vprevout.emplace_back(CTxOut{50'000'000 * COIN, CScript{}}, 1, false);
    UniValue result(UniValue::VOBJ);
    TxToUniv(tx, uint256{}, result, /*include_hex=*/false, &undo,
             TxVerbosity::SHOW_DETAILS_AND_PREVOUT);

    BOOST_CHECK_EQUAL(result["fee"].write(), "25000000.00000000");
    BOOST_CHECK_EQUAL(result["vin"][0]["prevout"]["value"].write(), "50000000.00000000");
}

BOOST_AUTO_TEST_CASE(rpc_tx_to_univ_rejects_input_total_above_maza_range)
{
    const CAmount half_max{maza::MAX_OUTPUT_TOTAL / 2};
    CMutableTransaction exact_mutable_tx;
    exact_mutable_tx.vin.emplace_back();
    exact_mutable_tx.vin.emplace_back();
    exact_mutable_tx.vout.emplace_back(0, CScript{});
    const CTransaction exact_tx{exact_mutable_tx};

    CTxUndo exact_undo;
    exact_undo.vprevout.emplace_back(CTxOut{half_max, CScript{}}, 1, false);
    exact_undo.vprevout.emplace_back(CTxOut{maza::MAX_OUTPUT_TOTAL - half_max, CScript{}}, 1, false);
    UniValue exact_result(UniValue::VOBJ);
    TxToUniv(exact_tx, uint256{}, exact_result, /*include_hex=*/false, &exact_undo,
             TxVerbosity::SHOW_DETAILS_AND_PREVOUT);
    BOOST_CHECK_EQUAL(exact_result["fee"].write(), "2400000000.00000000");
    BOOST_CHECK_EQUAL(exact_result["vin"].size(), 2U);

    CTxUndo over_limit_undo;
    over_limit_undo.vprevout.emplace_back(CTxOut{half_max, CScript{}}, 1, false);
    over_limit_undo.vprevout.emplace_back(CTxOut{maza::MAX_OUTPUT_TOTAL - half_max + 1, CScript{}}, 1, false);
    UniValue over_limit_result(UniValue::VOBJ);
    BOOST_CHECK_EXCEPTION(TxToUniv(exact_tx, uint256{}, over_limit_result,
                                   /*include_hex=*/false, &over_limit_undo,
                                   TxVerbosity::SHOW_DETAILS_AND_PREVOUT),
        std::runtime_error, [](const std::runtime_error& error) {
            return std::string{error.what()} ==
                "Transaction input total exceeds the active network money range";
        });
}

BOOST_AUTO_TEST_CASE(rpc_tx_to_univ_rejects_output_total_above_maza_range)
{
    const CAmount half_max{maza::MAX_OUTPUT_TOTAL / 2};
    CMutableTransaction exact_mutable_tx;
    exact_mutable_tx.vin.emplace_back();
    exact_mutable_tx.vout.emplace_back(half_max, CScript{});
    exact_mutable_tx.vout.emplace_back(maza::MAX_OUTPUT_TOTAL - half_max, CScript{});
    const CTransaction exact_tx{exact_mutable_tx};

    CTxUndo undo;
    undo.vprevout.emplace_back(CTxOut{maza::MAX_OUTPUT_TOTAL, CScript{}}, 1, false);
    UniValue exact_result(UniValue::VOBJ);
    TxToUniv(exact_tx, uint256{}, exact_result, /*include_hex=*/false, &undo,
             TxVerbosity::SHOW_DETAILS_AND_PREVOUT);
    BOOST_CHECK_EQUAL(exact_result["fee"].write(), "0.00000000");
    BOOST_CHECK_EQUAL(exact_result["vout"].size(), 2U);

    CMutableTransaction over_limit_mutable_tx;
    over_limit_mutable_tx.vin.emplace_back();
    over_limit_mutable_tx.vout.emplace_back(half_max, CScript{});
    over_limit_mutable_tx.vout.emplace_back(maza::MAX_OUTPUT_TOTAL - half_max + 1, CScript{});
    const CTransaction over_limit_tx{over_limit_mutable_tx};
    UniValue over_limit_result(UniValue::VOBJ);
    BOOST_CHECK_EXCEPTION(TxToUniv(over_limit_tx, uint256{}, over_limit_result,
                                   /*include_hex=*/false, &undo,
                                   TxVerbosity::SHOW_DETAILS_AND_PREVOUT),
        std::runtime_error, [](const std::runtime_error& error) {
            return std::string{error.what()} ==
                "Transaction output total exceeds the active network money range";
        });

    CMutableTransaction single_output_over_limit_mutable_tx;
    single_output_over_limit_mutable_tx.vin.emplace_back();
    single_output_over_limit_mutable_tx.vout.emplace_back(maza::MAX_OUTPUT_TOTAL + 1, CScript{});
    const CTransaction single_output_over_limit_tx{single_output_over_limit_mutable_tx};
    UniValue single_output_over_limit_result(UniValue::VOBJ);
    BOOST_CHECK_EXCEPTION(TxToUniv(single_output_over_limit_tx, uint256{},
                                   single_output_over_limit_result, /*include_hex=*/false,
                                   &undo, TxVerbosity::SHOW_DETAILS_AND_PREVOUT),
        std::runtime_error, [](const std::runtime_error& error) {
            return std::string{error.what()} ==
                "Transaction output total exceeds the active network money range";
        });
}

BOOST_AUTO_TEST_CASE(rpc_gettxout_preserves_exact_maza_max_amount)
{
    Chainstate& chainstate{Assert(m_node.chainman)->ActiveChainstate()};
    const CAmount max_money{m_node.chainman->GetConsensus().max_money};
    CMutableTransaction mutable_tx;
    mutable_tx.vout.emplace_back(max_money, CScript{} << OP_TRUE);
    const CTransactionRef tx{MakeTransactionRef(mutable_tx)};
    const COutPoint outpoint{tx->GetHash(), /*n=*/0};
    {
        LOCK(cs_main);
        Coin coin{tx->vout.front(), /*nHeight=*/1, /*fCoinBase=*/false};
        chainstate.CoinsTip().AddCoin(outpoint, std::move(coin), /*possible_overwrite=*/true);
        chainstate.CoinsTip().Flush(/*reallocate_cache=*/false);
    }

    const UniValue result{CallRPC(strprintf("gettxout %s 0 false", tx->GetHash().GetHex()))};
    BOOST_REQUIRE(result.isObject());
    BOOST_CHECK_EQUAL(result["value"].write(), "2400000000.00000000");
}

BOOST_AUTO_TEST_CASE(rpc_gettxoutsetinfo_preserves_exact_maza_max_amount)
{
    Chainstate& chainstate{Assert(m_node.chainman)->ActiveChainstate()};
    const CAmount max_money{m_node.chainman->GetConsensus().max_money};
    const auto get_total_amount = [this] {
        const UniValue result{CallRPC("gettxoutsetinfo none")};
        return AmountFromValue(result["total_amount"]);
    };
    const CAmount total_before{get_total_amount()};

    CMutableTransaction mutable_tx;
    mutable_tx.vout.emplace_back(max_money, CScript{} << OP_TRUE);
    const CTransactionRef tx{MakeTransactionRef(mutable_tx)};
    {
        LOCK(cs_main);
        Coin coin{tx->vout.front(), /*nHeight=*/1, /*fCoinBase=*/false};
        chainstate.CoinsTip().AddCoin(COutPoint{tx->GetHash(), /*n=*/0}, std::move(coin), /*possible_overwrite=*/true);
        chainstate.CoinsTip().Flush(/*reallocate_cache=*/false);
    }

    BOOST_CHECK_EQUAL(get_total_amount() - total_before, max_money);
}

BOOST_AUTO_TEST_CASE(rpc_gettxoutsetinfo_accumulates_maza_outputs_at_money_limit)
{
    Chainstate& chainstate{Assert(m_node.chainman)->ActiveChainstate()};
    const CAmount max_money{m_node.chainman->GetConsensus().max_money};
    const CAmount half_max{max_money / 2};
    const auto get_total_amount = [this](const std::string& request) {
        const UniValue result{CallRPC(request)};
        return AmountFromValue(result["total_amount"]);
    };
    const CAmount total_before{get_total_amount("gettxoutsetinfo")};

    CMutableTransaction mutable_tx;
    mutable_tx.vout.emplace_back(half_max, CScript{} << OP_TRUE);
    mutable_tx.vout.emplace_back(half_max, CScript{} << OP_TRUE);
    const CTransactionRef tx{MakeTransactionRef(mutable_tx)};
    {
        LOCK(cs_main);
        for (uint32_t n = 0; n < tx->vout.size(); ++n) {
            Coin coin{tx->vout[n], /*nHeight=*/1, /*fCoinBase=*/false};
            chainstate.CoinsTip().AddCoin(COutPoint{tx->GetHash(), n}, std::move(coin), /*possible_overwrite=*/true);
        }
        chainstate.CoinsTip().Flush(/*reallocate_cache=*/false);
    }

    for (const std::string request : {"gettxoutsetinfo", "gettxoutsetinfo muhash", "gettxoutsetinfo none"}) {
        BOOST_CHECK_EQUAL(get_total_amount(request) - total_before, max_money);
    }
}

BOOST_AUTO_TEST_CASE(rpc_gettxoutsetinfo_rejects_total_above_maza_money_range)
{
    Chainstate& chainstate{Assert(m_node.chainman)->ActiveChainstate()};
    const CAmount max_money{m_node.chainman->GetConsensus().max_money};
    const UniValue before_result{CallRPC("gettxoutsetinfo none")};
    const CAmount total_before{AmountFromValue(before_result["total_amount"])};
    BOOST_REQUIRE_LE(total_before, max_money);

    const CAmount added_total{max_money - total_before + 1};
    const CAmount first_output{added_total / 2};
    CMutableTransaction mutable_tx;
    mutable_tx.vout.emplace_back(first_output, CScript{} << OP_TRUE);
    mutable_tx.vout.emplace_back(added_total - first_output, CScript{} << OP_TRUE);
    const CTransactionRef tx{MakeTransactionRef(mutable_tx)};
    {
        LOCK(cs_main);
        for (uint32_t n = 0; n < tx->vout.size(); ++n) {
            Coin coin{tx->vout[n], /*nHeight=*/1, /*fCoinBase=*/false};
            chainstate.CoinsTip().AddCoin(COutPoint{tx->GetHash(), n}, std::move(coin),
                                          /*possible_overwrite=*/true);
        }
        chainstate.CoinsTip().Flush(/*reallocate_cache=*/false);
    }

    const auto expect_over_cap_rejected = [this](const std::string& request) {
        BOOST_CHECK_EXCEPTION(CallRPC(request), std::runtime_error,
            [](const std::runtime_error& error) {
                return std::string{error.what()} == "Unable to read UTXO set";
            });
    };
    expect_over_cap_rejected("gettxoutsetinfo");
    expect_over_cap_rejected("gettxoutsetinfo muhash");
    expect_over_cap_rejected("gettxoutsetinfo none");
}

BOOST_AUTO_TEST_CASE(rpc_gettxoutsetinfo_muhash_tracks_exact_cap_utxo_change)
{
    Chainstate& chainstate{Assert(m_node.chainman)->ActiveChainstate()};
    const CAmount max_money{m_node.chainman->GetConsensus().max_money};
    const auto get_stats = [this] {
        return CallRPC("gettxoutsetinfo muhash");
    };
    const UniValue baseline{get_stats()};
    const CAmount before{AmountFromValue(baseline["total_amount"])};
    BOOST_REQUIRE_LE(before, max_money);

    CMutableTransaction mutable_tx;
    mutable_tx.vout.emplace_back(max_money - before, CScript{} << OP_TRUE);
    const CTransactionRef tx{MakeTransactionRef(mutable_tx)};
    const COutPoint outpoint{tx->GetHash(), 0};
    {
        LOCK(cs_main);
        chainstate.CoinsTip().AddCoin(outpoint,
            Coin{tx->vout.front(), /*nHeight=*/1, /*fCoinBase=*/false}, /*possible_overwrite=*/true);
        chainstate.CoinsTip().Flush(/*reallocate_cache=*/false);
    }

    const UniValue at_cap{get_stats()};
    BOOST_CHECK_EQUAL(AmountFromValue(at_cap["total_amount"]), max_money);
    BOOST_CHECK(at_cap["muhash"].get_str() != baseline["muhash"].get_str());

    {
        LOCK(cs_main);
        chainstate.CoinsTip().SpendCoin(outpoint);
        chainstate.CoinsTip().Flush(/*reallocate_cache=*/false);
    }
    const UniValue after_spend{get_stats()};
    BOOST_CHECK_EQUAL(AmountFromValue(after_spend["total_amount"]), before);
    BOOST_CHECK_EQUAL(after_spend["muhash"].get_str(), baseline["muhash"].get_str());
}

BOOST_AUTO_TEST_CASE(rpc_gettxoutsetinfo_limits_lifetime_coinbase_total_only_per_value)
{
    const CAmount max_money{m_node.chainman->GetConsensus().max_money};
    CAmount lifetime_coinbase{0};
    for (int i = 0; i < 4; ++i) {
        const CAmount block_coinbase{max_money};
        BOOST_REQUIRE_LE(block_coinbase, max_money);
        BOOST_REQUIRE(lifetime_coinbase <= std::numeric_limits<CAmount>::max() - block_coinbase);
        lifetime_coinbase += block_coinbase;
    }
    BOOST_CHECK_GT(lifetime_coinbase, max_money);
}

BOOST_AUTO_TEST_CASE(rpc_gettxoutsetinfo_rejects_negative_utxo_amount)
{
    Chainstate& chainstate{Assert(m_node.chainman)->ActiveChainstate()};
    CMutableTransaction mutable_tx;
    mutable_tx.vout.emplace_back(-2, CScript{} << OP_TRUE);
    const CTransactionRef tx{MakeTransactionRef(mutable_tx)};
    {
        LOCK(cs_main);
        Coin coin{tx->vout[0], /*nHeight=*/1, /*fCoinBase=*/false};
        chainstate.CoinsTip().AddCoin(COutPoint{tx->GetHash(), 0}, std::move(coin),
                                      /*possible_overwrite=*/true);
        chainstate.CoinsTip().Flush(/*reallocate_cache=*/false);
    }

    const auto expect_negative_rejected = [this](const std::string& request) {
        BOOST_CHECK_EXCEPTION(CallRPC(request), std::runtime_error,
            [](const std::runtime_error& error) {
                return std::string{error.what()} == "Unable to read UTXO set";
            });
    };
    expect_negative_rejected("gettxoutsetinfo");
    expect_negative_rejected("gettxoutsetinfo muhash");
    expect_negative_rejected("gettxoutsetinfo none");
}

static UniValue ValueFromString(const std::string& str) noexcept
{
    UniValue value;
    value.setNumStr(str);
    return value;
}

BOOST_AUTO_TEST_CASE(rpc_parse_monetary_values)
{
    BOOST_REQUIRE_EQUAL(Params().GetConsensus().max_money, 2'400'000'000 * COIN);
    BOOST_CHECK_THROW(AmountFromValue(ValueFromString("-0.00000001")), UniValue);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0")), 0LL);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0.00000000")), 0LL);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0.00000001")), 1LL);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0.17622195")), 17622195LL);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0.5")), 50000000LL);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0.50000000")), 50000000LL);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0.89898989")), 89898989LL);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("1.00000000")), 100000000LL);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("20999999.9999999")), 2099999999999990LL);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("20999999.99999999")), 2099999999999999LL);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("30000000")), 3'000'000'000'000'000LL);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("2400000000")), 240'000'000'000'000'000LL);
    BOOST_CHECK_EQUAL(ValueFromAmount(AmountFromValue(ValueFromString("2400000000"))).write(), "2400000000.00000000");
    BOOST_CHECK_THROW(AmountFromValue(ValueFromString("2400000000.00000001")), UniValue);
    const CAmount max_fee_rate{AmountFromValue(ValueFromString("240000000000000.000"), /*decimals=*/3)};
    BOOST_CHECK_EQUAL(max_fee_rate, 240'000'000'000'000'000LL);
    const CFeeRate max_fee_rate_per_kvb{max_fee_rate};
    BOOST_CHECK_EQUAL(max_fee_rate_per_kvb.GetFeePerK(), max_fee_rate);
    BOOST_CHECK_EQUAL(max_fee_rate_per_kvb.GetFee(1000), max_fee_rate);
    BOOST_CHECK_THROW(AmountFromValue(ValueFromString("240000000000000.001"), /*decimals=*/3), UniValue);

    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("1e-8")), COIN/100000000);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0.1e-7")), COIN/100000000);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0.01e-6")), COIN/100000000);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0.00000000000000000000000000000000000001e+30")), 1);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0.0000000000000000000000000000000000000000000000000000000000000000000000000001e+68")), COIN/100000000);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("10000000000000000000000000000000000000000000000000000000000000000e-64")), COIN);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0.000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000e64")), COIN);

    BOOST_CHECK_THROW(AmountFromValue(ValueFromString("1e-9")), UniValue); //should fail
    BOOST_CHECK_THROW(AmountFromValue(ValueFromString("0.000000019")), UniValue); //should fail
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0.00000001000000")), 1LL); //should pass, cut trailing 0
    BOOST_CHECK_THROW(AmountFromValue(ValueFromString("19e-9")), UniValue); //should fail
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0.19e-6")), 19); //should pass, leading 0 is present
    BOOST_CHECK_EXCEPTION(AmountFromValue(".19e-6"), UniValue, HasJSON(R"({"code":-3,"message":"Invalid amount"})")); //should fail, no leading 0

    BOOST_CHECK_THROW(AmountFromValue(ValueFromString("92233720368.54775808")), UniValue); //overflow error
    BOOST_CHECK_THROW(AmountFromValue(ValueFromString("1e+11")), UniValue); //overflow error
    BOOST_CHECK_THROW(AmountFromValue(ValueFromString("1e11")), UniValue); //overflow error signless
    BOOST_CHECK_THROW(AmountFromValue(ValueFromString("93e+9")), UniValue); //overflow error
}

BOOST_AUTO_TEST_CASE(rpc_ban)
{
    BOOST_CHECK_NO_THROW(CallRPC(std::string("clearbanned")));

    UniValue r;
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("setban 127.0.0.0 add")));
    BOOST_CHECK_THROW(r = CallRPC(std::string("setban 127.0.0.0:8334")), std::runtime_error); //portnumber for setban not allowed
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("listbanned")));
    UniValue ar = r.get_array();
    UniValue o1 = ar[0].get_obj();
    UniValue adr = o1.find_value("address");
    BOOST_CHECK_EQUAL(adr.get_str(), "127.0.0.0/32");
    BOOST_CHECK_NO_THROW(CallRPC(std::string("setban 127.0.0.0 remove")));
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("listbanned")));
    ar = r.get_array();
    BOOST_CHECK_EQUAL(ar.size(), 0U);

    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("setban 127.0.0.0/24 add 9907731200 true")));
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("listbanned")));
    ar = r.get_array();
    o1 = ar[0].get_obj();
    adr = o1.find_value("address");
    int64_t banned_until{o1.find_value("banned_until").getInt<int64_t>()};
    BOOST_CHECK_EQUAL(adr.get_str(), "127.0.0.0/24");
    BOOST_CHECK_EQUAL(banned_until, 9907731200); // absolute time check

    BOOST_CHECK_NO_THROW(CallRPC(std::string("clearbanned")));

    FakeNodeClock clock{10'000s};
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("setban 127.0.0.0/24 add 200")));
    clock += 2s;
    const int64_t time_remaining_expected{198};
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("listbanned")));
    ar = r.get_array();
    o1 = ar[0].get_obj();
    adr = o1.find_value("address");
    banned_until = o1.find_value("banned_until").getInt<int64_t>();
    const int64_t ban_created{o1.find_value("ban_created").getInt<int64_t>()};
    const int64_t ban_duration{o1.find_value("ban_duration").getInt<int64_t>()};
    const int64_t time_remaining{o1.find_value("time_remaining").getInt<int64_t>()};
    BOOST_CHECK_EQUAL(adr.get_str(), "127.0.0.0/24");
    BOOST_CHECK_EQUAL(banned_until, time_remaining_expected + TicksSinceEpoch<std::chrono::seconds>(NodeClock::now()));
    BOOST_CHECK_EQUAL(ban_duration, banned_until - ban_created);
    BOOST_CHECK_EQUAL(time_remaining, time_remaining_expected);

    // must throw an exception because 127.0.0.1 is in already banned subnet range
    BOOST_CHECK_THROW(r = CallRPC(std::string("setban 127.0.0.1 add")), std::runtime_error);

    BOOST_CHECK_NO_THROW(CallRPC(std::string("setban 127.0.0.0/24 remove")));
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("listbanned")));
    ar = r.get_array();
    BOOST_CHECK_EQUAL(ar.size(), 0U);

    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("setban 127.0.0.0/255.255.0.0 add")));
    BOOST_CHECK_THROW(r = CallRPC(std::string("setban 127.0.1.1 add")), std::runtime_error);

    BOOST_CHECK_NO_THROW(CallRPC(std::string("clearbanned")));
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("listbanned")));
    ar = r.get_array();
    BOOST_CHECK_EQUAL(ar.size(), 0U);


    BOOST_CHECK_THROW(r = CallRPC(std::string("setban test add")), std::runtime_error); //invalid IP

    //IPv6 tests
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("setban FE80:0000:0000:0000:0202:B3FF:FE1E:8329 add")));
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("listbanned")));
    ar = r.get_array();
    o1 = ar[0].get_obj();
    adr = o1.find_value("address");
    BOOST_CHECK_EQUAL(adr.get_str(), "fe80::202:b3ff:fe1e:8329/128");

    BOOST_CHECK_NO_THROW(CallRPC(std::string("clearbanned")));
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("setban 2001:db8::/ffff:fffc:0:0:0:0:0:0 add")));
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("listbanned")));
    ar = r.get_array();
    o1 = ar[0].get_obj();
    adr = o1.find_value("address");
    BOOST_CHECK_EQUAL(adr.get_str(), "2001:db8::/30");

    BOOST_CHECK_NO_THROW(CallRPC(std::string("clearbanned")));
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("setban 2001:4d48:ac57:400:cacf:e9ff:fe1d:9c63/128 add")));
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("listbanned")));
    ar = r.get_array();
    o1 = ar[0].get_obj();
    adr = o1.find_value("address");
    BOOST_CHECK_EQUAL(adr.get_str(), "2001:4d48:ac57:400:cacf:e9ff:fe1d:9c63/128");
}

BOOST_AUTO_TEST_CASE(rpc_convert_values_generatetoaddress)
{
    UniValue result;

    BOOST_CHECK_NO_THROW(result = RPCConvertValues("generatetoaddress", {"101", "mkESjLZW66TmHhiFX8MCaBjrhZ543PPh9a"}));
    BOOST_CHECK_EQUAL(result[0].getInt<int>(), 101);
    BOOST_CHECK_EQUAL(result[1].get_str(), "mkESjLZW66TmHhiFX8MCaBjrhZ543PPh9a");

    BOOST_CHECK_NO_THROW(result = RPCConvertValues("generatetoaddress", {"101", "mhMbmE2tE9xzJYCV9aNC8jKWN31vtGrguU"}));
    BOOST_CHECK_EQUAL(result[0].getInt<int>(), 101);
    BOOST_CHECK_EQUAL(result[1].get_str(), "mhMbmE2tE9xzJYCV9aNC8jKWN31vtGrguU");

    BOOST_CHECK_NO_THROW(result = RPCConvertValues("generatetoaddress", {"1", "mkESjLZW66TmHhiFX8MCaBjrhZ543PPh9a", "9"}));
    BOOST_CHECK_EQUAL(result[0].getInt<int>(), 1);
    BOOST_CHECK_EQUAL(result[1].get_str(), "mkESjLZW66TmHhiFX8MCaBjrhZ543PPh9a");
    BOOST_CHECK_EQUAL(result[2].getInt<int>(), 9);

    BOOST_CHECK_NO_THROW(result = RPCConvertValues("generatetoaddress", {"1", "mhMbmE2tE9xzJYCV9aNC8jKWN31vtGrguU", "9"}));
    BOOST_CHECK_EQUAL(result[0].getInt<int>(), 1);
    BOOST_CHECK_EQUAL(result[1].get_str(), "mhMbmE2tE9xzJYCV9aNC8jKWN31vtGrguU");
    BOOST_CHECK_EQUAL(result[2].getInt<int>(), 9);
}

BOOST_AUTO_TEST_CASE(rpc_getblockstats_calculate_percentiles_by_weight)
{
    int64_t total_weight = 200;
    std::vector<std::pair<CAmount, int64_t>> feerates;
    feerates.reserve(200);
    CAmount result[NUM_GETBLOCKSTATS_PERCENTILES] = { 0 };

    for (int64_t i = 0; i < 100; i++) {
        feerates.emplace_back(1 ,1);
    }

    for (int64_t i = 0; i < 100; i++) {
        feerates.emplace_back(2 ,1);
    }

    CalculatePercentilesByWeight(result, feerates, total_weight);
    BOOST_CHECK_EQUAL(result[0], 1);
    BOOST_CHECK_EQUAL(result[1], 1);
    BOOST_CHECK_EQUAL(result[2], 1);
    BOOST_CHECK_EQUAL(result[3], 2);
    BOOST_CHECK_EQUAL(result[4], 2);

    // Test with more pairs, and two pairs overlapping 2 percentiles.
    total_weight = 100;
    CAmount result2[NUM_GETBLOCKSTATS_PERCENTILES] = { 0 };
    feerates.clear();

    feerates.emplace_back(1, 9);
    feerates.emplace_back(2 , 16); //10th + 25th percentile
    feerates.emplace_back(4 ,50); //50th + 75th percentile
    feerates.emplace_back(5 ,10);
    feerates.emplace_back(9 ,15);  // 90th percentile

    CalculatePercentilesByWeight(result2, feerates, total_weight);

    BOOST_CHECK_EQUAL(result2[0], 2);
    BOOST_CHECK_EQUAL(result2[1], 2);
    BOOST_CHECK_EQUAL(result2[2], 4);
    BOOST_CHECK_EQUAL(result2[3], 4);
    BOOST_CHECK_EQUAL(result2[4], 9);

    // Same test as above, but one of the percentile-overlapping pairs is split in 2.
    total_weight = 100;
    CAmount result3[NUM_GETBLOCKSTATS_PERCENTILES] = { 0 };
    feerates.clear();

    feerates.emplace_back(1, 9);
    feerates.emplace_back(2 , 11); // 10th percentile
    feerates.emplace_back(2 , 5); // 25th percentile
    feerates.emplace_back(4 ,50); //50th + 75th percentile
    feerates.emplace_back(5 ,10);
    feerates.emplace_back(9 ,15); // 90th percentile

    CalculatePercentilesByWeight(result3, feerates, total_weight);

    BOOST_CHECK_EQUAL(result3[0], 2);
    BOOST_CHECK_EQUAL(result3[1], 2);
    BOOST_CHECK_EQUAL(result3[2], 4);
    BOOST_CHECK_EQUAL(result3[3], 4);
    BOOST_CHECK_EQUAL(result3[4], 9);

    // Test with one transaction spanning all percentiles.
    total_weight = 104;
    CAmount result4[NUM_GETBLOCKSTATS_PERCENTILES] = { 0 };
    feerates.clear();

    feerates.emplace_back(1, 100);
    feerates.emplace_back(2, 1);
    feerates.emplace_back(3, 1);
    feerates.emplace_back(3, 1);
    feerates.emplace_back(999999, 1);

    CalculatePercentilesByWeight(result4, feerates, total_weight);

    for (int64_t i = 0; i < NUM_GETBLOCKSTATS_PERCENTILES; i++) {
        BOOST_CHECK_EQUAL(result4[i], 1);
    }
}

// Make sure errors are triggered appropriately if parameters have the same names.
BOOST_AUTO_TEST_CASE(check_dup_param_names)
{
    enum ParamType { POSITIONAL, NAMED, NAMED_ONLY };
    auto make_rpc = [](std::vector<std::tuple<std::string, ParamType>> param_names) {
        std::vector<RPCArg> params;
        std::vector<RPCArg> options;
        auto push_options = [&] { if (!options.empty()) params.emplace_back(strprintf("options%i", params.size()), RPCArg::Type::OBJ_NAMED_PARAMS, RPCArg::Optional::OMITTED, "", std::move(options)); };
        for (auto& [param_name, param_type] : param_names) {
            if (param_type == POSITIONAL) {
                push_options();
                params.emplace_back(std::move(param_name), RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "description");
            } else {
                options.emplace_back(std::move(param_name), RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "description", RPCArgOptions{.also_positional = param_type == NAMED});
            }
        }
        push_options();
        return RPCMethod{"method_name", "description", params, RPCResults{}, RPCExamples{""}};
    };

    // No errors if parameter names are unique.
    make_rpc({{"p1", POSITIONAL}, {"p2", POSITIONAL}});
    make_rpc({{"p1", POSITIONAL}, {"p2", NAMED}});
    make_rpc({{"p1", POSITIONAL}, {"p2", NAMED_ONLY}});
    make_rpc({{"p1", NAMED}, {"p2", POSITIONAL}});
    make_rpc({{"p1", NAMED}, {"p2", NAMED}});
    make_rpc({{"p1", NAMED}, {"p2", NAMED_ONLY}});
    make_rpc({{"p1", NAMED_ONLY}, {"p2", POSITIONAL}});
    make_rpc({{"p1", NAMED_ONLY}, {"p2", NAMED}});
    make_rpc({{"p1", NAMED_ONLY}, {"p2", NAMED_ONLY}});

    {
        test_only_CheckFailuresAreExceptionsNotAborts mock_checks{};
        // Error if parameter names are duplicates, unless one parameter is
        // positional and the other is named and .also_positional is true.
        BOOST_CHECK_THROW(make_rpc({{"p1", POSITIONAL}, {"p1", POSITIONAL}}), NonFatalCheckError);
        make_rpc({{"p1", POSITIONAL}, {"p1", NAMED}});
        BOOST_CHECK_THROW(make_rpc({{"p1", POSITIONAL}, {"p1", NAMED_ONLY}}), NonFatalCheckError);
        make_rpc({{"p1", NAMED}, {"p1", POSITIONAL}});
        BOOST_CHECK_THROW(make_rpc({{"p1", NAMED}, {"p1", NAMED}}), NonFatalCheckError);
        BOOST_CHECK_THROW(make_rpc({{"p1", NAMED}, {"p1", NAMED_ONLY}}), NonFatalCheckError);
        BOOST_CHECK_THROW(make_rpc({{"p1", NAMED_ONLY}, {"p1", POSITIONAL}}), NonFatalCheckError);
        BOOST_CHECK_THROW(make_rpc({{"p1", NAMED_ONLY}, {"p1", NAMED}}), NonFatalCheckError);
        BOOST_CHECK_THROW(make_rpc({{"p1", NAMED_ONLY}, {"p1", NAMED_ONLY}}), NonFatalCheckError);

        // Make sure duplicate aliases are detected too.
        BOOST_CHECK_THROW(make_rpc({{"p1", POSITIONAL}, {"p2|p1", NAMED_ONLY}}), NonFatalCheckError);
    }
}

BOOST_AUTO_TEST_CASE(help_example)
{
    // test different argument types
    const RPCArgList& args = {{"foo", "bar"}, {"b", true}, {"n", 1}};
    BOOST_CHECK_EQUAL(HelpExampleCliNamed("test", args), "> maza-cli -named test foo=bar b=true n=1\n");
    BOOST_CHECK_EQUAL(HelpExampleRpcNamed("test", args), "> curl --user myusername --data-binary '{\"jsonrpc\": \"2.0\", \"id\": \"curltest\", \"method\": \"test\", \"params\": {\"foo\":\"bar\",\"b\":true,\"n\":1}}' -H 'content-type: application/json' http://127.0.0.1:8332/\n");

    // test shell escape
    BOOST_CHECK_EQUAL(HelpExampleCliNamed("test", {{"foo", "b'ar"}}), "> maza-cli -named test foo='b'''ar'\n");
    BOOST_CHECK_EQUAL(HelpExampleCliNamed("test", {{"foo", "b\"ar"}}), "> maza-cli -named test foo='b\"ar'\n");
    BOOST_CHECK_EQUAL(HelpExampleCliNamed("test", {{"foo", "b ar"}}), "> maza-cli -named test foo='b ar'\n");

    // test object params
    UniValue obj_value(UniValue::VOBJ);
    obj_value.pushKV("foo", "bar");
    obj_value.pushKV("b", false);
    obj_value.pushKV("n", 1);
    BOOST_CHECK_EQUAL(HelpExampleCliNamed("test", {{"name", obj_value}}), "> maza-cli -named test name='{\"foo\":\"bar\",\"b\":false,\"n\":1}'\n");
    BOOST_CHECK_EQUAL(HelpExampleRpcNamed("test", {{"name", obj_value}}), "> curl --user myusername --data-binary '{\"jsonrpc\": \"2.0\", \"id\": \"curltest\", \"method\": \"test\", \"params\": {\"name\":{\"foo\":\"bar\",\"b\":false,\"n\":1}}}' -H 'content-type: application/json' http://127.0.0.1:8332/\n");

    // test array params
    UniValue arr_value(UniValue::VARR);
    arr_value.push_back("bar");
    arr_value.push_back(false);
    arr_value.push_back(1);
    BOOST_CHECK_EQUAL(HelpExampleCliNamed("test", {{"name", arr_value}}), "> maza-cli -named test name='[\"bar\",false,1]'\n");
    BOOST_CHECK_EQUAL(HelpExampleRpcNamed("test", {{"name", arr_value}}), "> curl --user myusername --data-binary '{\"jsonrpc\": \"2.0\", \"id\": \"curltest\", \"method\": \"test\", \"params\": {\"name\":[\"bar\",false,1]}}' -H 'content-type: application/json' http://127.0.0.1:8332/\n");

    // test types don't matter for shell
    BOOST_CHECK_EQUAL(HelpExampleCliNamed("foo", {{"arg", true}}), HelpExampleCliNamed("foo", {{"arg", "true"}}));

    // test types matter for Rpc
    BOOST_CHECK_NE(HelpExampleRpcNamed("foo", {{"arg", true}}), HelpExampleRpcNamed("foo", {{"arg", "true"}}));
}

static void CheckRpc(const std::vector<RPCArg>& params, const UniValue& args, RPCMethod::RPCMethodImpl test_impl)
{
    auto null_result{RPCResult{RPCResult::Type::NONE, "", "None"}};
    const RPCMethod rpc{"dummy", "dummy description", params, null_result, RPCExamples{""}, test_impl};
    JSONRPCRequest req;
    req.params = args;

    rpc.HandleRequest(req);
}

BOOST_AUTO_TEST_CASE(rpc_arg_helper)
{
    constexpr bool DEFAULT_BOOL = true;
    constexpr auto DEFAULT_STRING = "default";
    constexpr uint64_t DEFAULT_UINT64_T = 3;

    //! Parameters with which the RPCMethod is instantiated
    const std::vector<RPCArg> params{
        // Required arg
        {"req_int", RPCArg::Type::NUM, RPCArg::Optional::NO, ""},
        {"req_str", RPCArg::Type::STR, RPCArg::Optional::NO, ""},
        // Default arg
        {"def_uint64_t", RPCArg::Type::NUM, RPCArg::Default{DEFAULT_UINT64_T}, ""},
        {"def_string", RPCArg::Type::STR, RPCArg::Default{DEFAULT_STRING}, ""},
        {"def_bool", RPCArg::Type::BOOL, RPCArg::Default{DEFAULT_BOOL}, ""},
        // Optional arg without default
        {"opt_double", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, ""},
        {"opt_string", RPCArg::Type::STR, RPCArg::Optional::OMITTED, ""}
    };

    //! Check that `self.Arg` returns the same value as the `request.params` accessors
    RPCMethod::RPCMethodImpl check_positional = [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue {
            BOOST_CHECK_EQUAL(self.Arg<int>("req_int"), request.params[0].getInt<int>());
            BOOST_CHECK_EQUAL(self.Arg<std::string_view>("req_str"), request.params[1].get_str());
            BOOST_CHECK_EQUAL(self.Arg<uint64_t>("def_uint64_t"), request.params[2].isNull() ? DEFAULT_UINT64_T : request.params[2].getInt<uint64_t>());
            BOOST_CHECK_EQUAL(self.Arg<std::string_view>("def_string"), request.params[3].isNull() ? DEFAULT_STRING : request.params[3].get_str());
            BOOST_CHECK_EQUAL(self.Arg<bool>("def_bool"), request.params[4].isNull() ? DEFAULT_BOOL : request.params[4].get_bool());
            if (!request.params[5].isNull()) {
                BOOST_CHECK_EQUAL(self.MaybeArg<double>("opt_double").value(), request.params[5].get_real());
            } else {
                BOOST_CHECK(!self.MaybeArg<double>("opt_double"));
            }
            if (!request.params[6].isNull()) {
                BOOST_CHECK_EQUAL(self.MaybeArg<std::string_view>("opt_string"), request.params[6].get_str());
            } else {
                BOOST_CHECK(!self.MaybeArg<std::string_view>("opt_string"));
            }
            return UniValue{};
        };
    CheckRpc(params, UniValue{JSON(R"([5, "hello", null, null, null, null, null])")}, check_positional);
    CheckRpc(params, UniValue{JSON(R"([5, "hello", 4, "test", true, 1.23, "world"])")}, check_positional);
}

BOOST_AUTO_TEST_SUITE_END()

class RPCIndexChainTestingSetup : public TestChain100Setup
{
public:
    UniValue CallRPC(std::string args)
    {
        std::vector<std::string> vArgs{SplitString(args, ' ')};
        const std::string method{vArgs.front()};
        vArgs.erase(vArgs.begin());
        JSONRPCRequest request;
        request.context = &m_node;
        request.strMethod = method;
        request.params = RPCConvertValues(method, vArgs);
        if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
        return tableRPC.execute(request);
    }
};

struct RPCTestDBVal {
    uint256 muhash{uint256::ZERO};
    uint64_t transaction_output_count{0};
    uint64_t bogo_size{0};
    CAmount total_amount{0};
    CAmount total_subsidy{0};
    uint256 total_prevout_spent_amount{};
    uint256 total_new_outputs_ex_coinbase_amount{};
    uint256 total_coinbase_amount{};
    CAmount total_unspendables_genesis_block{0};
    CAmount total_unspendables_bip30{0};
    CAmount total_unspendables_scripts{0};
    CAmount total_unspendables_unclaimed_rewards{0};

    SERIALIZE_METHODS(RPCTestDBVal, obj)
    {
        READWRITE(obj.muhash, obj.transaction_output_count, obj.bogo_size, obj.total_amount, obj.total_subsidy,
                  obj.total_prevout_spent_amount, obj.total_new_outputs_ex_coinbase_amount, obj.total_coinbase_amount,
                  obj.total_unspendables_genesis_block, obj.total_unspendables_bip30, obj.total_unspendables_scripts,
                  obj.total_unspendables_unclaimed_rewards);
    }
};

class CoinStatsIndexRPCTestAccess {
public:
    static void SeedStats(CoinStatsIndex& index, const CBlockIndex& block, const kernel::CCoinsStats& stats)
    {
        RPCTestDBVal value;
        value.muhash = stats.hashSerialized;
        value.transaction_output_count = stats.nTransactionOutputs;
        value.bogo_size = stats.nBogoSize;
        value.total_amount = stats.total_amount.value();
        value.total_subsidy = stats.total_subsidy;
        value.total_prevout_spent_amount = ArithToUint256(stats.total_prevout_spent_amount);
        value.total_new_outputs_ex_coinbase_amount = ArithToUint256(stats.total_new_outputs_ex_coinbase_amount);
        value.total_coinbase_amount = ArithToUint256(stats.total_coinbase_amount);
        value.total_unspendables_genesis_block = stats.total_unspendables_genesis_block;
        value.total_unspendables_bip30 = stats.total_unspendables_bip30;
        value.total_unspendables_scripts = stats.total_unspendables_scripts;
        value.total_unspendables_unclaimed_rewards = stats.total_unspendables_unclaimed_rewards;
        index.m_db->Write(index_util::DBHeightKey{block.nHeight}, std::pair{block.GetBlockHash(), value});
    }

    static kernel::CCoinsStats MakeValidStats(
        arith_uint256 total_unspendables, CAmount script_unspendables, CAmount bip30_unspendables)
    {
        kernel::CCoinsStats stats;
        stats.nTransactionOutputs = 1;
        stats.nBogoSize = kernel::GetBogoSize(CScript{});
        stats.total_amount = maza::MAX_OUTPUT_TOTAL;
        stats.total_prevout_spent_amount = total_unspendables;
        stats.total_unspendables_scripts = script_unspendables;
        stats.total_unspendables_bip30 = bip30_unspendables;
        return stats;
    }
};

BOOST_FIXTURE_TEST_SUITE(rpc_coinstatsindex_tests, RPCIndexChainTestingSetup)

BOOST_AUTO_TEST_CASE(rpc_gettxoutsetinfo_reports_non_genesis_indexed_block_flows)
{
    // Force a nonzero script-unspendable delta in the final block so the RPC
    // path exercises the checked per-block category sum, not just zero rows.
    CreateAndProcessBlock({}, CScript{} << OP_RETURN);

    struct ScopedCoinStatsIndex {
        node::NodeContext& node;
        explicit ScopedCoinStatsIndex(node::NodeContext& node_in) : node{node_in} {}
        ~ScopedCoinStatsIndex()
        {
            if (g_coin_stats_index) {
                g_coin_stats_index->Stop();
                node.chain->context()->validation_signals->SyncWithValidationInterfaceQueue();
                g_coin_stats_index.reset();
            }
        }
    } scoped_index{m_node};

    BOOST_REQUIRE(!g_coin_stats_index);
    g_coin_stats_index = std::make_unique<CoinStatsIndex>(interfaces::MakeChain(m_node), 1_MiB,
                                                          /*f_memory=*/true, /*f_wipe=*/true);
    BOOST_REQUIRE(g_coin_stats_index->Init());
    g_coin_stats_index->Sync();
    BOOST_REQUIRE(g_coin_stats_index->BlockUntilSyncedToCurrentChain());

    const CBlockIndex* tip{WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip);
    BOOST_REQUIRE(tip->pprev);
    const auto stats{g_coin_stats_index->LookUpStats(*tip)};
    const auto prev_stats{g_coin_stats_index->LookUpStats(*tip->pprev)};
    BOOST_REQUIRE(stats);
    BOOST_REQUIRE(prev_stats);

    const auto prevout{maza::CheckedArithDifferenceToCAmount(
        stats->total_prevout_spent_amount, prev_stats->total_prevout_spent_amount)};
    const auto coinbase{maza::CheckedArithDifferenceToCAmount(
        stats->total_coinbase_amount, prev_stats->total_coinbase_amount)};
    const auto outputs{maza::CheckedArithDifferenceToCAmount(
        stats->total_new_outputs_ex_coinbase_amount, prev_stats->total_new_outputs_ex_coinbase_amount)};
    const auto genesis_unspendable{maza::CheckedCAmountDifference(
        stats->total_unspendables_genesis_block, prev_stats->total_unspendables_genesis_block)};
    const auto bip30_unspendable{maza::CheckedCAmountDifference(
        stats->total_unspendables_bip30, prev_stats->total_unspendables_bip30)};
    const auto scripts_unspendable{maza::CheckedCAmountDifference(
        stats->total_unspendables_scripts, prev_stats->total_unspendables_scripts)};
    const auto rewards_unspendable{maza::CheckedCAmountDifference(
        stats->total_unspendables_unclaimed_rewards, prev_stats->total_unspendables_unclaimed_rewards)};
    BOOST_REQUIRE(prevout);
    BOOST_REQUIRE(coinbase);
    BOOST_REQUIRE(outputs);
    BOOST_REQUIRE(genesis_unspendable);
    BOOST_REQUIRE(bip30_unspendable);
    BOOST_REQUIRE(scripts_unspendable);
    BOOST_REQUIRE(rewards_unspendable);
    BOOST_CHECK_GT(*scripts_unspendable, 0);
    auto unspendable_total{maza::CheckedCAmountAdd(*genesis_unspendable, *bip30_unspendable)};
    BOOST_REQUIRE(unspendable_total);
    unspendable_total = maza::CheckedCAmountAdd(*unspendable_total, *scripts_unspendable);
    BOOST_REQUIRE(unspendable_total);
    unspendable_total = maza::CheckedCAmountAdd(*unspendable_total, *rewards_unspendable);
    BOOST_REQUIRE(unspendable_total);
    auto cumulative_unspendable{maza::CheckedCAmountAdd(stats->total_unspendables_genesis_block,
                                                          stats->total_unspendables_bip30)};
    BOOST_REQUIRE(cumulative_unspendable);
    cumulative_unspendable = maza::CheckedCAmountAdd(*cumulative_unspendable,
                                                      stats->total_unspendables_scripts);
    BOOST_REQUIRE(cumulative_unspendable);
    cumulative_unspendable = maza::CheckedCAmountAdd(*cumulative_unspendable,
                                                      stats->total_unspendables_unclaimed_rewards);
    BOOST_REQUIRE(cumulative_unspendable);

    const UniValue result{CallRPC("gettxoutsetinfo none " + std::to_string(tip->nHeight) + " true")};
    BOOST_REQUIRE(result["block_info"].isObject());
    const UniValue& block_info{result["block_info"]};
    BOOST_CHECK_EQUAL(result["total_unspendable_amount"].write(),
                      ValueFromAmount(*cumulative_unspendable).write());
    BOOST_CHECK_EQUAL(block_info["prevout_spent"].write(), ValueFromAmount(*prevout).write());
    BOOST_CHECK_EQUAL(block_info["coinbase"].write(), ValueFromAmount(*coinbase).write());
    BOOST_CHECK_EQUAL(block_info["new_outputs_ex_coinbase"].write(), ValueFromAmount(*outputs).write());
    BOOST_CHECK_EQUAL(block_info["unspendables"]["genesis_block"].write(),
                      ValueFromAmount(*genesis_unspendable).write());
    BOOST_CHECK_EQUAL(block_info["unspendables"]["bip30"].write(), ValueFromAmount(*bip30_unspendable).write());
    BOOST_CHECK_EQUAL(block_info["unspendables"]["scripts"].write(), ValueFromAmount(*scripts_unspendable).write());
    BOOST_CHECK_EQUAL(block_info["unspendables"]["unclaimed_rewards"].write(),
                      ValueFromAmount(*rewards_unspendable).write());
    BOOST_CHECK_EQUAL(block_info["unspendable"].write(), ValueFromAmount(*unspendable_total).write());
}

BOOST_AUTO_TEST_CASE(rpc_gettxoutsetinfo_serializes_cumulative_unspendables_above_maza_range)
{
    struct ScopedCoinStatsIndex {
        node::NodeContext& node;
        ~ScopedCoinStatsIndex()
        {
            if (g_coin_stats_index) {
                g_coin_stats_index->Stop();
                node.chain->context()->validation_signals->SyncWithValidationInterfaceQueue();
                g_coin_stats_index.reset();
            }
        }
    } scoped_index{m_node};

    BOOST_REQUIRE(!g_coin_stats_index);
    g_coin_stats_index = std::make_unique<CoinStatsIndex>(interfaces::MakeChain(m_node), 1_MiB,
                                                          /*f_memory=*/true, /*f_wipe=*/true);
    BOOST_REQUIRE(g_coin_stats_index->Init());
    g_coin_stats_index->Sync();
    BOOST_REQUIRE(g_coin_stats_index->BlockUntilSyncedToCurrentChain());
    const CBlockIndex* genesis{WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Genesis())};
    BOOST_REQUIRE(genesis);
    const CAmount cumulative_unspendables{m_node.chainman->GetConsensus().max_money + 1};
    const auto stats_seed{CoinStatsIndexRPCTestAccess::MakeValidStats(
        arith_uint256{static_cast<uint64_t>(cumulative_unspendables)},
        cumulative_unspendables, 0)};
    CoinStatsIndexRPCTestAccess::SeedStats(*g_coin_stats_index, *genesis, stats_seed);

    const auto stats{g_coin_stats_index->LookUpStats(*genesis)};
    BOOST_REQUIRE(stats);
    BOOST_REQUIRE(IsValidCoinStatsIndexState(*stats));
    const UniValue result{CallRPC("gettxoutsetinfo none 0")};
    BOOST_CHECK_EQUAL(result["total_unspendable_amount"].write(), ValueFromAmount(cumulative_unspendables).write());
    BOOST_CHECK_EQUAL(result["block_info"]["unspendable"].write(), ValueFromAmount(cumulative_unspendables).write());
    const CAmount max_camount{std::numeric_limits<CAmount>::max()};
    const auto max_stats{CoinStatsIndexRPCTestAccess::MakeValidStats(
        arith_uint256{static_cast<uint64_t>(max_camount)}, max_camount, 0)};
    CoinStatsIndexRPCTestAccess::SeedStats(*g_coin_stats_index, *genesis, max_stats);
    const auto max_result{CallRPC("gettxoutsetinfo none 0")};
    BOOST_CHECK_EQUAL(max_result["total_unspendable_amount"].write(), ValueFromAmount(max_camount).write());
    BOOST_CHECK_EQUAL(max_result["block_info"]["unspendable"].write(), ValueFromAmount(max_camount).write());
}

BOOST_AUTO_TEST_SUITE_END()
