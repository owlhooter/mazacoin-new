// Copyright (c) 2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bitcoin-build-config.h> // IWYU pragma: keep

#include <wallet/rpc/wallet.h>

#include <limits>
#include <stdexcept>

#include <coins.h>
#include <consensus/maza_amount.h>
#include <consensus/maza_hive_bct_script.h>
#include <consensus/maza_hive_proof_decode.h>
#include <deploymentstatus.h>

#include <kernel/chainparams.h>
#include <interfaces/chain.h>
#include <interfaces/wallet.h>
#include <node/context.h>
#include <node/coin.h>
#include <rpc/server_util.h>
#include <validation.h>
#include <core_io.h>
#include <key.h>
#include <key_io.h>
#include <rpc/server.h>
#include <rpc/util.h>
#include <sync.h>
#include <univalue.h>
#include <primitives/block.h>
#include <util/bip32.h>
#include <util/overflow.h>
#include <util/strencodings.h>
#include <util/translation.h>
#include <wallet/context.h>
#include <wallet/export.h>
#include <wallet/receive.h>
#include <wallet/rpc/util.h>
#include <wallet/hive_bct_cost.h>
#include <consensus/maza_hive_bee_count.h>
#include <consensus/maza_hive_bct_lookup.h>
#include <wallet/spend.h>
#include <wallet/coincontrol.h>
#include <wallet/wallet.h>
#include <wallet/walletutil.h>

#include <algorithm>
#include <optional>
#include <string_view>
#include <script/solver.h>


namespace wallet {

using node::NodeContext;

util::Result<CAmount> CalculateHiveBctCost(const Consensus::Params::Maza::HiveGate& hive,
                                           int height, int bee_count, bool contribute)
{
    if (bee_count <= 0) return util::Error{Untranslated("bee_count must be positive")};
    if (height < 0) return util::Error{Untranslated("BCT cost is undefined at this height")};
    if (hive.bee_halving_interval <= 0) return util::Error{Untranslated("Invalid Hive halving interval")};
    if (hive.bee_cost_factor <= 0) return util::Error{Untranslated("Invalid Hive cost factor")};
    if (hive.bee_min_cost <= 0) return util::Error{Untranslated("Invalid Hive minimum bee cost")};
    const maza::BeeCostParams cost_params{hive.bee_min_difficulty, hive.bee_halving_interval,
                                          hive.bee_cost_factor, hive.bee_min_cost};
    const auto priced_one_bee{maza::CheckBeeCount({height, 0}, 0, cost_params)};
    if (priced_one_bee.status == maza::BeeCountStatus::INVALID_PARAMETERS) {
        return util::Error{Untranslated("BCT cost is undefined at this height")};
    }
    const CAmount cost_per_bee{priced_one_bee.cost};
    if (cost_per_bee <= 0) return util::Error{Untranslated("Invalid Hive bee cost")};
    const auto cost{maza::MazaAmountProduct(cost_per_bee, bee_count)};
    if (!cost) return util::Error{Untranslated("bee_count is too large")};
    if (contribute) {
        if (hive.contribution_factor <= 1) return util::Error{Untranslated("Invalid Hive contribution factor")};
        // Legacy createbees sets gross = beeCost * bee_count, then splits
        // that amount into vout[0] BCT value and vout[1] donation. Consensus
        // validates the donation against that same gross amount.
        const CAmount donation{maza::LegacyHiveContribution(*cost, hive.contribution_factor)};
        if (!maza::MazaMoneyRange(donation) || donation > *cost) {
            return util::Error{Untranslated("Hive contribution exceeds BCT cost")};
        }
    }
    return *cost;
}

static RPCMethod getbeecreationtxid()
{
    return RPCMethod{
        "getbeecreationtxid",
        "Returns the BCT transaction id embedded in a wallet honey transaction.",
        {{"honey_txid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Wallet honey transaction id"}},
        RPCResult{RPCResult::Type::STR_HEX, "bct_txid", "The BCT transaction id"},
        RPCExamples{HelpExampleCli("getbeecreationtxid", "<honey-txid>")},
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue {
            auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) throw JSONRPCError(RPC_WALLET_NOT_FOUND, "Wallet not found");
            const auto txid{Txid::FromHex(request.params[0].get_str())};
            if (!txid) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid or non-wallet transaction id");
            LOCK(wallet->cs_wallet);
            const auto* wallet_tx{wallet->GetWalletTx(*txid)};
            if (!wallet_tx) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid or non-wallet transaction id");
            const auto tx{wallet_tx->GetTx()};
            if (!tx->IsCoinBase() || tx->vout.empty()) throw JSONRPCError(RPC_INVALID_PARAMETER, "Not a honey transaction");
            uint32_t height{0};
            if (const auto* confirmed{wallet_tx->state<TxStateConfirmed>()}) {
                if (confirmed->confirmed_block_height < 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "Malformed honey transaction");
                height = static_cast<uint32_t>(confirmed->confirmed_block_height);
            }
            const auto network{GetMazaHiveProofNetwork(Params().GetChainType())};
            const auto proof{maza::DecodeHiveProofScript({tx->vout[0].scriptPubKey.data(), tx->vout[0].scriptPubKey.size()}, height, network)};
            if (!proof) throw JSONRPCError(RPC_INVALID_PARAMETER, "Not a honey transaction");
            return proof->bct_txid_text;
        },
    };
}

static RPCMethod getbctinfo()
{
    return RPCMethod{
        "getbctinfo",
        "Returns wallet-owned Bee Creation Transaction status.",
        {{"bct_txid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Wallet BCT transaction id"},
         {"min_honey_confirms", RPCArg::Type::NUM, RPCArg::Optional::OMITTED,
          "Minimum confirmations for counted Hive honey rewards (default 1)"}},
        RPCResult{RPCResult::Type::OBJ, "", "",
                  {{RPCResult::Type::STR_HEX, "txid", "BCT transaction id"},
                   {RPCResult::Type::NUM, "confirmations", "BCT confirmations"},
                   {RPCResult::Type::NUM, "bct_value", "Canonical BCT output value"},
                   {RPCResult::Type::NUM, "time", "Wallet transaction time"},
                   {RPCResult::Type::NUM, "bee_count", /*optional=*/true, "Bee count when the consensus cost uniquely identifies it"},
                   {RPCResult::Type::BOOL, "community_contrib", "Whether the BCT pays the community contribution"},
                   {RPCResult::Type::NUM, "contribution_value", "Community contribution output value"},
                   {RPCResult::Type::STR, "bee_status", "immature, mature, or expired"},
                   {RPCResult::Type::NUM, "lifespan_blocks", "Configured bee lifespan in blocks"},
                   {RPCResult::Type::NUM, "blocks_left", "Estimated blocks remaining in the bee lifespan"},
                   {RPCResult::Type::NUM, "rewards_paid", "Confirmed wallet honey rewards attributed to this BCT"},
                   {RPCResult::Type::NUM, "blocks_found", "Confirmed honey blocks attributed to this BCT"},
                   {RPCResult::Type::NUM, "profit", "Confirmed rewards less the BCT gross cost"},
                   {RPCResult::Type::STR, "honey_address", "BCT honey destination"}}},
        RPCExamples{HelpExampleCli("getbctinfo", "<bct-txid>")},
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue {
            auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) throw JSONRPCError(RPC_WALLET_NOT_FOUND, "Wallet not found");
            const auto txid{Txid::FromHex(request.params[0].get_str())};
            if (!txid) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid or non-wallet transaction id");
            const int min_honey_confirms{request.params[1].isNull()
                ? 1
                : request.params[1].getInt<int>()};
            wallet->BlockUntilSyncedToCurrentChain();
            LOCK(wallet->cs_wallet);
            const auto* wallet_tx{wallet->GetWalletTx(*txid)};
            if (!wallet_tx) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid or non-wallet transaction id");
            const auto tx{wallet_tx->GetTx()};
            const auto& hive{Params().GetConsensus().maza.hive_gate};
            CScript creation{hive.bee_creation_script.begin(), hive.bee_creation_script.end()};
            const CTxOut* bct{maza::CanonicalBctOutput(tx->vout)};
            const auto honey_suffix{bct ? maza::BctHoneyScript(bct->scriptPubKey, creation) : std::nullopt};
            if (!bct || !honey_suffix) throw JSONRPCError(RPC_INVALID_PARAMETER, "Transaction is not a wallet BCT");
            const CScript honey{honey_suffix->begin(), honey_suffix->end()};
            const CTxOut* contribution{maza::CanonicalContributionOutput(tx->vout)};
            const bool community_contrib{contribution &&
                                         contribution->scriptPubKey ==
                                             CScript{hive.donation_script.begin(), hive.donation_script.end()}};
            CTxDestination destination;
            if (!ExtractDestination(honey, destination)) throw JSONRPCError(RPC_INVALID_PARAMETER, "Malformed BCT honey destination");
            UniValue result{UniValue::VOBJ};
            int64_t transaction_time{0};
            if (const auto* confirmed{wallet_tx->state<TxStateConfirmed>()}) {
                int64_t block_time{0};
                if (wallet->chain().findBlock(confirmed->confirmed_block_hash,
                                              interfaces::FoundBlock().time(block_time))) {
                    transaction_time = block_time;
                }
            }
            result.pushKV("time", transaction_time);
            const int confirmations{wallet->GetTxDepthInMainChain(*wallet_tx)};
            const int bct_height{wallet_tx->state<TxStateConfirmed>() ? wallet_tx->state<TxStateConfirmed>()->confirmed_block_height : -1};
            result.pushKV("txid", txid->GetHex());
            result.pushKV("confirmations", confirmations);
            result.pushKV("bct_value", ValueFromAmount(bct->nValue));
            CAmount gross{bct->nValue};
            if (community_contrib && !AddAmountInMoneyRange(gross, contribution->nValue)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "BCT gross value exceeds the active Maza money range");
            }
            std::optional<int> cost_height{};
            if (bct_height >= 0) {
                cost_height = LegacyHiveBctCostHeight(bct_height);
            } else {
                cost_height = wallet->chain().getHeight();
                if (cost_height && *cost_height == 0) cost_height = std::nullopt;
            }
            if (cost_height) {
                const auto cost_per_bee{CalculateHiveBctCost(hive, *cost_height, 1, community_contrib)};
                int bee_count{0};
                if (cost_per_bee && InferHiveBeeCount(gross, *cost_per_bee, bee_count)) {
                    result.pushKV("bee_count", bee_count);
                }
            }
            result.pushKV("community_contrib", community_contrib);
            result.pushKV("contribution_value", ValueFromAmount(community_contrib ? contribution->nValue : 0));
            const auto age{CalculateHiveBctAge(confirmations, hive.bee_gestation_blocks,
                                               hive.bee_lifespan_blocks)};
            const char* bee_status{age.status == HiveBctAgeStatus::EXPIRED ? "expired" :
                                   age.status == HiveBctAgeStatus::MATURE ? "mature" : "immature"};
            result.pushKV("bee_status", bee_status);
            result.pushKV("lifespan_blocks", hive.bee_lifespan_blocks);
            result.pushKV("blocks_left", age.blocks_left);
            CAmount rewards_paid{0};
            int blocks_found{0};
            const auto network{GetMazaHiveProofNetwork(Params().GetChainType())};
            if (age.status != HiveBctAgeStatus::IMMATURE) {
                for (const auto& [_, candidate] : wallet->mapWallet) {
                    const auto candidate_tx{candidate.GetTx()};
                    if (!candidate_tx->IsCoinBase() || candidate_tx->vout.size() < 2 ||
                        candidate_tx->vout[0].nValue != 0) continue;
                    const int candidate_depth{wallet->GetTxDepthInMainChain(candidate)};
                    if (candidate_depth < min_honey_confirms) continue;
                    const auto candidate_state{candidate.state<TxStateConfirmed>()};
                    const int candidate_height{candidate_state
                        ? candidate_state->confirmed_block_height
                        : wallet->chain().getHeight().value_or(0) + 1};
                    const auto proof{maza::DecodeHiveProofScript(
                        {candidate_tx->vout[0].scriptPubKey.data(), candidate_tx->vout[0].scriptPubKey.size()},
                        static_cast<uint32_t>(candidate_height), network)};
                    if (!proof || proof->bct_txid_text != txid->GetHex()) continue;
                    CAmount reward{0};
                    const auto& payout{candidate_tx->vout[1]};
                    if (!AddAmountInMoneyRange(reward, payout.nValue)) {
                        throw JSONRPCError(RPC_INVALID_PARAMETER, "Hive honey reward exceeds the active Maza money range");
                    }
                    if (!AddBalanceChange(rewards_paid, reward)) {
                        throw JSONRPCError(RPC_INVALID_PARAMETER, "Hive rewards paid total overflows CAmount");
                    }
                    if (!AddHivePopulationCount(blocks_found, 1)) {
                        throw JSONRPCError(RPC_INVALID_PARAMETER, "Hive block count overflows");
                    }
                }
            }
            result.pushKV("rewards_paid", ValueFromAmount(rewards_paid));
            result.pushKV("blocks_found", blocks_found);
            CAmount profit{rewards_paid};
            if (!AddBalanceChange(profit, -gross)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Hive profit total overflows CAmount");
            }
            result.pushKV("profit", ValueFromAmount(profit));
            result.pushKV("honey_address", EncodeDestination(destination));
            return result;
        },
    };
}

static RPCMethod gethiveinfo()
{
    return RPCMethod{
        "gethiveinfo",
        "Returns the wallet's current Hive BCT population summary and per-BCT details.\n"
        "include_dead includes expired BCTs; min_honey_confirms filters counted rewards.",
        {{"include_dead", RPCArg::Type::BOOL, RPCArg::Default{false}, "Include expired BCTs"},
         {"min_honey_confirms", RPCArg::Type::NUM,        RPCArg::Default{1}, "Minimum honey confirmations"}},
        RPCResult{RPCResult::Type::OBJ, "", "",
                  {{RPCResult::Type::OBJ, "summary", "Aggregate wallet Hive statistics",
                    {{RPCResult::Type::NUM, "bee_count", "Total bees in included BCTs"},
                     {RPCResult::Type::NUM, "mature_bees", "Total mature bees"},
                     {RPCResult::Type::NUM, "immature_bees", "Total immature bees"},
                     {RPCResult::Type::NUM, "blocks_found", "Total Hive blocks found"},
                     {RPCResult::Type::NUM, "bee_fee_paid", "Total BCT fees"},
                     {RPCResult::Type::NUM, "rewards_paid", "Total confirmed honey rewards"},
                     {RPCResult::Type::NUM, "profit", "Total rewards less BCT fees"},
                     {RPCResult::Type::STR, "warnings", "Wallet mining warnings"}}},
                   {RPCResult::Type::ARR, "bees", "Per-BCT details",
                    {{RPCResult::Type::OBJ, "", "",
                      {{RPCResult::Type::STR_HEX, "txid", "BCT transaction id"},
                       {RPCResult::Type::NUM, "time", "BCT transaction time"},
                       {RPCResult::Type::NUM, "bee_count", "Bee count"},
                       {RPCResult::Type::BOOL, "community_contrib", "Whether the BCT pays a contribution"},
                       {RPCResult::Type::STR, "bee_status", "immature, mature, or expired"},
                       {RPCResult::Type::STR, "honey_address", "Honey destination"},
                       {RPCResult::Type::NUM, "bee_fee_paid", "Gross BCT fee"},
                       {RPCResult::Type::NUM, "rewards_paid", "Confirmed honey rewards"},
                       {RPCResult::Type::NUM, "profit", "Rewards less BCT fee"},
                       {RPCResult::Type::NUM, "blocks_found", "Hive blocks found"},
                       {RPCResult::Type::NUM, "blocks_left", "Blocks remaining in the BCT lifespan"}}}}},
                   {RPCResult::Type::NUM, "bct_count", "Wallet-owned BCT count"},
                   {RPCResult::Type::NUM, "mature_bct_count", "Mature wallet-owned BCT count"},
                   {RPCResult::Type::NUM, "immature_bct_count", "Immature wallet-owned BCT count"},
                   {RPCResult::Type::NUM, "dead_bct_count", "Expired wallet-owned BCT count"}}},
        RPCExamples{HelpExampleCli("gethiveinfo", "false 1")},
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue {
            auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) throw JSONRPCError(RPC_WALLET_NOT_FOUND, "Wallet not found");
            const bool include_dead{request.params[0].isNull() ? false : request.params[0].get_bool()};
            const int min_honey_confirms{request.params[1].isNull() ? 1 : request.params[1].getInt<int>()};
            const auto& hive{Params().GetConsensus().maza.hive_gate};
            const CScript creation{hive.bee_creation_script.begin(), hive.bee_creation_script.end()};
            int dead{0};
            std::vector<std::string> bct_txids;
            wallet->BlockUntilSyncedToCurrentChain();
            {
                LOCK(wallet->cs_wallet);
                for (const auto& [_, wallet_tx] : wallet->mapWallet) {
                    const auto& outputs{wallet_tx.GetTx()->vout};
                    const auto tx{wallet_tx.GetTx()};
                    // Match legacy GetBCTs: every input must be owned by this
                    // wallet, but the honey payout itself may be external.
                    if (tx->vin.empty() || !std::all_of(tx->vin.begin(), tx->vin.end(),
                            [&](const CTxIn& input) { return wallet->IsSpendable(input.prevout); })) continue;
                    const CTxOut* bct{maza::CanonicalBctOutput(outputs)};
                    const auto honey_suffix{bct
                        ? maza::BctHoneyScript(bct->scriptPubKey, creation)
                        : std::nullopt};
                    if (!bct || !honey_suffix) continue;
                    const CScript honey{honey_suffix->begin(), honey_suffix->end()};
                    CTxDestination destination;
                    // Legacy GetBCTs reports every recognized BCT in mapWallet,
                    // including wallet-owned transactions whose honey payout
                    // is external. Do not turn payout ownership into a second
                    // BCT-classification rule here.
                    if (!ExtractDestination(honey, destination)) continue;
                    const int confirmations{wallet->GetTxDepthInMainChain(wallet_tx)};
                    if (confirmations < 1) continue;
                    const auto age{CalculateHiveBctAge(confirmations, hive.bee_gestation_blocks,
                                                       hive.bee_lifespan_blocks)};
                    if (age.status == HiveBctAgeStatus::EXPIRED) {
                        if (!AddHivePopulationCount(dead, 1)) {
                            throw JSONRPCError(RPC_INVALID_PARAMETER, "Expired Hive BCT count overflows");
                        }
                        if (!include_dead) continue;
                    }
                    bct_txids.push_back(wallet_tx.GetHash().GetHex());
                }
            }

            UniValue bees{UniValue::VARR};
            int total{0}, mature{0}, immature{0}, total_bees{0}, mature_bees{0}, immature_bees{0}, blocks_found{0};
            CAmount total_fee{0}, total_rewards{0};
            const auto bct_info_method{getbctinfo()};
            for (const auto& bct_txid : bct_txids) {
                JSONRPCRequest bct_info_request;
                bct_info_request.context = request.context;
                bct_info_request.strMethod = "getbctinfo";
                bct_info_request.params = UniValue{UniValue::VARR};
                bct_info_request.params.push_back(bct_txid);
                bct_info_request.params.push_back(min_honey_confirms);
                const UniValue info{bct_info_method.HandleRequest(bct_info_request)};
                const UniValue& bee_count_value{info.find_value("bee_count")};
                if (bee_count_value.isNull()) {
                    throw JSONRPCError(RPC_INTERNAL_ERROR, "Unable to infer bee count for wallet BCT");
                }
                const int bee_count{bee_count_value.getInt<int>()};
                const int bct_blocks{info.find_value("blocks_found").getInt<int>()};
                CAmount bee_fee{AmountFromValue(info.find_value("bct_value"))};
                if (!AddAmountInMoneyRange(bee_fee, AmountFromValue(info.find_value("contribution_value")))) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "BCT fee exceeds Maza amount range");
                }
                CAmount rewards{0};
                if (!ParseFixedPoint(info.find_value("rewards_paid").getValStr(), 8, &rewards)) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Hive rewards paid total exceeds CAmount range");
                }
                if (!AddHivePopulationCount(total_bees, bee_count) ||
                    !AddHivePopulationCount(blocks_found, bct_blocks)) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Hive summary bee/block count overflows");
                }
                // These are lifetime aggregates across BCTs, not transaction
                // amounts; valid repeated purchases can sum above max_money.
                if (!AddBalanceChange(total_fee, bee_fee) ||
                    !AddBalanceChange(total_rewards, rewards)) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Hive summary amount overflows CAmount");
                }
                const std::string status{info.find_value("bee_status").get_str()};
                if (status == "mature") {
                    if (!AddHivePopulationCount(mature, 1) || !AddHivePopulationCount(mature_bees, bee_count)) {
                        throw JSONRPCError(RPC_INVALID_PARAMETER, "Mature Hive bee count overflows");
                    }
                } else if (status == "immature") {
                    if (!AddHivePopulationCount(immature, 1) || !AddHivePopulationCount(immature_bees, bee_count)) {
                        throw JSONRPCError(RPC_INVALID_PARAMETER, "Immature Hive bee count overflows");
                    }
                }
                UniValue entry{UniValue::VOBJ};
                for (const char* key : {"txid", "time", "bee_count", "community_contrib", "bee_status",
                                        "honey_address", "rewards_paid", "profit",
                                        "blocks_found", "blocks_left"}) {
                    const auto& value{info.find_value(key)};
                    if (!value.isNull()) entry.pushKV(key, value);
                }
                entry.pushKV("bee_fee_paid", ValueFromAmount(bee_fee));
                bees.push_back(entry);
                if (!AddHivePopulationCount(total, 1)) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Hive BCT count overflows");
                }
            }

            bool locked{false};
            {
                LOCK(wallet->cs_wallet);
                locked = wallet->IsLocked();
            }
            UniValue summary{UniValue::VOBJ};
            summary.pushKV("bee_count", total_bees);
            summary.pushKV("mature_bees", mature_bees);
            summary.pushKV("immature_bees", immature_bees);
            summary.pushKV("blocks_found", blocks_found);
            summary.pushKV("bee_fee_paid", ValueFromAmount(total_fee));
            summary.pushKV("rewards_paid", ValueFromAmount(total_rewards));
            CAmount total_profit{total_rewards};
            if (!AddBalanceChange(total_profit, -total_fee)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Hive summary profit exceeds CAmount range");
            }
            summary.pushKV("profit", ValueFromAmount(total_profit));
            summary.pushKV("warnings", locked ? "Wallet is locked and must be unlocked to mine" : "");
            UniValue result{UniValue::VOBJ};
            result.pushKV("summary", summary);
            result.pushKV("bees", bees);
            result.pushKV("bct_count", total);
            result.pushKV("mature_bct_count", mature);
            result.pushKV("immature_bct_count", immature);
            result.pushKV("dead_bct_count", dead);
            return result;
        },
    };
}

static RPCMethod getnetworkhiveinfo()
{
    return RPCMethod{
        "getnetworkhiveinfo",
        "Returns mature and immature BCT populations across the active chain.",
        {{"include_graph", RPCArg::Type::BOOL, RPCArg::Default{false}, "Include projected population graphs"}},
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::NUM, "immature_bee_count", "Immature network bees"},
            {RPCResult::Type::NUM, "immature_bct_count", "Immature network BCTs"},
            {RPCResult::Type::NUM, "mature_bee_count", "Mature network bees"},
            {RPCResult::Type::NUM, "mature_bct_count", "Mature network BCTs"},
            {RPCResult::Type::STR_AMOUNT, "honey_pot", "Potential rewards over bee lifespan"},
            {RPCResult::Type::ARR, "immature_bee_pop_graph", /*optional=*/true, "Projected immature population",
             {{RPCResult::Type::NUM, "", "Projected immature bee count"}}},
            {RPCResult::Type::ARR, "mature_bee_pop_graph", /*optional=*/true, "Projected mature population",
             {{RPCResult::Type::NUM, "", "Projected mature bee count"}}}}},
        RPCExamples{HelpExampleCli("getnetworkhiveinfo", "false")},
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue {
            WalletContext& context = EnsureWalletContext(request.context);
            if (!context.chain) throw JSONRPCError(RPC_INTERNAL_ERROR, "Wallet chain context unavailable");
            const auto height{context.chain->getHeight()};
            if (!height) throw JSONRPCError(RPC_MISC_ERROR, "Hive population unavailable before chain initialization");
            const auto& consensus{Params().GetConsensus()};
            const auto& hive{consensus.maza.hive_gate};
            const int window{hive.bee_gestation_blocks + hive.bee_lifespan_blocks};
            if (window <= 0) throw JSONRPCError(RPC_INTERNAL_ERROR, "Invalid Hive lifespan parameters");
            const bool include_graph{request.params[0].isNull() ? false : request.params[0].get_bool()};
            int immature_bees{0}, immature_bcts{0}, mature_bees{0}, mature_bcts{0};
            std::vector<int> immature_graph(window, 0), mature_graph(window, 0);
            const CScript creation{hive.bee_creation_script.begin(), hive.bee_creation_script.end()};
            const CScript donation{hive.donation_script.begin(), hive.donation_script.end()};
            for (int age = 0; age < window && *height - age >= 0; ++age) {
                const int block_height{*height - age};
                CBlock block;
                interfaces::FoundBlock found;
                found.data(block);
                if (!context.chain->findBlock(context.chain->getBlockHash(block_height), found) || block.vtx.empty()) {
                    throw JSONRPCError(RPC_MISC_ERROR, strprintf("Hive population block %d is unavailable (pruned or missing)", block_height));
                }
                for (size_t tx_index = 1; tx_index < block.vtx.size(); ++tx_index) {
                    const auto& tx{block.vtx[tx_index]};
                    const CTxOut* bct{maza::CanonicalBctOutput(tx->vout)};
                    const auto honey_suffix{bct ? maza::BctHoneyScript(bct->scriptPubKey, creation) : std::nullopt};
                    if (!bct || !honey_suffix) continue;
                    const CScript honey{honey_suffix->begin(), honey_suffix->end()};
                    const CTxOut* contribution{maza::CanonicalContributionOutput(tx->vout)};
                    const bool contributes{contribution && contribution->scriptPubKey == donation};
                    CAmount gross{bct->nValue};
                    if (contributes) {
                        if (hive.contribution_factor <= 0 ||
                            !AddAmountInMoneyRange(gross, contribution->nValue)) continue;
                        const auto activation_height{LegacyHiveNetworkMinotaurXStateHeight(block_height)};
                        if (!activation_height) {
                            throw JSONRPCError(RPC_MISC_ERROR,
                                               strprintf("Hive activation height for block %d is unavailable", block_height));
                        }
                        const auto minotaurx_active{context.chain->mazaMinotaurXEnabledAt(*activation_height)};
                        if (!minotaurx_active) {
                            throw JSONRPCError(RPC_MISC_ERROR,
                                               strprintf("Hive activation state after block %d is unavailable", block_height));
                        }
                        CAmount expected_donation{gross / hive.contribution_factor};
                        if (*minotaurx_active) expected_donation += expected_donation >> 1;
                        if (contribution->nValue != expected_donation) continue;
                    }
                    const auto cost_per_bee{CalculateHiveBctCost(hive, block_height, 1, contributes)};
                    int bees{0};
                    if (!cost_per_bee || !InferHiveBeeCount(gross, *cost_per_bee, bees)) continue;
                    if (age < hive.bee_gestation_blocks) {
                        if (!AddHivePopulationCount(immature_bees, bees) ||
                            !AddHivePopulationCount(immature_bcts, 1)) {
                            throw JSONRPCError(RPC_INTERNAL_ERROR, "Immature Hive population count overflows");
                        }
                    } else {
                        if (!AddHivePopulationCount(mature_bees, bees) ||
                            !AddHivePopulationCount(mature_bcts, 1)) {
                            throw JSONRPCError(RPC_INTERNAL_ERROR, "Mature Hive population count overflows");
                        }
                    }
                    if (include_graph) {
                        for (int offset = 1; offset < window - age; ++offset) {
                            const int projected_age{age + offset};
                            if (projected_age < hive.bee_gestation_blocks) {
                                if (!AddHivePopulationCount(immature_graph[offset], bees)) {
                                    throw JSONRPCError(RPC_INTERNAL_ERROR, "Projected immature Hive population count overflows");
                                }
                            } else if (projected_age < window && !AddHivePopulationCount(mature_graph[offset], bees)) {
                                throw JSONRPCError(RPC_INTERNAL_ERROR, "Projected mature Hive population count overflows");
                            }
                        }
                    }
                }
            }
            UniValue result{UniValue::VOBJ};
            result.pushKV("immature_bee_count", immature_bees);
            result.pushKV("immature_bct_count", immature_bcts);
            result.pushKV("mature_bee_count", mature_bees);
            result.pushKV("mature_bct_count", mature_bcts);
            const CAmount hive_reward{GetMazaBlockReward(*height, 0, consensus, true)};
            const CAmount honey_pot{CalculateHiveHoneyPot(
                hive.bee_lifespan_blocks, hive_reward, hive.hive_block_spacing_typical)};
            result.pushKV("honey_pot", ValueFromAmount(honey_pot));
            if (include_graph) {
                UniValue immature{UniValue::VARR}, mature{UniValue::VARR};
                for (int offset = 1; offset < window; ++offset) {
                    immature.push_back(immature_graph[offset]);
                    mature.push_back(mature_graph[offset]);
                }
                result.pushKV("immature_bee_pop_graph", immature);
                result.pushKV("mature_bee_pop_graph", mature);
            }
            return result;
        },
    };
}

static RPCMethod createbees()
{
    return RPCMethod{"createbees", "Create and broadcast a wallet-owned Maza Hive BCT transaction.",
        {
            {"bee_count", RPCArg::Type::NUM, RPCArg::Optional::NO, "Number of bees to create"},
            {"community_contrib", RPCArg::Type::BOOL, RPCArg::Default{true}, "Pay the configured community contribution"},
            {"honey_address", RPCArg::Type::STR, RPCArg::Default{""}, "Wallet-owned legacy address receiving Hive rewards"},
            {"change_address", RPCArg::Type::STR, RPCArg::Default{""}, "Wallet-owned address receiving change"},
        },
        RPCResult{RPCResult::Type::STR_HEX, "txid", "The committed BCT transaction id; its canonical BCT output is vout 0"},
        RPCExamples{HelpExampleCli("createbees", "12 true <wallet-owned-honey-address> <wallet-owned-change-address>")},
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
        {
            auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) throw JSONRPCError(RPC_WALLET_NOT_FOUND, "Wallet not found");
            const int bee_count = request.params[0].getInt<int>();
            if (bee_count <= 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "bee_count must be positive");
            const bool contribute = request.params[1].isNull() || request.params[1].get_bool();
            WalletContext& context = EnsureWalletContext(request.context);
            if (!context.chain) throw JSONRPCError(RPC_INTERNAL_ERROR, "Wallet chain context unavailable");
            LOCK(wallet->cs_wallet);
            EnsureWalletIsUnlocked(*wallet);

            std::optional<CTxDestination> honey;
            if (request.params[2].isNull() || request.params[2].get_str().empty()) {
                honey = std::nullopt;
            } else {
                honey = DecodeDestination(request.params[2].get_str());
                if (!IsValidDestination(*honey)) throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid honey address");
                if (!wallet->IsMine(*honey)) {
                    throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "honey_address must be spendable by this wallet");
                }
            }
            std::optional<CTxDestination> change;
            if (!request.params[3].isNull() && !request.params[3].get_str().empty()) {
                change = DecodeDestination(request.params[3].get_str());
                if (!IsValidDestination(*change)) throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid change address");
                if (!wallet->IsMine(*change)) {
                    throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "change_address must be spendable by this wallet");
                }
            }
            auto wallet_interface{interfaces::MakeWallet(context, wallet)};
            const auto created{wallet_interface->createHiveBct(bee_count, contribute, honey, change)};
            if (!created) {
                const std::string error{util::ErrorString(created).original};
                if (error.find("before Hive activation") != std::string::npos ||
                    error.find("only available on Maza chains") != std::string::npos) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, error);
                }
                if (error.find("Insufficient funds") != std::string::npos) {
                    throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, error);
                }
                throw JSONRPCError(RPC_WALLET_ERROR, error);
            }
            return (*created)->GetHash().GetHex();
        },
    };
}

using HDPubKeyMap = CWallet::HDPubKeyMap;
using HDKeyFilter = CWallet::HDKeyFilter;

static const std::map<uint64_t, std::string> WALLET_FLAG_CAVEATS{
    {WALLET_FLAG_AVOID_REUSE,
     "You need to rescan the blockchain in order to correctly mark used "
     "destinations in the past. Until this is done, some destinations may "
     "be considered unused, even if the opposite is the case."},
};

static RPCMethod getwalletinfo()
{
    return RPCMethod{"getwalletinfo",
                "Returns an object containing various wallet state info.\n",
                {},
                RPCResult{
                    RPCResult::Type::OBJ, "", "",
                    {
                        {
                        {RPCResult::Type::STR, "walletname", "the wallet name"},
                        {RPCResult::Type::NUM, "walletversion", "(DEPRECATED) only related to unsupported legacy wallet, returns the latest version 169900 for backwards compatibility"},
                        {RPCResult::Type::STR, "format", "the database format (only sqlite)"},
                        {RPCResult::Type::STR_AMOUNT, "balance", "the total confirmed spendable balance of the wallet"},
                        {RPCResult::Type::STR_AMOUNT, "unconfirmed_balance", "the total unconfirmed spendable balance of the wallet"},
                        {RPCResult::Type::STR_AMOUNT, "immature_balance", "the total immature spendable balance of the wallet"},
                        {RPCResult::Type::NUM, "txcount", "the total number of transactions in the wallet"},
                        {RPCResult::Type::NUM, "keypoolsize", "how many new keys are pre-generated (only counts external keys)"},
                        {RPCResult::Type::NUM, "keypoolsize_hd_internal", "how many new keys are pre-generated for internal use (used for change outputs; 0 if external keys are used for change)"},
                        {RPCResult::Type::NUM_TIME, "unlocked_until", /*optional=*/true, "the " + UNIX_EPOCH_TIME + " until which the wallet is unlocked for transfers, or 0 if the wallet is locked (only present for passphrase-encrypted wallets)"},
                        {RPCResult::Type::BOOL, "private_keys_enabled", "false if privatekeys are disabled for this wallet (enforced watch-only wallet)"},
                        {RPCResult::Type::BOOL, "avoid_reuse", "whether this wallet tracks clean/dirty coins in terms of reuse"},
                        {RPCResult::Type::OBJ, "scanning", "current scanning details, or false if no scan is in progress",
                        {
                            {RPCResult::Type::NUM, "duration", "elapsed seconds since scan start"},
                            {RPCResult::Type::NUM, "progress", "scanning progress percentage [0.0, 1.0]"},
                        }, {.skip_type_check=true}, },
                        {RPCResult::Type::BOOL, "descriptors", "whether this wallet uses descriptors for output script management"},
                        {RPCResult::Type::BOOL, "external_signer", "whether this wallet is configured to use an external signer such as a hardware wallet"},
                        {RPCResult::Type::BOOL, "blank", "Whether this wallet intentionally does not contain any keys, scripts, or descriptors"},
                        {RPCResult::Type::NUM_TIME, "birthtime", /*optional=*/true, "The start time for blocks scanning. It could be modified by (re)importing any descriptor with an earlier timestamp."},
                        {RPCResult::Type::ARR, "flags", "The flags currently set on the wallet",
                        {
                            {RPCResult::Type::STR, "flag", "The name of the flag"},
                        }},
                        RESULT_LAST_PROCESSED_BLOCK,
                    }},
                },
                RPCExamples{
                    HelpExampleCli("getwalletinfo", "")
            + HelpExampleRpc("getwalletinfo", "")
                },
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
{
    const std::shared_ptr<const CWallet> pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK(pwallet->cs_wallet);

    UniValue obj(UniValue::VOBJ);

    const int latest_legacy_wallet_minversion{169900};

    size_t kpExternalSize = pwallet->KeypoolCountExternalKeys();
    obj.pushKV("walletname", pwallet->GetName());
    obj.pushKV("walletversion", latest_legacy_wallet_minversion);
    obj.pushKV("format", pwallet->GetDatabase().Format());
    const auto balances{[&] {
        try {
            return GetBalance(*pwallet, /*min_depth=*/0, /*avoid_reuse=*/false,
                              /*include_nonmempool=*/false);
        } catch (const std::overflow_error& e) {
            throw JSONRPCError(RPC_WALLET_ERROR, e.what());
        }
    }()};
    if (!maza::MazaMoneyRange(balances.m_mine_trusted) ||
        !maza::MazaMoneyRange(balances.m_mine_untrusted_pending) ||
        !maza::MazaMoneyRange(balances.m_mine_immature)) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Wallet balance component exceeds the active Maza money range");
    }
    obj.pushKV("balance", ValueFromAmount(balances.m_mine_trusted));
    obj.pushKV("unconfirmed_balance", ValueFromAmount(balances.m_mine_untrusted_pending));
    obj.pushKV("immature_balance", ValueFromAmount(balances.m_mine_immature));
    obj.pushKV("txcount", pwallet->mapWallet.size());
    obj.pushKV("keypoolsize", kpExternalSize);
    obj.pushKV("keypoolsize_hd_internal", pwallet->GetKeyPoolSize() - kpExternalSize);

    if (pwallet->HasEncryptionKeys()) {
        obj.pushKV("unlocked_until", pwallet->nRelockTime);
    }
    obj.pushKV("private_keys_enabled", !pwallet->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS));
    obj.pushKV("avoid_reuse", pwallet->IsWalletFlagSet(WALLET_FLAG_AVOID_REUSE));
    if (pwallet->IsScanning()) {
        UniValue scanning(UniValue::VOBJ);
        scanning.pushKV("duration", Ticks<std::chrono::seconds>(pwallet->ScanningDuration()));
        scanning.pushKV("progress", pwallet->ScanningProgress());
        obj.pushKV("scanning", std::move(scanning));
    } else {
        obj.pushKV("scanning", false);
    }
    obj.pushKV("descriptors", pwallet->IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS));
    obj.pushKV("external_signer", pwallet->IsWalletFlagSet(WALLET_FLAG_EXTERNAL_SIGNER));
    obj.pushKV("blank", pwallet->IsWalletFlagSet(WALLET_FLAG_BLANK_WALLET));
    if (int64_t birthtime = pwallet->GetBirthTime(); birthtime != UNKNOWN_TIME) {
        obj.pushKV("birthtime", birthtime);
    }

    // Push known flags
    UniValue flags(UniValue::VARR);
    uint64_t wallet_flags = pwallet->GetWalletFlags();
    for (uint64_t i = 0; i < 64; ++i) {
        uint64_t flag = uint64_t{1} << i;
        if (flag & wallet_flags) {
            if (flag & KNOWN_WALLET_FLAGS) {
                flags.push_back(WALLET_FLAG_TO_STRING.at(WalletFlags{flag}));
            } else {
                flags.push_back(strprintf("unknown_flag_%u", i));
            }
        }
    }
    obj.pushKV("flags", flags);

    AppendLastProcessedBlock(obj, *pwallet);
    return obj;
},
    };
}

static RPCMethod listwalletdir()
{
    return RPCMethod{"listwalletdir",
                "Returns a list of wallets in the wallet directory.\n",
                {},
                RPCResult{
                    RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::ARR, "wallets", "",
                        {
                            {RPCResult::Type::OBJ, "", "",
                            {
                                {RPCResult::Type::STR, "name", "The wallet name"},
                                {RPCResult::Type::ARR, "warnings", "Warning messages related to loading the wallet (may be empty).",
                                {
                                    {RPCResult::Type::STR, "", ""},
                                }},
                            }},
                        }},
                    }
                },
                RPCExamples{
                    HelpExampleCli("listwalletdir", "")
            + HelpExampleRpc("listwalletdir", "")
                },
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
{
    UniValue wallets(UniValue::VARR);
    for (const auto& [path, db_type] : ListDatabases(GetWalletDir())) {
        UniValue wallet(UniValue::VOBJ);
        wallet.pushKV("name", path.utf8string());
                UniValue warnings(UniValue::VARR);
        if (db_type == "bdb") {
            warnings.push_back("This wallet is a legacy wallet and will need to be migrated with migratewallet before it can be loaded");
        }
        wallet.pushKV("warnings", warnings);
        wallets.push_back(std::move(wallet));
    }

    UniValue result(UniValue::VOBJ);
    result.pushKV("wallets", std::move(wallets));
    return result;
},
    };
}

static RPCMethod listwallets()
{
    return RPCMethod{"listwallets",
                "Returns a list of currently loaded wallets.\n"
                "For full information on the wallet, use \"getwalletinfo\"\n",
                {},
                RPCResult{
                    RPCResult::Type::ARR, "", "",
                    {
                        {RPCResult::Type::STR, "walletname", "the wallet name"},
                    }
                },
                RPCExamples{
                    HelpExampleCli("listwallets", "")
            + HelpExampleRpc("listwallets", "")
                },
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
{
    UniValue obj(UniValue::VARR);

    WalletContext& context = EnsureWalletContext(request.context);
    for (const std::shared_ptr<CWallet>& wallet : GetWallets(context)) {
        LOCK(wallet->cs_wallet);
        obj.push_back(wallet->GetName());
    }

    return obj;
},
    };
}

static RPCMethod loadwallet()
{
    return RPCMethod{
        "loadwallet",
        "Loads a wallet from a wallet file or directory."
                "\nNote that all wallet command-line options used when starting bitcoind will be"
                "\napplied to the new wallet.\n",
                {
                    {"filename", RPCArg::Type::STR, RPCArg::Optional::NO, "The path to the directory of the wallet to be loaded, either absolute or relative to the \"wallets\" directory. The \"wallets\" directory is set by the -walletdir option and defaults to the \"wallets\" folder within the data directory."},
                    {"load_on_startup", RPCArg::Type::BOOL, RPCArg::Optional::OMITTED, "Save wallet name to persistent settings and load on startup. True to add wallet to startup list, false to remove, null to leave unchanged."},
                },
                RPCResult{
                    RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR, "name", "The wallet name if loaded successfully."},
                        {RPCResult::Type::ARR, "warnings", /*optional=*/true, "Warning messages, if any, related to loading the wallet.",
                        {
                            {RPCResult::Type::STR, "", ""},
                        }},
                    }
                },
                RPCExamples{
                    "\nLoad wallet from the wallet dir:\n"
                    + HelpExampleCli("loadwallet", "\"walletname\"")
                    + HelpExampleRpc("loadwallet", "\"walletname\"")
                    + "\nLoad wallet using absolute path (Unix):\n"
                    + HelpExampleCli("loadwallet", "\"/path/to/walletname/\"")
                    + HelpExampleRpc("loadwallet", "\"/path/to/walletname/\"")
                    + "\nLoad wallet using absolute path (Windows):\n"
                    + HelpExampleCli("loadwallet", "\"DriveLetter:\\path\\to\\walletname\\\"")
                    + HelpExampleRpc("loadwallet", R"("DriveLetter:\\path\\to\\walletname")")
                },
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
{
    WalletContext& context = EnsureWalletContext(request.context);
    const std::string name(request.params[0].get_str());

    DatabaseOptions options;
    DatabaseStatus status;
    ReadDatabaseArgs(*context.args, options);
    options.require_existing = true;
    bilingual_str error;
    std::vector<bilingual_str> warnings;
    std::optional<bool> load_on_start = request.params[1].isNull() ? std::nullopt : std::optional<bool>(request.params[1].get_bool());

    {
        LOCK(context.wallets_mutex);
        if (std::any_of(context.wallets.begin(), context.wallets.end(), [&name](const auto& wallet) { return wallet->GetName() == name; })) {
            throw JSONRPCError(RPC_WALLET_ALREADY_LOADED, "Wallet \"" + name + "\" is already loaded.");
        }
    }

    std::shared_ptr<CWallet> const wallet = LoadWallet(context, name, load_on_start, options, status, error, warnings);

    HandleWalletError(wallet, status, error);

    UniValue obj(UniValue::VOBJ);
    obj.pushKV("name", wallet->GetName());
    PushWarnings(warnings, obj);

    return obj;
},
    };
}

static RPCMethod setwalletflag()
{
            std::string flags;
            for (auto& it : STRING_TO_WALLET_FLAG)
                if (it.second & MUTABLE_WALLET_FLAGS)
                    flags += (flags == "" ? "" : ", ") + it.first;

    return RPCMethod{
        "setwalletflag",
        "Change the state of the given wallet flag for a wallet.\n",
                {
                    {"flag", RPCArg::Type::STR, RPCArg::Optional::NO, "The name of the flag to change. Current available flags: " + flags},
                    {"value", RPCArg::Type::BOOL, RPCArg::Default{true}, "The new state."},
                },
                RPCResult{
                    RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR, "flag_name", "The name of the flag that was modified"},
                        {RPCResult::Type::BOOL, "flag_state", "The new state of the flag"},
                        {RPCResult::Type::STR, "warnings", /*optional=*/true, "Any warnings associated with the change"},
                    }
                },
                RPCExamples{
                    HelpExampleCli("setwalletflag", "avoid_reuse")
                  + HelpExampleRpc("setwalletflag", "\"avoid_reuse\"")
                },
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    std::string flag_str = request.params[0].get_str();
    bool value = request.params[1].isNull() || request.params[1].get_bool();

    if (!STRING_TO_WALLET_FLAG.contains(flag_str)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Unknown wallet flag: %s", flag_str));
    }

    auto flag = STRING_TO_WALLET_FLAG.at(flag_str);

    if (!(flag & MUTABLE_WALLET_FLAGS)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Wallet flag is immutable: %s", flag_str));
    }

    UniValue res(UniValue::VOBJ);

    if (pwallet->IsWalletFlagSet(flag) == value) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Wallet flag is already set to %s: %s", value ? "true" : "false", flag_str));
    }

    res.pushKV("flag_name", flag_str);
    res.pushKV("flag_state", value);

    if (value) {
        pwallet->SetWalletFlag(flag);
    } else {
        pwallet->UnsetWalletFlag(flag);
    }

    if (flag && value && WALLET_FLAG_CAVEATS.contains(flag)) {
        res.pushKV("warnings", WALLET_FLAG_CAVEATS.at(flag));
    }

    return res;
},
    };
}

static RPCMethod createwallet()
{
    return RPCMethod{
        "createwallet",
        "Creates and loads a new wallet.\n",
        {
            {"wallet_name", RPCArg::Type::STR, RPCArg::Optional::NO, "The name for the new wallet. If this is a path, the wallet will be created at the path location."},
            {"disable_private_keys", RPCArg::Type::BOOL, RPCArg::Default{false}, "Disable the possibility of private keys (only watchonlys are possible in this mode)."},
            {"blank", RPCArg::Type::BOOL, RPCArg::Default{false}, "Create a blank wallet. A blank wallet has no keys."},
            {"passphrase", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "Encrypt the wallet with this passphrase."},
            {"avoid_reuse", RPCArg::Type::BOOL, RPCArg::Default{false}, "Keep track of coin reuse, and treat dirty and clean coins differently with privacy considerations in mind."},
            {"descriptors", RPCArg::Type::BOOL, RPCArg::Default{true}, "If set, must be \"true\""},
            {"load_on_startup", RPCArg::Type::BOOL, RPCArg::Optional::OMITTED, "Save wallet name to persistent settings and load on startup. True to add wallet to startup list, false to remove, null to leave unchanged."},
            {"external_signer", RPCArg::Type::BOOL, RPCArg::Default{false}, "Use an external signer such as a hardware wallet. Requires -signer to be configured. Wallet creation will fail if keys cannot be fetched. Requires disable_private_keys and descriptors set to true."},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR, "name", "The wallet name if created successfully. If the wallet was created using a full path, the wallet_name will be the full path."},
                {RPCResult::Type::ARR, "warnings", /*optional=*/true, "Warning messages, if any, related to creating and loading the wallet.",
                {
                    {RPCResult::Type::STR, "", ""},
                }},
            }
        },
        RPCExamples{
            HelpExampleCli("createwallet", "\"testwallet\"")
            + HelpExampleRpc("createwallet", "\"testwallet\"")
            + HelpExampleCliNamed("createwallet", {{"wallet_name", "descriptors"}, {"avoid_reuse", true}, {"load_on_startup", true}})
            + HelpExampleRpcNamed("createwallet", {{"wallet_name", "descriptors"}, {"avoid_reuse", true}, {"load_on_startup", true}})
        },
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
{
    WalletContext& context = EnsureWalletContext(request.context);
    uint64_t flags = 0;
    if (!request.params[1].isNull() && request.params[1].get_bool()) {
        flags |= WALLET_FLAG_DISABLE_PRIVATE_KEYS;
    }

    if (!request.params[2].isNull() && request.params[2].get_bool()) {
        flags |= WALLET_FLAG_BLANK_WALLET;
    }
    SecureString passphrase;
    passphrase.reserve(100);
    std::vector<bilingual_str> warnings;
    if (!request.params[3].isNull()) {
        passphrase = std::string_view{request.params[3].get_str()};
        if (passphrase.empty()) {
            // Empty string means unencrypted
            warnings.emplace_back(Untranslated("Empty string given as passphrase, wallet will not be encrypted."));
        }
    }

    if (!request.params[4].isNull() && request.params[4].get_bool()) {
        flags |= WALLET_FLAG_AVOID_REUSE;
    }
    flags |= WALLET_FLAG_DESCRIPTORS;
    if (!self.Arg<bool>("descriptors")) {
        throw JSONRPCError(RPC_WALLET_ERROR, "descriptors argument must be set to \"true\"; it is no longer possible to create a legacy wallet.");
    }
    if (!request.params[7].isNull() && request.params[7].get_bool()) {
#ifdef ENABLE_EXTERNAL_SIGNER
        flags |= WALLET_FLAG_EXTERNAL_SIGNER;
#else
        throw JSONRPCError(RPC_WALLET_ERROR, "Compiled without external signing support (required for external signing)");
#endif
    }

    DatabaseOptions options;
    DatabaseStatus status;
    ReadDatabaseArgs(*context.args, options);
    options.require_create = true;
    options.create_flags = flags;
    options.create_passphrase = passphrase;
    bilingual_str error;
    std::optional<bool> load_on_start = request.params[6].isNull() ? std::nullopt : std::optional<bool>(request.params[6].get_bool());
    const std::shared_ptr<CWallet> wallet = CreateWallet(context, request.params[0].get_str(), load_on_start, options, status, error, warnings);
    HandleWalletError(wallet, status, error);

    UniValue obj(UniValue::VOBJ);
    obj.pushKV("name", wallet->GetName());
    PushWarnings(warnings, obj);

    return obj;
},
    };
}

static RPCMethod unloadwallet()
{
    return RPCMethod{"unloadwallet",
                "Unloads the wallet referenced by the request endpoint or the wallet_name argument.\n"
                "If both are specified, they must be identical.",
                {
                    {"wallet_name", RPCArg::Type::STR, RPCArg::DefaultHint{"the wallet name from the RPC endpoint"}, "The name of the wallet to unload. If provided both here and in the RPC endpoint, the two must be identical."},
                    {"load_on_startup", RPCArg::Type::BOOL, RPCArg::Optional::OMITTED, "Save wallet name to persistent settings and load on startup. True to add wallet to startup list, false to remove, null to leave unchanged."},
                },
                RPCResult{RPCResult::Type::OBJ, "", "", {
                    {RPCResult::Type::ARR, "warnings", /*optional=*/true, "Warning messages, if any, related to unloading the wallet.",
                    {
                        {RPCResult::Type::STR, "", ""},
                    }},
                }},
                RPCExamples{
                    HelpExampleCli("unloadwallet", "wallet_name")
            + HelpExampleRpc("unloadwallet", R"("wallet_name")")
                },
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
{
    const std::string wallet_name{EnsureUniqueWalletName(request, self.MaybeArg<std::string_view>("wallet_name"))};

    WalletContext& context = EnsureWalletContext(request.context);
    std::shared_ptr<CWallet> wallet = GetWallet(context, wallet_name);
    if (!wallet) {
        throw JSONRPCError(RPC_WALLET_NOT_FOUND, "Requested wallet does not exist or is not loaded");
    }

    std::vector<bilingual_str> warnings;
    {
        WalletRescanReserver reserver(*wallet);
        if (!reserver.reserve()) {
            throw JSONRPCError(RPC_WALLET_ERROR, "Wallet is currently rescanning. Abort existing rescan or wait.");
        }

        // Release the "main" shared pointer and prevent further notifications.
        // Note that any attempt to load the same wallet would fail until the wallet
        // is destroyed (see CheckUniqueFileid).
        std::optional<bool> load_on_start{self.MaybeArg<bool>("load_on_startup")};
        if (!RemoveWallet(context, wallet, load_on_start, warnings)) {
            throw JSONRPCError(RPC_MISC_ERROR, "Requested wallet already unloaded");
        }
    }

    WaitForDeleteWallet(std::move(wallet));

    UniValue result(UniValue::VOBJ);
    PushWarnings(warnings, result);

    return result;
},
    };
}

RPCMethod simulaterawtransaction()
{
    return RPCMethod{
        "simulaterawtransaction",
        "Calculate the balance change resulting in the signing and broadcasting of the given transaction(s).\n",
        {
            {"rawtxs", RPCArg::Type::ARR, RPCArg::Optional::NO, "An array of hex strings of raw transactions.\n",
                {
                    {"rawtx", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, ""},
                },
            },
            {"options", RPCArg::Type::OBJ_NAMED_PARAMS, RPCArg::Optional::OMITTED, "",
                {
                    {"include_watchonly", RPCArg::Type::BOOL, RPCArg::Default{false}, "(DEPRECATED) No longer used"},
                },
            },
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR_AMOUNT, "balance_change", "The wallet balance change (negative means decrease)."},
            }
        },
        RPCExamples{
            HelpExampleCli("simulaterawtransaction", "[\"myhex\"]")
            + HelpExampleRpc("simulaterawtransaction", "[\"myhex\"]")
        },
    [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
{
    const std::shared_ptr<const CWallet> rpc_wallet = GetWalletForJSONRPCRequest(request);
    if (!rpc_wallet) return UniValue::VNULL;
    const CWallet& wallet = *rpc_wallet;

    LOCK(wallet.cs_wallet);

    const auto& txs = request.params[0].get_array();
    CAmount changes{0};
    std::map<COutPoint, CAmount> new_utxos; // UTXO:s that were made available in transaction array
    std::map<COutPoint, CAmount> new_utxo_values; // Raw values, including outputs not owned by the wallet
    std::set<COutPoint> spent;

    for (size_t i = 0; i < txs.size(); ++i) {
        CMutableTransaction mtx;
        if (!DecodeHexTx(mtx, txs[i].get_str(), /*try_no_witness=*/ true, /*try_witness=*/ true)) {
            throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "Transaction hex string decoding failure.");
        }

        // Fetch previous transactions (inputs)
        std::map<COutPoint, Coin> coins;
        for (const CTxIn& txin : mtx.vin) {
            coins[txin.prevout]; // Create empty map entry keyed by prevout.
        }
        wallet.chain().findCoins(coins);

        // Fetch debit; we are *spending* these; if the transaction is signed and
        // broadcast, we will lose everything in these
        CAmount total_input_value{0};
        for (const auto& txin : mtx.vin) {
            const auto& outpoint = txin.prevout;
            if (spent.contains(outpoint)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Transaction(s) are spending the same output more than once");
            }
            if (new_utxos.contains(outpoint)) {
                if (!AddSimulatedTransactionInput(total_input_value, changes,
                                                  new_utxo_values.at(outpoint), new_utxos.at(outpoint))) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Transaction input total exceeds the active network money range");
                }
                new_utxos.erase(outpoint);
                new_utxo_values.erase(outpoint);
            } else {
                if (coins.at(outpoint).IsSpent()) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "One or more transaction inputs are missing or have been spent already");
                }
                if (!AddSimulatedTransactionInput(total_input_value, changes,
                                                  coins.at(outpoint).out.nValue, wallet.GetDebit(txin))) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Transaction input total exceeds the active network money range");
                }
            }
            spent.insert(outpoint);
        }

        // Iterate over outputs; we are *receiving* these, if the wallet considers
        // them "mine"; if the transaction is signed and broadcast, we will receive
        // everything in these
        // Also populate new_utxos in case these are spent in later transactions

        const auto& hash = mtx.GetHash();
        CAmount total_output_value{0};
        for (size_t i = 0; i < mtx.vout.size(); ++i) {
            const auto& txout = mtx.vout[i];
            if (!AddAmountInMoneyRange(total_output_value, txout.nValue)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Transaction output total exceeds the active network money range");
            }
            bool is_mine = wallet.IsMine(txout);
            const CAmount credit{is_mine ? txout.nValue : 0};
            if (!AddWalletOutputCredit(changes, credit)) throw JSONRPCError(RPC_INVALID_PARAMETER, "Transaction output credit is outside the active network money range");
            new_utxos[COutPoint(hash, i)] = credit;
            new_utxo_values[COutPoint(hash, i)] = txout.nValue;
        }
    }

    UniValue result(UniValue::VOBJ);
    result.pushKV("balance_change", ValueFromAmount(changes));

    return result;
}
    };
}

static RPCMethod migratewallet()
{
    return RPCMethod{
        "migratewallet",
        "Migrate the wallet to a descriptor wallet.\n"
        "A new wallet backup will need to be made.\n"
        "\nThe migration process will create a backup of the wallet before migrating. This backup\n"
        "file will be named <wallet name>-<timestamp>.legacy.bak and can be found in the directory\n"
        "for this wallet. In the event of an incorrect migration, the backup can be restored using restorewallet."
        "\nEncrypted wallets must have the passphrase provided as an argument to this call.\n"
        "\nThis RPC may take a long time to complete. Increasing the RPC client timeout is recommended.",
        {
            {"wallet_name", RPCArg::Type::STR, RPCArg::DefaultHint{"the wallet name from the RPC endpoint"}, "The name of the wallet to migrate. If provided both here and in the RPC endpoint, the two must be identical."},
            {"passphrase", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "The wallet passphrase"},
            {"load_wallet", RPCArg::Type::BOOL, RPCArg::Default{true}, "Load the wallet after migration."},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR, "wallet_name", "The name of the primary migrated wallet"},
                {RPCResult::Type::STR, "watchonly_name", /*optional=*/true, "The name of the migrated wallet containing the watchonly scripts"},
                {RPCResult::Type::STR, "solvables_name", /*optional=*/true, "The name of the migrated wallet containing solvable but not watched scripts"},
                {RPCResult::Type::STR, "backup_path", "The location of the backup of the original wallet"},
            }
        },
        RPCExamples{
            HelpExampleCli("migratewallet", "")
            + HelpExampleRpc("migratewallet", "")
        },
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
        {
            const std::string wallet_name{EnsureUniqueWalletName(request, self.MaybeArg<std::string_view>("wallet_name"))};

            SecureString wallet_pass;
            wallet_pass.reserve(100);
            if (!request.params[1].isNull()) {
                wallet_pass = std::string_view{request.params[1].get_str()};
            }

            const bool loadwallet = self.Arg<bool>("load_wallet");

            WalletContext& context = EnsureWalletContext(request.context);
            util::Result<MigrationResult> res = MigrateLegacyToDescriptor(wallet_name, wallet_pass, context, loadwallet);
            if (!res) {
                throw JSONRPCError(RPC_WALLET_ERROR, util::ErrorString(res).original);
            }

            UniValue r{UniValue::VOBJ};
            r.pushKV("wallet_name", res->wallet_name);
            if (res->watchonly_wallet_name.has_value()) {
                r.pushKV("watchonly_name", res->watchonly_wallet_name.value());
            }
            if (res->solvables_wallet_name.has_value()) {
                r.pushKV("solvables_name", res->solvables_wallet_name.value());
            }
            r.pushKV("backup_path", res->backup_path.utf8string());

            return r;
        },
    };
}

RPCMethod gethdkeys()
{
    return RPCMethod{
        "gethdkeys",
        "List all BIP 32 HD keys in the wallet and which descriptors use them.\n",
        {
            {"options", RPCArg::Type::OBJ_NAMED_PARAMS, RPCArg::Optional::OMITTED, "", {
                {"active_only", RPCArg::Type::BOOL, RPCArg::Default{false}, "Show the keys for only active descriptors"},
                {"private", RPCArg::Type::BOOL, RPCArg::Default{false}, "Show private keys"}
            }},
        },
        RPCResult{RPCResult::Type::ARR, "", "", {
            {
                {RPCResult::Type::OBJ, "", "", {
                    {RPCResult::Type::STR, "xpub", "The extended public key"},
                    {RPCResult::Type::BOOL, "has_private", "Whether the wallet has the private key for this xpub"},
                    {RPCResult::Type::STR, "xprv", /*optional=*/true, "The extended private key if \"private\" is true"},
                    {RPCResult::Type::ARR, "descriptors", "Array of descriptor objects that use this HD key",
                    {
                        {RPCResult::Type::OBJ, "", "", {
                            {RPCResult::Type::STR, "desc", "Descriptor string public representation"},
                            {RPCResult::Type::BOOL, "active", "Whether this descriptor is currently used to generate new addresses"},
                        }},
                    }},
                }},
            }
        }},
        RPCExamples{
            HelpExampleCli("gethdkeys", "") + HelpExampleRpc("gethdkeys", "")
            + HelpExampleCliNamed("gethdkeys", {{"active_only", "true"}, {"private", "true"}}) + HelpExampleRpcNamed("gethdkeys", {{"active_only", "true"}, {"private", "true"}})
        },
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
        {
            const std::shared_ptr<const CWallet> wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;

            LOCK(wallet->cs_wallet);

            UniValue options{request.params[0].isNull() ? UniValue::VOBJ : request.params[0]};
            const bool active_only{options.exists("active_only") ? options["active_only"].get_bool() : false};
            const bool priv{options.exists("private") ? options["private"].get_bool() : false};
            if (priv) {
                EnsureWalletIsUnlocked(*wallet);
            }

            std::map<CExtPubKey, std::set<std::tuple<std::string, bool, bool>>> wallet_xpubs;
            std::map<CExtPubKey, CExtKey> wallet_xprvs;
            for (const auto& [xpub, spkms] : wallet->GetHDPubKeys(active_only ? HDKeyFilter::Active : HDKeyFilter::All)) {
                for (auto* desc_spkm : spkms) {
                    LOCK(desc_spkm->cs_desc_man);
                    std::string desc_str;
                    bool ok = desc_spkm->GetDescriptorString(desc_str, /*priv=*/false);
                    CHECK_NONFATAL(ok);
                    wallet_xpubs[xpub].emplace(desc_str, wallet->IsActiveScriptPubKeyMan(*desc_spkm), desc_spkm->HasPrivKey(xpub.pubkey.GetID()));
                    if (std::optional<CKey> key = priv ? desc_spkm->GetKey(xpub.pubkey.GetID()) : std::nullopt) {
                        wallet_xprvs[xpub] = CExtKey(xpub, *key);
                    }
                }
            }

            UniValue response(UniValue::VARR);
            for (const auto& [xpub, descs] : wallet_xpubs) {
                bool has_xprv = false;
                UniValue descriptors(UniValue::VARR);
                for (const auto& [desc, active, has_priv] : descs) {
                    UniValue d(UniValue::VOBJ);
                    d.pushKV("desc", desc);
                    d.pushKV("active", active);
                    has_xprv |= has_priv;

                    descriptors.push_back(std::move(d));
                }
                UniValue xpub_info(UniValue::VOBJ);
                xpub_info.pushKV("xpub", EncodeExtPubKey(xpub));
                xpub_info.pushKV("has_private", has_xprv);
                if (priv && has_xprv) {
                    xpub_info.pushKV("xprv", EncodeExtKey(wallet_xprvs.at(xpub)));
                }
                xpub_info.pushKV("descriptors", std::move(descriptors));

                response.push_back(std::move(xpub_info));
            }

            return response;
        },
    };
}

static RPCMethod createwalletdescriptor()
{
    return RPCMethod{"createwalletdescriptor",
        "Creates the wallet's descriptor for the given address type. "
        "The address type must be one that the wallet does not already have a descriptor for."
        + HELP_REQUIRING_PASSPHRASE,
        {
            {"type", RPCArg::Type::STR, RPCArg::Optional::NO, "The address type the descriptor will produce. Options are " + FormatAllOutputTypes() + "."},
            {"options", RPCArg::Type::OBJ_NAMED_PARAMS, RPCArg::Optional::OMITTED, "", {
                {"internal", RPCArg::Type::BOOL, RPCArg::DefaultHint{"Both external and internal will be generated unless this parameter is specified"}, "Whether to only make one descriptor that is internal (if parameter is true) or external (if parameter is false)"},
                {"hdkey", RPCArg::Type::STR, RPCArg::DefaultHint{"The HD key used by all other active descriptors"}, "The HD key that the wallet knows the private key of, listed using 'gethdkeys', to use for this descriptor's key"},
            }},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::ARR, "descs", "The public descriptors that were added to the wallet",
                    {{RPCResult::Type::STR, "", ""}}
                }
            },
        },
        RPCExamples{
            HelpExampleCli("createwalletdescriptor", "bech32m")
            + HelpExampleRpc("createwalletdescriptor", R"("bech32m")")
        },
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
        {
            std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            std::optional<OutputType> output_type = ParseOutputType(request.params[0].get_str());
            if (!output_type) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, strprintf("Unknown address type '%s'", request.params[0].get_str()));
            }

            UniValue options{request.params[1].isNull() ? UniValue::VOBJ : request.params[1]};
            UniValue internal_only{options["internal"]};
            UniValue hdkey{options["hdkey"]};

            std::vector<bool> internals;
            if (internal_only.isNull()) {
                internals.push_back(false);
                internals.push_back(true);
            } else {
                internals.push_back(internal_only.get_bool());
            }

            LOCK(pwallet->cs_wallet);
            EnsureWalletIsUnlocked(*pwallet);

            CExtPubKey xpub;
            if (hdkey.isNull()) {
                HDPubKeyMap active_xpubs = pwallet->GetHDPubKeys(HDKeyFilter::Active);
                if (active_xpubs.size() != 1) {
                    throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Unable to determine which HD key to use from active descriptors. Please specify with 'hdkey'");
                }
                xpub = active_xpubs.begin()->first;
            } else {
                xpub = DecodeExtPubKey(hdkey.get_str());
                if (!xpub.pubkey.IsValid()) {
                    throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Unable to parse HD key. Please provide a valid xpub");
                }
            }

            std::optional<CKey> key = pwallet->GetKey(xpub.pubkey.GetID());
            if (!key) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, strprintf("Private key for %s is not known", EncodeExtPubKey(xpub)));
            }
            CExtKey active_hdkey(xpub, *key);

            std::vector<std::reference_wrapper<DescriptorScriptPubKeyMan>> spkms;
            WalletBatch batch{pwallet->GetDatabase()};
            for (bool internal : internals) {
                WalletDescriptor w_desc = GenerateWalletDescriptor(xpub, *output_type, internal);
                if (!pwallet->GetDescriptorScriptPubKeyMan(w_desc)) {
                    spkms.emplace_back(pwallet->SetupDescriptorScriptPubKeyMan(batch, active_hdkey, *output_type, internal));
                }
            }
            if (spkms.empty()) {
                throw JSONRPCError(RPC_WALLET_ERROR, "Descriptor already exists");
            }

            // Fetch each descspkm from the wallet in order to get the descriptor strings
            UniValue descs{UniValue::VARR};
            for (const auto& spkm : spkms) {
                std::string desc_str;
                bool ok = spkm.get().GetDescriptorString(desc_str, false);
                CHECK_NONFATAL(ok);
                descs.push_back(desc_str);
            }
            UniValue out{UniValue::VOBJ};
            out.pushKV("descs", std::move(descs));
            return out;
        }
    };
}

RPCMethod addhdkey()
{
    return RPCMethod{
        "addhdkey",
        "Add a BIP 32 HD key to the wallet that can be used with 'createwalletdescriptor'\n",
        {
            {"hdkey", RPCArg::Type::STR, RPCArg::DefaultHint{"Automatically generated new key"}, "The BIP 32 extended private key to add. If none is provided, a randomly generated one will be added."},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR, "xpub", "The xpub of the HD key that was added to the wallet"}
            },
        },
        RPCExamples{
            HelpExampleCli("addhdkey", "xprv") + HelpExampleRpc("addhdkey", R"("xprv")")
        },
        [&](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
        {
            std::shared_ptr<CWallet> const wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;

            if (wallet->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
                throw JSONRPCError(RPC_WALLET_ERROR, "addhdkey is not available for wallets without private keys");
            }

            EnsureWalletIsUnlocked(*wallet);

            CExtKey hdkey;
            if (request.params[0].isNull()) {
                CKey seed_key = GenerateRandomKey();
                hdkey.SetSeed(seed_key);
            } else {
                hdkey = DecodeExtKey(request.params[0].get_str());
                if (!hdkey.key.IsValid()) {
                    // Check if the user gave us an xpub and give a more descriptive error if so
                    CExtPubKey xpub = DecodeExtPubKey(request.params[0].get_str());
                    if (xpub.pubkey.IsValid()) {
                        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Extended public key (xpub) provided, but extended private key (xprv) is required");
                    } else {
                        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Could not parse HD key");
                    }
                }
            }

            LOCK(wallet->cs_wallet);
            std::string desc_str = "unused(" + EncodeExtKey(hdkey) + ")";
            FlatSigningProvider keys;
            std::string error;
            std::vector<std::unique_ptr<Descriptor>> descs = Parse(desc_str, keys, error, false);
            CHECK_NONFATAL(!descs.empty());
            WalletDescriptor w_desc(std::move(descs.at(0)), GetTime(), 0, 0, 0);
            if (wallet->GetDescriptorScriptPubKeyMan(w_desc) != nullptr) {
                throw JSONRPCError(RPC_WALLET_ERROR, "HD key already exists");
            }

            auto spkm = wallet->AddWalletDescriptor(w_desc, keys, /*label=*/"", /*internal=*/false);
            if (!spkm) {
                throw JSONRPCError(RPC_WALLET_ERROR, util::ErrorString(spkm).original);
            }

            UniValue response(UniValue::VOBJ);
            const DescriptorScriptPubKeyMan& desc_spkm = spkm->get();
            LOCK(desc_spkm.cs_desc_man);
            std::set<CPubKey> pubkeys;
            std::set<CExtPubKey> extpubs;
            desc_spkm.GetWalletDescriptor().descriptor->GetPubKeys(pubkeys, extpubs);
            CHECK_NONFATAL(pubkeys.size() == 0);
            CHECK_NONFATAL(extpubs.size() == 1);
            response.pushKV("xpub", EncodeExtPubKey(*extpubs.begin()));

            return response;
        },
    };
}

static RPCMethod exportwatchonlywallet()
{
    return RPCMethod{"exportwatchonlywallet",
        "Creates a wallet file at the specified destination containing a watchonly version "
        "of the current wallet. This watchonly wallet contains the wallet's public descriptors, "
        "its transactions, and address book data. Descriptors that use hardened derivation will "
        "only have a limited number of derived keys included in the export due to hardened "
        "derivation requiring private keys. Descriptors with unhardened derivation do not have "
        "this limitation. The watchonly wallet can be imported into another node using 'restorewallet'.",
        {
            {"destination", RPCArg::Type::STR, RPCArg::Optional::NO, "The path to the filename the exported watchonly wallet will be saved to"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR, "exported_file", "The full path that the file has been exported to"},
            },
        },
        RPCExamples{
            HelpExampleCli("exportwatchonlywallet", "\"/path/to/export.dat\"")
            + HelpExampleRpc("exportwatchonlywallet", "\"/path/to/export.dat\"")
        },
        [&](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
        {
            std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;
            WalletContext& context = EnsureWalletContext(request.context);

            std::string dest = request.params[0].get_str();

            LOCK(pwallet->cs_wallet);
            pwallet->TopUpKeyPool();
            util::Result<std::string> exported = ExportWatchOnlyWallet(*pwallet, fs::PathFromString(dest), context);
            if (!exported) {
                throw JSONRPCError(RPC_WALLET_ERROR, util::ErrorString(exported).original);
            }
            UniValue out{UniValue::VOBJ};
            out.pushKV("exported_file", *exported);
            return out;
        }
    };
}

RPCMethod derivehdkey()
{
    return RPCMethod{
        "derivehdkey",
        "Derive extended public or private key from HD key in the wallet at a given path.\n"
        "Derivation uses wallet private key material.\n"
        + HELP_REQUIRING_PASSPHRASE,
        {
            {"path", RPCArg::Type::STR, RPCArg::Optional::NO, "BIP 32 derivation path with at least one hardened step."},
            {"options", RPCArg::Type::OBJ_NAMED_PARAMS, RPCArg::Optional::OMITTED, "", {
                {"private", RPCArg::Type::BOOL, RPCArg::Default{false}, "Show private key"},
                {"hdkey", RPCArg::Type::STR, RPCArg::DefaultHint{"Either the HD key of an unused(KEY) descriptor, or any other active descriptor."}, "The HD key that the wallet knows the private key of, listed using 'gethdkeys', to use for derivation"},
            }},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "", {
                {RPCResult::Type::STR, "origin", "Fingerprint and path for use in descriptors"},
                {RPCResult::Type::STR, "xpub", "The extended public key"},
                {RPCResult::Type::STR, "xprv", /*optional=*/true, "The extended private key if \"private\" is true"},
            },
        },
        RPCExamples{
            HelpExampleCli("derivehdkey", "m/87h/0h/0h") + HelpExampleRpc("derivehdkey", "\"m/87h/0h/0h\"")
            + HelpExampleCliNamed("derivehdkey", {{"path", "m/87h/0h/0h"}, {"private", "true"}})
            + HelpExampleRpcNamed("derivehdkey", {{"path", "m/87h/0h/0h"}, {"private", "true"}})
        },
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
        {
            const std::shared_ptr<const CWallet> wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;

            if (wallet->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
                // Watch-only wallets can't contain unused(KEY) descriptors
                throw JSONRPCError(RPC_WALLET_ERROR, "derivehdkey is not available for watch-only wallets");
            }

            std::vector<uint32_t> path = ParsePathBIP32(request.params[0].get_str());
            UniValue options{request.params[1].isNull() ? UniValue::VOBJ : request.params[1]};
            const bool priv{options.exists("private") ? options["private"].get_bool() : false};
            UniValue hdkey{options["hdkey"]};
            if (!HasHardenedDerivation(path)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Derivation path requires at least one hardened step");
            }

            LOCK(wallet->cs_wallet);

            // The RPC requires a hardened derivation step, so always unlock
            // the wallet.
            EnsureWalletIsUnlocked(*wallet);

            CExtPubKey xpub;
            if (!hdkey.isNull()) {
                xpub = DecodeExtPubKey(hdkey.get_str());
                if (!xpub.pubkey.IsValid()) {
                    throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Unable to parse HD key. Please provide a valid xpub");
                }

                // Accept an xpub from an active or unused(KEY) descriptor, but
                // not from a (used) inactive one.
                std::set<CExtPubKey> xpub_candidates;
                for (const auto& candidate : wallet->GetHDPubKeys(HDKeyFilter::UnusedKey)) {
                    xpub_candidates.insert(candidate.first);
                }
                for (const auto& candidate : wallet->GetHDPubKeys(HDKeyFilter::Active)) {
                    xpub_candidates.insert(candidate.first);
                }
                if (!xpub_candidates.contains(xpub)) {
                    throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "HD key is not used by an active or unused(KEY) descriptor");
                }
            }

            // If hdkey was not specified, try to look it up. First consider
            // unused(KEY) descriptors. Otherwise look for active descriptors.
            if (hdkey.isNull()) {
                HDPubKeyMap wallet_xpubs{wallet->GetHDPubKeys(HDKeyFilter::UnusedKey)};

                if (wallet_xpubs.size() > 1) {
                    throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Unable to determine which HD key to use. Please specify with 'hdkey'");
                } else if (wallet_xpubs.size() == 1) {
                    xpub = wallet_xpubs.begin()->first;
                } else {
                    HDPubKeyMap active_xpubs = wallet->GetHDPubKeys(HDKeyFilter::Active);
                    if (active_xpubs.empty()) {
                        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "No active or unused(KEY) descriptor found");
                    }

                    if (active_xpubs.size() > 1) {
                        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Unable to determine which HD key to use from active descriptors. Please specify with 'hdkey'");
                    }

                    xpub = active_xpubs.begin()->first;
                }
            }

            std::optional<CExtKey> xprv{wallet->GetExtKey(xpub)};
            if (!xprv) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, strprintf("Private key for %s is not known", EncodeExtPubKey(xpub)));
            }

            std::optional<std::pair<CExtKey, KeyOriginInfo>> child{DeriveExtKey(*xprv, path)};
            if (!child) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Unable to derive HD key at the requested path");
            }

            UniValue res{UniValue::VOBJ};

            const std::string fingerprint{HexStr(child->second.fingerprint)};

            res.pushKV("origin", strprintf("[%s%s]", fingerprint, FormatHDKeypath(child->second.path)));
            res.pushKV("xpub", EncodeExtPubKey(child->first.Neuter()));
            if (priv) {
                res.pushKV("xprv", EncodeExtKey(child->first));
            }
            return res;
        },
    };
}

// addresses
RPCMethod getaddressinfo();
RPCMethod getnewaddress();
RPCMethod getrawchangeaddress();
RPCMethod setlabel();
RPCMethod listaddressgroupings();
RPCMethod keypoolrefill();
RPCMethod getaddressesbylabel();
RPCMethod listlabels();
#ifdef ENABLE_EXTERNAL_SIGNER
RPCMethod walletdisplayaddress();
#endif // ENABLE_EXTERNAL_SIGNER

// backup
RPCMethod importprunedfunds();
RPCMethod removeprunedfunds();
RPCMethod importdescriptors();
RPCMethod listdescriptors();
RPCMethod backupwallet();
RPCMethod restorewallet();

// coins
RPCMethod getreceivedbyaddress();
RPCMethod getreceivedbylabel();
RPCMethod getbalance();
RPCMethod getunconfirmedbalance();
RPCMethod lockunspent();
RPCMethod listlockunspent();
RPCMethod getbalances();
RPCMethod listunspent();

// encryption
RPCMethod walletpassphrase();
RPCMethod walletpassphrasechange();
RPCMethod walletlock();
RPCMethod encryptwallet();

// spend
RPCMethod sendtoaddress();
RPCMethod sendmany();
RPCMethod fundrawtransaction();
RPCMethod bumpfee();
RPCMethod psbtbumpfee();
RPCMethod send();
RPCMethod sendall();
RPCMethod walletprocesspsbt();

RPCMethod walletcreatefundedpsbt();
RPCMethod signrawtransactionwithwallet();

// signmessage
RPCMethod signmessage();

// transactions
RPCMethod listreceivedbyaddress();
RPCMethod listreceivedbylabel();
RPCMethod listtransactions();
RPCMethod listsinceblock();
RPCMethod gettransaction();
RPCMethod abandontransaction();
RPCMethod rescanblockchain();
RPCMethod abortrescan();

std::span<const CRPCCommand> GetWalletRPCCommands()
{
    static const CRPCCommand commands[]{
        {"rawtransactions", &fundrawtransaction},
        {"wallet", &abandontransaction},
        {"wallet", &abortrescan},
        {"wallet", &addhdkey},
        {"wallet", &backupwallet},
        {"wallet", &bumpfee},
        {"wallet", &psbtbumpfee},
        {"wallet", &createwallet},
        {"wallet", &createwalletdescriptor},
        {"wallet", &createbees},
        {"wallet", &getbeecreationtxid},
        {"wallet", &getbctinfo},
        {"wallet", &gethiveinfo},
        // Keep network population RPC registration adjacent to wallet Hive RPCs.
        {"wallet", &getnetworkhiveinfo},
        {"wallet", &derivehdkey},
        {"wallet", &restorewallet},
        {"wallet", &encryptwallet},
        {"wallet", &exportwatchonlywallet},
        {"wallet", &getaddressesbylabel},
        {"wallet", &getaddressinfo},
        {"wallet", &getbalance},
        {"wallet", &getunconfirmedbalance},
        {"wallet", &gethdkeys},
        {"wallet", &getnewaddress},
        {"wallet", &getrawchangeaddress},
        {"wallet", &getreceivedbyaddress},
        {"wallet", &getreceivedbylabel},
        {"wallet", &gettransaction},
        {"wallet", &getbalances},
        {"wallet", &getwalletinfo},
        {"wallet", &importdescriptors},
        {"wallet", &importprunedfunds},
        {"wallet", &keypoolrefill},
        {"wallet", &listaddressgroupings},
        {"wallet", &listdescriptors},
        {"wallet", &listlabels},
        {"wallet", &listlockunspent},
        {"wallet", &listreceivedbyaddress},
        {"wallet", &listreceivedbylabel},
        {"wallet", &listsinceblock},
        {"wallet", &listtransactions},
        {"wallet", &listunspent},
        {"wallet", &listwalletdir},
        {"wallet", &listwallets},
        {"wallet", &loadwallet},
        {"wallet", &lockunspent},
        {"wallet", &migratewallet},
        {"wallet", &removeprunedfunds},
        {"wallet", &rescanblockchain},
        {"wallet", &send},
        {"wallet", &sendmany},
        {"wallet", &sendtoaddress},
        {"wallet", &setlabel},
        {"wallet", &setwalletflag},
        {"wallet", &signmessage},
        {"wallet", &signrawtransactionwithwallet},
        {"wallet", &simulaterawtransaction},
        {"wallet", &sendall},
        {"wallet", &unloadwallet},
        {"wallet", &walletcreatefundedpsbt},
#ifdef ENABLE_EXTERNAL_SIGNER
        {"wallet", &walletdisplayaddress},
#endif // ENABLE_EXTERNAL_SIGNER
        {"wallet", &walletlock},
        {"wallet", &walletpassphrase},
        {"wallet", &walletpassphrasechange},
        {"wallet", &walletprocesspsbt},
    };
    return commands;
}
} // namespace wallet
