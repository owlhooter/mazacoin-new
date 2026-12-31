// Copyright (c) 2017-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_WALLET_RPC_UTIL_H
#define BITCOIN_WALLET_RPC_UTIL_H

#include <rpc/util.h>
#include <script/script.h>
#include <wallet/wallet.h>

#include <any>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

class JSONRPCRequest;
class UniValue;
struct bilingual_str;

namespace wallet {
enum class DatabaseStatus;
struct WalletContext;

extern const std::string HELP_REQUIRING_PASSPHRASE;

inline const RPCResult RESULT_LAST_PROCESSED_BLOCK { RPCResult::Type::OBJ, "lastprocessedblock", "hash and height of the block this information was generated on",{
    {RPCResult::Type::STR_HEX, "hash", "hash of the block this information was generated on"},
    {RPCResult::Type::NUM, "height", "height of the block this information was generated on"}}
};

/**
 * Figures out what wallet, if any, to use for a JSONRPCRequest.
 *
 * @param[in] request JSONRPCRequest that wishes to access a wallet
 * @return nullptr if no wallet should be used, or a pointer to the CWallet
 */
std::shared_ptr<CWallet> GetWalletForJSONRPCRequest(const JSONRPCRequest& request);
std::optional<std::string> GetWalletNameFromJSONRPCRequest(const JSONRPCRequest& request);
/**
 * Ensures that a wallet name is specified across the endpoint and wallet_name.
 * Throws `RPC_INVALID_PARAMETER` if none or different wallet names are specified.
 */
std::string EnsureUniqueWalletName(const JSONRPCRequest& request, std::optional<std::string_view> wallet_name);

void EnsureWalletIsUnlocked(const CWallet&);
WalletContext& EnsureWalletContext(const std::any& context);

bool GetAvoidReuseFlag(const CWallet& wallet, const UniValue& param);
std::string LabelFromValue(const UniValue& value);
//! Fetch parent descriptors of this scriptPubKey.
void PushParentDescriptors(const CWallet& wallet, const CScript& script_pubkey, UniValue& entry);

void HandleWalletError(const std::shared_ptr<CWallet>& wallet, DatabaseStatus& status, bilingual_str& error);
void AppendLastProcessedBlock(UniValue& entry, const CWallet& wallet) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet);
//! Add a nonnegative amount without exceeding the active network's money range.
bool AddAmountInMoneyRange(CAmount& total, CAmount amount);
//! Add a nonnegative Hive population count without overflowing int.
bool AddHivePopulationCount(int& total, int increment);
//! Add a signed balance delta without overflowing CAmount; failure leaves total unchanged.
bool AddBalanceChange(CAmount& total, CAmount delta);
//! Check a signed wallet balance change against the active Maza amount limit.
bool BalanceChangeInMoneyRange(CAmount amount);
//! Add an owned wallet output to a signed balance change after validating its amount.
bool AddWalletOutputCredit(CAmount& total, CAmount credit);
//! Apply a simulated transaction input's raw value and its distinct wallet debit atomically.
bool AddSimulatedTransactionInput(CAmount& total_input_value, CAmount& balance_change,
                                 CAmount input_value, CAmount wallet_debit);
//! Infer an exact Hive bee count from a gross BCT cost and per-bee cost.
bool InferHiveBeeCount(CAmount gross, CAmount cost_per_bee, int& bee_count);
//! Compute a send-all amount after fees, saturating at zero when fees consume the input.
bool CalculateSendAllEffectiveValue(CAmount input, CAmount size_fee, CAmount bump_fee, CAmount& effective_value);
//! Split a send-all remainder among unassigned destinations without exceeding the active money range.
bool CalculateSendAllRemainderShare(CAmount remainder, size_t recipient_count, size_t recipient_index, CAmount& share);
} //  namespace wallet

#endif // BITCOIN_WALLET_RPC_UTIL_H
