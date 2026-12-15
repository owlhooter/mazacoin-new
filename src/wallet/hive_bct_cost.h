// Copyright (c) 2026-present The Maza Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_WALLET_HIVE_BCT_COST_H
#define BITCOIN_WALLET_HIVE_BCT_COST_H

#include <consensus/amount.h>
#include <consensus/params.h>
#include <util/result.h>

namespace wallet {
util::Result<CAmount> CalculateHiveBctCost(const Consensus::Params::Maza::HiveGate& hive,
                                          int height, int bee_count, bool contribute);
} // namespace wallet

#endif // BITCOIN_WALLET_HIVE_BCT_COST_H