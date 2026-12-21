// Copyright (c) 2026 The Maza developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/license/mit/.

#ifndef MAZA_NODE_MAZA_HIVE_BEEKEEPER_H
#define MAZA_NODE_MAZA_HIVE_BEEKEEPER_H

#include <uint256.h>

namespace wallet {
struct WalletContext;
} // namespace wallet

namespace node {
//! Return whether a solved Hive attempt belongs to the currently active tip.
//! Kept pure so the stale-solution cancellation boundary is directly tested.
bool IsHiveTipStale(const uint256& expected_hash, int expected_height,
                    const uint256& current_hash, int current_height);

//! Install the node-owned BeeKeeper wake continuation on every wallet loaded
//! so far. Called from init after the wallet chain client has started, so the
//! callback can see the live ChainstateManager and mempool.
//!
//! Why this lives in the node library: the wallet library must stay linkable
//! by the offline bitcoin-wallet tool, which has no ChainstateManager,
//! mempool, or BlockAssembler. Every BeeKeeper step that needs node
//! internals — the winning-bee scan against the parent-derived compact nBits,
//! wallet-owned template assembly, and internal block processing — is
//! compiled here (including the CWallet::CreateHiveBlockTemplate and
//! CWallet::ProcessHiveBlock definitions, whose declarations remain in
//! wallet/wallet.h).
void InstallBeeKeeperWakeCallbacks(wallet::WalletContext& context);
} // namespace node

#endif // MAZA_NODE_MAZA_HIVE_BEEKEEPER_H
