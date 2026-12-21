// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_QT_MAZA_HIVE_WALLET_STATUS_H
#define BITCOIN_QT_MAZA_HIVE_WALLET_STATUS_H

#include <consensus/maza_hive_bct_lookup.h>
#include <interfaces/wallet.h>

#include <cstdint>
#include <string_view>

namespace maza::qt {

struct HiveWalletStatus {
    int total{0};
    int immature{0};
    int mature{0};
    int expired{0};
};

inline std::string_view BeeKeeperAvailability(bool wallet_locked, bool enabled)
{
    if (wallet_locked) return "locked; unlock the wallet to allow Hive attempts";
    return enabled ? "enabled; attempts wake automatically on validated tip changes"
                   : "disabled by wallet owner";
}

inline bool IsWalletBct(const interfaces::WalletTx& wallet_tx, const CScript& creation_script)
{
    if (!wallet_tx.tx) return false;
    const CTxOut* bct{maza::CanonicalBctOutput(wallet_tx.tx->vout)};
    return bct && maza::BctHoneyScript(bct->scriptPubKey, creation_script).has_value();
}

inline void AddWalletBct(HiveWalletStatus& summary, int depth, int maturity, int lifespan)
{
    // Wallet status can be unavailable while a transaction is unconfirmed or
    // chain state is changing. Do not let a negative sentinel depth or invalid
    // chain parameters count as an immature/mature BCT.
    if (depth < 0 || maturity < 0 || lifespan < 0) return;
    ++summary.total;
    const int64_t lifetime{static_cast<int64_t>(maturity) + lifespan};
    const bool expired{lifespan > 0 && static_cast<int64_t>(depth) > lifetime};
    if (expired) {
        ++summary.expired;
    } else if (depth > maturity) {
        ++summary.mature;
    } else {
        ++summary.immature;
    }
}

} // namespace maza::qt

#endif // BITCOIN_QT_MAZA_HIVE_WALLET_STATUS_H