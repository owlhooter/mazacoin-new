// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <qt/maza_hive_wallet_status.h>

#include <iostream>

namespace {
bool Check(bool condition, const char* reason)
{
    if (condition) return true;
    std::cerr << reason << '\n';
    return false;
}
} // namespace

int main()
{
    if (!Check(maza::qt::BeeKeeperAvailability(true, true) == "locked; unlock the wallet to allow Hive attempts",
               "Locked wallet must be shown as unable to attempt Hive mining")) return 1;
    if (!Check(maza::qt::BeeKeeperAvailability(false, true) == "enabled; attempts wake automatically on validated tip changes",
               "Unlocked wallet must be shown as automatically waking on validated tips")) return 1;
    if (!Check(maza::qt::BeeKeeperAvailability(false, false) == "disabled by wallet owner",
               "Disabled wallet BeeKeeper must be shown as disabled")) return 1;

    maza::qt::HiveWalletStatus status;
    maza::qt::AddWalletBct(status, 0, 40, 100);
    if (!Check(status.total == 1 && status.immature == 1 && status.mature == 0 && status.expired == 0,
               "Unconfirmed BCT must be counted but not mature or expired")) return 1;
    maza::qt::AddWalletBct(status, 39, 40, 100);
    if (!Check(status.total == 2 && status.immature == 2 && status.mature == 0,
               "BCT below exact testnet maturity must remain immature")) return 1;
    maza::qt::AddWalletBct(status, 40, 40, 100);
    if (!Check(status.total == 3 && status.immature == 3 && status.mature == 0 && status.expired == 0,
               "BCT at the Maza testnet threshold remains immature")) return 1;
    maza::qt::AddWalletBct(status, 41, 40, 100);
    if (!Check(status.total == 4 && status.immature == 3 && status.mature == 1 && status.expired == 0,
               "BCT matures one block after the Maza testnet threshold")) return 1;
    maza::qt::AddWalletBct(status, 140, 40, 100);
    if (!Check(status.total == 5 && status.immature == 3 && status.mature == 2 && status.expired == 0,
               "BCT at maturity-plus-lifespan remains live for its final block")) return 1;
    maza::qt::AddWalletBct(status, 141, 40, 100);
    if (!Check(status.total == 6 && status.immature == 3 && status.mature == 2 && status.expired == 1,
               "BCT expires one block after maturity-plus-lifespan")) return 1;
    maza::qt::AddWalletBct(status, -1, 40, 100);
    maza::qt::AddWalletBct(status, 40, -1, 100);
    maza::qt::AddWalletBct(status, 40, 40, -1);
    if (!Check(status.total == 6 && status.immature == 3 && status.mature == 2 && status.expired == 1,
               "Negative depth or invalid Hive age parameters must fail closed")) return 1;
    if (!Check(status.total == status.immature + status.mature + status.expired,
               "Every counted testnet BCT must belong to exactly one status category")) return 1;
    maza::qt::HiveWalletStatus mainnet;
    maza::qt::AddWalletBct(mainnet, 719, 720, 10080);
    if (!Check(mainnet.total == 1 && mainnet.immature == 1 && mainnet.mature == 0 && mainnet.expired == 0,
               "Mainnet BCT below 720-block maturity must remain immature")) return 1;
    maza::qt::AddWalletBct(mainnet, 720, 720, 10080);
    if (!Check(mainnet.total == 2 && mainnet.immature == 2 && mainnet.mature == 0 && mainnet.expired == 0,
               "Mainnet BCT at 720 blocks remains immature")) return 1;
    maza::qt::AddWalletBct(mainnet, 721, 720, 10080);
    if (!Check(mainnet.total == 3 && mainnet.immature == 2 && mainnet.mature == 1 && mainnet.expired == 0,
               "Mainnet BCT matures one block after 720")) return 1;
    maza::qt::AddWalletBct(mainnet, 10800, 720, 10080);
    if (!Check(mainnet.total == 4 && mainnet.immature == 2 && mainnet.mature == 2 && mainnet.expired == 0,
               "Mainnet BCT remains live through maturity-plus-lifespan")) return 1;
    maza::qt::AddWalletBct(mainnet, 10801, 720, 10080);
    if (!Check(mainnet.total == 5 && mainnet.immature == 2 && mainnet.mature == 2 && mainnet.expired == 1,
               "Mainnet BCT expires one block after maturity-plus-lifespan")) return 1;
    if (!Check(mainnet.total == mainnet.immature + mainnet.mature + mainnet.expired,
               "Every counted mainnet BCT must belong to exactly one status category")) return 1;
    maza::qt::HiveWalletStatus zero_lifespan;
    maza::qt::AddWalletBct(zero_lifespan, 0, 0, 0);
    maza::qt::AddWalletBct(zero_lifespan, 1, 0, 0);
    if (!Check(zero_lifespan.total == 2 && zero_lifespan.immature == 1 &&
                   zero_lifespan.mature == 1 && zero_lifespan.expired == 0,
               "Zero lifespan disables expiry but preserves strict maturity")) return 1;
    interfaces::WalletTx empty{};
    if (!Check(!maza::qt::IsWalletBct(empty, CScript{}),
               "Missing wallet transaction must not be classified as a BCT")) return 1;

    return 0;
}