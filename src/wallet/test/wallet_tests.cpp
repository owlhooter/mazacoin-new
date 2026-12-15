// Copyright (c) 2012-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/wallet.h>

#include <cstdint>
#include <future>

#include <memory>
#include <vector>

#include <addresstype.h>
#include <consensus/merkle.h>
#include <consensus/maza_hive_bct_script.h>
#include <consensus/maza_hive_binding.h>
#include <consensus/maza_hive_challenge.h>
#include <consensus/maza_hive_proof_decode.h>
#include <interfaces/chain.h>
#include <key_io.h>
#include <node/blockstorage.h>
#include <node/miner.h>
#include <node/types.h>
#include <policy/policy.h>
#include <rpc/server.h>
#include <script/solver.h>
#include <test/util/common.h>
#include <test/util/logging.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <util/translation.h>
#include <validation.h>
#include <validationinterface.h>
#include <wallet/coincontrol.h>
#include <wallet/context.h>
#include <wallet/hive_bct_cost.h>
#include <wallet/receive.h>
#include <wallet/spend.h>
#include <wallet/test/util.h>
#include <wallet/test/wallet_test_fixture.h>

#include <boost/test/unit_test.hpp>
#include <univalue.h>

using node::MAX_BLOCKFILE_SIZE;

namespace wallet {

// Ensure that fee levels defined in the wallet are at least as high
// as the default levels for node policy.
static_assert(DEFAULT_TRANSACTION_MINFEE >= DEFAULT_MIN_RELAY_TX_FEE, "wallet minimum fee is smaller than default relay fee");
static_assert(WALLET_INCREMENTAL_RELAY_FEE >= DEFAULT_INCREMENTAL_RELAY_FEE, "wallet incremental fee is smaller than default incremental relay fee");

BOOST_FIXTURE_TEST_SUITE(wallet_tests, WalletTestingSetup)

static CMutableTransaction TestSimpleSpend(const CTransaction& from, uint32_t index, const CKey& key, const CScript& pubkey)
{
    CMutableTransaction mtx;
    mtx.vout.emplace_back(from.vout[index].nValue - DEFAULT_TRANSACTION_MAXFEE, pubkey);
    mtx.vin.push_back({CTxIn{from.GetHash(), index}});
    FillableSigningProvider keystore;
    keystore.AddKey(key);
    std::map<COutPoint, Coin> coins;
    coins[mtx.vin[0].prevout].out = from.vout[index];
    std::map<int, bilingual_str> input_errors;
    BOOST_CHECK(SignTransaction(mtx, &keystore, coins, {.sighash_type = SIGHASH_ALL}, input_errors));
    return mtx;
}

static void AddKey(CWallet& wallet, const CKey& key)
{
    LOCK(wallet.cs_wallet);
    FlatSigningProvider provider;
    std::string error;
    auto descs = Parse("combo(" + EncodeSecret(key) + ")", provider, error, /* require_checksum=*/ false);
    assert(descs.size() == 1);
    auto& desc = descs.at(0);
    WalletDescriptor w_desc(std::move(desc), 0, 0, 1, 1);
    Assert(wallet.AddWalletDescriptor(w_desc, provider, "", false));
}

BOOST_FIXTURE_TEST_CASE(update_non_range_descriptor, TestingSetup)
{
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    {
        LOCK(wallet.cs_wallet);
        wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        auto key{GenerateRandomKey()};
        auto desc_str{"combo(" + EncodeSecret(key) + ")"};
        FlatSigningProvider provider;
        std::string error;
        auto descs{Parse(desc_str, provider, error, /* require_checksum=*/ false)};
        auto& desc{descs.at(0)};
        WalletDescriptor w_desc{std::move(desc), 0, 0, 0, 0};
        BOOST_CHECK(wallet.AddWalletDescriptor(w_desc, provider, "", false));
        // Wallet should update the non-range descriptor successfully
        BOOST_CHECK(wallet.AddWalletDescriptor(w_desc, provider, "", false));
    }
}

BOOST_FIXTURE_TEST_CASE(scan_for_wallet_transactions, TestChain100Setup)
{
    // Cap last block file size, and mine new block in a new block file.
    CBlockIndex* oldTip = WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain().Tip());
    WITH_LOCK(::cs_main, m_node.chainman->m_blockman.GetBlockFileInfo(oldTip->GetBlockPos().nFile)->nSize = MAX_BLOCKFILE_SIZE);
    const CAmount old_reward = m_coinbase_txns.back()->vout.at(0).nValue;
    const CAmount new_reward = CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx.at(0)->vout.at(0).nValue;
    CBlockIndex* newTip = WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain().Tip());

    // Verify ScanForWalletTransactions fails to read an unknown start block.
    {
        CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
        {
            LOCK(wallet.cs_wallet);
            LOCK(Assert(m_node.chainman)->GetMutex());
            wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
            wallet.SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        }
        AddKey(wallet, coinbaseKey);
        WalletRescanReserver reserver(wallet);
        reserver.reserve();
        CWallet::ScanResult result = wallet.ScanForWalletTransactions(/*start_block=*/{}, /*start_height=*/0, /*max_height=*/{}, reserver, /*save_progress=*/false);
        BOOST_CHECK_EQUAL(result.status, CWallet::ScanResult::FAILURE);
        BOOST_CHECK(result.last_failed_block.IsNull());
        BOOST_CHECK(result.last_scanned_block.IsNull());
        BOOST_CHECK(!result.last_scanned_height);
        BOOST_CHECK_EQUAL(GetBalance(wallet).m_mine_immature, 0);
    }

    // Verify ScanForWalletTransactions picks up transactions in both the old
    // and new block files.
    {
        CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
        {
            LOCK(wallet.cs_wallet);
            LOCK(Assert(m_node.chainman)->GetMutex());
            wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
            wallet.SetLastBlockProcessed(newTip->nHeight, newTip->GetBlockHash());
        }
        AddKey(wallet, coinbaseKey);
        WalletRescanReserver reserver(wallet);
        std::chrono::steady_clock::time_point fake_time;
        reserver.setNow([&] { fake_time += 60s; return fake_time; });
        reserver.reserve();

        {
            CBlockLocator locator;
            BOOST_CHECK(WalletBatch{wallet.GetDatabase()}.ReadBestBlock(locator));
            BOOST_REQUIRE(!locator.IsNull());
            BOOST_CHECK(locator.vHave.front() == newTip->GetBlockHash());
        }

        CWallet::ScanResult result = wallet.ScanForWalletTransactions(/*start_block=*/oldTip->GetBlockHash(), /*start_height=*/oldTip->nHeight, /*max_height=*/{}, reserver, /*save_progress=*/true);
        BOOST_CHECK_EQUAL(result.status, CWallet::ScanResult::SUCCESS);
        BOOST_CHECK(result.last_failed_block.IsNull());
        BOOST_CHECK_EQUAL(result.last_scanned_block, newTip->GetBlockHash());
        BOOST_CHECK_EQUAL(*result.last_scanned_height, newTip->nHeight);
        BOOST_CHECK_EQUAL(GetBalance(wallet).m_mine_immature, old_reward + new_reward);

        {
            CBlockLocator locator;
            BOOST_CHECK(WalletBatch{wallet.GetDatabase()}.ReadBestBlock(locator));
            BOOST_REQUIRE(!locator.IsNull());
            BOOST_CHECK(locator.vHave.front() == newTip->GetBlockHash());
        }
    }

    // Prune the older block file.
    int file_number;
    {
        LOCK(cs_main);
        file_number = oldTip->GetBlockPos().nFile;
        Assert(m_node.chainman)->m_blockman.PruneOneBlockFile(file_number);
    }
    m_node.chainman->m_blockman.UnlinkPrunedFiles({file_number});

    // Verify ScanForWalletTransactions only picks transactions in the new block
    // file.
    {
        CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
        {
            LOCK(wallet.cs_wallet);
            LOCK(Assert(m_node.chainman)->GetMutex());
            wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
            wallet.SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        }
        AddKey(wallet, coinbaseKey);
        WalletRescanReserver reserver(wallet);
        reserver.reserve();
        CWallet::ScanResult result = wallet.ScanForWalletTransactions(/*start_block=*/oldTip->GetBlockHash(), /*start_height=*/oldTip->nHeight, /*max_height=*/{}, reserver, /*save_progress=*/false);
        BOOST_CHECK_EQUAL(result.status, CWallet::ScanResult::FAILURE);
        BOOST_CHECK_EQUAL(result.last_failed_block, oldTip->GetBlockHash());
        BOOST_CHECK_EQUAL(result.last_scanned_block, newTip->GetBlockHash());
        BOOST_CHECK_EQUAL(*result.last_scanned_height, newTip->nHeight);
        BOOST_CHECK_EQUAL(GetBalance(wallet).m_mine_immature, new_reward);
    }

    // Prune the remaining block file.
    {
        LOCK(cs_main);
        file_number = newTip->GetBlockPos().nFile;
        Assert(m_node.chainman)->m_blockman.PruneOneBlockFile(file_number);
    }
    m_node.chainman->m_blockman.UnlinkPrunedFiles({file_number});

    // Verify ScanForWalletTransactions scans no blocks.
    {
        CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
        {
            LOCK(wallet.cs_wallet);
            LOCK(Assert(m_node.chainman)->GetMutex());
            wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
            wallet.SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        }
        AddKey(wallet, coinbaseKey);
        WalletRescanReserver reserver(wallet);
        reserver.reserve();
        CWallet::ScanResult result = wallet.ScanForWalletTransactions(/*start_block=*/oldTip->GetBlockHash(), /*start_height=*/oldTip->nHeight, /*max_height=*/{}, reserver, /*save_progress=*/false);
        BOOST_CHECK_EQUAL(result.status, CWallet::ScanResult::FAILURE);
        BOOST_CHECK_EQUAL(result.last_failed_block, newTip->GetBlockHash());
        BOOST_CHECK(result.last_scanned_block.IsNull());
        BOOST_CHECK(!result.last_scanned_height);
        BOOST_CHECK_EQUAL(GetBalance(wallet).m_mine_immature, 0);
    }
}

BOOST_FIXTURE_TEST_CASE(scan_for_wallet_transactions_abort, TestChain100Setup)
{
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    uint256 genesis_hash;
    {
        LOCK(wallet.cs_wallet);
        LOCK(Assert(m_node.chainman)->GetMutex());
        wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        wallet.SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        genesis_hash = m_node.chainman->ActiveChain().Genesis()->GetBlockHash();
    }

    // An abort requested while no rescan is held is stale and must
    // not cancel a later scan.
    wallet.AbortRescan();
    WalletRescanReserver reserver(wallet);
    BOOST_CHECK(reserver.reserve());
    BOOST_CHECK(!wallet.IsAbortingRescan());

    // An abort requested after the reservation but before the scan starts
    // (e.g. while importdescriptors is still deriving keys) must cancel the
    // scan.
    wallet.AbortRescan();
    CWallet::ScanResult result = wallet.ScanForWalletTransactions(genesis_hash, /*start_height=*/0, /*max_height=*/{}, reserver, /*save_progress=*/false);
    BOOST_CHECK_EQUAL(result.status, CWallet::ScanResult::USER_ABORT);
    BOOST_CHECK(result.last_scanned_block.IsNull());
    BOOST_CHECK(!result.last_scanned_height);
    BOOST_CHECK(result.last_failed_block.IsNull());
}

// This test verifies that wallet settings can be added and removed
// concurrently, ensuring no race conditions occur during either process.
BOOST_FIXTURE_TEST_CASE(write_wallet_settings_concurrently, TestingSetup)
{
    auto chain = m_node.chain.get();
    const auto NUM_WALLETS{5};

    // Since we're counting the number of wallets, ensure we start without any.
    BOOST_REQUIRE(chain->getRwSetting("wallet").isNull());

    const auto& check_concurrent_wallet = [&](const auto& settings_function, int num_expected_wallets) {
        std::vector<std::thread> threads;
        threads.reserve(NUM_WALLETS);
        for (auto i{0}; i < NUM_WALLETS; ++i) threads.emplace_back(settings_function, i);
        for (auto& t : threads) t.join();

        auto wallets = chain->getRwSetting("wallet");
        BOOST_CHECK_EQUAL(wallets.getValues().size(), num_expected_wallets);
    };

    // Add NUM_WALLETS wallets concurrently, ensure we end up with NUM_WALLETS stored.
    check_concurrent_wallet([&chain](int i) {
        Assert(AddWalletSetting(*chain, strprintf("wallet_%d", i)));
    },
                            /*num_expected_wallets=*/NUM_WALLETS);

    // Remove NUM_WALLETS wallets concurrently, ensure we end up with 0 wallets.
    check_concurrent_wallet([&chain](int i) {
        Assert(RemoveWalletSetting(*chain, strprintf("wallet_%d", i)));
    },
                            /*num_expected_wallets=*/0);
}

static int64_t AddTx(ChainstateManager& chainman, CWallet& wallet, uint32_t lockTime, std::chrono::seconds mock_time, int64_t blockTime)
{
    CMutableTransaction tx;
    TxState state = TxStateInactive{};
    tx.nLockTime = lockTime;
    FakeNodeClock clock{mock_time};
    CBlockIndex* block = nullptr;
    if (blockTime > 0) {
        LOCK(cs_main);
        auto inserted = chainman.BlockIndex().emplace(std::piecewise_construct, std::make_tuple(GetRandHash()), std::make_tuple());
        assert(inserted.second);
        const uint256& hash = inserted.first->first;
        block = &inserted.first->second;
        block->nTime = blockTime;
        block->phashBlock = &hash;
        state = TxStateConfirmed{hash, block->nHeight, /*index=*/0};
    }
    return wallet.AddToWallet(MakeTransactionRef(tx), state, [&](CWalletTx& wtx, bool /* new_tx */) {
        // Assign wtx.m_state to simplify test and avoid the need to simulate
        // reorg events. Without this, AddToWallet asserts false when the same
        // transaction is confirmed in different blocks.
        wtx.m_state = state;
        return true;
    })->nTimeSmart;
}

// Simple test to verify assignment of CWalletTx::nSmartTime value. Could be
// expanded to cover more corner cases of smart time logic.
BOOST_AUTO_TEST_CASE(ComputeTimeSmart)
{
    // New transaction should use clock time if lower than block time.
    BOOST_CHECK_EQUAL(AddTx(*m_node.chainman, m_wallet, 1, 100s, 120), 100);

    // Test that updating existing transaction does not change smart time.
    BOOST_CHECK_EQUAL(AddTx(*m_node.chainman, m_wallet, 1, 200s, 220), 100);

    // New transaction should use clock time if there's no block time.
    BOOST_CHECK_EQUAL(AddTx(*m_node.chainman, m_wallet, 2, 300s, 0), 300);

    // New transaction should use block time if lower than clock time.
    BOOST_CHECK_EQUAL(AddTx(*m_node.chainman, m_wallet, 3, 420s, 400), 400);

    // New transaction should use latest entry time if higher than
    // min(block time, clock time).
    BOOST_CHECK_EQUAL(AddTx(*m_node.chainman, m_wallet, 4, 500s, 390), 400);

    // If there are future entries, new transaction should use time of the
    // newest entry that is no more than 300 seconds ahead of the clock time.
    BOOST_CHECK_EQUAL(AddTx(*m_node.chainman, m_wallet, 5, 50s, 600), 300);
}

void TestLoadWallet(const std::string& name, DatabaseFormat format, std::function<void(std::shared_ptr<CWallet>)> f)
{
    node::NodeContext node;
    auto chain{interfaces::MakeChain(node)};
    DatabaseOptions options;
    options.require_format = format;
    DatabaseStatus status;
    bilingual_str error;
    std::vector<bilingual_str> warnings;
    auto database{MakeWalletDatabase(name, options, status, error)};
    auto wallet{std::make_shared<CWallet>(chain.get(), "", std::move(database))};
    BOOST_CHECK_EQUAL(wallet->PopulateWalletFromDB(error, warnings), DBErrors::LOAD_OK);
    WITH_LOCK(wallet->cs_wallet, f(wallet));
}

BOOST_FIXTURE_TEST_CASE(LoadReceiveRequests, TestingSetup)
{
    for (DatabaseFormat format : DATABASE_FORMATS) {
        const std::string name{strprintf("receive-requests-%i", format)};
        TestLoadWallet(name, format, [](std::shared_ptr<CWallet> wallet) EXCLUSIVE_LOCKS_REQUIRED(wallet->cs_wallet) {
            BOOST_CHECK(!wallet->IsAddressPreviouslySpent(PKHash()));
            WalletBatch batch{wallet->GetDatabase()};
            BOOST_CHECK(batch.WriteAddressPreviouslySpent(PKHash(), true));
            BOOST_CHECK(batch.WriteAddressPreviouslySpent(ScriptHash(), true));
            BOOST_CHECK(wallet->SetAddressReceiveRequest(batch, PKHash(), "0", "val_rr00"));
            BOOST_CHECK(wallet->EraseAddressReceiveRequest(batch, PKHash(), "0"));
            BOOST_CHECK(wallet->SetAddressReceiveRequest(batch, PKHash(), "1", "val_rr10"));
            BOOST_CHECK(wallet->SetAddressReceiveRequest(batch, PKHash(), "1", "val_rr11"));
            BOOST_CHECK(wallet->SetAddressReceiveRequest(batch, ScriptHash(), "2", "val_rr20"));
        });
        TestLoadWallet(name, format, [](std::shared_ptr<CWallet> wallet) EXCLUSIVE_LOCKS_REQUIRED(wallet->cs_wallet) {
            BOOST_CHECK(wallet->IsAddressPreviouslySpent(PKHash()));
            BOOST_CHECK(wallet->IsAddressPreviouslySpent(ScriptHash()));
            auto requests = wallet->GetAddressReceiveRequests();
            auto erequests = {"val_rr11", "val_rr20"};
            BOOST_CHECK_EQUAL_COLLECTIONS(requests.begin(), requests.end(), std::begin(erequests), std::end(erequests));
            RunWithinTxn(wallet->GetDatabase(), /*process_desc=*/"test", [](WalletBatch& batch){
                BOOST_CHECK(batch.WriteAddressPreviouslySpent(PKHash(), false));
                BOOST_CHECK(batch.EraseAddressData(ScriptHash()));
                return true;
            });
        });
        TestLoadWallet(name, format, [](std::shared_ptr<CWallet> wallet) EXCLUSIVE_LOCKS_REQUIRED(wallet->cs_wallet) {
            BOOST_CHECK(!wallet->IsAddressPreviouslySpent(PKHash()));
            BOOST_CHECK(!wallet->IsAddressPreviouslySpent(ScriptHash()));
            auto requests = wallet->GetAddressReceiveRequests();
            auto erequests = {"val_rr11"};
            BOOST_CHECK_EQUAL_COLLECTIONS(requests.begin(), requests.end(), std::begin(erequests), std::end(erequests));
        });
    }
}

class ListCoinsTestingSetup : public TestChain100Setup
{
public:
    ListCoinsTestingSetup()
    {
        CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
        wallet = CreateSyncedWallet(*m_node.chain, WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()), coinbaseKey);
    }

    ~ListCoinsTestingSetup()
    {
        wallet.reset();
    }

    CWalletTx& AddTx(CRecipient recipient)
    {
        CTransactionRef tx;
        CCoinControl dummy;
        {
            auto res = CreateTransaction(*wallet, {recipient}, /*change_pos=*/std::nullopt, dummy);
            BOOST_REQUIRE_MESSAGE(res, util::ErrorString(res).original);
            tx = res->tx;
        }
        wallet->CommitTransaction(tx);
        CMutableTransaction blocktx;
        {
            LOCK(wallet->cs_wallet);
            blocktx = CMutableTransaction(*wallet->mapWallet.at(tx->GetHash()).GetTx());
        }
        CreateAndProcessBlock({CMutableTransaction(blocktx)}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));

        LOCK(wallet->cs_wallet);
        LOCK(Assert(m_node.chainman)->GetMutex());
        wallet->SetLastBlockProcessed(wallet->GetLastBlockHeight() + 1, m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        auto it = wallet->mapWallet.find(tx->GetHash());
        BOOST_CHECK(it != wallet->mapWallet.end());
        it->second.m_state = TxStateConfirmed{m_node.chainman->ActiveChain().Tip()->GetBlockHash(), m_node.chainman->ActiveChain().Height(), /*index=*/1};
        return it->second;
    }

    std::unique_ptr<CWallet> wallet;
};

BOOST_FIXTURE_TEST_CASE(ListCoinsTest, ListCoinsTestingSetup)
{
    std::string coinbaseAddress = coinbaseKey.GetPubKey().GetID().ToString();

    // Confirm ListCoins initially returns 1 coin grouped under coinbaseKey
    // address.
    std::map<CTxDestination, std::vector<COutput>> list;
    {
        LOCK(wallet->cs_wallet);
        list = ListCoins(*wallet);
    }
    BOOST_CHECK_EQUAL(list.size(), 1U);
    BOOST_CHECK_EQUAL(std::get<PKHash>(list.begin()->first).ToString(), coinbaseAddress);
    BOOST_CHECK_EQUAL(list.begin()->second.size(), 1U);

    // Check initial balance from one mature coinbase transaction.
    BOOST_CHECK_EQUAL(m_coinbase_txns.front()->vout.at(0).nValue, WITH_LOCK(wallet->cs_wallet, return AvailableCoins(*wallet).GetTotalAmount()));

    // Add a transaction creating a change address, and confirm ListCoins still
    // returns the coin associated with the change address underneath the
    // coinbaseKey pubkey, even though the change address has a different
    // pubkey.
    AddTx(CRecipient{PubKeyDestination{{}}, 1 * COIN, /*subtract_fee=*/false});
    {
        LOCK(wallet->cs_wallet);
        list = ListCoins(*wallet);
    }
    BOOST_CHECK_EQUAL(list.size(), 1U);
    BOOST_CHECK_EQUAL(std::get<PKHash>(list.begin()->first).ToString(), coinbaseAddress);
    BOOST_CHECK_EQUAL(list.begin()->second.size(), 2U);

    // Lock both coins. Confirm number of available coins drops to 0.
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_EQUAL(AvailableCoins(*wallet).Size(), 2U);
    }
    for (const auto& group : list) {
        for (const auto& coin : group.second) {
            LOCK(wallet->cs_wallet);
            wallet->LockCoin(coin.outpoint, /*persist=*/false);
        }
    }
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_EQUAL(AvailableCoins(*wallet).Size(), 0U);
    }
    // Confirm ListCoins still returns same result as before, despite coins
    // being locked.
    {
        LOCK(wallet->cs_wallet);
        list = ListCoins(*wallet);
    }
    BOOST_CHECK_EQUAL(list.size(), 1U);
    BOOST_CHECK_EQUAL(std::get<PKHash>(list.begin()->first).ToString(), coinbaseAddress);
    BOOST_CHECK_EQUAL(list.begin()->second.size(), 2U);
}

BOOST_FIXTURE_TEST_CASE(MazaHiveCustomRecipientTest, ListCoinsTestingSetup)
{
    CScript honey_script;
    honey_script << OP_DUP << OP_HASH160;
    honey_script << std::vector<unsigned char>(20, 0x01) << OP_EQUALVERIFY << OP_CHECKSIG;
    CScript creation_script;
    creation_script << OP_DUP << OP_HASH160 << std::vector<unsigned char>(20, 0x02)
                    << OP_EQUALVERIFY << OP_CHECKSIG;
    const auto bct_script{maza::BuildBctHoneyScript(creation_script, honey_script)};
    BOOST_REQUIRE(bct_script);

    const CAmount amount{10 * COIN};
    CWalletTx& wtx = AddTx(CRecipient{CNoDestination{}, amount, false, *bct_script});
    bool found_bct{false};
    for (const auto& output : wtx.GetTx()->vout) {
        if (output.scriptPubKey == *bct_script) {
            BOOST_CHECK_EQUAL(output.nValue, amount);
            found_bct = true;
        }
    }
    BOOST_CHECK(found_bct);
}

BOOST_FIXTURE_TEST_CASE(MazaHiveWalletPayoutScriptTest, ListCoinsTestingSetup)
{
    const auto destination{Assert(wallet->GetNewDestination(OutputType::LEGACY, "hive-payout"))};
    const auto payout_script{wallet->GetHivePayoutScript(*destination)};
    BOOST_REQUIRE(payout_script);

    std::vector<std::vector<unsigned char>> solutions;
    BOOST_CHECK_EQUAL(Solver(*payout_script, solutions), TxoutType::PUBKEYHASH);

    const auto foreign{PKHash{uint160{std::vector<unsigned char>(20, 0x42)}}};
    BOOST_CHECK(!wallet->GetHivePayoutScript(foreign));
}

BOOST_FIXTURE_TEST_CASE(MazaCreateBeesCostValidation, ListCoinsTestingSetup)
{
    const auto& hive{Assert(m_node.chainman)->GetParams().GetConsensus().maza.hive_gate};

    const auto invalid_count{CalculateHiveBctCost(hive, /*height=*/100, /*bee_count=*/0, /*contribute=*/true)};
    BOOST_CHECK(!invalid_count);
    BOOST_CHECK_EQUAL(util::ErrorString(invalid_count).original, "bee_count must be positive");

    const auto invalid_height{CalculateHiveBctCost(hive, /*height=*/-1, /*bee_count=*/1, /*contribute=*/false)};
    BOOST_CHECK(!invalid_height);
    BOOST_CHECK_EQUAL(util::ErrorString(invalid_height).original, "BCT cost is undefined at this height");

    const auto too_many{CalculateHiveBctCost(hive, /*height=*/100, MAX_MONEY, /*contribute=*/false)};
    BOOST_CHECK(!too_many);
    BOOST_CHECK_EQUAL(util::ErrorString(too_many).original, "bee_count is too large");

    auto invalid_contribution{hive};
    invalid_contribution.contribution_factor = 1;
    const auto invalid_factor{CalculateHiveBctCost(invalid_contribution, /*height=*/100, /*bee_count=*/1, /*contribute=*/true)};
    BOOST_CHECK(!invalid_factor);
    BOOST_CHECK_EQUAL(util::ErrorString(invalid_factor).original, "Invalid Hive contribution factor");
}

BOOST_FIXTURE_TEST_CASE(MazaHiveMiningScriptsTest, ListCoinsTestingSetup)
{
    const auto destination{Assert(wallet->GetNewDestination(OutputType::LEGACY, "hive-mining"))};
    const auto scripts{wallet->CreateHiveMiningScripts(
        *destination, /*bee_nonce=*/7, /*bct_height=*/123,
        /*community_contribution=*/true,
        "0000000000000000000000000000000000000000000000000000000000000000",
        "wallet-owned-hive-challenge")};
    BOOST_REQUIRE(scripts);

    std::vector<std::vector<unsigned char>> solutions;
    BOOST_CHECK_EQUAL(Solver(scripts->second, solutions), TxoutType::PUBKEYHASH);
    BOOST_CHECK(!scripts->first.empty());
    BOOST_CHECK_EQUAL(scripts->first[0], OP_RETURN);
}

BOOST_FIXTURE_TEST_CASE(MazaHiveMiningScriptsRequireBctBinding, ListCoinsTestingSetup)
{
    const auto destination{Assert(wallet->GetNewDestination(OutputType::LEGACY, "hive-binding"))};
    const std::string txid(64, '0');
    BOOST_CHECK(!wallet->CreateHiveMiningScripts(*destination, /*bee_nonce=*/7,
                                                  /*bct_height=*/123,
                                                  /*community_contribution=*/false,
                                                  /*bct_txid=*/"",
                                                  /*deterministic_challenge=*/"challenge"));
    BOOST_CHECK(!wallet->CreateHiveMiningScripts(*destination, /*bee_nonce=*/7,
                                                  /*bct_height=*/123,
                                                  /*community_contribution=*/false,
                                                  txid,
                                                  /*deterministic_challenge=*/""));
    BOOST_CHECK(!wallet->CreateHiveMiningScripts(*destination, /*bee_nonce=*/7,
                                                  /*bct_height=*/123,
                                                  /*community_contribution=*/false,
                                                  std::string(64, 'g'),
                                                  /*deterministic_challenge=*/"challenge"));
    BOOST_CHECK(!wallet->CreateHiveMiningScripts(*destination, /*bee_nonce=*/7,
                                                  /*bct_height=*/123,
                                                  /*community_contribution=*/false,
                                                  std::string(63, '0'),
                                                  /*deterministic_challenge=*/"challenge"));
}

BOOST_FIXTURE_TEST_CASE(MazaHiveMiningScriptsWalletSignsConfirmedBinding, ListCoinsTestingSetup)
{
    const auto destination{Assert(wallet->GetNewDestination(OutputType::LEGACY, "hive-proof"))};
    const auto* tip{Assert(m_node.chainman)->ActiveChain().Tip()};
    BOOST_REQUIRE(tip);
    const auto challenge{maza::HiveChallenge(*tip)};
    BOOST_REQUIRE(challenge);

    // This is the smallest positive wallet-owned proof fixture: the destination
    // is wallet-controlled, the BCT identity is canonical hex, and the signing
    // challenge is derived from the active chain.  Template/process acceptance
    // remains a separate maturity-and-consensus fixture.
    const auto scripts{wallet->CreateHiveMiningScripts(
        *destination, /*bee_nonce=*/7, static_cast<uint32_t>(tip->nHeight),
        /*community_contribution=*/false,
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        *challenge)};
    BOOST_REQUIRE(scripts);
    BOOST_REQUIRE(!scripts->first.empty());
    BOOST_CHECK(scripts->second == GetScriptForDestination(*destination));

    const auto proof{maza::DecodeHiveProofScript(
        std::span<const unsigned char>{scripts->first.data(), scripts->first.size()},
        static_cast<uint32_t>(tip->nHeight + 1), maza::HiveProofNetwork::REGTEST)};
    BOOST_REQUIRE(proof);
    BOOST_CHECK_EQUAL(proof->bee_nonce, 7U);
    BOOST_CHECK_EQUAL(proof->claimed_bct_height, static_cast<uint32_t>(tip->nHeight));
    BOOST_CHECK(!proof->community_contribution);
    BOOST_CHECK_EQUAL(proof->bct_txid_text,
                      "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
}

BOOST_FIXTURE_TEST_CASE(MazaHiveBlockTemplateWalletOwned, ListCoinsTestingSetup)
{
    const auto destination{Assert(wallet->GetNewDestination(OutputType::LEGACY, "hive-template"))};
    // A fabricated BCT binding must not produce a template: the internal
    // assembler validates the proof against chainstate before returning it.
    BOOST_CHECK_THROW(wallet->CreateHiveBlockTemplate(
        Assert(m_node.chainman)->ActiveChainstate(), m_node.mempool.get(), *destination,
        /*bee_nonce=*/7, /*bct_height=*/123, /*community_contribution=*/true,
        "0000000000000000000000000000000000000000000000000000000000000000",
        "wallet-owned-hive-challenge"), std::runtime_error);
}

BOOST_FIXTURE_TEST_CASE(MazaHiveBlockTemplateGestationBoundary, ListCoinsTestingSetup)
{
    const auto destination{Assert(wallet->GetNewDestination(OutputType::LEGACY, "hive-gestation-boundary"))};
    auto& chainstate{Assert(m_node.chainman)->ActiveChainstate()};
    const auto* tip{chainstate.m_chain.Tip()};
    BOOST_REQUIRE(tip);
    const auto gestation{chainstate.m_chainman.GetParams().GetConsensus().maza.hive_gate.bee_gestation_blocks};
    BOOST_REQUIRE_GE(tip->nHeight, static_cast<int>(gestation));

    // At exactly the consensus gestation boundary the age guard must not be
    // the rejecting condition. The fabricated binding is intentionally
    // rejected by the downstream BCT/proof validation seam.
    const auto bct_height{static_cast<uint32_t>(tip->nHeight - gestation)};
    BOOST_CHECK_THROW(wallet->CreateHiveBlockTemplate(
        chainstate, m_node.mempool.get(), *destination, /*bee_nonce=*/7,
        bct_height, /*community_contribution=*/true, std::string(64, '0'),
        "wallet-owned-hive-challenge"), std::runtime_error);
}

BOOST_FIXTURE_TEST_CASE(MazaHiveBlockTemplateMatureWalletBct, ListCoinsTestingSetup)
{
    const auto destination{Assert(wallet->GetNewDestination(OutputType::LEGACY, "hive-mature-bct"))};
    auto& chainstate{Assert(m_node.chainman)->ActiveChainstate()};
    const auto& hive{chainstate.m_chainman.GetParams().GetConsensus().maza.hive_gate};

    // Create the same sufficiently-sized BCT envelope used by createbees and
    // confirm it through the wallet before advancing the fixture chain. AddTx
    // mines the transaction into the active chain, so this fixture exercises
    // the confirmed-BCT path rather than only testing wallet-local guards.
    const CScript creation_script{hive.bee_creation_script.begin(), hive.bee_creation_script.end()};
    const auto payout_script{wallet->GetHivePayoutScript(*destination)};
    BOOST_REQUIRE(payout_script);
    const auto bct_script{maza::BuildBctHoneyScript(creation_script, *payout_script)};
    BOOST_REQUIRE(bct_script);
    BOOST_CHECK(maza::IsBctHoneyEnvelope(*bct_script));
    BOOST_CHECK(maza::MatchesBctHoney(*payout_script, *bct_script, creation_script));
    constexpr CAmount BCT_AMOUNT{1000 * COIN};
    CWalletTx& bct{AddTx(CRecipient{CNoDestination{}, BCT_AMOUNT, false, *bct_script})};
    // AddTx confirms the fixture transaction before returning.  Capture the
    // wallet's actual confirmation height rather than the pre-confirmation tip
    // height; the BeeKeeper path deliberately binds the request to this value.
    const auto* confirmed{std::get_if<TxStateConfirmed>(&bct.m_state)};
    BOOST_REQUIRE(confirmed);
    const uint32_t bct_height{static_cast<uint32_t>(confirmed->confirmed_block_height)};
    const std::string bct_txid{bct.GetHash().ToString()};
    BOOST_REQUIRE_EQUAL(bct_txid.size(), 64U);
    BOOST_REQUIRE_EQUAL(wallet->GetTxDepthInMainChain(bct), 1);

    // Maturity is a consensus block count, not wall-clock time. The miner-side
    // collector is stricter than the validator gate: mature strictly after
    // gestation depth (BctMaturityAt), so mine one block past the boundary.
    for (int i = 0; i < hive.bee_gestation_blocks + 1; ++i) {
        CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    }
    BOOST_REQUIRE_GE(chainstate.m_chain.Height() - static_cast<int>(bct_height),
                     static_cast<int>(hive.bee_gestation_blocks));

    // The tip lifecycle must hand the wallet-selected, mature BCT attempt to
    // the node-owned continuation.  Capture the typed payload here so this
    // test covers the wake boundary without creating a second chainstate or
    // using an external Hive submission path.
    std::optional<CWallet::BeeKeeperAttempt> wake_attempt;
    wallet->SetBeeKeeperWakeCallback([&wake_attempt](const CWallet::BeeKeeperAttempt& attempt) {
        wake_attempt = attempt;
    });
    const auto wake_result{wallet->WakeBeeKeeperForTip()};
    BOOST_CHECK_EQUAL(static_cast<int>(wake_result),
                      static_cast<int>(maza::BeeKeeperWakeState::GateResult::READY));
    BOOST_REQUIRE(wake_attempt);
    BOOST_CHECK_EQUAL(wake_attempt->bct_height, bct_height);
    BOOST_CHECK_EQUAL(wake_attempt->bct_txid, bct_txid);
    BOOST_CHECK_GT(wake_attempt->window_count, 0U);
    BOOST_CHECK(!wake_attempt->deterministic_challenge.empty());
    wallet->SetBeeKeeperWakeCallback({});

    // The BCT is now chain-confirmed and mature. Use the no-contribution
    // createbees form here: the fixture transaction intentionally contains
    // only the BCT output, while contribution-enabled createbees transactions
    // also carry the configured donation output. Use the active chain's
    // reconstructed challenge so this exercises the positive wallet-owned
    // template path rather than a donation-lookup rejection.
    const auto challenge{maza::HiveChallenge(*chainstate.m_chain.Tip())};
    BOOST_REQUIRE(challenge);
    // A mature BCT must be bound to the block that actually confirmed it;
    // an age-valid but fabricated height must not reach BeeKeeper.
    BOOST_CHECK_THROW(wallet->CreateHiveBlockTemplate(
        chainstate, m_node.mempool.get(), *destination, /*bee_nonce=*/7,
        bct_height + 1, /*community_contribution=*/true, bct_txid,
        *challenge), std::runtime_error);
    // The mature fixture must carry the persisted BCT honey into the wallet-owned
    // coinbase.  This is the positive acceptance milestone: template assembly
    // and internal processing, not an external submitblock surrogate.
    const auto template_result{wallet->CreateHiveBlockTemplate(
        chainstate, m_node.mempool.get(), *destination, /*bee_nonce=*/7,
        bct_height, /*community_contribution=*/false, bct_txid,
        *challenge)};
    BOOST_REQUIRE(template_result);

    // Keep the exact bytes crossing the wallet/node boundary visible.  The
    // consensus gate compares the candidate coinbase payout with the BCT's
    // persisted honey suffix, so a destination-level comparison alone cannot
    // diagnose a serialization or template-assembly mismatch.
    const auto& candidate_coinbase{*template_result->block.vtx.front()};
    BOOST_REQUIRE_GE(candidate_coinbase.vout.size(), 2U);
    const CTxOut* persisted_bct_output{nullptr};
    for (const auto& output : bct.GetTx()->vout) {
        if (maza::BctHoneyScript(output.scriptPubKey, creation_script)) {
            persisted_bct_output = &output;
            break;
        }
    }
    BOOST_REQUIRE(persisted_bct_output);
    const auto persisted_honey{maza::BctHoneyScript(persisted_bct_output->scriptPubKey,
                                                     creation_script)};
    BOOST_REQUIRE(persisted_honey);
    BOOST_CHECK_EQUAL_COLLECTIONS(candidate_coinbase.vout[1].scriptPubKey.begin(),
                                  candidate_coinbase.vout[1].scriptPubKey.end(),
                                  persisted_honey->begin(), persisted_honey->end());
    BOOST_CHECK_EQUAL_COLLECTIONS(candidate_coinbase.vout[1].scriptPubKey.begin(),
                                  candidate_coinbase.vout[1].scriptPubKey.end(),
                                  payout_script->begin(), payout_script->end());

    // The first coinbase output is the wallet-signed BeeKeeper proof. Decode
    // it through the same consensus boundary used by internal processing and
    // bind the result to the confirmed wallet BCT, rather than accepting only
    // a structurally plausible script.
    const auto decoded_proof{maza::DecodeHiveProofScript(
        candidate_coinbase.vout.front().scriptPubKey,
        static_cast<uint32_t>(chainstate.m_chain.Height() + 1),
        maza::HiveProofNetwork::REGTEST)};
    BOOST_REQUIRE(decoded_proof);
    BOOST_CHECK_EQUAL(decoded_proof->claimed_bct_height, bct_height);
    BOOST_CHECK_EQUAL(decoded_proof->bct_txid_text, bct_txid);

    // The consensus lookup reads the active coin view, not the wallet's
    // transaction cache.  Assert that both views expose the same BCT output so
    // a live-gate mismatch cannot be misattributed to wallet serialization.
    std::optional<Coin> active_bct_coin;
    for (unsigned int output{0}; output < bct.GetTx()->vout.size(); ++output) {
        const auto candidate{chainstate.CoinsTip().GetCoin(
            COutPoint(Txid::FromUint256(bct.GetHash().ToUint256()), output))};
        if (candidate && maza::BctHoneyScript(candidate->out.scriptPubKey, creation_script)) {
            active_bct_coin = candidate;
            break;
        }
    }
    BOOST_REQUIRE(active_bct_coin);
    BOOST_REQUIRE(!active_bct_coin->IsSpent());
    BOOST_CHECK_EQUAL(active_bct_coin->out.nValue, persisted_bct_output->nValue);
    BOOST_CHECK_EQUAL_COLLECTIONS(active_bct_coin->out.scriptPubKey.begin(),
                                  active_bct_coin->out.scriptPubKey.end(),
                                  persisted_bct_output->scriptPubKey.begin(),
                                  persisted_bct_output->scriptPubKey.end());

    // The wallet-owned block must be novel before it crosses the internal
    // ProcessNewBlock boundary; otherwise a valid state with new_block=false
    // is the generic duplicate/already-have result, not Hive acceptance.
    BOOST_CHECK(!m_node.chainman->m_blockman.LookupBlockIndex(template_result->block.GetHash()));
    BOOST_CHECK_EQUAL(template_result->block.hashMerkleRoot,
                      BlockMerkleRoot(template_result->block));


    bool new_block{false};
    BlockValidationState validation_state;
    BOOST_CHECK(wallet->ProcessHiveBlock(*m_node.chainman, m_node.mempool.get(), *destination,
                                          /*bee_nonce=*/7, bct_height,
                                          /*community_contribution=*/false, bct_txid,
                                          *challenge, &new_block, &validation_state));
    BOOST_TEST_MESSAGE("BeeKeeper internal validation state: " << validation_state.ToString());
    BOOST_CHECK(new_block);
}

BOOST_FIXTURE_TEST_CASE(MazaHiveProcessRejectClearsResult, ListCoinsTestingSetup)
{
    const auto destination{Assert(wallet->GetNewDestination(OutputType::LEGACY, "hive-reject"))};
    bool new_block{true};
    BlockValidationState validation_state;
    validation_state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "stale-test-state");

    // A malformed/unknown BCT must fail before internal block processing and
    // must not leak a caller's previous success or validation state into the
    // wallet-owned BeeKeeper result.
    BOOST_CHECK(!wallet->ProcessHiveBlock(
        *m_node.chainman, m_node.mempool.get(), *destination, /*bee_nonce=*/0,
        /*bct_height=*/0, /*community_contribution=*/false,
        std::string(64, '0'), "invalid-hive-challenge", &new_block,
        &validation_state));
    BOOST_CHECK(!new_block);
    BOOST_CHECK(validation_state.IsValid());
}

BOOST_FIXTURE_TEST_CASE(MazaHiveProcessRejectAllowsOmittedResults, ListCoinsTestingSetup)
{
    const auto destination{Assert(wallet->GetNewDestination(OutputType::LEGACY, "hive-reject-null"))};

    // The wallet-owned entry point is also callable by an internal BeeKeeper
    // worker that does not need caller result storage.  A rejected request must
    // remain a normal false return rather than dereferencing optional outputs.
    BOOST_CHECK(!wallet->ProcessHiveBlock(
        *m_node.chainman, m_node.mempool.get(), *destination, /*bee_nonce=*/0,
        /*bct_height=*/0, /*community_contribution=*/false,
        std::string(64, '0'), "invalid-hive-challenge", nullptr, nullptr));
}

BOOST_FIXTURE_TEST_CASE(MazaHiveProcessRejectsStaleChallenge, ListCoinsTestingSetup)
{
    const auto destination{Assert(wallet->GetNewDestination(OutputType::LEGACY, "hive-stale-challenge"))};
    bool new_block{true};
    BlockValidationState validation_state;
    validation_state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "stale-state");

    // A wallet-owned BeeKeeper request must reject a challenge that does not
    // match the active tip before template assembly, and must not leak either
    // stale caller state or a false-positive new-block result.
    BOOST_CHECK(!wallet->ProcessHiveBlock(
        *m_node.chainman, m_node.mempool.get(), *destination, /*bee_nonce=*/7,
        /*bct_height=*/123, /*community_contribution=*/false,
        std::string(64, '0'), "stale-challenge", &new_block, &validation_state));
    BOOST_CHECK(!new_block);
    BOOST_CHECK(validation_state.IsValid());
}

void TestCoinsResult(ListCoinsTest& context, OutputType out_type, CAmount amount,
                     std::map<OutputType, size_t>& expected_coins_sizes)
{
    LOCK(context.wallet->cs_wallet);
    util::Result<CTxDestination> dest = Assert(context.wallet->GetNewDestination(out_type, ""));
    CWalletTx& wtx = context.AddTx(CRecipient{*dest, amount, /*fSubtractFeeFromAmount=*/true});
    CoinFilterParams filter;
    filter.skip_locked = false;
    CoinsResult available_coins = AvailableCoins(*context.wallet, nullptr, std::nullopt, filter);
    // Lock outputs so they are not spent in follow-up transactions
    for (uint32_t i = 0; i < wtx.GetTx()->vout.size(); i++) context.wallet->LockCoin({wtx.GetHash(), i}, /*persist=*/false);
    for (const auto& [type, size] : expected_coins_sizes) BOOST_CHECK_EQUAL(size, available_coins.coins[type].size());
}

BOOST_FIXTURE_TEST_CASE(BasicOutputTypesTest, ListCoinsTest)
{
    std::map<OutputType, size_t> expected_coins_sizes;
    for (const auto& out_type : OUTPUT_TYPES) { expected_coins_sizes[out_type] = 0U; }

    // Verify our wallet has one usable coinbase UTXO before starting
    // This UTXO is a P2PK, so it should show up in the Other bucket
    expected_coins_sizes[OutputType::UNKNOWN] = 1U;
    CoinsResult available_coins = WITH_LOCK(wallet->cs_wallet, return AvailableCoins(*wallet));
    BOOST_CHECK_EQUAL(available_coins.Size(), expected_coins_sizes[OutputType::UNKNOWN]);
    BOOST_CHECK_EQUAL(available_coins.coins[OutputType::UNKNOWN].size(), expected_coins_sizes[OutputType::UNKNOWN]);

    // We will create a self transfer for each of the OutputTypes and
    // verify it is put in the correct bucket after running GetAvailablecoins
    //
    // For each OutputType, We expect 2 UTXOs in our wallet following the self transfer:
    //   1. One UTXO as the recipient
    //   2. One UTXO from the change, due to payment address matching logic

    for (const auto& out_type : OUTPUT_TYPES) {
        if (out_type == OutputType::UNKNOWN) continue;
        if (out_type == OutputType::BECH32M && Params().GetConsensus().maza.enabled) {
            LOCK(wallet->cs_wallet);
            const auto dest = wallet->GetNewDestination(out_type, "");
            BOOST_CHECK(!dest);
            BOOST_CHECK(util::ErrorString(dest).original.find("Taproot (bech32m) addresses are not available") != std::string::npos);
            continue;
        }
        expected_coins_sizes[out_type] = 2U;
        TestCoinsResult(*this, out_type, 1 * COIN, expected_coins_sizes);
    }
}

BOOST_FIXTURE_TEST_CASE(wallet_disableprivkeys, TestChain100Setup)
{
    const std::shared_ptr<CWallet> wallet = std::make_shared<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    LOCK(wallet->cs_wallet);
    wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    wallet->SetWalletFlag(WALLET_FLAG_DISABLE_PRIVATE_KEYS);
    BOOST_CHECK(!wallet->GetNewDestination(OutputType::BECH32, ""));
}

// Explicit calculation which is used to test the wallet constant
// We get the same virtual size due to rounding(weight/4) for both use_max_sig values
static size_t CalculateNestedKeyhashInputSize(bool use_max_sig)
{
    // Generate ephemeral valid pubkey
    CKey key = GenerateRandomKey();
    CPubKey pubkey = key.GetPubKey();

    // Generate pubkey hash
    uint160 key_hash(Hash160(pubkey));

    // Create inner-script to enter into keystore. Key hash can't be 0...
    CScript inner_script = CScript() << OP_0 << std::vector<unsigned char>(key_hash.begin(), key_hash.end());

    // Create outer P2SH script for the output
    uint160 script_id(Hash160(inner_script));
    CScript script_pubkey = CScript() << OP_HASH160 << std::vector<unsigned char>(script_id.begin(), script_id.end()) << OP_EQUAL;

    // Add inner-script to key store and key to watchonly
    FillableSigningProvider keystore;
    keystore.AddCScript(inner_script);
    keystore.AddKeyPubKey(key, pubkey);

    // Fill in dummy signatures for fee calculation.
    SignatureData sig_data;

    if (!ProduceSignature(keystore, use_max_sig ? DUMMY_MAXIMUM_SIGNATURE_CREATOR : DUMMY_SIGNATURE_CREATOR, script_pubkey, sig_data)) {
        // We're hand-feeding it correct arguments; shouldn't happen
        assert(false);
    }

    CTxIn tx_in;
    UpdateInput(tx_in, sig_data);
    return (size_t)GetVirtualTransactionInputSize(tx_in);
}

BOOST_FIXTURE_TEST_CASE(dummy_input_size_test, TestChain100Setup)
{
    BOOST_CHECK_EQUAL(CalculateNestedKeyhashInputSize(false), DUMMY_NESTED_P2WPKH_INPUT_SIZE);
    BOOST_CHECK_EQUAL(CalculateNestedKeyhashInputSize(true), DUMMY_NESTED_P2WPKH_INPUT_SIZE);
}

bool malformed_descriptor(std::ios_base::failure e)
{
    std::string s(e.what());
    return s.find("Missing checksum") != std::string::npos;
}

BOOST_FIXTURE_TEST_CASE(wallet_descriptor_test, BasicTestingSetup)
{
    std::vector<unsigned char> malformed_record;
    VectorWriter vw{malformed_record, 0};
    vw << std::string("notadescriptor");
    vw << uint64_t{0};
    vw << int32_t{0};
    vw << int32_t{0};
    vw << int32_t{1};

    SpanReader vr{malformed_record};
    std::optional<WalletDescriptor> w_desc;
    BOOST_CHECK_EXCEPTION(w_desc.emplace(WalletDescriptor::FromStream(deserialize, vr)), std::ios_base::failure, malformed_descriptor);
}

//! Test CWallet::CreateNew() and its behavior handling potential race
//! conditions if it's called the same time an incoming transaction shows up in
//! the mempool or a new block.
//!
//! It isn't possible to verify there aren't race condition in every case, so
//! this test just checks two specific cases and ensures that timing of
//! notifications in these cases doesn't prevent the wallet from detecting
//! transactions.
//!
//! In the first case, block and mempool transactions are created before the
//! wallet is loaded, but notifications about these transactions are delayed
//! until after it is loaded. The notifications are superfluous in this case, so
//! the test verifies the transactions are detected before they arrive.
//!
//! In the second case, block and mempool transactions are created after the
//! wallet rescan and notifications are immediately synced, to verify the wallet
//! must already have a handler in place for them, and there's no gap after
//! rescanning where new transactions in new blocks could be lost.
BOOST_FIXTURE_TEST_CASE(CreateWallet, TestChain100Setup)
{
    m_args.ForceSetArg("-unsafesqlitesync", "1");
    // Create new wallet with known key and unload it.
    WalletContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    auto wallet = TestCreateWallet(context);
    CKey key = GenerateRandomKey();
    AddKey(*wallet, key);
    TestUnloadWallet(std::move(wallet));


    // Add log hook to detect AddToWallet events from rescans, blockConnected,
    // and transactionAddedToMempool notifications
    int addtx_count = 0;
    DebugLogHelper addtx_counter("[default wallet] AddToWallet", [&](const std::string* s) {
        if (s) ++addtx_count;
        return false;
    });


    bool rescan_completed = false;
    DebugLogHelper rescan_check("[default wallet] Rescan completed", [&](const std::string* s) {
        if (s) rescan_completed = true;
        return false;
    });


    // Block the queue to prevent the wallet receiving blockConnected and
    // transactionAddedToMempool notifications, and create block and mempool
    // transactions paying to the wallet
    std::promise<void> promise;
    m_node.validation_signals->CallFunctionInValidationInterfaceQueue([&promise] {
        promise.get_future().wait();
    });
    std::string error;
    m_coinbase_txns.push_back(CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx[0]);
    auto block_tx = TestSimpleSpend(*m_coinbase_txns[0], 0, coinbaseKey, GetScriptForRawPubKey(key.GetPubKey()));
    m_coinbase_txns.push_back(CreateAndProcessBlock({block_tx}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx[0]);
    auto mempool_tx = TestSimpleSpend(*m_coinbase_txns[1], 0, coinbaseKey, GetScriptForRawPubKey(key.GetPubKey()));
    BOOST_CHECK(m_node.chain->broadcastTransaction(MakeTransactionRef(mempool_tx), DEFAULT_TRANSACTION_MAXFEE, node::TxBroadcast::MEMPOOL_NO_BROADCAST, error));


    // Reload wallet and make sure new transactions are detected despite events
    // being blocked
    // Loading will also ask for current mempool transactions
    wallet = TestLoadWallet(context);
    BOOST_CHECK(rescan_completed);
    // AddToWallet events for block_tx and mempool_tx (x2)
    BOOST_CHECK_EQUAL(addtx_count, 3);
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK(wallet->mapWallet.contains(block_tx.GetHash()));
        BOOST_CHECK(wallet->mapWallet.contains(mempool_tx.GetHash()));
    }


    // Unblock notification queue and make sure stale blockConnected and
    // transactionAddedToMempool events are processed
    promise.set_value();
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    // AddToWallet events for block_tx and mempool_tx events are counted a
    // second time as the notification queue is processed
    BOOST_CHECK_EQUAL(addtx_count, 5);


    TestUnloadWallet(std::move(wallet));


    // Load wallet again, this time creating new block and mempool transactions
    // paying to the wallet as the wallet finishes loading and syncing the
    // queue so the events have to be handled immediately. Releasing the wallet
    // lock during the sync is a little artificial but is needed to avoid a
    // deadlock during the sync and simulates a new block notification happening
    // as soon as possible.
    addtx_count = 0;
    auto handler = HandleLoadWallet(context, [&](std::unique_ptr<interfaces::Wallet> wallet) {
            BOOST_CHECK(rescan_completed);
            m_coinbase_txns.push_back(CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx[0]);
            block_tx = TestSimpleSpend(*m_coinbase_txns[2], 0, coinbaseKey, GetScriptForRawPubKey(key.GetPubKey()));
            m_coinbase_txns.push_back(CreateAndProcessBlock({block_tx}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx[0]);
            mempool_tx = TestSimpleSpend(*m_coinbase_txns[3], 0, coinbaseKey, GetScriptForRawPubKey(key.GetPubKey()));
            BOOST_CHECK(m_node.chain->broadcastTransaction(MakeTransactionRef(mempool_tx), DEFAULT_TRANSACTION_MAXFEE, node::TxBroadcast::MEMPOOL_NO_BROADCAST, error));
            m_node.validation_signals->SyncWithValidationInterfaceQueue();
        });
    wallet = TestLoadWallet(context);
    // Since mempool transactions are requested at the end of loading, there will
    // be 2 additional AddToWallet calls, one from the previous test, and a duplicate for mempool_tx
    BOOST_CHECK_EQUAL(addtx_count, 2 + 2);
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK(wallet->mapWallet.contains(block_tx.GetHash()));
        BOOST_CHECK(wallet->mapWallet.contains(mempool_tx.GetHash()));
    }


    TestUnloadWallet(std::move(wallet));
}

BOOST_FIXTURE_TEST_CASE(CreateWalletWithoutChain, BasicTestingSetup)
{
    WalletContext context;
    context.args = &m_args;
    auto wallet = TestCreateWallet(context);
    BOOST_CHECK(wallet);
    WaitForDeleteWallet(std::move(wallet));
}

BOOST_FIXTURE_TEST_CASE(RemoveTxs, TestChain100Setup)
{
    m_args.ForceSetArg("-unsafesqlitesync", "1");
    WalletContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    auto wallet = TestCreateWallet(context);
    CKey key = GenerateRandomKey();
    AddKey(*wallet, key);

    m_coinbase_txns.push_back(CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx[0]);
    auto block_tx = TestSimpleSpend(*m_coinbase_txns[0], 0, coinbaseKey, GetScriptForRawPubKey(key.GetPubKey()));
    CreateAndProcessBlock({block_tx}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));

    m_node.validation_signals->SyncWithValidationInterfaceQueue();

    {
        auto block_hash = block_tx.GetHash();
        auto prev_tx = m_coinbase_txns[0];

        LOCK(wallet->cs_wallet);
        BOOST_CHECK(wallet->HasWalletSpend(prev_tx));
        BOOST_CHECK(wallet->mapWallet.contains(block_hash));

        std::vector<Txid> vHashIn{ block_hash };
        BOOST_CHECK(wallet->RemoveTxs(vHashIn));

        BOOST_CHECK(!wallet->HasWalletSpend(prev_tx));
        BOOST_CHECK(!wallet->mapWallet.contains(block_hash));
    }

    TestUnloadWallet(std::move(wallet));
}

//! R5 (Maza): native SegWit must be the default receive and change address type.
//! Maza chains have no taproot deployment (signalling starts 2027-04-08 and
//! BECH32M generation/imports are refused on Maza chains), so the only valid
//! default witness type is BECH32 (P2WPKH). This pins the upstream defaults
//! the port relies on so a future edit cannot silently move Maza defaults to
//! legacy or taproot.
BOOST_FIXTURE_TEST_CASE(maza_segwit_defaults, TestChain100Setup)
{
    // Default receive address type is native SegWit (BIP-173).
    BOOST_CHECK_EQUAL(static_cast<int>(DEFAULT_ADDRESS_TYPE), static_cast<int>(OutputType::BECH32));

    m_args.ForceSetArg("-unsafesqlitesync", "1");
    WalletContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    auto wallet = TestCreateWallet(context);
    BOOST_CHECK_EQUAL(static_cast<int>(wallet->m_default_address_type), static_cast<int>(OutputType::BECH32));

    // Default change type for native-SegWit recipients is native SegWit.
    std::vector<CRecipient> recipients{
        CRecipient{WitnessV0KeyHash{uint160{}}, CENT, /*subtract_fee=*/false}};
    BOOST_CHECK_EQUAL(static_cast<int>(wallet->TransactionChangeType(/*change_type=*/std::nullopt, recipients)),
                      static_cast<int>(OutputType::BECH32));
    // An explicit -changetype is always honoured.
    BOOST_CHECK_EQUAL(static_cast<int>(wallet->TransactionChangeType(OutputType::P2SH_SEGWIT, recipients)),
                      static_cast<int>(OutputType::P2SH_SEGWIT));
    // BECH32M change is only selected for taproot recipients (impossible on
    // Maza chains: generation and imports are refused there); with only
    // witness-v0 recipients it must never be chosen.
    BOOST_CHECK_NE(static_cast<int>(wallet->TransactionChangeType(/*change_type=*/std::nullopt, recipients)),
                   static_cast<int>(OutputType::BECH32M));

    // Default transaction version matches Maza legacy (0.16.4) wallets: v2.
    // Relay policy caps standardness at v2 as well (TX_MAX_STANDARD_VERSION,
    // src/policy/policy.h) for 0.16.4 peer compat.
    BOOST_CHECK_EQUAL(static_cast<int>(CTransaction::CURRENT_VERSION), 2);
    CCoinControl default_cc;
    BOOST_CHECK_EQUAL(default_cc.m_version, CTransaction::CURRENT_VERSION);

    TestUnloadWallet(std::move(wallet));
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet
