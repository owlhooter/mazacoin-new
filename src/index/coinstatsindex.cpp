// Copyright (c) 2020-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <index/coinstatsindex.h>

#include <arith_uint256.h>
#include <chain.h>
#include <chainparams.h>
#include <coins.h>
#include <common/args.h>
#include <consensus/amount.h>
#include <consensus/maza_amount.h>
#include <deploymentstatus.h>
#include <crypto/muhash.h>
#include <dbwrapper.h>
#include <index/base.h>
#include <index/db_key.h>
#include <interfaces/chain.h>
#include <interfaces/types.h>
#include <kernel/coinstats.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <serialize.h>
#include <uint256.h>
#include <undo.h>
#include <util/check.h>
#include <util/fs.h>
#include <util/log.h>
#include <validation.h>

#include <compare>
#include <array>
#include <limits>
#include <string>
#include <utility>
#include <vector>

using kernel::ApplyCoinHash;
using kernel::CCoinsStats;
using kernel::GetBogoSize;
using kernel::RemoveCoinHash;

static constexpr uint8_t DB_MUHASH{'M'};

namespace {

bool AddMazaAmount(CAmount& total, CAmount amount, const char* field, const uint256& block_hash)
{
    const auto updated{maza::MazaAmountAdd(total, amount)};
    if (!updated) {
        LogError("%s exceeds the Maza money range while appending block %s", field, block_hash.ToString());
        return false;
    }
    total = *updated;
    return true;
}

bool AddCumulativeAmount(CAmount& total, CAmount amount, const char* field, const uint256& block_hash)
{
    if (amount < 0) {
        LogError("%s is negative while appending block %s", field, block_hash.ToString());
        return false;
    }
    const auto updated{maza::CheckedCAmountAdd(total, amount)};
    if (!updated) {
        LogError("%s overflows its CAmount accumulator while appending block %s", field, block_hash.ToString());
        return false;
    }
    total = *updated;
    return true;
}

bool AddBlockOutputAmount(arith_uint256& total, CAmount amount, const uint256& block_hash)
{
    if (!maza::MazaMoneyRange(amount)) {
        LogError("block output amount is outside the Maza money range while appending block %s", block_hash.ToString());
        return false;
    }
    const auto updated{maza::CheckedArithAdd(total, arith_uint256{static_cast<uint64_t>(amount)})};
    if (!updated) {
        LogError("temporary UTXO amount overflows its wide accumulator while appending block %s", block_hash.ToString());
        return false;
    }
    total = *updated;
    return true;
}

bool AddWideMazaAmount(arith_uint256& total, CAmount amount, const char* field, const uint256& block_hash)
{
    if (!maza::MazaMoneyRange(amount)) {
        LogError("%s contains an invalid Maza amount while appending block %s", field, block_hash.ToString());
        return false;
    }
    const auto updated{maza::CheckedWideMazaAmountAdd(total, amount)};
    if (!updated) {
        LogError("%s overflows its wide accumulator while appending block %s", field, block_hash.ToString());
        return false;
    }
    total = *updated;
    return true;
}

struct DBVal {
    uint256 muhash{uint256::ZERO};
    uint64_t transaction_output_count{0};
    uint64_t bogo_size{0};
    CAmount total_amount{0};
    CAmount total_subsidy{0};
    arith_uint256 total_prevout_spent_amount{0};
    arith_uint256 total_new_outputs_ex_coinbase_amount{0};
    arith_uint256 total_coinbase_amount{0};
    CAmount total_unspendables_genesis_block{0};
    CAmount total_unspendables_bip30{0};
    CAmount total_unspendables_scripts{0};
    CAmount total_unspendables_unclaimed_rewards{0};

    SERIALIZE_METHODS(DBVal, obj)
    {
        uint256 prevout_spent, new_outputs, coinbase;
        SER_WRITE(obj, prevout_spent = ArithToUint256(obj.total_prevout_spent_amount));
        SER_WRITE(obj, new_outputs = ArithToUint256(obj.total_new_outputs_ex_coinbase_amount));
        SER_WRITE(obj, coinbase = ArithToUint256(obj.total_coinbase_amount));

        READWRITE(obj.muhash);
        READWRITE(obj.transaction_output_count);
        READWRITE(obj.bogo_size);
        READWRITE(obj.total_amount);
        READWRITE(obj.total_subsidy);
        READWRITE(prevout_spent);
        READWRITE(new_outputs);
        READWRITE(coinbase);
        READWRITE(obj.total_unspendables_genesis_block);
        READWRITE(obj.total_unspendables_bip30);
        READWRITE(obj.total_unspendables_scripts);
        READWRITE(obj.total_unspendables_unclaimed_rewards);

        SER_READ(obj, obj.total_prevout_spent_amount = UintToArith256(prevout_spent));
        SER_READ(obj, obj.total_new_outputs_ex_coinbase_amount = UintToArith256(new_outputs));
        SER_READ(obj, obj.total_coinbase_amount = UintToArith256(coinbase));
    }
};

bool IsValidDBVal(const DBVal& entry)
{
    kernel::CCoinsStats stats;
    stats.nTransactionOutputs = entry.transaction_output_count;
    stats.nBogoSize = entry.bogo_size;
    stats.total_amount = entry.total_amount;
    stats.total_subsidy = entry.total_subsidy;
    stats.total_prevout_spent_amount = entry.total_prevout_spent_amount;
    stats.total_new_outputs_ex_coinbase_amount = entry.total_new_outputs_ex_coinbase_amount;
    stats.total_coinbase_amount = entry.total_coinbase_amount;
    stats.total_unspendables_genesis_block = entry.total_unspendables_genesis_block;
    stats.total_unspendables_bip30 = entry.total_unspendables_bip30;
    stats.total_unspendables_scripts = entry.total_unspendables_scripts;
    stats.total_unspendables_unclaimed_rewards = entry.total_unspendables_unclaimed_rewards;
    return IsValidCoinStatsIndexState(stats);
}
}; // namespace

bool IsValidCoinStatsIndexState(const kernel::CCoinsStats& stats)
{
    const uint64_t minimum_bogo_size{GetBogoSize(CScript{})};
    if ((stats.nTransactionOutputs == 0) != (stats.nBogoSize == 0) ||
        stats.nTransactionOutputs > stats.nBogoSize / minimum_bogo_size) {
        return false;
    }
    if (!stats.total_amount || !maza::MazaMoneyRange(*stats.total_amount) || stats.total_subsidy < 0) return false;

    arith_uint256 total_unspendables{0};
    for (const CAmount amount : std::array{stats.total_unspendables_genesis_block, stats.total_unspendables_bip30,
                                           stats.total_unspendables_scripts, stats.total_unspendables_unclaimed_rewards}) {
        if (amount < 0) return false;
        const auto updated{maza::CheckedArithAdd(total_unspendables, arith_uint256{static_cast<uint64_t>(amount)})};
        if (!updated) return false;
        total_unspendables = *updated;
    }

    const auto total_available{maza::CheckedArithAdd(stats.total_prevout_spent_amount,
                                                     arith_uint256{static_cast<uint64_t>(stats.total_subsidy)})};
    const auto accounted_flows{maza::CheckedArithAdd(stats.total_new_outputs_ex_coinbase_amount,
                                                     stats.total_coinbase_amount)};
    if (!total_available || !accounted_flows) return false;
    const auto total_accounted{maza::CheckedArithAdd(*accounted_flows, total_unspendables)};
    if (!total_accounted) return false;
    const auto remainder{maza::CheckedArithSubtractToCAmount(*total_available, *total_accounted)};
    return remainder && *remainder == 0;
}

CAmount GetIndexedBlockSubsidy(int height, const CBlock& block,
                               const Consensus::Params& params, bool hive_active)
{
    const CAmount subsidy{GetBlockSubsidy(height, params)};
    const CAmount bonus{hive_active && IsMazaHiveBlock(block, params) ? subsidy / 2 : 0};
    return subsidy + bonus;
}

CAmount GetIndexedBlockSubsidy(const CBlockIndex* parent, int height, const CBlock& block,
                               const Consensus::Params& params, VersionBitsCache& cache)
{
    const bool hive_active{MazaMinotaurXStateAfter(parent, params, cache).active_for_child};
    return GetIndexedBlockSubsidy(height, block, params, hive_active);
}

bool AccumulateIndexedBlockSubsidy(CAmount& total_subsidy, CAmount& indexed_subsidy,
                                   const CBlockIndex* parent, int height, const CBlock& block,
                                   const Consensus::Params& params, VersionBitsCache& cache)
{
    indexed_subsidy = GetIndexedBlockSubsidy(parent, height, block, params, cache);
    return AddCumulativeAmount(total_subsidy, indexed_subsidy, "total subsidy", block.GetHash());
}

std::unique_ptr<CoinStatsIndex> g_coin_stats_index;

CoinStatsIndex::CoinStatsIndex(std::unique_ptr<interfaces::Chain> chain, size_t n_cache_size, bool f_memory, bool f_wipe)
    : BaseIndex(std::move(chain), "coinstatsindex", "coinstatsidx")
{
    // An earlier version of the index used "indexes/coinstats" but it contained
    // a bug and is superseded by a fixed version at "indexes/coinstatsindex".
    // The original index is kept around until the next release in case users
    // decide to downgrade their node.
    auto old_path = gArgs.GetDataDirNet() / "indexes" / "coinstats";
    if (fs::exists(old_path)) {
        // TODO: Change this to deleting the old index with v31.
        LogWarning("Old version of coinstatsindex found at %s. This folder can be safely deleted unless you " \
            "plan to downgrade your node to version 29 or lower.", fs::PathToString(old_path));
    }
    fs::path path{gArgs.GetDataDirNet() / "indexes" / "coinstatsindex"};
    fs::create_directories(path);

    m_db = std::make_unique<CoinStatsIndex::DB>(path / "db", n_cache_size, f_memory, f_wipe);
}

bool CoinStatsIndex::CustomAppend(const interfaces::BlockInfo& block)
{
    // Appending updates the in-memory index as it walks a block. If a later
    // range/accounting check fails, restore the complete parent state so a
    // caller can safely retry or unwind the failed append.
    struct StateRollback {
        CoinStatsIndex& index;
        MuHash3072 muhash{index.m_muhash};
        uint64_t transaction_output_count{index.m_transaction_output_count};
        uint64_t bogo_size{index.m_bogo_size};
        CAmount total_amount{index.m_total_amount};
        CAmount total_subsidy{index.m_total_subsidy};
        arith_uint256 total_prevout_spent_amount{index.m_total_prevout_spent_amount};
        arith_uint256 total_new_outputs_ex_coinbase_amount{index.m_total_new_outputs_ex_coinbase_amount};
        arith_uint256 total_coinbase_amount{index.m_total_coinbase_amount};
        CAmount total_unspendables_genesis_block{index.m_total_unspendables_genesis_block};
        CAmount total_unspendables_bip30{index.m_total_unspendables_bip30};
        CAmount total_unspendables_scripts{index.m_total_unspendables_scripts};
        CAmount total_unspendables_unclaimed_rewards{index.m_total_unspendables_unclaimed_rewards};
        uint256 current_block_hash{index.m_current_block_hash};
        bool committed{false};

        ~StateRollback()
        {
            if (committed) return;
            index.m_muhash = std::move(muhash);
            index.m_transaction_output_count = transaction_output_count;
            index.m_bogo_size = bogo_size;
            index.m_total_amount = total_amount;
            index.m_total_subsidy = total_subsidy;
            index.m_total_prevout_spent_amount = total_prevout_spent_amount;
            index.m_total_new_outputs_ex_coinbase_amount = total_new_outputs_ex_coinbase_amount;
            index.m_total_coinbase_amount = total_coinbase_amount;
            index.m_total_unspendables_genesis_block = total_unspendables_genesis_block;
            index.m_total_unspendables_bip30 = total_unspendables_bip30;
            index.m_total_unspendables_scripts = total_unspendables_scripts;
            index.m_total_unspendables_unclaimed_rewards = total_unspendables_unclaimed_rewards;
            index.m_current_block_hash = current_block_hash;
        }
    } rollback{*this};

    const auto& consensus{Params().GetConsensus()};
    CAmount indexed_subsidy{0};
    if (block.data && block.height > 0 && IsMazaHiveBlock(*block.data, consensus)) {
        LOCK(cs_main);
        const CBlockIndex* index{m_chainstate->m_blockman.LookupBlockIndex(block.hash)};
        if (!index || !index->pprev) {
            LogError("Cannot determine Hive activation parent while appending block %s", block.hash.ToString());
            return false;
        }
        if (!AccumulateIndexedBlockSubsidy(m_total_subsidy, indexed_subsidy, index->pprev, block.height,
                                           *block.data, consensus, m_chainstate->m_chainman.m_versionbitscache)) return false;
    } else {
        indexed_subsidy = block.data
                              ? GetIndexedBlockSubsidy(block.height, *block.data, consensus, false)
                              : GetBlockSubsidy(block.height, consensus);
        if (!AddCumulativeAmount(m_total_subsidy, indexed_subsidy, "total subsidy", block.hash)) return false;
    }

    // New outputs can precede spends in block order, so the transient sum may
    // exceed the Maza UTXO cap even when the final post-block total is valid.
    arith_uint256 temporary_total_amount{static_cast<uint64_t>(m_total_amount)};

    // Ignore genesis block
    if (block.height > 0) {
        uint256 expected_block_hash{*Assert(block.prev_hash)};
        if (m_current_block_hash != expected_block_hash) {
            LogError("previous block header belongs to unexpected block %s; expected %s",
                      m_current_block_hash.ToString(), expected_block_hash.ToString());
            return false;
        }

        // A missing body cannot contribute UTXOs, even when its header is Hive.
        if (!block.data) {
            LogError("Cannot append block %s to CoinStatsIndex without block data", block.hash.ToString());
            return false;
        }
        for (size_t i = 0; i < block.data->vtx.size(); ++i) {
            const auto& tx{block.data->vtx.at(i)};
            const bool is_coinbase{tx->IsCoinBase()};

            // Skip duplicate txid coinbase transactions (BIP30).
            if (is_coinbase && IsBIP30Unspendable(block.hash, block.height)) {
                if (!AddCumulativeAmount(m_total_unspendables_bip30, indexed_subsidy, "BIP30 unspendables", block.hash)) return false;
                continue;
            }

            for (uint32_t j = 0; j < tx->vout.size(); ++j) {
                const CTxOut& out{tx->vout[j]};
                const Coin coin{out, block.height, is_coinbase};
                const COutPoint outpoint{tx->GetHash(), j};

                // Skip unspendable coins
                if (coin.out.scriptPubKey.IsUnspendable()) {
                    if (!AddCumulativeAmount(m_total_unspendables_scripts, coin.out.nValue, "script unspendables", block.hash)) return false;
                    continue;
                }

                ApplyCoinHash(m_muhash, outpoint, coin);

                if (is_coinbase) {
                    if (!AddWideMazaAmount(m_total_coinbase_amount, coin.out.nValue, "coinbase flow total", block.hash)) return false;
                } else {
                    if (!AddWideMazaAmount(m_total_new_outputs_ex_coinbase_amount, coin.out.nValue, "non-coinbase output flow total", block.hash)) return false;
                }

                const uint64_t output_bogo_size{GetBogoSize(coin.out.scriptPubKey)};
                if (m_transaction_output_count == std::numeric_limits<uint64_t>::max() ||
                    output_bogo_size > std::numeric_limits<uint64_t>::max() - m_bogo_size) {
                    LogError("indexed UTXO count or size overflows while appending block %s", block.hash.ToString());
                    return false;
                }
                ++m_transaction_output_count;
                if (!AddBlockOutputAmount(temporary_total_amount, coin.out.nValue, block.hash)) return false;
                m_bogo_size += output_bogo_size;
            }

            // The coinbase tx has no undo data since no former output is spent
            if (!is_coinbase) {
                const auto& tx_undo{Assert(block.undo_data)->vtxundo.at(i - 1)};

                for (size_t j = 0; j < tx_undo.vprevout.size(); ++j) {
                    const Coin& coin{tx_undo.vprevout[j]};
                    const COutPoint outpoint{tx->vin[j].prevout.hash, tx->vin[j].prevout.n};

                    RemoveCoinHash(m_muhash, outpoint, coin);

                    if (!AddWideMazaAmount(m_total_prevout_spent_amount, coin.out.nValue, "spent-prevout flow total", block.hash)) return false;

                    if (!maza::MazaMoneyRange(coin.out.nValue) ||
                        arith_uint256{static_cast<uint64_t>(coin.out.nValue)} > temporary_total_amount) {
                        LogError("spent output amount exceeds the indexed UTXO total while appending block %s", block.hash.ToString());
                        return false;
                    }
                    const uint64_t spent_bogo_size{GetBogoSize(coin.out.scriptPubKey)};
                    if (m_transaction_output_count == 0 || spent_bogo_size > m_bogo_size) {
                        LogError("spent output count or size exceeds the indexed UTXO totals while appending block %s", block.hash.ToString());
                        return false;
                    }
                    --m_transaction_output_count;
                    temporary_total_amount -= arith_uint256{static_cast<uint64_t>(coin.out.nValue)};
                    m_bogo_size -= spent_bogo_size;
                }
            }
        }
    } else {
        // genesis block
        if (!AddMazaAmount(m_total_unspendables_genesis_block, indexed_subsidy, "genesis unspendables", block.hash)) return false;
    }

    const auto updated_total_amount{maza::CheckedArithToMazaAmount(temporary_total_amount)};
    if (!updated_total_amount) {
        LogError("indexed UTXO amount exceeds the Maza money range after block %s", block.hash.ToString());
        return false;
    }
    m_total_amount = *updated_total_amount;

    // If spent prevouts + block subsidy are still a higher amount than
    // new outputs + coinbase + current unspendable amount this means
    // the miner did not claim the full block reward. Unclaimed block
    // rewards are also unspendable.
    arith_uint256 temp_total_unspendable_amount{0};
    for (const CAmount component : std::array{m_total_unspendables_genesis_block, m_total_unspendables_bip30,
                                               m_total_unspendables_scripts, m_total_unspendables_unclaimed_rewards}) {
        if (component < 0) {
            LogError("unspendable amount total contains a negative component while appending block %s", block.hash.ToString());
            return false;
        }
        const auto updated_total{maza::CheckedArithAdd(temp_total_unspendable_amount,
                                                       arith_uint256{static_cast<uint64_t>(component)})};
        if (!updated_total) {
            LogError("unspendable amount total overflows its wide accumulator while appending block %s", block.hash.ToString());
            return false;
        }
        temp_total_unspendable_amount = *updated_total;
    }

    const auto total_available{maza::CheckedArithAdd(m_total_prevout_spent_amount,
                                                     arith_uint256{static_cast<uint64_t>(m_total_subsidy)})};
    const auto accounted_flows{maza::CheckedArithAdd(m_total_new_outputs_ex_coinbase_amount,
                                                     m_total_coinbase_amount)};
    if (!total_available || !accounted_flows) {
        LogError("coin statistics wide flow total overflows while appending block %s", block.hash.ToString());
        return false;
    }
    const auto total_accounted{maza::CheckedArithAdd(*accounted_flows, temp_total_unspendable_amount)};
    if (!total_accounted) {
        LogError("coin statistics accounted amount overflows while appending block %s", block.hash.ToString());
        return false;
    }
    const auto unclaimed_rewards{maza::CheckedArithSubtractToCAmount(*total_available, *total_accounted)};
    if (!unclaimed_rewards) {
        LogError("coin statistics amount accounting underflow or overflow while appending block %s", block.hash.ToString());
        return false;
    }
    const auto updated_unspendables{maza::CheckedCAmountAdd(m_total_unspendables_unclaimed_rewards, *unclaimed_rewards)};
    if (!updated_unspendables) {
        LogError("unclaimed reward total overflows its CAmount accumulator while appending block %s", block.hash.ToString());
        return false;
    }
    m_total_unspendables_unclaimed_rewards = *updated_unspendables;

    std::pair<uint256, DBVal> value;
    value.first = block.hash;
    value.second.transaction_output_count = m_transaction_output_count;
    value.second.bogo_size = m_bogo_size;
    value.second.total_amount = m_total_amount;
    value.second.total_subsidy = m_total_subsidy;
    value.second.total_prevout_spent_amount = m_total_prevout_spent_amount;
    value.second.total_new_outputs_ex_coinbase_amount = m_total_new_outputs_ex_coinbase_amount;
    value.second.total_coinbase_amount = m_total_coinbase_amount;
    value.second.total_unspendables_genesis_block = m_total_unspendables_genesis_block;
    value.second.total_unspendables_bip30 = m_total_unspendables_bip30;
    value.second.total_unspendables_scripts = m_total_unspendables_scripts;
    value.second.total_unspendables_unclaimed_rewards = m_total_unspendables_unclaimed_rewards;
    if (!IsValidDBVal(value.second)) {
        LogError("CoinStatsIndex produced invalid output count, size, or amount state at block %s", block.hash.ToString());
        return false;
    }

    uint256 out;
    m_muhash.Finalize(out);
    value.second.muhash = out;

    m_current_block_hash = block.hash;

    // Intentionally do not update DB_MUHASH here so it stays in sync with
    // DB_BEST_BLOCK, and the index is not corrupted if there is an unclean shutdown.
    m_db->Write(index_util::DBHeightKey(block.height), value);
    rollback.committed = true;
    return true;
}

bool CoinStatsIndex::CustomRemove(const interfaces::BlockInfo& block)
{
    CDBBatch batch(*m_db);
    std::unique_ptr<CDBIterator> db_it(m_db->NewIterator());

    // During a reorg, copy the block's hash digest from the height index to the hash index,
    // ensuring it's still accessible after the height index entry is overwritten.
    if (!index_util::CopyHeightIndexToHashIndex<DBVal>(*db_it, batch, m_name, block.height)) {
        return false;
    }

    m_db->WriteBatch(batch);

    if (!RevertBlock(block)) {
        return false; // failure cause logged internally
    }

    return true;
}

std::optional<CCoinsStats> CoinStatsIndex::LookUpStats(const CBlockIndex& block_index) const
{
    CCoinsStats stats{block_index.nHeight, block_index.GetBlockHash()};
    stats.index_used = true;

    DBVal entry;
    if (!index_util::LookUpOne(*m_db, {block_index.GetBlockHash(), block_index.nHeight}, entry)) {
        return std::nullopt;
    }
    if (!IsValidDBVal(entry)) {
        LogError("Cannot read current %s amount state at block %s; index may be corrupted", GetName(), block_index.GetBlockHash().ToString());
        return std::nullopt;
    }

    stats.hashSerialized = entry.muhash;
    stats.nTransactionOutputs = entry.transaction_output_count;
    stats.nBogoSize = entry.bogo_size;
    stats.total_amount = entry.total_amount;
    stats.total_subsidy = entry.total_subsidy;
    stats.total_prevout_spent_amount = entry.total_prevout_spent_amount;
    stats.total_new_outputs_ex_coinbase_amount = entry.total_new_outputs_ex_coinbase_amount;
    stats.total_coinbase_amount = entry.total_coinbase_amount;
    stats.total_unspendables_genesis_block = entry.total_unspendables_genesis_block;
    stats.total_unspendables_bip30 = entry.total_unspendables_bip30;
    stats.total_unspendables_scripts = entry.total_unspendables_scripts;
    stats.total_unspendables_unclaimed_rewards = entry.total_unspendables_unclaimed_rewards;

    return stats;
}

bool CoinStatsIndex::CustomInit(const std::optional<interfaces::BlockRef>& block)
{
    if (!m_db->Read(DB_MUHASH, m_muhash)) {
        // Check that the cause of the read failure is that the key does not
        // exist. Any other errors indicate database corruption or a disk
        // failure, and starting the index would cause further corruption.
        if (m_db->Exists(DB_MUHASH)) {
            LogError("Cannot read current %s state; index may be corrupted",
                      GetName());
            return false;
        }
    }

    if (block) {
        DBVal entry;
        if (!index_util::LookUpOne(*m_db, *block, entry)) {
            LogError("Cannot read current %s state; index may be corrupted",
                      GetName());
            return false;
        }
        if (!IsValidDBVal(entry)) {
            LogError("Cannot read current %s amount state; index may be corrupted", GetName());
            return false;
        }

        uint256 out;
        m_muhash.Finalize(out);
        if (entry.muhash != out) {
            LogError("Cannot read current %s state; index may be corrupted",
                      GetName());
            return false;
        }

        m_transaction_output_count = entry.transaction_output_count;
        m_bogo_size = entry.bogo_size;
        m_total_amount = entry.total_amount;
        m_total_subsidy = entry.total_subsidy;
        m_total_prevout_spent_amount = entry.total_prevout_spent_amount;
        m_total_new_outputs_ex_coinbase_amount = entry.total_new_outputs_ex_coinbase_amount;
        m_total_coinbase_amount = entry.total_coinbase_amount;
        m_total_unspendables_genesis_block = entry.total_unspendables_genesis_block;
        m_total_unspendables_bip30 = entry.total_unspendables_bip30;
        m_total_unspendables_scripts = entry.total_unspendables_scripts;
        m_total_unspendables_unclaimed_rewards = entry.total_unspendables_unclaimed_rewards;
        m_current_block_hash = block->hash;
    }

    return true;
}

bool CoinStatsIndex::CustomCommit(CDBBatch& batch)
{
    // DB_MUHASH should always be committed in a batch together with DB_BEST_BLOCK
    // to prevent an inconsistent state of the DB.
    batch.Write(DB_MUHASH, m_muhash);
    return true;
}

interfaces::Chain::NotifyOptions CoinStatsIndex::CustomOptions()
{
    interfaces::Chain::NotifyOptions options;
    options.connect_undo_data = true;
    options.disconnect_data = true;
    options.disconnect_undo_data = true;
    return options;
}

// Revert a single block as part of a reorg
bool CoinStatsIndex::RevertBlock(const interfaces::BlockInfo& block)
{
    std::pair<uint256, DBVal> read_out;

    // Ignore genesis block
    if (block.height > 0) {
        if (!m_db->Read(index_util::DBHeightKey(block.height - 1), read_out)) {
            return false;
        }

        uint256 expected_block_hash{*block.prev_hash};
        if (read_out.first != expected_block_hash) {
            LogWarning("previous block header belongs to unexpected block %s; expected %s",
                      read_out.first.ToString(), expected_block_hash.ToString());

            if (!m_db->Read(index_util::DBHashKey(expected_block_hash), read_out)) {
                LogError("previous block header not found; expected %s",
                          expected_block_hash.ToString());
                return false;
            }
        }
    }

    if (!IsValidDBVal(read_out.second)) {
        LogError("Cannot restore %s amount state; index may be corrupted", GetName());
        return false;
    }

    // Roll back muhash by removing the new UTXOs that were created by the
    // block and reapplying the old UTXOs that were spent by the block
    assert(block.data);
    assert(block.undo_data);
    for (size_t i = 0; i < block.data->vtx.size(); ++i) {
        const auto& tx{block.data->vtx.at(i)};
        const bool is_coinbase{tx->IsCoinBase()};

        if (is_coinbase && IsBIP30Unspendable(block.hash, block.height)) {
            continue;
        }

        for (uint32_t j = 0; j < tx->vout.size(); ++j) {
            const CTxOut& out{tx->vout[j]};
            const COutPoint outpoint{tx->GetHash(), j};
            const Coin coin{out, block.height, is_coinbase};

            if (!coin.out.scriptPubKey.IsUnspendable()) {
                RemoveCoinHash(m_muhash, outpoint, coin);
            }
        }

        // The coinbase tx has no undo data since no former output is spent
        if (!is_coinbase) {
            const auto& tx_undo{block.undo_data->vtxundo.at(i - 1)};

            for (size_t j = 0; j < tx_undo.vprevout.size(); ++j) {
                const Coin& coin{tx_undo.vprevout[j]};
                const COutPoint outpoint{tx->vin[j].prevout.hash, tx->vin[j].prevout.n};
                ApplyCoinHash(m_muhash, outpoint, coin);
            }
        }
    }

    // Check that the rolled back muhash is consistent with the DB read out
    uint256 out;
    m_muhash.Finalize(out);
    Assert(read_out.second.muhash == out);

    // Apply the other values from the DB to the member variables
    m_transaction_output_count = read_out.second.transaction_output_count;
    m_total_amount = read_out.second.total_amount;
    m_bogo_size = read_out.second.bogo_size;
    m_total_subsidy = read_out.second.total_subsidy;
    m_total_prevout_spent_amount = read_out.second.total_prevout_spent_amount;
    m_total_new_outputs_ex_coinbase_amount = read_out.second.total_new_outputs_ex_coinbase_amount;
    m_total_coinbase_amount = read_out.second.total_coinbase_amount;
    m_total_unspendables_genesis_block = read_out.second.total_unspendables_genesis_block;
    m_total_unspendables_bip30 = read_out.second.total_unspendables_bip30;
    m_total_unspendables_scripts = read_out.second.total_unspendables_scripts;
    m_total_unspendables_unclaimed_rewards = read_out.second.total_unspendables_unclaimed_rewards;
    m_current_block_hash = *block.prev_hash;

    return true;
}
