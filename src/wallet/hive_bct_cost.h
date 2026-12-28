// Copyright (c) 2026-present The Maza Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_WALLET_HIVE_BCT_COST_H
#define BITCOIN_WALLET_HIVE_BCT_COST_H

#include <consensus/amount.h>
#include <consensus/maza_amount.h>
#include <consensus/maza_hive_bct_lookup.h>
#include <consensus/params.h>
#include <primitives/transaction.h>
#include <util/result.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <vector>

namespace wallet {
inline constexpr std::size_t HIVE_BCT_OUTPUT_INDEX{0};
inline constexpr std::size_t HIVE_CONTRIBUTION_OUTPUT_INDEX{1};

enum class HiveBctAgeStatus { IMMATURE, MATURE, EXPIRED };

struct HiveBctAge {
    HiveBctAgeStatus status;
    int64_t blocks_left;
};

// Preserve legacy CWallet::GetBCT boundaries: mature strictly above gestation,
// expired strictly above gestation plus lifespan, and one final live block.
inline HiveBctAge CalculateHiveBctAge(int depth, int gestation, int lifespan)
{
    const int64_t lifetime{static_cast<int64_t>(gestation) + lifespan};
    const bool expired{static_cast<int64_t>(depth) > lifetime};
    const auto status{expired ? HiveBctAgeStatus::EXPIRED :
                      depth > gestation ? HiveBctAgeStatus::MATURE : HiveBctAgeStatus::IMMATURE};
    return {status, std::max<int64_t>(0, lifetime - depth + 1)};
}

// The aggregate Hive reward projection is not a single consensus output, so
// bound it by CAmount's representable range rather than Bitcoin's MAX_MONEY.
// Invalid parameters or a product overflow retain the RPC's fail-closed zero.
inline CAmount CalculateHiveHoneyPot(int lifespan_blocks, CAmount hive_reward,
                                     int typical_block_spacing)
{
    if (lifespan_blocks <= 0 || hive_reward <= 0 || typical_block_spacing <= 0 ||
        lifespan_blocks > std::numeric_limits<CAmount>::max() / hive_reward) {
        return 0;
    }
    return (static_cast<CAmount>(lifespan_blocks) * hive_reward) / typical_block_spacing;
}

util::Result<CAmount> CalculateHiveBctCost(const Consensus::Params::Maza::HiveGate& hive,
                                          int height, int bee_count, bool contribute);

// Maza 0.16.4 createbees priced at the current tip, while a confirmed BCT's
// legacy GetBCT height was tip minus confirmations. Both are the parent of the
// block that includes the BCT; height zero has no representable parent.
inline std::optional<int> LegacyHiveBctCostHeight(int inclusion_height)
{
    if (inclusion_height <= 0) return std::nullopt;
    return inclusion_height - 1;
}

// Legacy GetNetworkHiveInfo calls IsMinotaurXEnabled(pindexPrev) with the BCT
// block index itself. VersionBitsState is for that index's child, so the
// candidate-height adapter must query one height after the BCT block.
inline std::optional<int> LegacyHiveNetworkMinotaurXStateHeight(int bct_height)
{
    if (bct_height < 0 || bct_height == std::numeric_limits<int>::max()) return std::nullopt;
    return bct_height + 1;
}

// The wallet must fund both the consensus outputs and the transaction fee.
// Keep the addition checked so an overflowing amount cannot wrap into a
// apparently affordable BCT transaction.
inline std::optional<CAmount> HiveBctRequiredFunding(CAmount consensus_cost, CAmount fee)
{
    if (!maza::MazaMoneyRange(consensus_cost) || !maza::MazaMoneyRange(fee) ||
        consensus_cost > maza::MAX_OUTPUT_TOTAL - fee) {
        return std::nullopt;
    }
    return consensus_cost + fee;
}

// Derive the two consensus output values from the gross bee cost in one place.
// The BCT output is the remainder after the legacy quotient-plus-half
// contribution; callers must not independently recompute either value.
struct HiveBctOutputValues {
    CAmount bct;
    CAmount contribution;

    // The two consensus outputs must account for the complete gross amount;
    // keeping this invariant available at the wallet boundary prevents a
    // future caller from funding one value while assembling another.
    constexpr CAmount Total() const { return bct + contribution; }
};

inline std::optional<HiveBctOutputValues> HiveBctOutputsForCost(
    CAmount gross_cost, bool contribute, int contribution_factor)
{
    if (gross_cost <= 0 || !maza::MazaMoneyRange(gross_cost) || contribution_factor <= 0) return std::nullopt;
    const CAmount contribution = contribute ? maza::LegacyHiveContribution(gross_cost, contribution_factor) : 0;
    if (!maza::MazaMoneyRange(contribution) || contribution > gross_cost) return std::nullopt;
    const CAmount bct = gross_cost - contribution;
    if (!maza::MazaMoneyRange(bct) || bct + contribution != gross_cost) return std::nullopt;
    return HiveBctOutputValues{bct, contribution};
}

struct HiveBctConsensusOutput {
    CAmount value;
    CScript script;
};

// CreateTransaction inserts change at the requested position.  Keeping this
// beside the Hive cost helper makes the consensus-mandated output contract
// explicit: change follows the BCT and optional contribution output.  Take the
// contribution flag rather than a vector size so callers cannot accidentally
// place change before an output that is added later.
inline constexpr std::size_t HiveBctChangePosition(bool contribute)
{
    return contribute ? HIVE_CONTRIBUTION_OUTPUT_INDEX + 1 : HIVE_BCT_OUTPUT_INDEX + 1;
}

// The consensus outputs are positional, rather than an unordered set of
// recipients. Keep the wallet-side count beside the insertion helper so a
// future recipient cannot silently move change ahead of the BCT outputs.
inline constexpr std::size_t HiveBctConsensusOutputCount(bool contribute)
{
    return contribute ? HIVE_CONTRIBUTION_OUTPUT_INDEX + 1 : HIVE_BCT_OUTPUT_INDEX + 1;
}

inline std::optional<std::vector<HiveBctConsensusOutput>> BuildHiveBctConsensusOutputs(
    CAmount gross_cost, bool contribute, int contribution_factor,
    const CScript& bct_script, const CScript& contribution_script)
{
    const auto values{HiveBctOutputsForCost(gross_cost, contribute, contribution_factor)};
    if (!values || bct_script.empty() || (contribute && contribution_script.empty())) return std::nullopt;
    std::vector<HiveBctConsensusOutput> outputs;
    outputs.reserve(HiveBctConsensusOutputCount(contribute));
    outputs.push_back({values->bct, bct_script});
    if (contribute) outputs.push_back({values->contribution, contribution_script});
    return outputs;
}

// Validate the assembled transaction's consensus outputs before wallet commit.
// Change may follow these outputs, but never replace or precede them.
inline bool HiveBctOutputLayoutMatches(const std::vector<CTxOut>& outputs,
                                        const CScript& bct_script, CAmount bct_value,
                                        bool contribute, const CScript& contribution_script,
                                        CAmount contribution_value)
{
    const auto count = HiveBctConsensusOutputCount(contribute);
    if (outputs.size() < count || outputs[HIVE_BCT_OUTPUT_INDEX].scriptPubKey != bct_script ||
        outputs[HIVE_BCT_OUTPUT_INDEX].nValue != bct_value) {
        return false;
    }
    return !contribute || (outputs[HIVE_CONTRIBUTION_OUTPUT_INDEX].scriptPubKey == contribution_script &&
                           outputs[HIVE_CONTRIBUTION_OUTPUT_INDEX].nValue == contribution_value);
}

// When the caller requested an explicit wallet change destination, the first
// output after the consensus outputs must be that destination.  Keep this
// check beside the positional consensus validator so CreateTransaction cannot
// accidentally regress to randomized change placement.
inline bool HiveBctChangeOutputMatches(const std::vector<CTxOut>& outputs,
                                       bool contribute, const CScript& change_script)
{
    const auto change_index = HiveBctChangePosition(contribute);
    return outputs.size() > change_index && outputs[change_index].scriptPubKey == change_script;
}

// Check the wallet-selected honey/BCT script and explicit change script at the
// same positional boundary used by createbees.
inline bool HiveBctSelectedOutputScriptsMatch(const std::vector<CTxOut>& outputs,
                                              const CScript& bct_script,
                                              bool contribute,
                                              const std::optional<CScript>& change_script)
{
    const auto consensus_count = HiveBctConsensusOutputCount(contribute);
    if (outputs.size() < consensus_count ||
        outputs[HIVE_BCT_OUTPUT_INDEX].scriptPubKey != bct_script) {
        return false;
    }
    return !change_script || HiveBctChangeOutputMatches(outputs, contribute, *change_script);
}

// Validate the complete wallet-owned createbees shape in one production
// boundary: consensus outputs first, followed by the explicitly selected
// wallet change output. Keeping this compound check here prevents callers from
// validating the two constraints independently and accidentally committing a
// transaction with the right BCT order but the wrong requested change.
inline bool HiveBctTransactionLayoutMatches(const std::vector<CTxOut>& outputs,
                                             const CScript& bct_script, CAmount bct_value,
                                             bool contribute, const CScript& contribution_script,
                                             CAmount contribution_value,
                                             const std::optional<CScript>& change_script)
{
    if (!HiveBctOutputLayoutMatches(outputs, bct_script, bct_value, contribute,
                                    contribution_script, contribution_value)) {
        return false;
    }
    return HiveBctSelectedOutputScriptsMatch(outputs, bct_script, contribute, change_script);
}
} // namespace wallet

#endif // BITCOIN_WALLET_HIVE_BCT_COST_H