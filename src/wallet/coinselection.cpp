// Copyright (c) 2017-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/coinselection.h>

#include <chainparams.h>
#include <common/system.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <interfaces/chain.h>
#include <policy/feerate.h>
#include <util/check.h>
#include <util/log.h>
#include <util/moneystr.h>

#include <numeric>
#include <limits>
#include <optional>
#include <queue>
#include <stdexcept>

namespace wallet {
COutput::COutput(const COutPoint& outpoint_in, const CTxOut& txout_in, int depth_in, int input_bytes_in, bool solvable_in, bool safe_in, int64_t time_in, bool from_me_in, const std::optional<CFeeRate> feerate)
    : outpoint{outpoint_in}, txout{txout_in}, depth{depth_in}, input_bytes{input_bytes_in}, solvable{solvable_in}, safe{safe_in}, time{time_in}, from_me{from_me_in}
{
    if (input_bytes < -1) throw std::invalid_argument("Coin input size is below the unknown-size sentinel");
    const CAmount max_money{Params().GetConsensus().max_money};
    if (txout.nValue < 0 || txout.nValue > max_money) throw std::overflow_error("Coin output value exceeds the active network money range");
    if (feerate) {
        // Base fee without considering potential unconfirmed ancestors.
        const CAmount calculated_fee{input_bytes < 0 ? 0 : feerate->GetFee(input_bytes)};
        if (calculated_fee < 0 || calculated_fee > max_money) throw std::overflow_error("Coin input fee exceeds the active network money range");
        fee = calculated_fee;
        effective_value = txout.nValue - calculated_fee;
    }
}

COutput::COutput(const COutPoint& outpoint_in, const CTxOut& txout_in, int depth_in, int input_bytes_in, bool solvable_in, bool safe_in, int64_t time_in, bool from_me_in, const CAmount fees)
    : COutput(outpoint_in, txout_in, depth_in, input_bytes_in, solvable_in, safe_in, time_in, from_me_in)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    if (!((input_bytes < 0 && fees == 0) || (input_bytes > 0 && fees >= 0))) throw std::invalid_argument("Coin input fee is inconsistent with input size");
    if (fees < 0 || fees > max_money) throw std::overflow_error("Coin input fee exceeds the active network money range");
    fee = fees;
    effective_value = txout.nValue - fees;
}

void COutput::ApplyBumpFee(const CAmount bump_fee)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    if (!fee) throw std::logic_error("Cannot apply an ancestor bump fee without a base fee");
    if (ancestor_bump_fees < 0 || ancestor_bump_fees > *fee || !effective_value || *effective_value != txout.nValue - *fee) {
        throw std::invalid_argument("Coin fee accounting changed before applying an ancestor bump");
    }
    if (bump_fee < 0 || bump_fee > max_money) throw std::overflow_error("Ancestor bump fee exceeds the active network money range");
    const auto updated_bump_fees{CheckedAdd(ancestor_bump_fees, bump_fee)};
    if (!updated_bump_fees || *updated_bump_fees > max_money) throw std::overflow_error("Combined ancestor bump fee exceeds the active network money range");
    const auto updated_fee{CheckedAdd(*fee, bump_fee)};
    if (!updated_fee || *updated_fee > max_money) throw std::overflow_error("Combined input fee exceeds the active network money range");

    const CAmount updated_effective_value{txout.nValue - *updated_fee};
    ancestor_bump_fees = *updated_bump_fees;
    fee = *updated_fee;
    effective_value = updated_effective_value;
}

static void CheckOutputMoneyAccounting(const COutput& coin, const CAmount max_money)
{
    if (coin.txout.nValue < 0 || coin.txout.nValue > max_money) {
        throw std::overflow_error("Coin output value exceeds the active network money range");
    }
    if (!coin.HasEffectiveValue()) throw std::invalid_argument("Coin has no effective value accounting");
    const CAmount fee{coin.GetFee()};
    const CAmount effective_value{coin.GetEffectiveValue()};
    if (fee < 0 || fee > max_money || coin.long_term_fee < 0 || coin.long_term_fee > max_money || coin.ancestor_bump_fees < 0 || coin.ancestor_bump_fees > fee || effective_value < -max_money || effective_value > max_money) {
        throw std::overflow_error("Coin fee or effective value exceeds the active network money range");
    }
    if (effective_value != coin.txout.nValue - fee) {
        throw std::invalid_argument("Coin output value changed after effective value accounting");
    }
}

// Common selection error across the algorithms
static util::Result<SelectionResult> ErrorMaxWeightExceeded()
{
    return util::Error{_("The inputs size exceeds the maximum weight. "
                         "Please try sending a smaller amount or manually consolidating your wallet's UTXOs")};
}

// Sort by descending (effective) value prefer lower waste on tie
struct {
    bool operator()(const OutputGroup& a, const OutputGroup& b) const
    {
        if (a.GetSelectionAmount() == b.GetSelectionAmount()) {
            // Lower waste is better when effective_values are tied
            return (a.fee - a.long_term_fee) < (b.fee - b.long_term_fee);
        }
        return a.GetSelectionAmount() > b.GetSelectionAmount();
    }
} descending;

// Sort by descending (effective) value prefer lower weight on tie
struct {
    bool operator()(const OutputGroup& a, const OutputGroup& b) const
    {
        if (a.GetSelectionAmount() == b.GetSelectionAmount()) {
            // Sort lower weight to front on tied effective_value
            return a.m_weight < b.m_weight;
        }
        return a.GetSelectionAmount() > b.GetSelectionAmount();
    }
} descending_effval_weight;

/*
 * This is the Branch and Bound Coin Selection algorithm designed by Murch. It searches for an input
 * set that can pay for the spending target and does not exceed the spending target by more than the
 * cost of creating and spending a change output. The algorithm uses a depth-first search on a binary
 * tree. In the binary tree, each node corresponds to the inclusion or the omission of a UTXO. UTXOs
 * are sorted by their effective values, tie-broken by their waste score, and the tree is explored deterministically per the inclusion
 * branch first. For each new input set candidate, the algorithm checks whether the selection is within the target range.
 * While the selection has not reached the target range, more UTXOs are included. When a selection's
 * value exceeds the target range, the complete subtree deriving from this selection prefix can be omitted.
 * At that point, the last included UTXO is deselected and the corresponding omission branch explored
 * instead starting by adding the subsequent UTXO. The search ends after the complete tree has been searched or after a limited number of tries.
 *
 * The algorithm continues to search for better solutions after one solution has been found. The best
 * solution is chosen by minimal waste score. The waste metric is defined as the cost to
 * spend the current inputs at the given fee rate minus the long term expected cost to spend the
 * inputs, plus the amount by which the selection exceeds the spending target (the "excess"):
 *
 *    excess = selected_amount - target
 *    waste = inputs × (currentFeeRate - longTermFeeRate) + excess
 *
 * Note that this means that at fee rates higher than longTermFeeRate additional inputs increase the
 * waste score, while at fee rates lower than longTermFeeRate additional inputs decrease the waste
 * score.
 *
 * The algorithm uses the following optimizations:
 * 1. Lookahead: The lookahead stores the total remaining effective value of the undecided UTXOs for
 *    every depth of the search tree. Whenever the currently selected amount plus the potential
 *    amount from the lookahead falls short of the target, we can immediately stop searching the
 *    subtree as no more input set candidates can be found in it.
 * 2. Skip clones: When two UTXOs match in weight and effective value ("are clones"), naive
 *    exploration would cause redundant work: e.g., given the UTXOs A, A', and B, where A and A' are
 *    clones, naive exploration would combine (read underscore as omission):
 *    [{}, {A}, {A, A'}, {A, A', B}, {A, _, B}, {_, A'}, {_, A', B}, {_, _, B}].
 *    In this case the input set candidates {A} and {A'} as well as {A, B} and {A', B} are
 *    equivalent. It is sufficient to explore combinations that select either both UTXOs or the
 *    first UTXO. Whenever the first UTXO is omitted, we can also skip the clone as we have already
 *    explored a set of equivalent combination as the one we could generate with the second clone.
 *    Concretely, we skip a UTXO when its predecessor is omitted and the UTXO matches the
 *    effective value and the waste of the predecessor.
 * 3. Skip similar UTXOs that are more wasteful: This search algorithm operates on the list of UTXOs
 *    sorted by effective value, tie-broken to prefer lower waste. This means that among two
 *    subsequent UTXOs with the same effective value, the second UTXO’s waste score will either be
 *    equal _or higher_ than the first UTXO’s. This allows us to apply the clone skipping idea more
 *    broadly: any combination with the second UTXO is equivalent _or worse_ than what we already
 *    combined with the first UTXO. We skip a UTXO if its predecessor is omitted and the predecessor
 *    matches in effective value.
 *
 * The Branch and Bound algorithm is described in detail in Murch's Master Thesis:
 * https://murch.one/wp-content/uploads/2016/11/erhardt2016coinselection.pdf
 *
 * @param const std::vector<OutputGroup>& utxo_pool The set of UTXO groups that we are choosing from.
 *        These UTXO groups will be sorted in descending order by effective value and the OutputGroups'
 *        values are their effective values.
 * @param const CAmount& selection_target This is the value that we want to select. It is the lower
 *        bound of the range.
 * @param const CAmount& cost_of_change This is the cost of creating and spending a change output.
 *        This plus selection_target is the upper bound of the range.
 * @param int max_selection_weight The maximum allowed weight for a selection result to be valid.
 * @returns The result of this coin selection algorithm, or std::nullopt
 */

static const size_t TOTAL_TRIES = 100000;

static bool AddSelectionAmountUpToLimit(CAmount& total, CAmount amount, CAmount limit)
{
    if (limit < 0 || total < 0 || total > limit || amount <= 0) return false;
    if (amount > limit - total) {
        total = limit;
        return true;
    }
    total += amount;
    return true;
}

static bool SelectionValueInMoneyRange(const std::vector<OutputGroup>& utxo_pool, const std::vector<size_t>& selection, const CAmount max_money)
{
    CAmount total{0};
    for (const size_t index : selection) {
        const CAmount value{utxo_pool.at(index).m_value};
        const auto updated{CheckedAdd(total, value)};
        if (value < 0 || value > max_money || !updated || *updated > max_money) return false;
        total = *updated;
    }
    return true;
}

static bool SelectionValueInMoneyRange(const std::vector<OutputGroup>& groups, const std::vector<char>& selected, const CAmount max_money)
{
    if (groups.size() != selected.size()) return false;
    CAmount total{0};
    for (size_t i{0}; i < groups.size(); ++i) {
        if (!selected[i]) continue;
        const CAmount value{groups[i].m_value};
        const auto updated{CheckedAdd(total, value)};
        if (value < 0 || value > max_money || !updated || *updated > max_money) return false;
        total = *updated;
    }
    return true;
}

util::Result<SelectionResult> SelectCoinsBnB(std::vector<OutputGroup>& utxo_pool, const CAmount& selection_target, const CAmount& cost_of_change,
                                             int max_selection_weight)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    if (utxo_pool.empty() || selection_target < 0 || selection_target > max_money || cost_of_change < 0 || cost_of_change > max_money || max_selection_weight < 0) return util::Error();
    const auto upper_target{CheckedAdd(selection_target, cost_of_change)};
    if (!upper_target) return util::Error();
    std::sort(utxo_pool.begin(), utxo_pool.end(), descending);
    // The sum of UTXO amounts after this UTXO index, e.g. lookahead[5] = Σ(UTXO[6+].amount)
    std::vector<CAmount> lookahead(utxo_pool.size());

    // Calculate lookahead values, and check that there are sufficient funds
    CAmount total_available = 0;
    for (size_t index = utxo_pool.size(); index-- > 0;) {
        lookahead[index] = total_available;
        // UTXOs with non-positive effective value must have been filtered
        Assume(utxo_pool[index].GetSelectionAmount() > 0);
        // BnB only needs to know whether the remaining funds can reach the target.
        // Capping lookahead at the target lets wallet balance exceed max_money while
        // keeping each candidate transaction's selected input value in range.
        if (!AddSelectionAmountUpToLimit(total_available, utxo_pool[index].GetSelectionAmount(), selection_target)) return util::Error();
    }

    if (total_available < selection_target) {
        // Insufficient funds
        return util::Error();
    }


    // The current selection and the best input set found so far, stored as the utxo_pool indices of the UTXOs forming them
    std::vector<size_t> curr_selection;
    std::vector<size_t> best_selection;

    // The currently selected effective amount
    CAmount curr_amount = 0;

    // The waste score of the current selection, and the best waste score so far
    CAmount curr_selection_waste = 0;
    // This is a sentinel, not a consensus amount. Maza's wallet handles UTXOs
    // above Bitcoin's MAX_MONEY, so the upstream cap can mask valid solutions.
    CAmount best_waste = std::numeric_limits<CAmount>::max();

    // The weight of the currently selected input set
    int64_t curr_weight = 0;

    // Whether the input sets generated during this search have exceeded the maximum transaction weight at any point
    bool max_tx_weight_exceeded = false;

    // Index of the next UTXO to consider in utxo_pool
    size_t next_utxo = 0;

    auto deselect_last = [&]() {
        OutputGroup& utxo = utxo_pool[curr_selection.back()];
        curr_amount -= utxo.GetSelectionAmount();
        curr_weight -= utxo.m_weight;
        const CAmount fee_difference{utxo.fee - utxo.long_term_fee};
        const auto restored_waste{CheckedAdd(curr_selection_waste, -fee_difference)};
        Assume(restored_waste.has_value());
        curr_selection_waste = *restored_waste;
        curr_selection.pop_back();
    };

    size_t curr_try = 0;
    SelectionResult result(selection_target, SelectionAlgorithm::BNB);
    bool is_done = false;
    // We don’t have access to the feerate here, but fee to long_term_fee is as feerate to LTFRE
    bool is_feerate_high = utxo_pool.at(0).fee > utxo_pool.at(0).long_term_fee;
    while (!is_done) {
        bool should_shift{false}, should_cut{false};
        // Select `next_utxo`
        OutputGroup& utxo = utxo_pool[next_utxo];
        const auto updated_amount{CheckedAdd(curr_amount, utxo.GetSelectionAmount())};
        if (!updated_amount) return util::Error();
        curr_amount = *updated_amount;
        const auto updated_weight{CheckedAdd(curr_weight, static_cast<int64_t>(utxo.m_weight))};
        if (!updated_weight) return util::Error();
        curr_weight = *updated_weight;
        const auto next_selection_waste{CheckedAdd(curr_selection_waste, utxo.fee - utxo.long_term_fee)};
        if (!next_selection_waste) return util::Error();
        curr_selection_waste = *next_selection_waste;
        curr_selection.push_back(next_utxo);
        ++next_utxo;
        ++curr_try;

        // EVALUATE current selection: check for solutions and see whether we can CUT or SHIFT before EXPLORING further
        // Compare by subtraction: both amounts are non-negative and the
        // subtraction is bounded by selection_target, avoiding overflow when
        // a Maza wallet contains a large aggregate of otherwise valid coins.
        if (curr_amount < selection_target &&
            lookahead[curr_selection.back()] < selection_target - curr_amount) {
            // Insufficient funds with lookahead: CUT
            should_cut = true;
        } else if (curr_weight > max_selection_weight) {
            // max_weight exceeded: SHIFT
            max_tx_weight_exceeded = true;
            should_shift = true;
        } else if (curr_amount > *upper_target) {
            // Overshot target range: SHIFT
            should_shift = true;
        } else if (is_feerate_high && curr_selection_waste > best_waste) {
            // At high feerates adding more inputs will increase the waste score. If the current waste is already worse
            // than the best selection’s while we have insufficient funds, it is impossible for this partial selection
            // to beat the best selection by adding more inputs: SHIFT
            // At low feerates, additional inputs lower the waste score, and using this would cause us to skip exploring
            // combinations with more inputs of lower amounts.
            should_shift = true;
        } else if (curr_amount >= selection_target) {
            // Selection is within target window: potential solution
            // Adding more UTXOs only increases fees and cannot be better: SHIFT
            should_shift = true;
            // The amount exceeding the selection_target (the "excess"), would be dropped to the fees: it is waste.
            CAmount curr_excess = curr_amount - selection_target;
            const auto curr_waste{CheckedAdd(curr_selection_waste, curr_excess)};
            if (!curr_waste) return util::Error();
            if (*curr_waste <= best_waste && SelectionValueInMoneyRange(utxo_pool, curr_selection, max_money)) {
                // New best solution
                best_selection = curr_selection;
                best_waste = *curr_waste;
            }
        }

        if (curr_try >= TOTAL_TRIES) {
            // Solution is not guaranteed to be optimal if `curr_try` hit TOTAL_TRIES
            result.SetAlgoCompleted(false);
            break;
        }

        if (next_utxo == utxo_pool.size()) {
            // Last added UTXO was end of UTXO pool, nothing left to add on inclusion or omission branch: CUT
            should_cut = true;
        }

        if (should_cut) {
            // Neither adding to the current selection nor exploring the omission branch of the last selected UTXO can
            // find any solutions. Redirect to exploring the Omission branch of the penultimate selected UTXO (i.e.
            // set `next_utxo` to one after the penultimate selected, then deselect the last two selected UTXOs)
            deselect_last();
            should_shift = true;
        }

        while (should_shift) {
            if (curr_selection.empty()) {
                // Exhausted search space before running into attempt limit
                is_done = true;
                result.SetAlgoCompleted(true);
                break;
            }
            // Set `next_utxo` to one after last selected, then deselect last selected UTXO
            next_utxo = curr_selection.back() + 1;
            deselect_last();
            should_shift = false;

            // After SHIFTing to an omission branch, the `next_utxo` might have the same effective value as the
            // UTXO we just omitted. Since lower waste is our tiebreaker on UTXOs with equal effective value for sorting, if it
            // ties on the effective value, it _must_ have the same waste (i.e. be a "clone" of the prior UTXO) or a
            // higher waste.  If so, selecting `next_utxo` would produce an equivalent or worse
            // selection as one we previously evaluated. In that case, increment `next_utxo` until we find a UTXO with a
            // differing amount.
            Assume(next_utxo < utxo_pool.size());
            while (utxo_pool[next_utxo - 1].GetSelectionAmount() == utxo_pool[next_utxo].GetSelectionAmount()) {
                if (next_utxo >= utxo_pool.size() - 1) {
                    // Reached end of UTXO pool skipping clones: SHIFT instead
                    should_shift = true;
                    break;
                }
                // Skip clone: previous UTXO is equivalent and unselected
                ++next_utxo;
            }
        }
    }

    result.SetSelectionsEvaluated(curr_try);

    if (best_selection.empty()) {
        return max_tx_weight_exceeded ? ErrorMaxWeightExceeded() : util::Error();
    }

    for (const size_t& i : best_selection) {
        result.AddInput(utxo_pool.at(i));
    }

    return result;
}


/*
 * TL;DR: Coin Grinder is a DFS-based algorithm that deterministically searches for the minimum-weight input set to fund
 * the transaction. The algorithm is similar to the Branch and Bound algorithm, but will produce a transaction _with_ a
 * change output instead of a changeless transaction.
 *
 * Full description: CoinGrinder can be thought of as a graph walking algorithm. It explores a binary tree
 * representation of the powerset of the UTXO pool. Each node in the tree represents a candidate input set. The tree’s
 * root is the empty set. Each node in the tree has two children which are formed by either adding or skipping the next
 * UTXO ("inclusion/omission branch"). Each level in the tree after the root corresponds to a decision about one UTXO in
 * the UTXO pool.
 *
 * Example:
 * We represent UTXOs as _alias=[effective_value/weight]_ and indicate omitted UTXOs with an underscore. Given a UTXO
 * pool {A=[10/2], B=[7/1], C=[5/1], D=[4/2]} sorted by descending effective value, our search tree looks as follows:
 *
 *                                       _______________________ {} ________________________
 *                                      /                                                   \
 * A=[10/2]               __________ {A} _________                                __________ {_} _________
 *                       /                        \                              /                        \
 * B=[7/1]            {AB} _                      {A_} _                      {_B} _                      {__} _
 *                  /       \                   /       \                   /       \                   /       \
 * C=[5/1]     {ABC}         {AB_}         {A_C}         {A__}         {_BC}         {_B_}         {__C}         {___}
 *              / \           / \           / \           / \           / \           / \           / \           / \
 * D=[4/2] {ABCD} {ABC_} {AB_D} {AB__} {A_CD} {A_C_} {A__D} {A___} {_BCD} {_BC_} {_B_D} {_B__} {__CD} {__C_} {___D} {____}
 *
 *
 * CoinGrinder uses a depth-first search to walk this tree. It first tries inclusion branches, then omission branches. A
 * naive exploration of a tree with four UTXOs requires visiting all 31 nodes:
 *
 *     {} {A} {AB} {ABC} {ABCD} {ABC_} {AB_} {AB_D} {AB__} {A_} {A_C} {A_CD} {A_C_} {A__} {A__D} {A___} {_} {_B} {_BC}
 *     {_BCD} {_BC_} {_B_} {_B_D} {_B__} {__} {__C} {__CD} {__C} {___} {___D} {____}
 *
 * As powersets grow exponentially with the set size, walking the entire tree would quickly get computationally
 * infeasible with growing UTXO pools. Thanks to traversing the tree in a deterministic order, we can keep track of the
 * progress of the search solely on basis of the current selection (and the best selection so far). We visit as few
 * nodes as possible by recognizing and skipping any branches that can only contain solutions worse than the best
 * solution so far. This makes CoinGrinder a branch-and-bound algorithm
 * (https://en.wikipedia.org/wiki/Branch_and_bound).
 * CoinGrinder is searching for the input set with lowest weight that can fund a transaction, so for example we can only
 * ever find a _better_ candidate input set in a node that adds a UTXO, but never in a node that skips a UTXO. After
 * visiting {A} and exploring the inclusion branch {AB} and its descendants, the candidate input set in the omission
 * branch {A_} is equivalent to the parent {A} in effective value and weight. While CoinGrinder does need to visit the
 * descendants of the omission branch {A_}, it is unnecessary to evaluate the candidate input set in the omission branch
 * itself. By skipping evaluation of all nodes on an omission branch we reduce the visited nodes to 15:
 *
 *     {A} {AB} {ABC} {ABCD} {AB_D} {A_C} {A_CD} {A__D} {_B} {_BC} {_BCD} {_B_D} {__C} {__CD} {___D}
 *
 *                                       _______________________ {} ________________________
 *                                      /                                                   \
 * A=[10/2]               __________ {A} _________                                ___________\____________
 *                       /                        \                              /                        \
 * B=[7/1]            {AB} __                    __\_____                     {_B} __                    __\_____
 *                  /        \                  /        \                  /        \                  /        \
 * C=[5/1]     {ABC}          \            {A_C}          \            {_BC}          \            {__C}          \
 *              /             /             /             /             /             /             /             /
 * D=[4/2] {ABCD}        {AB_D}        {A_CD}        {A__D}        {_BCD}        {_B_D}        {__CD}        {___D}
 *
 *
 * We refer to the move from the inclusion branch {AB} via the omission branch {A_} to its inclusion-branch child {A_C}
 * as _shifting to the omission branch_ or just _SHIFT_. (The index of the ultimate element in the candidate input set
 * shifts right by one: {AB} ⇒ {A_C}.)
 * When we reach a leaf node in the last level of the tree, shifting to the omission branch is not possible. Instead we
 * go to the omission branch of the node’s last ancestor on an inclusion branch: from {ABCD}, we go to {AB_D}. From
 * {AB_D}, we go to {A_C}. We refer to this operation as a _CUT_. (The ultimate element in
 * the input set is deselected, and the penultimate element is shifted right by one: {AB_D} ⇒ {A_C}.)
 * If a candidate input set in a node has not selected sufficient funds to build the transaction, we continue directly
 * along the next inclusion branch. We call this operation _EXPLORE_. (We go from one inclusion branch to the next
 * inclusion branch: {_B} ⇒ {_BC}.)
 * Further, any prefix that already has selected sufficient effective value to fund the transaction cannot be improved
 * by adding more UTXOs. If for example the candidate input set in {AB} is a valid solution, all potential descendant
 * solutions {ABC}, {ABCD}, and {AB_D} must have a higher weight, thus instead of exploring the descendants of {AB}, we
 * can SHIFT from {AB} to {A_C}.
 *
 * Given the above UTXO set, using a target of 11, and following these initial observations, the basic implementation of
 * CoinGrinder visits the following 10 nodes:
 *
 *     Node   [eff_val/weight]  Evaluation
 *     ---------------------------------------------------------------
 *     {A}    [10/2]            Insufficient funds: EXPLORE
 *     {AB}   [17/3]            Solution: SHIFT to omission branch
 *     {A_C}  [15/3]            Better solution: SHIFT to omission branch
 *     {A__D} [14/4]            Worse solution, shift impossible due to leaf node: CUT to omission branch of {A__D},
 *                              i.e. SHIFT to omission branch of {A}
 *     {_B}   [7/1]             Insufficient funds: EXPLORE
 *     {_BC}  [12/2]            Better solution: SHIFT to omission branch
 *     {_B_D} [11/3]            Worse solution, shift impossible due to leaf node: CUT to omission branch of {_B_D},
 *                              i.e. SHIFT to omission branch of {_B}
 *     {__C}  [5/1]             Insufficient funds: EXPLORE
 *     {__CD} [9/3]             Insufficient funds, leaf node: CUT
 *     {___D} [4/2]             Insufficient funds, leaf node, cannot CUT since only one UTXO selected: done.
 *
 *                                       _______________________ {} ________________________
 *                                      /                                                   \
 * A=[10/2]               __________ {A} _________                                ___________\____________
 *                       /                        \                              /                        \
 * B=[7/1]            {AB}                       __\_____                     {_B} __                    __\_____
 *                                              /        \                  /        \                  /        \
 * C=[5/1]                                 {A_C}          \            {_BC}          \            {__C}          \
 *                                                        /                           /             /             /
 * D=[4/2]                                           {A__D}                      {_B_D}        {__CD}        {___D}
 *
 *
 * We implement this tree walk in the following algorithm:
 * 1. Add `next_utxo`
 * 2. Evaluate candidate input set
 * 3. Determine `next_utxo` by deciding whether to
 *    a) EXPLORE: Add next inclusion branch, e.g. {_B} ⇒ {_B} + `next_uxto`: C
 *    b) SHIFT: Replace last selected UTXO by next higher index, e.g. {A_C} ⇒ {A__} + `next_utxo`: D
 *    c) CUT: deselect last selected UTXO and shift to omission branch of penultimate UTXO, e.g. {AB_D} ⇒ {A_} + `next_utxo: C
 *
 * The implementation then adds further optimizations by discovering further situations in which either the inclusion
 * branch can be skipped, or both the inclusion and omission branch can be skipped after evaluating the candidate input
 * set in the node.
 *
 * @param std::vector<OutputGroup>& utxo_pool The UTXOs that we are choosing from. These UTXOs will be sorted in
 *        descending order by effective value, with lower weight preferred as a tie-breaker. (We can think of an output
 *        group with multiple as a heavier UTXO with the combined amount here.)
 * @param const CAmount& selection_target This is the minimum amount that we need for the transaction without considering change.
 * @param const CAmount& change_target The minimum budget for creating a change output, by which we increase the selection_target.
 * @param int max_selection_weight The maximum allowed weight for a selection result to be valid.
 * @returns The result of this coin selection algorithm, or std::nullopt
 */
util::Result<SelectionResult> CoinGrinder(std::vector<OutputGroup>& utxo_pool, const CAmount& selection_target, CAmount change_target, int max_selection_weight)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    if (utxo_pool.empty() || selection_target < 0 || selection_target > max_money || change_target < 0 || change_target > max_money || max_selection_weight < 0) return util::Error();
    const auto total_target{CheckedAdd(selection_target, change_target)};
    if (!total_target || *total_target > max_money) return util::Error();
    std::sort(utxo_pool.begin(), utxo_pool.end(), descending_effval_weight);
    // The sum of UTXO amounts after this UTXO index, e.g. lookahead[5] = Σ(UTXO[6+].amount)
    std::vector<CAmount> lookahead(utxo_pool.size());
    // The minimum UTXO weight among the remaining UTXOs after this UTXO index, e.g. min_tail_weight[5] = min(UTXO[6+].weight)
    std::vector<int> min_tail_weight(utxo_pool.size());

    // Calculate lookahead values, min_tail_weights, and check that there are sufficient funds
    CAmount total_available = 0;
    int min_group_weight = std::numeric_limits<int>::max();
    for (size_t i = 0; i < utxo_pool.size(); ++i) {
        size_t index = utxo_pool.size() - 1 - i; // Loop over every element in reverse order
        lookahead[index] = total_available;
        min_tail_weight[index] = min_group_weight;
        // UTXOs with non-positive effective value must have been filtered
        Assume(utxo_pool[index].GetSelectionAmount() > 0);
        // The search only needs a lower-bound sufficiency signal for the target;
        // aggregate wallet balance can exceed the active Maza transaction range.
        if (!AddSelectionAmountUpToLimit(total_available, utxo_pool[index].GetSelectionAmount(), *total_target)) return util::Error();
        min_group_weight = std::min(min_group_weight, utxo_pool[index].m_weight);
    }

    if (total_available < *total_target) {
        // Insufficient funds
        return util::Error();
    }

    // The current selection and the best input set found so far, stored as the utxo_pool indices of the UTXOs forming them
    std::vector<size_t> curr_selection;
    std::vector<size_t> best_selection;

    // The currently selected effective amount, and the effective amount of the best selection so far
    CAmount curr_amount = 0;
    // A valid Maza selection may exceed Bitcoin's 21M-coin sentinel.
    CAmount best_selection_amount = std::numeric_limits<CAmount>::max();

    // The weight of the currently selected input set, and the weight of the best selection
    int64_t curr_weight = 0;
    int best_selection_weight = max_selection_weight; // Tie is fine, because we prefer lower selection amount

    // Whether the input sets generated during this search have exceeded the maximum transaction weight at any point
    bool max_tx_weight_exceeded = false;

    // Index of the next UTXO to consider in utxo_pool
    size_t next_utxo = 0;

    /*
     * You can think of the current selection as a vector of booleans that has decided inclusion or exclusion of all
     * UTXOs before `next_utxo`. When we consider the next UTXO, we extend this hypothetical boolean vector either with
     * a true value if the UTXO is included or a false value if it is omitted. The equivalent state is stored more
     * compactly as the list of indices of the included UTXOs and the `next_utxo` index.
     *
     * We can never find a new solution by deselecting a UTXO, because we then revisit a previously evaluated
     * selection. Therefore, we only need to check whether we found a new solution _after adding_ a new UTXO.
     *
     * Each iteration of CoinGrinder starts by selecting the `next_utxo` and evaluating the current selection. We
     * use three state transitions to progress from the current selection to the next promising selection:
     *
     * - EXPLORE inclusion branch: We do not have sufficient funds, yet. Add `next_utxo` to the current selection, then
     *                             nominate the direct successor of the just selected UTXO as our `next_utxo` for the
     *                             following iteration.
     *
     *                             Example:
     *                                 Current Selection: {0, 5, 7}
     *                                 Evaluation: EXPLORE, next_utxo: 8
     *                                 Next Selection: {0, 5, 7, 8}
     *
     * - SHIFT to omission branch: Adding more UTXOs to the current selection cannot produce a solution that is better
     *                             than the current best, e.g. the current selection weight exceeds the max weight or
     *                             the current selection amount is equal to or greater than the target.
     *                             We designate our `next_utxo` the one after the tail of our current selection, then
     *                             deselect the tail of our current selection.
     *
     *                             Example:
     *                                 Current Selection: {0, 5, 7}
     *                                 Evaluation: SHIFT, next_utxo: 8, omit last selected: {0, 5}
     *                                 Next Selection: {0, 5, 8}
     *
     * - CUT entire subtree:       We have exhausted the inclusion branch for the penultimately selected UTXO, both the
     *                             inclusion and the omission branch of the current prefix are barren. E.g. we have
     *                             reached the end of the UTXO pool, so neither further EXPLORING nor SHIFTING can find
     *                             any solutions. We designate our `next_utxo` the one after our penultimate selected,
     *                             then deselect both the last and penultimate selected.
     *
     *                             Example:
     *                                 Current Selection: {0, 5, 7}
     *                                 Evaluation: CUT, next_utxo: 6, omit two last selected: {0}
     *                                 Next Selection: {0, 6}
     */
    auto deselect_last = [&]() {
        OutputGroup& utxo = utxo_pool[curr_selection.back()];
        curr_amount -= utxo.GetSelectionAmount();
        curr_weight -= utxo.m_weight;
        curr_selection.pop_back();
    };

    SelectionResult result(selection_target, SelectionAlgorithm::CG);
    bool is_done = false;
    size_t curr_try = 0;
    while (!is_done) {
        bool should_shift{false}, should_cut{false};
        // Select `next_utxo`
        OutputGroup& utxo = utxo_pool[next_utxo];
        const auto updated_amount{CheckedAdd(curr_amount, utxo.GetSelectionAmount())};
        if (!updated_amount) return util::Error();
        curr_amount = *updated_amount;
        const auto updated_weight{CheckedAdd(curr_weight, static_cast<int64_t>(utxo.m_weight))};
        if (!updated_weight) return util::Error();
        curr_weight = *updated_weight;
        curr_selection.push_back(next_utxo);
        ++next_utxo;
        ++curr_try;

        // EVALUATE current selection: check for solutions and see whether we can CUT or SHIFT before EXPLORING further
        auto curr_tail = curr_selection.back();
        // Compare by subtraction to avoid overflowing the candidate plus the
        // remaining-wallet lookahead when the aggregate wallet exceeds range.
        if (curr_amount < *total_target &&
            lookahead[curr_tail] < *total_target - curr_amount) {
            // Insufficient funds with lookahead: CUT
            should_cut = true;
        } else if (curr_weight > best_selection_weight) {
            // best_selection_weight is initialized to max_selection_weight
            if (curr_weight > max_selection_weight) max_tx_weight_exceeded = true;
            // Worse weight than best solution. More UTXOs only increase weight:
            // CUT if last selected group had minimal weight, else SHIFT
            if (utxo_pool[curr_tail].m_weight <= min_tail_weight[curr_tail]) {
                should_cut = true;
            } else {
                should_shift  = true;
            }
        } else if (curr_amount >= *total_target) {
            // Success, adding more weight cannot be better: SHIFT
            should_shift  = true;
            if ((curr_weight < best_selection_weight || (curr_weight == best_selection_weight && curr_amount < best_selection_amount)) &&
                SelectionValueInMoneyRange(utxo_pool, curr_selection, max_money)) {
                // New lowest weight, or same weight with fewer funds tied up
                best_selection = curr_selection;
                best_selection_weight = curr_weight;
                best_selection_amount = curr_amount;
            }
        } else if (!best_selection.empty()) {
            // Compare minimal tail weight and last selected amount with the amount missing to gauge whether a better weight is still possible.
            const CAmount amount_needed{*total_target - curr_amount};
            const CAmount last_amount{utxo_pool[curr_tail].GetSelectionAmount()};
            const CAmount minimum_groups_needed{amount_needed / last_amount + (amount_needed % last_amount != 0)};
            const int64_t remaining_weight{static_cast<int64_t>(best_selection_weight) - curr_weight};
            const int minimum_tail_weight{min_tail_weight[curr_tail]};
            const bool minimum_possible_weight_exceeds_best{minimum_tail_weight > 0 && minimum_groups_needed > remaining_weight / minimum_tail_weight};
            if (minimum_possible_weight_exceeds_best) {
                if (utxo_pool[curr_tail].m_weight <= minimum_tail_weight) {
                    should_cut = true;
                } else {
                    should_shift = true;
                }
            }
        }

        if (curr_try >= TOTAL_TRIES) {
            // Solution is not guaranteed to be optimal if `curr_try` hit TOTAL_TRIES
            result.SetAlgoCompleted(false);
            break;
        }

        if (next_utxo == utxo_pool.size()) {
            // Last added UTXO was end of UTXO pool, nothing left to add on inclusion or omission branch: CUT
            should_cut = true;
        }

        if (should_cut) {
            // Neither adding to the current selection nor exploring the omission branch of the last selected UTXO can
            // find any solutions. Redirect to exploring the Omission branch of the penultimate selected UTXO (i.e.
            // set `next_utxo` to one after the penultimate selected, then deselect the last two selected UTXOs)
            deselect_last();
            should_shift  = true;
        }

        while (should_shift) {
            // Set `next_utxo` to one after last selected, then deselect last selected UTXO
            if (curr_selection.empty()) {
                // Exhausted search space before running into attempt limit
                is_done = true;
                result.SetAlgoCompleted(true);
                break;
            }
            next_utxo = curr_selection.back() + 1;
            deselect_last();
            should_shift  = false;

            // After SHIFTing to an omission branch, the `next_utxo` might have the same effective value as the UTXO we
            // just omitted. Since lower weight is our tiebreaker on UTXOs with equal effective value for sorting, if it
            // ties on the effective value, it _must_ have the same weight (i.e. be a "clone" of the prior UTXO) or a
            // higher weight. If so, selecting `next_utxo` would produce an equivalent or worse selection as one we
            // previously evaluated. In that case, increment `next_utxo` until we find a UTXO with a differing amount.
            while (utxo_pool[next_utxo - 1].GetSelectionAmount() == utxo_pool[next_utxo].GetSelectionAmount()) {
                if (next_utxo >= utxo_pool.size() - 1) {
                    // Reached end of UTXO pool skipping clones: SHIFT instead
                    should_shift = true;
                    break;
                }
                // Skip clone: previous UTXO is equivalent and unselected
                ++next_utxo;
            }
        }
    }

    result.SetSelectionsEvaluated(curr_try);

    if (best_selection.empty()) {
        return max_tx_weight_exceeded ? ErrorMaxWeightExceeded() : util::Error();
    }

    for (const size_t& i : best_selection) {
        result.AddInput(utxo_pool[i]);
    }

    return result;
}

class MinOutputGroupComparator
{
public:
    int operator() (const OutputGroup& group1, const OutputGroup& group2) const
    {
        return descending_effval_weight(group1, group2);
    }
};

util::Result<SelectionResult> SelectCoinsSRD(const std::vector<OutputGroup>& utxo_pool, CAmount target_value, CAmount change_fee, FastRandomContext& rng,
                                             int max_selection_weight)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    if (target_value < 0 || target_value > max_money || change_fee < 0 || change_fee > max_money || max_selection_weight < 0) return util::Error();

    // Include change for SRD as we want to avoid making really small change if the selection just
    // barely meets the target. Just use the lower bound change target instead of the randomly
    // generated one, since SRD will result in a random change amount anyway; avoid making the
    // target needlessly large.
    const auto minimum_change_cost{CheckedAdd(CHANGE_LOWER, change_fee)};
    if (!minimum_change_cost) return util::Error();
    const auto adjusted_target{CheckedAdd(target_value, *minimum_change_cost)};
    if (!adjusted_target || *adjusted_target > max_money) return util::Error();
    target_value = *adjusted_target;

    SelectionResult result{target_value - *minimum_change_cost, SelectionAlgorithm::SRD};
    std::priority_queue<OutputGroup, std::vector<OutputGroup>, MinOutputGroupComparator> heap;

    std::vector<size_t> indexes;
    indexes.resize(utxo_pool.size());
    std::iota(indexes.begin(), indexes.end(), 0);
    std::shuffle(indexes.begin(), indexes.end(), rng);

    CAmount selected_eff_value = 0;
    CAmount selected_raw_value = 0;
    int64_t weight = 0;
    bool max_tx_weight_exceeded = false;
    for (const size_t i : indexes) {
        const OutputGroup& group = utxo_pool.at(i);
        Assume(group.GetSelectionAmount() > 0);
        if (group.m_weight < 0 || group.m_value < 0 || group.m_value > max_money) return util::Error();
        const CAmount group_amount{group.GetSelectionAmount()};
        if (group.m_weight > max_selection_weight) {
            max_tx_weight_exceeded = true;
            continue;
        }
        if (group_amount > max_money - selected_eff_value || group.m_value > max_money - selected_raw_value) {
            // The combination is outside the transaction input range. Preserve
            // a valid single-group alternative instead of aborting the solver.
            if (group_amount >= target_value && group.m_value <= max_money) {
                result.AddInput(group);
                return result;
            }
            continue;
        }

        // Add group to selection
        heap.push(group);
        selected_eff_value += group_amount;
        selected_raw_value += group.m_value;
        weight += static_cast<int64_t>(group.m_weight);

        // If the selection weight exceeds the maximum allowed size, remove the least valuable inputs until we
        // are below max weight.
        if (weight > max_selection_weight) {
            max_tx_weight_exceeded = true; // mark it in case we don't find any useful result.
            do {
                const OutputGroup& to_remove_group = heap.top();
                selected_eff_value -= to_remove_group.GetSelectionAmount();
                selected_raw_value -= to_remove_group.m_value;
                weight -= to_remove_group.m_weight;
                heap.pop();
            } while (!heap.empty() && weight > max_selection_weight);
        }

        // Now check if we are above the target
        if (selected_eff_value >= target_value) {
            // Result found, add it.
            while (!heap.empty()) {
                result.AddInput(heap.top());
                heap.pop();
            }
            return result;
        }
    }
    return max_tx_weight_exceeded ? ErrorMaxWeightExceeded() : util::Error();
}

/** Find a subset of the OutputGroups that is at least as large as, but as close as possible to, the
 * target amount; solve subset sum.
 * @param[in]   groups          OutputGroups to choose from, sorted by value in descending order.
 * @param[in]   nTotalLower     Total (effective) value of the UTXOs in groups.
 * @param[in]   nTargetValue    Subset sum target, not including change.
 * @param[out]  vfBest          Boolean vector representing the subset chosen that is closest to
 *                              nTargetValue, with indices corresponding to groups. If the ith
 *                              entry is true, that means the ith group in groups was selected.
 * @param[out]  nBest           Total amount of subset chosen that is closest to nTargetValue.
 * @param[in]   max_selection_weight  The maximum allowed weight for a selection result to be valid.
 * @param[in]   iterations      Maximum number of tries.
 */
static bool ApproximateBestSubset(FastRandomContext& insecure_rand, const std::vector<OutputGroup>& groups,
                                  const CAmount& nTotalLower, const CAmount& nTargetValue,
                                  std::vector<char>& vfBest, CAmount& nBest, int max_selection_weight,
                                  bool nTotalLowerExceedsMax, int iterations = 1000)
{
    std::vector<char> vfIncluded;

    const CAmount max_money{Params().GetConsensus().max_money};
    const std::vector<char> all_groups_selected(groups.size(), true);
    const bool initial_selection_valid{!nTotalLowerExceedsMax && SelectionValueInMoneyRange(groups, all_groups_selected, max_money)};
    // The complete candidate pool can exceed max_money even though useful
    // subsets do not. Do not seed the best result with that invalid full pool.
    vfBest.assign(groups.size(), initial_selection_valid);
    nBest = nTotalLower;
    bool have_valid_best{initial_selection_valid};

    for (int nRep = 0; nRep < iterations && (!have_valid_best || nBest != nTargetValue); nRep++)
    {
        vfIncluded.assign(groups.size(), false);
        CAmount nTotal = 0;
        int64_t selected_coins_weight{0};
        bool fReachedTarget = false;
        for (int nPass = 0; nPass < 2 && !fReachedTarget; nPass++)
        {
            for (unsigned int i = 0; i < groups.size(); i++)
            {
                //The solver here uses a randomized algorithm,
                //the randomness serves no real security purpose but is just
                //needed to prevent degenerate behavior and it is important
                //that the rng is fast. We do not use a constant random sequence,
                //because there may be some privacy improvement by making
                //the selection random.
                if (nPass == 0 ? insecure_rand.randbool() : !vfIncluded[i])
                {
                    const CAmount amount{groups[i].GetSelectionAmount()};
                    const int group_weight{groups[i].m_weight};
                    const CAmount max_money{Params().GetConsensus().max_money};
                    if (amount <= 0 || amount > max_money || group_weight < 0 ||
                        selected_coins_weight > std::numeric_limits<int64_t>::max() - group_weight) return false;
                    if (amount > max_money - nTotal) continue;
                    nTotal += amount;
                    selected_coins_weight += group_weight;
                    vfIncluded[i] = true;
                    if (nTotal >= nTargetValue && selected_coins_weight <= max_selection_weight) {
                        fReachedTarget = true;
                        // If the total is between nTargetValue and nBest, it's our new best
                        // approximation.
                        if (nTotal <= nBest && SelectionValueInMoneyRange(groups, vfIncluded, max_money))
                        {
                            nBest = nTotal;
                            vfBest = vfIncluded;
                            have_valid_best = true;
                        }
                        nTotal -= groups[i].GetSelectionAmount();
                        selected_coins_weight -= groups[i].m_weight;
                        vfIncluded[i] = false;
                    }
                }
            }
        }
    }
    return true;
}

util::Result<SelectionResult> KnapsackSolver(std::vector<OutputGroup>& groups, const CAmount& nTargetValue,
                                             CAmount change_target, FastRandomContext& rng, int max_selection_weight)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    if (groups.empty() || nTargetValue < 0 || nTargetValue > max_money || change_target < 0 || change_target > max_money || max_selection_weight < 0) return util::Error();
    const auto upper_target{CheckedAdd(nTargetValue, change_target)};
    if (!upper_target || *upper_target > max_money) return util::Error();
    CAmount total_available{0};
    for (const OutputGroup& group : groups) {
        const CAmount group_amount{group.GetSelectionAmount()};
        if (group_amount <= 0 || group_amount > max_money || group.m_value < 0 || group.m_value > max_money || group.m_weight < 0 ||
            !AddSelectionAmountUpToLimit(total_available, group_amount, *upper_target)) return util::Error();
    }
    SelectionResult result(nTargetValue, SelectionAlgorithm::KNAPSACK);

    bool max_weight_exceeded{false};
    // List of values less than target
    std::optional<OutputGroup> lowest_larger;
    // Groups with selection amount smaller than the target and any change we might produce.
    // Don't include groups larger than this, because they will only cause us to overshoot.
    std::vector<OutputGroup> applicable_groups;
    CAmount nTotalLower = 0;
    bool nTotalLowerExceedsMax{false};

    std::shuffle(groups.begin(), groups.end(), rng);

    for (const OutputGroup& group : groups) {
        const CAmount group_amount{group.GetSelectionAmount()};
        if (group_amount <= 0 || group_amount > max_money || group.m_value < 0 || group.m_value > max_money || group.m_weight < 0) return util::Error();
        if (group.m_weight > max_selection_weight) {
            max_weight_exceeded = true;
            continue;
        }
        if (group_amount == nTargetValue) {
            result.AddInput(group);
            return result;
        } else if (group_amount < *upper_target) {
            applicable_groups.push_back(group);
            if (group_amount > max_money - nTotalLower) {
                nTotalLower = max_money;
                nTotalLowerExceedsMax = true;
            } else {
                nTotalLower += group_amount;
            }
        } else if (!lowest_larger || group_amount < lowest_larger->GetSelectionAmount()) {
            lowest_larger = group;
        }
    }

    const std::vector<char> all_applicable_selected(applicable_groups.size(), true);
    if (nTotalLower == nTargetValue && SelectionValueInMoneyRange(applicable_groups, all_applicable_selected, max_money)) {
        for (const auto& group : applicable_groups) {
            result.AddInput(group);
        }
        if (result.GetWeight() <= max_selection_weight) return result;
        else max_weight_exceeded = true;

        // Try something else
        result.Clear();
    }

    if (nTotalLower < nTargetValue) {
        if (!lowest_larger) {
            if (max_weight_exceeded) return ErrorMaxWeightExceeded();
            return util::Error();
        }
        result.AddInput(*lowest_larger);
        return result;
    }

    // Solve subset sum by stochastic approximation
    std::sort(applicable_groups.begin(), applicable_groups.end(), descending);
    std::vector<char> vfBest;
    CAmount nBest;

    if (!ApproximateBestSubset(rng, applicable_groups, nTotalLower, nTargetValue, vfBest, nBest,
                               max_selection_weight, nTotalLowerExceedsMax)) return util::Error();
    if (nBest != nTargetValue && nTotalLower >= *upper_target && !nTotalLowerExceedsMax) {
        if (!ApproximateBestSubset(rng, applicable_groups, nTotalLower, *upper_target, vfBest, nBest,
                                   max_selection_weight, nTotalLowerExceedsMax)) return util::Error();
    }

    // If we have a bigger coin and (either the stochastic approximation didn't find a good solution,
    //                                   or the next bigger coin is closer), return the bigger coin
    if (lowest_larger &&
        ((nBest != nTargetValue && nBest < *upper_target) || lowest_larger->GetSelectionAmount() <= nBest)) {
        result.AddInput(*lowest_larger);
    } else {
        bool has_selection{false};
        for (unsigned int i = 0; i < applicable_groups.size(); i++) {
            if (vfBest[i]) {
                result.AddInput(applicable_groups[i]);
                has_selection = true;
            }
        }
        if (!has_selection) return util::Error();

        // If the result exceeds the maximum allowed size, return closest UTXO above the target
        if (result.GetWeight() > max_selection_weight) {
            // No coin above target, nothing to do.
            if (!lowest_larger) return ErrorMaxWeightExceeded();

            // Return closest UTXO above target
            result.Clear();
            result.AddInput(*lowest_larger);
        }

        if (util::log::ShouldDebugLog(BCLog::SELECTCOINS)) {
            std::string log_message{"Coin selection best subset: "};
            for (unsigned int i = 0; i < applicable_groups.size(); i++) {
                if (vfBest[i]) {
                    log_message += strprintf("%s ", FormatMoney(applicable_groups[i].m_value));
                }
            }
            LogDebug(BCLog::SELECTCOINS, "%stotal %s\n", log_message, FormatMoney(nBest));
        }
    }
    Assume(result.GetWeight() <= max_selection_weight);
    return result;
}

/******************************************************************************

 OutputGroup

 ******************************************************************************/

void OutputGroup::Insert(const std::shared_ptr<COutput>& output, size_t ancestors, size_t cluster_count) {
    const CAmount max_money{Params().GetConsensus().max_money};
    if (output->input_bytes < -1) throw std::invalid_argument("Coin input size is below the unknown-size sentinel");
    CheckOutputMoneyAccounting(*output, max_money);
    if (m_weight < 0) throw std::overflow_error("Output group has a negative input weight");
    const int64_t added_weight{output->input_bytes > 0 ? static_cast<int64_t>(output->input_bytes) * WITNESS_SCALE_FACTOR : 0};
    const int64_t combined_weight{static_cast<int64_t>(m_weight) + added_weight};
    if (combined_weight > std::numeric_limits<int>::max()) {
        throw std::overflow_error("Output group input weight exceeds the supported range");
    }
    if (ancestors > std::numeric_limits<size_t>::max() - m_ancestors) {
        throw std::overflow_error("Output group ancestor count exceeds the supported range");
    }
    const size_t combined_ancestors{m_ancestors + ancestors};

    const CAmount output_fee{output->GetFee()};
    const CAmount output_long_term_fee{output->input_bytes < 0 ? 0 : m_long_term_feerate.GetFee(output->input_bytes)};
    const CAmount output_effective_value{output->GetEffectiveValue()};
    if (output->txout.nValue < 0 || output->txout.nValue > max_money || output_fee < 0 || output_fee > max_money || output_long_term_fee < 0 || output_long_term_fee > max_money || output_effective_value < -max_money || output_effective_value > max_money) {
        throw std::overflow_error("Output group input exceeds the active network money range");
    }
    const auto combined_fee{CheckedAdd(fee, output_fee)};
    const auto combined_long_term_fee{CheckedAdd(long_term_fee, output_long_term_fee)};
    const auto combined_effective_value{CheckedAdd(effective_value, output_effective_value)};
    const auto combined_value{CheckedAdd(m_value, output->txout.nValue)};
    if (!combined_fee || *combined_fee < 0 || *combined_fee > max_money || !combined_long_term_fee || *combined_long_term_fee < 0 || *combined_long_term_fee > max_money || !combined_effective_value || *combined_effective_value < -max_money || *combined_effective_value > max_money || !combined_value || *combined_value < 0 || *combined_value > max_money) {
        throw std::overflow_error("Output group aggregate exceeds the active network money range");
    }

    m_outputs.push_back(output);
    auto& coin = *m_outputs.back();

    coin.long_term_fee = output_long_term_fee;

    fee = *combined_fee;
    long_term_fee = *combined_long_term_fee;
    effective_value = *combined_effective_value;

    m_from_me &= coin.from_me;
    m_all_safe &= coin.safe;
    m_all_solvable &= coin.solvable;
    m_value = *combined_value;
    m_depth = std::min(m_depth, coin.depth);
    // ancestors here express the number of ancestors the new coin will end up having, which is
    // the sum, rather than the max; this will overestimate in the cases where multiple inputs
    // have common ancestors
    m_ancestors = combined_ancestors;
    // This is the maximum cluster count among all outputs. If these outputs are from distinct clusters but spent in the
    // same transaction, their clusters will be merged, potentially exceeding the mempool's max cluster count.
    m_max_cluster_count = std::max(m_max_cluster_count, cluster_count);

    m_weight = static_cast<int>(combined_weight);
}

bool OutputGroup::EligibleForSpending(const CoinEligibilityFilter& eligibility_filter) const
{
    int current_depth{std::numeric_limits<int>::max()};
    bool current_from_me{true};
    bool current_all_safe{true};
    bool current_all_solvable{true};
    for (const auto& output : m_outputs) {
        current_depth = std::min(current_depth, output->depth);
        current_from_me &= output->from_me;
        current_all_safe &= output->safe;
        current_all_solvable &= output->solvable;
    }
    if (m_outputs.empty() || current_depth != m_depth || current_from_me != m_from_me ||
        current_all_safe != m_all_safe || current_all_solvable != m_all_solvable) return false;
    return m_depth >= (m_from_me ? eligibility_filter.conf_mine : eligibility_filter.conf_theirs)
        && m_ancestors <= eligibility_filter.max_ancestors
        && m_max_cluster_count <= eligibility_filter.max_cluster_count;
}

CAmount OutputGroup::GetSelectionAmount() const
{
    return m_subtract_fee_outputs ? m_value : effective_value;
}

void OutputGroupTypeMap::Push(const OutputGroup& group, OutputType type, bool insert_positive, bool insert_mixed)
{
    if (group.m_outputs.empty()) return;

    Groups& groups = groups_by_type[type];
    if (insert_positive && group.GetSelectionAmount() > 0) {
        groups.positive_group.emplace_back(group);
        all_groups.positive_group.emplace_back(group);
    }
    if (insert_mixed) {
        groups.mixed_group.emplace_back(group);
        all_groups.mixed_group.emplace_back(group);
    }
}

std::optional<CAmount> GenerateChangeTarget(const CAmount payment_value, const CAmount change_fee, FastRandomContext& rng)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    if (payment_value < 0 || payment_value > max_money || change_fee < 0 || change_fee > max_money) return std::nullopt;
    if (payment_value <= CHANGE_LOWER / 2) {
        const auto target{CheckedAdd(change_fee, CHANGE_LOWER)};
        return target && *target <= max_money ? target : std::nullopt;
    } else {
        // random value between 50ksat and min (payment_value * 2, 1milsat)
        const CAmount upper_bound{payment_value >= CHANGE_UPPER / 2 ? CHANGE_UPPER : payment_value * 2};
        const CAmount random_target{rng.randrange(upper_bound - CHANGE_LOWER) + CHANGE_LOWER};
        const auto target{CheckedAdd(change_fee, random_target)};
        return target && *target <= max_money ? target : std::nullopt;
    }
}

void SelectionResult::SetBumpFeeDiscount(const CAmount discount)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    if (discount < 0 || discount > max_money) {
        throw std::overflow_error("Coin selection bump fee discount exceeds the active network money range");
    }
    const auto net_bump_fees{GetTotalBumpFees()};
    const auto total_bump_fees{net_bump_fees ? CheckedAdd(*net_bump_fees, bump_fee_group_discount) : std::nullopt};
    if (!total_bump_fees || discount > *total_bump_fees) {
        throw std::overflow_error("Coin selection bump fee discount exceeds the selected ancestor bump fees");
    }
    if (bump_fee_group_discount != discount) {
        bump_fee_group_discount = discount;
        m_waste.reset();
    }
}

void SelectionResult::RecalculateWaste(const CAmount min_viable_change, const CAmount change_cost, const CAmount change_fee)
{
    // This function should not be called with empty inputs as that would mean the selection failed
    assert(!m_selected_inputs.empty());
    const CAmount max_money{Params().GetConsensus().max_money};
    if (min_viable_change < 0 || min_viable_change > max_money || change_cost < 0 || change_cost > max_money || change_fee < 0 || change_fee > max_money || !GetTotalBumpFees()) {
        throw std::overflow_error("Coin selection waste parameters exceed the active network money range");
    }
    int64_t actual_weight{0};
    for (const auto& coin : m_selected_inputs) {
        if (coin->input_bytes < -1) throw std::invalid_argument("Coin input size is below the unknown-size sentinel");
        CheckOutputMoneyAccounting(*coin, max_money);
        const int64_t added_weight{static_cast<int64_t>(std::max(coin->input_bytes, 0)) * WITNESS_SCALE_FACTOR};
        if (added_weight > std::numeric_limits<int>::max() - actual_weight) {
            throw std::overflow_error("Coin selection input weight exceeds the supported range");
        }
        actual_weight += added_weight;
    }
    if (actual_weight != m_weight) throw std::invalid_argument("Coin selection input weight changed after accounting");

    // Always consider the cost of spending an input now vs in the future.
    CAmount waste = 0;
    const auto add_waste = [&waste, max_money](CAmount amount) {
        const auto updated{CheckedAdd(waste, amount)};
        if (!updated || *updated < -max_money || *updated > max_money) {
            throw std::overflow_error("Coin selection waste exceeds the active network money range");
        }
        waste = *updated;
    };
    for (const auto& coin_ptr : m_selected_inputs) {
        const COutput& coin = *coin_ptr;
        if (coin.GetFee() < 0 || coin.GetFee() > max_money || coin.long_term_fee < 0 || coin.long_term_fee > max_money) {
            throw std::overflow_error("Coin selection fee exceeds the active network money range");
        }
        const auto fee_difference{CheckedAdd(coin.GetFee(), -coin.long_term_fee)};
        if (!fee_difference) throw std::overflow_error("Coin selection fee difference overflow");
        add_waste(*fee_difference);
    }
    // Bump fee of whole selection may diverge from sum of individual bump fees
    add_waste(-bump_fee_group_discount);

    if (GetChange(min_viable_change, change_fee)) {
        // if we have a minimum viable amount after deducting fees, account for
        // cost of creating and spending change
        add_waste(change_cost);
    } else {
        // When we are not making change (GetChange(…) == 0), consider the excess we are throwing away to fees
        CAmount selected_effective_value = m_use_effective ? GetSelectedEffectiveValue() : GetSelectedValue();
        assert(selected_effective_value >= m_target);
        add_waste(selected_effective_value - m_target);
    }

    m_waste = waste;
}

void SelectionResult::SetAlgoCompleted(bool algo_completed)
{
    m_algo_completed = algo_completed;
}

bool SelectionResult::GetAlgoCompleted() const
{
    return m_algo_completed;
}

void SelectionResult::SetSelectionsEvaluated(size_t attempts)
{
    m_selections_evaluated = attempts;
}

size_t SelectionResult::GetSelectionsEvaluated() const
{
    return m_selections_evaluated;
}

CAmount SelectionResult::GetWaste() const
{
    if (!m_waste) throw std::logic_error("Coin selection waste is stale or has not been calculated");
    const CAmount max_money{Params().GetConsensus().max_money};
    if (!GetTotalBumpFees()) throw std::overflow_error("Coin selection bump fee accounting is invalid");
    int64_t actual_weight{0};
    for (const auto& coin : m_selected_inputs) {
        if (coin->input_bytes < -1) throw std::invalid_argument("Coin input size is below the unknown-size sentinel");
        CheckOutputMoneyAccounting(*coin, max_money);
        const int64_t added_weight{static_cast<int64_t>(std::max(coin->input_bytes, 0)) * WITNESS_SCALE_FACTOR};
        if (added_weight > std::numeric_limits<int>::max() - actual_weight) {
            throw std::overflow_error("Coin selection input weight exceeds the supported range");
        }
        actual_weight += added_weight;
    }
    if (actual_weight != m_weight) throw std::invalid_argument("Coin selection input weight changed after accounting");
    return *m_waste;
}

CAmount SelectionResult::GetSelectedValue() const
{
    const CAmount max_money{Params().GetConsensus().max_money};
    CAmount total{0};
    for (const auto& coin : m_selected_inputs) {
        CheckOutputMoneyAccounting(*coin, max_money);
        const auto updated{CheckedAdd(total, coin->txout.nValue)};
        if (!updated || *updated < 0 || *updated > max_money) {
            throw std::overflow_error("Selected input total exceeds the active network money range");
        }
        total = *updated;
    }
    return total;
}

CAmount SelectionResult::GetSelectedEffectiveValue() const
{
    const CAmount max_money{Params().GetConsensus().max_money};
    CAmount total{0};
    for (const auto& coin : m_selected_inputs) {
        CheckOutputMoneyAccounting(*coin, max_money);
        const auto updated{CheckedAdd(total, coin->GetEffectiveValue())};
        if (!updated || *updated < 0 || *updated > max_money) {
            throw std::overflow_error("Selected effective input total exceeds the active network money range");
        }
        total = *updated;
    }
    if (!GetTotalBumpFees()) {
        throw std::overflow_error("Coin selection bump-fee discount exceeds the selected ancestor bump fees");
    }
    const auto discounted{CheckedAdd(total, bump_fee_group_discount)};
    if (!discounted || *discounted < 0 || *discounted > max_money) {
        throw std::overflow_error("Selected effective input total with bump-fee discount exceeds the active network money range");
    }
    return *discounted;
}

CAmount SelectionResult::GetTarget() const
{
    const CAmount max_money{Params().GetConsensus().max_money};
    if (m_target < 0 || m_target > max_money) {
        throw std::overflow_error("Coin selection target exceeds the active network money range");
    }
    return m_target;
}

std::optional<CAmount> SelectionResult::GetTotalBumpFees() const
{
    const CAmount max_money{Params().GetConsensus().max_money};
    if (bump_fee_group_discount < 0 || bump_fee_group_discount > max_money) return std::nullopt;
    CAmount total{0};
    for (const auto& coin : m_selected_inputs) {
        const CAmount bump_fee{coin->ancestor_bump_fees};
        if (!coin->HasEffectiveValue() || coin->long_term_fee < 0 || coin->long_term_fee > max_money ||
            bump_fee < 0 || bump_fee > coin->GetFee() || bump_fee > max_money - total) return std::nullopt;
        total += bump_fee;
    }
    if (bump_fee_group_discount > total) return std::nullopt;
    return total - bump_fee_group_discount;
}

void SelectionResult::Clear()
{
    m_selected_inputs.clear();
    m_waste.reset();
    m_weight = 0;
    bump_fee_group_discount = 0;
}

void SelectionResult::AddInput(const OutputGroup& group)
{
    if (m_weight < 0 || group.m_weight < 0 || static_cast<int64_t>(m_weight) + group.m_weight > std::numeric_limits<int>::max()) {
        throw std::overflow_error("Combined selection input weight exceeds the supported range");
    }
    const CAmount max_money{Params().GetConsensus().max_money};
    CAmount group_value{0};
    int64_t group_weight{0};
    for (const auto& coin : group.m_outputs) {
        if (coin->input_bytes < -1) throw std::invalid_argument("Coin input size is below the unknown-size sentinel");
        CheckOutputMoneyAccounting(*coin, max_money);
        if (coin->txout.nValue < 0 || coin->txout.nValue > max_money - group_value) {
            throw std::invalid_argument("Output group value changed outside the active network money range");
        }
        group_value += coin->txout.nValue;
        const int64_t added_weight{static_cast<int64_t>(std::max(coin->input_bytes, 0)) * WITNESS_SCALE_FACTOR};
        if (added_weight > std::numeric_limits<int>::max() - group_weight) {
            throw std::overflow_error("Output group input weight exceeds the supported range");
        }
        group_weight += added_weight;
    }
    if (group_value != group.m_value) throw std::invalid_argument("Output group value changed after accounting");
    if (group_weight != group.m_weight) throw std::invalid_argument("Output group input weight changed after accounting");
    const int combined_weight{m_weight + group.m_weight};
    // As it can fail, combine inputs first
    InsertInputs(group.m_outputs);
    m_use_effective = !group.m_subtract_fee_outputs;
    m_weight = combined_weight;
    m_waste.reset();
}

void SelectionResult::AddInputs(const OutputSet& inputs, bool subtract_fee_outputs)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    if (m_weight < 0) {
        throw std::overflow_error("Selection input weight is outside the supported range");
    }
    int64_t combined_weight{m_weight};
    for (const auto& coin : inputs) {
        if (coin->input_bytes < -1) throw std::invalid_argument("Coin input size is below the unknown-size sentinel");
        CheckOutputMoneyAccounting(*coin, max_money);
        const int64_t added_weight{static_cast<int64_t>(std::max(coin->input_bytes, 0)) * WITNESS_SCALE_FACTOR};
        if (added_weight > std::numeric_limits<int>::max() - combined_weight) {
            throw std::overflow_error("Combined selection input weight exceeds the supported range");
        }
        combined_weight += added_weight;
    }
    // As it can fail, combine inputs first
    InsertInputs(inputs);
    m_use_effective = !subtract_fee_outputs;
    m_weight = static_cast<int>(combined_weight);
    m_waste.reset();
}

void SelectionResult::Merge(const SelectionResult& other)
{
    const CAmount max_money{Params().GetConsensus().max_money};
    const auto validate_inputs = [max_money](const OutputSet& inputs, const int expected_weight) {
        if (expected_weight < 0) throw std::overflow_error("Coin selection input weight is outside the supported range");
        int64_t actual_weight{0};
        for (const auto& coin : inputs) {
            if (coin->input_bytes < -1) throw std::invalid_argument("Coin input size is below the unknown-size sentinel");
            CheckOutputMoneyAccounting(*coin, max_money);
            const int64_t added_weight{static_cast<int64_t>(std::max(coin->input_bytes, 0)) * WITNESS_SCALE_FACTOR};
            if (added_weight > std::numeric_limits<int>::max() - actual_weight) {
                throw std::overflow_error("Coin selection input weight exceeds the supported range");
            }
            actual_weight += added_weight;
        }
        if (actual_weight != expected_weight) throw std::invalid_argument("Coin selection input weight changed after accounting");
    };
    validate_inputs(m_selected_inputs, m_weight);
    validate_inputs(other.m_selected_inputs, other.m_weight);
    CAmount combined_input_value{0};
    CAmount combined_effective_value{0};
    const auto add_input_values = [&combined_input_value, max_money](const OutputSet& inputs) {
        for (const auto& coin : inputs) {
            const auto updated{CheckedAdd(combined_input_value, coin->txout.nValue)};
            if (!updated || *updated > max_money) {
                throw std::overflow_error("Combined selected input value exceeds the active network money range");
            }
            combined_input_value = *updated;
        }
    };
    add_input_values(m_selected_inputs);
    add_input_values(other.m_selected_inputs);
    const auto add_effective_values = [&combined_effective_value, max_money](const OutputSet& inputs) {
        for (const auto& coin : inputs) {
            const auto updated{CheckedAdd(combined_effective_value, coin->GetEffectiveValue())};
            if (!updated || *updated < -max_money || *updated > max_money) {
                throw std::overflow_error("Combined selected effective value exceeds the active network money range");
            }
            combined_effective_value = *updated;
        }
    };
    add_effective_values(m_selected_inputs);
    add_effective_values(other.m_selected_inputs);
    if (m_target < 0 || m_target > max_money || other.m_target < 0 || other.m_target > max_money) {
        throw std::overflow_error("Coin selection target exceeds the active network money range");
    }
    const auto merged_target{CheckedAdd(m_target, other.m_target)};
    if (!merged_target || *merged_target > max_money) {
        throw std::overflow_error("Combined coin selection target exceeds the active network money range");
    }
    if (bump_fee_group_discount < 0 || other.bump_fee_group_discount < 0) {
        throw std::overflow_error("Coin selection bump fee discount is outside the supported range");
    }
    const auto merged_bump_fee_group_discount{CheckedAdd(bump_fee_group_discount, other.bump_fee_group_discount)};
    if (!merged_bump_fee_group_discount) {
        throw std::overflow_error("Combined coin selection bump fee discount exceeds the supported range");
    }
    CAmount combined_bump_fees{0};
    const auto add_bump_fees = [&combined_bump_fees, max_money](const OutputSet& inputs) {
        for (const auto& coin : inputs) {
            const CAmount bump_fee{coin->ancestor_bump_fees};
            if (bump_fee < 0 || bump_fee > max_money - combined_bump_fees) {
                throw std::overflow_error("Combined selection ancestor bump fees exceed the active network money range");
            }
            combined_bump_fees += bump_fee;
        }
    };
    add_bump_fees(m_selected_inputs);
    add_bump_fees(other.m_selected_inputs);
    if (*merged_bump_fee_group_discount > combined_bump_fees) {
        throw std::overflow_error("Combined coin selection bump fee discount exceeds selected bump fees");
    }
    if (m_use_effective || other.m_use_effective) {
        const auto discounted_effective_value{CheckedAdd(combined_effective_value, *merged_bump_fee_group_discount)};
        if (!discounted_effective_value || *discounted_effective_value < -max_money || *discounted_effective_value > max_money) {
            throw std::overflow_error("Combined selected effective value with bump-fee discount exceeds the active network money range");
        }
    }
    const int64_t merged_weight{static_cast<int64_t>(m_weight) + other.m_weight};
    if (merged_weight < std::numeric_limits<int>::min() || merged_weight > std::numeric_limits<int>::max()) {
        throw std::overflow_error("Combined coin selection weight exceeds the supported range");
    }

    // As input insertion can fail, combine inputs before changing the result fields.
    InsertInputs(other.m_selected_inputs);

    m_target = *merged_target;
    bump_fee_group_discount = *merged_bump_fee_group_discount;
    m_use_effective |= other.m_use_effective;
    if (m_algo == SelectionAlgorithm::MANUAL) {
        m_algo = other.m_algo;
    }

    m_weight = static_cast<int>(merged_weight);
    m_waste.reset();
}

const OutputSet& SelectionResult::GetInputSet() const
{
    return m_selected_inputs;
}

std::vector<std::shared_ptr<COutput>> SelectionResult::GetShuffledInputVector() const
{
    std::vector<std::shared_ptr<COutput>> coins(m_selected_inputs.begin(), m_selected_inputs.end());
    std::shuffle(coins.begin(), coins.end(), FastRandomContext());
    return coins;
}

bool SelectionResult::operator<(SelectionResult other) const
{
    const CAmount waste{GetWaste()};
    const CAmount other_waste{other.GetWaste()};
    // As this operator is only used in std::min_element, we want the result that has more inputs when waste are equal.
    return waste < other_waste || (waste == other_waste && m_selected_inputs.size() > other.m_selected_inputs.size());
}

std::string GetAlgorithmName(const SelectionAlgorithm algo)
{
    switch (algo)
    {
    case SelectionAlgorithm::BNB: return "bnb";
    case SelectionAlgorithm::KNAPSACK: return "knapsack";
    case SelectionAlgorithm::SRD: return "srd";
    case SelectionAlgorithm::CG: return "cg";
    case SelectionAlgorithm::MANUAL: return "manual";
    } // no default case, so the compiler can warn about missing cases
    assert(false);
}

CAmount SelectionResult::GetChange(const CAmount min_viable_change, const CAmount change_fee) const
{
    // change = SUM(inputs) - SUM(outputs) - fees
    // 1) With SFFO we don't pay any fees
    // 2) Otherwise we pay all the fees:
    //  - input fees are covered by GetSelectedEffectiveValue()
    //  - non_input_fee is included in m_target
    //  - change_fee
    const CAmount max_money{Params().GetConsensus().max_money};
    if (m_target < 0 || m_target > max_money || min_viable_change < 0 || min_viable_change > max_money || change_fee < 0 || change_fee > max_money) {
        throw std::overflow_error("Coin selection change parameters exceed the active network money range");
    }
    const CAmount selected_value{m_use_effective ? GetSelectedEffectiveValue() : GetSelectedValue()};
    const auto before_change_fee{CheckedAdd(selected_value, -m_target)};
    if (!before_change_fee) throw std::overflow_error("Coin selection change calculation overflow");
    CAmount change{*before_change_fee};
    if (m_use_effective) {
        const auto after_change_fee{CheckedAdd(change, -change_fee)};
        if (!after_change_fee) throw std::overflow_error("Coin selection change-fee calculation overflow");
        change = *after_change_fee;
    }

    if (change < min_viable_change) {
        return 0;
    }
    if (change > max_money) {
        throw std::overflow_error("Coin selection change output exceeds the active network money range");
    }

    return change;
}

} // namespace wallet
