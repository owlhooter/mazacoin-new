// Distributed under the MIT software license, see COPYING.
#ifndef BITCOIN_CONSENSUS_MAZA_AMOUNT_H
#define BITCOIN_CONSENSUS_MAZA_AMOUNT_H

#include <arith_uint256.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <primitives/transaction.h>

#include <cstdint>
#include <initializer_list>
#include <limits>
#include <optional>
#include <span>
#include <variant>

namespace maza {
// Legacy range check, not the total money supply. Do not replace Bitcoin MAX_MONEY.
inline constexpr CAmount MAX_OUTPUT_TOTAL{2'400'000'000 * COIN};

inline constexpr bool MazaMoneyRange(CAmount amount)
{
    return amount >= 0 && amount <= MAX_OUTPUT_TOTAL;
}

inline std::optional<CAmount> MazaAmountAdd(CAmount total, CAmount amount)
{
    if (!MazaMoneyRange(total) || !MazaMoneyRange(amount) || amount > MAX_OUTPUT_TOTAL - total) {
        return std::nullopt;
    }
    return total + amount;
}

// Checked signed addition for aggregates whose semantic range is wider than
// the Maza money supply (for example, total block output volume).
inline std::optional<CAmount> CheckedCAmountAdd(CAmount total, CAmount amount)
{
    if ((amount > 0 && total > std::numeric_limits<CAmount>::max() - amount) ||
        (amount < 0 && total < std::numeric_limits<CAmount>::min() - amount)) {
        return std::nullopt;
    }
    return total + amount;
}

// Checked unsigned addition for lifetime aggregates; arith_uint256 operators wrap.
inline std::optional<arith_uint256> CheckedArithAdd(const arith_uint256& total, const arith_uint256& amount)
{
    const arith_uint256 max_value{~arith_uint256{0}};
    if (amount > max_value - total) return std::nullopt;
    return total + amount;
}

// Add one individually valid block amount to a lifetime aggregate. The
// accumulator is intentionally not capped at MAX_OUTPUT_TOTAL.
inline std::optional<arith_uint256> CheckedWideMazaAmountAdd(const arith_uint256& total, CAmount amount)
{
    if (!MazaMoneyRange(amount)) return std::nullopt;
    return CheckedArithAdd(total, arith_uint256{static_cast<uint64_t>(amount)});
}

// Convert a wide cumulative remainder only when subtraction is nonnegative
// and the result fits the signed amount type.
inline std::optional<CAmount> CheckedArithSubtractToCAmount(const arith_uint256& total, const arith_uint256& amount)
{
    if (amount > total) return std::nullopt;
    const arith_uint256 difference{total - amount};
    if (difference > arith_uint256{static_cast<uint64_t>(std::numeric_limits<CAmount>::max())}) return std::nullopt;
    return static_cast<CAmount>(difference.GetLow64());
}

inline std::optional<CAmount> CheckedArithToMazaAmount(const arith_uint256& amount)
{
    const auto converted{CheckedArithSubtractToCAmount(amount, arith_uint256{0})};
    if (!converted || !MazaMoneyRange(*converted)) return std::nullopt;
    return converted;
}

// Convert a monotonic lifetime-counter difference only when the stored
// counters are ordered and the per-block delta fits the RPC amount type.
inline std::optional<CAmount> CheckedArithDifferenceToCAmount(const arith_uint256& current,
                                                               const arith_uint256& previous)
{
    if (current < previous) return std::nullopt;
    return CheckedArithSubtractToCAmount(current, previous);
}

// Convert a signed cumulative-counter difference only when both counters are
// nonnegative and monotonic, avoiding signed overflow on inconsistent state.
inline std::optional<CAmount> CheckedCAmountDifference(CAmount current, CAmount previous)
{
    if (current < 0 || previous < 0 || current < previous) return std::nullopt;
    return current - previous;
}

// Sum nonnegative amount components without signed overflow.
inline std::optional<CAmount> CheckedCAmountSum(std::initializer_list<CAmount> amounts)
{
    CAmount total{0};
    for (const CAmount amount : amounts) {
        if (amount < 0) return std::nullopt;
        const auto next{CheckedCAmountAdd(total, amount)};
        if (!next) return std::nullopt;
        total = *next;
    }
    return total;
}

// Checked product for Maza amount-bearing paths. Divide before multiplying so
// neither signed overflow nor Bitcoin's upstream MAX_MONEY cap leaks in.
inline std::optional<CAmount> MazaAmountProduct(CAmount amount_per_unit, CAmount units)
{
    if (amount_per_unit <= 0 || !MazaMoneyRange(amount_per_unit) || units < 0 ||
        units > MAX_OUTPUT_TOTAL / amount_per_unit) {
        return std::nullopt;
    }
    return amount_per_unit * units;
}

enum class OutputAmountError { NEGATIVE, OUTPUT_TOO_LARGE, TOTAL_TOO_LARGE };

/** Check just the output amount loop of legacy CheckTransaction, in order.
 * Does not validate transaction structure, input availability, fees or rewards. */
inline std::variant<CAmount, OutputAmountError> CheckArchivedOutputAmounts(std::span<const CTxOut> outputs)
{
    CAmount total{0};
    for (const auto& out : outputs) {
        if (out.nValue < 0) return OutputAmountError::NEGATIVE;
        if (out.nValue > MAX_OUTPUT_TOTAL) return OutputAmountError::OUTPUT_TOO_LARGE;
        if (out.nValue > MAX_OUTPUT_TOTAL - total) return OutputAmountError::TOTAL_TOO_LARGE;
        total += out.nValue;
    }
    return total;
}

struct ArchivedPrevout {
    CAmount value;
    uint32_t height;
    bool coinbase;
};
enum class InputAmountError { MISSING, FUTURE_HEIGHT, IMMATURE, INPUT_RANGE, OUTPUT_RANGE, BELOW_OUTPUT };

/** Offline fee check for a structurally valid non-coinbase transaction.
 * Supply one resolved coin (or nullopt) per input in vin order, from the
 * candidate branch. Does not resolve coins, detect duplicates or run scripts. */
inline std::variant<CAmount, InputAmountError> CheckArchivedInputAmounts(
    std::span<const std::optional<ArchivedPrevout>> coins, uint32_t spend_height, CAmount output_total)
{
    using enum InputAmountError;
    for (const auto& coin : coins) {
        // Legacy HaveInputs precedes per-coin checks. A null CTxOut
        // (nValue == -1) denotes a spent coin even if metadata is present.
        if (!coin || coin->value == -1) return MISSING;
    }
    CAmount total{0};
    for (const auto& coin : coins) {
        if (coin->height > spend_height) return FUTURE_HEIGHT; // Inconsistent archive context.
        if (coin->coinbase && spend_height - coin->height < COINBASE_MATURITY) return IMMATURE;
        if (coin->value < 0 || coin->value > MAX_OUTPUT_TOTAL - total) return INPUT_RANGE;
        total += coin->value;
    }
    if (output_total < 0 || output_total > MAX_OUTPUT_TOTAL) return OUTPUT_RANGE;
    if (total < output_total) return BELOW_OUTPUT;
    return total - output_total;
}
} // namespace maza

#endif // BITCOIN_CONSENSUS_MAZA_AMOUNT_H
