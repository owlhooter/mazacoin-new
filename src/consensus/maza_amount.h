// Distributed under the MIT software license, see COPYING.
#ifndef BITCOIN_CONSENSUS_MAZA_AMOUNT_H
#define BITCOIN_CONSENSUS_MAZA_AMOUNT_H

#include <consensus/amount.h>
#include <primitives/transaction.h>

#include <span>
#include <variant>

namespace maza {
// Legacy range check, not the total money supply. Do not replace Bitcoin MAX_MONEY.
inline constexpr CAmount MAX_OUTPUT_TOTAL{2'400'000'000 * COIN};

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
} // namespace maza

#endif // BITCOIN_CONSENSUS_MAZA_AMOUNT_H
