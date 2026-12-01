// Distributed under the MIT software license, see COPYING.
#include <consensus/maza_amount.h>
#include <consensus/tx_check.h>
#include <consensus/validation.h>

#include <cstdio>
#include <initializer_list>
#include <string_view>

int main()
{
    using enum maza::OutputAmountError;
    using Result = std::variant<CAmount, maza::OutputAmountError>;
    constexpr CAmount btc{21'000'000 * COIN}, maza_limit{2'400'000'000 * COIN};
    int failures{0};
    const auto check = [&](std::initializer_list<CAmount> values, Result expected, std::string_view bitcoin_reject) {
        CMutableTransaction mut;
        mut.vin.resize(1);
        mut.vin.front().prevout.n = 0;
        for (auto value : values) mut.vout.emplace_back(value, CScript{});
        CTransaction tx{mut};
        TxValidationState state;
        const bool bitcoin_ok{CheckTransaction(tx, state)};
        if (maza::CheckArchivedOutputAmounts(tx.vout) != expected || bitcoin_ok != bitcoin_reject.empty() ||
            state.GetRejectReason() != bitcoin_reject) {
            std::fprintf(stderr, "wrong output range decision, first value %lld, Bitcoin reason: %s\n",
                         static_cast<long long>(*values.begin()), state.GetRejectReason().c_str());
            ++failures;
        }
    };
    check({-1}, NEGATIVE, "bad-txns-vout-negative");
    check({0}, CAmount{0}, "");
    check({btc}, btc, "");
    check({btc + 1}, btc + 1, "bad-txns-vout-toolarge");
    check({btc, 1}, btc + 1, "bad-txns-txouttotal-toolarge");
    check({maza_limit - 1}, maza_limit - 1, "bad-txns-vout-toolarge");
    check({maza_limit}, maza_limit, "bad-txns-vout-toolarge");
    check({maza_limit + 1}, OUTPUT_TOO_LARGE, "bad-txns-vout-toolarge");
    check({maza_limit - 1, 1}, maza_limit, "bad-txns-vout-toolarge");
    check({maza_limit, 1}, TOTAL_TOO_LARGE, "bad-txns-vout-toolarge");
    check({maza_limit, maza_limit}, TOTAL_TOO_LARGE, "bad-txns-vout-toolarge");
    return failures != 0;
}
