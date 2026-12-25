// Distributed under the MIT software license, see COPYING.
#include <consensus/maza_amount.h>
#include <consensus/tx_check.h>
#include <consensus/validation.h>

#include <cstdio>
#include <initializer_list>
#include <limits>
#include <string_view>

int main()
{
    using enum maza::OutputAmountError;
    using Result = std::variant<CAmount, maza::OutputAmountError>;
    constexpr CAmount btc{21'000'000 * COIN}, maza_limit{2'400'000'000 * COIN};
    int failures{0};
    const auto check = [&](std::initializer_list<CAmount> values, Result expected,
                           std::string_view maza_reject, bool valid) {
        CMutableTransaction mut;
        mut.vin.resize(1);
        mut.vin.front().prevout.n = 0;
        for (auto value : values) mut.vout.emplace_back(value, CScript{});
        CTransaction tx{mut};
        TxValidationState state;
        const bool maza_ok{CheckTransaction(tx, state, maza_limit)};
        const auto archived_result{maza::CheckArchivedOutputAmounts(tx.vout)};
        const bool archived_ok{std::holds_alternative<CAmount>(archived_result)};
        const bool archived_expected{std::holds_alternative<CAmount>(expected)};
        const std::string actual_reject{state.GetRejectReason()};
        const auto expected_reject{valid ? std::string_view{} : maza_reject};
        if (archived_ok != archived_expected || archived_ok != maza_ok || maza_ok != valid ||
            (archived_ok && archived_result != expected) || (!valid && actual_reject != expected_reject)) {
            std::fprintf(stderr, "wrong output range decision, first value %lld, expected-valid=%d, actual-valid=%d, archived=%d\n",
                         static_cast<long long>(*values.begin()), valid, maza_ok, archived_ok);
            ++failures;
        }
    };
    check({-1}, NEGATIVE, "bad-txns-vout-negative", false);
    check({0}, CAmount{0}, "", true);
    check({btc}, btc, "", true);
    check({btc + 1}, btc + 1, "", true);
    check({btc, 1}, btc + 1, "", true);
    check({maza_limit - 1}, maza_limit - 1, "", true);
    check({maza_limit}, maza_limit, "", true);
    check({maza_limit + 1}, OUTPUT_TOO_LARGE, "bad-txns-vout-toolarge", false);
    check({maza_limit - 1, 1}, maza_limit, "", true);
    check({maza_limit, 1}, TOTAL_TOO_LARGE, "bad-txns-txouttotal-toolarge", false);
    check({maza_limit, maza_limit}, TOTAL_TOO_LARGE, "bad-txns-txouttotal-toolarge", false);
    using enum maza::InputAmountError;
    using Coin = maza::ArchivedPrevout;
    const auto fees = [&](std::initializer_list<std::optional<Coin>> coins, uint32_t height, CAmount out,
                          std::variant<CAmount, maza::InputAmountError> want) {
        if (maza::CheckArchivedInputAmounts(coins, height, out) != want) {
            std::fprintf(stderr, "wrong fee result at height %u with %zu inputs\n", height, coins.size());
            ++failures;
        }
    };
    fees({Coin{10, 1, true}}, 100, 9, IMMATURE);
    fees({Coin{10, 1, true}}, 101, 9, CAmount{1});
    fees({Coin{10, 1, false}}, 1, 10, CAmount{0});
    fees({Coin{-2, 0, false}}, 1, 0, INPUT_RANGE);
    fees({Coin{maza_limit, 0, false}}, 1, 0, maza_limit);
    fees({Coin{maza_limit - 1, 0, false}, Coin{1, 1, false}}, 1, maza_limit, CAmount{0});
    fees({Coin{maza_limit, 0, false}, Coin{1, 1, false}}, 1, 0, INPUT_RANGE);
    fees({Coin{1, 0, false}}, 1, 2, BELOW_OUTPUT);
    fees({Coin{10, 1, true}, std::nullopt}, 100, 0, MISSING);
    fees({Coin{10, 1, true}, Coin{-1, 0, false}}, 100, 0, MISSING);
    fees({Coin{-2, 1, true}}, 100, 0, IMMATURE);
    fees({Coin{500, 1, false}, Coin{-2, 0, false}}, 101, 400, INPUT_RANGE);
    // Port-only malformed archive cases; no signed overflow or future coins.
    fees({Coin{1, 0, false}, Coin{std::numeric_limits<CAmount>::max(), 1, false}}, 1, 0, INPUT_RANGE);
    fees({Coin{1, 2, false}}, 1, 0, FUTURE_HEIGHT);
    fees({Coin{1, 0, false}}, 1, -1, OUTPUT_RANGE);
    return failures != 0;
}
