// Distributed under the MIT software license, see COPYING.
#include <consensus/amount.h>

#include <cstdint>
#include <cstdio>

// Values come from independent subsidy, fee, and output validation. They are
// nonnegative base units in legacy MoneyRange (not the 32.1 Bitcoin range).
struct CapInput {
    CAmount subsidy;
    CAmount fees;
    CAmount total_out;
    bool parent_active;
    uint32_t nonce;
    uint32_t hiveNonceMarker{192};
};
struct CapResult {
    CAmount cap;
    bool accepted;
};

#ifdef MAZA_CAP_ORACLE
#include <maza_hive_coinbase_cap_oracle.inc>
#else
static CapResult CheckCap(const CapInput& in)
{
    const CAmount bonus = in.parent_active && in.nonce == in.hiveNonceMarker ? in.subsidy >> 1 : 0;
    const CAmount cap = in.subsidy + bonus + in.fees;
    return {cap, in.total_out <= cap};
}
#endif

int main()
{
    int failures{0};
    const auto check = [&](const char* name, CapInput in, CAmount expected_cap, bool expected_accept) {
        const auto [cap, accepted] = CheckCap(in);
        std::printf("%s: cap=%lld accepted=%d\n", name, static_cast<long long>(cap), accepted);
        if (cap != expected_cap || accepted != expected_accept) {
            std::fprintf(stderr, "FAIL: %s\n", name);
            ++failures;
        }
    };
    check("inactive PoW equality", {101, 3, 104, false, 0}, 104, true);
    check("active PoW equality", {101, 3, 104, true, 0}, 104, true);
    check("active PoW overclaim", {101, 3, 105, true, 0}, 104, false);
    check("marker matches full nonce", {101, 3, 104, true, 448}, 104, true);
    check("explicit nondefault marker", {101, 3, 154, true, 42, 42}, 154, true);
    // This is the reward gate only; inactive Hive fails a separate proof gate.
    check("inactive Hive is not boosted", {101, 3, 105, false, 192}, 104, false);
    check("active Hive underclaim", {101, 3, 153, true, 192}, 154, true);
    check("active Hive equality", {101, 3, 154, true, 192}, 154, true);
    check("active Hive overclaim", {101, 3, 155, true, 192}, 154, false);
    check("one-unit subsidy rounds its boost down", {1, 0, 1, true, 192}, 1, true);
    check("even subsidy zero fees", {100, 0, 150, true, 192}, 150, true);
    // The fixture's upstream accounting supplies 3 in fees, excluding a
    // donation output of 9. Claiming those 9 again is an overclaim.
    check("PoW donation is not fee revenue", {101, 3, 113, true, 0}, 104, false);
    // The historical BCT donation is also not a fee in the current Hive block.
    check("Hive does not add historical BCT donation", {101, 3, 163, true, 192}, 154, false);
    return failures != 0;
}
