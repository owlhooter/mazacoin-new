// Distributed under the MIT software license, see COPYING.
#include <script/interpreter.h>

#include <cstdlib>
#include <iostream>
#include <string>
#include <string_view>

struct Heights { int p2sh, dersig, cltv; };
enum class State { DEFINED, STARTED, LOCKED_IN, ACTIVE, FAILED };
using enum State;

#ifdef MAZA_FLAGS_ORACLE
#include <maza_legacy_script_flags_oracle.inc>
#else
#include <test/util/maza_legacy_script_flags.h>
static script_verify_flags Select(int height, Heights h, State csv, State segwit)
{
    return maza::test::LegacyBlockScriptFlags(height, {h.p2sh, h.dersig, h.cltv}, csv == ACTIVE, segwit == ACTIVE);
}
#endif

int main()
{
    constexpr Heights main{1, 800000, 2105603}, test{0, 100000, 628001};
    int failures{0};
    const auto check = [&](const char* label, int height, Heights limits, State csv, State segwit, std::string_view expected) {
        const auto flags = Select(height, limits, csv, segwit);
        auto unaccounted = flags;
        std::string names;
        const auto append = [&](auto flag, const char* name) {
            if (flags & flag) {
                if (!names.empty()) names += '|';
                names += name;
                unaccounted &= ~decltype(unaccounted){flag};
            }
        };
        append(SCRIPT_VERIFY_P2SH, "P2SH");
        append(SCRIPT_VERIFY_DERSIG, "DERSIG");
        append(SCRIPT_VERIFY_STRICTENC, "STRICTENC");
        append(SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY, "CLTV");
        append(SCRIPT_VERIFY_CHECKSEQUENCEVERIFY, "CSV");
        append(SCRIPT_VERIFY_WITNESS, "WITNESS");
        append(SCRIPT_VERIFY_NULLDUMMY, "NULLDUMMY");
        append(SCRIPT_VERIFY_TAPROOT, "TAPROOT");
        std::cout << label << ": " << (names.empty() ? "NONE" : names) << '\n';
        if (unaccounted || names != expected) {
            std::cerr << "FAIL: " << label << '\n';
            ++failures;
        }
    };
    check("main P2SH before", 0, main, DEFINED, DEFINED, "");
    check("main P2SH at", 1, main, DEFINED, DEFINED, "P2SH");
    check("test P2SH at zero", 0, test, DEFINED, DEFINED, "P2SH");
    for (const auto h : {main, test}) {
        check("DER before", h.dersig - 1, h, DEFINED, DEFINED, "P2SH");
        check("DER at", h.dersig, h, DEFINED, DEFINED, "P2SH|DERSIG");
        check("STRICTENC after", h.dersig + 1, h, DEFINED, DEFINED, "P2SH|DERSIG|STRICTENC");
        check("CLTV before", h.cltv - 1, h, DEFINED, DEFINED, "P2SH|DERSIG|STRICTENC");
        check("CLTV at", h.cltv, h, DEFINED, DEFINED, "P2SH|DERSIG|STRICTENC|CLTV");
    }
    for (const auto state : {DEFINED, STARTED, LOCKED_IN, FAILED}) {
        check("SegWit active only", main.cltv, main, state, ACTIVE, "P2SH|DERSIG|STRICTENC|CLTV|WITNESS|NULLDUMMY");
        check("CSV active only", main.cltv, main, ACTIVE, state, "P2SH|DERSIG|STRICTENC|CLTV|CSV");
    }
    check("both active", main.cltv, main, ACTIVE, ACTIVE, "P2SH|DERSIG|STRICTENC|CLTV|CSV|WITNESS|NULLDUMMY");
    return failures != 0;
}
