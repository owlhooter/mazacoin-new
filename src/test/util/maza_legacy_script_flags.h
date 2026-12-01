// Distributed under the MIT software license, see COPYING.
#ifndef BITCOIN_TEST_UTIL_MAZA_LEGACY_SCRIPT_FLAGS_H
#define BITCOIN_TEST_UTIL_MAZA_LEGACY_SCRIPT_FLAGS_H

#include <script/interpreter.h>

namespace maza::test {
struct LegacyScriptHeights { int p2sh, dersig, cltv; };

// Maza 0.16.4 validation.cpp:1758-1797. Deployment inputs are ACTIVE
// status for the candidate, evaluated using its own parent (not the active tip).
// This selects script flags only, not sequence locks, coinbase height, or
// witness commitments. No Bitcoin exceptions or Taproot apply here.
constexpr script_verify_flags LegacyBlockScriptFlags(int candidate_height, LegacyScriptHeights heights,
                                                     bool csv_active, bool segwit_active)
{
    auto flags = SCRIPT_VERIFY_NONE;
    if (candidate_height >= heights.p2sh) flags |= SCRIPT_VERIFY_P2SH;
    if (candidate_height >= heights.dersig) flags |= SCRIPT_VERIFY_DERSIG;
    if (candidate_height > heights.dersig) flags |= SCRIPT_VERIFY_STRICTENC;
    if (candidate_height >= heights.cltv) flags |= SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY;
    if (csv_active) flags |= SCRIPT_VERIFY_CHECKSEQUENCEVERIFY;
    if (segwit_active) flags |= SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_NULLDUMMY;
    return flags;
}
} // namespace maza::test
#endif // BITCOIN_TEST_UTIL_MAZA_LEGACY_SCRIPT_FLAGS_H
