// Distributed under the MIT software license, see COPYING.
#ifndef BITCOIN_TEST_UTIL_MAZA_HIVE_LOTTERY_H
#define BITCOIN_TEST_UTIL_MAZA_HIVE_LOTTERY_H

#include <arith_uint256.h>
#include <crypto/maza_minotaur.h>

#include <tinyformat.h>

#include <cstdint>
#include <cstring>
#include <span>
#include <string>

namespace maza::test {
// Only the legacy lottery input and hash; the caller assembles the challenge
// and owns proof decoding and the txid canonicalization gate.
inline arith_uint256 LotteryHash(const std::string& challenge, const std::string& txid_text, uint32_t nonce)
{
    const std::string input = challenge + txid_text + strprintf("%u", nonce);
    return UintToArith256(maza::MinotaurHash(std::as_bytes(std::span{input.c_str(), std::strlen(input.c_str())}), false).value());
}

// As in legacy pow.cpp: expand the already-selected parent-derived compact
// target without sign/overflow guards. Equality fails the lottery.
inline bool LotteryPass(const arith_uint256& hash, uint32_t parent_bits)
{
    return hash < arith_uint256{}.SetCompact(parent_bits);
}
} // namespace maza::test
#endif // BITCOIN_TEST_UTIL_MAZA_HIVE_LOTTERY_H
