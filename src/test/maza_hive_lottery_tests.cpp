// Distributed under the MIT software license, see COPYING.
#include <arith_uint256.h>
#include <cstdint>
#include <iostream>
#include <string>

#ifdef MAZA_LOTTERY_ORACLE
arith_uint256 LotteryHash(const std::string&, const std::string&, uint32_t);
bool LotteryPass(const arith_uint256&, uint32_t);
#else
#include <test/util/maza_hive_lottery.h>
using maza::test::LotteryHash;
using maza::test::LotteryPass;
#endif

int main()
{
    int failures{0};
    const auto check = [&](const char* name, bool ok) {
        std::cout << name << ": " << ok << '\n';
        failures += !ok;
    };
    constexpr uint32_t BITS{0x1d00ffff};
    const arith_uint256 target{arith_uint256{}.SetCompact(BITS)};
    check("below", LotteryPass(target - 1, BITS));
    check("equal", !LotteryPass(target, BITS));
    check("above", !LotteryPass(target + 1, BITS));
    check("zero", !LotteryPass(arith_uint256{0}, 0));
    check("compact sign flag is not a separate guard", LotteryPass(target - 1, 0x1d80ffff));
    check("compact overflow flag is not a separate guard", LotteryPass(arith_uint256{0}, 0x21010001));

    const std::string challenge(64, 'a');
    const std::string txid = std::string(62, '0') + "aB";
    const auto original = LotteryHash(challenge, txid, 4294967295U);
    const auto lower = LotteryHash(challenge, std::string(62, '0') + "ab", 4294967295U);
    const auto nul = LotteryHash(challenge, std::string{"x\0y", 3}, 7);
    const auto empty = LotteryHash(std::string{"\0z", 2}, txid, 0);
    const auto zero = LotteryHash(challenge, txid, 0);
    const auto golden = [&](const arith_uint256& hash, const char* hex, bool pass) {
        std::cout << hash.GetHex() << " pass=" << LotteryPass(hash, 0x207fffff) << '\n';
        failures += hash.GetHex() != hex || LotteryPass(hash, 0x207fffff) != pass;
    };
    golden(original, "4b68e055478865ec0d55db5f802749633317eb0db93e7fa312a13f35d8e9780a", true);
    golden(lower, "fdb5452848ae3ee7695e2d6dc1b6ed6f072262e36596ffb180f44fc9495ce5f4", false);
    golden(nul, "59bab0146e248e29d8e7691cfd4718279b1362715870e8b2d29c568241335ca3", true);
    golden(empty, "2cd7229216375a090f0385569da9ff8fdb99c08d5cb22424e3d67d73e6392052", true);
    golden(zero, "6961c01f2ab70a1fe7ce7d657ec5ec47d56bc3c6ffdf4b2db30c01f12a94633c", true);
    check("unsigned decimal no separators", original == LotteryHash(challenge + txid + "4294967295" + '\0', "", 0));
    check("original txid case", original != lower);
    check("NUL in txid", nul == LotteryHash(challenge + "x" + '\0', "ignored", 1));
    check("NUL at start of challenge", empty == LotteryHash("", std::string{"\0", 1}, 0));
    check("zero nonce appends digit", zero == LotteryHash(challenge + txid + "0" + '\0', "", 9));
    return failures != 0;
}
