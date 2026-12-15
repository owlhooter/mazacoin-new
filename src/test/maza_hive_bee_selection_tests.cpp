// Distributed under the MIT software license, see COPYING.
#include <arith_uint256.h>
#include <cstdint>
#include <iostream>
#include <string>

#ifdef MAZA_BEE_SELECTION_ORACLE
arith_uint256 BeeSelectionHash(const std::string&, const std::string&, uint32_t);
bool BeeSelectionPass(const arith_uint256&, uint32_t);
#else
#include <consensus/maza_hive_bee_selection.h>
using maza::BeeSelectionHash;
using maza::BeeSelectionPass;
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
    check("below", BeeSelectionPass(target - 1, BITS));
    check("equal", !BeeSelectionPass(target, BITS));
    check("above", !BeeSelectionPass(target + 1, BITS));
    check("zero", !BeeSelectionPass(arith_uint256{0}, 0));
    check("compact sign flag is not a separate guard", BeeSelectionPass(target - 1, 0x1d80ffff));
    check("compact overflow flag is not a separate guard", BeeSelectionPass(arith_uint256{0}, 0x21010001));

    const std::string challenge(64, 'a');
    const std::string txid = std::string(62, '0') + "aB";
    const auto original = BeeSelectionHash(challenge, txid, 4294967295U);
    const auto lower = BeeSelectionHash(challenge, std::string(62, '0') + "ab", 4294967295U);
    const auto nul = BeeSelectionHash(challenge, std::string{"x\0y", 3}, 7);
    const auto empty = BeeSelectionHash(std::string{"\0z", 2}, txid, 0);
    const auto zero = BeeSelectionHash(challenge, txid, 0);
    const auto golden = [&](const arith_uint256& hash, const char* hex, bool pass) {
        std::cout << hash.GetHex() << " pass=" << BeeSelectionPass(hash, 0x207fffff) << '\n';
        failures += hash.GetHex() != hex || BeeSelectionPass(hash, 0x207fffff) != pass;
    };
    golden(original, "4b68e055478865ec0d55db5f802749633317eb0db93e7fa312a13f35d8e9780a", true);
    golden(lower, "fdb5452848ae3ee7695e2d6dc1b6ed6f072262e36596ffb180f44fc9495ce5f4", false);
    golden(nul, "59bab0146e248e29d8e7691cfd4718279b1362715870e8b2d29c568241335ca3", true);
    golden(empty, "2cd7229216375a090f0385569da9ff8fdb99c08d5cb22424e3d67d73e6392052", true);
    golden(zero, "6961c01f2ab70a1fe7ce7d657ec5ec47d56bc3c6ffdf4b2db30c01f12a94633c", true);
    check("unsigned decimal no separators", original == BeeSelectionHash(challenge + txid + "4294967295" + '\0', "", 0));
    check("original txid case", original != lower);
    check("NUL in txid", nul == BeeSelectionHash(challenge + "x" + '\0', "ignored", 1));
    check("NUL at start of challenge", empty == BeeSelectionHash("", std::string{"\0", 1}, 0));
    check("zero nonce appends digit", zero == BeeSelectionHash(challenge + txid + "0" + '\0', "", 9));
    return failures != 0;
}
