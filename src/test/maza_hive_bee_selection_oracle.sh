#!/usr/bin/env bash
export LC_ALL=C.UTF-8
# Distributed under the MIT software license, see COPYING.
# Linux/GNU standalone differential runner; no daemon or network.
set -euo pipefail
[[ $# == 1 ]] || { printf 'usage: %s NEW_OUTPUT_DIR\n' "$0" >&2; exit 2; }
N=$(cd -- "$(dirname -- "$0")/.." && pwd)
mkdir -- "$1"
cd -- "$1"
P=03e8f72746757b603d9855d3130cbffcd5100430
git -C "$N/.." archive "$P" src | tar -x
L=$PWD/src
python3 - "$L" <<'PY'
from pathlib import Path

import sys

def fragment(path, start, end):
    text = (Path(sys.argv[1]) / path).read_text()
    first = text.index(start)
    return text[first:text.index(end, first)].rstrip() + '\n'

wrapper = fragment('primitives/block.cpp', 'uint256 CBlockHeader::MinotaurHashArbitrary(', '// Maza:',)
hash_line = fragment('pow.cpp', '    arith_uint256 beeHash(', '    if (verbose)')
target = fragment('pow.cpp', '    arith_uint256 beeHashTarget;', '    if (verbose)')
comparison = fragment('pow.cpp', '    if (beeHash >= beeHashTarget)', '    // Grab the message sig')
Path('oracle.cpp').write_text('''#include <arith_uint256.h>
#include <crypto/minotaurx/minotaur.h>
#include <string>
struct CBlockHeader { static uint256 MinotaurHashArbitrary(const char*); };
''' + wrapper + '''
arith_uint256 BeeSelectionHash(const std::string& deterministicRandString, const std::string& txidStr, uint32_t beeNonce)
{
''' + hash_line + '''    return beeHash;
}
bool BeeSelectionPass(const arith_uint256& beeHash, uint32_t bits)
{
    const int pindexPrev = 0, consensusParams = 0;
    const auto GetNextHiveWorkRequired = [bits](int, int) { return bits; };
    const auto LogPrintf = [](const char*) {};
''' + target + comparison + '''    return true;
}
''', encoding='utf-8')
PY
algos=(blake bmw cubehash echo fugue groestl hamsi jh keccak luffa shabal shavite simd skein whirlpool sph_sha2big yespower/yespower yespower/crypto/sha256)
F=(-DHAVE_ENDIAN_H=1 -DHAVE_BYTESWAP_H=1)
for n in 16 32 64; do
    F+=(-DHAVE_DECL_BSWAP_$n=1 -DHAVE_DECL_HTOLE$n=1 -DHAVE_DECL_LE${n}TOH=1 -DHAVE_DECL_HTOBE$n=1 -DHAVE_DECL_BE${n}TOH=1)
done
T=$N/test/maza_hive_bee_selection_tests.cpp
flags=(-O2 -ffunction-sections -fdata-sections -Wl,--gc-sections)
for mode in legacy native; do
    root=$N
    [[ $mode != legacy ]] || root=$L
    objs=()
    for algo in "${algos[@]}"; do
        obj=$mode-${algo##*/}.o
        "${CC:-gcc}" -std=gnu11 -O2 -fno-strict-aliasing -Wno-cpp -Wno-pragmas -c "$root/crypto/minotaurx/$algo.c" -o "$obj"
        objs+=("$obj")
    done
    if [[ $mode == legacy ]]; then
        "${CXX:-g++}" -std=c++20 "${flags[@]}" -DMAZA_BEE_SELECTION_ORACLE "${F[@]}" -I"$L" "$T" oracle.cpp \
            "$L"/{arith_uint256,uint256,utilstrencodings}.cpp "${objs[@]}" -o legacy
    else
        "${CXX:-g++}" -std=c++20 "${flags[@]}" -I"$N" -isystem "$N/crypto/minotaurx" "$T" \
            "$N"/{arith_uint256,uint256,crypto/hex_base,crypto/maza_minotaur}.cpp "${objs[@]}" -o native
    fi
    "./$mode" > "$mode.txt"
done
diff -u legacy.txt native.txt
cat native.txt
