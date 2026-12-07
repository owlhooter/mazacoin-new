#!/usr/bin/env bash
export LC_ALL=C.UTF-8
# Distributed under the MIT software license, see COPYING.
# Run from the port checkout. Compare exact txid/absence output for each case.
set -eu -o pipefail
if (( $# < 2 || $# > 3 )); then
    printf 'usage: %s NEW_SCRATCH_DIR PORT_TEST_BINARY [BOOST_INCLUDE]\n' "$0" >&2
    exit 2
fi
mkdir -- "$1"
out=$(cd "$1" && pwd)
git archive 03e8f72746757b603d9855d3130cbffcd5100430 src | tar -x -C "$out"
s="$out/src"
flags=(-std=c++17 -O2 -ffunction-sections -fdata-sections -Wl,--gc-sections
       -DMAZA_BCT_MERKLE_ORACLE -DHAVE_ENDIAN_H -DHAVE_BYTESWAP_H -I"$s")
if (( $# == 3 )); then flags+=(-isystem "$3"); fi
for n in 16 32 64; do
    for m in BSWAP_$n HTOLE$n LE${n}TOH HTOBE$n BE${n}TOH; do flags+=("-DHAVE_DECL_${m}=1"); done
done
"${CXX:-c++}" "${flags[@]}" src/test/maza_bct_merkle_tests.cpp \
    "$s"/{support/cleanse,script/standard,merkleblock,bloom,consensus/merkle,primitives/transaction,crypto/sha256,hash,uint256,script/script,utilstrencodings}.cpp \
    -o "$out/legacy"
"$out/legacy" > "$out/legacy.txt"
"$2" > "$out/port.txt"
diff -u "$out/legacy.txt" "$out/port.txt"
printf 'Matched pinned BCT Merkle lookup output\n'
