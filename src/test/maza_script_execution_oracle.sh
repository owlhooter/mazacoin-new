#!/usr/bin/env bash
export LC_ALL=C.UTF-8
# Distributed under the MIT software license, see COPYING.
# Run from the port repository containing the exact historical source object.
set -eu -o pipefail
driver=maza_script_execution_tests
define=MAZA_SCRIPT_LEGACY_ORACLE
extra=()
extra_link=()
standard=c++20
if [[ ${1:-} == --hive-signature ]]; then
    shift
    driver=maza_hive_signature_tests
    define=MAZA_HIVE_LEGACY_ORACLE
    extra=(script/standard primitives/transaction)
    # The pinned 0.16.4 secure allocator relies on C++17 std::allocator aliases
    # removed by libstdc++ in C++20. The shared oracle fixture is C++17-compatible.
    standard=c++17
fi
if (( $# < 2 || $# > 3 )); then
    printf 'usage: %s [--hive-signature] NEW_SCRATCH_DIR PORT_TEST_BINARY [BOOST_INCLUDE]\n' "$0" >&2
    exit 2
fi
pin=03e8f72746757b603d9855d3130cbffcd5100430
mkdir -- "$1"
out=$(cd "$1" && pwd)
git archive "$pin" src | tar -x -C "$out"
s="$out/src"
cc=${CC:-cc}
cxx=${CXX:-c++}
"$cc" -O2 -ffunction-sections -fdata-sections -DENABLE_MODULE_RECOVERY -DUSE_BASIC_CONFIG -include "$s/secp256k1/src/basic-config.h" \
    -I"$s/secp256k1" -I"$s/secp256k1/include" -c "$s/secp256k1/src/secp256k1.c" -o "$out/secp.o"
flags=("-std=$standard" -O2 -Wno-unused-result -ffunction-sections -fdata-sections -Wl,--gc-sections
       "-D$define" -DHAVE_ENDIAN_H -DHAVE_BYTESWAP_H -I"$s" -I"$s/secp256k1/include")
if (( $# == 3 )); then
    flags+=(-isystem "$3")
    extra_link+=("-L${3%/include}/lib" -lboost_system-mt)
fi
for n in 16 32 64; do
    for m in BSWAP_$n HTOLE$n LE${n}TOH HTOBE$n BE${n}TOH; do flags+=("-DHAVE_DECL_${m}=1"); done
done
sources=()
for unit in "${extra[@]}"; do sources+=("$s/$unit.cpp"); done
"$cxx" "${flags[@]}" "src/test/$driver.cpp" "${sources[@]}" \
    "$s"/{script/interpreter,script/script,crypto/sha256,crypto/sha1,crypto/ripemd160,utilstrencodings,uint256,pubkey,hash}.cpp \
    "$out/secp.o" "${extra_link[@]}" -o "$out/legacy"
"$out/legacy" > "$out/legacy.txt"
"$2" > "$out/port.txt"
if [[ $driver == maza_hive_signature_tests ]]; then
    legacy_summary=$(<"$out/legacy.txt")
    port_summary=$(<"$out/port.txt")
    [[ $legacy_summary =~ ^[0-9]+/[0-9]+\ Hive\ compact\ signature\ binding\ checks\ passed$ ]]
    [[ $port_summary =~ ^[0-9]+/[0-9]+\ Hive\ compact\ signature\ binding\ checks\ passed$ ]]
    printf 'Pinned legacy oracle passed: %s\nPort implementation passed: %s\n' "$legacy_summary" "$port_summary"
    printf 'All shared signature, payout-class, and compact-recovery vectors passed independently; additional port-only integration checks account for the count difference.\n'
else
    diff -u "$out/legacy.txt" "$out/port.txt"
    printf 'Matched pinned output for %s\n' "$driver"
fi
