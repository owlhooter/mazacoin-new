#!/usr/bin/env python3
# Distributed under the MIT software license, see COPYING.
"""Compile and compare native and pinned legacy bee-count fixtures offline."""
import os
from pathlib import Path
import subprocess
import sys

LEGACY = '03e8f72746757b603d9855d3130cbffcd5100430'
SRC = Path(__file__).resolve().parents[1]


def git(repo, *args):
    return subprocess.check_output(['git', '-C', str(repo), *args], text=True)


def extract(text, first, last):
    start = text.index(first)
    return text[start:text.index(last, start)]


def oracle(repo):
    subsidy = extract(git(repo, 'show', f'{LEGACY}:src/validation.cpp'),
                      'CAmount GetBlockSubsidy(', 'bool IsInitialBlockDownload()')
    count = extract(git(repo, 'show', f'{LEGACY}:src/pow.cpp'),
                    '    // Find bee count', '    if (verbose)\n        LogPrintf("CheckHiveProof: Pass')
    # Observe the local values and failure path; do not replace legacy arithmetic.
    count = count.replace('    CAmount beeCost = GetBeeCost(bctFoundHeight, consensusParams);\n',
                          '    CAmount beeCost = GetBeeCost(bctFoundHeight, consensusParams);\n'
                          '    result.cost = beeCost;\n', 1)
    count = count.replace('    unsigned int beeCount = bctValue / beeCost;\n',
                          '    unsigned int beeCount = bctValue / beeCost;\n'
                          '    result.count = beeCount;\n', 1)
    if 'result.cost = beeCost;' not in count or 'result.count = beeCount;' not in count:
        raise ValueError('legacy instrumentation anchors not found')
    return r'''
#include <string_view>

namespace maza::test {
namespace legacy_bee {
static_assert(std::numeric_limits<unsigned int>::digits == 32);
namespace Consensus {
struct Params {
    bool fPowAllowMinDifficultyBlocks;
    int nSubsidyHalvingInterval;
    CAmount beeCostFactor;
    CAmount minBeeCost;
};
} // namespace Consensus
''' + subsidy + r'''
inline BeeCountResult LegacyBeeCount(VerifiedBct bct, uint32_t beeNonce, const BeeCostParams& params)
{
    const Consensus::Params consensusParams{params.allow_min_difficulty, params.halving_interval,
                                           params.cost_factor, params.minimum_cost};
    const int bctFoundHeight = bct.creation_height;
    const CAmount bctValue = bct.effective_value;
    const bool verbose = false;
    using enum BeeCountStatus;
    BeeCountResult result{0, 0, ACCEPT};
    const auto LogPrintf = [&](std::string_view msg, auto...) {
        if (msg.find("minimum possible") != msg.npos) result.status = BELOW_MINIMUM;
        if (msg.find("single bee") != msg.npos) result.status = BELOW_COST;
        if (msg.find("enough bees") != msg.npos) result.status = NONCE_OUT_OF_RANGE;
    };
    const bool accepted = [&]() -> bool {
''' + count + r'''
        return true;
    }();
    if (accepted != (result.status == ACCEPT)) std::abort();
    return result;
}
} // namespace legacy_bee
using legacy_bee::LegacyBeeCount;
} // namespace maza::test
'''


def main(repo, out):
    out.mkdir(parents=True, exist_ok=True)
    (out / 'maza_hive_bee_count_oracle.inc').write_text('#include <cstdlib>\n' + oracle(repo), encoding='utf-8')
    command = [os.environ.get('CXX', 'g++'), '-std=c++20', '-O2', '-Wall', '-Wextra', '-Werror',
               '-I', str(SRC), '-I', str(out), str(SRC / 'test/maza_hive_bee_count_tests.cpp')]
    results = []
    for name, flags in [('native', []), ('legacy', ['-DMAZA_BEE_COUNT_ORACLE']),
                        ('ubsan', ['-fsanitize=undefined', '-fno-sanitize-recover=all'])]:
        exe = out / name
        subprocess.run(command + flags + ['-o', str(exe)], check=True)
        results.append(subprocess.check_output([str(exe)], text=True))
    native_rows = [line for line in results[0].splitlines() if not line.endswith("status=4")]
    ubsan_rows = [line for line in results[2].splitlines() if not line.endswith("status=4")]
    if not native_rows == results[1].splitlines() == ubsan_rows:
        raise RuntimeError('native, legacy and UBSan output differs')
    print(results[0], end='')
    guarded = [line for line in results[0].splitlines() if line.endswith("status=4")]
    if len(guarded) != 6:
        raise RuntimeError(f'expected six native-only invalid-parameter guards, got {len(guarded)}')
    print(f'PASS: {len(native_rows)} native/legacy/UBSan parity fixtures agree')
    print(f'PASS: {len(guarded)} native-only invalid-parameter guards fail closed')


if __name__ == '__main__':
    if len(sys.argv) != 3:
        sys.exit(f'usage: {sys.argv[0]} LEGACY_CHECKOUT SCRATCH_OUTPUT')
    main(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
