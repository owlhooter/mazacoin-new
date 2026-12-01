#!/usr/bin/env python3
# Distributed under the MIT software license, see COPYING.
"""Run the native and legacy coinbase cap fixtures; no network required."""
import os
from pathlib import Path
import subprocess
import sys

PIN = '03e8f72746757b603d9855d3130cbffcd5100430'
SRC = Path(__file__).resolve().parents[1]


def oracle(repo):
    def fragment(path, start, end):
        text = subprocess.check_output(['git', '-C', repo, 'show', f'{PIN}:src/{path}'], text=True)
        first = text.index(start)
        return text[first:text.index(end, first)]

    marker = fragment('primitives/block.h', '    bool IsHiveMined(', '    // Maza: MinotaurX')
    reward = fragment('validation.cpp', '    // Maza: MinotaurX+Hive1.2: Get correct block reward', '    if (!control.Wait())')
    return '''
#include <cstdlib>
#include <string_view>

namespace Consensus { using Params = CapInput; }
static CapResult CheckCap(const CapInput& in)
{
    struct Index { int nHeight; const Index* pprev; } parent{0, nullptr}, candidate{1, &parent};
    const Index* pindex = &candidate;
    struct ParamsView {
        const CapInput& input;
        const CapInput& GetConsensus() const { return input; }
    } chainparams{in};
    struct Coinbase { CAmount amount; CAmount GetValueOut() const { return amount; } } coinbase{in.total_out};
    struct Block {
        uint32_t nNonce;
        const Coinbase* vtx[1];
''' + marker + '''
    } block{in.nonce, {&coinbase}};
    const auto GetBlockSubsidy = [&](int height, const CapInput&) {
        if (height != candidate.nHeight) std::abort();
        return in.subsidy;
    };
    const auto IsMinotaurXEnabled = [&](const Index* index, const CapInput&) {
        if (index != &parent) std::abort();
        return in.parent_active;
    };
    constexpr int REJECT_INVALID{0};
    const auto error = [](const char*, CAmount, CAmount cap) { return cap; };
    struct State {
        CapResult DoS(int, CAmount cap, int, std::string_view reason) const {
            if (reason != "bad-cb-amount") std::abort();
            return {cap, false};
        }
    } state;
    const CAmount nFees = in.fees;
''' + reward + '''    return {blockReward, true};
}
'''


def main(repo, out):
    out.mkdir(parents=True)
    (out / 'maza_hive_coinbase_cap_oracle.inc').write_text(oracle(repo), encoding='utf-8')
    command = [os.environ.get('CXX', 'g++'), '-std=c++20', '-O2', '-Wall', '-Wextra', '-Werror',
               '-I', str(SRC), '-I', str(out), str(SRC / 'test/maza_hive_coinbase_cap_tests.cpp')]
    results = []
    for name, flags in [('native', []), ('legacy', ['-DMAZA_CAP_ORACLE']),
                        ('ubsan', ['-fsanitize=undefined', '-fno-sanitize-recover=all'])]:
        exe = out / name
        subprocess.run(command + flags + ['-o', str(exe)], check=True)
        results.append(subprocess.check_output([str(exe)], text=True))
    if not results[0] == results[1] == results[2]:
        raise RuntimeError('cap fixtures differ')
    print(results[0], end='')
    print(f'{len(results[0].splitlines())} native/legacy/UBSan matches')


if __name__ == '__main__':
    if len(sys.argv) != 3:
        sys.exit(f'usage: {sys.argv[0]} REPO_WITH_PINNED_COMMIT NEW_SCRATCH_OUTPUT')
    main(sys.argv[1], Path(sys.argv[2]).resolve())
