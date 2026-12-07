#!/usr/bin/env python3
# Distributed under the MIT software license, see COPYING.
"""Compare the test-only exclusion with exact Maza 0.16.4 source fragments."""
import os
from pathlib import Path
import subprocess
import sys

PIN = '03e8f72746757b603d9855d3130cbffcd5100430'
SRC = Path(__file__).resolve().parents[1]


def oracle(repo):
    def extract(path, start, end):
        text = subprocess.check_output(['git', '-C', repo, 'show', f'{PIN}:src/{path}'], text=True)
        first = text.index(start)
        return text[first:text.index(end, first)]

    script = extract('script/script.h', '    static bool IsBCTScript(', '\n};')
    tx = extract('primitives/transaction.cpp', 'bool CTransaction::IsBCT(', '\n}') + '\n}\n'
    exclusion = extract('pow.cpp', "    // Block mustn't include any BCTs", '    // Coinbase tx must be valid')
    return '''
namespace legacy_bct {
constexpr opcodetype OP_BEE{static_cast<opcodetype>(0xbe)};
struct CScript : ::CScript {
    using ::CScript::CScript;
    CScript(const ::CScript& script) : ::CScript{script} {}
''' + script + '''
};
namespace Consensus { struct Params { CScript beeCreationAddress; }; }
struct CTransaction {
    const std::vector<CTxOut>& vout;
    bool IsBCT(const Consensus::Params&, CScript, CAmount* = nullptr, CScript* = nullptr) const;
};
''' + tx + '''
bool ExcludesBcts(std::span<const CMutableTransaction> txs, const ::CScript& creation)
{
    std::vector<CTransaction> views;
    for (const auto& tx : txs) views.push_back({tx.vout});
    struct Block { std::vector<const CTransaction*> vtx; } block;
    for (const auto& view : views) block.vtx.push_back(&view);
    const Block* pblock = &block;
    const Consensus::Params consensusParams{creation};
    const auto DecodeDestination = [](const CScript& script) { return script; };
    const auto GetScriptForDestination = [](const CScript& script) { return script; };
    const auto LogPrintf = [](const char*) {};
''' + exclusion + '''    return true;
}
} // namespace legacy_bct
using legacy_bct::ExcludesBcts;
'''


def main(repo, out):
    out.mkdir(parents=True)
    (out / 'maza_hive_bct_exclusion_oracle.inc').write_text(oracle(repo), encoding='utf-8')
    cmd = [os.environ.get('CXX', 'g++'), '-std=c++20', '-O2', '-ffunction-sections', '-fdata-sections',
           '-Wl,--gc-sections', '-I', str(SRC), '-I', str(out), str(SRC / 'test/maza_hive_bct_exclusion_tests.cpp'),
           str(SRC / 'primitives/transaction.cpp')]
    results = []
    for name, flags in [('native', []), ('legacy', ['-DMAZA_BCT_EXCLUSION_ORACLE']),
                        ('ubsan', ['-fsanitize=undefined', '-fno-sanitize-recover=all'])]:
        exe = out / name
        subprocess.run(cmd + flags + ['-o', str(exe)], check=True)
        results.append(subprocess.check_output([str(exe)], text=True))
    if not results[0] == results[1] == results[2]:
        raise RuntimeError('BCT exclusion results differ')
    print(results[0], end='')
    print(f'{len(results[0].splitlines())} native/legacy/UBSan matches')


if __name__ == '__main__':
    if len(sys.argv) != 3:
        sys.exit(f'usage: {sys.argv[0]} REPO_WITH_PINNED_COMMIT NEW_SCRATCH_OUTPUT')
    main(sys.argv[1], Path(sys.argv[2]).resolve())
