#!/usr/bin/env python3
# Distributed under the MIT software license, see COPYING.
"""Build the exact pinned selector with branch-state inputs, then compare names."""
import os
from pathlib import Path
import subprocess
import sys

PIN = 'fee0a47a695890ff54af8de997fb261a7f58a3cc'  # pinned Maza 0.16.4 legacy HEAD
SRC = Path(__file__).resolve().parents[1]

SHIM = '''
struct CBlockIndex { int nHeight; const CBlockIndex* pprev; State csv, segwit; };
static constexpr State THRESHOLD_ACTIVE{State::ACTIVE};
static constexpr int versionbitscache{0};
static void AssertLockHeld(int) {}
static constexpr int cs_main{0};
#define LOCK(x) ((void)(x))
// 0.16.4 has no Taproot rule bit; represent its absent bit as zero while
// comparing against the modern flag enum in the shared test driver.
#define SCRIPT_VERIFY_TAPROOT SCRIPT_VERIFY_NONE
static State VersionBitsState(const CBlockIndex* parent, const Consensus::Params&,
                              Consensus::DeploymentPos dep, int)
{
    if (!parent) return State::DEFINED;
    return dep == Consensus::DEPLOYMENT_CSV ? parent->csv : parent->segwit;
}
'''


def main(repo, out):
    out.mkdir(parents=True)
    with (out / 'legacy.tar').open('wb') as archive:
        subprocess.run(['git', '-C', repo, 'archive', PIN, 'src'], stdout=archive, check=True)
    subprocess.run(['tar', '-xf', 'legacy.tar'], cwd=out, check=True)
    source = subprocess.check_output(['git', '-C', repo, 'show', f'{PIN}:src/validation.cpp'], text=True)

    def body(start):
        first = source.index(start)
        return source[first:source.index('\n}', first) + 2] + '\n'


    (out / 'maza_legacy_script_flags_oracle.inc').write_text(
        SHIM + body('bool IsWitnessEnabled(') + '#undef LOCK\n' +
        body('static unsigned int GetBlockScriptFlags(const CBlockIndex* pindex, const Consensus::Params& consensusparams) {') + '''
static unsigned int Select(int height, Heights h, State csv, State segwit)
{
    const CBlockIndex parent{height - 1, nullptr, csv, segwit};
    const CBlockIndex candidate{height, height ? &parent : nullptr, State::FAILED, State::FAILED};
    Consensus::Params params{};
    params.BIP16Height = h.p2sh;
    params.BIP66Height = h.dersig;
    params.BIP65Height = h.cltv;
    return GetBlockScriptFlags(&candidate, params);
}
''', encoding='utf-8')
    results = []
    for name, headers, flags in [('native', SRC, []), ('legacy', out / 'src', ['-DMAZA_FLAGS_ORACLE']),
                                 ('ubsan', SRC, ['-fsanitize=undefined', '-fno-sanitize-recover=all'])]:
        exe = out / name
        subprocess.run([os.environ.get('CXX', 'g++'), '-std=c++20', '-O2', '-I', str(headers), '-I', str(out),
                        *flags, str(SRC / 'test/maza_legacy_script_flags_tests.cpp'), '-o', str(exe)], check=True)
        results.append(subprocess.check_output([str(exe)], text=True))
    if not results[0] == results[1] == results[2]:
        raise RuntimeError('semantic script flags differ')
    print(results[0], end='')
    print(f'{len(results[0].splitlines())} native/legacy/UBSan matches')


if __name__ == '__main__':
    if len(sys.argv) != 3:
        sys.exit(f'usage: {sys.argv[0]} REPO_WITH_PINNED_COMMIT NEW_SCRATCH_OUTPUT')
    main(sys.argv[1], Path(sys.argv[2]).resolve())
