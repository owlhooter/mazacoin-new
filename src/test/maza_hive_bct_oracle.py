#!/usr/bin/env python3
# Distributed under the MIT software license, see COPYING.
"""Run the test-only lookup against verbatim pinned Maza 0.16.4 fragments."""
import os
from pathlib import Path
import subprocess
import sys

PIN = '03e8f72746757b603d9855d3130cbffcd5100430'
SRC = Path(__file__).resolve().parents[1]

SHIM = r'''
#include <cassert>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>

namespace maza::test {
namespace legacy {
struct CTransaction {
    uint256 id;
    std::vector<CTxOut> vout;
    uint256 GetHash() const { return id; }
};
using CTransactionRef = std::shared_ptr<const CTransaction>;
struct CBlock {
    uint256 hashMerkleRoot;
    uint256 extracted;
    std::vector<uint256> matches;
    std::vector<CTransactionRef> vtx;
};
constexpr int BLOCK_HAVE_DATA{1};
constexpr bool fHavePruned{true};
struct CBlockIndex {
    int nHeight{};
    CBlockIndex* pprev{};
    int nTx{1};
    struct Status {
        mutable std::optional<DiskBlock> disk;
        std::function<DiskBlock()> load;
        int operator&(int flag) const {
            if (!disk) disk = load();
            return disk->status == DiskStatus::PRUNED ? 0 : flag;
        }
    } nStatus;
};
struct CMerkleBlock {
    struct Tree {
        const CBlock& block;
        uint256 ExtractMatches(std::vector<uint256>& matched, std::vector<unsigned int>&) const {
            matched = block.matches;
            return block.extracted;
        }
    } txn;
    CMerkleBlock(const CBlock& block, const std::set<uint256>&) : txn{block} {}
};
namespace Consensus {
struct Params { CScript hiveCommunityAddress; CAmount communityContribFactor; };
}
inline bool ReadBlockFromDisk(CBlock& block, const CBlockIndex* index, const Consensus::Params&)
{
    const auto& disk = *index->nStatus.disk; // Status probe acquired fixture data.
    if (disk.status != DiskStatus::READ) return false;
    block = {disk.header_merkle_root, disk.extracted_merkle_root, disk.matches, {}};
    for (const auto& tx : disk.transactions) block.vtx.push_back(std::make_shared<CTransaction>(CTransaction{tx.txid, tx.outputs}));
    return true;
}
'''

WRAPPER = r'''
inline const CScript& DecodeDestination(const CScript& script) { return script; }
inline const CScript& GetScriptForDestination(const CScript& script) { return script; }
inline const uint256& uint256S(const uint256& id) { return id; }
struct Coin { CTxOut out; uint32_t nHeight; };
struct COutPoint { uint256 hash; unsigned n; };
struct ActiveView {
    std::function<std::optional<ActiveCoin>(const uint256&, unsigned)> read;
    bool GetCoin(const COutPoint& op, Coin& coin) const {
        const auto hit = read(op.hash, op.n);
        if (!hit) return false;
        coin = {hit->output, hit->height};
        return true;
    }
};
inline BctResult LegacyLookup(const BctRequest& request, const BranchBlock& parent,
                             const auto& read_active, const auto& read_disk)
{
    std::deque<CBlockIndex> indexes;
    CBlockIndex* previous{nullptr};
    for (auto* branch = &parent; branch; branch = branch->prev) {
        auto& row = indexes.emplace_back();
        if (previous) previous->pprev = &row;
        previous = &row;
        row.nHeight = branch->height;
        row.nStatus.load = [&, branch] { return read_disk(*branch, request.txid); };
    }
    CBlockIndex* pindexPrev = &indexes.front();
    const uint256& txidStr = request.txid;
    const auto bctClaimedHeight = request.claimed_height;
    const bool communityContrib = request.community_contribution;
    const Consensus::Params consensusParams{request.community_script, request.contribution_factor};
    const ActiveView active{read_active};
    const ActiveView* pcoinsTip = &active;
    const bool verbose = false;
    BctStatus failure = BctStatus::NOT_FOUND;
    const auto LogPrintf = [&](std::string_view text, auto&&...) {
        if (text.contains("conflicts with found height")) failure = BctStatus::WRONG_HEIGHT;
        if (text.contains("contrib was indicated")) failure = BctStatus::DONATION_SCRIPT;
        if (text.contains("incorrect amount")) failure = BctStatus::DONATION_AMOUNT;
        if (text.contains("Couldn't locate") && parent.height < static_cast<int>(request.claimed_height)) failure = BctStatus::ABOVE_PARENT;
    };
    BctResult result{BctStatus::NOT_FOUND, false};
    try {
        const auto run = [&]() -> bool {
#define LOCK(x) ((void)0)
'''

SUFFIX = r'''
#undef LOCK
            result = {BctStatus::FOUND, deepDrill, BctOutput{bctValue, bctScriptPubKey, bctFoundHeight}};
            return true;
        };
        if (!run()) result.status = failure;
    } catch (const std::runtime_error& error) {
        const std::string_view what{error.what()};
        if (what.ends_with("Block not available (pruned data)")) result.status = BctStatus::PRUNED;
        else if (what.ends_with("Block not found on disk")) result.status = BctStatus::UNREADABLE;
        else throw;
    }
    return result;
}
} // namespace legacy
using legacy::LegacyLookup;
} // namespace maza::test
'''


def source(repo, name):
    return subprocess.check_output(['git', '-C', repo, 'show', f'{PIN}:src/{name}'], text=True)


def main(repo, output):
    output.mkdir(parents=True, exist_ok=True)
    subprocess.run(['git', '-C', repo, 'cat-file', '-e', f'{PIN}^{{commit}}'], check=True)
    validation = source(repo, 'validation.cpp')
    lookup = validation[validation.index('bool GetTxByHashAndHeight('):validation.index('// Compute at which vout')]
    pow_source = source(repo, 'pow.cpp')
    fragment = pow_source[pow_source.index('    // Grab the BCT utxo'):pow_source.index('    // Check bee maturity')]
    # Observe the legacy local deepDrill even when a later check rejects. Insert
    # a destructor immediately after its declaration; no legacy line is replaced.
    needle = '    bool deepDrill = false;\n'
    hook = '    struct Observe { bool& from; bool& to; ~Observe() { to = from; } } observe{deepDrill, result.deep_drill};\n'
    assert fragment.count(needle) == 1
    fragment = fragment.replace(needle, needle + hook)
    (output / 'maza_bct_oracle.inc').write_text('#include <deque>\n#include <functional>\n' + SHIM + lookup + WRAPPER + fragment + SUFFIX)
    common = [os.environ.get('CXX', 'g++'), '-std=c++23', '-O2', '-ffunction-sections', '-fdata-sections',
              '-Wl,--gc-sections', '-I', str(SRC), '-I', str(output), str(SRC / 'test/maza_hive_bct_lookup_tests.cpp')]
    units = [str(SRC / name) for name in ('primitives/transaction.cpp', 'uint256.cpp', 'crypto/hex_base.cpp')]
    logs = []
    for name, flags in [('native', []), ('legacy', ['-DMAZA_BCT_ORACLE']),
                        ('ubsan', ['-fsanitize=undefined', '-fno-sanitize-recover=all'])]:
        executable = output / name
        subprocess.run(common + flags + units + ['-o', str(executable)], check=True)
        logs.append(subprocess.check_output([str(executable)], text=True))
    assert logs[0] == logs[1] == logs[2]
    print(logs[0], end='')
    print(f'{len(logs[0].splitlines())} native/legacy/UBSan matches')


if __name__ == '__main__':
    main(sys.argv[1], Path(sys.argv[2]).resolve())
