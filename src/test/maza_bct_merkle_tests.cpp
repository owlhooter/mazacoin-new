// Distributed under the MIT software license, see COPYING.
#include <consensus/merkle.h>
#include <merkleblock.h>
#include <primitives/transaction.h>

#include <cstdio>
#include <set>
#include <vector>

#ifdef MAZA_BCT_MERKLE_ORACLE
using MatchId = uint256;
#else
using MatchId = Txid;
#endif

// Merkle/transaction portion of GetTxByHashAndHeight after the ancestor's
// block has been read. This fixture does not replace indexed disk checks.
static CTransactionRef Lookup(const CBlock& block, const MatchId& id)
{
    if (block.vtx.empty()) return {};
    CMerkleBlock proof{block, std::set<MatchId>{id}};
    std::vector<MatchId> matches;
    std::vector<unsigned int> indexes;
    if (proof.txn.ExtractMatches(matches, indexes) != block.hashMerkleRoot || matches.size() != 1 || matches.front() != id) return {};
    for (const auto& tx : block.vtx) {
        if (tx->GetHash() == id) return tx;
    }
    return {};
}

int main()
{
    CBlock branch;
    for (unsigned i = 0; i < 5; ++i) {
        CMutableTransaction tx;
#ifdef MAZA_BCT_MERKLE_ORACLE
        tx.nVersion = 1;
#else
        tx.version = 1; // Historical constructor defaults differ from 32.1.
#endif
        tx.vin.resize(1);
        tx.vin[0].prevout.n = i;
        tx.vout.emplace_back(10 + i, CScript{} << OP_TRUE);
        branch.vtx.push_back(MakeTransactionRef(tx));
    }
    branch.hashMerkleRoot = BlockMerkleRoot(branch);
    CBlock sibling = branch;
    sibling.vtx.pop_back();
    sibling.hashMerkleRoot = BlockMerkleRoot(sibling);
    const auto& target = branch.vtx.back();
    const auto& id = target->GetHash();
    int failures{0};
    if (id.GetHex() != "369eb4b252301a774b1e858fb994af802b210f4162b6b3c364ca4277db0c2509") ++failures;
    const auto check = [&](const char* label, const CBlock& block, const MatchId& key, CTransactionRef expected) {
        const auto found = Lookup(block, key);
        std::printf("%s: %s\n", label, found ? found->GetHash().GetHex().c_str() : "not found");
        failures += found != expected;
    };
    check("empty", CBlock{}, id, {});
    check("first", branch, branch.vtx.front()->GetHash(), branch.vtx.front());
    check("odd final leaf", branch, id, target);
    check("same height sibling", sibling, id, {});
    branch.hashMerkleRoot = sibling.hashMerkleRoot;
    check("wrong root", branch, id, {});
    branch.vtx.push_back(target);
    branch.hashMerkleRoot = BlockMerkleRoot(branch);
    check("duplicate final txid", branch, id, {});
    return failures != 0;
}
