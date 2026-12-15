// Distributed under the MIT software license, see COPYING.
#include <primitives/transaction.h>

#include <algorithm>
#include <cassert>
#include <cstdio>
#include <initializer_list>
#include <span>
#include <vector>

#ifdef MAZA_BCT_EXCLUSION_ORACLE
#include <maza_hive_bct_exclusion_oracle.inc>
#else
#include <consensus/maza_hive_bct_script.h>
// Input is a Hive candidate's ordered, otherwise validated transactions.
// Position zero is coinbase; every transaction has at least one output.
static bool ExcludesBcts(std::span<const CMutableTransaction> txs, const CScript& creation)
{
    assert(!txs.empty());
    for (const auto& tx : txs.subspan(1)) {
        assert(!tx.vout.empty());
        const auto& script = tx.vout.front().scriptPubKey;
        if (maza::BctHoneyScript(script, creation)) return false;
    }
    return true;
}
#endif

int main()
{
    // Synthetic P2PKH creation and honey templates. No address decoding here.
    CScript creation;
    creation << OP_DUP << OP_HASH160;
    creation.push_back(20);
    creation.insert(creation.end(), 20, 0x11);
    creation << OP_EQUALVERIFY << OP_CHECKSIG;
    CScript bct = creation;
    bct = *maza::BuildBctHoneyScript(creation, creation);
    CScript short_script{OP_TRUE};
    if (maza::BuildBctHoneyScript(short_script, creation) || maza::BuildBctHoneyScript(creation, short_script)) {
        std::fprintf(stderr, "invalid BCT component accepted\n");
        return 1;
    }
    CScript bad_prefix = bct, bad_return = bct, bad_bee = bct, short_bct = bct, long_bct = bct, opaque_honey = bct;
    bad_prefix[3] ^= 1;
    bad_return[25] = OP_0;
    bad_bee[26] = OP_NOP;
    short_bct.resize(bct.size() - 1);
    long_bct.push_back(OP_0);
    opaque_honey[27] = OP_0;
    const CScript ordinary{OP_TRUE};
    int failures{0};
    const auto check = [&](const char* name, bool expected, std::initializer_list<std::initializer_list<CScript>> outputs) {
        std::vector<CMutableTransaction> txs;
        for (const auto& scripts : outputs) {
            auto& tx = txs.emplace_back();
            auto& in = tx.vin.emplace_back();
            if (txs.size() == 1) {
                in.prevout.SetNull();
                in.scriptSig << OP_1 << OP_1;
            } else {
                in.prevout.n = static_cast<uint32_t>(txs.size() - 2);
            }
            for (const auto& script : scripts) tx.vout.emplace_back(10, script);
        }
        const bool actual = ExcludesBcts(txs, creation);
        std::printf("%s: allowed=%d\n", name, actual);
        failures += actual != expected;
    };
    check("coinbase only", true, {{ordinary}});
    check("coinbase output0 is exempt", true, {{bct}, {ordinary}});
    check("first non-coinbase matches", false, {{ordinary}, {bct}, {ordinary}});
    check("last non-coinbase matches", false, {{ordinary}, {ordinary}, {ordinary}, {bct}});
    check("later output not inspected", true, {{ordinary}, {ordinary, bct}});
    check("output0 decisive despite later ordinary output", false, {{ordinary}, {bct, ordinary}});
    check("wrong prefix", true, {{ordinary}, {bad_prefix}});
    check("wrong OP_RETURN", true, {{ordinary}, {bad_return}});
    check("wrong OP_BEE", true, {{ordinary}, {bad_bee}});
    check("one byte short", true, {{ordinary}, {short_bct}});
    check("one byte long", true, {{ordinary}, {long_bct}});
    check("honey suffix is opaque", false, {{ordinary}, {opaque_honey}});
    return failures != 0;
}
