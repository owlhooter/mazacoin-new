// Distributed under the MIT software license, see COPYING.
#include <test/util/maza_hive_bct_lookup.h>
#ifdef MAZA_BCT_ORACLE
#include <maza_bct_oracle.inc>
#endif

#include <cstdio>
#include <cstdlib>
#include <string>

using namespace maza::test;

int main()
{
    const BranchBlock common{89, nullptr}, side{90, &common}, active{90, &common}, parent{91, &side};
    constexpr uint256 id{"0000000000000000000000000000000000000000000000000000000000000001"};
    constexpr uint256 other{"0000000000000000000000000000000000000000000000000000000000000002"};
    const CTxOut creation{850, CScript{OP_1}}, donation{150, CScript{OP_2}};
    BctRequest request{id, 90, false, donation.scriptPubKey, 10};
    std::optional<ActiveCoin> coin0{ActiveCoin{creation, 90}}, coin1;
    DiskBlock disk{DiskStatus::READ, other, other, {}, {}};
    std::string trace;
    int failures{0};
    const auto read_active = [&](const uint256& txid, unsigned index) -> std::optional<ActiveCoin> {
        if (txid != id || index > 1) std::abort();
        trace += static_cast<char>('0' + index);
        return index == 0 ? coin0 : coin1;
    };
    const auto read_disk = [&](const BranchBlock& selected, const uint256& txid) {
        if (txid != id) std::abort();
        trace += &selected == &side ? 'S' : &selected == &parent ? 'P' : &selected == &active ? 'A' : '?';
        return disk;
    };
    const auto check = [&](const char* name, BctStatus status, bool deep, const char* calls, CAmount value = 0) {
        trace.clear();
#ifdef MAZA_BCT_ORACLE
        const auto got = LegacyLookup(request, parent, read_active, read_disk);
#else
        const auto got = LookupBct(request, parent, read_active, read_disk);
#endif
        if (got.status != status || got.deep_drill != deep || trace != calls ||
            (status == BctStatus::FOUND
                ? (!got.bct || got.bct->value != value || got.bct->height != request.claimed_height || got.bct->script != creation.scriptPubKey)
                : got.bct.has_value())) {
            std::fprintf(stderr, "FAIL %s: status=%d deep=%d calls=%s\n", name, int(got.status), got.deep_drill, trace.c_str());
            ++failures;
        } else {
            std::printf("PASS %s: status=%d deep=%d calls=%s value=%lld\n", name, int(got.status), got.deep_drill,
                        trace.c_str(), static_cast<long long>(got.bct ? got.bct->value : 0));
        }
    };

    check("active-only across branches", BctStatus::FOUND, false, "0", 850);
    request.claimed_height = 92;
    coin0->height = 92;
    check("above-parent check belongs to disk path only", BctStatus::FOUND, false, "0", 850);
    request.claimed_height = 90;
    coin0.reset(); // Missing and spent both map to an active view miss.
    check("spent active-only", BctStatus::NOT_FOUND, false, "0S");
    disk.matches = {id};
    disk.transactions = {{other, {}}, {id, {creation, donation}}};
    check("candidate-only on disk", BctStatus::FOUND, true, "0S", 850);
    request.claimed_height = 91;
    check("lookup may read candidate parent itself", BctStatus::FOUND, true, "0P", 850);
    request.claimed_height = 92;
    check("above parent", BctStatus::ABOVE_PARENT, false, "0");
    request.claimed_height = 90;
    disk.extracted_merkle_root = id;
    check("wrong Merkle root", BctStatus::NOT_FOUND, false, "0S");
    disk.extracted_merkle_root = other;
    disk.matches = {id, id};
    check("multiple Merkle matches", BctStatus::NOT_FOUND, false, "0S");
    disk.matches = {other};
    check("wrong Merkle match", BctStatus::NOT_FOUND, false, "0S");
    disk.matches = {id};
    disk.status = DiskStatus::PRUNED;
    check("pruned", BctStatus::PRUNED, false, "0S");
    disk.status = DiskStatus::UNREADABLE;
    check("unreadable", BctStatus::UNREADABLE, false, "0S");
    disk.status = DiskStatus::READ;
    coin0 = ActiveCoin{creation, 89};
    check("wrong active height beats available disk", BctStatus::WRONG_HEIGHT, false, "0");
    request.community_contribution = true;
    coin1 = ActiveCoin{CTxOut{150, CScript{OP_3}}, 90};
    check("wrong active donation script beats height mismatch and disk", BctStatus::DONATION_SCRIPT, false, "01");
    coin1 = ActiveCoin{CTxOut{149, donation.scriptPubKey}, 90};
    check("wrong active donation amount beats height mismatch and disk", BctStatus::DONATION_AMOUNT, false, "01");
    coin1 = ActiveCoin{donation, 92};
    check("valid active donation then wrong creation height", BctStatus::WRONG_HEIGHT, false, "01");
    coin0 = ActiveCoin{creation, 90};
    check("active donation height is ignored", BctStatus::FOUND, false, "01", 1000);
    coin1.reset();
    disk.transactions.back().outputs[0] = CTxOut{1, CScript{OP_3}};
    check("active creation mixed with disk donation", BctStatus::FOUND, true, "01S", 1000);
    coin0 = ActiveCoin{creation, 89};
    check("successful donation drill does not refresh creation height", BctStatus::WRONG_HEIGHT, true, "01S");
    disk.status = DiskStatus::PRUNED;
    check("pruned donation beats creation height mismatch", BctStatus::PRUNED, false, "01S");
    disk.status = DiskStatus::READ;
    coin0.reset();
    disk.transactions.back().outputs[0] = creation;
    coin1 = ActiveCoin{CTxOut{149, CScript{OP_3}}, 90};
    check("one disk read supplies both outputs", BctStatus::FOUND, true, "0S", 1000);
    disk.transactions.back().outputs.pop_back();
    check("missing disk donation despite active output1", BctStatus::DONATION_SCRIPT, true, "0S");
    coin0 = ActiveCoin{CTxOut{843, creation.scriptPubKey}, 90};
    coin1 = ActiveCoin{CTxOut{148, donation.scriptPubKey}, 90};
    check("donation truncates before half boost", BctStatus::FOUND, false, "01", 991);
    return failures != 0;
}
