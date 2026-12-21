// Distributed under the MIT software license, see COPYING.
#include <consensus/maza_hive_bct_lookup.h>
#include <consensus/maza_amount.h>
#include <consensus/maza_hive_age.h>
#include <consensus/maza_hive_bee_count.h>
#ifdef MAZA_BCT_ORACLE
#include <maza_bct_oracle.inc>
#endif

#include <cstdio>
#include <cstdlib>
#include <string>

using namespace maza;

int main()
{
    const BranchBlock common{89, nullptr}, side{90, &common}, active{90, &common}, parent{91, &side};
    constexpr uint256 id{"0000000000000000000000000000000000000000000000000000000000000001"};
    constexpr uint256 other{"0000000000000000000000000000000000000000000000000000000000000002"};
    const CTxOut creation{900, CScript{OP_1}}, donation{150, CScript{OP_2}};
    const CTxOut contribution_creation{850, creation.scriptPubKey};
    const CScript creation_key{CScript() << OP_DUP << OP_HASH160 << std::vector<unsigned char>(20, 0x11) << OP_EQUALVERIFY << OP_CHECKSIG};
    const CScript honey_key{CScript() << OP_DUP << OP_HASH160 << std::vector<unsigned char>(20, 0x22) << OP_EQUALVERIFY << OP_CHECKSIG};
    const CScript bct_envelope{*BuildBctHoneyScript(creation_key, honey_key)};
    BctRequest request{id, 90, false, donation.scriptPubKey, 10, {}};
    std::optional<ActiveCoin> coin0{ActiveCoin{creation, 90}}, coin1;
    int failures{0};
    static_assert(BCT_OUTPUT_INDEX == 0);
    const std::vector<CTxOut> canonical_outputs{creation, donation};
    const std::vector<CTxOut> swapped_outputs{donation, creation};
    const DiskTransaction canonical_transaction{id, canonical_outputs};
    if (CanonicalBctOutput(canonical_outputs) != &canonical_outputs[0] ||
        CanonicalBctOutput(swapped_outputs) != &swapped_outputs[0] ||
        CanonicalBctOutput(canonical_transaction) != &canonical_transaction.outputs[0] ||
        CanonicalBctOutput(std::vector<CTxOut>{}) != nullptr ||
        CanonicalContributionOutput(canonical_outputs) != &canonical_outputs[1] ||
        CanonicalContributionOutput(std::vector<CTxOut>{creation}) != nullptr) {
        std::fprintf(stderr, "FAIL canonical BCT output boundary\n");
        ++failures;
    } else {
        std::printf("PASS canonical BCT output boundary: output-zero-only\n");
    }
    if (CanonicalContributionOutput(*coin0) != &coin0->output) {
        std::fprintf(stderr, "FAIL canonical active contribution adapter\n");
        ++failures;
    } else {
        std::printf("PASS canonical active contribution adapter: output-one reader\n");
    }
    DiskBlock disk{DiskStatus::READ, other, other, {}, {}};
    std::string trace;
    const auto read_active = [&](const uint256& txid, unsigned index) -> std::optional<ActiveCoin> {
        if (txid != id) std::abort();
        if (index <= 1) trace += static_cast<char>('0' + index);
        if (index > 1) return std::nullopt;
        return index == 0 ? coin0 : coin1;
    };
    const auto read_disk = [&](const BranchBlock& selected, const uint256& txid) {
        if (txid != id) std::abort();
        trace += &selected == &side ? 'S' : &selected == &parent ? 'P' : &selected == &active ? 'A' : '?';
        return disk;
    };
    const auto run_lookup = [&](const BctRequest& lookup_request, const BranchBlock& lookup_parent,
                                const auto& active_reader, const auto& disk_reader) {
#ifdef MAZA_BCT_ORACLE
        return maza::test::LegacyLookup(lookup_request, lookup_parent, active_reader, disk_reader);
#else
        return LookupBct(lookup_request, lookup_parent, active_reader, disk_reader);
#endif
    };
    const auto check = [&](const char* name, BctStatus status, bool deep, const char* calls, CAmount value = 0) {
        trace.clear();
        const auto got = run_lookup(request, parent, read_active, read_disk);
        if (got.status != status || got.deep_drill != deep || trace != calls ||
            (status == BctStatus::FOUND
                ? (!got.bct || got.bct->value != value || got.bct->height != static_cast<int>(request.claimed_height) ||
                   got.bct->script != (request.creation_script.empty() ? creation.scriptPubKey : bct_envelope))
                : got.bct.has_value())) {
            std::fprintf(stderr, "FAIL %s: status=%d deep=%d calls=%s value=%lld height=%u script=%s\n", name, int(got.status), got.deep_drill, trace.c_str(),
                         static_cast<long long>(got.bct ? got.bct->value : 0), got.bct ? got.bct->height : 0,
                         (got.bct ? HexStr(got.bct->script) : "<none>").c_str());
            ++failures;
        } else {
            std::printf("PASS %s: status=%d deep=%d calls=%s value=%lld\n", name, int(got.status), got.deep_drill,
                        trace.c_str(), static_cast<long long>(got.bct ? got.bct->value : 0));
        }
    };

    check("active-only across branches", BctStatus::FOUND, false, "0", 900);
    check("active lookup uses canonical output-zero adapter", BctStatus::FOUND, false, "0", 900);
#ifndef MAZA_BCT_ORACLE
    // These envelope checks belong to the surrounding Hive proof validator,
    // not the extracted legacy BCT lookup fragment used for differential runs.
    request.creation_script = creation_key;
    coin0->output.scriptPubKey = CScript{OP_3};
    check("active rejects malformed BCT envelope", BctStatus::NOT_FOUND, false, "0");
    coin0->output.scriptPubKey = creation.scriptPubKey;
#endif
    request.creation_script.clear();
    request.claimed_height = 92;
    coin0->height = 92;
    check("above-parent check belongs to disk path only", BctStatus::FOUND, false, "0", 900);
    request.claimed_height = 90;
    coin0.reset(); // Missing and spent both map to an active view miss.
    check("spent active-only", BctStatus::NOT_FOUND, false, "0S");
    disk.matches = {id};
    disk.transactions = {{other, {}}, {id, {creation, donation}}};
    check("candidate-only on disk", BctStatus::FOUND, true, "0S", 900);
#ifndef MAZA_BCT_ORACLE
    request.creation_script = creation_key;
    disk.transactions.back().outputs[0] = CTxOut{900, bct_envelope};
    check("disk output-zero canonical creation envelope", BctStatus::FOUND, true, "0S", 900);
    request.creation_script = CScript{OP_3};
    check("disk rejects malformed BCT envelope", BctStatus::NOT_FOUND, true, "0S");
#endif
    request.creation_script.clear();
    disk.transactions.back().outputs = {creation, donation};
    request.claimed_height = 91;
    check("lookup may read candidate parent itself", BctStatus::FOUND, true, "0P", 900);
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
    disk.transactions.back().outputs.clear();
    check("empty historical transaction is a lookup miss", BctStatus::NOT_FOUND, true, "0S");
    disk.transactions.back().outputs = {creation, donation};
    coin0 = ActiveCoin{creation, 89};
    check("wrong active height beats available disk", BctStatus::WRONG_HEIGHT, false, "0");
    request.community_contribution = true;
    coin0 = ActiveCoin{contribution_creation, 89};
    coin1 = ActiveCoin{CTxOut{150, CScript{OP_3}}, 90};
    check("wrong active donation script beats height mismatch and disk", BctStatus::DONATION_SCRIPT, false, "01");
    coin1 = ActiveCoin{CTxOut{98, donation.scriptPubKey}, 90};
    check("wrong active donation amount beats height mismatch and disk", BctStatus::DONATION_AMOUNT, false, "01");
    coin1 = ActiveCoin{donation, 92};
    check("valid active donation then wrong creation height", BctStatus::WRONG_HEIGHT, false, "01");
    coin0 = ActiveCoin{contribution_creation, 90};
    check("active donation height is ignored", BctStatus::FOUND, false, "01", 1000);
    coin1.reset();
    disk.transactions.back().outputs[0] = CTxOut{1, CScript{OP_3}};
    check("active creation mixed with disk donation", BctStatus::FOUND, true, "01S", 1000);
    coin0 = ActiveCoin{contribution_creation, 89};
    check("successful donation drill does not refresh creation height", BctStatus::WRONG_HEIGHT, true, "01S");
    disk.status = DiskStatus::PRUNED;
    check("pruned donation beats creation height mismatch", BctStatus::PRUNED, false, "01S");
    disk.status = DiskStatus::READ;
    coin0.reset();
    disk.transactions.back().outputs[0] = contribution_creation;
    coin1 = ActiveCoin{CTxOut{99, CScript{OP_3}}, 90};
    check("one disk read supplies both outputs", BctStatus::FOUND, true, "0S", 1000);
    disk.transactions.back().outputs.pop_back();
    check("missing disk donation despite active output1", BctStatus::DONATION_SCRIPT, true, "0S");
    // Pinned 0.16.4 CheckHiveProof computes q = gross/factor and then adds
    // q >> 1. For gross=936 and factor=10, vout[1] must be 93+46=139 and
    // vout[0] is the remaining 797.
    coin0 = ActiveCoin{CTxOut{797, creation.scriptPubKey}, 90};
    coin1 = ActiveCoin{CTxOut{139, donation.scriptPubKey}, 90};
    check("legacy contribution includes half of quotient", BctStatus::FOUND, false, "01", 936);

    request.contribution_factor = 0;
    check("invalid contribution divisor fails closed", BctStatus::DONATION_AMOUNT, false, "0");
    request.contribution_factor = 10;

#ifndef MAZA_BCT_ORACLE
    // The port's explicit fail-closed checks for malformed heights and signed
    // active heights are additional boundary protections, not legacy lookup
    // behavior. Exercise them in the native build, not as oracle parity rows.
    request.claimed_height = std::numeric_limits<uint32_t>::max();
    coin0.reset();
    check("unrepresentable claimed height fails closed", BctStatus::UNREADABLE, false, "");
    request.claimed_height = 90;
    coin0 = ActiveCoin{CTxOut{797, creation.scriptPubKey}, 90};
    request.claimed_height = std::numeric_limits<uint32_t>::max();
    check("active hit cannot bypass unrepresentable claimed height", BctStatus::UNREADABLE, false, "");
    request.claimed_height = 90;
    coin0->height = -1;
    check("negative active height fails closed", BctStatus::UNREADABLE, false, "0");
    coin0->height = 90;
#endif

    // Pin the complete 0.16.4 equation used by both CheckHiveProof and the
    // wallet creator: q=floor(gross/factor), contribution=q+(q>>1).
    const CAmount legacy_quotient{(coin0->output.nValue + coin1->output.nValue) /
                                  request.contribution_factor};
    if (coin0->output.nValue + coin1->output.nValue != 936 ||
        coin1->output.nValue != legacy_quotient + (legacy_quotient >> 1)) {
        std::fprintf(stderr, "FAIL verified 0.16.4 contribution differential anchor\n");
        ++failures;
    } else {
        std::printf("PASS verified 0.16.4 contribution differential anchor: total=936 contribution=139\n");
    }

    // Legacy 0.16.4 selects output zero in both the live UTXO and historical
    // disk paths.  Keep the two readers populated with the same transaction
    // and compare their complete result, rather than only testing each path
    // independently.
    request.community_contribution = false;
    request.claimed_height = 90;
    coin0 = ActiveCoin{creation, 90};
    disk.transactions.back().outputs = {creation, donation};
    const auto live_result = run_lookup(request, parent, read_active, read_disk);
    coin0.reset();
    const auto disk_result = run_lookup(request, parent, read_active, read_disk);
    if (live_result.status != BctStatus::FOUND || disk_result.status != BctStatus::FOUND ||
        !live_result.bct || !disk_result.bct || live_result.bct->value != disk_result.bct->value ||
        live_result.bct->script != disk_result.bct->script || live_result.bct->height != disk_result.bct->height) {
        std::fprintf(stderr, "FAIL legacy active/disk output-zero parity\n");
        ++failures;
    } else {
        std::printf("PASS legacy active/disk output-zero parity: value=%lld\n",
                    static_cast<long long>(live_result.bct->value));
    }

    // The contribution branch must preserve the same output-zero lookup
    // semantics when the active UTXO is available versus when validation
    // drills into the historical block.  This is the consensus boundary that
    // wallet-created output ordering must satisfy.
    request.community_contribution = true;
    request.creation_script.clear();
    coin0 = ActiveCoin{contribution_creation, 90};
    coin1 = ActiveCoin{donation, 90};
    disk.transactions.back().outputs = {contribution_creation, donation};
    const auto live_contribution = run_lookup(request, parent, read_active, read_disk);
    coin0.reset();
    coin1.reset();
    const auto disk_contribution = run_lookup(request, parent, read_active, read_disk);
    if (live_contribution.status != BctStatus::FOUND || disk_contribution.status != BctStatus::FOUND ||
        !live_contribution.bct || !disk_contribution.bct ||
        live_contribution.bct->value != disk_contribution.bct->value ||
        live_contribution.bct->value != 1000 || disk_contribution.bct->value != 1000 ||
        live_contribution.bct->script != disk_contribution.bct->script ||
        live_contribution.bct->height != disk_contribution.bct->height) {
        std::fprintf(stderr, "FAIL legacy active/disk contribution parity\n");
        ++failures;
    } else {
        std::printf("PASS legacy active/disk contribution parity (gross=1000): value=%lld\n",
                    static_cast<long long>(live_contribution.bct->value));
    }

    // A historical transaction with the contribution first is not a valid
    // legacy BCT.  Consensus must inspect output zero rather than accepting
    // wallet-change ordering as an alternate representation.
    disk.transactions.back().outputs = {donation, creation};
    const auto swapped_disk = run_lookup(request, parent, read_active, read_disk);
    if (swapped_disk.status != BctStatus::DONATION_SCRIPT || swapped_disk.bct) {
        std::fprintf(stderr, "FAIL swapped historical BCT outputs accepted\n");
        ++failures;
    } else {
        std::printf("PASS swapped historical BCT outputs rejected at output zero\n");
    }
    disk.transactions.back().outputs = {creation, donation};

#ifndef MAZA_BCT_ORACLE
    // The gross contribution equation must fail closed at the consensus money
    // boundary rather than adding an out-of-range BCT and donation amount.
    coin0 = ActiveCoin{CTxOut{MAX_OUTPUT_TOTAL - 1, creation.scriptPubKey}, 90};
    coin1 = ActiveCoin{CTxOut{2, donation.scriptPubKey}, 90};
    const auto overflow_contribution = run_lookup(request, parent, read_active, read_disk);
    if (overflow_contribution.status != BctStatus::DONATION_AMOUNT || overflow_contribution.bct) {
        std::fprintf(stderr, "FAIL contribution gross MoneyRange guard\n");
        ++failures;
    } else {
        std::printf("PASS contribution gross MoneyRange guard\n");
    }

    // The no-contribution path must apply the same amount boundary to the
    // active UTXO view; otherwise a malformed live coin can bypass the shared
    // consensus lookup guard that protects historical reads.
    request.community_contribution = false;
    coin0 = ActiveCoin{CTxOut{MAX_OUTPUT_TOTAL + 1, creation.scriptPubKey}, 90};
    const auto active_amount_overflow = run_lookup(request, parent, read_active, read_disk);
    if (active_amount_overflow.status != BctStatus::DONATION_AMOUNT || active_amount_overflow.bct) {
        std::fprintf(stderr, "FAIL active BCT MoneyRange guard\n");
        ++failures;
    } else {
        std::printf("PASS active BCT MoneyRange guard\n");
    }
#endif

    // The pinned Maza amount ceiling is much higher than Bitcoin's fallback.
#ifndef MAZA_BCT_ORACLE
    request.community_contribution = true;
    const CAmount high_gross{30'000'000 * COIN};
    const CAmount high_contribution{LegacyHiveContribution(high_gross, request.contribution_factor)};
    coin0 = ActiveCoin{CTxOut{high_gross - high_contribution, creation.scriptPubKey}, 90};
    coin1 = ActiveCoin{CTxOut{high_contribution, donation.scriptPubKey}, 90};
    check("Maza contribution above upstream MAX_MONEY accepted", BctStatus::FOUND, false, "01", high_gross);

    request.community_contribution = false;
    coin1.reset();
    coin0 = ActiveCoin{CTxOut{MAX_MONEY + 1, creation.scriptPubKey}, 90};
    check("Maza BCT above upstream MAX_MONEY accepted", BctStatus::FOUND, false, "0", MAX_MONEY + 1);
#endif

    // One composed CheckHiveProof slice: legacy BCT lookup feeds the exact
    // pinned maturity and bee-count clauses, with the native path using the
    // same branch and UTXO/disk fixtures.
    const BeeAgeLimits testnet_age{40, 48 * 24 * 14};
    const BeeCostParams testnet_cost{true, 950000, 2500, 10000};
    constexpr CAmount testnet_bee_cost{40 * COIN / 100};
    constexpr CAmount three_bees{testnet_bee_cost * 3};
    constexpr CAmount contribution_bct_value{102 * COIN / 100};
    constexpr CAmount contribution_amount{18 * COIN / 100};
    const auto check_composed_proof = [&](const char* name, int candidate_height, CAmount bct_output_value,
                                          CAmount donation_value, bool community_contribution, uint32_t nonce,
                                          bool use_disk, bool expected_accept, int expected_depth,
                                          CAmount expected_value, CAmount expected_cost, uint32_t expected_count) {
        request = BctRequest{id, 90, community_contribution, donation.scriptPubKey, 10, {}};
        if (use_disk) {
            coin0.reset();
        } else {
            coin0 = ActiveCoin{CTxOut{bct_output_value, creation.scriptPubKey}, 90};
        }
        if (community_contribution && !use_disk) {
            coin1 = ActiveCoin{CTxOut{donation_value, donation.scriptPubKey}, 90};
        } else {
            coin1.reset();
        }
        disk = DiskBlock{DiskStatus::READ, id, id, {id},
                         {{id, {CTxOut{bct_output_value, creation.scriptPubKey},
                                CTxOut{donation_value, donation.scriptPubKey}}}}};
        const BranchBlock bct_anchor{90, nullptr};
        const BranchBlock proof_parent{candidate_height - 1, &bct_anchor};
        trace.clear();
        const auto lookup = run_lookup(request, proof_parent, read_active, read_disk);
        bool accepted{false};
        int depth{0};
        CAmount cost{0};
        uint32_t count{0};
        if (lookup.status == BctStatus::FOUND && lookup.bct) {
#ifdef MAZA_BCT_ORACLE
            const auto tail = maza::test::legacy_proof_tail::Evaluate(
                candidate_height, request.claimed_height, nonce, lookup.bct->height,
                lookup.bct->value, testnet_age, testnet_cost);
            accepted = tail.accepted;
            depth = tail.depth;
            cost = tail.cost;
            count = tail.count;
#else
            depth = candidate_height - lookup.bct->height;
            if (CheckBeeCreationAge(candidate_height, request.claimed_height, lookup.bct->height, testnet_age)) {
                const auto bee_count = CheckBeeCount({lookup.bct->height, lookup.bct->value}, nonce, testnet_cost);
                accepted = bee_count.status == BeeCountStatus::ACCEPT;
                cost = bee_count.cost;
                count = bee_count.count;
            }
#endif
        }
        const bool passed = lookup.status == BctStatus::FOUND && lookup.bct &&
                            lookup.bct->height == 90 && lookup.bct->value == expected_value &&
                            lookup.bct->script == creation.scriptPubKey && lookup.deep_drill == use_disk &&
                            accepted == expected_accept && depth == expected_depth &&
                            cost == expected_cost && count == expected_count;
        if (!passed) {
            ++failures;
            std::fprintf(stderr, "FAIL composed CheckHiveProof: %s lookup=%d deep=%d depth=%d cost=%lld count=%u accepted=%d\n",
                         name, int(lookup.status), lookup.deep_drill, depth, static_cast<long long>(cost), count, accepted);
        } else {
            std::printf("PASS pinned 0.16.4 composed CheckHiveProof: %s source=%s depth=%d cost=%lld count=%u accepted=%d\n",
                        name, use_disk ? "disk" : "active", depth, static_cast<long long>(cost), count, accepted);
        }
    };
    check_composed_proof("inclusive gestation boundary", 130, three_bees, donation.nValue, false, 2,
                         false, true, 40, three_bees, testnet_bee_cost, 3);
    check_composed_proof("inclusive maximum-age boundary", 16258, three_bees, donation.nValue, false, 2,
                         false, true, 40 + 48 * 24 * 14, three_bees, testnet_bee_cost, 3);
    check_composed_proof("one block before maturity", 129, three_bees, donation.nValue, false, 2,
                         false, false, 39, three_bees, 0, 0);
    check_composed_proof("one block beyond lifespan", 16259, three_bees, donation.nValue, false, 2,
                         false, false, 41 + 48 * 24 * 14, three_bees, 0, 0);
    check_composed_proof("below minimum bee cost", 130, 9999, donation.nValue, false, 0,
                         false, false, 40, 9999, testnet_bee_cost, 0);
    check_composed_proof("below one-bee cost", 130, testnet_bee_cost - 1, donation.nValue, false, 0,
                         false, false, 40, testnet_bee_cost - 1, testnet_bee_cost, 0);
    check_composed_proof("nonce equals purchased bee count", 130, three_bees, donation.nValue, false, 3,
                         false, false, 40, three_bees, testnet_bee_cost, 3);
    check_composed_proof("disk BCT feeds accepted maturity and count", 130, three_bees, donation.nValue, false, 2,
                         true, true, 40, three_bees, testnet_bee_cost, 3);
    check_composed_proof("active contribution reaches maturity and bee count", 130,
                         contribution_bct_value, contribution_amount, true, 2, false, true, 40,
                         three_bees, testnet_bee_cost, 3);
    check_composed_proof("disk contribution reaches maturity and bee count", 130,
                         contribution_bct_value, contribution_amount, true, 2, true, true, 40,
                         three_bees, testnet_bee_cost, 3);
    return failures != 0;
}
