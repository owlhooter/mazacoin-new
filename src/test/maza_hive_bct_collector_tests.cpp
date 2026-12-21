// Distributed under the MIT software license, see COPYING.
// Mining-side mature-BCT collector tests (Hive mining Step 3): legacy wallet
// maturity math, transaction classification identical to the validator's
// LookupBct reads, and mature-window collection feeding the Step 2 bins.
#include <consensus/maza_hive_bct_collector.h>
#include <consensus/maza_hive_solver.h>

#include <primitives/transaction.h>

#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

using maza::BctExtract;
using maza::BctMaturity;
using maza::BeeAgeLimits;
using maza::BeeCostParams;
using maza::CollectMatureBcts;
using maza::ExtractBct;
using maza::HiveBctCandidate;
using maza::MatureHiveBct;
using maza::SelectMatureBct;

namespace {
BeeAgeLimits TestAge()
{
    // Small odd gestation so depth boundaries are distinguishable.
    return {5, 20};
}
BeeCostParams TestCost()
{
    return {true, 10, 10, 1 * 100}; // cost = max(100, subsidy/10) for these heights
}

CScript PayToKeyHash(const std::vector<unsigned char>& id)
{
    return CScript() << OP_DUP << OP_HASH160 << id << OP_EQUALVERIFY << OP_CHECKSIG;
}

CTransaction MakeBct(const CScript& creation, const CScript& donation, CAmount value, CAmount donation_value)
{
    CScript envelope{creation};
    envelope << OP_RETURN << static_cast<opcodetype>(0xbe);
    const CScript honey{PayToKeyHash(std::vector<unsigned char>(20, 0x44))};
    envelope.insert(envelope.end(), honey.begin(), honey.end());
    CMutableTransaction tx;
    tx.version = 1;
    tx.vin.resize(1);
    tx.vin[0].prevout.SetNull();
    tx.vin[0].scriptSig = CScript() << OP_1;
    tx.vout.emplace_back(value, envelope);
    if (donation_value >= 0) tx.vout.emplace_back(donation_value, donation);
    return CTransaction(tx);
}
} // namespace

int main()
{
    int failures{0};
    const auto check = [&](const char* name, bool ok) {
        std::cout << name << ": " << (ok ? "PASS" : "FAIL") << '\n';
        failures += !ok;
    };

    // --- Maturity boundaries (legacy wallet.cpp 2735-2744: blocks_left =
    // gestation + lifespan - depth + 1; mature strictly after gestation). ---
    const auto age{TestAge()};
    check("maturity: depth 0 immature", maza::BctMaturityAt(0, age) == BctMaturity::IMMATURE);
    check("maturity: depth gestation immature (legacy strict rule)",
          maza::BctMaturityAt(age.gestation, age) == BctMaturity::IMMATURE);
    check("maturity: depth gestation+1 mature", maza::BctMaturityAt(age.gestation + 1, age) == BctMaturity::MATURE);
    check("maturity: depth gestation+lifespan mature",
          maza::BctMaturityAt(age.gestation + age.lifespan, age) == BctMaturity::MATURE);
    check("maturity: depth gestation+lifespan+1 expired",
          maza::BctMaturityAt(age.gestation + age.lifespan + 1, age) == BctMaturity::EXPIRED);

    // --- ExtractBct classification (mirrors LookupBct exactly). ---
    const CScript creation{PayToKeyHash(std::vector<unsigned char>(20, 0x11))};
    const CScript donation{CScript() << OP_HASH160 << std::vector<unsigned char>(20, 0x22) << OP_EQUAL};
    const Txid bct_id{Txid::FromUint256(uint256{"00000000000000000000000000000000000000000000000000000000000000aa"})};
    HiveBctCandidate out;

    const auto plain{MakeBct(creation, donation, 850 * 100, -1)};
    check("extract: plain BCT accepted", ExtractBct(plain, creation, donation, 10, 1000, out) == BctExtract::OK);
    check("extract: plain BCT fields", out.txid == plain.GetHash() && out.value == 850 * 100 &&
                                           !out.community_contribution && out.script == plain.vout.front().scriptPubKey);
    {
        CMutableTransaction reordered{plain};
        reordered.vout.insert(reordered.vout.begin(), CTxOut{1, PayToKeyHash(std::vector<unsigned char>(20, 0x55))});
        const CTransaction change_first{reordered};
        check("extract: noncanonical change-before-BCT rejected",
              ExtractBct(change_first, creation, donation, 10, 1000, out) == BctExtract::NO_BCT);
    }
    check("extract: non-envelope tx refused", ExtractBct(plain, PayToKeyHash(std::vector<unsigned char>(20, 0x99)),
                                                         donation, 10, 1000, out) == BctExtract::NO_BCT);
    {
        CMutableTransaction empty;
        empty.version = 1;
        empty.vin.resize(1);
        const CTransaction no_out{empty};
        check("extract: output-less tx refused", ExtractBct(no_out, creation, donation, 10, 1000, out) == BctExtract::NO_BCT);
    }

    // Donation rule d == q+(q>>1), where q=floor((v+d)/10), shared with the
    // wallet createbees cost.
    // solver: 15000 == (85000+15000)/10 + ((85000+15000)/10 >> 1).
    const auto with_donation{MakeBct(creation, donation, 850 * 100, 150 * 100)};
    check("extract: valid donation folded",
          ExtractBct(with_donation, creation, donation, 10, 1000, out) == BctExtract::OK &&
              out.community_contribution && out.value == 1000 * 100);
    {
        CMutableTransaction reordered{with_donation};
        reordered.vout.insert(reordered.vout.begin(), CTxOut{1, PayToKeyHash(std::vector<unsigned char>(20, 0x55))});
        const CTransaction change_first{reordered};
        check("extract: noncanonical change-before-donated-BCT rejected",
              ExtractBct(change_first, creation, donation, 10, 1000, out) == BctExtract::NO_BCT);
    }
    const auto wrong_script{MakeBct(creation, PayToKeyHash(std::vector<unsigned char>(20, 0x22)), 850 * 100, 150 * 100)};
    // A non-donation output after the envelope is wallet change: legacy
    // CheckHiveProof validates a donation only when the mined proof claims one,
    // so the candidate stays eligible with no contribution.
    check("extract: change after BCT carries no contribution",
          ExtractBct(wrong_script, creation, donation, 10, 1000, out) == BctExtract::OK &&
              !out.community_contribution && out.value == 850 * 100);
    const auto wrong_amount{MakeBct(creation, donation, 900 * 100, 101 * 100)};
    check("extract: wrong donation amount rejected",
          ExtractBct(wrong_amount, creation, donation, 10, 1000, out) == BctExtract::DONATION_AMOUNT);
    check("extract: invalid contribution factor fails closed",
          ExtractBct(with_donation, creation, donation, 0, 1000, out) == BctExtract::DONATION_AMOUNT);

    // --- CollectMatureBcts: maturity filter + consensus count math. ---
    // Cost parity: CheckBeeCount at creation_height 299 with
    // allow_min_difficulty -> drop_height 10, halvings (299-10)/10 = 28,
    // subsidy 1000*COIN >> 28 < COIN so floored to COIN, cost = max(100,
    // COIN/10) = 10,000,000. The fixture's expected count is derived through
    // CheckBeeCount itself so only the filter is under test.
    const std::vector<HiveBctCandidate> candidates{
        {bct_id, 299, CAmount{200} * 10000000, plain.vout.front().scriptPubKey, false},                 // depth 6: mature, funds bees
        {Txid::FromUint256(uint256{"00000000000000000000000000000000000000000000000000000000000000bb"}), 300, CAmount{200} * 10000000, plain.vout.front().scriptPubKey, false},         // depth 5 == gestation: immature
        {Txid::FromUint256(uint256{"00000000000000000000000000000000000000000000000000000000000000cc"}), 294, CAmount{200} * 10000000, plain.vout.front().scriptPubKey, false},         // depth 11: mature
        {Txid::FromUint256(uint256{"00000000000000000000000000000000000000000000000000000000000000dd"}), 200, CAmount{200} * 10000000, plain.vout.front().scriptPubKey, false},         // depth 105 > 25: expired
        {Txid::FromUint256(uint256{"00000000000000000000000000000000000000000000000000000000000000ee"}), 299, 50, plain.vout.front().scriptPubKey, false},                     // below minimum cost
        {Txid::FromUint256(uint256{"00000000000000000000000000000000000000000000000000000000000000ff"}), 299, CAmount{240} * 10000000, with_donation.vout.front().scriptPubKey, true},  // contribution folded value
    };
    const auto matured{CollectMatureBcts(candidates, 305, age, TestCost())};
    // Independently derive the expected count for the first candidate.
    const auto expected_count{maza::CheckBeeCount({299, CAmount{200} * 10000000}, 0, TestCost())};
    check("collect: expected count positive fixture", expected_count.count > 0);
    check("collect: only mature with count>0 kept", matured.size() == 3);
    if (matured.size() == 3) {
        check("collect: first window txid text == GetHex", matured[0].window.txid_text == bct_id.GetHex());
        check("collect: window offset 0 full count",
              matured[0].window.offset == 0 && matured[0].window.count == expected_count.count);
        check("collect: creation heights preserved",
              matured[0].creation_height == 299 && matured[1].creation_height == 294 &&
                  matured[2].creation_height == 299);
    }
    check("collect: contribution candidate kept with folded value",
          matured.size() == 3 &&
              matured[2].window.count == maza::CheckBeeCount({299, CAmount{240} * 10000000}, 0, TestCost()).count);

    const auto all_reversed{CollectMatureBcts(
        std::vector<HiveBctCandidate>{candidates[2], candidates[0]}, 305, age, TestCost())};
    check("collect: all eligible BCT windows are canonically ordered",
          all_reversed.size() == 2 &&
              all_reversed[0].window.txid_text == std::min(candidates[0].txid.GetHex(), candidates[2].txid.GetHex()) &&
              all_reversed[1].window.txid_text == std::max(candidates[0].txid.GetHex(), candidates[2].txid.GetHex()));

    // BeeKeeper selection must not depend on wallet/map iteration order.
    const auto selected{SelectMatureBct(std::vector<HiveBctCandidate>{candidates[2], candidates[0]},
                                        305, age, TestCost())};
    check("select: deterministic canonical txid", selected &&
          selected->window.txid_text == std::min(candidates[0].txid.GetHex(), candidates[2].txid.GetHex()));
    const auto selected_reversed{SelectMatureBct(std::vector<HiveBctCandidate>{candidates[0], candidates[2]},
                                                 305, age, TestCost())};
    check("select: wallet-map order does not change window",
          selected && selected_reversed &&
              selected->window.txid_text == selected_reversed->window.txid_text &&
              selected->window.count == selected_reversed->window.count &&
              selected->community_contribution == selected_reversed->community_contribution);

    // --- Step 2 fit: collected windows type-check as solver bins. ---
    const std::vector<maza::HiveBeeRange> bins{matured[0].window, matured[1].window, matured[2].window};
    const auto solved{maza::SolveHiveBees(std::string(64, 'a'), bins, 0x207fffff)};
    check("collect: windows feed SolveHiveBees", !solved || solved->txid_text == bins[solved->range_index].txid_text);

    std::cout << (failures ? "FAILURES: " : "ALL PASS: ") << failures << '\n';
    return failures ? 1 : 0;
}
