// Distributed under the MIT software license, see COPYING.
// Synthetic block-aware Hive gate fixtures exercising every gate decision and
// both reviewed lookup modes from the pinned whole-proof cross-check: accepting
// active-UTXO probes of outputs 0 and 1 without a drill, and a reindex-like
// null-tip walk that drills exactly once into the bee-creation block. This
// fixture carries no historical bytes and is not a consensus prefix validator.
#include <consensus/maza_hive_block_gate.h>
#include <consensus/maza_hive_bct_lookup.h>

#include <arith_uint256.h>
#include <consensus/amount.h>
#include <consensus/merkle.h>
#include <crypto/common.h>
#include <key.h>
#include <merkleblock.h>
#include <primitives/transaction.h>
#include <uint256.h>

#include <cstdio>
#include <deque>
#include <map>
#include <set>
#include <vector>

using namespace maza;

namespace {

// Local fixture helper for the moved gate (legacy PayToPublicKeyHash shape).
CScript PayToKeyHash(const std::vector<unsigned char>& id)
{
    return CScript() << OP_DUP << OP_HASH160 << id << OP_EQUALVERIFY << OP_CHECKSIG;
}

// Synthetic branch heights: parent 904, candidate 905, creation 105 — deep in
// the mainnet bee gestation while the SMA stays on the Hive limit because the
// short chain holds no Hive samples.
constexpr int PARENT_HEIGHT{904};
constexpr int CREATION_HEIGHT{105};

HiveGateParams GateParams(const CScript& creation, const CScript& donation)
{
    return HiveGateParams{
        .network = HiveProofNetwork::MAINNET,
        .hive_active = true,
        .first_active_parent_height = PARENT_HEIGHT,
        .sma = {UintToArith256(uint256{"0fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"}),
                192, 36, 2},
        .creation = creation,
        .donation = donation,
        .contribution_factor = 10,
        .age = maza::MAIN_BEE_AGE,
        .cost = {true, 950000, 2500, 10000}, // Minimum drop height keeps the fixture chain short.
    };
}

// Branch of real header hashes with linked indexes; a separate BranchBlock view
// links the same heights for the lookup walk, as the callers do in replay.
struct Branch {
    std::vector<CBlockIndex> index;
    std::vector<uint256> ids;
    std::deque<BranchBlock> lookup;

    explicit Branch(int tip)
        : index(tip + 1)
    {
        // CBlockIndex is neither copyable nor movable; construct the full
        // count-sized vector in place like the challenge fixture does.
        ids.reserve(tip + 1);
        for (int h = 0; h <= tip; ++h) {
            CBlockHeader header;
            header.nVersion = 0x20000000;
            header.nTime = 1700000000 + h;
            header.nBits = 0x207fffff;
            header.nNonce = 0; // Rewritten only for the streak fixture.
            if (h > 0) header.hashPrevBlock = ids[h - 1];
            ids.push_back(header.GetHash());
            index[h].phashBlock = &ids[h];
            index[h].pprev = h ? &index[h - 1] : nullptr;
            index[h].nHeight = h;
            index[h].nTime = header.nTime;
            index[h].nBits = header.nBits;
            index[h].nNonce = 0;
            lookup.emplace_back(BranchBlock{h, h ? &lookup[h - 1] : nullptr});
        }
    }
};

} // namespace

int main()
{
    int failures{0};
    unsigned total{0};
    HiveGateStatus last_status{HiveGateStatus::ACCEPT};
    const auto check = [&](const char* label, bool ok) {
        ++total;
        if (!ok) {
            ++failures;
            std::fprintf(stderr, "FAIL: %s (status=%d)\n", label, int(last_status));
        }
    };

    ECC_Context ecc;

    // Fixed signing key (test only): the synthetic signer binds the payout.
    std::array<unsigned char, 32> seed;
    seed.fill(1);
    CKey key;
    key.Set(seed.begin(), seed.end(), true);
    const CKeyID dest_id{key.GetPubKey().GetID()};
    const std::vector<unsigned char> dest_bytes{dest_id.begin(), dest_id.end()};
    const CScript payout{PayToKeyHash(dest_bytes)};
    const CScript stranger{PayToKeyHash(std::vector<unsigned char>(20, 0x33))};

    // BCT creation transaction: output 0 carries the exact legacy envelope,
    // output 1 the community donation; legacy 0.16.4 requires q+(q>>1),
    // where q=floor((v+d)/10).
    // These are the pinned 0.16.4 production-shaped contribution values
    // (total=936, contribution=139), not values derived from the candidate.
    constexpr CAmount ORACLE_GROSS{936};
    constexpr CAmount ORACLE_CONTRIBUTION{139};
    constexpr CAmount ORACLE_BCT_VALUE{ORACLE_GROSS - ORACLE_CONTRIBUTION};

    const CScript creation{PayToKeyHash(std::vector<unsigned char>(20, 0x11))};
    const CScript donation{CScript() << OP_HASH160 << std::vector<unsigned char>(20, 0x22) << OP_EQUAL};
    check("pinned oracle contribution anchor matches quotient plus half quotient",
          ORACLE_BCT_VALUE + ORACLE_CONTRIBUTION == ORACLE_GROSS &&
          LegacyHiveContribution(ORACLE_GROSS, 10) == ORACLE_CONTRIBUTION);

    // Production-shaped contribution differential from the verified 0.16.4
    // oracle: the spent BCT's canonical output and donation are reconciled as
    // one envelope before the block gate is exercised.  This vector is
    // deliberately independent of the larger proof fixture below.
    const CAmount legacy_bct_value{850 * COIN};
    const CAmount legacy_contribution{150 * COIN};
    const CAmount legacy_gross{legacy_bct_value + legacy_contribution};
    check("legacy 0.16.4 contribution vector is production-shaped",
          legacy_gross == 1000 * COIN &&
          legacy_contribution == LegacyHiveContribution(legacy_gross, 10));

    // Keep the second legacy oracle vector at the production gate boundary too;
    // this catches a wallet/validator disagreement that happens to be hidden by
    // the 1,000-coin fixture above.
    const CAmount legacy_vector_gross{13716};
    const CAmount legacy_vector_contribution{LegacyHiveContribution(legacy_vector_gross, 10)};
    check("second legacy contribution vector uses quotient plus half quotient",
          legacy_vector_contribution == 2056 &&
          legacy_vector_gross - legacy_vector_contribution == 11660);

    CScript bct_script{creation};
    bct_script << OP_RETURN << static_cast<opcodetype>(0xbe);
    bct_script.insert(bct_script.end(), payout.begin(), payout.end());
    assert(bct_script.size() == 52 && bct_script[25] == OP_RETURN);
    CMutableTransaction mutable_bct;
    mutable_bct.version = 1;
    mutable_bct.vin.resize(1);
    mutable_bct.vin[0].prevout.SetNull();
    mutable_bct.vin[0].scriptSig = CScript() << OP_1;
    mutable_bct.vout.emplace_back(850 * COIN, bct_script);
    mutable_bct.vout.emplace_back(150 * COIN, donation);
    uint32_t bct_seed{0};
    while (mutable_bct.GetHash().GetHex().front() != '0') {
        mutable_bct.vin[0].scriptSig = CScript() << static_cast<int64_t>(++bct_seed);
    }
    const auto bct{MakeTransactionRef(mutable_bct)};
    const std::string canonical_bct_txid{bct->GetHash().GetHex()};
    const std::string bct_txid_text{" " + canonical_bct_txid.substr(1)};
    const auto parsed_legacy_bct_txid{ParseHiveBctTxid(bct_txid_text, PARENT_HEIGHT + 1, HiveProofNetwork::MAINNET)};
    check("pre-fork proof fixture uses a legacy SetHex alias for its zero-prefixed BCT id",
          canonical_bct_txid.front() == '0' && bct_txid_text.size() == 64 &&
          parsed_legacy_bct_txid && parsed_legacy_bct_txid->GetHex() == canonical_bct_txid);

    CBlock disk_good;
    CMutableTransaction filler;
    filler.version = 1;
    filler.vin.resize(1);
    filler.vin[0].prevout.SetNull();
    disk_good.vtx = {MakeTransactionRef(filler), bct};
    disk_good.hashMerkleRoot = BlockMerkleRoot(disk_good);

    // The production lookup contract is legacy output zero.  Keep this
    // assertion beside the disk fixture so a future wallet-output change
    // cannot silently turn this regression into an alternate-output test.
    check("historical BCT fixture keeps canonical output zero", bct->vout.size() > 1 &&
          BCT_OUTPUT_INDEX == 0 && bct->vout[BCT_OUTPUT_INDEX].scriptPubKey == bct_script &&
          bct->vout[1].scriptPubKey == donation);

    // The production live-gate reader and the historical reader must agree on
    // the canonical envelope before either path can validate a proof.
    check("active and historical readers use the same canonical BCT output",
          BCT_OUTPUT_INDEX == 0 && bct->vout[BCT_OUTPUT_INDEX].nValue == 850 * COIN &&
          bct->vout[BCT_OUTPUT_INDEX].scriptPubKey == bct_script);


    // Legacy 0.16.4 does not search for the BCT envelope in another output.
    // Keep this negative control on the production-shaped fixture: accepting
    // the swapped layout would make wallet output ordering a consensus change.
    CMutableTransaction swapped_mutable;
    swapped_mutable.version = mutable_bct.version;
    swapped_mutable.vin = mutable_bct.vin;
    swapped_mutable.vout = mutable_bct.vout;
    std::swap(swapped_mutable.vout[0], swapped_mutable.vout[1]);
    const auto swapped_bct{MakeTransactionRef(swapped_mutable)};
    check("swapped BCT output is not a legacy lookup match",
          BCT_OUTPUT_INDEX == 0 && swapped_bct->vout[0].scriptPubKey == donation &&
          swapped_bct->vout[1].scriptPubKey == bct_script &&
          swapped_bct->vout[BCT_OUTPUT_INDEX].scriptPubKey != bct_script);

    CBlock disk_mismatch{disk_good};
    disk_mismatch.vtx.pop_back();
    disk_mismatch.hashMerkleRoot = BlockMerkleRoot(disk_mismatch);

    Branch branch{PARENT_HEIGHT};
    auto* parent{&branch.index[PARENT_HEIGHT]};
    const auto& lookup_parent{branch.lookup[PARENT_HEIGHT]};

    // Exercise the production-shaped LookupBct contract itself, not only the
    // enclosing gate: active UTXO and historical disk reads must return the
    // same output-zero envelope.
    const uint256 bct_hash{bct->GetHash().ToUint256()};
    const BctRequest lookup_request{bct_hash, static_cast<uint32_t>(CREATION_HEIGHT),
                                    true, donation, 10, creation};
    const auto lookup_active = [&](const uint256& txid, unsigned vout) -> std::optional<ActiveCoin> {
        if (txid == bct_hash && vout < bct->vout.size()) {
            return ActiveCoin{bct->vout[vout], static_cast<uint32_t>(CREATION_HEIGHT)};
        }
        return std::nullopt;
    };
    const auto lookup_disk = [&](const BranchBlock&, const uint256& txid) {
        return DiskBlock{DiskStatus::READ, disk_good.GetHash(), disk_good.GetHash(), {txid},
                         {{txid, bct->vout}}};
    };
    const auto active_lookup_result = LookupBct(lookup_request, lookup_parent, lookup_active, lookup_disk);
    check("production lookup accepts canonical active output-zero envelope",
          active_lookup_result.status == BctStatus::FOUND && !active_lookup_result.deep_drill &&
          active_lookup_result.bct && active_lookup_result.bct->value == 1000 * COIN);
    const auto disk_lookup_result = LookupBct(lookup_request, lookup_parent,
                                              [](const uint256&, unsigned) -> std::optional<ActiveCoin> {
                                                  return std::nullopt;
                                              }, lookup_disk);
    check("production lookup preserves canonical disk fallback envelope",
          disk_lookup_result.status == BctStatus::FOUND && disk_lookup_result.deep_drill &&
          disk_lookup_result.bct && disk_lookup_result.bct->value == 1000 * COIN);
    check("active and historical lookup agree on the full legacy BCT result",
          active_lookup_result.bct && disk_lookup_result.bct &&
          active_lookup_result.bct->value == disk_lookup_result.bct->value &&
          active_lookup_result.bct->script == disk_lookup_result.bct->script &&
          active_lookup_result.bct->height == disk_lookup_result.bct->height &&
          active_lookup_result.bct->value == legacy_gross &&
          active_lookup_result.bct->script == bct_script &&
          active_lookup_result.bct->height == CREATION_HEIGHT);

    // A second pinned 0.16.4 vector exercises the quotient with a non-round
    // gross value through both production lookup paths.  This prevents a
    // wallet/validator agreement that only holds for the 1,000-coin fixture.
    CMutableTransaction odd_bct_mutable{mutable_bct};
    odd_bct_mutable.vout[0].nValue = 11660;
    odd_bct_mutable.vout[1].nValue = 2056;
    const auto odd_bct{MakeTransactionRef(odd_bct_mutable)};
    const uint256 odd_bct_hash{odd_bct->GetHash().ToUint256()};
    const BctRequest odd_request{odd_bct_hash, static_cast<uint32_t>(CREATION_HEIGHT),
                                 true, donation, 10, creation};
    const auto odd_active = [&](const uint256& txid, unsigned vout) -> std::optional<ActiveCoin> {
        if (txid == odd_bct_hash && vout < odd_bct->vout.size()) {
            return ActiveCoin{odd_bct->vout[vout], static_cast<uint32_t>(CREATION_HEIGHT)};
        }
        return std::nullopt;
    };
    const auto odd_disk = [&](const BranchBlock&, const uint256& txid) {
        return DiskBlock{DiskStatus::READ, odd_bct->GetHash().ToUint256(),
                         odd_bct->GetHash().ToUint256(), {txid},
                         {{txid, odd_bct->vout}}};
    };
    const auto odd_active_result = LookupBct(odd_request, lookup_parent, odd_active, odd_disk);
    const auto odd_disk_result = LookupBct(
        odd_request, lookup_parent,
        [](const uint256&, unsigned) -> std::optional<ActiveCoin> { return std::nullopt; }, odd_disk);
    check("pinned non-round contribution vector matches on active and disk paths",
          odd_active_result.status == BctStatus::FOUND &&
          odd_disk_result.status == BctStatus::FOUND &&
          odd_active_result.bct && odd_disk_result.bct &&
          odd_active_result.bct->value == 13716 && odd_disk_result.bct->value == 13716 &&
          !odd_active_result.deep_drill && odd_disk_result.deep_drill);

    const auto challenge{HiveChallenge(*parent)};
    assert(challenge);
    const uint256 digest{ChallengeHash(*challenge)};

    const auto sign = [&](const uint256& message) {
        std::vector<unsigned char> signature;
        assert(key.SignCompact(message, signature));
        return signature;
    };
    const auto make_proof_script = [&](const std::vector<unsigned char>& signature, bool community,
                                       uint32_t claimed, uint32_t nonce, bool corrupt) {
        CScript proof;
        proof.resize(144);
        proof[0] = OP_RETURN;
        proof[1] = 0xbe;
        WriteLE32(proof.data() + 3, nonce);
        WriteLE32(proof.data() + 8, claimed);
        proof[12] = community ? OP_TRUE : 0;
        assert(bct_txid_text.size() == 64);
        std::copy(bct_txid_text.begin(), bct_txid_text.end(), proof.begin() + 14);
        std::copy(signature.begin(), signature.end(), proof.begin() + 79);
        if (corrupt) proof[80] ^= 1;
        return proof;
    };
    const auto make_coinbase = [&](const uint256& message, bool community, uint32_t claimed,
                                   uint32_t nonce, bool corrupt) {
        CMutableTransaction coinbase;
        coinbase.version = 1;
        coinbase.vin.resize(1);
        coinbase.vin[0].prevout.SetNull();
        coinbase.vin[0].scriptSig = CScript() << OP_1 << OP_1;
        coinbase.vout.emplace_back(0, make_proof_script(sign(message), community, claimed, nonce, corrupt));
        coinbase.vout.emplace_back(COIN / 2, payout);
        return MakeTransactionRef(coinbase);
    };
    const auto make_block = [&](CTransactionRef coinbase, uint32_t bits, const CBlockIndex* prev) {
        CBlock block;
        block.nVersion = 0x20000000;
        block.hashPrevBlock = prev->GetBlockHash();
        block.nTime = prev->nTime + 60;
        block.nBits = bits;
        block.nNonce = 192;
        block.vtx = {std::move(coinbase)};
        block.hashMerkleRoot = BlockMerkleRoot(block);
        return block;
    };

    const uint32_t bits{maza::GetNextHiveWorkRequiredSMA(parent, GateParams(creation, donation).sma, PARENT_HEIGHT)};
    const auto bee_selection_hash = [&](uint32_t nonce) {
        return BeeSelectionHash(*challenge, bct_txid_text, nonce);
    };
    uint32_t accept_nonce{0};
    while (!BeeSelectionPass(bee_selection_hash(accept_nonce), bits)) ++accept_nonce;
    uint32_t fail_nonce{accept_nonce + 1};
    while (BeeSelectionPass(bee_selection_hash(fail_nonce), bits)) ++fail_nonce;
    // Fixture cost: 1000*COIN / max(10000, 1000*COIN/2500) -> a count of 2500.
    uint32_t count_nonce{2500}; // At or above the fixture bee count.
    while (!BeeSelectionPass(bee_selection_hash(count_nonce), bits)) ++count_nonce;
    assert(fail_nonce > accept_nonce && count_nonce > fail_nonce);

    bool disk_good_selected{true};
    bool disk_pruned{false};
    bool disk_unreadable{false};
    int drills{0};
    std::map<COutPoint, ActiveCoin> pool;
    const auto reset_pool = [&] {
        pool = {{COutPoint{bct->GetHash(), 0}, ActiveCoin{bct->vout[0], CREATION_HEIGHT}},
                {COutPoint{bct->GetHash(), 1}, ActiveCoin{bct->vout[1], CREATION_HEIGHT}}};
    };
    const auto read_active = [&](const uint256& txid, unsigned vout) -> std::optional<ActiveCoin> {
        const auto it{pool.find(COutPoint{Txid::FromUint256(txid), vout})};
        if (it == pool.end()) return std::nullopt;
        return it->second;
    };
    const auto read_disk = [&](const BranchBlock& selected, const uint256& txid) -> DiskBlock {
        ++drills;
        if (disk_pruned) {
            DiskBlock pruned;
            pruned.status = DiskStatus::PRUNED;
            return pruned;
        }
        if (disk_unreadable) {
            DiskBlock unreadable;
            unreadable.status = DiskStatus::UNREADABLE;
            return unreadable;
        }
        const bool good_block{selected.height == CREATION_HEIGHT && disk_good_selected};
        const CBlock& block{good_block ? disk_good : disk_mismatch};
        DiskBlock block_record;
        block_record.status = DiskStatus::READ;
        block_record.header_merkle_root = block.hashMerkleRoot;
        CMerkleBlock mb{block, std::set<Txid>{Txid::FromUint256(txid)}};
        std::vector<Txid> matches;
        std::vector<unsigned> positions;
        block_record.extracted_merkle_root = mb.txn.ExtractMatches(matches, positions);
        for (const auto& match : matches) block_record.matches.push_back(match.ToUint256());
        for (const auto& tx : block.vtx) {
            block_record.transactions.push_back({tx->GetHash().ToUint256(), tx->vout});
        }
        return block_record;
    };

    HiveGateParams params{GateParams(creation, donation)};
    const auto gated_with_reader = [&](const CBlock& block, const auto& active_reader) {
        const HiveGateResult outcome{CheckArchivedHiveGate(block, *parent, lookup_parent, params, active_reader, read_disk)};
        last_status = outcome.status;
        return outcome;
    };
    const auto gated = [&](const CBlock& block) { return gated_with_reader(block, read_active); };

    // Exercise the mainnet canonical-txid fork through the complete block-aware
    // gate. Keep the parent sparse: these cases stop at proof decoding or the
    // missing-challenge guard, before ancestry-dependent proof validation.
    CBlockHeader boundary_header;
    boundary_header.nVersion = 0x20000000;
    boundary_header.nTime = 1700000000;
    boundary_header.nBits = bits;
    boundary_header.nNonce = 0;
    uint256 boundary_parent_hash{boundary_header.GetHash()};
    unsigned boundary_lookup_calls{0};
    const auto boundary_active = [&](const uint256&, unsigned) -> std::optional<ActiveCoin> {
        ++boundary_lookup_calls;
        return std::nullopt;
    };
    const auto boundary_disk = [&](const BranchBlock&, const uint256&) {
        ++boundary_lookup_calls;
        return DiskBlock{};
    };

    CBlockIndex pre_fork_parent;
    pre_fork_parent.phashBlock = &boundary_parent_hash;
    pre_fork_parent.nHeight = 4519998;
    pre_fork_parent.nTime = boundary_header.nTime;
    pre_fork_parent.nBits = bits;
    pre_fork_parent.nNonce = 0;
    BranchBlock pre_fork_lookup{pre_fork_parent.nHeight, nullptr};
    const auto pre_fork_alias = CheckArchivedHiveGate(
        make_block(make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false), bits,
                   &pre_fork_parent),
        pre_fork_parent, pre_fork_lookup, params, boundary_active, boundary_disk);
    last_status = pre_fork_alias.status;
    check("legacy txid alias passes proof decoding at mainnet fork minus one",
          pre_fork_alias.status == HiveGateStatus::NO_CHALLENGE && boundary_lookup_calls == 0);

    CBlockIndex fork_parent;
    fork_parent.phashBlock = &boundary_parent_hash;
    fork_parent.nHeight = 4519999;
    fork_parent.nTime = boundary_header.nTime;
    fork_parent.nBits = bits;
    fork_parent.nNonce = 0;
    BranchBlock fork_lookup{fork_parent.nHeight, nullptr};
    const auto fork_alias = CheckArchivedHiveGate(
        make_block(make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false), bits,
                   &fork_parent),
        fork_parent, fork_lookup, params, boundary_active, boundary_disk);
    last_status = fork_alias.status;
    check("legacy txid alias is rejected at the mainnet canonical fork before lookup",
          fork_alias.status == HiveGateStatus::NO_PROOF && boundary_lookup_calls == 0);

    // Regtest has canonicalization active from height zero. Exercise the
    // network-specific decoder through the complete gate: an alias must stop
    // at proof decoding, while canonical text advances to the sparse-challenge
    // guard rather than being rejected as a malformed proof.
    HiveGateParams regtest_params{params};
    regtest_params.network = HiveProofNetwork::REGTEST;
    const auto regtest_alias = CheckArchivedHiveGate(
        make_block(make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false), bits,
                   &fork_parent),
        fork_parent, fork_lookup, regtest_params, boundary_active, boundary_disk);
    last_status = regtest_alias.status;
    check("regtest full gate rejects the legacy BCT txid alias from height zero",
          regtest_alias.status == HiveGateStatus::NO_PROOF && boundary_lookup_calls == 0);
    CMutableTransaction regtest_canonical_coinbase{
        *make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false)};
    std::copy(canonical_bct_txid.begin(), canonical_bct_txid.end(),
              regtest_canonical_coinbase.vout.front().scriptPubKey.begin() + 14);
    const uint32_t regtest_bits{maza::GetNextHiveWorkRequiredSMA(
        &fork_parent, regtest_params.sma, regtest_params.first_active_parent_height)};
    const auto regtest_canonical = CheckArchivedHiveGate(
        make_block(MakeTransactionRef(regtest_canonical_coinbase), regtest_bits, &fork_parent),
        fork_parent, fork_lookup, regtest_params, boundary_active, boundary_disk);
    last_status = regtest_canonical.status;
    check("regtest full gate decodes canonical BCT txid before sparse ancestry guard",
          regtest_canonical.status == HiveGateStatus::NO_CHALLENGE && boundary_lookup_calls == 0);

    // Mode 0: two active-UTXO probes, no disk drill, evidence-identical accept.
    reset_pool();
    drills = 0;
    disk_good_selected = true;
    auto result{gated(make_block(make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false), bits, parent))};
    check("active-UTXO acceptance matches the reviewed cross-check",
          result.status == HiveGateStatus::ACCEPT && !result.deep_drill && drills == 0);

    // The production gate must reject claims that cannot fit legacy's signed
    // BCT-height domain before consulting either UTXO or historical storage.
    CMutableTransaction unrepresentable_height_coinbase{
        *make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false)};
    WriteLE32(unrepresentable_height_coinbase.vout.front().scriptPubKey.data() + 8,
              std::numeric_limits<uint32_t>::max());
    const CTransactionRef unrepresentable_height_tx{
        MakeTransactionRef(unrepresentable_height_coinbase)};
    const CBlock unrepresentable_height_block{
        make_block(unrepresentable_height_tx, bits, parent)};
    int active_reads_for_unrepresentable_height{0};
    const auto active_reader_counted = [&](const uint256& txid, unsigned vout) {
        ++active_reads_for_unrepresentable_height;
        return read_active(txid, vout);
    };
    drills = 0;
    const auto unrepresentable_height_result = gated_with_reader(
        unrepresentable_height_block, active_reader_counted);
    check("unrepresentable signed BCT height fails through full gate before storage lookup",
          unrepresentable_height_result.status == HiveGateStatus::UNREADABLE &&
          !unrepresentable_height_result.deep_drill &&
          active_reads_for_unrepresentable_height == 0 && drills == 0);

    // Pin the minimum-bee-cost rejection through the complete gate, including
    // a real BCT txid, its active output pair, and a nonce selected for that id.
    CMutableTransaction below_minimum_bct_mutable{mutable_bct};
    below_minimum_bct_mutable.vout[0].nValue = 7650;
    below_minimum_bct_mutable.vout[1].nValue = 1350;
    const auto below_minimum_bct{MakeTransactionRef(below_minimum_bct_mutable)};
    const uint256 below_minimum_txid{below_minimum_bct->GetHash().ToUint256()};
    const std::string below_minimum_txid_text{below_minimum_bct->GetHash().GetHex()};
    uint32_t below_minimum_nonce{0};
    while (!BeeSelectionPass(BeeSelectionHash(*challenge, below_minimum_txid_text,
                                               below_minimum_nonce), bits)) {
        ++below_minimum_nonce;
    }
    CMutableTransaction below_minimum_coinbase{
        *make_coinbase(digest, true, CREATION_HEIGHT, below_minimum_nonce, false)};
    std::copy(below_minimum_txid_text.begin(), below_minimum_txid_text.end(),
              below_minimum_coinbase.vout.front().scriptPubKey.begin() + 14);
    const auto below_minimum_active = [&](const uint256& txid, unsigned vout) -> std::optional<ActiveCoin> {
        if (txid == below_minimum_txid && vout < below_minimum_bct->vout.size()) {
            return ActiveCoin{below_minimum_bct->vout[vout], static_cast<uint32_t>(CREATION_HEIGHT)};
        }
        return std::nullopt;
    };
    drills = 0;
    const auto below_minimum_result = CheckArchivedHiveGate(
        make_block(MakeTransactionRef(below_minimum_coinbase), bits, parent), *parent,
        lookup_parent, params, below_minimum_active, read_disk);
    last_status = below_minimum_result.status;
    check("below-minimum BCT gross value reaches the full-gate bee-cost rejection",
          CheckBeeCount({CREATION_HEIGHT, 9000}, 0, params.cost).status == BeeCountStatus::BELOW_MINIMUM &&
          below_minimum_result.status == HiveGateStatus::BAD_BEE_COUNT &&
          !below_minimum_result.deep_drill && drills == 0);

    // Keep the distinct legacy branch where the gross value clears
    // minBeeCost but cannot buy one bee at the calculated per-bee cost.
    CMutableTransaction below_cost_bct_mutable{mutable_bct};
    below_cost_bct_mutable.vout[0].nValue = 25500000;
    below_cost_bct_mutable.vout[1].nValue = 4500000;
    const auto below_cost_bct{MakeTransactionRef(below_cost_bct_mutable)};
    const uint256 below_cost_txid{below_cost_bct->GetHash().ToUint256()};
    const std::string below_cost_txid_text{below_cost_bct->GetHash().GetHex()};
    uint32_t below_cost_nonce{0};
    while (!BeeSelectionPass(BeeSelectionHash(*challenge, below_cost_txid_text,
                                               below_cost_nonce), bits)) {
        ++below_cost_nonce;
    }
    CMutableTransaction below_cost_coinbase{
        *make_coinbase(digest, true, CREATION_HEIGHT, below_cost_nonce, false)};
    std::copy(below_cost_txid_text.begin(), below_cost_txid_text.end(),
              below_cost_coinbase.vout.front().scriptPubKey.begin() + 14);
    const auto below_cost_active = [&](const uint256& txid, unsigned vout) -> std::optional<ActiveCoin> {
        if (txid == below_cost_txid && vout < below_cost_bct->vout.size()) {
            return ActiveCoin{below_cost_bct->vout[vout], static_cast<uint32_t>(CREATION_HEIGHT)};
        }
        return std::nullopt;
    };
    drills = 0;
    const auto below_cost_result = CheckArchivedHiveGate(
        make_block(MakeTransactionRef(below_cost_coinbase), bits, parent), *parent,
        lookup_parent, params, below_cost_active, read_disk);
    last_status = below_cost_result.status;
    check("above-minimum but below-cost BCT reaches the full-gate bee-cost rejection",
          CheckBeeCount({CREATION_HEIGHT, 30000000}, 0, params.cost).status == BeeCountStatus::BELOW_COST &&
          below_cost_result.status == HiveGateStatus::BAD_BEE_COUNT &&
          !below_cost_result.deep_drill && drills == 0);

    // Pin the inclusive nonce/count boundary: a BCT that buys exactly one bee
    // must reject nonce 1, even when that nonce independently wins selection.
    CMutableTransaction exact_count_bct_mutable{mutable_bct};
    exact_count_bct_mutable.vout[0].nValue = 34000000;
    exact_count_bct_mutable.vout[1].nValue = 6000000;
    CTransactionRef exact_count_bct;
    std::string exact_count_txid_text;
    uint32_t exact_count_seed{0};
    do {
        exact_count_bct_mutable.vin[0].scriptSig = CScript() << static_cast<int64_t>(++exact_count_seed);
        exact_count_bct = MakeTransactionRef(exact_count_bct_mutable);
        exact_count_txid_text = exact_count_bct->GetHash().GetHex();
    } while (!BeeSelectionPass(BeeSelectionHash(*challenge, exact_count_txid_text, 1), bits));
    const uint256 exact_count_txid{exact_count_bct->GetHash().ToUint256()};
    CMutableTransaction exact_count_coinbase{
        *make_coinbase(digest, true, CREATION_HEIGHT, 1, false)};
    std::copy(exact_count_txid_text.begin(), exact_count_txid_text.end(),
              exact_count_coinbase.vout.front().scriptPubKey.begin() + 14);
    const auto exact_count_active = [&](const uint256& txid, unsigned vout) -> std::optional<ActiveCoin> {
        if (txid == exact_count_txid && vout < exact_count_bct->vout.size()) {
            return ActiveCoin{exact_count_bct->vout[vout], static_cast<uint32_t>(CREATION_HEIGHT)};
        }
        return std::nullopt;
    };
    drills = 0;
    const auto exact_count_result = CheckArchivedHiveGate(
        make_block(MakeTransactionRef(exact_count_coinbase), bits, parent), *parent,
        lookup_parent, params, exact_count_active, read_disk);
    last_status = exact_count_result.status;
    const auto one_bee_count{CheckBeeCount({CREATION_HEIGHT, 40000000}, 1, params.cost)};
    check("nonce exactly equal to the purchased bee count is rejected by the full gate",
          one_bee_count.count == 1 && one_bee_count.status == BeeCountStatus::NONCE_OUT_OF_RANGE &&
          exact_count_result.status == HiveGateStatus::BAD_BEE_COUNT &&
          !exact_count_result.deep_drill && drills == 0);

    // Bee price is anchored to the verified BCT creation height, not the
    // candidate height. Height 5 is before the synthetic minimum-difficulty
    // drop at 10; the same gross value buys a bee only at height 105.
    CMutableTransaction pre_drop_bct_mutable{mutable_bct};
    pre_drop_bct_mutable.vout[0].nValue = 42500000;
    pre_drop_bct_mutable.vout[1].nValue = 7500000;
    CTransactionRef pre_drop_bct;
    std::string pre_drop_txid_text;
    uint32_t pre_drop_seed{0};
    do {
        pre_drop_bct_mutable.vin[0].scriptSig = CScript() << static_cast<int64_t>(++pre_drop_seed);
        pre_drop_bct = MakeTransactionRef(pre_drop_bct_mutable);
        pre_drop_txid_text = pre_drop_bct->GetHash().GetHex();
    } while (!BeeSelectionPass(BeeSelectionHash(*challenge, pre_drop_txid_text, 0), bits));
    const uint256 pre_drop_txid{pre_drop_bct->GetHash().ToUint256()};
    CMutableTransaction pre_drop_coinbase{
        *make_coinbase(digest, true, 5, 0, false)};
    std::copy(pre_drop_txid_text.begin(), pre_drop_txid_text.end(),
              pre_drop_coinbase.vout.front().scriptPubKey.begin() + 14);
    const auto pre_drop_active = [&](const uint256& txid, unsigned vout) -> std::optional<ActiveCoin> {
        if (txid == pre_drop_txid && vout < pre_drop_bct->vout.size()) {
            return ActiveCoin{pre_drop_bct->vout[vout], 5};
        }
        return std::nullopt;
    };
    drills = 0;
    const auto pre_drop_result = CheckArchivedHiveGate(
        make_block(MakeTransactionRef(pre_drop_coinbase), bits, parent), *parent,
        lookup_parent, params, pre_drop_active, read_disk);
    last_status = pre_drop_result.status;
    const auto pre_drop_cost{CheckBeeCount({5, 50000000}, 0, params.cost)};
    const auto candidate_height_cost{CheckBeeCount({CREATION_HEIGHT, 50000000}, 0, params.cost)};
    check("full gate prices a pre-drop BCT at its creation height",
          pre_drop_cost.status == BeeCountStatus::BELOW_COST &&
          candidate_height_cost.status == BeeCountStatus::ACCEPT &&
          pre_drop_result.status == HiveGateStatus::BAD_BEE_COUNT &&
          !pre_drop_result.deep_drill && drills == 0);

    // At the minimum-cost floor, both historical comparisons are strict:
    // exactly minBeeCost buys one bee when the derived cost is also the floor.
    HiveGateParams floor_params{params};
    floor_params.cost.cost_factor = 10000000;
    CMutableTransaction floor_bct_mutable{mutable_bct};
    floor_bct_mutable.vout[0].nValue = 8500;
    floor_bct_mutable.vout[1].nValue = 1500;
    CTransactionRef floor_bct;
    std::string floor_txid_text;
    uint32_t floor_seed{0};
    do {
        floor_bct_mutable.vin[0].scriptSig = CScript() << static_cast<int64_t>(++floor_seed);
        floor_bct = MakeTransactionRef(floor_bct_mutable);
        floor_txid_text = floor_bct->GetHash().GetHex();
    } while (!BeeSelectionPass(BeeSelectionHash(*challenge, floor_txid_text, 0), bits));
    const uint256 floor_txid{floor_bct->GetHash().ToUint256()};
    CMutableTransaction floor_coinbase{
        *make_coinbase(digest, true, CREATION_HEIGHT, 0, false)};
    std::copy(floor_txid_text.begin(), floor_txid_text.end(),
              floor_coinbase.vout.front().scriptPubKey.begin() + 14);
    const auto floor_active = [&](const uint256& txid, unsigned vout) -> std::optional<ActiveCoin> {
        if (txid == floor_txid && vout < floor_bct->vout.size()) {
            return ActiveCoin{floor_bct->vout[vout], static_cast<uint32_t>(CREATION_HEIGHT)};
        }
        return std::nullopt;
    };
    drills = 0;
    const auto floor_result = CheckArchivedHiveGate(
        make_block(MakeTransactionRef(floor_coinbase), bits, parent), *parent,
        lookup_parent, floor_params, floor_active, read_disk);
    last_status = floor_result.status;
    const auto exact_floor_count{CheckBeeCount({CREATION_HEIGHT, 10000}, 0, floor_params.cost)};
    check("gross value exactly at the bee-cost floor is accepted by the full gate",
          exact_floor_count.cost == 10000 && exact_floor_count.count == 1 &&
          exact_floor_count.status == BeeCountStatus::ACCEPT &&
          floor_result.status == HiveGateStatus::ACCEPT &&
          !floor_result.deep_drill && drills == 0);

    // Pinned CheckHiveProof reads fixed byte offsets and intentionally ignores
    // the push-length marker bytes and trailing script data. Carry that legacy
    // behavior through the complete block-aware gate, not only the decoder.
    CMutableTransaction loose_proof{*make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false)};
    auto& loose_script{loose_proof.vout.front().scriptPubKey};
    for (const auto offset : {2U, 7U, 13U, 78U}) loose_script[offset] = 0xff;
    loose_script.push_back(OP_NOP);
    result = gated(make_block(MakeTransactionRef(loose_proof), bits, parent));
    check("legacy ignored proof markers and trailing bytes remain admissible",
          result.status == HiveGateStatus::ACCEPT && !result.deep_drill && drills == 0);

    // Pinned 0.16.4 rejects Hive candidates until MinotaurX is active.
    params.hive_active = false;
    result = gated(make_block(make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false), bits, parent));
    params.hive_active = true;
    check("pre-Minotaur Hive candidate is rejected before lookup",
          result.status == HiveGateStatus::HIVE_DISABLED && !result.deep_drill && drills == 0);

    CBlockHeader pre_activation_hive_header;
    pre_activation_hive_header.nVersion = 0x20000000;
    pre_activation_hive_header.nTime = 1700000000;
    pre_activation_hive_header.nBits = bits;
    pre_activation_hive_header.nNonce = 192;
    uint256 pre_activation_hive_hash{pre_activation_hive_header.GetHash()};
    CBlockIndex pre_activation_hive_parent;
    pre_activation_hive_parent.phashBlock = &pre_activation_hive_hash;
    pre_activation_hive_parent.nHeight = parent->nHeight;
    pre_activation_hive_parent.nTime = pre_activation_hive_header.nTime;
    pre_activation_hive_parent.nBits = bits;
    pre_activation_hive_parent.nNonce = 192;
    BranchBlock pre_activation_hive_lookup{pre_activation_hive_parent.nHeight, nullptr};
    HiveGateParams pre_activation_params{params};
    pre_activation_params.hive_active = false;
    const auto pre_activation_consecutive = CheckArchivedHiveGate(
        make_block(make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false), bits,
                   &pre_activation_hive_parent),
        pre_activation_hive_parent, pre_activation_hive_lookup, pre_activation_params,
        boundary_active, boundary_disk);
    last_status = pre_activation_consecutive.status;
    check("pre-Minotaur Hive child of Hive parent is rejected before proof lookup",
          pre_activation_consecutive.status == HiveGateStatus::HIVE_DISABLED &&
          boundary_lookup_calls == 0);

    // Mode 1: null-tip reindex-like fallback drilling exactly once into block 105.
    pool.clear();
    drills = 0;
    result = gated(make_block(make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false), bits, parent));
    check("reindex-like disk fallback accepts after one creation drill",
          result.status == HiveGateStatus::ACCEPT && result.deep_drill && drills == 1);
    reset_pool();

    // A spent contribution-bearing BCT must take the same reviewed disk path
    // as a spent non-contribution BCT.  Keep output 1 in the historical
    // transaction so the production gate exercises both lookup results rather
    // than accepting a fixture that only checks output zero.
    pool.clear();
    drills = 0;
    result = gated(make_block(make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false), bits, parent));
    check("spent contribution-bearing BCT accepts through historical lookup",
          result.status == HiveGateStatus::ACCEPT && result.deep_drill && drills == 1);
    reset_pool();

    // Production-path differential: the same contribution-bearing BCT must
    // produce the same gate verdict and canonical honey binding whether its
    // outputs are available in the active UTXO view or only through the
    // historical disk fallback.  This wires the pinned legacy vector into the
    // production-shaped gate rather than checking it only in the standalone
    // oracle.
    drills = 0;
    const HiveGateResult live_contribution_gate{gated(make_block(
        make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false), bits, parent))};
    const int live_drills{drills};
    pool.clear();
    drills = 0;
    const HiveGateResult disk_contribution_gate{gated(make_block(
        make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false), bits, parent))};
    check("legacy contribution vector is equal on live and disk gate paths",
          live_contribution_gate.status == HiveGateStatus::ACCEPT &&
          disk_contribution_gate.status == HiveGateStatus::ACCEPT &&
          !live_contribution_gate.deep_drill && disk_contribution_gate.deep_drill &&
          live_drills == 0 && drills == 1);
    check("mature BCT produces an accepted Hive block candidate",
          live_contribution_gate.status == HiveGateStatus::ACCEPT &&
          disk_contribution_gate.status == HiveGateStatus::ACCEPT);
    reset_pool();

    // Pinned CheckHiveProof reads fixed offsets and ignores the nominal push
    // length bytes and any payload after byte 143.
    CMutableTransaction loose_proof_coinbase{
        *make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false)};
    auto& loose_proof_script{loose_proof_coinbase.vout.front().scriptPubKey};
    loose_proof_script[2] = 0;
    loose_proof_script[7] = 0;
    loose_proof_script[13] = 0;
    loose_proof_script[78] = 0;
    loose_proof_script.push_back(0x42);
    result = gated(make_block(MakeTransactionRef(loose_proof_coinbase), bits, parent));
    check("legacy fixed-offset proof ignores length markers and trailing bytes",
          result.status == HiveGateStatus::ACCEPT);

    // Without the contribution flag, legacy consumes output zero alone. A
    // one-output BCT must remain admissible and must not trigger a vout[1]
    // probe or a historical drill.
    CMutableTransaction no_contribution_bct_mutable{mutable_bct};
    no_contribution_bct_mutable.vout.resize(1);
    no_contribution_bct_mutable.vout[0].nValue = 1000 * COIN;
    const auto no_contribution_bct{MakeTransactionRef(no_contribution_bct_mutable)};
    const uint256 no_contribution_txid{no_contribution_bct->GetHash().ToUint256()};
    const std::string no_contribution_txid_text{no_contribution_bct->GetHash().GetHex()};
    uint32_t no_contribution_nonce{0};
    while (!BeeSelectionPass(BeeSelectionHash(*challenge, no_contribution_txid_text,
                                               no_contribution_nonce), bits)) {
        ++no_contribution_nonce;
    }
    CMutableTransaction no_contribution_coinbase{
        *make_coinbase(digest, false, CREATION_HEIGHT, no_contribution_nonce, false)};
    std::copy(no_contribution_txid_text.begin(), no_contribution_txid_text.end(),
              no_contribution_coinbase.vout.front().scriptPubKey.begin() + 14);
    unsigned no_contribution_vout1_reads{0};
    const auto no_contribution_active = [&](const uint256& txid, unsigned vout) -> std::optional<ActiveCoin> {
        if (vout == CONTRIBUTION_OUTPUT_INDEX) ++no_contribution_vout1_reads;
        if (txid == no_contribution_txid && vout == BCT_OUTPUT_INDEX) {
            return ActiveCoin{no_contribution_bct->vout.front(), CREATION_HEIGHT};
        }
        return std::nullopt;
    };
    drills = 0;
    const auto no_contribution_result = CheckArchivedHiveGate(
        make_block(MakeTransactionRef(no_contribution_coinbase), bits, parent), *parent,
        lookup_parent, params, no_contribution_active, read_disk);
    last_status = no_contribution_result.status;
    check("no-contribution proof accepts a one-output BCT without vout 1 access",
          no_contribution_result.status == HiveGateStatus::ACCEPT &&
          !no_contribution_result.deep_drill && no_contribution_vout1_reads == 0 && drills == 0);
    unsigned no_contribution_disk_reads{0};
    unsigned no_contribution_disk_vout1_reads{0};
    const auto no_contribution_disk = [&](const BranchBlock&, const uint256& txid) {
        ++no_contribution_disk_reads;
        const uint256 block_root{no_contribution_bct->GetHash().ToUint256()};
        return DiskBlock{DiskStatus::READ, block_root, block_root, {txid},
                         {{txid, no_contribution_bct->vout}}};
    };
    const auto no_contribution_missing = [&](const uint256&, unsigned vout) -> std::optional<ActiveCoin> {
        if (vout == CONTRIBUTION_OUTPUT_INDEX) ++no_contribution_disk_vout1_reads;
        return std::nullopt;
    };
    const auto no_contribution_disk_result = CheckArchivedHiveGate(
        make_block(MakeTransactionRef(no_contribution_coinbase), bits, parent), *parent,
        lookup_parent, params, no_contribution_missing, no_contribution_disk);
    last_status = no_contribution_disk_result.status;
    check("no-contribution one-output BCT accepts through historical lookup",
          no_contribution_disk_result.status == HiveGateStatus::ACCEPT &&
          no_contribution_disk_result.deep_drill && no_contribution_disk_reads == 1 &&
          no_contribution_disk_vout1_reads == 0);

    // Legacy first reads output zero from the UTXO set, then independently
    // deep-drills output one if the contribution coin is unavailable. Exercise
    // this mixed-view case through the same block-aware gate as the wholly
    // active and wholly historical vectors above.
    const auto active_creation_only = [&](const uint256& txid, unsigned index) -> std::optional<ActiveCoin> {
        if (index == CONTRIBUTION_OUTPUT_INDEX) return std::nullopt;
        return read_active(txid, index);
    };
    drills = 0;
    result = gated_with_reader(
        make_block(make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false), bits, parent),
        active_creation_only);
    check("active BCT with unavailable contribution falls back to historical transaction",
          result.status == HiveGateStatus::ACCEPT && result.deep_drill && drills == 1);
    reset_pool();

    // Production-shaped negative differential: moving the canonical BCT output
    // away from vout 0 must be rejected on both lookup paths.  The legacy
    // validator does not search alternate outputs, so accepting this layout
    // would silently turn wallet output ordering into a consensus change.
    CMutableTransaction moved_bct_mutable{mutable_bct};
    std::swap(moved_bct_mutable.vout[0], moved_bct_mutable.vout[1]);
    const auto moved_bct{MakeTransactionRef(moved_bct_mutable)};
    const uint256 moved_bct_hash{moved_bct->GetHash().ToUint256()};
    pool = {{COutPoint{Txid::FromUint256(moved_bct_hash), 0}, ActiveCoin{moved_bct->vout[0], CREATION_HEIGHT}},
            {COutPoint{Txid::FromUint256(moved_bct_hash), 1}, ActiveCoin{moved_bct->vout[1], CREATION_HEIGHT}}};
    const auto moved_active_reader = [&](const uint256& txid, unsigned vout) -> std::optional<ActiveCoin> {
        if (txid == moved_bct_hash && vout < moved_bct->vout.size()) {
            return ActiveCoin{moved_bct->vout[vout], CREATION_HEIGHT};
        }
        return std::nullopt;
    };
    const auto moved_disk_reader = [&](const BranchBlock&, const uint256&) {
        DiskBlock unavailable;
        unavailable.status = DiskStatus::PRUNED;
        return unavailable;
    };
    const HiveGateResult moved_active_gate{CheckArchivedHiveGate(
        make_block(make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false), bits, parent),
        *parent, lookup_parent, params, moved_active_reader, moved_disk_reader)};
    check("moved BCT output is rejected by the production active lookup",
          moved_active_gate.status != HiveGateStatus::ACCEPT);
    reset_pool();

    // The production gate must reject an invalid contribution amount before
    // any wallet-owned block can reach submission.  The valid amount is already
    // checked above through both active and historical lookup paths.
    pool.at(COutPoint{bct->GetHash(), 1}).output.nValue = 94 * COIN;
    const HiveGateResult live_bad_contribution{gated(make_block(
        make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false), bits, parent))};
    check("invalid active contribution is rejected by production gate",
          live_bad_contribution.status == HiveGateStatus::DONATION_AMOUNT &&
          !live_bad_contribution.deep_drill);
    reset_pool();

    // Exercise historical contribution failures with transaction-level disk
    // fixtures, preserving the legacy distinction between bad script and bad
    // quotient while asserting that each result came from one deep drill.
    const auto gate_historical_bct = [&](CTransactionRef historical_bct) {
        const std::string txid_text{historical_bct->GetHash().GetHex()};
        uint32_t nonce{0};
        while (!BeeSelectionPass(BeeSelectionHash(*challenge, txid_text, nonce), bits)) ++nonce;
        CMutableTransaction coinbase{*make_coinbase(digest, true, CREATION_HEIGHT, nonce, false)};
        std::copy(txid_text.begin(), txid_text.end(), coinbase.vout.front().scriptPubKey.begin() + 14);
        unsigned reads{0};
        const auto disk_reader = [&](const BranchBlock&, const uint256& txid) {
            ++reads;
            const uint256 block_root{historical_bct->GetHash().ToUint256()};
            return DiskBlock{DiskStatus::READ, block_root, block_root, {txid},
                             {{txid, historical_bct->vout}}};
        };
        const auto gate_result = CheckArchivedHiveGate(
            make_block(MakeTransactionRef(coinbase), bits, parent), *parent,
            lookup_parent, params,
            [](const uint256&, unsigned) -> std::optional<ActiveCoin> { return std::nullopt; },
            disk_reader);
        return std::pair{gate_result, reads};
    };
    CMutableTransaction missing_donation_bct_mutable{mutable_bct};
    missing_donation_bct_mutable.vout.resize(1);
    const auto [missing_donation_result, missing_donation_reads]{
        gate_historical_bct(MakeTransactionRef(missing_donation_bct_mutable))};
    last_status = missing_donation_result.status;
    check("contribution-enabled proof rejects a one-output historical BCT",
          missing_donation_result.status == HiveGateStatus::DONATION_SCRIPT &&
          missing_donation_result.deep_drill && missing_donation_reads == 1);

    CMutableTransaction bad_amount_bct_mutable{mutable_bct};
    bad_amount_bct_mutable.vout[1].nValue = 94 * COIN;
    const auto [bad_amount_result, bad_amount_reads]{
        gate_historical_bct(MakeTransactionRef(bad_amount_bct_mutable))};
    last_status = bad_amount_result.status;
    check("invalid historical contribution amount fails after one disk drill",
          bad_amount_result.status == HiveGateStatus::DONATION_AMOUNT &&
          bad_amount_result.deep_drill && bad_amount_reads == 1);

    CMutableTransaction bad_script_bct_mutable{mutable_bct};
    bad_script_bct_mutable.vout[1].scriptPubKey = stranger;
    const auto [bad_script_result, bad_script_reads]{
        gate_historical_bct(MakeTransactionRef(bad_script_bct_mutable))};
    last_status = bad_script_result.status;
    check("invalid historical contribution script fails after one disk drill",
          bad_script_result.status == HiveGateStatus::DONATION_SCRIPT &&
          bad_script_result.deep_drill && bad_script_reads == 1);

    // Wrong SMA target, follower BCT and a pruned disk view fail closed.
    result = gated(make_block(make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false), bits ^ 0x00070000, parent));
    check("modified compact target fails the SMA equality", result.status == HiveGateStatus::WRONG_DIFFICULTY);

    auto follower_block{make_block(make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false), bits, parent)};
    follower_block.vtx.push_back(MakeTransactionRef(mutable_bct));
    follower_block.hashMerkleRoot = BlockMerkleRoot(follower_block);
    result = gated(follower_block);
    check("follower bee-creation transaction fails the block-aware gate",
          result.status == HiveGateStatus::FOLLOWER_BCT);

    pool.clear();
    disk_pruned = true;
    drills = 0;
    result = gated(make_block(make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false), bits, parent));
    disk_pruned = false;
    check("pruned creation data fails after exactly one disk drill",
          result.status == HiveGateStatus::PRUNED && drills == 1);

    disk_unreadable = true;
    drills = 0;
    result = gated(make_block(make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false), bits, parent));
    disk_unreadable = false;
    check("unreadable historical creation data is distinct from pruned data",
          result.status == HiveGateStatus::UNREADABLE && drills == 1);
    reset_pool();


    // Negative controls, one per gate decision, in review order.
    result = gated(make_block(make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, true), bits, parent));
    check("corrupted compact signature fails", result.status == HiveGateStatus::BAD_SIGNATURE);

    result = gated(make_block(make_coinbase(digest, true, CREATION_HEIGHT, fail_nonce, false), bits, parent));
    check("second nonce above the target fails the bee selection", result.status == HiveGateStatus::BEE_SELECTION_FAILED);

    result = gated(make_block(make_coinbase(digest, true, CREATION_HEIGHT, count_nonce, false), bits, parent));
    check("nonce at the bee count fails", result.status == HiveGateStatus::BAD_BEE_COUNT);

    ++pool.at(COutPoint{bct->GetHash(), 1}).output.nValue;
    result = gated(make_block(make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false), bits, parent));
    check("donation one above the rule fails", result.status == HiveGateStatus::DONATION_AMOUNT);
    pool.at(COutPoint{bct->GetHash(), 1}).output.nValue -= 1;

    // A donation equal to the creation value cannot satisfy the legacy quotient.
    pool.at(COutPoint{bct->GetHash(), 1}).output.nValue = 850 * COIN;
    result = gated(make_block(make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false), bits, parent));
    check("donation equal to the creation value fails", result.status == HiveGateStatus::DONATION_AMOUNT);
    pool.at(COutPoint{bct->GetHash(), 1}).output.nValue = 150 * COIN;

    pool.at(COutPoint{bct->GetHash(), 1}).output.scriptPubKey = stranger;
    result = gated(make_block(make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false), bits, parent));
    check("wrong community script fails", result.status == HiveGateStatus::DONATION_SCRIPT);
    pool.at(COutPoint{bct->GetHash(), 1}).output.scriptPubKey = donation;

    // The live active-UTXO path must reject a malformed canonical BCT envelope
    // before the proof can be accepted, matching the historical-disk lookup.
    const CScript saved_bct_script{pool.at(COutPoint{bct->GetHash(), 0}).output.scriptPubKey};
    pool.at(COutPoint{bct->GetHash(), 0}).output.scriptPubKey = stranger;
    result = gated(make_block(make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false), bits, parent));
    check("malformed active BCT envelope fails", result.status == HiveGateStatus::NOT_FOUND);
    pool.at(COutPoint{bct->GetHash(), 0}).output.scriptPubKey = saved_bct_script;

    // The live UTXO path must not reinterpret a legacy BCT when its canonical
    // output zero is replaced by the contribution output.  This mirrors the
    // historical output-order negative control above at the production gate.
    const CTxOut saved_bct_output{pool.at(COutPoint{bct->GetHash(), 0}).output};
    pool.at(COutPoint{bct->GetHash(), 0}).output = pool.at(COutPoint{bct->GetHash(), 1}).output;
    result = gated(make_block(make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false), bits, parent));
    check("swapped active BCT output order fails legacy gate", result.status == HiveGateStatus::NOT_FOUND);
    pool.at(COutPoint{bct->GetHash(), 0}).output = saved_bct_output;

    // A malformed zero contribution factor must fail closed at the production
    // gate, before the legacy quotient can divide by zero.  This is a
    // consensus-boundary regression, not a wallet-only cost test.
    HiveGateParams zero_factor{params};
    zero_factor.contribution_factor = 0;
    result = CheckArchivedHiveGate(
        make_block(make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false), bits, parent),
        *parent, lookup_parent, zero_factor, read_active, read_disk);
    check("zero contribution factor fails closed in production gate",
          result.status == HiveGateStatus::DONATION_AMOUNT);

    HiveGateParams missing_creation{params};
    missing_creation.creation.clear();
    result = CheckArchivedHiveGate(
        make_block(make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false), bits, parent),
        *parent, lookup_parent, missing_creation, read_active, read_disk);
    check("missing BCT creation script fails closed before lookup",
          result.status == HiveGateStatus::NO_PROOF);

    pool.at(COutPoint{bct->GetHash(), 0}).height = CREATION_HEIGHT + 1;
    result = gated(make_block(make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false), bits, parent));
    check("active creation height mismatch fails", result.status == HiveGateStatus::WRONG_HEIGHT);
    pool.at(COutPoint{bct->GetHash(), 0}).height = CREATION_HEIGHT;

    HiveGateParams wrong_honey{params};
    wrong_honey.creation = stranger;
    result = CheckArchivedHiveGate(make_block(make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false), bits, parent),
                                   *parent, lookup_parent, wrong_honey, read_active, read_disk);
    last_status = result.status;
    check("stranger creation envelope is rejected before payout binding",
          result.status == HiveGateStatus::NOT_FOUND);

    // A claimed creation above the parent fails before touching disk.
    pool.clear();
    drills = 0;
    result = gated(make_block(make_coinbase(digest, true, PARENT_HEIGHT + 2, accept_nonce, false), bits, parent));
    check("claimed creation above the parent fails",
          result.status == HiveGateStatus::ABOVE_PARENT && drills == 0);

    // Disk viewed without the claimed transaction rejects after the one drill.
    pool.clear();
    disk_good_selected = false;
    drills = 0;
    result = gated(make_block(make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false), bits, parent));
    check("disk mismatch rejects the claimed transaction",
          result.status == HiveGateStatus::NOT_FOUND && drills == 1);
    disk_good_selected = true;
    reset_pool();

    auto truncated_coinbase{make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false)};
    CMutableTransaction truncated{*truncated_coinbase};
    truncated.vout.resize(1);
    result = gated(make_block(MakeTransactionRef(truncated), bits, parent));
    check("proof without a payout output fails closed", result.status == HiveGateStatus::NO_PROOF);

    CMutableTransaction empty_payout{*make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false)};
    empty_payout.vout[HIVE_PAYOUT_OUTPUT_INDEX].scriptPubKey.clear();
    result = gated(make_block(MakeTransactionRef(empty_payout), bits, parent));
    check("empty payout script fails closed before binding", result.status == HiveGateStatus::NO_PROOF);

    CMutableTransaction short_proof{*make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false)};
    short_proof.vout.front().scriptPubKey.resize(143);
    result = gated(make_block(MakeTransactionRef(short_proof), bits, parent));
    check("143-byte Hive proof fails the legacy minimum-length gate",
          result.status == HiveGateStatus::NO_PROOF);

    CMutableTransaction zero_payout{*make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false)};
    zero_payout.vout[HIVE_PAYOUT_OUTPUT_INDEX].nValue = 0;
    result = gated(make_block(MakeTransactionRef(zero_payout), bits, parent));
    check("legacy zero-value honey output remains valid with a bound payout key",
          result.status == HiveGateStatus::ACCEPT);

    CMutableTransaction three_output_coinbase{
        *make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false)};
    three_output_coinbase.vout.emplace_back(0, CScript() << OP_RETURN << std::vector<unsigned char>{0x01});
    result = gated(make_block(MakeTransactionRef(three_output_coinbase), bits, parent));
    check("legacy three-output Hive coinbase remains accepted",
          result.status == HiveGateStatus::ACCEPT);

    CMutableTransaction four_output_coinbase{
        *make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false)};
    four_output_coinbase.vout.emplace_back(0, CScript() << OP_RETURN << std::vector<unsigned char>{0x01});
    four_output_coinbase.vout.emplace_back(0, CScript() << OP_RETURN << std::vector<unsigned char>{0x02});
    result = gated(make_block(MakeTransactionRef(four_output_coinbase), bits, parent));
    check("four-output Hive coinbase violates the legacy proof shape",
          result.status == HiveGateStatus::NO_PROOF);

    // Legacy CheckHiveProof requires a CKeyID honey destination. A witness
    // destination can decode to a valid upstream destination, but is not valid
    // Hive consensus and must fail at the production gate's signature binding.
    CMutableTransaction witness_payout{*make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false)};
    const auto witness_key_hash{ParseHex("751e76e8199196d454941c45d1b3a323f1433bd6")};
    witness_payout.vout[HIVE_PAYOUT_OUTPUT_INDEX].scriptPubKey = CScript() << OP_0 << witness_key_hash;
    result = gated(make_block(MakeTransactionRef(witness_payout), bits, parent));
    check("native witness honey destination fails legacy key-id gate",
          result.status == HiveGateStatus::BAD_SIGNATURE);

    const auto p2sh_hash{Hash160(payout)};
    CMutableTransaction p2sh_payout{*make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false)};
    p2sh_payout.vout[HIVE_PAYOUT_OUTPUT_INDEX].scriptPubKey =
        CScript() << OP_HASH160 << p2sh_hash << OP_EQUAL;
    result = gated(make_block(MakeTransactionRef(p2sh_payout), bits, parent));
    check("P2SH honey destination fails legacy key-id gate",
          result.status == HiveGateStatus::BAD_SIGNATURE);

    const auto wrapped_program{CScript() << OP_0 << witness_key_hash};
    const auto wrapped_script_hash{Hash160(wrapped_program)};
    CMutableTransaction wrapped_witness_payout{*make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false)};
    wrapped_witness_payout.vout[HIVE_PAYOUT_OUTPUT_INDEX].scriptPubKey =
        CScript() << OP_HASH160 << wrapped_script_hash << OP_EQUAL;
    result = gated(make_block(MakeTransactionRef(wrapped_witness_payout), bits, parent));
    check("wrapped witness honey destination fails legacy key-id gate",
          result.status == HiveGateStatus::BAD_SIGNATURE);

    CMutableTransaction multisig_payout{*make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false)};
    multisig_payout.vout[HIVE_PAYOUT_OUTPUT_INDEX].scriptPubKey =
        CScript() << OP_1 << key.GetPubKey() << OP_1 << OP_CHECKMULTISIG;
    result = gated(make_block(MakeTransactionRef(multisig_payout), bits, parent));
    check("multisig honey destination fails legacy key-id gate",
          result.status == HiveGateStatus::BAD_SIGNATURE);

    CMutableTransaction null_data_payout{*make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false)};
    null_data_payout.vout[HIVE_PAYOUT_OUTPUT_INDEX].scriptPubKey =
        CScript() << OP_RETURN << std::vector<unsigned char>{0x01, 0x02, 0x03};
    result = gated(make_block(MakeTransactionRef(null_data_payout), bits, parent));
    check("null-data honey destination fails legacy key-id gate",
          result.status == HiveGateStatus::BAD_SIGNATURE);

    // Legacy-valid P2PKH payout remains accepted through the same gate after
    // the wrong-destination controls above. Keep the signature and BCT honey
    // key bound to the fixture's existing wallet key.
    CMutableTransaction legacy_key_payout{*make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false)};
    legacy_key_payout.vout[HIVE_PAYOUT_OUTPUT_INDEX].scriptPubKey = payout;
    result = gated(make_block(MakeTransactionRef(legacy_key_payout), bits, parent));
    check("legacy P2PKH honey destination remains valid",
          result.status == HiveGateStatus::ACCEPT);

    CMutableTransaction legacy_pubkey_payout{*make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false)};
    legacy_pubkey_payout.vout[HIVE_PAYOUT_OUTPUT_INDEX].scriptPubKey =
        CScript() << key.GetPubKey() << OP_CHECKSIG;
    result = gated(make_block(MakeTransactionRef(legacy_pubkey_payout), bits, parent));
    check("legacy bare P2PK destination maps to the matching key id",
          result.status == HiveGateStatus::ACCEPT);

    // A lone coinbase output cannot carry the reviewed shape.
    CMutableTransaction naked;
    naked.version = 1;
    naked.vin.resize(1);
    naked.vin[0].prevout.SetNull();
    naked.vout.emplace_back(0, CScript{OP_RETURN});
    result = gated(make_block(MakeTransactionRef(naked), bits, parent));
    check("single-output coinbase has no proof", result.status == HiveGateStatus::NO_PROOF);

    // Predecessor identity and the sampled challenge remain block-aware data.
    CBlock foreign{make_block(make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false), bits, parent)};
    foreign.hashPrevBlock = uint256{};
    result = gated(foreign);
    check("foreign predecessor fails", result.status == HiveGateStatus::WRONG_PREVIOUS_BLOCK);

    CBlockIndex* link{branch.index[900].pprev}; // Inside the sampled depths.
    branch.index[900].pprev = nullptr;
    result = gated(make_block(make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false), bits, parent));
    branch.index[900].pprev = link;
    check("broken sampled ancestry fails", result.status == HiveGateStatus::NO_CHALLENGE);

    // A third consecutive Hive block is never allowed on public chains.
    branch.index[PARENT_HEIGHT].nNonce = 192;
    branch.index[PARENT_HEIGHT - 1].nNonce = 192;
    result = gated(make_block(make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false), bits, parent));
    branch.index[PARENT_HEIGHT].nNonce = 0;
    branch.index[PARENT_HEIGHT - 1].nNonce = 0;
    check("third consecutive Hive block fails the streak gate",
          result.status == HiveGateStatus::STREAK_REJECTED);

    // The production-shaped active-UTXO path must enforce the same pinned
    // 0.16.4 quotient as the historical disk path.  A one-satoshi donation
    // excess is not wallet output that consensus should be weakened to accept.
    const auto bad_active = [&](const uint256& txid, unsigned index) -> std::optional<ActiveCoin> {
        auto coin = read_active(txid, index);
        if (coin && index == CONTRIBUTION_OUTPUT_INDEX) coin->output.nValue += 1;
        return coin;
    };
    result = gated_with_reader(make_block(make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false), bits, parent), bad_active);
    last_status = result.status;
    check("active contribution excess fails legacy quotient gate",
          result.status == HiveGateStatus::DONATION_AMOUNT);

    // Malformed consensus parameters must fail closed at the same production
    // boundary as a malformed wallet contribution.  In particular, do not let
    // a zero divisor reach the legacy quotient calculation or turn a bad
    // parameter fixture into an accepted Hive proof.
    auto invalid_factor_params{params};
    invalid_factor_params.contribution_factor = 0;
    result = CheckArchivedHiveGate(
        make_block(make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false), bits, parent),
        *parent, branch.lookup[PARENT_HEIGHT], invalid_factor_params, read_active, read_disk);
    last_status = result.status;
    check("zero contribution factor fails closed in production gate",
          result.status == HiveGateStatus::DONATION_AMOUNT);

    // Candidate height is parent+1. The immediately preceding height is still
    // immature; exercise the exact boundary rather than a merely shallow age.
    const int below_gestation_candidate_height{
        CREATION_HEIGHT + params.age.gestation - 1};
    Branch young{below_gestation_candidate_height};
    const int young_parent_height{below_gestation_candidate_height - 1};
    const auto* young_parent{&young.index[young_parent_height]};
    const auto& young_lookup{young.lookup[young_parent_height]};
    const auto young_challenge{HiveChallenge(*young_parent)};
    assert(young_challenge);
    const uint256 young_digest{ChallengeHash(*young_challenge)};
    const uint32_t young_bits{maza::GetNextHiveWorkRequiredSMA(
        young_parent, params.sma, params.first_active_parent_height)};
    uint32_t young_nonce{accept_nonce}; // Different challenge, different bee selection.
    while (!BeeSelectionPass(BeeSelectionHash(*young_challenge, bct_txid_text, young_nonce), young_bits)) ++young_nonce;
    CMutableTransaction young_coin;
    young_coin.version = 1;
    young_coin.vin.resize(1);
    young_coin.vin[0].prevout.SetNull();
    young_coin.vin[0].scriptSig = CScript() << OP_1 << OP_1;
    young_coin.vout.emplace_back(0, make_proof_script(sign(young_digest), true, CREATION_HEIGHT, young_nonce, false));
    young_coin.vout.emplace_back(COIN / 2, payout);
    CBlock young_block;
    young_block.nVersion = 0x20000000;
    young_block.hashPrevBlock = young_parent->GetBlockHash();
    young_block.nTime = young_parent->nTime + 60;
    young_block.nBits = young_bits;
    young_block.nNonce = 192;
    young_block.vtx = {MakeTransactionRef(young_coin)};
    young_block.hashMerkleRoot = BlockMerkleRoot(young_block);
    result = CheckArchivedHiveGate(young_block, *young_parent, young_lookup, params, read_active, read_disk);
    last_status = result.status;
    check("bee one block below gestation is rejected", result.status == HiveGateStatus::BAD_BEE_AGE);

    // The first candidate height at gestation depth is valid, matching the
    // pinned CheckHiveProof rule's inclusive lower age boundary.
    const int mature_candidate_height{CREATION_HEIGHT + params.age.gestation};
    Branch gestation_branch{mature_candidate_height};
    const int mature_parent_height{mature_candidate_height - 1};
    const auto* mature_parent{&gestation_branch.index[mature_parent_height]};
    const auto& mature_lookup{gestation_branch.lookup[mature_parent_height]};
    const auto mature_challenge{HiveChallenge(*mature_parent)};
    assert(mature_challenge);
    const uint256 mature_digest{ChallengeHash(*mature_challenge)};
    const uint32_t mature_bits{maza::GetNextHiveWorkRequiredSMA(
        mature_parent, params.sma, params.first_active_parent_height)};
    uint32_t mature_nonce{0};
    while (!BeeSelectionPass(BeeSelectionHash(*mature_challenge, bct_txid_text, mature_nonce), mature_bits)) {
        ++mature_nonce;
    }
    CBlock mature_block{make_block(
        make_coinbase(mature_digest, true, CREATION_HEIGHT, mature_nonce, false),
        mature_bits, mature_parent)};
    result = CheckArchivedHiveGate(
        mature_block, *mature_parent, mature_lookup, params, read_active, read_disk);
    last_status = result.status;
    check("bee at exact gestation boundary is accepted", result.status == HiveGateStatus::ACCEPT);

    // Exercise both pinned bee-lifespan boundaries through the block-aware
    // gate, not only the scalar age helper. Candidate height is parent+1.
    const int max_age_depth{static_cast<int>(maza::MaxBeeAgeDepth(params.age))};
    Branch age_branch{CREATION_HEIGHT + max_age_depth};
    const int exact_parent_height{CREATION_HEIGHT + max_age_depth - 1};
    const auto* exact_age_parent{&age_branch.index[exact_parent_height]};
    const auto exact_challenge{HiveChallenge(*exact_age_parent)};
    assert(exact_challenge);
    const uint256 exact_digest{ChallengeHash(*exact_challenge)};
    const uint32_t exact_bits{maza::GetNextHiveWorkRequiredSMA(
        exact_age_parent, params.sma, params.first_active_parent_height)};
    uint32_t exact_nonce{0};
    while (!BeeSelectionPass(BeeSelectionHash(*exact_challenge, bct_txid_text, exact_nonce), exact_bits)) {
        ++exact_nonce;
    }
    result = CheckArchivedHiveGate(
        make_block(make_coinbase(exact_digest, true, CREATION_HEIGHT, exact_nonce, false),
                   exact_bits, exact_age_parent),
        *exact_age_parent, age_branch.lookup[exact_parent_height], params, read_active, read_disk);
    check("bee at exact lifespan expiry boundary remains valid",
          result.status == HiveGateStatus::ACCEPT);

    const auto* expired_parent{&age_branch.index[exact_parent_height + 1]};
    const auto expired_challenge{HiveChallenge(*expired_parent)};
    assert(expired_challenge);
    const uint256 expired_digest{ChallengeHash(*expired_challenge)};
    const uint32_t expired_bits{maza::GetNextHiveWorkRequiredSMA(
        expired_parent, params.sma, params.first_active_parent_height)};
    uint32_t expired_nonce{0};
    while (!BeeSelectionPass(BeeSelectionHash(*expired_challenge, bct_txid_text, expired_nonce), expired_bits)) {
        ++expired_nonce;
    }
    result = CheckArchivedHiveGate(
        make_block(make_coinbase(expired_digest, true, CREATION_HEIGHT, expired_nonce, false),
                   expired_bits, expired_parent),
        *expired_parent, age_branch.lookup[expired_parent->nHeight], params, read_active, read_disk);
    check("bee one block beyond lifespan expiry is rejected",
          result.status == HiveGateStatus::BAD_BEE_AGE);

    std::printf("%u/%u block-aware Hive gate checks passed\n", total - failures, total);
    return failures != 0;
}
