// Distributed under the MIT software license, see COPYING.
// Synthetic block-aware Hive gate fixtures exercising every gate decision and
// both reviewed lookup modes from the pinned whole-proof cross-check: accepting
// active-UTXO probes of outputs 0 and 1 without a drill, and a reindex-like
// null-tip walk that drills exactly once into the bee-creation block. This
// fixture carries no historical bytes and is not a consensus prefix validator.
#include <consensus/maza_hive_block_gate.h>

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
    // output 1 the community donation; v + d must satisfy d == (v+d)/10 + ((v+d)/10)/2.
    const CScript creation{PayToKeyHash(std::vector<unsigned char>(20, 0x11))};
    const CScript donation{CScript() << OP_HASH160 << std::vector<unsigned char>(20, 0x22) << OP_EQUAL};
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
    mutable_bct.vout.emplace_back(150 * COIN, donation); // (850+150)/10 + 100/2 == 150.
    const auto bct{MakeTransactionRef(mutable_bct)};
    const std::string bct_txid_text{bct->GetHash().GetHex()};

    CBlock disk_good;
    CMutableTransaction filler;
    filler.version = 1;
    filler.vin.resize(1);
    filler.vin[0].prevout.SetNull();
    disk_good.vtx = {MakeTransactionRef(filler), bct};
    disk_good.hashMerkleRoot = BlockMerkleRoot(disk_good);

    CBlock disk_mismatch{disk_good};
    disk_mismatch.vtx.pop_back();
    disk_mismatch.hashMerkleRoot = BlockMerkleRoot(disk_mismatch);

    Branch branch{PARENT_HEIGHT};
    auto* parent{&branch.index[PARENT_HEIGHT]};
    const auto& lookup_parent{branch.lookup[PARENT_HEIGHT]};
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
    const auto gated = [&](const CBlock& block) {
        const HiveGateResult outcome{CheckArchivedHiveGate(block, *parent, lookup_parent, params, read_active, read_disk)};
        last_status = outcome.status;
        return outcome;
    };

    // Mode 0: two active-UTXO probes, no disk drill, evidence-identical accept.
    reset_pool();
    drills = 0;
    disk_good_selected = true;
    auto result{gated(make_block(make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false), bits, parent))};
    check("active-UTXO acceptance matches the reviewed cross-check",
          result.status == HiveGateStatus::ACCEPT && !result.deep_drill && drills == 0);

    // Mode 1: null-tip reindex-like fallback drilling exactly once into block 105.
    pool.clear();
    drills = 0;
    result = gated(make_block(make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false), bits, parent));
    check("reindex-like disk fallback accepts after one creation drill",
          result.status == HiveGateStatus::ACCEPT && result.deep_drill && drills == 1);
    reset_pool();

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
    check("pruned creation data fails", result.status == HiveGateStatus::PRUNED);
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

    // Provable trap from the pinned whole-proof cross-check: a donation equal to
    // the creation value can never satisfy d == (v+d)/10 + ((v+d)/10)/2.
    pool.at(COutPoint{bct->GetHash(), 1}).output.nValue = 850 * COIN;
    result = gated(make_block(make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false), bits, parent));
    check("donation equal to the creation value fails", result.status == HiveGateStatus::DONATION_AMOUNT);
    pool.at(COutPoint{bct->GetHash(), 1}).output.nValue = 150 * COIN;

    pool.at(COutPoint{bct->GetHash(), 1}).output.scriptPubKey = stranger;
    result = gated(make_block(make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false), bits, parent));
    check("wrong community script fails", result.status == HiveGateStatus::DONATION_SCRIPT);
    pool.at(COutPoint{bct->GetHash(), 1}).output.scriptPubKey = donation;

    pool.at(COutPoint{bct->GetHash(), 0}).height = CREATION_HEIGHT + 1;
    result = gated(make_block(make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false), bits, parent));
    check("active creation height mismatch fails", result.status == HiveGateStatus::WRONG_HEIGHT);
    pool.at(COutPoint{bct->GetHash(), 0}).height = CREATION_HEIGHT;

    HiveGateParams wrong_honey{params};
    wrong_honey.creation = stranger;
    result = CheckArchivedHiveGate(make_block(make_coinbase(digest, true, CREATION_HEIGHT, accept_nonce, false), bits, parent),
                                   *parent, lookup_parent, wrong_honey, read_active, read_disk);
    last_status = result.status;
    check("payout does not authorize a stranger honey", result.status == HiveGateStatus::WRONG_BCT_HONEY);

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

    // A chain shallow relative to gestation fails the bee age boundary.
    Branch young{398}; // Candidate 399, parent 398, creation 105: depth 294 < 720.
    const auto* young_parent{&young.index[398]};
    const auto& young_lookup{young.lookup[398]};
    const auto young_challenge{HiveChallenge(*young_parent)};
    assert(young_challenge);
    const uint256 young_digest{ChallengeHash(*young_challenge)};
    const uint32_t young_bits{maza::GetNextHiveWorkRequiredSMA(young_parent, params.sma, PARENT_HEIGHT)};
    assert(young_bits == bits);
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
    check("bee below gestation fails", result.status == HiveGateStatus::BAD_BEE_AGE);

    std::printf("%u/%u block-aware Hive gate checks passed\n", total - failures, total);
    return failures != 0;
}
