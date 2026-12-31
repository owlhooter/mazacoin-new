#!/usr/bin/env python3
# Distributed under the MIT software license, see COPYING.
"""Run Hive lookup, proof, challenge, and hash checks against pinned 0.16.4 source."""
import os
from pathlib import Path
import re
import subprocess
import sys

# Official Maza 0.16.4 release branch/tag commit. Keep oracle extraction pinned
# here, not to a Litecoin Cash ancestor with superficially similar Hive code.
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
// This fixture pins the activated MinotaurX-era Hive branch. Production
// activation is established by the surrounding historical chain context.
inline bool IsMinotaurXEnabled(const CBlockIndex*, const Consensus::Params&) { return true; }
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
        coin = {hit->output, static_cast<uint32_t>(hit->height)};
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
    // The production lookup deliberately rejects a non-positive divisor
    // before quotient arithmetic.  Keep the extracted legacy oracle
    // fail-closed for this malformed test vector too; otherwise the original
    // 0.16.4 fragment raises SIGFPE before native/legacy comparison.
    if (request.contribution_factor <= 0) {
        (void)read_active(request.txid, 0);
        return {BctStatus::DONATION_AMOUNT, false};
    }
    try {
        const auto run = [&]() -> bool {
#define LOCK(x) ((void)0)
'''

SUFFIX = r'''
#undef LOCK
            result = {BctStatus::FOUND, deepDrill,
                      BctOutput{bctValue, bctScriptPubKey, static_cast<int>(bctFoundHeight)}};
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


def run_legacy_follower_oracle(repo, output):
    pow_source = source(repo, 'pow.cpp')
    start = pow_source.index("    // Block mustn't include any BCTs")
    end = pow_source.index('    // Coinbase tx must be valid', start)
    fragment = pow_source[start:end]
    harness = r'''#include <cstdio>
#include <memory>
#include <string>
#include <vector>
namespace legacy_oracle {
using CScript = std::string;
namespace Consensus { struct Params { CScript beeCreationAddress; }; }
inline CScript DecodeDestination(const CScript& value) { return value; }
inline CScript GetScriptForDestination(const CScript& value) { return value; }
template <typename... Args> inline void LogPrintf(const char*, Args&&...) {}
struct CTransaction {
    bool is_bct{};
    CScript creation_script;
    bool IsBCT(const Consensus::Params&, CScript script) const
    {
        return is_bct && script == creation_script;
    }
};
struct CBlock { std::vector<std::shared_ptr<CTransaction>> vtx; };
inline bool CheckHiveFollowerBct(const CBlock* pblock, const Consensus::Params& consensusParams)
{
'''
    suffix = r'''
    return true;
}
}
int main()
{
    using namespace legacy_oracle;
    const Consensus::Params params{"bee-creation"};
    const auto coinbase = std::make_shared<CTransaction>(CTransaction{false, "coinbase"});
    const auto ordinary = std::make_shared<CTransaction>(CTransaction{false, "ordinary"});
    const auto bct = std::make_shared<CTransaction>(CTransaction{true, "bee-creation"});
    const auto misdirected = std::make_shared<CTransaction>(CTransaction{true, "other-script"});
    const auto check = [](const char* name, const CBlock& block, const Consensus::Params& p, bool expected) {
        const bool actual = CheckHiveFollowerBct(&block, p);
        if (actual != expected) {
            std::fprintf(stderr, "FAIL pinned legacy follower rule: %s (expected %d, got %d)\n",
                         name, expected, actual);
            return false;
        }
        std::printf("PASS pinned legacy CheckHiveProof follower rule: %s\n", name);
        return true;
    };
    int failures = 0;
    failures += !check("coinbase only", CBlock{{coinbase}}, params, true);
    failures += !check("ordinary follower", CBlock{{coinbase, ordinary}}, params, true);
    failures += !check("BCT follower rejected", CBlock{{coinbase, bct}}, params, false);
    failures += !check("creation-script mismatch is not a BCT", CBlock{{coinbase, misdirected}}, params, true);
    if (!failures) std::puts("4 pinned legacy CheckHiveProof follower-rule rows passed");
    return failures != 0;
}
'''
    harness_path = output / 'legacy_hive_follower_oracle.cpp'
    harness_path.write_text(harness + fragment + suffix)
    executable = output / 'legacy_hive_follower_oracle'
    subprocess.run([os.environ.get('CXX', 'g++'), '-std=c++17', '-O2',
                    str(harness_path), '-o', str(executable)], check=True)
    print(subprocess.check_output([str(executable)], text=True), end='')


def run_legacy_age_oracle(repo, output):
    pow_source = source(repo, 'pow.cpp')
    start = pow_source.index('    if (bctFoundHeight != bctClaimedHeight)')
    end = pow_source.index('    // Check for valid bee creation script', start)
    fragment = pow_source[start:end]
    harness = r'''#include <cstdio>
#include <consensus/maza_hive_age.h>
namespace legacy_oracle {
namespace Consensus { struct Params { int beeGestationBlocks; int beeLifespanBlocks; }; }
template <typename... Args> inline void LogPrintf(const char*, Args&&...) {}
inline bool LegacyBeeAge(int blockHeight, uint32_t bctClaimedHeight,
                         uint32_t bctFoundHeight, const Consensus::Params& consensusParams)
{
'''
    suffix = r'''
    return true;
}
}
int main()
{
    using namespace legacy_oracle;
    const Consensus::Params params{720, 10080};
    const maza::BeeAgeLimits limits{params.beeGestationBlocks, params.beeLifespanBlocks};
    const struct Case { int candidate; uint32_t claimed; uint32_t found; bool expected; } cases[] = {
        {819, 100, 100, false}, {820, 100, 100, true},
        {10900, 100, 100, true}, {10901, 100, 100, false},
        {820, 101, 100, false}, {99, 100, 100, false},
    };
    int failures = 0;
    for (const auto& c : cases) {
        const bool legacy = LegacyBeeAge(c.candidate, c.claimed, c.found, params);
        const bool native = maza::CheckBeeCreationAge(c.candidate, c.claimed, c.found, limits);
        if (legacy != native || legacy != c.expected) {
            std::fprintf(stderr, "FAIL legacy/native bee age: candidate=%d claimed=%u found=%u legacy=%d native=%d\n",
                         c.candidate, c.claimed, c.found, legacy, native);
            ++failures;
        }
    }
    if (!failures) std::puts("6 pinned legacy CheckHiveProof age rows match native helper");
    return failures != 0;
}
'''
    code = harness + fragment + suffix
    harness_path = output / 'legacy_hive_age_oracle.cpp'
    harness_path.write_text(code)
    executable = output / 'legacy_hive_age_oracle'
    subprocess.run([os.environ.get('CXX', 'g++'), '-std=c++17', '-O2', '-I', str(SRC),
                    str(harness_path), '-o', str(executable)], check=True)
    print(subprocess.check_output([str(executable)], text=True), end='')

    gate_tests = (SRC / 'test/maza_hive_block_gate_tests.cpp').read_text()
    for marker in (
        'CREATION_HEIGHT + params.age.gestation - 1',
        'bee one block below gestation is rejected',
        'mature_candidate_height{CREATION_HEIGHT + params.age.gestation}',
        'bee at exact gestation boundary is accepted',
    ):
        if marker not in gate_tests:
            raise ValueError(f'missing block-aware Hive gestation boundary control: {marker}')
    if not re.search(r'CheckArchivedHiveGate\(\s*mature_block,\s*\*mature_parent,\s*mature_lookup', gate_tests):
        raise ValueError('exact-gestation candidate does not exercise the block-aware Hive gate')
    print('Pinned legacy age oracle is paired with block-aware below/exact-gestation boundary controls')

    wallet_tests = (SRC / 'wallet/test/wallet_tests.cpp').read_text()
    for marker in (
        'immature_bct_candidate_height - immature_bct_confirmation_height <',
        '*destination, immature_bee_nonce, immature_bct_confirmation_height,',
        'maza::BeeSelectionPass(',
        'MazaHiveImmatureBctAge TestBlockValidity state:',
        'immature_bct_connect_state.ToString().find("bad-bee-age")',
        'MazaHiveImmatureBctAge ProcessNewBlock state:',
        'immature_bct_process_state.ToString().find("bad-bee-age")',
        '(immature_bct_index->nStatus & BLOCK_HAVE_DATA) == 0',
        'chainstate.m_chain.Tip()->GetBlockHash() == tip_before_immature_bct',
    ):
        if marker not in wallet_tests:
            raise ValueError(f'missing integrated immature-BCT Hive rejection control: {marker}')
    if not re.search(r'TestBlockValidity\(\s*chainstate,\s*immature_bct_block', wallet_tests):
        raise ValueError('immature BCT does not exercise ConnectBlock validation')
    if not re.search(r'ProcessNewBlock\(\s*std::make_shared<const CBlock>\(immature_bct_block\)', wallet_tests):
        raise ValueError('immature BCT does not exercise ProcessNewBlock')
    print('Pinned legacy age oracle requires an integrated valid-proof immature-BCT rejection control')

    if 'if (honeyDestination != honeyDestinationBCT)' not in pow_source:
        raise ValueError('pinned CheckHiveProof honey-destination binding is missing')
    for marker in (
        'MazaHiveWrongBctHoney TestBlockValidity state:',
        'wrong_bct_honey_connect_state.ToString().find("wrong-bct-honey")',
        'MazaHiveWrongBctHoney ProcessNewBlock state:',
        'wrong_bct_honey_process_state.ToString().find("wrong-bct-honey")',
        '(wrong_bct_honey_index->nStatus & BLOCK_HAVE_DATA) == 0',
        'chainstate.m_chain.Tip()->GetBlockHash() == tip_before_wrong_bct_honey',
    ):
        if marker not in wallet_tests:
            raise ValueError(f'missing integrated Hive BCT honey-destination mismatch control: {marker}')
    if not re.search(r'TestBlockValidity\(\s*chainstate,\s*wrong_bct_honey_block', wallet_tests):
        raise ValueError('BCT honey mismatch does not exercise ConnectBlock validation')
    if not re.search(r'ProcessNewBlock\(\s*std::make_shared<const CBlock>\(wrong_bct_honey_block\)', wallet_tests):
        raise ValueError('BCT honey mismatch does not exercise ProcessNewBlock')
    print('Pinned legacy BCT honey binding requires an integrated valid-proof mismatch rejection control')


def run_legacy_proof_decode_oracle(repo, output):
    pow_source = source(repo, 'pow.cpp')
    util_source = source(repo, 'utilstrencodings.cpp')
    hex_table_start = util_source.index('const signed char p_util_hexdigit[256] =')
    hex_table_end = util_source.index('};', hex_table_start) + 2
    hex_table = util_source[hex_table_start:hex_table_end]
    hex_start = util_source.index('signed char HexDigit(')
    hex_end = util_source.index('\n}', hex_start) + 2
    hex_digit = util_source[hex_start:hex_end]
    canonical_start = pow_source.index('bool IsCanonicalHiveBctTxid(')
    canonical_end = pow_source.index('\n}', canonical_start) + 2
    canonical = pow_source[canonical_start:canonical_end]
    parse_start = pow_source.index('    // vout[0] must be long enough to contain all encodings')
    parse_end = pow_source.index('    // Check bee hash against target', parse_start)
    parse_fragment = pow_source[parse_start:parse_end]
    signature_start = pow_source.index('    // Grab the message sig (bytes 79-end; byte 78 is size)')
    signature_end = pow_source.index('    // Grab the honey address from the honey vout', signature_start)
    signature_fragment = pow_source[signature_start:signature_end]
    # Keep the pinned end-iterator semantics while avoiding &vector[vector.size()] UB.
    signature_fragment = signature_fragment.replace(
        '&txCoinbase->vout[0].scriptPubKey[79 + 65]',
        'txCoinbase->vout[0].scriptPubKey.data() + 79 + 65')

    native_source = (SRC / 'consensus/maza_hive_proof_decode.cpp').read_text()
    constants_start = native_source.index('constexpr unsigned char OP_BEE_BYTE')
    constants_end = native_source.index('} // namespace', constants_start)
    native_constants = native_source[constants_start:constants_end]
    decoder_start = native_source.index('std::optional<HiveProofFields> DecodeHiveProofScript(')
    decoder_end = native_source.index('\nstd::optional<std::vector<unsigned char>> EncodeHiveProofScript(', decoder_start)
    native_decoder = native_source[decoder_start:decoder_end]

    harness = r'''#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <vector>
#include <crypto/common.h>
#include <uint256.h>

std::string HexStr(std::span<const unsigned char> bytes)
{
    constexpr char hex[]{"0123456789abcdef"};
    std::string result;
    result.reserve(bytes.size() * 2);
    for (const unsigned char byte : bytes) {
        result.push_back(hex[byte >> 4]);
        result.push_back(hex[byte & 0x0f]);
    }
    return result;
}

namespace native_oracle {
enum class HiveProofNetwork { MAINNET, TESTNET, REGTEST };
struct HiveProofFields {
    uint32_t bee_nonce;
    uint32_t claimed_bct_height;
    bool community_contribution;
    std::string bct_txid_text;
    std::array<unsigned char, 65> compact_signature;
    bool operator==(const HiveProofFields&) const = default;
};
namespace {
'''
    harness = harness.replace('namespace native_oracle {',
                              hex_table + '\n' + hex_digit + '\nnamespace native_oracle {', 1)
    native_suffix = r'''
} // namespace
''' + native_decoder + r'''
} // namespace native_oracle

namespace legacy_oracle {
using native_oracle::HiveProofFields;
using CScript = std::vector<unsigned char>;
constexpr unsigned char OP_RETURN{0x6a};
constexpr unsigned char OP_BEE{0xbe};
constexpr unsigned char OP_TRUE{0x51};
template <typename... Args> void LogPrintf(const char*, Args&&...) {}
template <typename First, typename Last> std::string HexStr(First, Last) { return {}; }
std::string HexStr(std::span<const unsigned char> bytes)
{
    constexpr char hex[]{"0123456789abcdef"};
    std::string result;
    result.reserve(bytes.size() * 2);
    for (const unsigned char byte : bytes) {
        result.push_back(hex[byte >> 4]);
        result.push_back(hex[byte & 0x0f]);
    }
    return result;
}
uint256 uint256S(const std::string& text)
{
    uint256 value;
    value.SetNull();
    std::size_t begin{0};
    while (begin < text.size() && std::isspace(static_cast<unsigned char>(text[begin]))) ++begin;
    if (begin + 1 < text.size() && text[begin] == '0' &&
        (text[begin + 1] == 'x' || text[begin + 1] == 'X')) begin += 2;
    std::size_t end{begin};
    while (end < text.size() && HexDigit(text[end]) != -1) ++end;
    std::size_t cursor{end}, byte_index{0};
    while (cursor > begin && byte_index < 32) {
        unsigned char byte{static_cast<unsigned char>(HexDigit(text[--cursor]))};
        if (cursor > begin) byte |= static_cast<unsigned char>(HexDigit(text[--cursor]) << 4);
        value.begin()[byte_index++] = byte;
    }
    return value;
}
''' + canonical + r'''
struct TxOut { CScript scriptPubKey; };
struct CTransaction { std::vector<TxOut> vout; };
namespace Consensus { struct Params { uint32_t hiveCanonicalBctTxidHeight; }; }
bool Decode(const CScript& script, int blockHeight, uint32_t boundary, HiveProofFields& result)
{
    CTransaction coinbase{{TxOut{script}}};
    const CTransaction* txCoinbase = &coinbase;
    const Consensus::Params consensusParams{boundary};
    const bool verbose{false};
''' + parse_fragment + signature_fragment + r'''
    result = {beeNonce, bctClaimedHeight, communityContrib, txidStr, {}};
    std::copy(messageSig.begin(), messageSig.end(), result.compact_signature.begin());
    return true;
}
} // namespace legacy_oracle

static std::vector<unsigned char> MakeScript(const std::string& txid, unsigned char flag)
{
    std::vector<unsigned char> script(144, 0);
    script[0] = 0x6a;
    script[1] = 0xbe;
    script[2] = 4;
    const uint32_t nonce{0x91abcdef};
    const uint32_t height{0x87654321};
    for (unsigned i = 0; i < 4; ++i) {
        script[3 + i] = static_cast<unsigned char>(nonce >> (8 * i));
        script[8 + i] = static_cast<unsigned char>(height >> (8 * i));
    }
    script[7] = 4;
    script[12] = flag;
    script[13] = 64;
    std::copy(txid.begin(), txid.end(), script.begin() + 14);
    script[78] = 65;
    for (unsigned i = 0; i < 65; ++i) script[79 + i] = static_cast<unsigned char>(i ^ 0xa5);
    return script;
}

static bool Check(const char* label, const std::vector<unsigned char>& script, uint32_t height,
                  uint32_t boundary, native_oracle::HiveProofNetwork network,
                  bool expected, const native_oracle::HiveProofFields* expected_fields)
{
    const auto native = native_oracle::DecodeHiveProofScript(script, height, network);
    native_oracle::HiveProofFields legacy_fields{};
    const bool legacy = legacy_oracle::Decode(script, static_cast<int>(height), boundary, legacy_fields);
    const bool values_match = !expected_fields ||
        (native && legacy_fields == *expected_fields && *native == *expected_fields);
    const bool passed = native.has_value() == legacy && legacy == expected && values_match;
    if (!passed) {
        std::fprintf(stderr, "FAIL proof decode differential: %s native=%d legacy=%d expected=%d\n",
                     label, native.has_value(), legacy, expected);
        return false;
    }
    std::printf("PASS official proof decode differential: %s\n", label);
    return true;
}

int main()
{
    using native_oracle::HiveProofFields;
    using native_oracle::HiveProofNetwork;
    const std::string id{"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"};
    const uint32_t nonce{0x91abcdef};
    const uint32_t bct_height{0x87654321};
    std::array<unsigned char, 65> signature{};
    for (unsigned i = 0; i < signature.size(); ++i) signature[i] = static_cast<unsigned char>(i ^ 0xa5);
    unsigned checks{0}, failures{0};
    const auto run = [&](const char* label, const std::vector<unsigned char>& script, uint32_t height,
                         uint32_t boundary, HiveProofNetwork network, bool expected,
                         const HiveProofFields* fields) {
        ++checks;
        failures += !Check(label, script, height, boundary, network, expected, fields);
    };
    const struct Network { const char* name; uint32_t boundary; HiveProofNetwork type; } networks[] = {
        {"mainnet", 4520000, HiveProofNetwork::MAINNET},
        {"testnet", 886290, HiveProofNetwork::TESTNET},
        {"regtest", 0, HiveProofNetwork::REGTEST},
    };
    for (const auto& net : networks) {
        auto base = MakeScript(id, 0x51);
        const HiveProofFields expected{nonce, bct_height, true, id, signature};
        const std::string canonical_label = std::string(net.name) + " canonical boundary";
        run(canonical_label.c_str(), base, net.boundary, net.boundary, net.type, true, &expected);
        auto noisy = base;
        for (const auto offset : {2, 7, 13, 78}) noisy[offset] = 0xff;
        noisy.push_back(0xee);
        const std::string noisy_label = std::string(net.name) + " ignored markers and trailing byte";
        run(noisy_label.c_str(), noisy, net.boundary, net.boundary, net.type, true, &expected);
        for (const unsigned char flag : {0, 1, 0x52, 0xff}) {
            auto without_contribution = MakeScript(id, flag);
            const HiveProofFields expected_false{nonce, bct_height, false, id, signature};
            const std::string flag_label = std::string(net.name) + " non-OP_TRUE contribution flag";
            run(flag_label.c_str(), without_contribution, net.boundary, net.boundary, net.type,
                true, &expected_false);
        }
        auto short_script = base;
        short_script.resize(143);
        const std::string short_label = std::string(net.name) + " 143-byte script rejected";
        run(short_label.c_str(), short_script, net.boundary, net.boundary, net.type, false, nullptr);
        auto bad_prefix = base;
        bad_prefix[1] = 0;
        const std::string prefix_label = std::string(net.name) + " bad prefix rejected";
        run(prefix_label.c_str(), bad_prefix, net.boundary, net.boundary, net.type, false, nullptr);
        auto upper = id;
        upper[10] = 'A';
        auto mixed_case = MakeScript(upper, 0x51);
        if (net.boundary > 0) {
            const HiveProofFields historical{nonce, bct_height, true, upper, signature};
            const std::string old_label = std::string(net.name) + " mixed-case pre-fork accepted";
            run(old_label.c_str(), mixed_case, net.boundary - 1, net.boundary, net.type, true, &historical);
        }
        const std::string fork_label = std::string(net.name) + " mixed-case at canonical fork rejected";
        run(fork_label.c_str(), mixed_case, net.boundary, net.boundary, net.type, false, nullptr);
        auto invalid_hex = id;
        invalid_hex[10] = 'g';
        auto invalid_case = MakeScript(invalid_hex, 0x51);
        if (net.boundary > 0) {
            const HiveProofFields historical{nonce, bct_height, true, invalid_hex, signature};
            const std::string old_label = std::string(net.name) + " non-hex pre-fork bytes preserved";
            run(old_label.c_str(), invalid_case, net.boundary - 1, net.boundary, net.type, true, &historical);
        }
        const std::string invalid_label = std::string(net.name) + " non-hex at canonical fork rejected";
        run(invalid_label.c_str(), invalid_case, net.boundary, net.boundary, net.type, false, nullptr);
    }
    std::printf("%u/%u official/native Hive proof decode rows matched\n", checks - failures, checks);
    return failures != 0;
}
'''
    code = harness + native_constants + native_suffix
    harness_path = output / 'legacy_hive_proof_decode_oracle.cpp'
    harness_path.write_text(code)
    executable = output / 'legacy_hive_proof_decode_oracle'
    legacy_src = Path(repo) / 'src'
    endian_config = ['-DHAVE_ENDIAN_H=1'] + [f'-DHAVE_DECL_{name}=1' for name in (
        'HTOBE16', 'HTOLE16', 'BE16TOH', 'LE16TOH', 'HTOBE32', 'HTOLE32',
        'BE32TOH', 'LE32TOH', 'HTOBE64', 'HTOLE64', 'BE64TOH', 'LE64TOH')]
    subprocess.run([os.environ.get('CXX', 'g++'), '-std=c++20', '-O2', *endian_config,
                    '-I', str(legacy_src), '-I', str(SRC), str(harness_path),
                    str(legacy_src / 'uint256.cpp'),
                    '-o', str(executable)], check=True)
    print(subprocess.check_output([str(executable)], text=True), end='')


def run_legacy_challenge_hash_oracle(repo, output):
    pow_source = source(repo, 'pow.cpp')
    validation = source(repo, 'validation.cpp')
    serialize = source(repo, 'serialize.h')
    assert 'CHashWriter ss(SER_GETHASH, 0);' in pow_source
    assert 'ss << deterministicRandString;' in pow_source
    assert 'uint256 mhash = ss.GetHash();' in pow_source
    assert 'int heights[] = { 0, 13, 173, 471, 1363, 12103 };' in validation
    assert 'deterministicRandString += pindexPrev->phashBlock->GetHex();' in validation
    assert 'WriteCompactSize(os, str.size());' in serialize
    assert 'os.write((char*)str.data(), str.size() * sizeof(C));' in serialize

    head = subprocess.check_output(['git', '-C', repo, 'rev-parse', 'HEAD'], text=True).strip()
    assert head == PIN, f'legacy checkout is {head}, expected pinned {PIN}'
    challenge_source = (SRC / 'test/maza_hive_challenge_tests.cpp').read_text()
    match = re.search(r'const std::string pinned_branch\s*=\s*((?:"[0-9a-f]+"\s*)+);', challenge_source)
    assert match, 'pinned Hive ancestry challenge not found'
    challenge = ''.join(re.findall(r'"([0-9a-f]+)"', match.group(1)))
    assert len(challenge) == 320, f'pinned challenge length is {len(challenge)}, expected 320'

    harness = r'''#include <hash.h>
#include <serialize.h>
#include <cstdio>
#include <string>
int main()
{
    const std::string challenge = "@CHALLENGE@";
    CHashWriter writer(SER_GETHASH, 0);
    writer << challenge;
    std::printf("%s\n", writer.GetHash().GetHex().c_str());
}
'''.replace('@CHALLENGE@', challenge)
    harness_path = output / 'legacy_hive_challenge_hash_oracle.cpp'
    harness_path.write_text(harness)
    executable = output / 'legacy_hive_challenge_hash_oracle'
    legacy_src = Path(repo) / 'src'
    endian_config = ['-DHAVE_ENDIAN_H=1'] + [f'-DHAVE_DECL_{name}=1' for name in (
        'HTOBE16', 'HTOLE16', 'BE16TOH', 'LE16TOH', 'HTOBE32', 'HTOLE32',
        'BE32TOH', 'LE32TOH', 'HTOBE64', 'HTOLE64', 'BE64TOH', 'LE64TOH')]
    units = [str(legacy_src / name) for name in (
        'crypto/sha256.cpp', 'uint256.cpp', 'utilstrencodings.cpp')]
    subprocess.run([os.environ.get('CXX', 'g++'), '-std=c++14', '-O2',
                    '-ffunction-sections', '-fdata-sections', *endian_config,
                    '-I', str(legacy_src), str(harness_path), *units,
                    '-Wl,--gc-sections', '-o', str(executable)], check=True)
    actual = subprocess.check_output([str(executable)], text=True).strip()
    expected = 'a70576734f150339bc4febfa1e41ae4289b7ab1717641fde01bff4be5672d706'
    assert actual == expected, f'official challenge digest {actual}, expected {expected}'
    assert bytes.fromhex(actual)[::-1].hex() == (
        '06d77256bef4bf01de1f641717abb78942ae411efaeb4fbc3903154f737605a7')
    print(f'1 official CheckHiveProof challenge-hash row matched: {actual}')


def run_legacy_challenge_ancestry_oracle(repo, output):
    validation = source(repo, 'validation.cpp')
    start = validation.index('std::string GetDeterministicRandString(')
    end = validation.index('\n}', start) + 2
    legacy = validation[start:end].replace(
        'std::string GetDeterministicRandString(',
        'std::string LegacyGetDeterministicRandString(', 1)
    assert 'int heights[] = { 0, 13, 173, 471, 1363, 12103 };' in legacy
    assert 'deterministicRandString += pindexPrev->phashBlock->GetHex();' in legacy
    head = subprocess.check_output(['git', '-C', repo, 'rev-parse', 'HEAD'], text=True).strip()
    assert head == PIN, f'legacy checkout is {head}, expected pinned {PIN}'

    native_header = (SRC / 'consensus/maza_hive_challenge.h').read_text()
    native_start = native_header.index('inline std::optional<std::string> HiveChallenge(')
    native_end = native_header.index('\n}', native_start) + 2
    native = native_header[native_start:native_end]
    harness = r'''#include <cassert>
#include <iomanip>
#include <iostream>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

struct Hash {
    std::string text;
    std::string GetHex() const { return text; }
};
struct CBlockIndex {
    int nHeight{};
    CBlockIndex* pprev{};
    Hash* phashBlock{};
    Hash GetBlockHash() const { return *phashBlock; }
};
namespace maza {
@NATIVE@
}
@LEGACY@

std::string HashText(int height, bool fork)
{
    const unsigned value{static_cast<unsigned>(height) + (fork ? 0xabc000U : 0xdef000U)};
    std::ostringstream text;
    text << std::hex << std::setw(64) << std::setfill('0') << value;
    return text.str();
}

int main()
{
    constexpr int DEPTH{12105};
    constexpr int FORK{200};
    std::vector<CBlockIndex> chain(DEPTH), branch(DEPTH);
    std::vector<Hash> hashes(DEPTH), fork_hashes(DEPTH);
    for (int height = 0; height < DEPTH; ++height) {
        hashes[height].text = HashText(height, false);
        chain[height].nHeight = height;
        chain[height].pprev = height ? &chain[height - 1] : nullptr;
        chain[height].phashBlock = &hashes[height];
        if (height >= FORK) {
            fork_hashes[height].text = HashText(height, true);
            branch[height].nHeight = height;
            branch[height].pprev = height == FORK ? &chain[height - 1] : &branch[height - 1];
            branch[height].phashBlock = &fork_hashes[height];
        }
    }

    const int heights[]{0, 1, 12, 13, 14, 172, 173, 174, 199, 200, 201,
                        470, 471, 472, 1362, 1363, 1364, 12102, 12103, 12104};
    int rows{0};
    const auto compare = [&](const CBlockIndex& tip, const char* branch_name) {
        const auto native = maza::HiveChallenge(tip);
        const auto legacy = LegacyGetDeterministicRandString(&tip);
        if (!native || *native != legacy) {
            std::cerr << "challenge mismatch at parent " << tip.nHeight << " on "
                      << branch_name << " branch\n";
            return false;
        }
        ++rows;
        return true;
    };
    for (const int height : heights) {
        if (!compare(chain[height], "main")) return 1;
        if (height >= FORK && !compare(branch[height], "fork")) return 1;
    }
    std::cout << rows << " pinned official GetDeterministicRandString rows matched port HiveChallenge\n";
    return 0;
}
'''.replace('@NATIVE@', native).replace('@LEGACY@', legacy)
    harness_path = output / 'legacy_hive_challenge_ancestry_oracle.cpp'
    harness_path.write_text(harness)
    executable = output / 'legacy_hive_challenge_ancestry_oracle'
    subprocess.run([os.environ.get('CXX', 'g++'), '-std=c++20', '-O2',
                    str(harness_path), '-o', str(executable)], check=True)
    print(subprocess.check_output([str(executable)], text=True), end='')


def run_legacy_honey_payout_value_oracle(repo):
    pow_source = source(repo, 'pow.cpp')
    proof_start = pow_source.index('bool CheckHiveProof(')
    proof_end = pow_source.index('\n}', proof_start) + 2
    proof = pow_source[proof_start:proof_end]
    assert 'ExtractDestination(txCoinbase->vout[1].scriptPubKey, honeyDestination)' in proof
    assert 'const CKeyID *keyID = boost::get<CKeyID>(&honeyDestination);' in proof
    assert 'if (!keyID)' in proof
    assert 'pubkey.GetID() != *keyID' in proof
    port_binding = (SRC / 'consensus/maza_hive_binding.h').read_text()
    assert 'inline bool IsLegacyHiveKeyDestination(' in port_binding
    assert 'std::holds_alternative<PKHash>(destination)' in port_binding
    assert 'PayoutKey(payout, payout_key) != Binding::ACCEPT' in port_binding
    assert 'PayoutKey(honey_script, bct_key) != Binding::ACCEPT' in port_binding
    assert 'payout_key == bct_key' in port_binding
    assert port_binding.index('PayoutKey(honey_script, bct_key)') < port_binding.index('if (payout == honey_script) return true;')
    assert 'if (honeyDestination != honeyDestinationBCT)' in proof
    assert 'txCoinbase->vout[1].nValue' not in proof
    assert 'uint32_t beeNonce = ReadLE32(&txCoinbase->vout[0].scriptPubKey[3]);' in proof
    assert 'beeHash >= beeHashTarget' in proof
    target_line = 'beeHashTarget.SetCompact(GetNextHiveWorkRequired(pindexPrev, consensusParams));'
    if target_line not in proof:
        raise ValueError('pinned CheckHiveProof no longer derives bee target from candidate parent')
    port_gate = (SRC / 'consensus/maza_hive_block_gate.h').read_text()
    if 'block.nBits != maza::GetNextHiveWorkRequiredSMA(&parent, params.sma, params.first_active_parent_height)' not in port_gate:
        raise ValueError('port live gate no longer enforces candidate-parent Hive difficulty')
    gate_tests = (SRC / 'test/maza_hive_block_gate_tests.cpp').read_text()
    if 'check("modified compact target fails the SMA equality"' not in gate_tests:
        raise ValueError('missing Hive candidate difficulty mismatch regression')
    wallet_tests = (SRC / 'wallet/test/wallet_tests.cpp').read_text()
    for marker in (
        'CBlock wrong_hive_target_block{template_result->block};',
        'wrong_hive_target_block.nBits ^= 1;',
        'BeeKeeper altered Hive target TestBlockValidity state:',
        'wrong_hive_target_state.GetRejectReason(), "bad-diffbits"',
        'incorrect proof of work',
    ):
        if marker not in wallet_tests:
            raise ValueError(f'missing integrated wrong-Hive-target regression: {marker}')
    if not re.search(r'TestBlockValidity\(\s*chainstate,\s*wrong_hive_target_block,', wallet_tests):
        raise ValueError('wrong-Hive-target control does not reach ConnectBlock validation')
    for marker in (
        'BlockValidationState follower_bct_process_state',
        'std::make_shared<const CBlock>(follower_bct_block)',
        'follower_bct_process_state.GetRejectReason(), "bad-hive-proof"',
        'LookupBlockIndex(follower_bct_block.GetHash())',
        '(follower_bct_index->nStatus & BLOCK_HAVE_DATA) == 0',
        '(follower_bct_index->nStatus & BLOCK_FAILED_VALID) != 0',
        'follower_bct_index->nTx, 0U',
        'chainstate.m_chain.Tip()->GetBlockHash() == tip_before_follower_bct',
    ):
        if marker not in wallet_tests:
            raise ValueError(f'missing integrated follower-BCT admission regression: {marker}')
    if not re.search(r'ProcessNewBlock\(\s*std::make_shared<const CBlock>\(follower_bct_block\)', wallet_tests):
        raise ValueError('follower-BCT regression does not exercise normal block admission')
    for marker in (
        'CBlockIndex header_ahead;',
        'header_ahead.pprev = active_tip_before_header_gate;',
        'header_ahead.nHeight = active_tip_before_header_gate->nHeight + 1;',
        'm_node.chainman->m_best_header = &header_ahead',
        'wallet->ProcessHiveBlock(',
        'BeeKeeper production header-lag gate state:',
        'header_gate_state.IsValid()',
        'm_node.chainman->m_best_header == original_best_header',
    ):
        if marker not in wallet_tests:
            raise ValueError(f'missing production BeeKeeper header-lag regression: {marker}')
    worker_source = (SRC / 'node/maza_hive_beekeeper.cpp').read_text()
    state_source = (SRC / 'consensus/maza_hive_beekeeper.h').read_text()
    if 'static bool HeadersSynchronized(int tip_height, int best_header_height,' not in state_source:
        raise ValueError('shared BeeKeeper header-synchronization predicate is missing')
    initial_gate = worker_source.index(
        'if (maza::BeeKeeperWakeState::HeadersSynchronized(')
    for operation in ('MazaMinotaurXStateAfter(', 'maza::HiveChallenge(*tip)',
                      'maza::GetNextHiveWorkRequiredSMA('):
        if initial_gate > worker_source.index(operation):
            raise ValueError(f'BeeKeeper prepares Hive work before the sync gate: {operation}')
    early_return = worker_source.index(
        'if (!maza::BeeKeeperWakeState::HeadersSynchronized(')
    for operation in ('wake_state->ShouldAttempt(', 'maza::SolveHiveBeesThreaded('):
        if early_return > worker_source.index(operation):
            raise ValueError(f'BeeKeeper starts work before the sync-gate return: {operation}')
    print('Pinned parent-derived Hive target is paired with live-gate SMA equality and altered-target rejection regression')
    print('Pinned follower-BCT admission regression requires rejection before block-body storage and no active-tip change')
    assert 'if (bctFoundHeight != bctClaimedHeight)' in proof
    assert 'if (beeNonce >= beeCount)' in proof
    standard_source = source(repo, 'script/standard.cpp')
    extract_start = standard_source.index('bool ExtractDestination(')
    extract_end = standard_source.index('\n}', extract_start) + 2
    extract_destination = standard_source[extract_start:extract_end]
    assert 'if (whichType == TX_PUBKEY)' in extract_destination
    assert 'addressRet = pubKey.GetID();' in extract_destination
    assert 'addressRet = CKeyID(uint160(vSolutions[0]));' in extract_destination

    tx_verify = source(repo, 'consensus/tx_verify.cpp')
    tx_start = tx_verify.index('bool CheckTransaction(')
    tx_end = tx_verify.index('\nbool Consensus::CheckTxInputs', tx_start)
    tx_check = tx_verify[tx_start:tx_end]
    assert 'if (txout.nValue < 0)' in tx_check
    assert 'if (txout.nValue > MAX_MONEY)' in tx_check
    assert 'txout.nValue <= 0' not in tx_check
    print('2 official CheckHiveProof destination rows matched: CKeyID-only honey binding and zero-value payout; CheckTransaction rejects negative, not zero, outputs')

    # The legacy active-view lookup is specifically COutPoint(txid, 0), while
    # contribution output one is consulted only when the proof flag is set.
    # Keep this source contract paired with the live port boundary below.
    lookup_source = proof[proof.index('COutPoint outBeeCreation'):proof.index('if (communityContrib)', proof.index('COutPoint outBeeCreation'))]
    assert 'COutPoint outBeeCreation(uint256S(txidStr), 0);' in lookup_source
    assert 'pcoinsTip->GetCoin(outBeeCreation, coin)' in lookup_source
    assert 'bct->vout[0].nValue' in lookup_source
    assert 'bct->vout[0].scriptPubKey' in lookup_source
    contribution_source = proof[proof.index('if (communityContrib)'):proof.index('// Check bee maturity')]
    assert 'COutPoint outCommFund(uint256S(txidStr), 1);' in proof
    assert 'pcoinsTip->GetCoin(outCommFund, coin)' in contribution_source
    assert 'bct->vout[1].scriptPubKey != scriptPubKeyCF' in contribution_source
    assert 'donationAmount = bct->vout[1].nValue;' in contribution_source
    # Verify the production gate consumes only those canonical indexes and
    # fails closed for unavailable/spent outputs; it cannot fall through to
    # a later matching output.
    port_validation = (SRC / 'validation.cpp').read_text()
    lookup_header = (SRC / 'consensus/maza_hive_bct_lookup.h').read_text()
    live_gate = port_validation[port_validation.index('static bool CheckLiveHiveGate'):]
    block_reader_start = port_validation.index('maza::DiskBlock ReadLiveHiveBctBlock(')
    block_reader_end = port_validation.index('static bool CheckLiveHiveGate', block_reader_start)
    block_reader = port_validation[block_reader_start:block_reader_end]
    pruned_check = block_reader.find('blockman.IsBlockPruned(index)')
    pruned_status = block_reader.find('result.status = maza::DiskStatus::PRUNED', pruned_check)
    disk_read = block_reader.find('blockman.ReadBlock(disk_block, index)', pruned_status)
    if min(pruned_check, pruned_status, disk_read) < 0:
        raise ValueError('live Hive gate must classify pruned history before attempting block I/O')
    if 'read_active(request.txid, BCT_OUTPUT_INDEX)' not in lookup_header:
        raise ValueError('live Hive lookup no longer reads canonical BCT output zero')
    if 'read_active(request.txid, 1)' not in lookup_header:
        raise ValueError('live Hive lookup no longer reads contribution output one')
    if 'if (!coin || coin->IsSpent()) return std::nullopt;' not in port_validation:
        raise ValueError('live Hive gate no longer fails closed for missing/spent BCT outputs')
    if 'for (unsigned int out' in port_validation[port_validation.index('static bool CheckLiveHiveGate'):port_validation.index('static bool CheckLiveHiveGate') + 12000]:
        raise ValueError('live Hive gate must not scan alternative BCT outputs')
    print('Pinned BCT lookup contract matched: active vout 0, conditional contribution vout 1, no output scan')

    if 'if (txCoinbase->vout[0].scriptPubKey.size() < 144)' not in proof:
        raise ValueError('pinned CheckHiveProof minimum proof-script length changed')
    wallet_tests = (SRC / 'wallet/test/wallet_tests.cpp').read_text()
    for marker in (
        'short_hive_proof_script.resize(143);',
        'BeeKeeper 143-byte Hive proof TestBlockValidity state:',
        'BOOST_CHECK_EQUAL(short_proof_connect_state.GetRejectReason(), "bad-hive-proof");',
        'BeeKeeper 143-byte Hive proof ProcessNewBlock state:',
        'BOOST_CHECK(!short_proof_accepted);',
        'BOOST_CHECK(!short_proof_new_block);',
        'BOOST_CHECK_EQUAL(short_proof_process_state.GetRejectReason(), "bad-hive-proof");',
        'BOOST_REQUIRE(short_proof_index);',
        'BOOST_CHECK((short_proof_index->nStatus & BLOCK_HAVE_DATA) == 0);',
        'BOOST_CHECK_EQUAL(short_proof_index->nTx, 0U);',
        'BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() == tip_before_short_proof);',
    ):
        if marker not in wallet_tests:
            raise ValueError(f'missing integrated short Hive proof regression: {marker}')
    if not re.search(r'TestBlockValidity\(\s*chainstate,\s*short_hive_proof_block,', wallet_tests):
        raise ValueError('143-byte Hive proof does not exercise TestBlockValidity')
    if not re.search(r'ProcessNewBlock\(\s*std::make_shared<const CBlock>\(short_hive_proof_block\)', wallet_tests):
        raise ValueError('143-byte Hive proof does not exercise ProcessNewBlock')
    print('Pinned 144-byte Hive proof-script boundary requires integrated 143-byte ConnectBlock and ProcessNewBlock rejection controls')

    if 'scriptPubKey[0] != OP_RETURN || txCoinbase->vout[0].scriptPubKey[1] != OP_BEE' not in proof:
        raise ValueError('pinned CheckHiveProof OP_RETURN OP_BEE prefix check changed')
    if 'scriptPubKey[79], &txCoinbase->vout[0].scriptPubKey[79 + 65]' not in proof:
        raise ValueError('pinned CheckHiveProof compact-signature byte range changed')
    if 'if (!pubkey.RecoverCompact(mhash, messageSig))' not in proof:
        raise ValueError('pinned CheckHiveProof compact-signature recovery gate changed')
    if 'if (pubkey.GetID() != *keyID)' not in proof:
        raise ValueError('pinned CheckHiveProof honey-key binding check changed')
    legacy_script_header = source(repo, 'script/script.h')
    if 'OP_BEE = 0xbe' not in legacy_script_header:
        raise ValueError('pinned OP_BEE byte value changed')
    for marker in (
        'invalid_prefix_script[1] = OP_0;',
        'IsMazaHiveBlock(invalid_prefix_hive_block, m_node.chainman->GetConsensus())',
        'BeeKeeper bad-prefix Hive proof TestBlockValidity state:',
        'BOOST_CHECK_EQUAL(invalid_prefix_connect_state.GetRejectReason(), "bad-hive-proof");',
        'BeeKeeper bad-prefix Hive proof ProcessNewBlock state:',
        'BOOST_CHECK(!invalid_prefix_accepted);',
        'BOOST_CHECK(!invalid_prefix_new_block);',
        'BOOST_CHECK_EQUAL(invalid_prefix_process_state.GetRejectReason(), "bad-hive-proof");',
        'BOOST_CHECK((invalid_prefix_index->nStatus & BLOCK_HAVE_DATA) == 0);',
        'BOOST_CHECK_EQUAL(invalid_prefix_index->nTx, 0U);',
        'BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() == tip_before_invalid_prefix);',
    ):
        if marker not in wallet_tests:
            raise ValueError(f'missing integrated OP_BEE prefix regression: {marker}')
    if not re.search(r'TestBlockValidity\(\s*chainstate,\s*invalid_prefix_hive_block,', wallet_tests):
        raise ValueError('bad-prefix Hive proof does not exercise TestBlockValidity')
    if not re.search(r'ProcessNewBlock\(\s*std::make_shared<const CBlock>\(invalid_prefix_hive_block\)', wallet_tests):
        raise ValueError('bad-prefix Hive proof does not exercise ProcessNewBlock')
    print('Pinned OP_RETURN OP_BEE prefix gate requires integrated malformed-prefix ConnectBlock and ProcessNewBlock rejection controls')

    for marker in (
        'invalid_return_script[0] = OP_0;',
        'BOOST_REQUIRE_EQUAL(invalid_return_script[1], 0xbe);',
        'IsMazaHiveBlock(invalid_return_hive_block, m_node.chainman->GetConsensus())',
        'BeeKeeper bad-return Hive proof TestBlockValidity state:',
        'BOOST_CHECK_EQUAL(invalid_return_connect_state.GetRejectReason(), "bad-hive-proof");',
        'BeeKeeper bad-return Hive proof ProcessNewBlock state:',
        'BOOST_CHECK(!invalid_return_accepted);',
        'BOOST_CHECK(!invalid_return_new_block);',
        'BOOST_CHECK_EQUAL(invalid_return_process_state.GetRejectReason(), "bad-hive-proof");',
        'BOOST_CHECK((invalid_return_index->nStatus & BLOCK_HAVE_DATA) == 0);',
        'BOOST_CHECK_EQUAL(invalid_return_index->nTx, 0U);',
        'BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() == tip_before_invalid_return);',
    ):
        if marker not in wallet_tests:
            raise ValueError(f'missing integrated OP_RETURN prefix regression: {marker}')
    if not re.search(r'TestBlockValidity\(\s*chainstate,\s*invalid_return_hive_block,', wallet_tests):
        raise ValueError('bad-OP_RETURN Hive proof does not exercise TestBlockValidity')
    if not re.search(r'ProcessNewBlock\(\s*std::make_shared<const CBlock>\(invalid_return_hive_block\)', wallet_tests):
        raise ValueError('bad-OP_RETURN Hive proof does not exercise ProcessNewBlock')
    print('Pinned OP_RETURN OP_BEE prefix gate requires integrated bad-OP_RETURN ConnectBlock and ProcessNewBlock rejection controls')

    for marker in (
        'invalid_signature_script[143] ^= 0x01;',
        'BOOST_CHECK_NE(maza::CheckBinding(*payout_script, maza::ChallengeHash(*challenge),',
        'BeeKeeper invalid-signature Hive proof TestBlockValidity state:',
        'BOOST_CHECK_EQUAL(invalid_signature_connect_state.GetRejectReason(), "bad-hive-proof");',
        'BeeKeeper invalid-signature Hive proof ProcessNewBlock state:',
        'BOOST_CHECK(!invalid_signature_accepted);',
        'BOOST_CHECK(!invalid_signature_new_block);',
        'BOOST_CHECK_EQUAL(invalid_signature_process_state.GetRejectReason(), "bad-hive-proof");',
        'BOOST_CHECK((invalid_signature_index->nStatus & BLOCK_HAVE_DATA) == 0);',
        'BOOST_CHECK_EQUAL(invalid_signature_index->nTx, 0U);',
        'BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() == tip_before_invalid_signature);',
    ):
        if marker not in wallet_tests:
            raise ValueError(f'missing integrated compact-signature recovery regression: {marker}')
    if not re.search(r'IsMazaHiveBlock\(invalid_signature_hive_block,\s*m_node\.chainman->GetConsensus\(\)\)', wallet_tests):
        raise ValueError('invalid-signature candidate does not remain classified as a Hive block')
    if not re.search(r'TestBlockValidity\(\s*chainstate,\s*invalid_signature_hive_block,', wallet_tests):
        raise ValueError('invalid-signature Hive proof does not exercise TestBlockValidity')
    if not re.search(r'ProcessNewBlock\(\s*std::make_shared<const CBlock>\(invalid_signature_hive_block\)', wallet_tests):
        raise ValueError('invalid-signature Hive proof does not exercise ProcessNewBlock')
    print('Pinned compact-signature recovery gate requires integrated TestBlockValidity and ProcessNewBlock rejection controls')

    for marker in (
        'wrong_key_payout[3] ^= 0x01;',
        'BOOST_REQUIRE_EQUAL(Solver(wrong_key_payout, wrong_key_solutions), TxoutType::PUBKEYHASH);',
        'BeeKeeper wrong-key Hive proof TestBlockValidity state:',
        'BOOST_CHECK_EQUAL(wrong_key_connect_state.GetRejectReason(), "bad-hive-proof");',
        'BeeKeeper wrong-key Hive proof ProcessNewBlock state:',
        'BOOST_CHECK(!wrong_key_accepted);',
        'BOOST_CHECK(!wrong_key_new_block);',
        'BOOST_CHECK_EQUAL(wrong_key_process_state.GetRejectReason(), "bad-hive-proof");',
        'BOOST_CHECK((wrong_key_index->nStatus & BLOCK_HAVE_DATA) == 0);',
        'BOOST_CHECK_EQUAL(wrong_key_index->nTx, 0U);',
        'BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() == tip_before_wrong_key);',
    ):
        if marker not in wallet_tests:
            raise ValueError(f'missing integrated honey-key mismatch regression: {marker}')
    if not re.search(r'CheckBinding\(\s*wrong_key_payout,\s*maza::ChallengeHash\(\*challenge\),\s*compact_signature\),\s*maza::Binding::KEY_MISMATCH', wallet_tests):
        raise ValueError('wrong-key Hive candidate does not have valid-signature key-mismatch control')
    if not re.search(r'IsMazaHiveBlock\(wrong_key_hive_block,\s*m_node\.chainman->GetConsensus\(\)\)', wallet_tests):
        raise ValueError('wrong-key candidate does not remain classified as a Hive block')
    if not re.search(r'TestBlockValidity\(\s*chainstate,\s*wrong_key_hive_block,', wallet_tests):
        raise ValueError('wrong-key Hive proof does not exercise TestBlockValidity')
    if not re.search(r'ProcessNewBlock\(\s*std::make_shared<const CBlock>\(wrong_key_hive_block\)', wallet_tests):
        raise ValueError('wrong-key Hive proof does not exercise ProcessNewBlock')
    print('Pinned honey-key equality requires integrated valid-signature wrong-key rejection controls')

    if 'const CKeyID *keyID = boost::get<CKeyID>(&honeyDestination);' not in proof:
        raise ValueError('pinned CheckHiveProof CKeyID-only honey destination gate changed')
    for marker in (
        'const auto p2sh_hash{Hash160(*payout_script)};',
        'P2SH Hive proof TestBlockValidity state:',
        'BOOST_CHECK_EQUAL(p2sh_connect_state.GetRejectReason(), "bad-hive-proof");',
        'P2SH Hive proof ProcessNewBlock state:',
        'BOOST_CHECK(!p2sh_accepted);',
        'BOOST_CHECK(!p2sh_new_block);',
        'BOOST_CHECK_EQUAL(p2sh_process_state.GetRejectReason(), "bad-hive-proof");',
        'BOOST_CHECK((p2sh_index->nStatus & BLOCK_HAVE_DATA) == 0);',
        'BOOST_CHECK_EQUAL(p2sh_index->nTx, 0U);',
        'BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() == tip_before_p2sh);',
    ):
        if marker not in wallet_tests:
            raise ValueError(f'missing integrated P2SH honey-destination regression: {marker}')
    if 'BOOST_REQUIRE_EQUAL(Solver(p2sh_payout, p2sh_solutions), TxoutType::SCRIPTHASH);' not in wallet_tests:
        raise ValueError('integrated wrong-class payout is not P2SH')
    if not re.search(r'CheckBinding\(\s*p2sh_payout,\s*maza::ChallengeHash\(\*challenge\),\s*compact_signature\),\s*maza::Binding::NOT_KEY_ID', wallet_tests):
        raise ValueError('integrated P2SH payout does not reach the CKeyID-only binding result')
    if not re.search(r'IsMazaHiveBlock\(p2sh_hive_block,\s*m_node\.chainman->GetConsensus\(\)\)', wallet_tests):
        raise ValueError('P2SH candidate does not remain classified as a Hive block')
    if not re.search(r'TestBlockValidity\(\s*chainstate,\s*p2sh_hive_block,', wallet_tests):
        raise ValueError('P2SH Hive candidate does not exercise TestBlockValidity')
    if not re.search(r'ProcessNewBlock\(\s*std::make_shared<const CBlock>\(p2sh_hive_block\)', wallet_tests):
        raise ValueError('P2SH Hive candidate does not exercise ProcessNewBlock')
    print('Pinned CKeyID-only honey gate requires integrated P2SH TestBlockValidity and ProcessNewBlock rejection controls')

    for marker in (
        'std::vector<unsigned char> witness_key_hash(payout_script->begin() + 3, payout_script->begin() + 23);',
        'witness_payout << OP_0 << witness_key_hash;',
        'BOOST_REQUIRE_EQUAL(Solver(witness_payout, witness_solutions), TxoutType::WITNESS_V0_KEYHASH);',
        'native-witness Hive proof TestBlockValidity state:',
        'BOOST_CHECK_EQUAL(witness_connect_state.GetRejectReason(), "bad-hive-proof");',
        'native-witness Hive proof ProcessNewBlock state:',
        'BOOST_CHECK(!witness_accepted);',
        'BOOST_CHECK(!witness_new_block);',
        'BOOST_CHECK_EQUAL(witness_process_state.GetRejectReason(), "bad-hive-proof");',
        'BOOST_CHECK((witness_index->nStatus & BLOCK_HAVE_DATA) == 0);',
        'BOOST_CHECK_EQUAL(witness_index->nTx, 0U);',
        'BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() == tip_before_witness);',
    ):
        if marker not in wallet_tests:
            raise ValueError(f'missing integrated native-witness honey-destination regression: {marker}')
    if not re.search(r'CheckBinding\(\s*witness_payout,\s*maza::ChallengeHash\(\*challenge\),\s*compact_signature\),\s*maza::Binding::NOT_KEY_ID', wallet_tests):
        raise ValueError('native-witness payout does not reach the CKeyID-only binding result')
    if not re.search(r'IsMazaHiveBlock\(witness_hive_block,\s*m_node\.chainman->GetConsensus\(\)\)', wallet_tests):
        raise ValueError('native-witness candidate does not remain classified as a Hive block')
    if not re.search(r'TestBlockValidity\(\s*chainstate,\s*witness_hive_block,', wallet_tests):
        raise ValueError('native-witness Hive candidate does not exercise TestBlockValidity')
    if not re.search(r'ProcessNewBlock\(\s*std::make_shared<const CBlock>\(witness_hive_block\)', wallet_tests):
        raise ValueError('native-witness Hive candidate does not exercise ProcessNewBlock')
    print('Pinned CKeyID-only honey gate requires integrated native-witness TestBlockValidity and ProcessNewBlock rejection controls')

    for marker in (
        'const auto wrapped_witness_hash{Hash160(witness_payout)};',
        'wrapped_witness_payout << OP_HASH160 << wrapped_witness_hash << OP_EQUAL;',
        'BOOST_REQUIRE_EQUAL(Solver(wrapped_witness_payout, wrapped_witness_solutions), TxoutType::SCRIPTHASH);',
        'wrapped-witness Hive proof TestBlockValidity state:',
        'BOOST_CHECK_EQUAL(wrapped_witness_connect_state.GetRejectReason(), "bad-hive-proof");',
        'wrapped-witness Hive proof ProcessNewBlock state:',
        'BOOST_CHECK(!wrapped_witness_accepted);',
        'BOOST_CHECK(!wrapped_witness_new_block);',
        'BOOST_CHECK_EQUAL(wrapped_witness_process_state.GetRejectReason(), "bad-hive-proof");',
        'BOOST_CHECK((wrapped_witness_index->nStatus & BLOCK_HAVE_DATA) == 0);',
        'BOOST_CHECK_EQUAL(wrapped_witness_index->nTx, 0U);',
        'BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() == tip_before_wrapped_witness);',
    ):
        if marker not in wallet_tests:
            raise ValueError(f'missing integrated wrapped-witness honey-destination regression: {marker}')
    if not re.search(r'Solver\(witness_payout,\s*witness_solutions\),\s*TxoutType::WITNESS_V0_KEYHASH', wallet_tests):
        raise ValueError('wrapped native-witness redeem script is not P2WPKH')
    if not re.search(r'CheckBinding\(\s*wrapped_witness_payout,\s*maza::ChallengeHash\(\*challenge\),\s*compact_signature\),\s*maza::Binding::NOT_KEY_ID', wallet_tests):
        raise ValueError('wrapped-witness payout does not reach the CKeyID-only binding result')
    if not re.search(r'IsMazaHiveBlock\(wrapped_witness_hive_block,\s*m_node\.chainman->GetConsensus\(\)\)', wallet_tests):
        raise ValueError('wrapped-witness candidate does not remain classified as a Hive block')
    if not re.search(r'TestBlockValidity\(\s*chainstate,\s*wrapped_witness_hive_block,', wallet_tests):
        raise ValueError('wrapped-witness Hive candidate does not exercise TestBlockValidity')
    if not re.search(r'ProcessNewBlock\(\s*std::make_shared<const CBlock>\(wrapped_witness_hive_block\)', wallet_tests):
        raise ValueError('wrapped-witness Hive candidate does not exercise ProcessNewBlock')
    print('Pinned CKeyID-only honey gate requires integrated P2SH-wrapped P2WPKH TestBlockValidity and ProcessNewBlock rejection controls')

    for marker in (
        'CScript p2pk_payout{GetScriptForRawPubKey(recovered_honey_key)};',
        'BOOST_REQUIRE_EQUAL(Solver(p2pk_payout, p2pk_solutions), TxoutType::PUBKEY);',
        'P2PK Hive proof TestBlockValidity state:',
        'BOOST_CHECK(p2pk_connect_state.IsValid());',
        'P2PK Hive proof ProcessNewBlock state:',
        'BOOST_CHECK(p2pk_accepted);',
        'BOOST_CHECK(p2pk_new_block);',
        'BOOST_CHECK(p2pk_process_state.IsValid());',
        'BOOST_CHECK((p2pk_index->nStatus & BLOCK_HAVE_DATA) != 0);',
        'BOOST_CHECK_EQUAL(p2pk_index->nTx, p2pk_hive_block.vtx.size());',
        'BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() == tip_before_p2pk);',
    ):
        if marker not in wallet_tests:
            raise ValueError(f'missing integrated P2PK honey-payout acceptance regression: {marker}')
    if not re.search(r'BOOST_REQUIRE\(recovered_honey_key\.RecoverCompact\(\s*maza::ChallengeHash\(\*challenge\),\s*compact_signature\)\);', wallet_tests):
        raise ValueError('P2PK candidate does not recover the signer from the valid compact signature')
    if not re.search(r'CheckBinding\(\s*p2pk_payout,\s*maza::ChallengeHash\(\*challenge\),\s*compact_signature\),\s*maza::Binding::ACCEPT', wallet_tests):
        raise ValueError('P2PK candidate does not bind the valid compact signature to its CKeyID')
    if not re.search(r'MatchesBctHoney\(\s*p2pk_payout,\s*persisted_bct_output->scriptPubKey,\s*creation_script\)', wallet_tests):
        raise ValueError('P2PK payout does not match the persisted BCT honey key')
    if not re.search(r'TestBlockValidity\(\s*chainstate,\s*p2pk_hive_block,', wallet_tests):
        raise ValueError('P2PK Hive candidate does not exercise TestBlockValidity')
    if not re.search(r'ProcessNewBlock\(\s*std::make_shared<const CBlock>\(p2pk_hive_block\)', wallet_tests):
        raise ValueError('P2PK Hive candidate does not exercise ProcessNewBlock')
    print('Pinned P2PK-to-CKeyID mapping requires integrated valid TestBlockValidity and ProcessNewBlock acceptance controls')

    for marker in (
        'BOOST_CHECK(decoded_proof->community_contribution);',
        'BOOST_CHECK(preflight_state.IsValid());',
        'const auto tip_before_template{chainstate.m_chain.Tip()->GetBlockHash()};',
        'BeeKeeper wallet P2PKH Hive template ProcessNewBlock state:',
        'BOOST_CHECK(template_process_accepted);',
        'BOOST_CHECK(template_new_block);',
        'BOOST_CHECK(template_process_state.IsValid());',
        'BOOST_REQUIRE(template_index);',
        'BOOST_CHECK((template_index->nStatus & BLOCK_HAVE_DATA) != 0);',
        'BOOST_CHECK_EQUAL(template_index->nTx, template_result->block.vtx.size());',
        'BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() == template_result->block.GetHash());',
        'const auto tip_before_unflagged{chainstate.m_chain.Tip()->GetBlockHash()};',
        'BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() == tip_before_unflagged);',
        'BOOST_CHECK((unflagged_index->nStatus & BLOCK_HAVE_DATA) != 0);',
        'BOOST_CHECK_EQUAL(unflagged_index->nTx, unflagged_contribution_block.vtx.size());',
    ):
        if marker not in wallet_tests:
            raise ValueError(f'missing integrated default P2PKH Hive-template acceptance regression: {marker}')
    if not re.search(r'Solver\(template_result->block\.vtx\.front\(\)->vout\[1\]\.scriptPubKey,\s*template_payout_solutions\),\s*TxoutType::PUBKEYHASH', wallet_tests):
        raise ValueError('default wallet Hive template payout is not P2PKH')
    if not re.search(r'TestBlockValidity\(chainstate,\s*template_result->block,', wallet_tests):
        raise ValueError('default wallet P2PKH Hive template does not exercise TestBlockValidity')
    if not re.search(r'ProcessNewBlock\(\s*std::make_shared<const CBlock>\(template_result->block\)', wallet_tests):
        raise ValueError('default wallet P2PKH Hive template does not exercise ProcessNewBlock')
    print('Pinned legacy CKeyID honey payout requires integrated default P2PKH Hive-template admission controls')

    for marker in (
        'invalid_selection_proof->bee_nonce = invalid_bee_nonce;',
        'BOOST_CHECK_EQUAL(maza::CheckBinding(',
        'BeeKeeper bee-selection failure TestBlockValidity state:',
        'BOOST_CHECK(!invalid_selection_connect_state.IsValid());',
        'invalid_selection_connect_state.ToString().find("bee-selection")',
        'BeeKeeper bee-selection rejection ProcessNewBlock state:',
        'BOOST_CHECK(!invalid_selection_accepted);',
        'BOOST_CHECK(!invalid_selection_new_block);',
        'invalid_selection_process_state.ToString().find("bee-selection")',
        'BOOST_CHECK((invalid_selection_index->nStatus & BLOCK_HAVE_DATA) == 0);',
        'BOOST_CHECK_EQUAL(invalid_selection_index->nTx, 0U);',
        'BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() == tip_before_invalid_selection);',
    ):
        if marker not in wallet_tests:
            raise ValueError(f'missing integrated bee-selection rejection regression: {marker}')
    if not re.search(r'TestBlockValidity\(\s*chainstate,\s*invalid_selection_block,', wallet_tests):
        raise ValueError('bee-selection negative does not exercise ConnectBlock validation')
    if not re.search(r'ProcessNewBlock\(\s*std::make_shared<const CBlock>\(invalid_selection_block\)', wallet_tests):
        raise ValueError('bee-selection negative does not exercise ProcessNewBlock')
    if not re.search(r'BeeSelectionPass\(\s*maza::BeeSelectionHash\(\*challenge,\s*decoded_proof->bct_txid_text,\s*invalid_bee_nonce\)', wallet_tests):
        raise ValueError('bee-selection negative nonce is not proven above the pinned target')
    print('Pinned Hive bee-selection target gate requires integrated valid-signature rejection controls')

    for marker in (
        'const auto bct_bee_count{maza::CheckBeeCount(',
        'BOOST_CHECK(bct_bee_count.status == maza::BeeCountStatus::ACCEPT);',
        'BOOST_CHECK(out_of_range_check.status == maza::BeeCountStatus::NONCE_OUT_OF_RANGE);',
        'out_of_range_proof->bee_nonce = out_of_range_bee_nonce;',
        'BeeKeeper bee-count failure TestBlockValidity state:',
        'invalid_bee_count_connect_state.ToString().find("bad-bee-count")',
        'BeeKeeper bee-count rejection ProcessNewBlock state:',
        'BOOST_CHECK(!invalid_bee_count_accepted);',
        'BOOST_CHECK(!invalid_bee_count_new_block);',
        'invalid_bee_count_process_state.ToString().find("bad-bee-count")',
        'BOOST_CHECK((invalid_bee_count_index->nStatus & BLOCK_HAVE_DATA) == 0);',
        'BOOST_CHECK_EQUAL(invalid_bee_count_index->nTx, 0U);',
        'BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() == tip_before_invalid_bee_count);',
    ):
        if marker not in wallet_tests:
            raise ValueError(f'missing integrated bee-count boundary rejection regression: {marker}')
    if not re.search(r'const CAmount effective_bct_value\{\s*active_bct_coin->out\.nValue \+ bct\.GetTx\(\)->vout\[1\]\.nValue\};', wallet_tests):
        raise ValueError('bee-count regression does not use the validated BCT value and contribution')
    if not re.search(r'BeeSelectionPass\(\s*maza::BeeSelectionHash\(\*challenge,\s*bct_txid,\s*out_of_range_bee_nonce\)', wallet_tests):
        raise ValueError('bee-count boundary nonce does not pass the earlier selection gate')
    if not re.search(r'TestBlockValidity\(\s*chainstate,\s*invalid_bee_count_block,', wallet_tests):
        raise ValueError('bee-count boundary negative does not exercise ConnectBlock validation')
    if not re.search(r'ProcessNewBlock\(\s*std::make_shared<const CBlock>\(invalid_bee_count_block\)', wallet_tests):
        raise ValueError('bee-count boundary negative does not exercise ProcessNewBlock')
    print('Pinned Hive bee-count boundary requires selection-passing integrated rejection controls')

    for marker in (
        'wrong_bct_height_proof->claimed_bct_height = bct_height + 1;',
        'BOOST_CHECK_EQUAL(wrong_bct_height_proof->bct_txid_text, bct_txid);',
        'BeeKeeper wrong claimed BCT height TestBlockValidity state:',
        'wrong_bct_height_connect_state.ToString().find("wrong-height")',
        'BeeKeeper wrong claimed BCT height ProcessNewBlock state:',
        'BOOST_CHECK(!wrong_bct_height_accepted);',
        'BOOST_CHECK(!wrong_bct_height_new_block);',
        'wrong_bct_height_process_state.ToString().find("wrong-height")',
        'BOOST_CHECK((wrong_bct_height_index->nStatus & BLOCK_HAVE_DATA) == 0);',
        'BOOST_CHECK_EQUAL(wrong_bct_height_index->nTx, 0U);',
        'BOOST_CHECK(chainstate.m_chain.Tip()->GetBlockHash() == tip_before_wrong_bct_height);',
    ):
        if marker not in wallet_tests:
            raise ValueError(f'missing integrated claimed-BCT-height rejection regression: {marker}')
    if not re.search(r'BeeSelectionPass\(\s*maza::BeeSelectionHash\(\*challenge,\s*bct_txid,\s*decoded_proof->bee_nonce\)', wallet_tests):
        raise ValueError('claimed-height candidate does not pass bee selection')
    if not re.search(r'CheckBinding\(\s*\*payout_script,\s*maza::ChallengeHash\(\*challenge\),\s*wrong_bct_height_signature\),\s*maza::Binding::ACCEPT', wallet_tests):
        raise ValueError('claimed-height candidate does not retain a valid honey signature')
    if not re.search(r'TestBlockValidity\(\s*chainstate,\s*wrong_bct_height_block,', wallet_tests):
        raise ValueError('claimed-height negative does not exercise ConnectBlock validation')
    if not re.search(r'ProcessNewBlock\(\s*std::make_shared<const CBlock>\(wrong_bct_height_block\)', wallet_tests):
        raise ValueError('claimed-height negative does not exercise ProcessNewBlock')
    print('Pinned found-versus-claimed BCT height check requires integrated rejection controls')

    wallet_tests = (SRC / 'wallet/test/wallet_tests.cpp').read_text()
    for marker in (
        'zero_honey_coinbase.vout[1].nValue = 0;',
        'BeeKeeper zero-value honey consensus state:',
        'BOOST_CHECK(zero_honey_state.IsValid());',
        'BeeKeeper zero-value honey ProcessNewBlock state:',
        'BOOST_CHECK(zero_honey_accepted);',
        'BOOST_CHECK(zero_honey_new_block);',
        'BOOST_CHECK(zero_honey_process_state.IsValid());',
        'BOOST_REQUIRE(zero_honey_index);',
        'BOOST_CHECK((zero_honey_index->nStatus & BLOCK_HAVE_DATA) != 0);',
        'BOOST_CHECK_EQUAL(zero_honey_index->nTx, zero_honey_block.vtx.size());',
    ):
        if marker not in wallet_tests:
            raise ValueError(f'missing integrated zero-value honey payout regression: {marker}')
    if not re.search(r'TestBlockValidity\(chainstate,\s*zero_honey_block,', wallet_tests):
        raise ValueError('zero-value honey control does not exercise TestBlockValidity')
    if not re.search(r'ProcessNewBlock\(\s*std::make_shared<const CBlock>\(zero_honey_block\)', wallet_tests):
        raise ValueError('zero-value honey control does not exercise ProcessNewBlock')
    print('1 pinned zero-value honey payout row matched live TestBlockValidity and ProcessNewBlock body-storage controls')

    standard = source(repo, 'script/standard.cpp')
    solver_start = standard.index('bool Solver(')
    extract_start = standard.index('bool ExtractDestination(')
    extract_end = standard.index('\nbool ExtractDestinations(', extract_start)
    solver = standard[solver_start:extract_start]
    extract = standard[extract_start:extract_end]
    branches = (
        ('P2PK', extract, 'if (whichType == TX_PUBKEY)',
         'else if (whichType == TX_PUBKEYHASH)', 'addressRet = pubKey.GetID();'),
        ('P2PKH', extract, 'else if (whichType == TX_PUBKEYHASH)',
         'else if (whichType == TX_SCRIPTHASH)', 'addressRet = CKeyID(uint160(vSolutions[0]));'),
        ('P2SH', extract, 'else if (whichType == TX_SCRIPTHASH)',
         '} else if (whichType == TX_WITNESS_V0_KEYHASH)', 'addressRet = CScriptID(uint160(vSolutions[0]));'),
        ('native P2WPKH', extract, '} else if (whichType == TX_WITNESS_V0_KEYHASH)',
         '} else if (whichType == TX_WITNESS_V0_SCRIPTHASH)', 'WitnessV0KeyHash hash;'),
    )
    for name, source_text, start_anchor, end_anchor, expected in branches:
        start = source_text.index(start_anchor)
        end = source_text.index(end_anchor, start)
        branch = source_text[start:end]
        if expected not in branch or 'return true;' not in branch:
            raise ValueError(f'pinned ExtractDestination {name} classification changed')

    p2sh_start = solver.index('if (scriptPubKey.IsPayToScriptHash())')
    p2sh_end = solver.index('int witnessversion;', p2sh_start)
    p2sh_solver = solver[p2sh_start:p2sh_end]
    if 'typeRet = TX_SCRIPTHASH;' not in p2sh_solver or 'return true;' not in p2sh_solver:
        raise ValueError('pinned Solver no longer classifies P2SH wrappers before witness programs')

    gate_tests = (SRC / 'test/maza_hive_block_gate_tests.cpp').read_text()
    live_cases = (
        ('legacy P2PKH honey destination remains valid', 'HiveGateStatus::ACCEPT'),
        ('legacy bare P2PK destination maps to the matching key id', 'HiveGateStatus::ACCEPT'),
        ('P2SH honey destination fails legacy key-id gate', 'HiveGateStatus::BAD_SIGNATURE'),
        ('native witness honey destination fails legacy key-id gate', 'HiveGateStatus::BAD_SIGNATURE'),
        ('wrapped witness honey destination fails legacy key-id gate', 'HiveGateStatus::BAD_SIGNATURE'),
    )
    for label, verdict in live_cases:
        check_start = gate_tests.find(f'check("{label}"')
        if check_start < 0:
            raise ValueError(f'missing live-gate destination regression: {label}')
        if gate_tests.rfind('result = gated(', max(0, check_start - 512), check_start) < 0:
            raise ValueError(f'live-gate destination regression is not exercised through gated(): {label}')
        if verdict not in gate_tests[check_start:check_start + 300]:
            raise ValueError(f'live-gate destination regression has wrong verdict: {label}')
    print('5 pinned legacy CKeyID destination-class rows match live-gate coverage: P2PK, P2PKH, P2SH, native P2WPKH, and wrapped P2WPKH')

    flag_start = proof.index('bool communityContrib = txCoinbase->vout[0].scriptPubKey[12] == OP_TRUE;')
    donation_start = proof.index('if (communityContrib) {', flag_start)
    donation_end = proof.index('    // Check bee maturity', donation_start)
    donation_clause = proof[donation_start:donation_end]
    if ('pcoinsTip->GetCoin(outCommFund, coin)' not in donation_clause or
            'bctValue += donationAmount;' not in donation_clause):
        raise ValueError('pinned CheckHiveProof contribution output is no longer gated by the proof flag')

    shape_start = proof.index('// Must have exactly 2 or 3 outputs')
    shape_end = proof.index('// vout[0] must be long enough', shape_start)
    if 'if (txCoinbase->vout.size() < 2 || txCoinbase->vout.size() > 3)' not in proof[shape_start:shape_end]:
        raise ValueError('pinned CheckHiveProof coinbase output-count boundary changed')

    wallet_tests = (SRC / 'wallet/test/wallet_tests.cpp').read_text()
    for marker in (
        'proof_script[12] = OP_0;',
        '!unflagged_proof->community_contribution',
        'BeeKeeper no-contribution flag ignores output 1 TestBlockValidity state:',
        'BeeKeeper no-contribution flag accepted by ProcessNewBlock:',
        'BOOST_CHECK(unflagged_contribution_accepted);',
        'BOOST_CHECK(unflagged_new_block);',
        'BOOST_CHECK(unflagged_process_state.IsValid());',
        'BeeKeeper two-output Hive coinbase TestBlockValidity state:',
        'BOOST_CHECK(two_output_state.IsValid());',
        'BeeKeeper one-output Hive coinbase ProcessNewBlock state:',
        'BOOST_CHECK(!one_output_accepted);',
        'BOOST_CHECK(!one_output_new_block);',
        'BOOST_CHECK_EQUAL(one_output_process_state.GetRejectReason(), "bad-hive-proof");',
        'BOOST_REQUIRE(one_output_index);',
        'BOOST_CHECK((one_output_index->nStatus & BLOCK_HAVE_DATA) == 0);',
        'BOOST_CHECK_EQUAL(one_output_index->nTx, 0U);',
    ):
        if marker not in wallet_tests:
            raise ValueError(f'missing integrated CheckHiveProof coinbase-shape regression: {marker}')
    if not re.search(r'TestBlockValidity\(\s*chainstate,\s*unflagged_contribution_block,', wallet_tests):
        raise ValueError('no-contribution regression does not exercise TestBlockValidity')
    if not re.search(r'ProcessNewBlock\(\s*std::make_shared<const CBlock>\(unflagged_contribution_block\)', wallet_tests):
        raise ValueError('no-contribution regression does not exercise ProcessNewBlock')
    if not re.search(r'TestBlockValidity\(\s*chainstate,\s*two_output_block,', wallet_tests):
        raise ValueError('two-output coinbase positive control does not exercise TestBlockValidity')
    if not re.search(r'ProcessNewBlock\(\s*std::make_shared<const CBlock>\(one_output_block\)', wallet_tests):
        raise ValueError('one-output coinbase negative control does not exercise ProcessNewBlock')
    print('Pinned CheckHiveProof coinbase shape matched integration: 2-output valid, 1-output rejected, 3-output contribution-flag control accepted')


def run_legacy_hive_streak_oracle(repo):
    pow_source = source(repo, 'pow.cpp')
    proof_start = pow_source.index('bool CheckHiveProof(')
    start = pow_source.index('// Maza: Hive 1.1: Check that there aren\'t too many consecutive Hive blocks')
    end = pow_source.index('// Block mustn\'t include any BCTs', start)
    activation_guard = pow_source[proof_start:start]
    streak_policy = pow_source[start:end]
    assert 'if (!IsMinotaurXEnabled(pindexPrev, consensusParams))' in activation_guard
    assert 'return false;' in activation_guard
    assert 'if (IsMinotaurXEnabled(pindexPrev, consensusParams))' in streak_policy
    assert 'if (hiveBlocksAtTip >= consensusParams.maxConsecutiveHiveBlocks)' in streak_policy
    assert 'if (pindexPrev->GetBlockHeader().IsHiveMined(consensusParams))' in streak_policy  # Retain source audit of the unreachable else.

    chainparams = source(repo, 'chainparams.cpp')
    assert chainparams.count('consensus.maxConsecutiveHiveBlocks = 2;') >= 2
    port_streak = (SRC / 'consensus/maza_hive_streak.h').read_text()
    assert 'parent.nHeight < 0 || !active_for_child' in port_streak
    port_gate = (SRC / 'consensus/maza_hive_block_gate.h').read_text()
    assert 'if (!params.hive_active) return {HiveGateStatus::HIVE_DISABLED};' in port_gate
    print('1 pinned 0.16.4 CheckHiveProof activation/streak row matched: Hive candidates are disabled until MinotaurX is active')


def run_legacy_bct_height_domain_oracle(repo):
    validation = source(repo, 'validation.cpp')
    lookup_start = validation.index('bool GetTxByHashAndHeight(')
    lookup_end = validation.index('// Compute at which vout', lookup_start)
    legacy_lookup = validation[lookup_start:lookup_end]
    pow_source = source(repo, 'pow.cpp')
    proof_start = pow_source.index('bool CheckHiveProof(')
    proof_end = pow_source.index('// Check bee maturity', proof_start)
    legacy_proof = pow_source[proof_start:proof_end]
    # The pinned API narrows the proof's uint32 claim to the historical
    # lookup's signed int height. The port must reject values outside that
    # representable range before either UTXO or disk access.
    assert re.search(r'GetTxByHashAndHeight\([^;]*const\s+int\s+nHeight', legacy_lookup, re.S)
    assert 'GetTxByHashAndHeight(uint256S(txidStr), bctClaimedHeight' in legacy_proof
    lookup = (SRC / 'consensus/maza_hive_bct_lookup.h').read_text()
    assert 'request.claimed_height > static_cast<uint32_t>(std::numeric_limits<int>::max())' in lookup
    gate_test = (SRC / 'test/maza_hive_block_gate_tests.cpp').read_text()
    assert 'unrepresentable signed BCT height fails through full gate before storage lookup' in gate_test
    assert 'active_reads_for_unrepresentable_height == 0 && drills == 0' in gate_test
    print('Pinned 0.16.4 signed BCT-height narrowing is guarded by a full-gate UINT32_MAX no-lookup regression')


def run_legacy_subsidy_oracle(repo, output):
    validation = source(repo, 'validation.cpp')
    start = validation.index('CAmount GetBlockSubsidy(')
    end = validation.index('\n// Maza: Hive:', start)
    legacy_function = validation[start:end]
    reward_start = validation.index('    CAmount blockReward = GetBlockSubsidy(pindex->nHeight, chainparams.GetConsensus());')
    reward_end = validation.index('    if (block.vtx[0]->GetValueOut() > blockReward)', reward_start)
    legacy_reward = validation[reward_start:reward_end]
    harness = r'''#include <cstdint>
#include <cstdio>
using CAmount = int64_t;
constexpr CAmount COIN = 100000000;
namespace legacy_oracle {
namespace Consensus { struct Params { int nSubsidyHalvingInterval; bool fPowAllowMinDifficultyBlocks; }; }
struct Index { int nHeight; const Index* pprev; bool minotaur_active; };
struct ChainParams { Consensus::Params consensus; const Consensus::Params& GetConsensus() const { return consensus; } };
struct Block { bool hive; bool IsHiveMined(const Consensus::Params&) const { return hive; } };
inline bool IsMinotaurXEnabled(const Index* parent, const Consensus::Params&) { return parent && parent->minotaur_active; }
'''
    suffix = r'''
CAmount LegacyBlockReward(const Index* pindex, const Block& block,
                          const ChainParams& chainparams, CAmount nFees)
{
'''
    suffix += legacy_reward + r'''
    return blockReward;
}
}
int main()
{
    using namespace legacy_oracle;
    const ChainParams chainparams{{950000, false}};
    const struct MainnetCase { int height; CAmount expected; } mainnet_cases[] = {
        {100000, 1000 * COIN}, {1050000, 500 * COIN},
        {2000000, 250 * COIN}, {2129674, 250 * COIN},
        {2950000, 125 * COIN},
        {3900000, 625 * COIN / 10}, {4850000, 3125 * COIN / 100},
        {5800000, 15625 * COIN / 1000},
    };
    int failures = 0;
    for (const auto& c : mainnet_cases) {
        if (GetBlockSubsidy(c.height, chainparams.consensus) != c.expected) {
            std::fprintf(stderr, "FAIL legacy mainnet subsidy at %d\\n", c.height);
            ++failures;
        }
    }
    if (!failures) std::puts("8 pinned Maza 0.16.4 mainnet subsidy vectors passed");
    const Index active_parent{3900000, nullptr, true};
    const Index inactive_parent{3900000, nullptr, false};
    const CAmount subsidy{625 * COIN / 10};
    const CAmount fees{3 * COIN};
    const struct Case { const char* name; const Index* parent; bool hive; CAmount expected; } cases[] = {
        {"active Hive", &active_parent, true, subsidy + (subsidy >> 1) + fees},
        {"inactive Hive", &inactive_parent, true, subsidy + fees},
        {"active ordinary PoW", &active_parent, false, subsidy + fees},
    };
    for (const auto& c : cases) {
        const Block block{c.hive};
        const Index child{active_parent.nHeight + 1, c.parent, false};
        const CAmount actual = LegacyBlockReward(&child, block, chainparams, fees);
        if (actual != c.expected) {
            std::fprintf(stderr, "FAIL legacy reward %s: got %lld expected %lld\\n",
                         c.name, static_cast<long long>(actual),
                         static_cast<long long>(c.expected));
            ++failures;
        }
    }
    const Index first_hive_active_parent{2129673, nullptr, true};
    const Index first_hive_inactive_parent{2129673, nullptr, false};
    const CAmount first_hive_subsidy{250 * COIN};
    const struct HistoricalRewardCase {
        const char* name;
        const Index* parent;
        CAmount expected;
    } historical_cases[] = {
        {"first historical Hive", &first_hive_active_parent,
         first_hive_subsidy + (first_hive_subsidy >> 1)},
        {"first historical Hive with inactive parent", &first_hive_inactive_parent,
         first_hive_subsidy},
    };
    for (const auto& c : historical_cases) {
        const Block block{true};
        const Index child{c.parent->nHeight + 1, c.parent, false};
        if (LegacyBlockReward(&child, block, chainparams, 0) != c.expected) {
            std::fprintf(stderr, "FAIL legacy %s subsidy\\n", c.name);
            ++failures;
        }
    }
    const Consensus::Params testnet_params{950000, true};
    const struct TestnetCase { int height; CAmount expected; } testnet_cases[] = {
        {10, 1000 * COIN}, {950010, 500 * COIN}, {1900010, 250 * COIN},
    };
    for (const auto& c : testnet_cases) {
        if (GetBlockSubsidy(c.height, testnet_params) != c.expected) {
            std::fprintf(stderr, "FAIL legacy testnet subsidy at %d\\n", c.height);
            ++failures;
        }
    }
    const ChainParams testnet_chainparams{{950000, true}};
    const Index testnet_active_parent{950010, nullptr, true};
    const Index testnet_inactive_parent{950010, nullptr, false};
    const CAmount testnet_subsidy{500 * COIN};
    const struct TestnetRewardCase { const char* name; const Index* parent; bool hive; CAmount expected; } testnet_reward_cases[] = {
        {"testnet active Hive", &testnet_active_parent, true,
         testnet_subsidy + (testnet_subsidy >> 1) + fees},
        {"testnet inactive Hive", &testnet_inactive_parent, true, testnet_subsidy + fees},
        {"testnet active ordinary PoW", &testnet_active_parent, false, testnet_subsidy + fees},
    };
    for (const auto& c : testnet_reward_cases) {
        const Block block{c.hive};
        const Index child{testnet_active_parent.nHeight + 1, c.parent, false};
        if (LegacyBlockReward(&child, block, testnet_chainparams, fees) != c.expected) {
            std::fprintf(stderr, "FAIL legacy %s reward\\n", c.name);
            ++failures;
        }
    }
    if (!failures) std::puts("3 pinned Maza 0.16.4 Hive/PoW activation and fee reward rows passed");
    if (!failures) std::puts("2 pinned Maza 0.16.4 first-Hive historical reward rows passed");
    if (!failures) std::puts("3 pinned Maza 0.16.4 testnet subsidy vectors passed");
    if (!failures) std::puts("3 pinned Maza 0.16.4 testnet reward-composition rows passed");
    return failures != 0;
}
'''
    harness_path = output / 'legacy_maza_subsidy_oracle.cpp'
    harness_path.write_text(harness + legacy_function + suffix)
    executable = output / 'legacy_maza_subsidy_oracle'
    subprocess.run([os.environ.get('CXX', 'g++'), '-std=c++17', '-O2',
                    str(harness_path), '-o', str(executable)], check=True)
    print(subprocess.check_output([str(executable)], text=True), end='')


def main(repo, output):
    output.mkdir(parents=True, exist_ok=True)
    subprocess.run(['git', '-C', repo, 'cat-file', '-e', f'{PIN}^{{commit}}'], check=True)
    validation = source(repo, 'validation.cpp')
    lookup = validation[validation.index('bool GetTxByHashAndHeight('):validation.index('// Compute at which vout')]
    pow_source = source(repo, 'pow.cpp')
    chainparams = source(repo, 'chainparams.cpp')
    testnet_start = chainparams.index('class CTestNetParams')
    testnet_end = chainparams.index('class CRegTestParams', testnet_start)
    legacy_testnet_params = chainparams[testnet_start:testnet_end]
    for parameter in (
        'consensus.nSubsidyHalvingInterval = 950000;',
        'consensus.fPowAllowMinDifficultyBlocks = true;',
        'consensus.minBeeCost = 10000;',
        'consensus.beeCostFactor = 2500;',
        'consensus.beeGestationBlocks = 40;',
        'consensus.beeLifespanBlocks = 48*24*14;',
    ):
        if parameter not in legacy_testnet_params:
            raise ValueError(f'pinned testnet bee parameter changed: {parameter}')
    fragment = pow_source[pow_source.index('    // Grab the BCT utxo'):pow_source.index('    // Check bee maturity')]
    # The fixture includes an intentionally empty historical transaction. The
    # legacy path assumes consensus-valid transactions; make this test-only
    # oracle fail closed instead of dereferencing a malformed vector.
    fragment = fragment.replace(
        '            bctFoundHeight = foundAt.nHeight;\n'
        '            bctValue = bct->vout[0].nValue;\n',
        '            bctFoundHeight = foundAt.nHeight;\n'
        '            if (bct->vout.empty()) return false;\n'
        '            bctValue = bct->vout[0].nValue;\n',
        1)
    # Observe the legacy local deepDrill even when a later check rejects. Insert
    # a destructor immediately after its declaration; no legacy line is replaced.
    needle = '    bool deepDrill = false;\n'
    hook = '    struct Observe { bool& from; bool& to; ~Observe() { to = from; } } observe{deepDrill, result.deep_drill};\n'
    assert fragment.count(needle) == 1
    fragment = fragment.replace(needle, needle + hook)
    # Compose the pinned lookup result with the exact 0.16.4 maturity and
    # bee-count tail. Instrument only observed locals; preserve legacy math.
    cost_start = validation.index('CAmount GetBlockSubsidy(')
    cost_end = validation.index('\nbool IsInitialBlockDownload()', cost_start)
    legacy_cost_functions = validation[cost_start:cost_end]
    age_start = pow_source.index('    // Check bee maturity')
    age_end = pow_source.index('    // Check for valid bee creation script', age_start)
    count_start = pow_source.index('    // Find bee count', age_end)
    count_end = pow_source.index('    if (verbose)\n        LogPrintf("CheckHiveProof: Pass', count_start)
    proof_tail = pow_source[age_start:age_end] + pow_source[count_start:count_end]
    for needle, replacement in (
        ('    int bctDepth = blockHeight - bctFoundHeight;\n',
         '    int bctDepth = blockHeight - bctFoundHeight;\n    result.depth = bctDepth;\n'),
        ('    CAmount beeCost = GetBeeCost(bctFoundHeight, consensusParams);\n',
         '    CAmount beeCost = GetBeeCost(bctFoundHeight, consensusParams);\n    result.cost = beeCost;\n'),
        ('    unsigned int beeCount = bctValue / beeCost;\n',
         '    unsigned int beeCount = bctValue / beeCost;\n    result.count = beeCount;\n'),
    ):
        if proof_tail.count(needle) != 1:
            raise ValueError(f'legacy CheckHiveProof tail anchor mismatch: {needle!r}')
        proof_tail = proof_tail.replace(needle, replacement, 1)
    legacy_proof_tail = r'''
namespace maza::test::legacy_proof_tail {
namespace Consensus {
struct Params {
    bool fPowAllowMinDifficultyBlocks;
    int nSubsidyHalvingInterval;
    int beeCostFactor;
    CAmount minBeeCost;
    int beeGestationBlocks;
    int beeLifespanBlocks;
};
} // namespace Consensus
@COST_FUNCTIONS@
struct Result { bool accepted{false}; int depth{0}; CAmount cost{0}; uint32_t count{0}; };
inline Result Evaluate(int blockHeight, uint32_t bctClaimedHeight, uint32_t beeNonce,
                       int bctFoundHeight, CAmount bctValue, const BeeAgeLimits& age,
                       const BeeCostParams& cost)
{
    const Consensus::Params consensusParams{cost.allow_min_difficulty, cost.halving_interval,
                                            static_cast<int>(cost.cost_factor), cost.minimum_cost,
                                            age.gestation, age.lifespan};
    bool verbose{false};
    Result result{};
    const auto LogPrintf = [](std::string_view, auto&&...) {};
    result.accepted = [&]() -> bool {
@PROOF_TAIL@
        return true;
    }();
    return result;
}
} // namespace maza::test::legacy_proof_tail
'''.replace('@COST_FUNCTIONS@', legacy_cost_functions).replace('@PROOF_TAIL@', proof_tail)
    (output / 'maza_bct_oracle.inc').write_text(
        '#include <deque>\n#include <functional>\n#include <limits>\n#include <string_view>\n' +
        SHIM + lookup + WRAPPER + fragment + SUFFIX + legacy_proof_tail)
    common = [os.environ.get('CXX', 'g++'), '-std=c++23', '-O2', '-ffunction-sections', '-fdata-sections',
              '-Wl,--gc-sections', '-I', str(SRC), '-I', str(output), str(SRC / 'test/maza_hive_bct_lookup_tests.cpp')]
    # Build the same script-classification dependency used by the CMake test
    # target.  BuildBctHoneyScript calls Solver; omitting it made the
    # independent oracle fail at link time before either implementation ran.
    units = [str(SRC / name) for name in ('primitives/transaction.cpp', 'uint256.cpp',
                                         'crypto/hex_base.cpp', 'script/script.cpp',
                                         'script/solver.cpp')]
    logs = []
    for name, flags in [('native', []), ('legacy', ['-DMAZA_BCT_ORACLE']),
                        ('ubsan', ['-fsanitize=undefined', '-fno-sanitize-recover=all'])]:
        executable = output / name
        subprocess.run(common + flags + units + ['-o', str(executable)], check=True)
        logs.append(subprocess.check_output([str(executable)], text=True))
    # The native executable also runs port-specific fail-closed guards
    # (malformed BCT envelopes, unrepresentable signed heights, and MoneyRange
    # checks) that do not exist inside the extracted legacy lookup fragment.
    # Those cases are tested natively, but are not legacy differential rows.
    native_only = (
        'active rejects malformed BCT envelope',
        'disk output-zero canonical creation envelope',
        'disk rejects malformed BCT envelope',
        'unrepresentable claimed height fails closed',
        'active hit cannot bypass unrepresentable claimed height',
        'negative active height fails closed',
        'contribution gross MoneyRange guard',
        'active BCT MoneyRange guard',
        'Maza contribution above upstream MAX_MONEY accepted',
        'Maza BCT above upstream MAX_MONEY accepted',
    )
    shared = ["\n".join(line for line in log.splitlines()
                          if not any(label in line for label in native_only)) + "\n"
              for log in logs]
    assert shared[0] == shared[1] == shared[2]
    print(shared[0], end='')
    print(f'{len(shared[0].splitlines())} native/legacy/UBSan matches')
    run_legacy_follower_oracle(repo, output)
    run_legacy_age_oracle(repo, output)
    run_legacy_subsidy_oracle(repo, output)
    run_legacy_proof_decode_oracle(repo, output)
    run_legacy_challenge_hash_oracle(repo, output)
    run_legacy_challenge_ancestry_oracle(repo, output)
    run_legacy_honey_payout_value_oracle(repo)
    run_legacy_hive_streak_oracle(repo)
    run_legacy_bct_height_domain_oracle(repo)


if __name__ == '__main__':
    main(sys.argv[1], Path(sys.argv[2]).resolve())
