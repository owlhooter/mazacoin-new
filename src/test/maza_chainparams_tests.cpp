// Copyright (c) 2026 The Maza developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <arith_uint256.h>
#include <consensus/amount.h>
#include <consensus/merkle.h>
#include <consensus/params.h>
#include <kernel/chainparams.h>
#include <key_io.h>
#include <util/chaintype.h>
#include <util/strencodings.h>

#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {
void Check(bool condition, std::string_view description)
{
    if (!condition) throw std::runtime_error{std::string{description}};
}

void CheckMazaChain(ChainType type, const uint256& expected_hash, const MessageStartChars& magic,
                    uint16_t p2p_port, const std::string& bech32, uint8_t p2pkh, uint8_t p2sh, uint8_t secret,
                    int subsidy_reduction, int bip34_height, int bip65_height, int bip66_height)
{
    const auto params = CChainParams::MazaPublic(type);
    const auto& genesis = params->GenesisBlock();
    const auto& consensus = params->GetConsensus();
    Check(params->GetChainType() == type, "chain type");
    Check(genesis.GetHash() == expected_hash, "legacy genesis hash");
    Check(consensus.hashGenesisBlock == expected_hash, "consensus genesis hash");
    constexpr uint256 merkle{"62d496378e5834989dd9594cfc168dbb76f84a39bbda18286cddc7d1d1589f4f"};
    Check(genesis.hashMerkleRoot == merkle && BlockMerkleRoot(genesis) == merkle, "legacy genesis Merkle root");
    Check(genesis.vtx.at(0)->vout.at(0).nValue == 5000 * COIN, "genesis subsidy");
    const auto target = arith_uint256{}.SetCompact(genesis.nBits);
    Check(target > 0 && target <= UintToArith256(consensus.powLimit), "genesis target");
    Check(UintToArith256(genesis.GetHash()) <= target, "genesis proof of work");
    Check(params->MessageStart() == magic && params->GetDefaultPort() == p2p_port, "peer network identity");
    Check(params->Bech32HRP() == bech32, "Bech32 prefix");
    Check(params->Base58Prefix(CChainParams::PUBKEY_ADDRESS) == std::vector<uint8_t>{p2pkh}, "Base58 public key prefix");
    Check(params->Base58Prefix(CChainParams::SCRIPT_ADDRESS) == std::vector<uint8_t>{p2sh}, "Base58 script prefix");
    Check(params->Base58Prefix(CChainParams::SECRET_KEY) == std::vector<uint8_t>{secret}, "Base58 secret prefix");
    Check(consensus.nSubsidyHalvingInterval == 950000 && consensus.maza_subsidy_reduction_height == subsidy_reduction, "legacy subsidy parameters");
    Check(consensus.max_money == 2'400'000'000 * COIN, "legacy Maza 2.4-billion-coin money limit");
    Check(consensus.BIP34Height == bip34_height && consensus.BIP65Height == bip65_height && consensus.BIP66Height == bip66_height, "legacy buried deployment heights");
    Check(consensus.nPowTargetSpacing == 120 && consensus.nPowTargetTimespan == 480, "legacy difficulty timing");
    // Audit-pinned Maza consensus parameters.
    Check(consensus.maza.enabled, "Maza parameters enabled on public chains");
    Check(consensus.maza.pow_fork_time == (type == ChainType::MAIN ? 1644645600 : 1639094400), "legacy PoW fork time");
    Check(consensus.maza.dgw_height == (type == ChainType::MAIN ? 100000 : 10), "legacy DGW activation height");
    Check(consensus.maza.starting_target == uint256{"00000003ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},
          "legacy SHA-256 starting target");
    Check(consensus.maza.max_pow_target == uint256{"000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},
          "legacy independent-proof PoW limit");
    Check(consensus.maza.lwma_window == 90 && consensus.maza.lwma_target_spacing == 240, "LWMA-3 window and spacing");
    Check(consensus.maza.hive_nonce_marker == 192, "Hive nonce marker");
    if (type == ChainType::MAIN) {
        Check(consensus.maza.max_hive_weight == 16 && consensus.maza.max_hive_difficulty == 0.006, "mainnet Hive weights");
        Check(consensus.maza.pow_split1 == 0.005 && consensus.maza.pow_split2 == 0.0025, "mainnet PoW splits");
    } else {
        Check(consensus.maza.max_hive_weight == 10 && consensus.maza.max_hive_difficulty == 0.002, "testnet Hive weights");
        Check(consensus.maza.pow_split1 == 0.001 && consensus.maza.pow_split2 == 0.0005, "testnet PoW splits");
    }
    Check(consensus.maza.min_hive_weight == 2 && consensus.maza.max_pow_weight == 5, "Hive weight bounds");
    Check(consensus.maza.hive_activation_height == (type == ChainType::MAIN ? 2128895 : 630579),
          "audit-pinned Hive weighting activation height");
    const auto& csv_deployment{consensus.vDeployments[Consensus::DEPLOYMENT_MAZA_CSV]};
    Check(csv_deployment.nStartTime == (type == ChainType::MAIN ? 1644645600 : 1639090000),
          "legacy CSV deployment start time");
    Check(csv_deployment.nTimeout == (type == ChainType::MAIN ? 1644645600 + 31536000 : 1639090000 + 315360),
          "legacy CSV deployment timeout");
    const auto& segwit_deployment{consensus.vDeployments[Consensus::DEPLOYMENT_MAZA_SEGWIT]};
    Check(segwit_deployment.nStartTime == (type == ChainType::MAIN ? 1644645600 : 1639094400),
          "legacy SegWit deployment start time");
    Check(segwit_deployment.nTimeout == (type == ChainType::MAIN ? 1644645600 + 31536000 : 1639094400 + 315360),
          "legacy SegWit deployment timeout");
    // Live Hive block-gate parameters (P0-2e), pinned from legacy 0.16.4.
    Check(HexStr(consensus.maza.hive_gate.bee_creation_script) ==
              (type == ChainType::MAIN ? "76a914365f0c7a256dfaa12a5db732587a67c6c2f010f488ac"
                                       : "76a914802519b33de6c341c7c1ed549213d9b70f853b7d88ac"),
          "legacy Hive bee-creation script");
    Check(HexStr(consensus.maza.hive_gate.donation_script) ==
              (type == ChainType::MAIN ? "a914d98780a6ea5c0ae59b2bda0d028c981cca53481587"
                                       : "76a9142d06221104ae184ef1027c013add7f314f63d32788ac"),
          "legacy Hive community donation script");
    Check(consensus.maza.hive_gate.contribution_factor == 10, "legacy Hive contribution factor");
    Check(consensus.maza.hive_gate.hive_block_spacing_target == 2 &&
              consensus.maza.hive_gate.hive_block_spacing_typical == 2,
          "legacy Hive block spacing parameters");
    Check(consensus.maza.hive_gate.bee_gestation_blocks == (type == ChainType::MAIN ? 720 : 40) &&
              consensus.maza.hive_gate.bee_lifespan_blocks == (type == ChainType::MAIN ? 30 * 24 * 14 : 48 * 24 * 14),
          "legacy Hive bee age limits");
    Check(type == ChainType::MAIN ? consensus.maza.hive_gate.bee_gestation_blocks != 40
                                  : consensus.maza.hive_gate.bee_gestation_blocks == 40,
          "mainnet maturity is distinct from testnet 40-block maturity");
    Check(consensus.maza.hive_gate.bee_min_difficulty == (type != ChainType::MAIN) &&
              consensus.maza.hive_gate.bee_halving_interval == 950000 &&
              consensus.maza.hive_gate.bee_cost_factor == 2500 && consensus.maza.hive_gate.bee_min_cost == 10000,
          "legacy Hive bee cost parameters");
    Check(consensus.maza.hive_gate.hive_sma_pow_limit ==
                  uint256{"0fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"} &&
              consensus.maza.hive_gate.hive_sma_window == 36 && consensus.maza.hive_gate.hive_sma_spacing == 2,
          "legacy Hive SMA parameters");
    Check(consensus.defaultAssumeValid.IsNull() && consensus.nMinimumChainWork.IsNull(), "no trusted history until replay");
    Check(params->GetAvailableSnapshotHeights().empty(), "no AssumeUTXO snapshots until replay");
}

void CheckHiveAddresses()
{
    const auto main = CChainParams::MazaPublic(ChainType::MAIN);
    const auto test = CChainParams::MazaPublic(ChainType::TESTNET);
    const auto check = [&](const char* address, const char* script, bool mainnet) {
        const auto dest = DecodeDestination(address, mainnet ? *main : *test);
        Check(IsValidDestination(dest) && HexStr(GetScriptForDestination(dest)) == script, "legacy Hive destination script");
        Check(!IsValidDestination(DecodeDestination(address, mainnet ? *test : *main)), "reject other Maza network's Hive address");
    };
    check("MCreateBeeMainXXXXXXXXXXXXXXVQWqkH", "76a914365f0c7a256dfaa12a5db732587a67c6c2f010f488ac", true);
    check("4xscpVDbThrWVk4GD177JqniTvZ8RPa6qo", "a914d98780a6ea5c0ae59b2bda0d028c981cca53481587", true);
    check("ccReateBeetestnetXXXXXXXXXXXVPRtyV", "76a914802519b33de6c341c7c1ed549213d9b70f853b7d88ac", false);
    check("cUr9QKe9f7vk6174C45yyW6CLJ8Qq1MKLL", "76a9142d06221104ae184ef1027c013add7f314f63d32788ac", false);
}
} // namespace

int main()
{
    try {
        CheckHiveAddresses();
        CheckMazaChain(ChainType::MAIN, uint256{"00000c7c73d8ce604178dae13f0fc6ec0be3275614366d44b1b4b5c6e238c60c"},
                       {0xf8, 0xb5, 0x03, 0xdf}, 12835, "maza", 50, 9, 224, 100000, 1, 2105603, 800000);
        CheckMazaChain(ChainType::TESTNET, uint256{"000003ae7f631de18a457fa4fa078e6fa8aff38e258458f8189810de5d62cede"},
                       {0x05, 0xfe, 0xa9, 0x01}, 11835, "tmaza", 88, 188, 239, 10, 100, 628001, 100000);
        Check(CChainParams::MazaPublic(ChainType::MAIN)->DNSSeeds() ==
                  std::vector<std::string>{"node.mazacoin.org", "seed.mazanode.com"}, "Maza 0.16.4 mainnet seeds");
        Check(CChainParams::MazaPublic(ChainType::TESTNET)->DNSSeeds() ==
                  std::vector<std::string>{"mazatest.cryptoadhd.com", "testnet.seed.mazanode.com"}, "Maza 0.16.4 testnet seeds");
        constexpr int64_t start{1807142400}; // 2027-04-08 00:00:00 UTC
        for (const ChainType chain : {ChainType::MAIN, ChainType::TESTNET}) {
            Check(CChainParams::MazaPublic(chain)->MazaTaprootSignallingStart() == start,
                  "Maza Taproot/Tapscript signalling starts 4 months out (2027-04-08)");
            Check(!CChainParams::MazaPublic(chain)->MazaTaprootActivationHeight().has_value(),
                  "Taproot signalling does not activate Taproot");
            const auto schedule = CChainParams::MazaPublic(chain)->MazaHistoricalDeployments();
            Check(schedule.has_value(), "Maza historical deployment schedule exists");
            const bool mainnet{chain == ChainType::MAIN};
            Check(schedule->pow_fork_time == (mainnet ? 1644645600 : 1639094400) &&
                      schedule->pow_deployment_timeout == schedule->pow_fork_time + 31536000,
                  "branch-aware Maza deployment interval");
            Check(schedule->confirmation_window == (mainnet ? 8064U : 20U) &&
                      schedule->activation_threshold == (mainnet ? 6048U : 15U),
                  "legacy branch-specific activation threshold and window");
            Check(schedule->future_time_limit_seconds == 1350,
                  "legacy Maza future timestamp allowance");
            const auto& params = CChainParams::MazaPublic(chain)->GetConsensus();
            const int64_t csv_start{mainnet ? schedule->pow_fork_time : 1639090000};
            const int64_t csv_timeout{mainnet ? schedule->pow_deployment_timeout : 1639090000 + 315360};
            Check(params.vDeployments[Consensus::DEPLOYMENT_MAZA_CSV].nStartTime == csv_start &&
                      params.vDeployments[Consensus::DEPLOYMENT_MAZA_CSV].nTimeout == csv_timeout &&
                      params.vDeployments[Consensus::DEPLOYMENT_MAZA_CSV].period == schedule->confirmation_window &&
                      params.vDeployments[Consensus::DEPLOYMENT_MAZA_CSV].threshold == schedule->activation_threshold,
                  "Maza CSV deployment is wired to live versionbits");
            const std::array expected_bits{0, 1, 7};
            const std::array deployments{Consensus::DEPLOYMENT_MAZA_CSV,
                                         Consensus::DEPLOYMENT_MAZA_SEGWIT,
                                         Consensus::DEPLOYMENT_MAZA_MINOTAURX};
            for (std::size_t i = 0; i < deployments.size(); ++i) {
                const auto& deployment = params.vDeployments[deployments[i]];
                const bool testnet_csv{!mainnet && deployments[i] == Consensus::DEPLOYMENT_MAZA_CSV};
                const bool testnet_segwit{!mainnet && deployments[i] == Consensus::DEPLOYMENT_MAZA_SEGWIT};
                const int64_t expected_start{testnet_csv ? 1639090000 : schedule->pow_fork_time};
                const int64_t expected_timeout{testnet_csv ? 1639090000 + 315360
                    : testnet_segwit ? schedule->pow_fork_time + 315360
                                     : schedule->pow_deployment_timeout};
                Check(deployment.bit == expected_bits[i] &&
                          deployment.nStartTime == expected_start &&
                          deployment.nTimeout == expected_timeout &&
                          deployment.period == schedule->confirmation_window &&
                          deployment.threshold == schedule->activation_threshold &&
                          deployment.min_activation_height == 0,
                      "Maza deployment slots preserve their configured branch schedules");
            }
        }
        Check(!CChainParams::Main()->MazaTaprootSignallingStart(), "upstream main parameters have no Maza deployment schedule");
        Check(!CChainParams::TestNet()->MazaTaprootSignallingStart(), "upstream test parameters have no Maza deployment schedule");
        Check(!CChainParams::RegTest()->MazaTaprootSignallingStart(), "upstream regtest has no Maza deployment schedule");
        Check(!CChainParams::Main()->MazaHistoricalDeployments(), "upstream main has no Maza deployment schedule");
        Check(!CChainParams::TestNet()->MazaHistoricalDeployments(), "upstream test has no Maza deployment schedule");
        // Upstream chains keep the Maza consensus struct inert; regtest IS the
        // Maza regression chain (operator directive 2026-12-09).
        Check(!CChainParams::Main()->GetConsensus().maza.enabled, "upstream main Maza struct inert");
        Check(!CChainParams::TestNet()->GetConsensus().maza.enabled, "upstream test Maza struct inert");
        Check(CChainParams::RegTest()->GetConsensus().maza.enabled, "regtest runs Maza consensus by default");
        Check(CChainParams::RegTest()->GetConsensus().max_money == 2'400'000'000 * COIN,
              "Maza regtest uses the legacy 2.4-billion-coin money limit");
        Check(CChainParams::Main()->GetConsensus().max_money == MAX_MONEY,
              "upstream main retains the Bitcoin money limit");
        Check(CChainParams::TestNet()->GetConsensus().max_money == MAX_MONEY,
              "upstream test retains the Bitcoin money limit");
        Check(CChainParams::RegTest()->GetConsensus().hashGenesisBlock ==
                  uint256{"57939ce0a96bf42965fee5956528a456d0edfb879b8bd699bcbb4786d27b979d"},
              "regtest genesis is legacy Maza 0.16.4 regtest genesis");
        Check(CChainParams::RegTest()->GetConsensus().maza.hive_activation_height == 0,
              "regtest Hive activation is immediate (legacy convention)");
        Check(CChainParams::RegTest()->GetDefaultPort() == 11444, "regtest P2P port is legacy Maza 11444");
        Check(CChainParams::Main()->GetDefaultPort() == 8333, "upstream main parameters unchanged");
        Check(CChainParams::TestNet()->GetDefaultPort() == 18333, "upstream test parameters unchanged");
        bool unsupported_chain_rejected{false};
        try {
            (void)CChainParams::MazaPublic(ChainType::REGTEST);
        } catch (const std::invalid_argument&) {
            unsupported_chain_rejected = true;
        }
        Check(unsupported_chain_rejected, "only public Maza chains accepted");
    } catch (const std::exception& error) {
        std::cerr << "Maza chain parameters: " << error.what() << '\n';
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
