// Copyright (c) 2026 The Maza developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <chain.h>
#include <kernel/chainparams.h>
#include <maza_pow_validation.h>
#include <primitives/block.h>
#include <util/chaintype.h>

#include <cstdlib>
#include <iostream>
#include <stdexcept>

namespace {
using maza::CheckArchivedHeaderPoW;
using enum maza::HeaderPoWResult;
using enum maza::MiningEra;

void Check(bool condition, const char* description)
{
    if (!condition) throw std::runtime_error{description};
}

void CheckArchivedProofs()
{
    constexpr ChainType mainnet{ChainType::MAIN};
    constexpr ChainType testnet{ChainType::TESTNET};
    for (const auto chain : {mainnet, testnet}) {
        const auto params = CChainParams::MazaPublic(chain);
        CBlockHeader genesis = params->GenesisBlock();
        Check(CheckArchivedHeaderPoW(genesis, nullptr, chain, HISTORICAL_SHA256) == VALID, "known Maza genesis accepted");
        Check(CheckArchivedHeaderPoW(genesis, nullptr, ChainType::REGTEST, HISTORICAL_SHA256) == UNSUPPORTED_CHAIN, "other chains rejected");
        ++genesis.nNonce;
        Check(CheckArchivedHeaderPoW(genesis, nullptr, chain, HISTORICAL_SHA256) == WRONG_GENESIS, "arbitrary genesis rejected");
    }

    constexpr uint256 tip_id{"000000000000000000000000000000000000000000000000000000000000abcd"};
    CBlockIndex tip;
    tip.phashBlock = &tip_id;
    tip.nHeight = 9; // Extending testnet into its initial DGW window.
    CBlockHeader header;
    header.nVersion = 1;
    header.hashPrevBlock = tip_id;
    header.hashMerkleRoot = uint256{"62d496378e5834989dd9594cfc168dbb76f84a39bbda18286cddc7d1d1589f4f"};
    header.nTime = 1411589141;
    header.nBits = 0x1e0fffff;
    header.nNonce = 1011934; // Found independently with a SHA-256d implementation.
    Check(header.GetHash() == uint256{"00000b97612db34d91b43cf3c0e0d47cba5ab604ae618612efbdc7de343707e2"}, "SHA-256d fixture identity");
    Check(CheckArchivedHeaderPoW(header, &tip, testnet, HISTORICAL_SHA256) == VALID, "accept a valid SHA-256d proof with the DGW limit");
    header.nBits = 0x207fffff;
    Check(CheckArchivedHeaderPoW(header, &tip, testnet, HISTORICAL_SHA256) == WRONG_DIFFICULTY, "reject a self-declared easy target");
    header.nBits = 0x1e0fffff;
    ++header.nNonce;
    Check(CheckArchivedHeaderPoW(header, &tip, testnet, HISTORICAL_SHA256) == INVALID_PROOF, "reject excessive SHA-256d hash");
    tip.phashBlock = nullptr;
    Check(CheckArchivedHeaderPoW(header, &tip, testnet, HISTORICAL_SHA256) == WRONG_PREVIOUS_BLOCK, "reject an unanchored index");
    tip.phashBlock = &tip_id;
    header.hashPrevBlock.SetNull();
    Check(CheckArchivedHeaderPoW(header, &tip, testnet, HISTORICAL_SHA256) == WRONG_PREVIOUS_BLOCK, "reject a nonmatching predecessor");
    header.hashPrevBlock = tip_id;

    tip.nHeight = 90;
    tip.nVersion = 0x20000000; // The legacy LWMA short-history fork fallback.
    header.nVersion = 0x10001;
    header.nTime = 1644645601;
    header.nBits = 0x1f0fffff;
    header.nNonce = 4410; // Its MinotaurX digest matches the Maza 0.16.4 oracle.
    Check(CheckArchivedHeaderPoW(header, &tip, mainnet, LWMA) == VALID, "accept MinotaurX proof even though its SHA-256d ID misses the target");
    ++header.nNonce;
    Check(CheckArchivedHeaderPoW(header, &tip, mainnet, LWMA) == INVALID_PROOF, "reject excessive MinotaurX hash");
    header.nVersion = 0x20001;
    Check(CheckArchivedHeaderPoW(header, &tip, mainnet, LWMA) == UNKNOWN_ALGORITHM, "reject a non-PoW algorithm tag");
    header.nNonce = 192;
    Check(CheckArchivedHeaderPoW(header, &tip, mainnet, LWMA) == HIVE_NOT_CHECKED, "cannot accept Hive using PoW validation");

    // Hold the caller-supplied retarget era fixed. Every fixture below has
    // SHA-256d <= target but legacy MinotaurX > target, so the result reveals
    // which digest the archived checker actually compared, including equality
    // at the timestamp boundary. These synthetic tips are not activation history.
    header.nVersion = 0x10001;
    struct CutoffCase { ChainType chain; uint32_t time; uint32_t nonce; maza::HeaderPoWResult result; };
    for (const auto& fixture : {
             CutoffCase{mainnet, 1644645599, 3993, VALID},
             CutoffCase{mainnet, 1644645600, 7479, VALID},
             CutoffCase{mainnet, 1644645601, 11442, INVALID_PROOF},
             CutoffCase{testnet, 1639094399, 1423, VALID},
             CutoffCase{testnet, 1639094400, 10252, VALID},
             CutoffCase{testnet, 1639094401, 11451, INVALID_PROOF},
         }) {
        header.nTime = fixture.time;
        header.nNonce = fixture.nonce;
        Check(CheckArchivedHeaderPoW(header, &tip, fixture.chain, LWMA) == fixture.result, "archived proof at network hash cutoff");
    }
}
} // namespace

int main()
{
    try {
        CheckArchivedProofs();
    } catch (const std::exception& error) {
        std::cerr << "Maza archived header PoW: " << error.what() << '\n';
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
