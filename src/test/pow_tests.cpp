// Copyright (c) 2015-2017 The Bitcoin Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <chainparams.h>
#include <consensus/merkle.h>
#include <pow.h>
#include <random.h>
#include <util.h>
#include <test/test_bitcoin.h>

#include <boost/test/unit_test.hpp>

BOOST_AUTO_TEST_CASE(regtest_genesis)
{
    const auto params = CreateChainParams(CBaseChainParams::REGTEST);
    const CBlock& genesis = params->GenesisBlock();
    const auto expectedHash = uint256S("57939ce0a96bf42965fee5956528a456d0edfb879b8bd699bcbb4786d27b979d");
    const auto expectedMerkleRoot = uint256S("62d496378e5834989dd9594cfc168dbb76f84a39bbda18286cddc7d1d1589f4f");

    BOOST_CHECK(genesis.GetHash() == expectedHash);
    BOOST_CHECK(params->GetConsensus().hashGenesisBlock == expectedHash);
    BOOST_CHECK(genesis.hashMerkleRoot == expectedMerkleRoot);
    BOOST_CHECK(BlockMerkleRoot(genesis) == expectedMerkleRoot);
    BOOST_CHECK(params->Checkpoints().mapCheckpoints.at(0) == expectedHash);

    const arith_uint256 target = arith_uint256().SetCompact(genesis.nBits);
    BOOST_CHECK(target > 0 && target <= UintToArith256(params->GetConsensus().powLimitSHA));
    BOOST_CHECK(UintToArith256(genesis.GetHash()) <= target);
}

BOOST_FIXTURE_TEST_SUITE(pow_tests, BasicTestingSetup)

// Legacy Maza retargets over 80 two-minute blocks (9600 seconds),
// clamping the measured span to [8160, 11520] seconds.
BOOST_AUTO_TEST_CASE(get_next_work)
{
    const auto chainParams = CreateChainParams(CBaseChainParams::MAIN);
    const int64_t nLastRetargetTime = 100000;
    CBlockIndex pindexLast;
    pindexLast.nTime = nLastRetargetTime + 9000; // Inside both time bounds.
    pindexLast.nBits = 0x1c0ac141;
    BOOST_CHECK_EQUAL(CalculateNextWorkRequired(&pindexLast, nLastRetargetTime, chainParams->GetConsensus()), 0x1c0a152c);
}

/* Test the constraint on the upper bound for next work */
BOOST_AUTO_TEST_CASE(get_next_work_pow_limit)
{
    const auto chainParams = CreateChainParams(CBaseChainParams::MAIN);
    const int64_t nLastRetargetTime = 100000;
    CBlockIndex pindexLast;
    pindexLast.nTime = nLastRetargetTime + 11000; // Only the PoW limit applies.
    pindexLast.nBits = 0x1e0ffff0;
    BOOST_CHECK_EQUAL(CalculateNextWorkRequired(&pindexLast, nLastRetargetTime, chainParams->GetConsensus()), 0x1e0fffff);
}

/* Test the constraint on the lower bound for actual time taken */
BOOST_AUTO_TEST_CASE(get_next_work_lower_limit_actual)
{
    const auto chainParams = CreateChainParams(CBaseChainParams::MAIN);
    const int64_t nLastRetargetTime = 100000;
    CBlockIndex pindexLast;
    pindexLast.nTime = nLastRetargetTime + 6000;
    pindexLast.nBits = 0x1b075cf1;
    BOOST_CHECK_EQUAL(CalculateNextWorkRequired(&pindexLast, nLastRetargetTime, chainParams->GetConsensus()), 0x1b064233);
}

/* Test the constraint on the upper bound for actual time taken */
BOOST_AUTO_TEST_CASE(get_next_work_upper_limit_actual)
{
    const auto chainParams = CreateChainParams(CBaseChainParams::MAIN);
    const int64_t nLastRetargetTime = 100000;
    CBlockIndex pindexLast;
    pindexLast.nTime = nLastRetargetTime + 15000;
    pindexLast.nBits = 0x1b015318;
    BOOST_CHECK_EQUAL(CalculateNextWorkRequired(&pindexLast, nLastRetargetTime, chainParams->GetConsensus()), 0x1b0196e9);
}

BOOST_AUTO_TEST_CASE(GetBlockProofEquivalentTime_test)
{
    const auto chainParams = CreateChainParams(CBaseChainParams::MAIN);
    std::vector<CBlockIndex> blocks(10000);
    for (int i = 0; i < 10000; i++) {
        blocks[i].pprev = i ? &blocks[i - 1] : nullptr;
        blocks[i].nHeight = i;
        blocks[i].nTime = 1269211443 + i * chainParams->GetConsensus().nPowTargetSpacing;
        blocks[i].nBits = 0x207fffff; /* target 0x7fffff000... */
        blocks[i].nChainWork = i ? blocks[i - 1].nChainWork + GetBlockProof(blocks[i - 1]) : arith_uint256(0);
    }

    for (int j = 0; j < 1000; j++) {
        CBlockIndex *p1 = &blocks[InsecureRandRange(10000)];
        CBlockIndex *p2 = &blocks[InsecureRandRange(10000)];
        CBlockIndex *p3 = &blocks[InsecureRandRange(10000)];

        int64_t tdiff = GetBlockProofEquivalentTime(*p1, *p2, *p3, chainParams->GetConsensus());
        BOOST_CHECK_EQUAL(tdiff, p1->GetBlockTime() - p2->GetBlockTime());
    }
}

BOOST_AUTO_TEST_CASE(hive_bct_txid_ascii_canonicalization)
{
    const std::string lowercase = "e07eb7612dad2c8129e568df00b3cea837f6d51dc0fa2497b26fd65d21d322f0";
    // Accepted historical proof at height 4,483,316; must be rejected only
    // at or after the separately configured consensus activation height.
    const std::string mixedcase = "E07eb7612DAD2C8129E568dF00b3cEa837f6d51Dc0fA2497b26fd65D21d322f0";

    BOOST_CHECK(IsCanonicalHiveBctTxid(lowercase));
    BOOST_CHECK(!IsCanonicalHiveBctTxid(mixedcase));
    BOOST_CHECK(!IsCanonicalHiveBctTxid(lowercase.substr(1))); // Too short
    BOOST_CHECK(!IsCanonicalHiveBctTxid(lowercase + "0"));    // Too long
    BOOST_CHECK(!IsCanonicalHiveBctTxid(std::string(64, 'g'))); // Not hex
    BOOST_CHECK_EQUAL(uint256S(lowercase).GetHex(), uint256S(mixedcase).GetHex());

    const auto mainParams = CreateChainParams(CBaseChainParams::MAIN);
    const auto regParams = CreateChainParams(CBaseChainParams::REGTEST);
    BOOST_CHECK(mainParams->GetConsensus().hiveCanonicalBctTxidHeight > 4489099);
    BOOST_CHECK_EQUAL(regParams->GetConsensus().hiveCanonicalBctTxidHeight, 0);
}

BOOST_AUTO_TEST_SUITE_END()
