// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_PARAMS_H
#define BITCOIN_CONSENSUS_PARAMS_H

#include <consensus/amount.h>
#include <script/verify_flags.h>
#include <uint256.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <limits>
#include <map>
#include <optional>
#include <vector>

namespace Consensus {

/**
 * A buried deployment is one where the height of the activation has been hardcoded into
 * the client implementation long after the consensus change has activated. See BIP 90.
 * Consensus changes for which the new rules are enforced from genesis are not listed here.
 */
enum BuriedDeployment : int16_t {
    // buried deployments get negative values to avoid overlap with DeploymentPos
    DEPLOYMENT_HEIGHTINCB = std::numeric_limits<int16_t>::min(),
    DEPLOYMENT_CLTV,
    DEPLOYMENT_DERSIG,
    DEPLOYMENT_CSV,
    // SCRIPT_VERIFY_WITNESS is enforced from genesis, but the check for downloading
    // missing witness data is not. BIP 147 also relies on hardcoded activation height.
    DEPLOYMENT_SEGWIT,
};
constexpr bool ValidDeployment(BuriedDeployment dep) { return dep <= DEPLOYMENT_SEGWIT; }

enum DeploymentPos : uint16_t {
    DEPLOYMENT_TESTDUMMY,
    DEPLOYMENT_MAZA_CSV,
    DEPLOYMENT_MAZA_SEGWIT,
    DEPLOYMENT_MAZA_MINOTAURX,
    // NOTE: Also add new deployments to VersionBitsDeploymentInfo in deploymentinfo.cpp
    // Removing an entry may require bumping MinBIP9WarningHeight.
    MAX_VERSION_BITS_DEPLOYMENTS
};
constexpr bool ValidDeployment(DeploymentPos dep) { return dep < MAX_VERSION_BITS_DEPLOYMENTS; }

/**
 * Struct for each individual consensus rule change using BIP9.
 */
struct BIP9Deployment {
    /** Bit position to select the particular bit in nVersion. */
    int bit{28};
    /** Start MedianTime for version bits miner confirmation. Can be a date in the past */
    int64_t nStartTime{NEVER_ACTIVE};
    /** Timeout/expiry MedianTime for the deployment attempt. */
    int64_t nTimeout{NEVER_ACTIVE};
    /** If lock in occurs, delay activation until at least this block
     *  height.  Note that activation will only occur on a retarget
     *  boundary.
     */
    int min_activation_height{0};
    /** Period of blocks to check signalling in (usually retarget period, ie params.DifficultyAdjustmentInterval()) */
    uint32_t period{2016};
    /**
     * Minimum blocks including miner confirmation of the total of 2016 blocks in a retargeting period,
     * which is also used for BIP9 deployments.
     * Examples: 1916 for 95%, 1512 for testchains.
     */
    uint32_t threshold{1916};

    /** Constant for nTimeout very far in the future. */
    static constexpr int64_t NO_TIMEOUT = std::numeric_limits<int64_t>::max();

    /** Special value for nStartTime indicating that the deployment is always active.
     *  This is useful for testing, as it means tests don't need to deal with the activation
     *  process (which takes at least 3 BIP9 intervals). Only tests that specifically test the
     *  behaviour during activation cannot use this. */
    static constexpr int64_t ALWAYS_ACTIVE = -1;

    /** Special value for nStartTime indicating that the deployment is never active.
     *  This is useful for integrating the code changes for a new feature
     *  prior to deploying it on some or all networks. */
    static constexpr int64_t NEVER_ACTIVE = -2;
};

/**
 * Parameters that influence chain consensus.
 */
struct Params {
    Params()
    {
        // Keep the Maza-only deployment slots inert and well-formed on
        // upstream parameter sets.  Their public Maza constructors replace
        // these defaults with the legacy schedule; leaving the slots at the
        // generic bit-28 default collides with TESTDUMMY and fails versionbits
        // validation before any deployment can be evaluated.
        constexpr std::array<int, 3> maza_bits{3, 4, 5};
        for (std::size_t i = 0; i < maza_bits.size(); ++i) {
            auto& deployment = vDeployments[static_cast<std::size_t>(DEPLOYMENT_MAZA_CSV) + i];
            deployment.bit = maza_bits[i];
            deployment.nStartTime = BIP9Deployment::NEVER_ACTIVE;
            deployment.nTimeout = BIP9Deployment::NO_TIMEOUT;
            deployment.period = 2016;
            deployment.threshold = 1916;
        }
    }

    uint256 hashGenesisBlock;
    int nSubsidyHalvingInterval;
    /** Maza's initial 5000-to-1000 subsidy reduction; unset for Bitcoin rules. */
    std::optional<int> maza_subsidy_reduction_height;
    /**
     * Consensus money-supply cap used by the live transaction validation path
     * (CheckTransaction output range, CheckTxInputs input range, ConnectBlock
     * coinbase limit). Upstream default 21M COIN; Maza public networks use
     * 2,400,000,000 * COIN (legacy Maza 0.16.4 src/amount.h:27). Always pass
     * this explicitly at consensus call sites; the MAX_MONEY constant remains
     * the upstream fallback only.
     */
    CAmount max_money{21'000'000 * COIN};
    /**
     * Maza public-network consensus parameters. Inert (enabled=false) for
     * upstream chains. Values are audit-pinned from the 32.1 chain validation
     * campaign (frontier 4503206..4510303) and the legacy 0.16.4 transcriptions.
     */
    struct Maza {
        /** True only on Maza public chains (mainnet/testnet). */
        bool enabled{false};
        /** PoW hash-switch time (unix seconds): the MinotaurX/LWMA era begins strictly after this. */
        int64_t pow_fork_time{0};
        /** Legacy SHA-256 era: DarkGravityWave v3 activation height. */
        int dgw_height{0};
        /** Pre-interval starting target for SHA-256 era retargeting. */
        uint256 starting_target;
        /** Legacy independent-proof PoW limit (larger than the SHA-256 per-era limit). */
        uint256 max_pow_target;
        /** LWMA-3 window N (blocks) and target spacing T (seconds), shared by both LWMA algorithms. */
        int64_t lwma_window{0};
        int64_t lwma_target_spacing{0};
        /** Hive marker nonce and weighted-chainwork splits (see maza::HiveChainworkParams). */
        uint32_t hive_nonce_marker{0};
        uint32_t min_hive_weight{0};
        uint32_t max_hive_weight{0};
        uint32_t max_pow_weight{0};
        double max_hive_difficulty{0.0};
        double pow_split1{0.0};
        double pow_split2{0.0};
        /** First height whose own proof carries the Hive/PoW weighting (audit-pinned port convention). */
        int hive_activation_height{0};
        /**
         * Live Hive block-gate network parameters (P0-2e). Scripts are raw
         * byte vectors to keep this header dependency-light; the live wiring
         * converts them to CScript. Values are the pinned legacy 0.16.4
         * network parameters (audit-validated against real markers
         * 2129674..2140000+ through the promoted block gate).
         */
        struct HiveGate {
            std::vector<unsigned char> bee_creation_script;
            std::vector<unsigned char> donation_script;
            int contribution_factor{0};
            int bee_gestation_blocks{0};
            int bee_lifespan_blocks{0};
            bool bee_min_difficulty{false};
            int bee_halving_interval{0};
            CAmount bee_cost_factor{0};
            CAmount bee_min_cost{0};
            uint256 hive_sma_pow_limit;
            uint32_t hive_sma_window{0};
            uint32_t hive_sma_spacing{0};
            int hive_block_spacing_target{0};
            int hive_block_spacing_typical{0};
        } hive_gate;
    } maza;
    /**
     * Hashes of blocks that
     * - are known to be consensus valid, and
     * - buried in the chain, and
     * - fail if the default script verify flags are applied.
     */
    std::map<uint256, script_verify_flags> script_flag_exceptions;
    /** Block height and hash at which BIP34 becomes active */
    int BIP34Height;
    uint256 BIP34Hash;
    /** Block height at which BIP65 becomes active */
    int BIP65Height;
    /** Block height at which BIP66 becomes active */
    int BIP66Height;
    /** Block height at which CSV (BIP68, BIP112 and BIP113) becomes active */
    int CSVHeight;
    /** Block height at which Segwit (BIP141, BIP143 and BIP147) becomes active.
     * Note that segwit v0 script rules are enforced on all blocks except the
     * BIP 16 exception blocks. */
    int SegwitHeight;
    /** Don't warn about unknown BIP 9 activations below this height.
     * This prevents us from warning about the CSV, segwit and taproot activations. */
    int MinBIP9WarningHeight;
    std::array<BIP9Deployment,MAX_VERSION_BITS_DEPLOYMENTS> vDeployments;
    /** Proof of work parameters */
    uint256 powLimit;
    bool fPowAllowMinDifficultyBlocks;
    /**
      * Enforce BIP94 timewarp attack mitigation. On testnet4 this also enforces
      * the block storm mitigation.
      */
    bool enforce_BIP94;
    bool fPowNoRetargeting;
    int64_t nPowTargetSpacing;
    int64_t nPowTargetTimespan;
    std::chrono::seconds PowTargetSpacing() const
    {
        return std::chrono::seconds{nPowTargetSpacing};
    }
    int64_t DifficultyAdjustmentInterval() const { return nPowTargetTimespan / nPowTargetSpacing; }
    /** The best chain should have at least this much work */
    uint256 nMinimumChainWork;
    /** By default assume that the signatures in ancestors of this block are valid */
    uint256 defaultAssumeValid;

    /**
     * If true, witness commitments contain a payload equal to a Bitcoin Script solution
     * to the signet challenge. See BIP325.
     */
    bool signet_blocks{false};
    std::vector<uint8_t> signet_challenge;

    int DeploymentHeight(BuriedDeployment dep) const
    {
        switch (dep) {
        case DEPLOYMENT_HEIGHTINCB:
            return BIP34Height;
        case DEPLOYMENT_CLTV:
            return BIP65Height;
        case DEPLOYMENT_DERSIG:
            return BIP66Height;
        case DEPLOYMENT_CSV:
            return CSVHeight;
        case DEPLOYMENT_SEGWIT:
            return SegwitHeight;
        } // no default case, so the compiler can warn about missing cases
        return std::numeric_limits<int>::max();
    }
};

} // namespace Consensus

#endif // BITCOIN_CONSENSUS_PARAMS_H
