// Copyright (c) 2020-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_DEPLOYMENTSTATUS_H
#define BITCOIN_DEPLOYMENTSTATUS_H

#include <chain.h>
#include <versionbits.h>

#include <limits>
#include <optional>

/** Determine if a deployment is active for the next block */
inline bool DeploymentActiveAfter(const CBlockIndex* pindexPrev, const Consensus::Params& params, Consensus::BuriedDeployment dep, VersionBitsCache& versionbitscache)
{
    assert(Consensus::ValidDeployment(dep));
    if (params.maza.enabled && (dep == Consensus::DEPLOYMENT_CSV || dep == Consensus::DEPLOYMENT_SEGWIT)) {
        // Maza 0.16.4 gates CSV and witness rules with branch-local
        // VersionBitsState(DEPLOYMENT_CSV/SEGWIT). Map the buried aliases to
        // their Maza BIP9 slots instead of fixed heights on competing branches.
        if (params.fPowNoRetargeting && params.maza.hive_activation_height == 0) {
            const int next_height{pindexPrev == nullptr ? 0 : pindexPrev->nHeight + 1};
            if (dep == Consensus::DEPLOYMENT_CSV) {
                return next_height >= params.DeploymentHeight(dep);
            }
            // Preserve this port's Maza-regtest convention: SegWit is enabled
            // for children of the genesis block and later tips.
            return next_height > 0;
        }
        const auto maza_deployment = dep == Consensus::DEPLOYMENT_CSV
            ? Consensus::DEPLOYMENT_MAZA_CSV
            : Consensus::DEPLOYMENT_MAZA_SEGWIT;
        return versionbitscache.IsActiveAfter(pindexPrev, params, maza_deployment);
    }
    return (pindexPrev == nullptr ? 0 : pindexPrev->nHeight + 1) >= params.DeploymentHeight(dep);
}

inline bool DeploymentActiveAfter(const CBlockIndex* pindexPrev, const Consensus::Params& params, Consensus::DeploymentPos dep, VersionBitsCache& versionbitscache)
{
    assert(Consensus::ValidDeployment(dep));
    return versionbitscache.IsActiveAfter(pindexPrev, params, dep);
}

/** Determine if a deployment is active for this block */
inline bool DeploymentActiveAt(const CBlockIndex& index, const Consensus::Params& params, Consensus::BuriedDeployment dep, VersionBitsCache& versionbitscache)
{
    assert(Consensus::ValidDeployment(dep));
    return DeploymentActiveAfter(index.pprev, params, dep, versionbitscache);
}

inline bool DeploymentActiveAt(const CBlockIndex& index, const Consensus::Params& params, Consensus::DeploymentPos dep, VersionBitsCache& versionbitscache)
{
    assert(Consensus::ValidDeployment(dep));
    return DeploymentActiveAfter(index.pprev, params, dep, versionbitscache);
}

struct MazaMinotaurXActivation {
    bool active_for_child{false};
    std::optional<int> first_active_parent_height{};
};

/** Derive Hive activation from the candidate's actual parent branch. */
inline MazaMinotaurXActivation MazaMinotaurXStateAfter(const CBlockIndex* pindexPrev,
                                                       const Consensus::Params& params,
                                                       VersionBitsCache& versionbitscache)
{
    if (!params.maza.enabled) return {};
    // Maza-only regtest deliberately starts MinotaurX/Hive active at genesis.
    if (params.fPowNoRetargeting && params.maza.hive_activation_height == 0) return {true, 0};

    if (!DeploymentActiveAfter(pindexPrev, params, Consensus::DEPLOYMENT_MAZA_MINOTAURX, versionbitscache)) {
        return {};
    }
    if (pindexPrev == nullptr) return {true, -1};

    const auto info{versionbitscache.Info(*pindexPrev, params, Consensus::DEPLOYMENT_MAZA_MINOTAURX)};
    if (!info.active_since) return {};
    return {true, *info.active_since - 1};
}

/** Whether wallet createbees may create a BCT for the next block. */
inline bool MazaCreateBeesAvailableAfter(const CBlockIndex* pindexPrev,
                                         const Consensus::Params& params,
                                         VersionBitsCache& versionbitscache)
{
    return MazaMinotaurXStateAfter(pindexPrev, params, versionbitscache).active_for_child;
}

/** Determine if a deployment is enabled (can ever be active) */
inline bool DeploymentEnabled(const Consensus::Params& params, Consensus::BuriedDeployment dep)
{
    assert(Consensus::ValidDeployment(dep));
    return params.DeploymentHeight(dep) != std::numeric_limits<int>::max();
}

inline bool DeploymentEnabled(const Consensus::Params& params, Consensus::DeploymentPos dep)
{
    assert(Consensus::ValidDeployment(dep));
    return params.vDeployments[dep].nStartTime != Consensus::BIP9Deployment::NEVER_ACTIVE;
}

#endif // BITCOIN_DEPLOYMENTSTATUS_H
