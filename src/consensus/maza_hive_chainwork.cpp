// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2017 The Bitcoin Core developers
// Copyright (c) 2014-2022 The MAZA Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/maza_hive_chainwork.h>

#include <chain.h>
#include <consensus/params.h>
#include <versionbits.h>


#include <algorithm>
#include <cassert>
#include <cmath>
#include <limits>
#include <string>

namespace maza {
namespace {
// Legacy RPC difficulty for an already-selected Hive block: use raw nBits,
// the diff-1 mantissa, and exponent 29, not the Hive target limit.
double HiveDifficulty(uint32_t bits)
{
    int exponent = bits >> 24;
    const uint32_t mantissa = bits & 0x00ffffff;
    // Preserve legacy positive infinity without dividing by zero.
    if (mantissa == 0) return std::numeric_limits<double>::infinity();
    double difficulty = 65535.0 / mantissa;
    for (; exponent < 29; ++exponent) difficulty *= 256.0;
    for (; exponent > 29; --exponent) difficulty /= 256.0;
    return difficulty;
}
} // namespace

namespace {
int StateFromName(const std::string& state)
{
    if (state == "started") return 1;
    if (state == "locked_in") return 2;
    if (state == "active") return 3;
    if (state == "failed") return 4;
    return 0;
}
} // namespace

std::optional<arith_uint256> GetHiveWeightedBlockProof(const CBlockIndex& block,
                                                      const HiveChainworkParams& params,
                                                      bool active_for_child)
{
    // Header synchronization can inspect partially initialized consensus
    // parameters. Reject malformed weighting inputs rather than reaching the
    // assertions below or manufacturing chainwork from an invalid scale.
    if (params.max_hive_weight < params.min_hive_weight ||
        params.max_hive_difficulty <= 0 || !std::isfinite(params.max_hive_difficulty) ||
        params.pow_split1 < 0 || !std::isfinite(params.pow_split1) ||
        params.pow_split2 < 0 || !std::isfinite(params.pow_split2)) {
        return std::nullopt;
    }
    arith_uint256 work = GetBitsProof(block.nBits);
    if (work == 0) return work;

    const auto is_hive = [&](const CBlockIndex& index) { return index.nNonce == params.nonce_marker; };
    const CBlockIndex* prev = block.pprev;
    if (is_hive(block)) {
        // The preceding PoW contribution predates the activation-gated boost.
        while (prev && is_hive(*prev)) prev = prev->pprev;
        if (!prev) return std::nullopt;
        const auto preceding_work = GetBitsProof(prev->nBits);
        if (preceding_work == 0) return preceding_work;
        work += preceding_work;
        if (active_for_child) {
            const double ratio = std::min(HiveDifficulty(block.nBits) / params.max_hive_difficulty, 1.0);
            // Round the product before addition as in the legacy non-FMA build.
            const volatile double scaled = ratio * (params.max_hive_weight - params.min_hive_weight);
            work *= static_cast<uint32_t>(std::floor(scaled + params.min_hive_weight));
        }
    } else if (active_for_child) {
        uint32_t weight = params.max_pow_weight;
        double difficulty{0};
        for (; weight > 0; --weight) {
            if (!prev) return std::nullopt;
            if (is_hive(*prev)) {
                difficulty = HiveDifficulty(prev->nBits);
                break;
            }
            if (!prev->pprev) return std::nullopt; // Legacy asserts even on the last miss.
            prev = prev->pprev;
        }
        if (difficulty < params.pow_split1) weight >>= 1;
        if (difficulty < params.pow_split2) weight >>= 1;
        work *= std::max(weight, uint32_t{1});
    }
    return work;
}

HiveChainworkState::HiveChainworkState(const CBlockIndex& chain_start,
                                       const HiveChainworkParams& params,
                                       int activation_height)
    : m_params{params}, m_activation_height{activation_height}
{
    const uint64_t max_ancestry{static_cast<uint64_t>(m_params.max_pow_weight) + 1};
    const CBlockIndex* cursor{&chain_start};
    while (cursor) {
        const bool is_hive{cursor->nNonce == m_params.nonce_marker};
        if (is_hive && !m_have_recent_hive && m_ancestor_depth < m_params.max_pow_weight) {
            m_recent_hive_bits = cursor->nBits;
            m_have_recent_hive = true;
            m_blocks_since_hive = m_ancestor_depth;
        }
        if (!is_hive && !m_have_last_pow) {
            m_last_pow_bits = cursor->nBits;
            m_have_last_pow = true;
        }
        if (m_ancestor_depth < max_ancestry) ++m_ancestor_depth;
        if (m_have_last_pow && (m_have_recent_hive || m_ancestor_depth >= max_ancestry)) break;
        cursor = cursor->pprev;
    }
}

HiveChainworkState::HiveChainworkState(const CBlockIndex& chain_start,
                                       const HiveChainworkParams& params,
                                       const Consensus::Params& consensus)
    : HiveChainworkState{chain_start, params, consensus.maza.hive_activation_height}
{
    VersionBitsCache versionbits_cache;
    const auto& deployment{consensus.vDeployments[Consensus::DEPLOYMENT_MAZA_MINOTAURX]};
    m_consensus = &consensus;
    m_period = deployment.period;
    m_threshold = deployment.threshold;
    m_bit = deployment.bit;
    m_start_time = deployment.nStartTime;
    m_timeout = deployment.nTimeout;
    m_min_activation_height = deployment.min_activation_height;
    if (m_period == 0 || m_threshold == 0 || m_threshold > m_period || m_bit < 0 || m_bit >= 29) {
        m_period = 0;
        return;
    }
    const auto info{versionbits_cache.Info(chain_start, consensus, Consensus::DEPLOYMENT_MAZA_MINOTAURX)};
    m_deployment_state = StateFromName(info.next_state);
    const int period_begin{((chain_start.nHeight + 1) / static_cast<int>(m_period)) * static_cast<int>(m_period)};
    for (const CBlockIndex* cursor{&chain_start}; cursor && cursor->nHeight >= period_begin; cursor = cursor->pprev) {
        if ((cursor->nVersion & VERSIONBITS_TOP_MASK) == VERSIONBITS_TOP_BITS &&
            (static_cast<uint32_t>(cursor->nVersion) & (uint32_t{1} << m_bit)) != 0) ++m_signals;
    }
    for (const CBlockIndex* cursor{&chain_start}; cursor && m_recent_times.size() < 11; cursor = cursor->pprev) {
        m_recent_times.push_front(cursor->GetBlockTime());
    }
}

std::optional<arith_uint256> HiveChainworkState::AddHeader(const CBlockHeader& header, int height)
{
    if (m_params.max_hive_weight < m_params.min_hive_weight ||
        m_params.max_hive_difficulty <= 0 || !std::isfinite(m_params.max_hive_difficulty) ||
        m_params.pow_split1 < 0 || !std::isfinite(m_params.pow_split1) ||
        m_params.pow_split2 < 0 || !std::isfinite(m_params.pow_split2)) {
        return std::nullopt;
    }

    arith_uint256 work{GetBitsProof(header.nBits)};
    if (work == 0) return work;

    if (m_consensus && m_period == 0) return std::nullopt;
    const bool active_for_child{m_consensus ? m_deployment_state == 3 : height > m_activation_height};
    if (header.nNonce == m_params.nonce_marker) {
        if (m_have_last_pow) {
            const arith_uint256 previous_work{GetBitsProof(m_last_pow_bits)};
            if (previous_work == 0) return previous_work;
            work += previous_work;
            if (active_for_child) {
                const double ratio{std::min(HiveDifficulty(header.nBits) / m_params.max_hive_difficulty, 1.0)};
                const volatile double scaled{ratio * (m_params.max_hive_weight - m_params.min_hive_weight)};
                work *= static_cast<uint32_t>(std::floor(scaled + m_params.min_hive_weight));
            }
        } else {
            // GetMazaBlockProof falls back to the raw candidate proof when the
            // weighted helper cannot establish the required predecessor.
            work = GetBitsProof(header.nBits);
        }
        m_recent_hive_bits = header.nBits;
        m_have_recent_hive = true;
        m_blocks_since_hive = 0;
    } else {
        if (active_for_child) {
            uint32_t weight{m_params.max_pow_weight};
            double difficulty{0};
            if (m_have_recent_hive && m_blocks_since_hive < m_params.max_pow_weight) {
                weight -= m_blocks_since_hive;
                difficulty = HiveDifficulty(m_recent_hive_bits);
            } else if (m_params.max_pow_weight > 0 &&
                       m_ancestor_depth <= static_cast<uint64_t>(m_params.max_pow_weight)) {
                // Match GetMazaBlockProof's raw-proof fallback for incomplete
                // ancestry at the beginning of a chain or a snapshot boundary.
                weight = 0;
                difficulty = std::numeric_limits<double>::infinity();
            } else {
                weight = 0;
            }
            if (difficulty == std::numeric_limits<double>::infinity()) {
                // Leave the raw candidate proof unchanged.
            } else {
                if (difficulty < m_params.pow_split1) weight >>= 1;
                if (difficulty < m_params.pow_split2) weight >>= 1;
                work *= std::max(weight, uint32_t{1});
            }
        }
        m_last_pow_bits = header.nBits;
        m_have_last_pow = true;
        if (m_have_recent_hive) {
            if (++m_blocks_since_hive >= m_params.max_pow_weight) m_have_recent_hive = false;
        }
    }
    if (m_ancestor_depth < static_cast<uint64_t>(m_params.max_pow_weight) + 1) ++m_ancestor_depth;
    if (m_consensus) {
        m_recent_times.push_back(header.nTime);
        if (m_recent_times.size() > 11) m_recent_times.pop_front();
        if ((static_cast<uint32_t>(header.nVersion) & VERSIONBITS_TOP_MASK) == VERSIONBITS_TOP_BITS &&
            (static_cast<uint32_t>(header.nVersion) & (uint32_t{1} << m_bit)) != 0) ++m_signals;
        if ((static_cast<uint32_t>(height + 1) % m_period) == 0) {
            auto times{m_recent_times};
            std::sort(times.begin(), times.end());
            const int64_t mtp{times.empty() ? 0 : times[times.size() / 2]};
            if (m_deployment_state == 0 && mtp >= m_start_time) m_deployment_state = 1;
            else if (m_deployment_state == 1) {
                if (m_signals >= m_threshold) m_deployment_state = 2;
                else if (mtp >= m_timeout) m_deployment_state = 4;
            } else if (m_deployment_state == 2 && height + 1 >= m_min_activation_height) {
                m_deployment_state = 3;
            }
            m_signals = 0;
        }
    }
    return work;
}
} // namespace maza
