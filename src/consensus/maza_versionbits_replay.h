// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_MAZA_VERSIONBITS_REPLAY_H
#define BITCOIN_CONSENSUS_MAZA_VERSIONBITS_REPLAY_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace maza {
enum class ReplayNetwork { MAINNET, TESTNET };
enum class ReplayDeployment { CSV, SEGWIT, MINOTAURX };
enum class ReplayState { DEFINED, STARTED, LOCKED_IN, ACTIVE, FAILED };

struct ReplayHeader {
    uint32_t time;
    uint32_t version;
};

struct ReplayResult {
    ReplayState state;
    std::size_t since_height;
    bool operator==(const ReplayResult&) const = default;
};

/** Historical Maza 0.16.4 state for the block AFTER the supplied tip.
 * Supply a contiguous, oldest-first branch beginning at genesis (height 0).
 * Empty history asks for genesis's state. Does not validate headers or the chain.
 */
ReplayResult ReplayVersionBits(std::span<const ReplayHeader> history, ReplayNetwork network, ReplayDeployment deployment);

/** Incremental counterpart for an already validated, contiguous branch.
 * Append genesis first, then append only children of the current tip. Copy
 * at a common parent before appending either fork's suffix. No validation,
 * shared cache, or history ownership. Storage is independent of branch length.
 */
class ReplayVersionBitsCursor
{
public:
    explicit ReplayVersionBitsCursor(ReplayNetwork network) : m_network{network} {}

    /** The appended header is at NextHeight() before this call. */
    void Append(ReplayHeader header);

    /** State and since-height for the next candidate, not the appended tip. */
    ReplayResult Next(ReplayDeployment deployment) const;
    std::size_t NextHeight() const { return m_height; }

private:
    ReplayNetwork m_network;
    std::size_t m_height{0};
    std::array<uint32_t, 11> m_times{};
    std::array<std::size_t, 3> m_votes{};
    std::array<ReplayResult, 3> m_results{}; // zero-initialized to DEFINED at genesis
};
} // namespace maza

#endif // BITCOIN_CONSENSUS_MAZA_VERSIONBITS_REPLAY_H
