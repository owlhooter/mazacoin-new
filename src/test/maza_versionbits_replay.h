// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_TEST_MAZA_VERSIONBITS_REPLAY_H
#define BITCOIN_TEST_MAZA_VERSIONBITS_REPLAY_H

#include <cstddef>
#include <cstdint>
#include <span>

namespace maza::test {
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
} // namespace maza::test

#endif // BITCOIN_TEST_MAZA_VERSIONBITS_REPLAY_H
