// Distributed under the MIT software license, see COPYING.
#ifndef BITCOIN_CONSENSUS_MAZA_HIVE_BEEKEEPER_H
#define BITCOIN_CONSENSUS_MAZA_HIVE_BEEKEEPER_H

#include <cstdint>
#include <optional>
#include <string_view>
#include <uint256.h>
#include <util/strencodings.h>

namespace maza {

/**
 * Tip-driven BeeKeeper wake state.
 *
 * The legacy worker is woken by a new chain tip and must not retry the same
 * tip indefinitely.  This small, thread-free state machine is the seam used by
 * the node worker: submit the active tip before attempting wallet/BCT work,
 * and call Reset() only after a new tip notification.  It deliberately carries
 * no wallet or node singleton, making the retry contract testable in isolation.
 */
class BeeKeeperWakeState
{
public:
    struct AttemptPayload {
        std::string_view bct_txid;
        std::string_view deterministic_challenge;
        int bct_height{-1};
    };
    struct GateInput {
        bool initial_download{true};
        bool chain_connected{false};
        bool wallet_available{false};
        bool wallet_unlocked{false};
        bool mature_bct_available{false};
        int tip_height{-1};
        int bct_height{-1};
    };

    enum class GateResult {
        WAIT_INITIAL_DOWNLOAD,
        WAIT_CHAIN,
        WAIT_WALLET,
        WAIT_MATURE_BCT,
        READY,
    };

    /** Apply the legacy BusyBees gates without consuming the tip wake. */
    static GateResult EvaluateGates(const GateInput& input)
    {
        if (input.initial_download) return GateResult::WAIT_INITIAL_DOWNLOAD;
        if (!input.chain_connected) return GateResult::WAIT_CHAIN;
        if (!input.wallet_available || !input.wallet_unlocked) return GateResult::WAIT_WALLET;
        if (!input.mature_bct_available || input.bct_height < 0 || input.bct_height > input.tip_height) {
            return GateResult::WAIT_MATURE_BCT;
        }
        return GateResult::READY;
    }

    /**
     * Validate the wallet-owned attempt payload after the BusyBees gates pass.
     * The lifecycle worker supplies these values from a mature wallet BCT;
     * keeping this contract here prevents a partially selected BCT from
     * reaching proof signing or internal block processing.
     */
    static bool CanAttempt(const GateInput& input, std::string_view bct_txid,
                           std::string_view deterministic_challenge)
    {
        return EvaluateGates(input) == GateResult::READY &&
               bct_txid.size() == 64 && IsHex(bct_txid) &&
               deterministic_challenge.size() >= 64 &&
               deterministic_challenge.size() % 64 == 0 && IsHex(deterministic_challenge);
    }

    /**
     * Build the only payload accepted by the wallet-owned solver callback.
     * Keeping this construction adjacent to the gate prevents lifecycle code
     * from passing a partially selected BCT into proof signing or processing.
     */
    static std::optional<AttemptPayload> BuildAttempt(const GateInput& input,
                                                      std::string_view bct_txid,
                                                      std::string_view deterministic_challenge)
    {
        if (!CanAttempt(input, bct_txid, deterministic_challenge)) return std::nullopt;
        return AttemptPayload{bct_txid, deterministic_challenge, input.bct_height};
    }

    /** Return true exactly once for each distinct non-null tip. */
    bool ShouldAttempt(const uint256& tip_hash, int tip_height)
    {
        if (tip_height < 0 || tip_hash.IsNull()) return false;
        if (m_tip && *m_tip == tip_hash && m_height == tip_height) return false;
        m_tip = tip_hash;
        m_height = tip_height;
        return true;
    }

    /** Clear state during shutdown or chain reset. */
    void Reset()
    {
        m_tip.reset();
        m_height = -1;
    }

    std::optional<uint256> LastTip() const { return m_tip; }
    int LastHeight() const { return m_height; }

private:
    std::optional<uint256> m_tip;
    int m_height{-1};
};

} // namespace maza

#endif // BITCOIN_CONSENSUS_MAZA_HIVE_BEEKEEPER_H
