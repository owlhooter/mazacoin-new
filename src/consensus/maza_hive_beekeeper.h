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
        int gestation_blocks{-1};
        int lifespan_blocks{-1};
        int best_header_height{-1};
        bool best_header_matches_tip{false};
        bool hive_streak_available{true};
        bool hive_active{false};
    };

    enum class GateResult {
        WAIT_INITIAL_DOWNLOAD,
        WAIT_CHAIN,
        WAIT_HEADER_SYNC,
        WAIT_HIVE_INACTIVE,
        WAIT_WALLET,
        WAIT_MATURE_BCT,
        READY,
        WAIT_HIVE_STREAK,
        DISABLED,
    };

    static bool IsBctMature(int tip_height, uint32_t bct_height, int gestation_blocks)
    {
        return tip_height >= 0 && gestation_blocks >= 0 &&
               bct_height <= static_cast<uint32_t>(tip_height) &&
               tip_height - static_cast<int>(bct_height) > gestation_blocks;
    }

    /** Require the wallet-miner's legacy strict-maturity, inclusive-expiry window. */
    static bool IsBctWithinLifetime(int tip_height, uint32_t bct_height,
                                    int gestation_blocks, int lifespan_blocks)
    {
        if (tip_height < 0 || gestation_blocks < 0 || lifespan_blocks < 0 ||
            bct_height > static_cast<uint32_t>(tip_height)) {
            return false;
        }
        const int64_t age{static_cast<int64_t>(tip_height) - bct_height};
        const int64_t maximum_age{static_cast<int64_t>(gestation_blocks) + lifespan_blocks};
        // Legacy GetBCTs marks a BCT mature only when depth is strictly
        // greater than gestation; the expiration boundary is inclusive.
        return age > gestation_blocks && age <= maximum_age;
    }

    static bool HeadersSynchronized(int tip_height, int best_header_height,
                                    bool best_header_matches_tip)
    {
        return tip_height >= 0 && best_header_height == tip_height &&
               best_header_matches_tip;
    }

    /** Apply the legacy BusyBees gates without consuming the tip wake. */
    static GateResult EvaluateGates(const GateInput& input)
    {
        if (input.initial_download) return GateResult::WAIT_INITIAL_DOWNLOAD;
        if (!input.chain_connected) return GateResult::WAIT_CHAIN;
        // IBD can be false after minimum chainwork is reached while block
        // bodies still lag the best known header chain. Never prepare Hive
        // work against that stale validated tip.
        if (!HeadersSynchronized(input.tip_height, input.best_header_height,
                                 input.best_header_matches_tip)) {
            return GateResult::WAIT_HEADER_SYNC;
        }
        if (!input.hive_active) return GateResult::WAIT_HIVE_INACTIVE;
        if (!input.hive_streak_available) return GateResult::WAIT_HIVE_STREAK;
        if (!input.wallet_available || !input.wallet_unlocked) return GateResult::WAIT_WALLET;
        if (!input.mature_bct_available || input.bct_height < 0 ||
            !IsBctWithinLifetime(input.tip_height, static_cast<uint32_t>(input.bct_height),
                                 input.gestation_blocks, input.lifespan_blocks)) {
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

    /** Return true for a new tip, or for the single permitted retry. */
    bool ShouldAttempt(const uint256& tip_hash, int tip_height)
    {
        if (tip_height < 0 || tip_hash.IsNull()) return false;
        if (m_tip && *m_tip == tip_hash && m_height == tip_height) {
            if (!m_retry_pending) return false;
            m_retry_pending = false;
            return true;
        }
        m_tip = tip_hash;
        m_height = tip_height;
        m_retry_used = false;
        m_retry_pending = false;
        return true;
    }

    /** Permit one retry of the current tip after a failed internal attempt. */
    bool RetryCurrentTip()
    {
        if (!m_tip || m_retry_used) return false;
        m_retry_used = true;
        m_retry_pending = true;
        return true;
    }

    /** A failed submission may arm a retry only for the solved tip. */
    static bool RetryBelongsToTip(const uint256& solved_hash, int solved_height,
                                  const uint256& active_hash, int active_height)
    {
        return solved_height >= 0 && solved_hash == active_hash &&
               solved_height == active_height;
    }

    /** Arm the bounded retry only when the failed submission is still current. */
    bool RetryIfActive(const uint256& solved_hash, int solved_height,
                       const uint256& active_hash, int active_height)
    {
        return RetryBelongsToTip(solved_hash, solved_height, active_hash, active_height) &&
               m_tip && *m_tip == solved_hash && m_height == solved_height &&
               RetryCurrentTip();
    }

    /** Check retry eligibility without consuming the one-shot retry budget. */
    bool CanRetryIfActive(const uint256& solved_hash, int solved_height,
                          const uint256& active_hash, int active_height) const
    {
        return RetryBelongsToTip(solved_hash, solved_height, active_hash, active_height) &&
               m_tip && *m_tip == solved_hash && m_height == solved_height && !m_retry_used;
    }

    /** Clear state during shutdown or chain reset. */
    void Reset()
    {
        m_tip.reset();
        m_height = -1;
        m_retry_used = false;
        m_retry_pending = false;
    }

    std::optional<uint256> LastTip() const { return m_tip; }
    int LastHeight() const { return m_height; }

private:
    std::optional<uint256> m_tip;
    int m_height{-1};
    bool m_retry_used{false};
    bool m_retry_pending{false};
};

} // namespace maza

#endif // BITCOIN_CONSENSUS_MAZA_HIVE_BEEKEEPER_H
