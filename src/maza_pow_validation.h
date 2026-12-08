// Copyright (c) 2026 The Maza developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_MAZA_POW_VALIDATION_H
#define BITCOIN_MAZA_POW_VALIDATION_H

#include <consensus/params.h>

#include <optional>

class CBlockHeader;
class CBlockIndex;
enum class ChainType;

namespace maza {
enum class MiningEra { HISTORICAL_SHA256, LWMA };

/** Outcome of the live-path proof check for a Maza public-chain header. */
enum class LiveProofStatus {
    VALID,
    /** Hive marker candidate: the Hive block gate (P0-2e) is not wired into
     *  the live path yet; callers must fail closed, not accept. */
    HIVE_PENDING,
    INVALID,
};

/**
 * Live proof-of-work check for Maza public chains (consensus.maza.enabled).
 * Non-Hive headers verify the legacy independent proof hash (double-SHA256
 * before the hash-switch time or for algorithm byte 0, MinotaurX for byte 1)
 * against the legacy larger PoW limit, mirroring CheckArchivedHeaderPoW.
 * No difficulty, timestamp, Hive or ancestry checks are performed here.
 */
LiveProofStatus CheckLiveHeaderProof(const CBlockHeader& header, const Consensus::Params& params);

enum class HeaderPoWResult {
    VALID,
    UNSUPPORTED_CHAIN,
    WRONG_GENESIS,
    WRONG_PREVIOUS_BLOCK,
    HIVE_NOT_CHECKED,
    UNKNOWN_ALGORITHM,
    WRONG_DIFFICULTY,
    INVALID_PROOF,
};

/** Offline proof-of-work check only, not full header or block validation.
 * The caller provides already validated, contiguous ancestry and an independently
 * determined mining era. No versionbits state, Hive proof, timestamp or chainwork
 * is verified here. A Hive result must never be treated as a valid proof.
 */
HeaderPoWResult CheckArchivedHeaderPoW(const CBlockHeader& header, const CBlockIndex* previous, ChainType chain, MiningEra era);
} // namespace maza

#endif // BITCOIN_MAZA_POW_VALIDATION_H
