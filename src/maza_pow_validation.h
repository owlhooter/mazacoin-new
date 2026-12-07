// Copyright (c) 2026 The Maza developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_MAZA_POW_VALIDATION_H
#define BITCOIN_MAZA_POW_VALIDATION_H

class CBlockHeader;
class CBlockIndex;
enum class ChainType;

namespace maza {
enum class MiningEra { HISTORICAL_SHA256, LWMA };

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
