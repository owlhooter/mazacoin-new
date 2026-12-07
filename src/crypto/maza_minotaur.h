// Copyright (c) 2026 The Maza developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_CRYPTO_MAZA_MINOTAUR_H
#define BITCOIN_CRYPTO_MAZA_MINOTAUR_H

#include <uint256.h>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

class CBlockHeader;

namespace maza {
/** Hash bytes using legacy Minotaur (classical) or MinotaurX (hardened). */
std::optional<uint256> MinotaurHash(std::span<const std::byte> input, bool hardened);

/**
 * Historical PoW hash selection for non-Hive headers. An unknown algorithm
 * or hashing failure returns nullopt; the caller must not accept the proof.
 * This never changes the SHA-256d block identifier. The caller determines
 * applicability using the chain's full contextual consensus rules.
 */
std::optional<uint256> LegacyHeaderPoWHash(const CBlockHeader& header, uint32_t fork_time);
} // namespace maza

#endif // BITCOIN_CRYPTO_MAZA_MINOTAUR_H
