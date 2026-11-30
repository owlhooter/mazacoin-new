// Copyright (c) 2019-2021 The Litecoin Cash Core developers
// Copyright (c) 2026 The Maza developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <crypto/maza_minotaur.h>

#include <primitives/block.h>
#include <streams.h>

#include <sph_blake.h>
#include <sph_bmw.h>
#include <sph_cubehash.h>
#include <sph_echo.h>
#include <sph_fugue.h>
#include <sph_groestl.h>
#include <sph_hamsi.h>
#include <sph_jh.h>
#include <sph_keccak.h>
#include <sph_luffa.h>
#include <sph_sha2.h>
#include <sph_shabal.h>
#include <sph_shavite.h>
#include <sph_simd.h>
#include <sph_skein.h>
#include <sph_whirlpool.h>
#include <yespower/yespower.h>

#include <array>
#include <cstddef>
#include <cstdint>

namespace maza {
namespace {
struct alignas(uint64_t) Digest {
    std::array<unsigned char, 64> bytes{};
};

using Hash512 = Digest (*)(std::span<const std::byte>);

template <typename Context, auto Init, auto Update, auto Close>
Digest HashPhase(std::span<const std::byte> input)
{
    Context context;
    Digest digest;
    // The legacy empty-input path still supplies a valid pointer to SPHlib.
    constexpr std::byte empty{};
    Init(&context);
    Update(&context, input.empty() ? &empty : input.data(), input.size());
    Close(&context, digest.bytes.data());
    return digest;
}

#define MAZA_SPH_PHASE(name) HashPhase<sph_##name##_context, sph_##name##_init, sph_##name, sph_##name##_close>
constexpr std::array<Hash512, 16> PHASES{
    MAZA_SPH_PHASE(blake512), MAZA_SPH_PHASE(bmw512), MAZA_SPH_PHASE(cubehash512),
    MAZA_SPH_PHASE(echo512), MAZA_SPH_PHASE(fugue512), MAZA_SPH_PHASE(groestl512),
    MAZA_SPH_PHASE(hamsi512), MAZA_SPH_PHASE(sha512), MAZA_SPH_PHASE(jh512),
    MAZA_SPH_PHASE(keccak512), MAZA_SPH_PHASE(luffa512), MAZA_SPH_PHASE(shabal512),
    MAZA_SPH_PHASE(shavite512), MAZA_SPH_PHASE(simd512), MAZA_SPH_PHASE(skein512),
    MAZA_SPH_PHASE(whirlpool),
};
#undef MAZA_SPH_PHASE

// Minotaur's 22-node graph. Choose the left/right edge by the low bit of
// the final digest byte. Every path ends at node 21 after seven hashes.
constexpr std::array<std::array<size_t, 2>, 21> EDGES{{
    {1, 2}, {3, 4}, {5, 6}, {7, 8}, {9, 10}, {11, 12}, {13, 14},
    {15, 16}, {15, 16}, {15, 16}, {15, 16}, {17, 18}, {17, 18},
    {17, 18}, {17, 18}, {19, 20}, {19, 20}, {19, 20}, {19, 20}, {21, 21}, {21, 21},
}};
} // namespace

std::optional<uint256> MinotaurHash(std::span<const std::byte> input, bool hardened)
{
    const Digest initial{PHASES[7](input)}; // SHA-512 seeds the phase at each node.
    Digest hash{initial};
    for (size_t node = 0; ; node = EDGES[node][hash.bytes.back() & 1]) {
        if (node == EDGES.size() && hardened) {
            static constexpr unsigned char PERSONALIZATION[]{"et in arcadia ego"};
            static constexpr yespower_params_t PARAMS{YESPOWER_1_0, 2048, 8, PERSONALIZATION, sizeof(PERSONALIZATION) - 1};
            yespower_binary_t result;
            if (yespower_tls(hash.bytes.data(), hash.bytes.size(), &PARAMS, &result) != 0) return std::nullopt;
            return uint256{std::span{result.uc}};
        }
        hash = PHASES[initial.bytes[node] % PHASES.size()](std::as_bytes(std::span{hash.bytes}));
        if (node == EDGES.size()) return uint256{std::span{hash.bytes}.first<32>()};
    }
}

std::optional<uint256> LegacyHeaderPoWHash(const CBlockHeader& header, uint32_t fork_time)
{
    if (header.nTime <= fork_time) return header.GetHash();

    // Interpret the historical bits without implementation-defined signed shifts.
    const uint32_t algorithm{(static_cast<uint32_t>(header.nVersion) >> 16) & 0xffU};
    if (algorithm == 0) return header.GetHash();
    if (algorithm != 1) return std::nullopt;

    // Use the wire serialization rather than hashing an in-memory struct.
    std::array<std::byte, 80> serialized{};
    SpanWriter{serialized} << header;
    return MinotaurHash(serialized, /*hardened=*/true);
}
} // namespace maza
