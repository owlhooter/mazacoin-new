# Copyright (c) 2023-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

add_library(bitcoin_crypto STATIC EXCLUDE_FROM_ALL
  $<$<NOT:$<STREQUAL:${CMAKE_SYSTEM_NAME},Generic>>:aes.cpp>
  chacha20.cpp
  chacha20poly1305.cpp
  hex_base.cpp
  hkdf_sha256_32.cpp
  hmac_sha256.cpp
  hmac_sha512.cpp
  muhash.cpp
  poly1305.cpp
  ripemd160.cpp
  sha1.cpp
  sha256.cpp
  sha256_sse4.cpp
  sha3.cpp
  sha512.cpp
  siphash.cpp
  ../support/cleanse.cpp
  $<$<NOT:$<STREQUAL:${CMAKE_SYSTEM_NAME},Generic>>:../support/lockedpool.cpp>
)

target_link_libraries(bitcoin_crypto
  PRIVATE
    core_interface
)

if(HAVE_SSE41)
  target_compile_definitions(bitcoin_crypto PRIVATE ENABLE_SSE41)
  target_sources(bitcoin_crypto PRIVATE sha256_sse41.cpp)
  set_property(SOURCE sha256_sse41.cpp PROPERTY
    COMPILE_OPTIONS ${SSE41_CXXFLAGS}
  )
endif()

if(HAVE_AVX2)
  target_compile_definitions(bitcoin_crypto PRIVATE ENABLE_AVX2)
  target_sources(bitcoin_crypto PRIVATE sha256_avx2.cpp)
  set_property(SOURCE sha256_avx2.cpp PROPERTY
    COMPILE_OPTIONS ${AVX2_CXXFLAGS}
  )
endif()

if(HAVE_SSE41 AND HAVE_X86_SHANI)
  target_compile_definitions(bitcoin_crypto PRIVATE ENABLE_SSE41 ENABLE_X86_SHANI)
  target_sources(bitcoin_crypto PRIVATE sha256_x86_shani.cpp)
  set_property(SOURCE sha256_x86_shani.cpp PROPERTY
    COMPILE_OPTIONS ${SSE41_CXXFLAGS} ${X86_SHANI_CXXFLAGS}
  )
endif()

if(HAVE_ARM_SHANI)
  target_compile_definitions(bitcoin_crypto PRIVATE ENABLE_ARM_SHANI)
  target_sources(bitcoin_crypto PRIVATE sha256_arm_shani.cpp)
  set_property(SOURCE sha256_arm_shani.cpp PROPERTY
    COMPILE_OPTIONS ${ARM_SHANI_CXXFLAGS}
  )
endif()

# Isolate vendored C sources and toolchain options from upstream crypto.
add_library(maza_minotaur_vendor STATIC EXCLUDE_FROM_ALL
  minotaurx/blake.c
  minotaurx/bmw.c
  minotaurx/cubehash.c
  minotaurx/echo.c
  minotaurx/fugue.c
  minotaurx/groestl.c
  minotaurx/hamsi.c
  minotaurx/jh.c
  minotaurx/keccak.c
  minotaurx/luffa.c
  minotaurx/shabal.c
  minotaurx/shavite.c
  minotaurx/simd.c
  minotaurx/skein.c
  minotaurx/sph_sha2big.c
  minotaurx/whirlpool.c
  minotaurx/yespower/crypto/sha256.c
  minotaurx/yespower/yespower.c
)
set_target_properties(maza_minotaur_vendor PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON)
# yespower.c emits informational #warning notes ("AVX ... That's OK."). Do not
# touch the vendored file; just keep the notes from being promoted to hard
# errors by -Werror CI envs (clang: -W#warnings; gcc: -Werror=cpp).
if(CMAKE_C_COMPILER_ID MATCHES "Clang")
  target_compile_options(maza_minotaur_vendor PRIVATE "-Wno-#warnings")
else()
  target_compile_options(maza_minotaur_vendor PRIVATE "-Wno-error=cpp")
endif()

add_library(maza_minotaur STATIC EXCLUDE_FROM_ALL maza_minotaur.cpp)
target_include_directories(maza_minotaur SYSTEM PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/minotaurx)
target_link_libraries(maza_minotaur PRIVATE core_interface bitcoin_consensus maza_minotaur_vendor)
