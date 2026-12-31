# Copyright (c) 2023-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

add_executable(test_maza_chainparams maza_chainparams_tests.cpp)
target_link_libraries(test_maza_chainparams PRIVATE core_interface bitcoin_common)
add_test(NAME maza_chainparams COMMAND test_maza_chainparams)

add_executable(test_maza_amount maza_amount_tests.cpp)
target_link_libraries(test_maza_amount PRIVATE core_interface bitcoin_node)
add_test(NAME maza_amount COMMAND test_maza_amount)

add_executable(test_maza_sha256_pow maza_sha256_pow_main.cpp maza_sha256_pow_tests.cpp)
target_link_libraries(test_maza_sha256_pow PRIVATE core_interface bitcoin_node Boost::headers)
add_test(NAME maza_sha256_pow COMMAND test_maza_sha256_pow --report_level=detailed)

add_executable(test_maza_minotaur maza_minotaur_tests.cpp)
target_link_libraries(test_maza_minotaur PRIVATE core_interface bitcoin_common maza_minotaur)
add_test(NAME maza_minotaur COMMAND test_maza_minotaur)

add_executable(test_maza_lwma maza_lwma_tests.cpp)
target_link_libraries(test_maza_lwma PRIVATE core_interface bitcoin_node)
add_test(NAME maza_lwma COMMAND test_maza_lwma)

add_executable(test_maza_pow_validation maza_pow_validation_tests.cpp)
target_link_libraries(test_maza_pow_validation PRIVATE core_interface bitcoin_node maza_minotaur)
add_test(NAME maza_pow_validation COMMAND test_maza_pow_validation)

add_executable(test_maza_header_context maza_header_context_tests.cpp)
target_link_libraries(test_maza_header_context PRIVATE core_interface bitcoin_common)
add_test(NAME maza_header_context COMMAND test_maza_header_context)

add_executable(test_maza_hive_age maza_hive_age_tests.cpp)
target_link_libraries(test_maza_hive_age PRIVATE core_interface)
add_test(NAME maza_hive_age COMMAND test_maza_hive_age)

add_executable(maza_hive_wallet_status_tests maza_hive_wallet_status_tests.cpp)
target_include_directories(maza_hive_wallet_status_tests PRIVATE ${PROJECT_SOURCE_DIR}/src)
add_test(NAME maza_hive_wallet_status_tests COMMAND maza_hive_wallet_status_tests)

add_executable(test_maza_hive_proof_decode maza_hive_proof_decode_tests.cpp)
target_link_libraries(test_maza_hive_proof_decode PRIVATE core_interface bitcoin_common)
add_test(NAME maza_hive_proof_decode COMMAND test_maza_hive_proof_decode)

add_executable(test_maza_hive_bct_lookup maza_hive_bct_lookup_tests.cpp)
target_link_libraries(test_maza_hive_bct_lookup PRIVATE core_interface bitcoin_common)
add_test(NAME maza_hive_bct_lookup COMMAND test_maza_hive_bct_lookup)

add_executable(test_maza_bct_merkle maza_bct_merkle_tests.cpp)
target_link_libraries(test_maza_bct_merkle PRIVATE core_interface bitcoin_node)
add_test(NAME maza_bct_merkle COMMAND test_maza_bct_merkle)

add_executable(test_maza_hive_bct_exclusion maza_hive_bct_exclusion_tests.cpp)
target_link_libraries(test_maza_hive_bct_exclusion PRIVATE core_interface bitcoin_common)
add_test(NAME maza_hive_bct_exclusion COMMAND test_maza_hive_bct_exclusion)

add_executable(test_maza_hive_bee_count maza_hive_bee_count_tests.cpp)
target_link_libraries(test_maza_hive_bee_count PRIVATE core_interface)
add_test(NAME maza_hive_bee_count COMMAND test_maza_hive_bee_count)

add_executable(test_maza_hive_challenge maza_hive_challenge_tests.cpp)
target_link_libraries(test_maza_hive_challenge PRIVATE core_interface bitcoin_common)
add_test(NAME maza_hive_challenge COMMAND test_maza_hive_challenge)

add_executable(test_maza_hive_signature maza_hive_signature_tests.cpp)
target_link_libraries(test_maza_hive_signature PRIVATE core_interface bitcoin_common)
add_test(NAME maza_hive_signature COMMAND test_maza_hive_signature)

add_executable(test_maza_hive_bee_selection maza_hive_bee_selection_tests.cpp)
target_link_libraries(test_maza_hive_bee_selection PRIVATE core_interface bitcoin_common maza_minotaur)
add_test(NAME maza_hive_bee_selection COMMAND test_maza_hive_bee_selection)

add_executable(test_maza_hive_coinbase_cap maza_hive_coinbase_cap_tests.cpp)
target_link_libraries(test_maza_hive_coinbase_cap PRIVATE core_interface)
add_test(NAME maza_hive_coinbase_cap COMMAND test_maza_hive_coinbase_cap)

add_executable(test_maza_hive_streak maza_hive_streak_tests.cpp)
target_link_libraries(test_maza_hive_streak PRIVATE core_interface bitcoin_common)
add_test(NAME maza_hive_streak COMMAND test_maza_hive_streak)

add_executable(test_maza_hive_sma maza_hive_sma_tests.cpp)
target_link_libraries(test_maza_hive_sma PRIVATE core_interface bitcoin_common bitcoin_node)
add_test(NAME maza_hive_sma COMMAND test_maza_hive_sma)

add_executable(test_maza_hive_chainwork maza_hive_chainwork_tests.cpp ../consensus/maza_hive_chainwork.cpp)
target_link_libraries(test_maza_hive_chainwork PRIVATE core_interface bitcoin_node)
add_test(NAME maza_hive_chainwork COMMAND test_maza_hive_chainwork)

add_executable(test_maza_hive_block_gate maza_hive_block_gate_tests.cpp)
target_link_libraries(test_maza_hive_block_gate PRIVATE core_interface bitcoin_common maza_minotaur)
add_test(NAME maza_hive_block_gate COMMAND test_maza_hive_block_gate)

add_executable(test_maza_hive_solver maza_hive_solver_tests.cpp)
target_link_libraries(test_maza_hive_solver PRIVATE core_interface maza_minotaur)
add_test(NAME maza_hive_solver COMMAND test_maza_hive_solver)

add_executable(test_maza_hive_bct_collector maza_hive_bct_collector_tests.cpp)
target_link_libraries(test_maza_hive_bct_collector PRIVATE core_interface maza_minotaur)
add_test(NAME maza_hive_bct_collector COMMAND test_maza_hive_bct_collector)

add_executable(test_maza_hive_busybees maza_hive_busybees_tests.cpp)
target_link_libraries(test_maza_hive_busybees PRIVATE core_interface maza_minotaur)
add_test(NAME maza_hive_busybees COMMAND test_maza_hive_busybees)

add_executable(test_maza_hive_beekeeper maza_hive_beekeeper_tests.cpp)
target_link_libraries(test_maza_hive_beekeeper PRIVATE core_interface bitcoin_common)
add_test(NAME maza_hive_beekeeper COMMAND test_maza_hive_beekeeper)

add_executable(test_maza_versionbits_replay maza_versionbits_replay_tests.cpp)
target_link_libraries(test_maza_versionbits_replay PRIVATE core_interface bitcoin_common)
add_test(NAME maza_versionbits_replay COMMAND test_maza_versionbits_replay)

if(UNIX)
  add_executable(maza-archive-pow maza_archive_pow.cpp)
  target_link_libraries(maza-archive-pow PRIVATE core_interface bitcoin_node maza_minotaur)
  if(Python3_Interpreter_FOUND)
    add_test(NAME maza_archive_pow COMMAND "${Python3_EXECUTABLE}" -B
      "${PROJECT_SOURCE_DIR}/test/maza_archive_pow_tests.py" $<TARGET_FILE:maza-archive-pow>)
  endif()
  add_executable(maza-deployment-report maza_deployment_report.cpp)
  target_link_libraries(maza-deployment-report PRIVATE core_interface bitcoin_common)
  if(Python3_Interpreter_FOUND)
    add_test(NAME maza_deployment_report COMMAND "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/maza_deployment_report_test.py" $<TARGET_FILE:maza-deployment-report>)
  endif()
endif()

add_executable(test_maza_legacy_script_flags maza_legacy_script_flags_tests.cpp)
target_link_libraries(test_maza_legacy_script_flags PRIVATE core_interface)
add_test(NAME maza_legacy_script_flags COMMAND test_maza_legacy_script_flags)

add_executable(test_maza_script_execution maza_script_execution_tests.cpp)
target_link_libraries(test_maza_script_execution PRIVATE core_interface bitcoin_common)
add_test(NAME maza_script_execution COMMAND test_maza_script_execution)

add_executable(test_maza_branch_rules maza_branch_rules_tests.cpp)
target_link_libraries(test_maza_branch_rules PRIVATE core_interface bitcoin_common)
add_test(NAME maza_branch_rules COMMAND test_maza_branch_rules)

# Do not use generator expressions in test sources because the
# SOURCES property is processed to gather test suite macros.
add_executable(test_maza
  main.cpp
  addrman_tests.cpp
  allocator_tests.cpp
  amount_tests.cpp
  argsman_tests.cpp
  arith_uint256_tests.cpp
  banman_tests.cpp
  base32_tests.cpp
  base58_tests.cpp
  base64_tests.cpp
  baseindex_tests.cpp
  bech32_tests.cpp
  bip32_tests.cpp
  bip324_tests.cpp
  blockchain_tests.cpp
  blockencodings_tests.cpp
  blockfilter_index_tests.cpp
  blockfilter_tests.cpp
  blockmanager_tests.cpp
  blockpolicyestimator_tests.cpp
  bloom_tests.cpp
  bswap_tests.cpp
  btcsignals_tests.cpp
  caches_tests.cpp
  chain_tests.cpp
  chainstate_write_tests.cpp
  checkqueue_tests.cpp
  cluster_linearize_tests.cpp
  coins_tests.cpp
  coinscachepair_tests.cpp
  coinstatsindex_tests.cpp
  coinsviewoverlay_tests.cpp
  common_url_tests.cpp
  compress_tests.cpp
  crypto_tests.cpp
  cuckoocache_tests.cpp
  dbwrapper_tests.cpp
  denialofservice_tests.cpp
  descriptor_tests.cpp
  disconnected_transactions.cpp
  fees_util_tests.cpp
  feefrac_tests.cpp
  feerounder_tests.cpp
  flatfile_tests.cpp
  fs_tests.cpp
  getarg_tests.cpp
  hash_tests.cpp
  headers_sync_chainwork_tests.cpp
  httpserver_tests.cpp
  i2p_tests.cpp
  interfaces_tests.cpp
  key_io_tests.cpp
  key_tests.cpp
  logging_tests.cpp
  mempool_tests.cpp
  mempool_fee_estimator_tests.cpp
  merkle_tests.cpp
  merkleblock_tests.cpp
  miner_tests.cpp
  miniminer_tests.cpp
  miniscript_tests.cpp
  minisketch_tests.cpp
  multisig_tests.cpp
  bip328_tests.cpp
  net_peer_connection_tests.cpp
  net_peer_eviction_tests.cpp
  net_tests.cpp
  netbase_tests.cpp
  node_init_tests.cpp
  node_warnings_tests.cpp
  orphanage_tests.cpp
  pcp_tests.cpp
  peerman_tests.cpp
  pmt_tests.cpp
  pool_tests.cpp
  pow_tests.cpp
  prevector_tests.cpp
  private_broadcast_tests.cpp
  psbt_tests.cpp
  random_tests.cpp
  rbf_tests.cpp
  rest_tests.cpp
  result_tests.cpp
  reverselock_tests.cpp
  rpc_tests.cpp
  sanity_tests.cpp
  scheduler_tests.cpp
  script_assets_tests.cpp
  script_p2sh_tests.cpp
  script_parse_tests.cpp
  script_segwit_tests.cpp
  script_standard_tests.cpp
  script_tests.cpp
  scriptnum_tests.cpp
  serfloat_tests.cpp
  serialize_tests.cpp
  settings_tests.cpp
  sighash_tests.cpp
  sigopcount_tests.cpp
  skiplist_tests.cpp
  sock_tests.cpp
  span_tests.cpp
  streams_tests.cpp
  sync_tests.cpp
  system_ram_tests.cpp
  system_tests.cpp
  testnet4_miner_tests.cpp
  threadpool_tests.cpp
  timeoffsets_tests.cpp
  torcontrol_tests.cpp
  transaction_tests.cpp
  translation_tests.cpp
  txdownload_tests.cpp
  txgraph_tests.cpp
  txindex_tests.cpp
  txospenderindex_tests.cpp
  txpackage_tests.cpp
  txreconciliation_tests.cpp
  txrequest_tests.cpp
  txvalidation_tests.cpp
  txvalidationcache_tests.cpp
  maza_hive_gbt_rpc_tests.cpp
  maza_hive_template_tests.cpp
  uint256_tests.cpp
  util_check_tests.cpp
  util_expected_tests.cpp
  util_string_tests.cpp
  util_tests.cpp
  util_threadnames_tests.cpp
  util_trace_tests.cpp
  validation_block_tests.cpp
  validation_chainstate_tests.cpp
  validation_chainstatemanager_tests.cpp
  validation_flush_tests.cpp
  validation_tests.cpp
  validationinterface_tests.cpp
  versionbits_tests.cpp
)

include(TargetDataSources)
target_json_data_sources(test_maza
  data/base58_encode_decode.json
  data/bip341_wallet_vectors.json
  data/blockfilters.json
  data/key_io_invalid.json
  data/key_io_valid.json
  data/script_tests.json
  data/sighash.json
  data/siphash.json
  data/tx_invalid.json
  data/tx_valid.json
)
target_raw_data_sources(test_maza NAMESPACE test::data
  data/asmap.raw
  data/maza_first_hive_activation_window.raw
  data/maza_first_hive_parent_header.raw
  data/maza_first_hive_parent_muhash.raw
  data/maza_first_hive_block.raw
)

add_windows_application_manifest(test_maza)
set_target_properties(test_maza PROPERTIES OUTPUT_NAME test_maza)

target_link_libraries(test_maza
  core_interface
  test_util
  bitcoin_cli
  bitcoin_node
  bitcoin_consensus
  minisketch
  secp256k1
  Boost::headers
  $<TARGET_NAME_IF_EXISTS:USDT::headers>
)

function(add_boost_test source_file)
  if(NOT EXISTS ${source_file})
    return()
  endif()

  file(READ "${source_file}" source_file_content)
  string(REGEX
    MATCHALL "(BOOST_FIXTURE_TEST_SUITE|BOOST_AUTO_TEST_SUITE)\\(([A-Za-z0-9_]+)"
    test_suite_macro "${source_file_content}"
  )
  list(TRANSFORM test_suite_macro
    REPLACE "(BOOST_FIXTURE_TEST_SUITE|BOOST_AUTO_TEST_SUITE)\\(" ""
  )
  foreach(test_suite_name IN LISTS test_suite_macro)
    add_test(NAME ${test_suite_name}
      COMMAND test_maza --run_test=${test_suite_name} --catch_system_error=no --log_level=test_suite -- -printtoconsole=1
    )
    set_property(TEST ${test_suite_name} PROPERTY
      SKIP_REGULAR_EXPRESSION
        "no test cases matching filter"
        "skipping script_assets_test"
    )
  endforeach()
endfunction()

function(add_all_test_targets)
  get_target_property(test_source_dir test_maza SOURCE_DIR)
  get_target_property(test_sources test_maza SOURCES)
  foreach(test_source ${test_sources})
    cmake_path(IS_RELATIVE test_source result)
    if(result)
      cmake_path(APPEND test_source_dir ${test_source} OUTPUT_VARIABLE test_source)
    endif()
    add_boost_test(${test_source})
  endforeach()
endfunction()

if(ENABLE_WALLET)
  add_subdirectory(${PROJECT_SOURCE_DIR}/src/wallet/test wallet)
endif()

if(ENABLE_IPC)
  add_subdirectory(${PROJECT_SOURCE_DIR}/src/ipc/test ipc)
endif()

set(MAZA_P017_REPLAY_UTXO_EXPORT "" CACHE FILEPATH "Optional pinned P0-17 historical UTXO TSV export")
add_test(NAME coinstatsindex_historical_parent_replay
  COMMAND test_maza --run_test=coinstatsindex_tests/coinstatsindex_historical_parent_replay_coinsdb --log_level=test_suite
)
set_tests_properties(coinstatsindex_historical_parent_replay PROPERTIES
  ENVIRONMENT "MAZA_P017_REPLAY_UTXO_EXPORT=${MAZA_P017_REPLAY_UTXO_EXPORT}"
  SKIP_REGULAR_EXPRESSION "MAZA_P017_REPLAY_UTXO_EXPORT unset - skipping optional historical replay test"
)

add_all_test_targets()

install_binary_component(test_maza INTERNAL)

# Compatibility for inherited scripts that still request the old build target.
# This alias does not create a test_bitcoin executable or output file.
add_custom_target(test_bitcoin DEPENDS test_maza)
