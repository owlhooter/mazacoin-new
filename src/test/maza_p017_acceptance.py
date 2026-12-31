#!/usr/bin/env python3
"""Enumerate bounded P0-17 monetary-range acceptance groups."""
from dataclasses import dataclass
import argparse
import hashlib
from pathlib import Path

@dataclass(frozen=True)
class Group:
    name: str
    boundary: str
    cumulative: bool
    required: tuple[str, ...]
    test_sources: tuple[tuple[str, str, str], ...]

GROUPS = (
    Group("transaction outputs and fees", "each output/transaction <= Maza max; aggregate invalid over cap", False,
          ("accept input/output totals at exact max", "reject aggregate or single-output one unit over", "fee-inclusive reward ceiling may exceed output cap, coinbase output may not"),
          (("src/test/rpc_tests.cpp", "rpc_tx_to_univ_rejects_input_total_above_maza_range", "g1_input.log"),
           ("src/test/rpc_tests.cpp", "rpc_tx_to_univ_rejects_output_total_above_maza_range", "g1.log"),
           ("src/test/txvalidation_tests.cpp", "maza_check_transaction_uses_network_amount_limit", "g1_consensus.log"),
           ("src/test/maza_amount_tests.cpp", "CheckArchivedInputAmounts", "g1_amount_current.log"),
           ("src/test/validation_tests.cpp", "maza_hive_reward_limit_may_exceed_money_range_due_to_fees", "g1_hive_reward_limit_current.log"))),
    Group("cumulative transaction volume", "lifetime totals may exceed Maza max", True,
          ("checked wide accumulation", "persistent reopen", "reject overflow/negative"),
          (("src/test/coinstatsindex_tests.cpp", "coinstatsindex_lifetime_subsidy_range", "g2.log"),
           ("src/test/coinstatsindex_tests.cpp", "coinstatsindex_persisted_amount_state", "g2_corruption.log"),
           ("src/test/coinstatsindex_tests.cpp", "coinstatsindex_base_commit_resumes_locator_and_muhash", "g2_commit.log"))),
    Group("lifetime receipts and flow", "cumulative prevout/new-output/coinbase totals may exceed max", True,
          ("balanced flow identity", "persistent reopen", "reject unbacked flow"),
          (("src/test/coinstatsindex_tests.cpp", "coinstatsindex_initial_sync", "g3_lifecycle.log"),
           ("src/test/coinstatsindex_tests.cpp", "coinstatsindex_base_commit_resumes_locator_and_muhash", "g2_commit.log"),
           ("src/test/coinstatsindex_tests.cpp", "coinstatsindex_persisted_amount_state", "g2_corruption.log"),
           ("src/test/coinstatsindex_tests.cpp", "coinstatsindex_historical_hive_custom_append_reorg_replacement", "g3.log"),
           ("src/test/amount_tests.cpp", "CheckedCAmountSumTest", "g3_checked_sum.log"))),
    Group("total subsidy", "lifetime subsidy may exceed max", True,
          ("ordinary and Hive subsidy", "reorg disconnect", "restart persistence"),
          (("src/test/coinstatsindex_tests.cpp", "coinstatsindex_hive_subsidy_accounting", "g4.log"),
           ("src/test/coinstatsindex_tests.cpp", "coinstatsindex_initial_sync", "g3_lifecycle.log"),
           ("src/test/coinstatsindex_tests.cpp", "coinstatsindex_historical_hive_custom_append_reorg_replacement", "g3.log"),
           ("src/test/coinstatsindex_tests.cpp", "coinstatsindex_hive_bonus_flow_identity", "g4_coinstatsindex_suite.log"),
           ("src/test/coinstatsindex_tests.cpp", "coinstatsindex_hive_bonus_adds_to_base_subsidy", "g4_bonus_subsidy.log"),
           ("src/test/coinstatsindex_tests.cpp", "coinstatsindex_legacy_0164_subsidy_vectors", "g4_legacy_vectors.log"))),
    Group("UTXO statistics", "current UTXO sum is bounded by Maza max", False,
          ("exact-cap acceptance", "over-cap rejection", "MuHash and structure consistency"),
          (("src/test/coinstatsindex_tests.cpp", "coinstatsindex_production_stats_from_persistent_coinsdb", "g5.log"),
           ("src/test/coinstatsindex_tests.cpp", "coinstatsindex_persisted_amount_state", "g2_corruption.log"),
           ("src/test/coinstatsindex_tests.cpp", "coinstatsindex_historical_parent_replay_coinsdb", "g5_parent_replay_coinsdb.log"),
           ("src/test/coinstatsindex_tests.cpp", "coinstatsindex_unspendable_total_range", "g3_unspendable_range.log"),
           ("src/test/coinstatsindex_tests.cpp", "coinstatsindex_cumulative_unspendables_may_exceed_maza_range", "g3_cumulative_unspendables.log"),
           ("src/test/coinstatsindex_tests.cpp", "coinstatsindex_script_unspendables_camount_overflow_rolls_back", "g3_script_unspendables_camount_overflow.log"),
           ("src/test/coinstatsindex_tests.cpp", "coinstatsindex_unclaimed_rewards_camount_overflow_rolls_back", "g3_unclaimed_rewards_camount_overflow.log"),
           ("src/test/coinstatsindex_tests.cpp", "coinstatsindex_cumulative_coinbase_flow_exceeds_camount", "g3_cumulative_coinbase_flow_over_camount.log"),
           ("src/test/coinstatsindex_tests.cpp", "coinstatsindex_cumulative_new_output_flow_exceeds_camount", "g3_cumulative_new_output_flow_over_camount.log"),
           ("src/test/coinstatsindex_tests.cpp", "coinstatsindex_cumulative_prevout_flow_exceeds_camount", "g3_cumulative_prevout_flow_over_camount.log"),
           ("src/test/coinstatsindex_tests.cpp", "coinstatsindex_bip30_unspendables_camount_overflow_rolls_back", "g3_bip30_unspendables_camount_overflow.log"),
           ("src/test/coinstatsindex_tests.cpp", "coinstatsindex_cumulative_flows_above_camount_persist", "g3_cumulative_flows_above_camount_persist.log"),
           ("src/test/rpc_tests.cpp", "rpc_gettxout_preserves_exact_maza_max_amount", "g5_rpc_gettxout.log"),
           ("src/test/rpc_tests.cpp", "rpc_gettxoutsetinfo_preserves_exact_maza_max_amount", "g5_rpc_set_single.log"),
           ("src/test/rpc_tests.cpp", "rpc_gettxoutsetinfo_accumulates_maza_outputs_at_money_limit", "g5_rpc_exact.log"),
           ("src/test/rpc_tests.cpp", "rpc_gettxoutsetinfo_rejects_total_above_maza_money_range", "g5_rpc_over.log"),
           ("src/test/rpc_tests.cpp", "rpc_gettxoutsetinfo_muhash_tracks_exact_cap_utxo_change", "g5_rpc_muhash.log"),
           ("src/test/rpc_tests.cpp", "rpc_gettxoutsetinfo_rejects_negative_utxo_amount", "g5_rpc_negative.log"),
           ("src/test/rpc_tests.cpp", "rpc_gettxoutsetinfo_reports_non_genesis_indexed_block_flows", "g5_rpc_flows.log"),
           ("src/test/rpc_tests.cpp", "rpc_gettxoutsetinfo_reports_indexed_genesis_block_info", "g5_rpc_genesis.log"),
           ("src/test/rpc_tests.cpp", "rpc_gettxoutsetinfo_limits_lifetime_coinbase_total_only_per_value", "g5_rpc_coinbase_lifetime.log"),
           ("src/test/rpc_tests.cpp", "rpc_gettxoutsetinfo_serializes_cumulative_unspendables_above_maza_range", "g5_rpc_unspendable_above.log"))),
    Group("wallet/RPC conversion and selection", "per transaction remains bounded; safe cumulative arithmetic", False,
          ("wallet change exact/over cap", "creation rejects aggregate one unit over", "RPC reports full Maza amount"),
          (("src/wallet/test/wallet_tests.cpp", "MazaWalletBalanceAggregatesAboveBitcoinMoneyLimit", "g6_wallet.log"),
           ("src/wallet/test/wallet_tests.cpp", "MazaBalanceRPCsReturnWalletErrorsForOutOfRangeBalances", "g6_balance_over.log"),
           ("src/wallet/test/wallet_tests.cpp", "MazaBalanceRPCsPreserveExactMazaMoneyLimit", "g6_balance_exact.log"),
           ("src/wallet/test/wallet_tests.cpp", "MazaUnconfirmedBalanceRPCsPreserveExactMazaMoneyLimit", "g6_unconfirmed.log"),
           ("src/wallet/test/wallet_tests.cpp", "MazaAddressBalanceRejectsAggregateAboveActiveMoneyRange", "g6_address_over.log"),
           ("src/wallet/test/wallet_tests.cpp", "MazaWalletBalanceRejectsBucketAboveActiveMoneyRange", "g6_bucket_over.log"),
           ("src/wallet/test/wallet_tests.cpp", "MazaWalletBalancesRejectOutOfRangeIndividualOutputs", "g6_output_over.log"),
           ("src/wallet/test/wallet_tests.cpp", "MazaListTransactionsReturnsWalletErrorForOutOfRangeOutput", "g6_txlist_over.log"),
           ("src/wallet/test/wallet_tests.cpp", "MazaAvailableCoinsRejectsOutputAboveActiveMoneyRange", "g6_available_over.log"),
           ("src/wallet/test/wallet_tests.cpp", "MazaListUnspentPreservesAboveBitcoinLimitMazaOutput", "g6_list.log"),
           ("src/wallet/test/wallet_tests.cpp", "MazaTransactionChangeUsesActiveMoneyRange", "g6_change_active.log"),
           ("src/wallet/test/wallet_tests.cpp", "MazaTransactionChangePreservesFullMazaRange", "g6_change.log"),
           ("src/wallet/test/wallet_tests.cpp", "MazaCreateTransactionRejectsAggregateOneUnitOverCap", "g6_create.log"),
           ("src/wallet/test/feebumper_tests.cpp", "amount_aggregation_obeys_active_money_range", "g6_fee_aggregate.log"),
           ("src/wallet/test/feebumper_tests.cpp", "fee_calculation_rejects_outputs_above_inputs", "g6_fee_invalid.log"),
           ("src/wallet/test/feebumper_tests.cpp", "maza_fee_calculation_preserves_high_value_change", "g6_fee_maza.log"),
           ("src/wallet/test/spend_tests.cpp", "maza_fee_subtraction_preserves_high_value_amounts", "g6_fee_subtract_maza.log"),
           ("src/wallet/test/spend_tests.cpp", "fee_subtracted_multioutput_exact_cap_preserves_remainder", "g6_fee_multioutput.log"),
           ("src/wallet/test/spend_tests.cpp", "transaction_target_stays_in_active_money_range", "g6_fee_target.log"),
           ("src/wallet/test/wallet_rpc_tests.cpp", "wallet_output_credit_uses_active_money_range", "g6_credit.log"),
           ("src/wallet/test/wallet_rpc_tests.cpp", "gettransaction_amount_and_fee_use_checked_balance_deltas", "g6_gettransaction_deltas.log"),
           ("src/wallet/test/wallet_rpc_tests.cpp", "simulated_transaction_output_total_uses_active_money_range", "g6_sim_output.log"),
           ("src/wallet/test/wallet_rpc_tests.cpp", "simulated_transaction_input_total_uses_active_money_range", "g6_sim_input.log"),
           ("src/wallet/test/wallet_rpc_tests.cpp", "simulated_transaction_input_tracks_raw_value_separately_from_wallet_debit", "g6_sim_raw_input.log"),
           ("src/wallet/test/wallet_rpc_tests.cpp", "sendall_fee_boundary_uses_active_money_range", "g6_sendall_fee.log"),
           ("src/test/rpc_tests.cpp", "rpc_tx_to_univ_accepts_maza_fee_range", "g6_txuniv_fee.log"),
           ("src/test/rpc_tests.cpp", "rpc_tx_to_univ_rejects_input_total_above_maza_range", "g6_txuniv_input.log"),
           ("src/test/rpc_tests.cpp", "rpc_tx_to_univ_rejects_output_total_above_maza_range", "g6_txuniv_output.log"),
           ("src/test/rpc_tests.cpp", "rpc_rawsign_witness_exact_max_money_is_not_missing_amount", "g6_rawsign_maza.log"),
           ("src/wallet/test/wallet_tests.cpp", "MazaGetReceivedByAddressUsesActiveMoneyRange", "g6_received_address.log"),
           ("src/wallet/test/wallet_tests.cpp", "MazaListReceivedByAddressIncludeEmptyPreservesRangeGuard", "g6_received_empty.log"),
           ("src/wallet/test/wallet_tests.cpp", "MazaGetReceivedByLabelAggregatesAddressesWithinActiveMoneyRange", "g6_received_label.log"),
           ("src/wallet/test/wallet_tests.cpp", "MazaListReceivedByLabelAggregatesAddressesWithinActiveMoneyRange", "g6_list_received_label.log"),
           ("src/wallet/test/wallet_tests.cpp", "MazaListReceivedByAddressUsesActiveMoneyRange", "g6_list_received_address.log"),
           ("src/wallet/test/wallet_tests.cpp", "MazaNonMempoolBalanceDebitUsesActiveMoneyRange", "g6_nonmempool_debit.log"),
           ("src/wallet/test/wallet_tests.cpp", "MazaNonMempoolWalletBalancePreservesAboveBitcoinMoneyLimit", "g6_nonmempool_high.log"),
           ("src/wallet/test/wallet_tests.cpp", "MazaListAddressGroupingsUsesActiveMoneyRange", "g6_groupings.log"),
           ("src/wallet/test/wallet_tests.cpp", "MazaGetHiveInfoAllowsAggregateFeeAboveMazaRange", "g6_hive_fee_aggregate.log"),
           ("src/wallet/test/wallet_tests.cpp", "SimulateRawTransactionEnforcesSequentialMazaAmountRanges", "g6_sim_raw_range.log"),
           ("src/wallet/test/wallet_tests.cpp", "MazaGetHiveInfoAllowsAggregateRewardsAboveMazaRange", "g6_hive_rewards_aggregate.log"),
           ("src/wallet/test/wallet_tests.cpp", "MazaListUnspentAmountFiltersUseActiveMoneyRange", "g6_filters.log"),
           ("src/test/rpc_tests.cpp", "rpc_createrawbct_preserves_high_maza_money_range", "g6_rpc.log"))),
)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-dir", type=Path)
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--fresh-matrix-log", type=Path,
                        help="A single current run of the Boost suites containing the mapped cases")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    missing = []
    failed_logs = []
    matrix_text = args.fresh_matrix_log.read_text(errors="replace") if args.fresh_matrix_log else ""
    for index, group in enumerate(GROUPS, 1):
        print(f"P0-17.{index} {group.name} | {'cumulative-wide' if group.cumulative else 'per-value'} | {group.boundary}")
        print("  exit: " + "; ".join(group.required))
        for source, case, log_name in group.test_sources:
            if case not in (root / source).read_text():
                missing.append(f"{source}: {case}")
            else:
                print(f"  source reference present (not execution evidence): {source}::{case}")
            if args.evidence_dir:
                suite = ("coinstatsindex_tests" if source.endswith("coinstatsindex_tests.cpp") else
                         "amount_tests" if source.endswith("amount_tests.cpp") else
                         "wallet_tests" if source.endswith("wallet_tests.cpp") else
                         "wallet_rpc_tests" if source.endswith("wallet_rpc_tests.cpp") else
                         "feebumper_tests" if source.endswith("feebumper_tests.cpp") else
                         "spend_tests" if source.endswith("spend_tests.cpp") else
                         "rpc_tests" if source.endswith("rpc_tests.cpp") else None)
                use_matrix = bool(args.fresh_matrix_log and suite == "coinstatsindex_tests" and
                                  case != "coinstatsindex_historical_parent_replay_coinsdb")
                log_path = args.fresh_matrix_log if use_matrix else args.evidence_dir / log_name
                log_text = matrix_text if use_matrix else (
                    log_path.read_text(errors="replace") if log_path.is_file() else "")
                passed = any(marker in log_text for marker in ("*** No errors detected", "exit_code=0"))
                executed = not use_matrix or (suite == "coinstatsindex_tests" and case in log_text and
                                              "did not check any assertions" not in log_text.split(case, 1)[-1][:300])
                if not passed or not executed:
                    failed_logs.append(f"{log_path} (case execution marker missing or run failed): {case}")
                else:
                    print(f"  {case} execution passed: {log_path}")
    if missing:
        raise SystemExit("Missing acceptance references:\n" + "\n".join(missing))
    if failed_logs:
        raise SystemExit("Missing or failed execution logs:\n" + "\n".join(failed_logs))
    if args.binary:
        digest = hashlib.sha256(args.binary.read_bytes()).hexdigest()
        print(f"current binary SHA256: {digest}")
