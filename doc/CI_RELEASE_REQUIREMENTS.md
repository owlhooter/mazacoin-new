# MAZA CORE 32.1 — MANDATORY CI AND RELEASE QUALITY REQUIREMENTS
EOF-gated operator directive, 2026-12-08 evening. BINDING. The objective is not simply
green CI indicators: demonstrate that Maza Core 32.1 is secure, consensus-compatible,
operationally stable, and backward-compatible while preserving the existing Maza
blockchain and introducing modern wallet functionality.

1. Preserve all applicable upstream Bitcoin Core 32.1 security, unit, functional,
   fuzz, lint, and sanitizer tests.
2. Update upstream tests where necessary to reflect legitimate Maza-specific
   consensus, monetary, networking, and wallet behavior.
3. Add comprehensive regression tests for EVERY Maza-specific consensus
   modification: SHA-256d, MinotaurX, Hive mining, difficulty adjustments,
   chainwork, historical activation rules, BCT security corrections, monetary limits.
4. Compatibility with Maza Core 0.16.3 and 0.16.4 through automated mixed-version
   interoperability tests.
5. Verify native SegWit receiving/change addresses, transaction version 2 defaults,
   legacy wallet migration, and restrictions on premature Taproot usage.
6. Do not disable, remove, bypass, weaken, or artificially mark tests as successful
   merely to obtain passing CI results.
7. Modifications to expected consensus results must be justified using authoritative
   legacy source code and independently verified historical blockchain data.
8. Resolve all compilation errors, test failures, sanitizer findings, and applicable
   static-analysis findings.
9. Require successful CI checks before merging changes into the main development
   branch. Require all applicable platform checks before tagging a release.
10. Perform full historical mainnet AND testnet blockchain replay, comparing block
    hashes, cumulative chainwork, canonical UTXO records, and activation boundaries
    against Maza 0.16.4.
11. Maintain a documented compatibility matrix: Linux, Windows, macOS, supported
    architectures, legacy clients, wallet formats, mining algorithms.
12. Report all test results accurately, distinguishing passed, failed, skipped, and
    unexecuted tests. An unexecuted test must never be represented as passed.
13. Before the RC tag, replace the upstream `test_bitcoin` executable/target name
    with `test_maza` throughout CMake, CI, coverage, packaging, release scripts,
    and operator documentation; use `test_maza-qt` for the Qt test binary where
    applicable, and verify the final tree contains no stale product-facing
    `test_bitcoin` references.

## Current compliance map (2026-12-08, fresh-verified vs 558298e092)
R1 upstream tests preserved — PARTIAL: all 31 maza_* units + upstream suites run in CI;
   baseline reds are runner-env issues (missing cc1obj etc.), not removals. No test
   deletion/weakening in the diff history.
R2 upstream tests updated for Maza behavior — PARTIAL: monetary/fuzz updates done
   (MAX_MONEY sweep + coins_view.cpp:327 fix); broader sweep not audited item-by-item.
R3 regression tests for every Maza consensus change — PARTIAL: BIP9/Hive/BCT/oracle
   tests exist (ctest 31/31); gaps: SHA-256d edge cases, difficulty adjustment history
   vectors, provisional-vs-validated chainwork unit, 1350s future-time unit.
R4 0.16.3/0.16.4 mixed-version interop — PARTIAL (updated 2026-12-12): live 0.16.4 testnet
   interop smoke PASS x2 (byte-identical assertions, $E/interop-legacy-node.py + promoted
   logs $E/interop-legacy-node{,-run2}.log): ported mazad v1-handshakes the legacy
   MazaCore:0.16.4 node in BOTH directions, replays genesis..886451 from legacy-served
   blocks with zero rejects, block hashes equal at 0/630579/630580/630648/tip. Gaps:
   0.16.3 fixture is now locally available and smoke-verified (`v0.16.3.0-326935b8e`,
   archive SHA-256 `57ef923ecc518119bf74681a932e250fd87035e8c717f95781df1d0d303ddf48`),
   0.16.3 now has a live outbound handshake to the current test-service at height 886457
   (evidence: `$E/interop-0163-MAZA-74452b21ac80-1797045581/run.log`); this is not direct
   0.16.3 <-> 32.1 relay or synchronized replay. No repo-level automated mixed-version test
   exists for CI, and relay/reorg scenarios remain untested.
   Sequenced by operator after the bounded mainnet acceptance work; the separate
   chain-audit campaign is COMPLETED and must not extend beyond height 4510303.
R5 SegWit/tx-v2/wallet-migration/taproot-restriction verification — PARTIAL: encrypted
   legacy migration and multisig are live-proven; native-SegWit receive/change defaults,
   tx-v2 defaults, and premature Taproot wallet/descriptor restrictions are implemented
   and covered by Maza evidence. Migrated-wallet native-SegWit spending remains unproven
   because MazaPublic rejects REGTEST and no offline matching-genesis spend vehicle exists;
   no Maza-scoped wallet-migration CI job is present.
R6 no test weakening — IN FORCE (standing).
R7 consensus-expectation justifications — PRACTICED (legacy-node comparison for
   activation heights; audit cap evidence) — needs formal per-change justification docs.
R8 resolve all comp errors/failures/sanitizers — IN PROGRESS: CI run 48105489768;
   lint+tidy green; remaining reds attributed to baseline runner-env.
R9 CI green before merge/tag — IN FORCE (FF-only pushes; RC tag operator-signed).
R10 full mainnet+testnet replay vs 0.16.4 (hashes/chainwork/UTXO/boundaries) —
   PARTIAL: live daemon mainnet acceptance IBD completed through height 4512410
   with zero rejects, and testnet full IBD completed through height 886451. The
   chain-audit campaign remains hard-capped and COMPLETED at 4510303. Canonical
   0.16.4 UTXO/chainwork equality and the remaining independent replay-boundary
   comparison are not yet executed; do not describe this as full replay parity.
R11 documented compatibility matrix — IN FORCE: doc/maza-port.md records the
   bounded 0.16.4 evidence, explicitly unexecuted 0.16.3 coverage, partial
   migrated-wallet SegWit spending, and controlled RBF policy-boundary
   attribution. It does not claim public-network compatibility.
R12 accurate test reporting (passed/failed/skipped/unexecuted) — IN FORCE; hourly
   report now distinguishes done/partial/open; CI watcher reports baseline vs new reds.
R13 Maza test artifact naming — PARTIAL: the Qt executable CMake target is now `test_maza-qt`, with a no-output `test_bitcoin-qt` compatibility target; the new focused regression failed before the change and passes afterward. Post-edit reconfigure/build/CTest remains pending because a Ninja process still owns the shared build directory. Exact Qt build passed 333/333; CTest passed 1/1 with six groups and zero failures/skips. The main `bitcoin test` wrapper now dispatches to `test_maza`; its exact rebuild passed (exit 0), `--list_content` returned 1,081 lines, and a focused addrman case passed (`Running 1 test case`, `No errors detected`). Main LCOV report names, Windows installer setting, cross-Windows invocation, unit-test docs, and Valgrind examples now use `test_maza`. The executable CMake target is now `test_maza`; a no-output `test_bitcoin` custom target remains as a compatibility alias for inherited build scripts. The deterministic Rust coverage helper was switched to `bin/test_maza` and given a path test; source assertions pass, but native Cargo execution is blocked because cargo/rustc are absent. The `maza_product_branding` CTest receives the branded unit-test target path and asserts the artifact filename. Before the CMake target rename, exact build proc_5c6c0974638b completed 424/424 with exit 0; CTest passed 1/1, and direct `test_maza --list_content` returned 1,081 lines with addrman/wallet suites plus a focused addrman case passing. The built artifact SHA256 was `4a52cb9602cb044ab0b7fec800637cff6aab38f9bf842bcbc0c585cb85e22b82`. The renamed target reconfigure succeeds and the target-level regression passes, but its exact rebuild is pending while another Ninja process (`test_bitcoin-qt maza-qt`) owns the same build directory; no post-rename build or CTest pass is claimed. Full closure remains open pending that rebuild/test, Rust Cargo execution (cargo/rustc absent), and the remaining classified packaging audit.

## Enforcement
- The dev checklist (/opt/data/maza-32.1-handoff-checklist.md) is the work queue; the
  hourly report surfaces done/partial/open every cycle.
- Sequencing directive (operator): taproot window 4 months (2027-04-08, P0-2k pending
  rebuild) -> bounded mainnet acceptance -> 0.16.x compatibility evidence. The
  chain-audit campaign is completed at height 4510303 and has no extension path.
- RC tag remains operator-gated: green CI + sync frontier + operator sign-off.
- RC TAG ORDERING (operator 2026-12-11): the RC tag is the LAST act before release. It is only requested after every RC-checklist workstream is complete and independently verified ([x]: RBF parity, wallet migration/SegWit spends, 0.16.3+0.16.4 interop, pruning Phase 1, BeeKeeper, full-replay equality, CI greens). Never request, prepare, or pre-stage an RC tag while any workstream is [~].
