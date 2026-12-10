# MAZA 32.1 — CONSENSUS-PRESERVING HIVE-AWARE PRUNING (operator spec, 2026-12-09)
Binding. No modification of existing Hive consensus rules; no loss of 0.16.3/0.16.4
backward compatibility. Pruned and unpruned nodes MUST produce identical consensus
decisions when validation data is available.

## VERIFIED PARAMETER FACTS (lease must use these, 2026-12-09 main-session audit)
- LEGACY consensus uses BLOCK counts, NOT hours: chainparams.cpp:122-123
  beeGestationBlocks = 30*24 (mainnet 720), beeLifespanBlocks = 30*24*14 (mainnet 10080);
  testnet 40 / 48*24*14 (16128). "hours" naming in the port is a mis-transcription.
- Port maza_hive_age.h ALREADY treats them as blocks (correct, consensus-preserving).
- Port validation.cpp:2343 pre-filter wrongly converts hours*3600/spacing (=324000
  blocks mainnet) — LOOSER than the real age gate so NOT a consensus divergence (the
  real gate in maza_hive_age.h:23 still enforces legacy semantics), but the conversion
  is wrong and must be corrected per operator: values ARE blocks.
- Retention derivation (operator, matches legacy exactly):
  mainnet keep = (720 + 10080) + 288 = 11088 blocks
  testnet keep = (40 + 16128) + 288 = 16456 blocks
  where 288 = upstream MIN_BLOCKS_TO_KEEP (reorg safety margin).
- Operator sample (validation.cpp scope):
    int GetMinimumBlocksToKeep(const Consensus::Params& params) {
        if (!params.maza.enabled) return MIN_BLOCKS_TO_KEEP;
        const auto& hive = params.maza.hive_gate;
        const int bct_window = hive.bee_gestation_blocks + hive.bee_lifespan_blocks;
        return bct_window + MIN_BLOCKS_TO_KEEP;
    }

## PHASE 1 — Hive-aware block retention
- Derive minimum retention from bee gestation + lifespan (+ 288 margin) as above;
  enforce for automatic pruning AND pruneblockchain RPC.
- Configured prune size is a storage TARGET: never delete consensus-required data
  (BCT-window blocks) to hit it; if target < required, prune up to the requirement
  and log the shortfall (do not silently violate, do not fail startup).
- Rename misleading hour-based params to bee_gestation_blocks/bee_lifespan_blocks
  (consensus values unchanged; update chainparams.cpp, params.h, tests, all uses).
- Correct validation.cpp:2343 pre-filter: max_depth = gestation + lifespan (blocks).
- Distinguish "historical data unavailable" (pruned) from "genuinely invalid proof"
  in Hive lookup failure paths — no false INVALID from missing data on pruned nodes.
- Preserve existing pruning locks (cs_main/BlockManager locking); safe restart and
  reorg handling (no deletion inside reorg windows; m_best_header re-eval on restart).

## PHASE 2 — Persistent Hive BCT index
- LevelDB-backed BCT DB integrated with validated chainstate.
- Retain authenticated info sufficient to reproduce original BCT consensus checks
  after block files are pruned (store the full tx + block hash + height + txid).
- Legacy UTXO-first lookup precedence preserved; historical block fallback semantics
  preserved; index consulted only after verification of completeness/integrity/sync.
- Commit atomically with chainstate; correct handling on block disconnection/reorg.
- Deterministic rebuild + recovery procedures documented and implemented
  (rebuild from remaining block data; refuse to serve as consensus authority when
  incomplete).
- No txindex=1 requirement. No external explorer/DB/peer as consensus authority.
- Do NOT enable AssumeUTXO snapshot validation until BCT history is authenticated.

## CONSENSUS PRESERVATION
Unchanged: bee maturity, expiration, bee pricing, bee count, Hive difficulty,
community contribution, honey address binding, signature checks, canonical BCT
txid rules. Byte-identical decisions pruned vs unpruned where data exists.

## TESTING / RELEASE
- Unit + functional + pruning + restart + reorg + DB recovery + mixed-version
  (0.16.3/0.16.4) interop tests; compare against pinned legacy 0.16.4.
- All CI workflows pass; no weakening/bypassing existing consensus tests.
- Aggressive pruning DISABLED on public networks (existing P0 prune-refusal commit
  f6fe8c1ef0 is the gate). AMENDED GATE (operator 2026-12-09): Phase 1 SHIPS —
  pruning enabled but strictly limited to the Phase 1 retention floor (past block
  index requirement: keep gestation+lifespan+288; never deeper). Anything more
  aggressive than the Phase 1 floor stays disabled until Phase 2 (persistent BCT
  index) is independently verified, after which deeper pruning becomes possible
  because BCTs are verified from the index separately.

## SEQUENCING
After the in-flight Hive in-wallet mining (BeeKeeper) task; before RC tag.
