# Maza on Bitcoin Core 32.1 (development only)

This branch starts from Bitcoin Core `v32.1` (`f0de87f040621468b956f01f526a43a010310501`). Do not run it against Maza mainnet, testnet, a production wallet, or existing chainstate. Node startup on public chains is blocked. Operator directive 2026-12-09 (binding): regtest is MAZA-ONLY - plain `-regtest` selects the Maza regression chain unconditionally (Maza genesis, consensus, ports, prefixes, Hive activation). The `-mazaregtest` selector is RETIRED and fail-closed: passing it aborts startup with an error. There is no upstream-Bitcoin regtest in this branch; upstream test fixtures are pinned to the Maza regtest chain.

## Build and exercise the Maza slice

```sh
cmake -S . -B build -DBUILD_TESTS=ON -DBUILD_GUI=OFF -DENABLE_WALLET=OFF -DENABLE_IPC=OFF -DWITH_ZMQ=OFF
cmake --build build
ctest --test-dir build -R '^maza_' --output-on-failure --no-tests=error
```

Use a disposable data directory. The Maza mode requires `-networkactive=0` at startup and keeps peer services disabled, including Tor, I2P and port mapping. The shipped executables are `mazad`, `maza-cli`, and `maza-qt`; CMake build targets retain inherited names only where required for build-script compatibility.

The optional `bitcoin-chainstate` kernel demo supports only explicit upstream `-regtest DATADIR`. It does not load Maza chain parameters or replay a Maza archive.

```sh
mkdir -p "$PWD/build/maza-example"
build/bin/mazad -regtest -networkactive=0 -datadir="$PWD/build/maza-example" -daemonwait
build/bin/maza-cli -regtest -datadir="$PWD/build/maza-example" getblockheader 57939ce0a96bf42965fee5956528a456d0edfb879b8bd699bcbb4786d27b979d
build/bin/maza-cli -regtest -datadir="$PWD/build/maza-example" stop
```

The experimental chain uses the legacy Maza regtest genesis, message magic, address encodings, ports, target spacing and base subsidy schedule. The coinbase Merkle root is `62d496378e5834989dd9594cfc168dbb76f84a39bbda18286cddc7d1d1589f4f`, not the stale assertion in Maza 0.16.4. Snapshot loading is disabled in Maza regtest; Bitcoin regtest snapshot fixtures are not valid for this chain. Other consensus and policy still use upstream defaults: this is not a compatible replacement for the legacy Maza regtest node.

The separate legacy fix (`dca0ef429f99fcdb01da8de4a586a03209c1832f`) updates the stale genesis assertion and checkpoint without changing the serialized genesis block. It also replaces Bitcoin-era difficulty test vectors with ones for the legacy Maza retarget rules. This is a startup fix, not a full repair of legacy regtest mining: legacy regtest still lacks initialized starting difficulty and per-algorithm PoW limits.

## Public-chain port status

The `CChainParams::MazaPublic` factory defines and the node selects Maza mainnet and testnet genesis, peer magic and ports, historical DNS seed names, Base58/Bech32 prefixes, BIP34/65/66 heights, subsidy parameters and SHA-256 target limits from [Maza 0.16.4](https://github.com/MazaCoin/maza/tree/03e8f72746757b603d9855d3130cbffcd5100430). The definitions do not import trusted chainwork, assumed-valid blocks or UTXO snapshots. CSV and SegWit deployment state remains a documented partial port where branch-aware historical heights still require reconciliation.

Run `cmake --build build --target test_maza_chainparams` and `ctest --test-dir build -R '^maza_chainparams$' --output-on-failure --no-tests=error` to verify the network identities without starting a node or contacting any peers.

## Compatibility evidence matrix

| Area | Current evidence | Status and boundary |
| --- | --- | --- |
| Linux 32.1 build and branded tools | Offline GUI probe produced executable `mazad`, `maza-cli`, and `maza-qt`; the `maza_*` suite has passed 36/36 in the isolated probe tree. | Verified for the recorded Linux environment; other platforms are not established. |
| Maza 0.16.4 testnet interoperability | The promoted offline evidence runs the ported daemon and legacy node in both handshake directions and replays genesis through height 886451 with zero rejects and matching checkpoint hashes. | Verified for the recorded testnet smoke path; relay/reorg coverage remains open. |
| Maza 0.16.3 interoperability | The provisioned binary `/opt/data/cache/scratch/maza-0163-bin/maza-0.16.3/bin/mazad` reports `v0.16.3.0-326935b8e`. A fresh scratch daemon using legacy `-testnet -connect=maza-test-service.default.svc.cluster.local:11835 -listen=0` reached a live peer advertising height 886457 and logged a successful outbound connection before clean shutdown; evidence is in `/opt/data/cache/scratch/interop-0163-MAZA-74452b21ac80-1797045581/run.log`. | Partial; live 0.16.3 -> test-service handshake and advertised-tip compatibility are proven, but direct 0.16.3 <-> 32.1 relay, synchronized mixed-version block replay, and automated CI coverage remain unproven. |
|| Wallet migration and native-SegWit spending | Legacy migration, multisig, native-SegWit receive/change defaults, and wallet restrictions are evidenced separately. The Maza functional CI job invokes the repository's standard `test_runner.py` with the wallet-enabled Maza daemon, so the registered `wallet_migration.py` test is included in the job; however, no fresh Maza-specific migration result is recorded here. A migrated-wallet witness spend has no matching-genesis offline vehicle because `MazaPublic` is rejected for REGTEST. | Partial; receiving/change is evidenced, migrated-wallet spending is not independently evidenced, and the CI configuration's inclusion is not a substitute for a recorded passing migration run. |
|| RBF/package policy comparison | The paired v32.1 controls match through the shared RBF sections. The intentional version-3/TRUC divergence is attributed to `src/policy/truc_policy.cpp:197-203`: Maza rejects the version-3 replacement at `incrementalrelayfee=0`, while upstream continues. A separate exact v2-only mutation (only the replacee version changed from 3 to 2) exposes an ordinary replacement-path divergence: upstream passes the setting-0 row, while Maza accepts an equal-fee, unchanged-vsize replacement where the fixture expects RPC `-26` insufficient fee. The Maza path is `src/validation.cpp:986-1034` -> `PaysForRBF` -> `ImprovesFeerateDiagram` -> `GetMainStagingDiagrams`; the v2 case does not enter TRUC. Evidence: `/opt/data/cache/scratch/lease-MAZA-48436f49a99d-v2-only-final.out`, `/opt/data/cache/scratch/lease-MAZA-ef5f8788c7ae-upstream-v2-1797165707/result-run7.out`, and `/opt/data/cache/scratch/lease-MAZA-7574b606e76f-rbf-attribution-matrix.txt`. | Partial; the v2 result is a confirmed port-contract gap candidate requiring staged fee/vsize/chunk-vector instrumentation before a safe fix, rebuild, and paired rerun. |

This matrix records only evidence available in the repository and offline evidence directories; it is not a claim of public-network compatibility.

`maza_amount` compares the legacy Maza output-value and transaction-output-total limit (2,400,000,000 MAZA inclusive) with Bitcoin's unchanged transaction checks. `CheckArchivedOutputAmounts` is for offline output arithmetic only. It does not validate transaction structure, input values, fees, or coinbase rewards. The daemon, RPC and wallet do not use this helper; raising the shared Bitcoin `MAX_MONEY` is not a substitute for porting those paths.

`CheckArchivedInputAmounts` takes the resolved input coins in transaction order and an already checked output total. It checks availability before coinbase maturity, enforces the Maza input sum limit and returns the transaction fee. The caller must establish that the transaction is structurally valid and resolve inputs on the correct branch. This helper does not modify the UTXO set, execute scripts, or accumulate fees across a block.

`maza::GetNextWorkRequiredSHA256` implements the pre-DarkGravityWave retarget and the legacy DarkGravityWave v3 calculation, selecting by candidate height. The `maza_sha256_pow` CTest covers both rule switches, compact targets, clamps and integer behavior.

`maza_minotaur` is an offline compatibility library implementing classical Minotaur and MinotaurX. Its SPHlib and yespower sources are byte-for-byte copies of the needed files from Maza 0.16.4, with notices in `COPYING`. `maza_minotaur` tests use separate hashes obtained from the legacy implementation and check the exact fork timestamp, canonical 80-byte header serialization, and the distinction between block identity and proof-of-work hash. This library is not called by the running daemon yet; the fork timestamp alone does not replace contextual deployment and Hive validation.

`maza::GetNextWorkRequiredLWMA` reproduces the post-fork per-algorithm retarget for offline history tests. The `maza_lwma` CTest covers mixed SHA-256d and MinotaurX history, Hive filtering, testnet timeout, and the exact ordering of arithmetic and timestamp corrections. Like the historical rules, this helper is not used by the daemon's live validation or mining yet.

`maza::CheckArchivedHeaderPoW` combines the retarget and hash helpers for offline, non-Hive header checks. It requires the caller to supply validated ancestry and the mining era derived from branch history. The tests accept a valid proof for both algorithms and reject wrong difficulty, a wrong predecessor, unknown algorithm tags and unverified Hive proofs. It is not a full header validator or a block replay tool.

`maza_header_context` checks the separate legacy timestamp and version rules. At MinotaurX activation, the future-time allowance changes from 7,200 to 1,350 seconds and the block version switches to the Maza layout. Activation comes from the candidate's parent, not from the header timestamp. The caller supplies the parent's median time and the adjusted time used for validation; arrival-time validity cannot be reconstructed from block bytes alone.

`maza::test::CheckArchivedHiveGate` makes the archived-Hive stop in `maza-archive-pow` block-aware for a single externally identified candidate: given a structurally valid block, linked parent ancestry and a parallel lookup branch, it applies the reviewed offline order — coinbase proof decode, consecutive-Hive streak, rejection of follower bee-creation transactions (the pinned "Hivemined block contains BCTs" rule, classifying each follower's first output against the creation script), SMA nBits against the Hive limit, deterministic bee selection, compact payout binding from the signature fixture, the BCT lookup across active-UTXO and disk-fallback modes, honey matching, bee age and bee count. It is test-only, offline and aborts nothing: timestamp/version rules, transaction scripts, weight, witnesses, sigops, rewards and cumulative work remain the caller's checks, and it never selects a chain or contacts a node. Its deployment state, SMA parameters, network facts and reader lambdas are trusted fixture inputs deliberately supplied by the caller, not derived.

`maza::GetNextHiveWorkRequiredSMA` ports the historical Hive difficulty calculation for offline testing. It takes the activation boundary from the caller's branch history. It does not validate Hive proofs or calculate chainwork.

`maza_hive_age` checks the claimed bee-creation height and the inclusive maturity and expiry boundaries from Maza 0.16.4 on mainnet and testnet. The caller must independently find the creation transaction on the candidate's branch. Passing this check alone does not establish a valid Hive proof.

`maza_hive_bee_count` prices bees at the verified creation height, using the BCT value after any validated donation. It checks the zero-based nonce against the count after legacy 32-bit narrowing. To compare the fixture with the pinned legacy source, run `python3 src/test/maza_hive_bee_count_oracle.py . "$TMPDIR/maza-bee-count-check"` from a checkout containing the reference commit. Neither the test nor the oracle validates a transaction or changes node behavior.

`maza::GetHiveWeightedBlockProof` calculates a single block's legacy work contribution, using its own ancestry and the deployment state for its child, not the state for the block itself. The offline test matches Maza 0.16.4 on synthetic mixed Hive/PoW histories. It does not validate Hive proofs, accumulate chainwork or participate in chain selection.

`maza_versionbits_replay` checks the state and first height of that state for the block after a synthetic branch tip. The same 90 fixtures were exercised against `VersionBitsState` and `VersionBitsStateSinceHeight` from pinned Maza 0.16.4, using its mainnet and testnet parameters for CSV, SegWit and MinotaurX/Hive 1.2. This helper is test-only: it neither establishes actual activation heights nor changes script validation.

## Deployment schedule

The public Maza parameter sets record **2027-04-08 00:00:00 UTC** (`1807142400`) as the proposed signalling start for Taproot/Tapscript (BIPs 341/342, using BIP340 Schnorr signatures). Maza 0.16.4 does not implement Taproot. This is a signalling start, not automatic activation or a change to the deployed network; Taproot wallet and descriptor generation remain disabled on Maza chains until activation. The signalling bit, threshold, window and timeout must be finalized for Maza before live use, and the existing Maza block-version layout must be respected.

CSV (BIPs 68/112/113) and SegWit/NULLDUMMY (BIPs 141/143/147) are implemented in the 0.16.4 node. Their historical activation state must be replayed before assigning a new date to any group that did not activate. Already-active Maza rules keep their history; testnet-only and non-consensus Bitcoin BIPs are not mainnet deployments.

## Before any public-network use

For intake of a single ordered legacy export, run `python3 contrib/devtools/maza_archive_check.py EXPORT --network main --height HEIGHT --tip BLOCK_ID --sha256 FILE_SHA256` (use `test` for legacy testnet). Obtain the expected file digest, terminal height and block ID independently. The read-only check requires unpadded legacy network frames from genesis in parent order; ordinary `blk*.dat` files can contain side branches or padding and are not necessarily such an export. It checks the checksum over every byte, network framing, genesis identity, parent links and terminal identity. A pass is not proof of archive provenance or consensus validity: transactions, Merkle roots, PoW, Hive proofs and UTXOs are not validated.

For offline header analysis, add `--headers-out NEW_FILE`. The checker publishes consecutive 80-byte headers from the same pass only after the expected terminal identity and full export checksum match. It refuses to replace an existing output. This does not establish that any header satisfies consensus.

Two offline diagnostics can consume that header file. The [deployment reporter](maza-deployment-report.md) reports transitions without checking proof. `build/bin/maza-archive-pow --network mainnet < checked-headers.bin` (or `testnet`) anchors the pinned genesis, derives the retarget era from earlier headers, and checks parent links, required difficulty and proof on each subsequent PoW header. It exits nonzero on the first Hive header: never delete that header to continue. It retains one index entry per header, and checks neither transaction bodies nor timestamp/version validity. A passing prefix does not establish a valid chain.

Do not compare the legacy `gettxoutsetinfo.hash_serialized_2` string directly with 32.1's `hash_serialized_3`. The former hashes the best block and grouped transaction outputs; the latter hashes each full outpoint, packed height/coinbase flag and serialized output. Compare the same canonical records at the same block using a common encoding. The isolated `maza_regtest_reindex` test reconstructs the 32.1 digest from coinbase-only blocks on two synthetic branches. It is not a legacy chainstate comparison.

Treat the following as release blockers, not optional enhancements:

- Integrate the tested mainnet/testnet definitions into node selection only after completing consensus. Port RPC ports, fixed seeds, chain identifiers, Maza's money range and any remaining historical subsidy rules. Preserve full Maza activation history and audit upstream script exceptions; do not activate additional deployments as part of a codebase port.
- Wire the tested historical SHA-256 difficulty rules, MinotaurX hash and per-algorithm LWMA into validation and mining with the correct fork context. Port Hive proofs, fee/reward accounting and weighted chainwork. Preserve the distinction between block identity and PoW hash, and audit headers presync, block validation, disk reads, index loading and reorgs for upstream assumptions.
- Test bee-creation lookup on competing branches. Maza 0.16.4 first queries the active UTXO view; only its disk fallback walks ancestors of the candidate. A strictly branch-local lookup is not automatically equivalent. Compare both paths, including community outputs, before integrating either. Preserve Hive maturity and expiration and the canonical BCT transaction-ID boundary at Maza mainnet height 4,520,000. Keep pruning and snapshots disabled until validation covers those modes.
- Replay an independently sourced archival Maza history from genesis, without assume-valid, and compare block hashes, cumulative chainwork, deployment states and canonical UTXO digests to legacy Maza. Test restarts, reindex, mixed Hive/PoW reorganizations and old/new peers before enabling production networking.
- Verify pool templates, Hive and exchange RPCs. Document a new-directory migration, and test legacy wallets on copies (including encryption, watch-only data and Hive signing) before adding and enabling wallet support.

Reference: [Maza 0.16.4](https://github.com/MazaCoin/maza/releases/tag/0.16.4).
