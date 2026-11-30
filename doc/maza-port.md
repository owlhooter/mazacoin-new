# Maza on Bitcoin Core 32.1 (development only)

This branch starts from Bitcoin Core `v32.1` (`f0de87f040621468b956f01f526a43a010310501`). Do not run it against Maza mainnet, testnet, a production wallet, or existing chainstate. Node startup on public chains is blocked. The default Bitcoin regtest rules remain available with `-regtest` for upstream tests.

## Build and exercise the Maza slice

```sh
cmake -S . -B build -DBUILD_TESTS=ON -DBUILD_GUI=OFF -DENABLE_WALLET=OFF -DENABLE_IPC=OFF -DWITH_ZMQ=OFF
cmake --build build --target bitcoind bitcoin-cli
ctest --test-dir build -R '^maza_regtest_smoke$' --output-on-failure --no-tests=error
```

Use a disposable data directory. The Maza mode requires `-networkactive=0` at startup and keeps peer services disabled, including Tor, I2P and port mapping. The executable names have not yet been changed from upstream.

```sh
mkdir -p "$PWD/build/maza-example"
build/bin/bitcoind -regtest -mazaregtest -networkactive=0 -listen=0 -datadir="$PWD/build/maza-example" -daemonwait
build/bin/bitcoin-cli -regtest -mazaregtest -datadir="$PWD/build/maza-example" getblockheader 57939ce0a96bf42965fee5956528a456d0edfb879b8bd699bcbb4786d27b979d
build/bin/bitcoin-cli -regtest -mazaregtest -datadir="$PWD/build/maza-example" stop
```

The experimental chain uses the legacy Maza regtest genesis, message magic, address encodings, ports, target spacing and base subsidy schedule. The coinbase Merkle root is `62d496378e5834989dd9594cfc168dbb76f84a39bbda18286cddc7d1d1589f4f`, not the stale assertion in Maza 0.16.4. Snapshot loading is disabled in Maza regtest; Bitcoin regtest snapshot fixtures are not valid for this chain. Other consensus and policy still use upstream defaults: this is not a compatible replacement for the legacy Maza regtest node.

The separate legacy fix (`dca0ef429f99fcdb01da8de4a586a03209c1832f`) updates the stale genesis assertion and checkpoint without changing the serialized genesis block. It also replaces Bitcoin-era difficulty test vectors with ones for the legacy Maza retarget rules. This is a startup fix, not a full repair of legacy regtest mining: legacy regtest still lacks initialized starting difficulty and per-algorithm PoW limits.

## Before any public-network use

Treat the following as release blockers, not optional enhancements:

- Port mainnet/testnet genesis, network magic, ports, seeds, address encodings, chain identifiers, Maza's money range and all historical subsidy rules. Preserve full Maza activation history and audit Bitcoin-specific script exceptions; do not activate additional deployments as part of a codebase port.
- Port SHA-256/DarkGravityWave, MinotaurX, per-algorithm LWMA, Hive proofs, fee/reward accounting and weighted chainwork. Preserve the distinction between block identity and PoW hash, and audit headers presync, block validation, disk reads, index loading and reorgs for Bitcoin-only assumptions.
- Preserve branch-local bee-creation lookup, Hive maturity and expiration, and the canonical BCT transaction-ID boundary at Maza mainnet height 4,520,000. Keep pruning and snapshots disabled until validation covers those modes.
- Replay an independently sourced archival Maza history from genesis, without assume-valid, and compare block hashes, cumulative chainwork, deployment states and canonical UTXO digests to legacy Maza. Test restarts, reindex, mixed Hive/PoW reorganizations and old/new peers before enabling production networking.
- Verify pool templates, Hive and exchange RPCs. Document a new-directory migration, and test legacy wallets on copies (including encryption, watch-only data and Hive signing) before adding and enabling wallet support.

Reference: [Maza 0.16.4](https://github.com/MazaCoin/maza/releases/tag/0.16.4).
