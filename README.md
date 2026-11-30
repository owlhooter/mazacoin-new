# Maza 32.1 development port

This branch is an experimental Maza port based on
[Bitcoin Core 32.1](https://github.com/bitcoin/bitcoin/tree/v32.1). Public-chain
node startup is blocked. Do not use this build with a production wallet or
existing chainstate. See [the port notes](doc/maza-port.md) for current support
and limitations.

## Build and test

```sh
cmake -B build -DENABLE_IPC=OFF -DBUILD_GUI=OFF
cmake --build build -j
build/bin/mazad --version
build/bin/maza-cli --help
ctest --test-dir build -R '^maza_(product_branding|regtest_smoke)$' --output-on-failure --no-tests=error
```

Use a disposable `-datadir` for experiments as shown in the port notes. The
default data directory is `~/.maza-32.1` on Linux and other Unix-like systems,
`~/Library/Application Support/Maza-32.1` on macOS, and `%LOCALAPPDATA%\Maza-32.1`
on Windows. These locations are separate from legacy Maza and Bitcoin. The default
configuration filename remains `bitcoin.conf` for compatibility with the
upstream test harness.

The installed daemon and RPC CLI are `mazad` and `maza-cli`. Test builds keep
build-tree compatibility names for the [inherited functional harness](test/README.md),
which can be run from `build/test/functional/test_runner.py` with the test
dependencies installed. The inherited `bitcoin` dispatcher is build-tree only;
optional tools and GUI targets are outside this branding pass.

## Contributing and license

Report port issues at the [Maza issue tracker](https://github.com/owlhooter/mazacoin-new/issues).
See [CONTRIBUTING.md](CONTRIBUTING.md) and the [developer notes](doc/developer-notes.md)
for the inherited development conventions.

Upstream references: [Bitcoin Core](https://bitcoincore.org),
[downloads](https://bitcoincore.org/en/download/),
[release tags](https://github.com/bitcoin/bitcoin/tags),
[GUI repository](https://github.com/bitcoin-core/gui), and
[translations](https://explore.transifex.com/bitcoin/bitcoin/).

Maza and the upstream code are distributed under the MIT license. See [COPYING](COPYING).
