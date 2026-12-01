# Offline Maza 0.16.4 deployment reporter

This standalone diagnostic reports historical CSV, SegWit and MinotaurX state
transitions. It only consumes an ordered header stream; it does not open an
archive or connect to a node. It is not a consensus validator or a release
readiness check.

## Input contract

Only feed the reporter headers exported by a trusted upstream verifier after
successful verification. The exporter must supply the requested network's
verified contiguous branch from genesis (record zero), oldest first, with no
gaps, extra records, or branch switches. The reporter cannot establish that
contract: it cannot detect a wrong network, wrong genesis, reordered or missing
whole records, or a file mislabeled as verified. It checks framing, not archive
provenance, chain validity, linkage, proof of work, or Hive proofs. Finish
verification before running the reporter; use a completed export, not a stream
whose verifier may fail after producing a prefix.

Stdin is the concatenation of raw serialized 80-byte legacy headers: no block
bodies, message envelopes, length prefixes, separators, or hexadecimal text.
The only fields consumed are the raw little-endian version bits at bytes 0–3
and the little-endian Unix timestamp at bytes 68–71. Select `mainnet` or
`testnet` explicitly; the tool does not infer the network.

## Build and run (POSIX)

With tests enabled, build the diagnostic from the repository root. First
use `contrib/devtools/maza_archive_check.py --headers-out NEW_FILE` with the
independently supplied height, tip and digest as described in `maza-port.md`.
Use the same network for both commands. The intake checker does not establish
historical provenance or validate blocks.

```sh
cmake --build build --target maza-deployment-report
build/bin/maza-deployment-report --network mainnet < verified-headers.bin > transitions.tsv
ctest --test-dir build -R '^maza_deployment_report$' --no-tests=error --output-on-failure
```

The regression uses synthetic records only. It neither requires nor creates a
verified archive.

## Output and failures

Stdout has no heading. Each tab-separated row is
`candidate_height deployment state since_height`, ordered by candidate height,
then CSV, SEGWIT, MINOTAURX. The row describes the child of the last record
consumed: after reading the header at height `H`, a transition is reported at
`H + 1`, even when that candidate is not in the input. Initial DEFINED and
unchanged states are omitted.

Exit 0 means a nonempty stream ended on a record boundary; it doesn't certify
that stream. Exit 1 indicates an input or output failure, including empty input
or a trailing partial record. Exit 2 indicates invalid arguments. Diagnostics
are on stderr. Rows are withheld until the input ends cleanly. Discard the
output if the reporter exits nonzero (including an output write failure).
