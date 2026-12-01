#!/usr/bin/env python3
# Distributed under the MIT software license, see COPYING.
"""The optional standalone kernel demo must not default to a public chain."""

import subprocess
import sys
import tempfile
from pathlib import Path


def main(tool):
    with tempfile.TemporaryDirectory() as root:
        datadir = Path(root) / 'chain'
        for flags in ([], ['-main'], ['-testnet'], ['-testnet4'], ['-signet'], ['-mazaregtest']):
            result = subprocess.run([tool, *flags, datadir], input='', capture_output=True, text=True, timeout=30)
            assert result.returncode == 1 and 'Public chains are disabled' in result.stderr, result
            assert not datadir.exists(), flags
        result = subprocess.run([tool, '-regtest', datadir], input='', capture_output=True, text=True, timeout=30)
        assert result.returncode == 0 and 'Enter the block' in result.stdout, result
        assert (datadir / 'chainstate').is_dir()


if __name__ == '__main__':
    main(sys.argv[1])
