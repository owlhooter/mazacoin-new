#!/usr/bin/env python3
# Copyright (c) 2026 The Maza developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Usage: python3 test/maza_product_branding.py <mazad> <maza-cli> <test_maza>"""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


def run(binary, *args, **kwargs):
    return subprocess.run([binary, *args], capture_output=True, text=True, timeout=30, **kwargs)


TEST_BINARY: Path | None = None


class MazaProductBranding(unittest.TestCase):
    def setUp(self):
        datadir = tempfile.TemporaryDirectory(prefix="maza-branding-")
        self.addCleanup(datadir.cleanup)
        self.datadir_arg = f"-datadir={datadir.name}"

    def test_executable_names(self):
        for binary, name in [(DAEMON, "mazad"), (CLI, "maza-cli")]:
            with self.subTest(name=name):
                self.assertTrue(binary.is_file(), binary)
                self.assertEqual(binary.stem, name)
                self.assertEqual(binary.resolve().stem, name)

    def test_unit_test_executable_name(self):
        if TEST_BINARY is None:
            self.fail("test binary path must be passed to the branding test")
        test_binary = TEST_BINARY
        self.assertTrue(test_binary.is_file(), test_binary)
        self.assertEqual(test_binary.stem, "test_maza")
        self.assertEqual(test_binary.resolve().stem, "test_maza")

    def test_coverage_and_installer_use_maza_test_name(self):
        repo_root = Path(__file__).resolve().parents[1]
        coverage = (repo_root / "cmake/script/Coverage.cmake").read_text()
        self.assertIn("--test-name test_maza", coverage)
        self.assertIn("test_maza_coverage.info", coverage)
        self.assertNotIn("test_bitcoin.info", coverage)

        installer = (repo_root / "cmake/script/GenerateWindowsInstaller.cmake.in").read_text()
        self.assertIn('set(BITCOIN_TEST_NAME "test_maza")', installer)

    def test_main_unit_target_is_branded_with_legacy_build_alias(self):
        repo_root = Path(__file__).resolve().parents[1]
        unit_cmake = (repo_root / "src/test/CMakeLists.txt").read_text()
        self.assertIn("add_executable(test_maza", unit_cmake)
        self.assertIn("add_custom_target(test_bitcoin DEPENDS test_maza)", unit_cmake)
        self.assertIn("COMMAND test_maza --run_test=", unit_cmake)

    def test_qt_unit_target_is_branded_with_legacy_build_alias(self):
        repo_root = Path(__file__).resolve().parents[1]
        qt_cmake = (repo_root / "src/qt/test/CMakeLists.txt").read_text()
        self.assertIn("add_executable(test_maza-qt", qt_cmake)
        self.assertIn("add_custom_target(test_bitcoin-qt DEPENDS test_maza-qt)", qt_cmake)
        self.assertIn("COMMAND test_maza-qt", qt_cmake)

    def test_version_banners(self):
        for binary, banner in [(DAEMON, "Maza daemon version "), (CLI, "Maza RPC client version ")]:
            with self.subTest(binary=binary.name):
                version = run(binary, self.datadir_arg, "--version", check=True).stdout
                self.assertTrue(version.startswith(banner), version)
                if binary == DAEMON:
                    self.assertTrue(version.splitlines()[0].endswith(" mazad"), version)
                    self.assertIn("The Bitcoin Core developers", version)

    def test_help(self):
        for binary, name, description in [
            (DAEMON, "mazad", "The Maza daemon (mazad)"),
            (CLI, "maza-cli", "The maza-cli utility"),
        ]:
            with self.subTest(name=name):
                help_text = run(binary, self.datadir_arg, "--help", check=True).stdout
                self.assertIn(f"Usage: {name} [options]", help_text)
                self.assertIn(description, help_text)
                self.assertNotIn("Bitcoin network", help_text)

    @unittest.skipIf(os.name == "nt", "Windows resolves the default directory through the shell API")
    def test_default_data_dir(self):
        with tempfile.TemporaryDirectory(prefix="maza-branding-") as home:
            path = Path(home) / ("Library/Application Support/Maza-32.1" if sys.platform == "darwin" else ".maza-32.1")
            legacy = Path(home) / ("Library/Application Support/Maza" if sys.platform == "darwin" else ".maza")
            legacy.mkdir(parents=True)
            # An explicitly missing config errors before the daemon can start.
            conf = "maza-branding-missing.conf"
            for binary, args in [(DAEMON, []), (CLI, ["getblockcount"])]:
                with self.subTest(binary=binary.name):
                    result = run(binary, f"-conf={conf}", *args, env={**os.environ, "HOME": home})
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(str(path / conf), result.stderr)


if __name__ == "__main__":
    if len(sys.argv) != 4:
        raise SystemExit(__doc__)
    DAEMON, CLI, TEST_BINARY = (Path(binary).absolute() for binary in sys.argv[1:])
    unittest.main(argv=sys.argv[:1])
