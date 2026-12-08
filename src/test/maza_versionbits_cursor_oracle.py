#!/usr/bin/env python3
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

import os
from pathlib import Path
import re
import subprocess
import sys

PIN = "03e8f72746757b603d9855d3130cbffcd5100430"


def main():
    if len(sys.argv) not in (3, 4):
        sys.exit(f"usage: {sys.argv[0]} REPO_WITH_PINNED_COMMIT NEW_SCRATCH_OUTPUT [BOOST_INCLUDE]")
    checkout, output = (Path(p).resolve() for p in sys.argv[1:3])

    def git(*args):
        return subprocess.check_output(["git", "-C", checkout, *args], text=True).strip()

    source = git("show", f"{PIN}:src/chainparams.cpp")
    output.mkdir(parents=True)
    with (output / 'legacy.tar').open('wb') as archive:
        subprocess.run(['git', '-C', checkout, 'archive', PIN, 'src'], stdout=archive, check=True)
    subprocess.run(['tar', '-xf', 'legacy.tar'], cwd=output, check=True)
    fields = ["nMinerConfirmationWindow", "nRuleChangeActivationThreshold", "powForkTime"]
    fields += [f"vDeployments[Consensus::DEPLOYMENT_{dep}].{field}"
               for dep in ("CSV", "SEGWIT", "MINOTAURX")
               for field in ("bit", "nStartTime", "nTimeout")]
    parts = ["static Consensus::Params OracleParams(ReplayNetwork network) {\n",
             "    Consensus::Params consensus{};\n"]
    for cls, net in (("CMainParams", "MAINNET"), ("CTestNetParams", "TESTNET")):
        body = source.split(f"class {cls} :", 1)[1].split("\n};", 1)[0]
        parts.append(f"    if (network == ReplayNetwork::{net}) {{\n")
        for field in fields:
            assignment, = re.findall(rf"consensus\.{re.escape(field)}\s*=\s*[^;]+;", body)
            parts.append(f"        {assignment}\n")
        parts.append("    }\n")
    parts.append("    return consensus;\n}\n")
    (output / "maza_cursor_oracle_params.inc").write_text("".join(parts))

    here = Path(__file__).resolve().parent
    legacy = output / "src"
    boost = ["-isystem", sys.argv[3]] if len(sys.argv) == 4 else []
    common = [os.environ.get("CXX", "g++"), "-std=c++20", "-O2", "-Wno-unused-result", "-ffunction-sections",
              "-fdata-sections", "-Wl,--gc-sections", "-I", legacy, "-I", output, *boost]
    config = ["HAVE_ENDIAN_H", "HAVE_BYTESWAP_H"] + [
        f"HAVE_DECL_{macro.format(n=n)}" for n in (16, 32, 64)
        for macro in ("BSWAP_{n}", "HTOLE{n}", "LE{n}TOH", "HTOBE{n}", "BE{n}TOH")]
    for name, flags in (("differential", []), ("ubsan", ["-fsanitize=undefined", "-fno-sanitize-recover=all"])):
        binary = output / name
        subprocess.run([*common, *(f"-D{macro}=1" for macro in config), *flags,
                        here / "maza_versionbits_cursor_tests.cpp",
                        here.parent.parent / "consensus" / "maza_versionbits_replay.cpp",
                        *(legacy / tu for tu in ("versionbits.cpp", "chain.cpp", "uint256.cpp",
                                                  "utilstrencodings.cpp")), "-o", binary], check=True)
        print(f"{name}:", flush=True)
        subprocess.run([binary], check=True)


if __name__ == "__main__":
    main()
