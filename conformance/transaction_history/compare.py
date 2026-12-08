"""Compare the retained radix index with the Rust block worker and the stock membership MerkleMap."""

import argparse
from pathlib import Path
import runpy
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iroha", required=True, type=Path)
    parser.add_argument("--core", required=True, type=Path, help="iroha_core rlib built with dev-tools,iroha-core-tests")
    parser.add_argument("--kamotsu", required=True, type=Path)
    args = parser.parse_args()
    compile_reference = runpy.run_path(HERE.parent / "proposal_admission/compare.py")["compile_reference"]
    subprocess.run([args.kamotsu.resolve(), "--package", HERE, "build"], check=True)
    with tempfile.TemporaryDirectory(prefix="iroha-committed-membership-") as tmp:
        out = Path(tmp)
        rust = out / "reference"
        compile_reference(args.core.resolve(), args.iroha.resolve(), rust, HERE / "reference.rs", ("iroha_allocation",))
        corpus = out / "certified.dat"
        subprocess.run([rust, corpus], check=True)
        with corpus.open("rb") as source:
            subprocess.run([HERE / "target/debug/check_transaction_history"], stdin=source, check=True)
        print("All five membership decisions and native commitments matched, including restore at each cut.")


if __name__ == "__main__":
    main()
