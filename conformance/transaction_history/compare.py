"""Compare the retained radix index with the Rust block worker and the stock membership MerkleMap."""

import argparse
import json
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
    parser.add_argument("--capture-dir", type=Path, help="read existing certified genesis and contiguous successor wires")
    parser.add_argument("--fresh", action="store_true", help="use certified Kura blocks from the elected fresh chain")
    args = parser.parse_args()
    if args.fresh and args.capture_dir is None:
        parser.error("--fresh requires --capture-dir")
    compile_reference = runpy.run_path(HERE.parent / "proposal_admission/compare.py")["compile_reference"]
    subprocess.run([args.kamotsu.resolve(), "--package", HERE, "build"], check=True)
    with tempfile.TemporaryDirectory(prefix="iroha-committed-membership-") as tmp:
        out = Path(tmp)
        rust = out / "reference"
        compile_reference(args.core.resolve(), args.iroha.resolve(), rust, HERE / "reference.rs", ("iroha_allocation",))
        corpus = out / "certified.dat"
        if args.capture_dir is None:
            subprocess.run([rust, corpus], check=True)
        else:
            kind = "--fresh-dir" if args.fresh else "--capture-dir"
            cuts = subprocess.check_output([rust, corpus, kind, args.capture_dir.resolve()], text=True)
            prefix = "fresh-height-" if args.fresh else "height-"
            for line in cuts.splitlines():
                height, root, inputs = line.split("\t")
                if int(height) >= 2:
                    folder = args.capture_dir if height == "2" else args.capture_dir / f"{prefix}{height}"
                    expected = json.loads((folder / "execution.json").read_text())["input_hashes"]
                    assert (inputs.split(",") if inputs else []) == expected, height
                print(f"H{height} {root} {inputs}")
        with corpus.open("rb") as source:
            subprocess.run([HERE / "target/debug/check_transaction_history"], stdin=source, check=True)
        print("All native membership commitments matched, including restore at each cut.")


if __name__ == "__main__":
    main()
