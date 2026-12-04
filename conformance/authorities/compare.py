"""Compare checked Makoto with Rust Iroha single-controller transaction authentication."""
import argparse
import os
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-reference", type=Path, required=True)
    parser.add_argument("--kamotsu", type=Path, required=True)
    args = parser.parse_args()
    reference = subprocess.run([args.rust_reference.resolve()], capture_output=True, check=True)
    expected = reference.stderr.splitlines()
    assert len(expected) >= 120 and expected.count(b"1") >= 16
    subprocess.run([args.kamotsu.resolve(), "--package", HERE, "build"], check=True)
    native = subprocess.run([HERE / "target/debug/transaction_authorities"], input=reference.stdout,
                            capture_output=True, env={**os.environ, "PATH": ""}, check=True)
    decisions = native.stdout.splitlines()
    if decisions != expected:
        index = next((i for i,(a,b) in enumerate(zip(decisions,expected)) if a!=b),len(decisions))
        raise ValueError(f"transaction comparison differs at case {index}")
    print(f"All {len(expected)} vectors matched Rust on signed Ed25519, secp256k1 and SM2 transaction envelopes.")


if __name__ == "__main__":
    main()
