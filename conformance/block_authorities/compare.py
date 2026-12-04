"""Check real compact Rust block-entry sequences against the streaming Makoto block verifier."""
import argparse
import os
from pathlib import Path
import subprocess

HERE=Path(__file__).resolve().parent


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--signed-reference",type=Path,required=True,
                        help="the sibling authorities/reference.rs built with SM2")
    parser.add_argument("--entries-reference",type=Path,required=True,
                        help="this package's reference.rs built against the matching Rust workspace")
    parser.add_argument("--kamotsu",type=Path,required=True)
    args=parser.parse_args()
    original=subprocess.run([args.signed_reference.resolve()],capture_output=True,check=True)
    stock=subprocess.run([args.entries_reference.resolve()],input=original.stdout,capture_output=True,check=True)
    expected=stock.stderr.splitlines()
    assert len(expected)==200 and expected.count(b"1")==40
    subprocess.run([args.kamotsu.resolve(),"--package",HERE,"build"],check=True)
    child=subprocess.run([HERE/"target/debug/block_authorities"],input=stock.stdout,
                         env={**os.environ,"PATH":""},capture_output=True,check=True)
    got=child.stdout.splitlines()
    if got!=expected:
        mismatch=next((i for i,(a,b) in enumerate(zip(got,expected)) if a!=b),len(got))
        raise ValueError(f"streamed authority decision differs at vector {mismatch}: {got[mismatch:mismatch+1]}")
    print("Matched 200 Rust block-entry streams, including 36 single-transaction roots and four mixed-authority roots.")


if __name__=="__main__":
    main()
