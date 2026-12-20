#!/usr/bin/env python3
"""Compare the checked Makoto verifier with the pinned Rust model offline."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
REVISION = "a1fce15b3107a013076970f0cba0b91b6e4fe681"


def build_reference(model, out):
    # Select the exact transitive builds from Cargo's fingerprints. Several
    # feature configurations can coexist under the same target directory.
    profile = model.parent.parent
    fingerprints = profile / ".fingerprint"
    name = model.stem.removeprefix("lib")
    metadata = json.loads((fingerprints / name / "lib-iroha_data_model.json").read_text())
    libs = {"iroha_data_model": model}
    for _, dependency, _, value in metadata["deps"]:
        if dependency not in ("iroha_crypto", "norito", "iroha_version"):
            continue
        for record in fingerprints.glob(f"{dependency}-*/lib-{dependency}"):
            if int.from_bytes(bytes.fromhex(record.read_text()), "little") == value:
                libs[dependency] = model.parent / f"lib{record.parent.name}.rlib"
                break
    if len(libs) != 4 or not all(path.is_file() for path in libs.values()):
        raise SystemExit("Need the pinned Rust model rlib and matching Cargo dependencies")
    flags = ["-L", f"dependency={model.parent}"]
    for name, path in libs.items():
        flags += ["--extern", f"{name}={path}"]
    for directory in sorted((profile / "build").glob("*/out")):
        flags += ["-L", f"native={directory}"]
    subprocess.run(
        ["rustc", "--edition=2024", "-Cdebuginfo=0", "-Cstrip=debuginfo",
         *flags, HERE / "reference.rs", "-o", out], check=True,
    )


def block_paths(path):
    manifest = json.loads((path / "manifest.json").read_text())
    if manifest["rust_revision"] != REVISION:
        raise ValueError("unexpected Rust capture revision")
    paths = []
    for height, row in enumerate(manifest["blocks"], start=1):
        wire = (path / f"{height}.wire").read_bytes()
        if row["height"] != height or hashlib.sha256(wire).hexdigest() != row["sha256"]:
            raise ValueError(f"capture mismatch at height {height}")
        paths.append(path / f"{height}.wire")
    if len(paths) < 2:
        raise ValueError("include both genesis and ordinary blocks")
    return paths


def compare(cases, verdicts, have_blocks):
    modes = []
    offset = 0
    while offset < len(cases):
        size = int.from_bytes(cases[offset:offset + 2], "little")
        if not size or offset + 2 + size > len(cases):
            raise ValueError(f"bad record size at byte {offset}")
        modes.append(cases[offset + 2])
        offset += size + 2
    if len(modes) != len(verdicts):
        raise ValueError("the Rust oracle must return one verdict per input")
    required = [1, 2, 3, 4, 5, 6, 7, 10, 11, 12, 13, 14]
    if have_blocks:
        required.extend([8, 9])
    for mode in required:
        outcomes = {v for m, v in zip(modes, verdicts) if m == mode}
        if outcomes != {b"0", b"1"}:
            raise ValueError(f"mode {mode} needs both accepted and refused cases")
    checked = HERE / "target/debug/commitment_check"
    result = subprocess.run([checked], input=cases, stdout=subprocess.PIPE, check=True)
    got = result.stdout.splitlines()
    if len(got) != len(verdicts):
        raise ValueError(f"expected {len(verdicts)} Makoto results, received {len(got)}")
    for number, (mode, rust, makoto) in enumerate(zip(modes, verdicts, got), start=1):
        if rust != makoto:
            raise ValueError(f"case {number} mode {mode}: Rust {rust!r}, Makoto {makoto!r}")
    print(f"Rust and Makoto agree on {len(got)} cases "
          f"({got.count(b'1')} accepted, {got.count(b'0')} refused)")


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--model-rlib", required=True, type=Path)
    args.add_argument("--kamotsu", default="kamotsu")
    args.add_argument("--blocks", type=Path, help="NativeFinalityFixture directory")
    opts = args.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        reference = Path(tmp) / "reference"
        build_reference(opts.model_rlib.resolve(), reference)
        paths = block_paths(opts.blocks) if opts.blocks else []
        fixture = subprocess.run([reference, *paths], capture_output=True)
        if fixture.returncode != 0:
            raise SystemExit(fixture.stderr.decode(errors="replace")[-1024:])
    cases = bytearray(fixture.stdout)
    verdicts = fixture.stderr.splitlines()
    subprocess.run([opts.kamotsu, "--package", HERE, "build"], check=True)
    compare(cases, verdicts, bool(paths))


if __name__ == "__main__":
    main()
