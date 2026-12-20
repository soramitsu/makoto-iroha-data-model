"""Compare signed proposals and stock transaction hashes with the in-process Rust block worker."""

import argparse
import json
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent


def compile_reference(core, rust_dir, destination, source=HERE / "reference.rs", extra=()):
    deps = core.parent
    index = deps.parent / ".fingerprint"
    stamp = index / core.stem.removeprefix("lib") / "lib-iroha_core.json"
    args = [
        "rustc", "--edition=2024", source,
        "-L", f"dependency={deps}", "--extern", f"iroha_core={core}",
    ]
    crates = {"iroha_crypto", "iroha_data_model", "norito", *extra}
    for _, name, _, checksum in json.loads(stamp.read_text())["deps"]:
        if name not in crates:
            continue
        key = checksum.to_bytes(8, "little").hex()
        origin = next(p for p in index.glob(f"*/lib-{name}") if p.read_text().strip() == key)
        suffix = origin.parent.name.rsplit("-", 1)[1]
        args.extend(["--extern", f"{name}={deps}/lib{name}-{suffix}.rlib"])
    for native in (deps.parent / "build").glob("*/out"):
        args.extend(["-L", f"native={native}"])
    subprocess.run([*args, "-o", destination], cwd=rust_dir, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", type=Path, required=True, help="iroha_core rlib built with dev-tools,iroha-core-tests")
    parser.add_argument("--iroha", type=Path, required=True, help="Rust checkout with the matching rust-toolchain.toml")
    parser.add_argument("--kamotsu", type=Path, required=True)
    parser.add_argument("--current", action="store_true",
                        help="use four-field transactions with a separate authority witness")
    parser.add_argument("--historical-capture", type=Path,
                        help="also check historical Rust certified-world proposals at heights 2, 3 and 4")
    args = parser.parse_args()
    subprocess.run([args.kamotsu.resolve(), "--package", HERE, "build"], check=True)
    native = HERE / "target/debug/check_proposal_admission"
    with tempfile.TemporaryDirectory(prefix="iroha-admission-") as tmp:
        out = Path(tmp)
        reference = out / "reference"
        compile_reference(args.core.resolve(), args.iroha.resolve(), reference, extra=("iroha_primitives",))
        subprocess.run([reference, out], check=True)
        compare_cases(native, out, args.current)
    if args.historical_capture is not None:
        compare_historical(native, args.historical_capture)


def check_case(native, name, current, accepted, network, block, parameters, proposal, hashes):
    assert len(network) == 32
    header = struct.pack("<4Q", block, len(parameters), len(proposal), len(hashes))
    payload = network + header + parameters + proposal + hashes
    result = subprocess.run([native], input=bytes([current]) + payload)
    assert result.returncode == 1 - accepted, (name, result.returncode, accepted)
    if accepted:
        wrong = subprocess.run([native], input=bytes([not current]) + payload)
        assert wrong.returncode == 1, (name, "accepted under the other account profile")


def compare_historical(native, capture):
    for height in (2, 3, 4):
        folder = capture if height == 2 else capture / f"height-{height}"
        manifest = json.loads((folder / "manifest.json").read_text())
        execution = json.loads((folder / "execution.json").read_text())
        assert manifest["height"] == height
        hashes = b"".join(sorted(bytes.fromhex(h) for h in execution["input_hashes"]))
        check_case(native, f"historical-H{height}", False, True, bytes.fromhex(manifest["network_id"]),
                   manifest["block_time_ms"], (folder / "parameters.bare").read_bytes(),
                   (folder / "block.nrt").read_bytes(), hashes)
    print("Historical Rust heights 2–4 matched only the embedded-controller profile.")


def compare_cases(native, out, current):
    parameters = (out / "parameters.bare").read_bytes()
    network = (out / "network").read_bytes()
    lines = (out / "expected.tsv").read_text().splitlines()
    for line in lines:
        name, expected, block = line.split("\t")
        proposal = (out / f"{name}.nrt").read_bytes()
        hashes = (out / f"{name}.hashes").read_bytes()
        parameter_file = out / f"{name}.parameters.bare"
        active = parameter_file.read_bytes() if parameter_file.exists() else parameters
        check_case(native, name, current, int(expected), network, int(block), active, proposal, hashes)
    accepted = sum(int(line.split("\t")[1]) for line in lines)
    print(f"{len(lines)} proposals matched Rust ({accepted} accepted, {len(lines) - accepted} refused).")


if __name__ == "__main__":
    main()
