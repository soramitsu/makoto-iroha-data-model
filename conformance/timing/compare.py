"""Compare timing and nonce shapes in a stock compact payload with Rust's full decoder."""

import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "keyed_lookup"))
from compare import artifacts


def fields(body):
    result = []
    at = 0
    for _ in range(9):
        start = at
        size = shift = 0
        while True:
            byte = body[at]
            at += 1
            size |= (byte & 127) << shift
            if byte < 128:
                break
            shift += 7
        at += size
        result.append(body[start:at])
    if at != len(body):
        raise ValueError("fixture must be one compact nine-field payload")
    return result


def cases():
    for length in (0, 1, 7, 8, 9, 16):
        yield f"creation/{length}", 2, bytes(length), length == 8
    yield "creation/max", 2, bytes([255]) * 8, True
    for field, width, name in ((4, 8, "ttl"), (5, 4, "nonce")):
        yield f"{name}/absent", field, b"\x00", True
        yield f"{name}/empty", field, b"", False
        yield f"{name}/absent-with-value", field, bytes([0, 1]), False
        yield f"{name}/unknown-tag", field, bytes([2]), False
        yield f"{name}/present-without-value", field, bytes([1]), False
        prefix = bytes([1, width])
        for value in (0, 1, 256, 1 << (width * 8 - 1), (1 << (width * 8)) - 1):
            yield f"{name}/{value}", field, prefix + value.to_bytes(width, "little"), value != 0
        word = (1).to_bytes(width, "little")
        yield f"{name}/short-word", field, prefix + word[:-1], False
        yield f"{name}/long-word", field, prefix + word + b"\x00", False
        yield f"{name}/incorrect-length", field, bytes([1, width - 1]) + word, False
        yield f"{name}/nonminimal-length", field, bytes([1, 128 + width, 0]) + word, False
        yield f"{name}/bad-present-tag", field, bytes([2, width]) + word, False


def verdict(command, payload):
    run = subprocess.run([command], input=payload, timeout=30)
    if run.returncode not in (0, 1):
        raise RuntimeError(f"{command} exited with {run.returncode}")
    return run.returncode == 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deps", required=True, type=Path, help="Cargo dependencies from the Rust build")
    parser.add_argument("--iroha", required=True, type=Path)
    parser.add_argument("--kamotsu", required=True, type=Path)
    args = parser.parse_args()
    root = args.iroha / "fixtures/norito_rpc"
    manifest = json.loads((root / "transaction_fixtures.manifest.json").read_text())
    tx = next(tx for tx in manifest["fixtures"] if tx["name"] == "transfer_asset")
    network = bytes.fromhex(tx["network_id"].removeprefix("hash:").split("#")[0])
    frame = (root / tx["encoded_file"]).read_bytes()
    if frame[:4] != b"NRT0" or frame[39] != 2 or len(network) != 32:
        raise ValueError("expected compact Rust transfer fixture and network")
    original = fields(frame[40:])
    subprocess.run([args.kamotsu.resolve(), "--package", HERE, "build"], check=True)
    native = HERE / "target/debug/signed_payload_timing"
    inputs = [("original", frame[40:], True)]
    for name, slot, value, expected in cases():
        # All replacement fields have a one-byte compact length.
        changed = original.copy()
        changed[slot] = bytes([len(value)]) + value
        inputs.append((name, b"".join(changed), expected))
    deps = args.deps.resolve()
    model, codec = artifacts(deps)
    with tempfile.TemporaryDirectory(prefix="iroha-timing-") as tmp:
        rust = Path(tmp) / "reference"
        subprocess.run([
            "rustc", "--edition=2024", HERE / "reference.rs",
            "--extern", f"norito={codec}", "--extern", f"iroha_data_model={model}",
            "-L", f"dependency={deps}", "-o", rust,
        ], cwd=args.iroha, check=True)
        for name, payload, expected in inputs:
            decision = verdict(rust, payload)
            makoto = verdict(native, network + payload)
            if decision != expected or makoto != expected:
                raise AssertionError(f"{name}: Rust={decision}, Makoto={makoto}, expected={expected}")
    accepted = sum(expected for _, _, expected in inputs)
    print(f"{len(inputs)} compact payloads matched Rust ({accepted} accepted, {len(inputs) - accepted} rejected).")


if __name__ == "__main__":
    main()
