"""Compare Torii-produced stream messages with their original canonical Kura records."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile


def dependency(fingerprints, deps, parent, name):
    entries = json.loads(parent.read_text())["deps"]
    stamp = next(row[-1] for row in entries if row[1] == name).to_bytes(8, "little").hex()
    for candidate in fingerprints.glob("*/lib-" + name):
        library = deps / ("lib" + candidate.parent.name + ".rlib")
        if candidate.read_text().strip() == stamp and library.is_file():
            return candidate.with_suffix(".json"), library
    raise ValueError(f"missing active {name} rlib")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fingerprint", type=Path, required=True,
                        help="built Rust example-makoto_peer_checkpoint.json")
    parser.add_argument("--kamotsu", type=Path, required=True)
    parser.add_argument("wires", type=Path, nargs="+")
    args = parser.parse_args()
    here = Path(__file__).resolve().parent
    signature = args.fingerprint.resolve(strict=True)
    deps = signature.parents[2] / "deps"
    fingerprints = deps.parent / ".fingerprint"
    model, library = dependency(fingerprints, deps, signature, "iroha_data_model")
    subprocess.run([args.kamotsu.resolve(), "--package", here, "build"], check=True)
    peer = here / "target/debug/block_stream_vectors"
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        producer = work / "producer"
        cmd = ["rustc", "--edition=2024", here / "producer.rs", "-L", f"dependency={deps}"]
        for name, path in [("iroha_data_model", library),
                           ("iroha_allocation", dependency(fingerprints, deps, model, "iroha_allocation")[1]),
                           ("norito", dependency(fingerprints, deps, model, "norito")[1])]:
            cmd += ["--extern", f"{name}={path}"]
        subprocess.run([*cmd, "-o", producer], check=True)
        for source in args.wires:
            message = work / "block.message"
            subprocess.run([producer, source.resolve(), message], check=True)
            body = message.read_bytes()
            expected = source.read_bytes()
            original = work / "original"
            subprocess.run([peer, message, original], env={**os.environ, "PATH": ""}, check=True)
            assert original.read_bytes() == expected, source
            original.unlink()
            for index in (0, 6, 23, 31, 39, 40, len(body) - 1):
                data = bytearray(body)
                data[index] ^= 1
                message.write_bytes(data)
                fail = subprocess.run([peer, message, original], capture_output=True)
                assert fail.returncode == 1 and not fail.stdout and not original.exists(), (source, index)
            print(json.dumps({"source": source.name, "block_bytes": len(expected),
                              "torii_bytes": len(body), "sha256": hashlib.sha256(expected).hexdigest(),
                              "refusals": 7}), flush=True)


if __name__ == "__main__":
    main()
