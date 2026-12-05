"""Compare the selected signed VerifyProof instruction and authority with the Rust typed decoder."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent


def rust_command(model):
    deps = model.parent
    fingerprints = deps.parent / ".fingerprint"
    record = json.loads((fingerprints / model.stem.removeprefix("lib") / "lib-iroha_data_model.json").read_bytes())
    command = ["rustc", "--edition=2024", "-L", f"dependency={deps}", "--extern", f"iroha_data_model={model}"]
    for _, name, _, stamp in record["deps"]:
        if name in ("iroha_crypto", "norito"):
            stamp = stamp.to_bytes(8, "little").hex()
            matched = next(x.parent.name for x in fingerprints.glob("*/lib-" + name)
                           if x.read_text().strip() == stamp and (deps / f"lib{x.parent.name}.rlib").is_file())
            command += ["--extern", f"{name}={deps / f'lib{matched}.rlib'}"]
    return command


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--model-rlib", type=Path, required=True, help="Matching SM-enabled Rust model build")
    args.add_argument("--kamotsu", type=Path, required=True)
    args.add_argument("--stock-dir", type=Path, required=True, help="The five public stock .envelope files")
    cfg = args.parse_args()
    with tempfile.TemporaryDirectory() as name:
        reference = Path(name) / "reference"
        subprocess.run([*rust_command(cfg.model_rlib.resolve(strict=True)), HERE / "reference.rs", "-o", reference],
                       check=True)
        vectors = subprocess.check_output([reference, cfg.stock_dir.resolve(strict=True)])
    subprocess.run([cfg.kamotsu.resolve(strict=True), "--package", HERE, "build"], check=True)
    got = subprocess.run([HERE / "target/debug/proof_input_vectors"], input=vectors, capture_output=True,
                         env={**os.environ, "PATH": ""})
    if got.returncode or got.stdout.splitlines() != [b"240", b"30"]:
        raise ValueError((got.returncode, got.stdout, got.stderr[-400:]))
    print("Matched 240 Rust signed-transaction selections, including 30 complete VerifyProof bodies "
          "and authorities with exact signed creation times for Ed25519, secp256k1 and SM2.")


if __name__ == "__main__":
    main()
