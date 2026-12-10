"""Compare the ordinary-transfer rejection classifier with a local Iroha Rust build."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent


def artifacts(deps):
    """Use one build's matched Rust crate pair, including its retained source identity."""
    index = deps.parent / ".fingerprint"
    norito_builds = {p.read_text().strip(): p.parent for p in index.glob("norito-*/lib-norito")}
    for lib in sorted(deps.glob("libiroha_data_model-*.rlib"), key=lambda p: p.stat().st_mtime, reverse=True):
        fingerprint = index / lib.stem.removeprefix("lib") / "lib-iroha_data_model.json"
        if not fingerprint.is_file():
            continue
        depinfo = deps / (lib.stem.removeprefix("lib") + ".d")
        if not depinfo.is_file() or "crates/iroha_data_model/src/lib.rs" not in depinfo.read_text():
            continue
        for _, name, _, digest in json.loads(fingerprint.read_text())["deps"]:
            if name == "norito" and (directory := norito_builds.get(digest.to_bytes(8, "little").hex())):
                codec = deps / ("lib" + directory.name + ".rlib")
                if codec.is_file():
                    return lib, codec
    raise ValueError("build iroha_data_model in the Iroha workspace before running the comparison")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deps", type=Path, required=True)
    parser.add_argument("--kamotsu", type=Path, required=True)
    args = parser.parse_args()
    deps = args.deps.resolve()
    model, codec = artifacts(deps)
    config = json.loads((HERE / "reader.json").read_text())
    keys = bytes.fromhex("".join(config["keys"]))
    asset = bytes.fromhex(config["definition"])
    chain = config["chain"]
    with tempfile.TemporaryDirectory(prefix="makoto-rejection-") as temp:
        root = Path(temp).resolve()
        subprocess.run(["rustc", "--edition=2024", HERE / "reference.rs", "--extern",
                        f"iroha_data_model={model}", "--extern", f"norito={codec}",
                        "-L", f"dependency={deps}", "-o", root / "reference"], check=True)
        cases = []
        for line in subprocess.check_output([root / "reference"], text=True).splitlines():
            expected, code = line.split()
            cases.append((int(expected), bytes.fromhex(code), asset, chain, keys))
        issuer = (HERE / "issuer.bin").read_bytes()
        overdraft = (HERE / "overdraft.bin").read_bytes()
        custody = (HERE / "fee-custody.bin").read_bytes()
        zero_mint = (HERE / "zero-mint.bin").read_bytes()
        for reason in (issuer, custody, zero_mint):
            for i in range(len(reason)):
                changed = bytearray(reason)
                changed[i] ^= 1
                cases.append((255, changed, asset, chain, keys))
        for reason in (issuer, overdraft, custody, zero_mint):
            for n in range(len(reason)):
                cases.append((255, reason[:n], asset, chain, keys))
            cases.append((255, reason + b"\x00", asset, chain, keys))
        wrong_asset = bytes([asset[0] ^ 1]) + asset[1:]
        cases += [(255, issuer, wrong_asset, chain, keys), (255, issuer, asset, 369, keys),
                  (255, issuer, asset, 65536, keys), (255, issuer, asset, chain, keys[32:]),
                  (255, issuer, asset, chain, keys[:32] * 2),
                  (3, issuer, asset, chain, keys[32:] + keys[:32])]
        (root / "src").mkdir()
        (root / "src/main.mkt").write_bytes((HERE / "driver.mkt").read_bytes())
        lib = json.dumps(os.path.relpath(HERE.parent.parent, root))
        norito = json.dumps(os.path.relpath(HERE.parent.parent.parent / "norito", root))
        (root / "Kamotsu.toml").write_text(
            '[package]\nname = "receipts"\nversion = "0.1.0"\nedition = "2027"\n'
            '[toolchain]\nmakoto = "0.1.0"\n[capabilities]\nio = true\n[dependencies]\n'
            f'iroha_data_model = {{ path = {lib} }}\nnorito = {{ path = {norito} }}\n')
        subprocess.run([args.kamotsu.resolve(), "--package", root, "build"], check=True)
        wire = bytearray()
        for expected, reason, definition, net, accounts in cases:
            wire += b"\x01" + bytes([expected]) + len(reason).to_bytes(2,"little") + reason
            wire += definition + net.to_bytes(4,"little") + bytes([len(accounts)//32]) + accounts
        wire += b"\x00"
        completed = subprocess.run([root / "target/debug/receipts"], input=wire, capture_output=True)
        if completed.returncode:
            raise AssertionError(f"divergence at case {completed.stdout.decode().strip()}")
        print(f"{len(cases)} typed baseline, C10 and mutation cases matched.")


if __name__ == "__main__":
    main()
