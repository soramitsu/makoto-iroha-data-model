"""Compare native Makoto quantity operations, gas and rejection of malformed frames with Rust."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent


def build_reference(deps, output):
    index = deps.parent / ".fingerprint"
    for lib in sorted(deps.glob("libiroha_core-*.rlib"), key=lambda f: f.stat().st_mtime, reverse=True):
        stamp = index / lib.stem.removeprefix("lib") / "lib-iroha_core.json"
        if not stamp.is_file():
            continue
        native = []
        for artifact in (deps.parent / "build").glob("*/output"):
            for line in artifact.read_text(errors="replace").splitlines():
                if line.startswith("cargo:rustc-link-search="):
                    native.extend(["-L", line.split("=", 1)[1]])
        externs = {"iroha_core": lib}
        for _, name, _, digest in json.loads(stamp.read_text())["deps"]:
            if name not in {"norito", "iroha_data_model"}:
                continue
            for record in index.glob(f"*/lib-{name}"):
                if record.read_text().strip() != digest.to_bytes(8, "little").hex():
                    continue
                path = deps / ("lib" + record.parent.name + ".rlib")
                if path.is_file():
                    externs[name] = path
                    break
        if len(externs) == 3:
            flags = [f for name, artifact in externs.items() for f in ("--extern", f"{name}={artifact}")]
            subprocess.run(["rustc", "--edition=2024", "-C", "strip=debuginfo",
                            HERE / "reference.rs", "-L", f"dependency={deps}", *native, *flags, "-o", output], check=True)
            return
    raise ValueError("build iroha_core and its original dependencies in the supplied Cargo target")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deps", type=lambda s: Path(s).resolve(), required=True)
    parser.add_argument("--kamotsu", type=lambda s: Path(s).resolve(), required=True)
    parser.add_argument("--reference", type=lambda s: Path(s).resolve(), help="already compiled reference.rs")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="makoto-supply-") as directory:
        root = Path(directory).resolve()
        reference = args.reference or root / "reference"
        if not args.reference:
            build_reference(args.deps, reference)
        rows = subprocess.check_output([reference, *(HERE / f"{name}_asset.nrt" for name in ("mint","burn","transfer"))], text=True)
        stream = bytearray()
        count = 0

        def add(mode, wire, net, tag, expected=b""):
            nonlocal count
            stream.extend(bytes([mode]) + len(wire).to_bytes(2, "little") + wire + net + bytes([tag]) + expected)
            count += 1

        for line in rows.splitlines():
            mode, data, network, tag, *details = line.split()
            mode, wire, net, tag = int(mode), bytes.fromhex(data), bytes.fromhex(network), int(tag)
            if details:
                holder, asset, recipient, quantity, gas = details
                amount = quantity.encode()
                expected = bytes.fromhex(holder + asset + recipient) + bytes([len(amount)]) + amount + int(gas).to_bytes(2, "little")
                add(mode, wire, net, tag, expected)
            else:
                add(mode, wire, net, tag)
            if mode == 2:
                add(mode, wire, bytes(32), 255)
            if tag != 255 and (mode == 2 or details[-2] == "42"):
                for pos in range(0, len(wire), 7):
                    damaged = bytearray(wire)
                    damaged[pos] ^= 1
                    add(mode, damaged, net, 255)
                for end in range(0, len(wire), 11):
                    add(mode, wire[:end], net, 255)
                add(mode, wire + b"\0", net, 255)
        stream.append(0)
        (root / "src").mkdir()
        (root / "src/main.mkt").write_bytes((HERE / "driver.mkt").read_bytes())
        lib = HERE.parent.parent
        manifest = '[package]\nname="supply_cases"\nversion="0.1.0"\nedition="2027"\n[toolchain]\nmakoto="0.1.0"\n[capabilities]\nio=true\n[dependencies]\n'
        for name, path in (("iroha_data_model",lib),("norito",lib.parent / "norito"),("iroha_primitives",lib.parent / "iroha_primitives")):
            manifest += f'{name} = {{ path = {json.dumps(os.path.relpath(path, root))} }}\n'
        (root / "Kamotsu.toml").write_text(manifest)
        subprocess.run([args.kamotsu, "--package", root, "build"], check=True)
        result = subprocess.run([root / "target/debug/supply_cases"], input=stream, capture_output=True)
        if result.returncode:
            raise AssertionError(f"native divergence at row {result.stdout.decode().strip()} ({result.stderr.decode()})")
        print(f"{count} signed, typed quantity, gas, unsupported scope and corruption checks matched Rust.")


if __name__ == "__main__":
    main()
