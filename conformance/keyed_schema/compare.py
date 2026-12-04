"""Compare canonical deployment schema bundle acceptance and outputs with the stock Rust resolver."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "keyed_lookup"))
from compare import artifacts, crc64


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deps", required=True, type=Path)
    parser.add_argument("--kamotsu", required=True, type=Path)
    parser.add_argument("--release-directory", type=Path,
                        help="optional public directory containing schema, schema.bundle.nrt, and directory")
    args = parser.parse_args()
    deps = args.deps.resolve()
    model, codec = artifacts(deps)
    with tempfile.TemporaryDirectory(prefix="makoto-schema-check-") as tmp:
        root = Path(tmp).resolve()
        rust = root / "reference"
        subprocess.run(["rustc", "--edition=2024", HERE / "reference.rs", "--extern", f"iroha_data_model={model}",
                        "--extern", f"norito={codec}", "-L", f"dependency={deps}", "-o", rust], check=True)
        subprocess.run([rust, root], check=True)
        package = json.dumps(os.path.relpath(HERE.parent.parent, root))
        (root / "src").mkdir()
        shutil.copyfile(HERE / "driver.mkt", root / "src/main.mkt")
        (root / "Kamotsu.toml").write_text('[package]\nname="schema_check"\nversion="0.1.0"\nedition="2027"\n'
                                          '[toolchain]\nmakoto="0.1.0"\n[capabilities]\nio=true\n'
                                          f'[dependencies]\niroha_data_model={{path={package}}}\n')
        subprocess.run([args.kamotsu.resolve(), "--package", root, "build"], check=True)
        native = root / "target/debug/schema_check"
        compared = 0

        def case(wire, pin, expected=None, allowed=None):
            nonlocal compared
            (root / "in").write_bytes(wire)
            (root / "pin").write_bytes(pin)
            observed = []
            for program in (rust, native):
                output = root / "directory-output"
                output.unlink(missing_ok=True)
                command = [program, root / "in", root / "pin"]
                if program == native:
                    command.append(output)
                ran = subprocess.run(command, capture_output=True, timeout=30)
                if ran.returncode != 0 and ran.stdout:
                    raise AssertionError(f"{program} returned unpublished directory bytes at case {compared}")
                if program == native:
                    assert output.exists() == (ran.returncode == 0)
                original = output.read_bytes() if program == native and output.exists() else ran.stdout
                observed.append((ran.returncode == 0, original))
            if observed[0] != observed[1] or expected is not None and observed[1] != (True, expected):
                raise AssertionError(f"case {compared}: Rust {observed[0][0]} Makoto {observed[1][0]}, "
                                     f"directory lengths {[len(v[1]) for v in observed]}")
            if allowed is not None:
                assert observed[0][0] == allowed
            compared += 1

        pin = (root / "example-pin").read_bytes()
        expected = (root / "example-directory").read_bytes()
        wire = (root / "valid-0").read_bytes()
        for path in sorted(root.glob("valid-*")):
            case(path.read_bytes(), pin, expected)
        for path in sorted(root.glob("invalid-*")):
            case(path.read_bytes(), pin, allowed=False)
        case((root / "empty-bundle").read_bytes(), (root / "empty-pin").read_bytes(),
             (root / "empty-directory").read_bytes())
        case(wire, bytes(32), allowed=False)
        case(wire + bytes(16 * 1024 * 1024 + 1 - len(wire)), pin, allowed=False)
        for n in (0, 39, 40, 41, 255, len(wire) - 1):
            case(wire[:n], pin, allowed=False)
        for offset in [*range(40), *range(40, len(wire), 11), len(wire)-1]:
            changed = bytearray(wire)
            changed[offset] ^= 1
            if offset >= 40:
                changed[31:39] = crc64(changed[40:])
            case(changed, pin)
        if args.release_directory:
            release = args.release_directory
            case((release / "schema.bundle.nrt").read_bytes(), (release / "schema").read_bytes(),
                 (release / "directory").read_bytes())
        print(f"{compared} Rust/Makoto deployment bundle decisions and directory byte strings matched.")


if __name__ == "__main__":
    main()
