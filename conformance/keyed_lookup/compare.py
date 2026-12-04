"""Compare single and batched keyed State proofs with a local Iroha Rust build."""
import argparse
from dataclasses import dataclass, replace
import json
import os
from pathlib import Path
import struct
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


def build_reference(deps, dest):
    model, codec = artifacts(deps)
    index = deps.parent / ".fingerprint"
    fp = index / model.stem.removeprefix("lib") / "lib-iroha_data_model.json"
    args = [
        "rustc", "--edition=2024", HERE / "reference.rs",
        "-L", f"dependency={deps}",
        "--extern", f"iroha_data_model={model}", "--extern", f"norito={codec}",
    ]
    for _, name, _, fingerprint in json.loads(fp.read_text())["deps"]:
        if name not in {"iroha_allocation", "iroha_crypto", "blake3"}:
            continue
        for candidate in index.glob("*/lib-" + name):
            if candidate.read_text().strip() != fingerprint.to_bytes(8, "little").hex():
                continue
            suffix = candidate.parent.name.rsplit("-", 1)[-1]
            artifact = deps / f"lib{name}-{suffix}.rlib"
            if artifact.is_file():
                args.extend(["--extern", f"{name}={artifact}"])
                break
    subprocess.run([*args, "-o", dest], check=True)


def crc64(data):
    crc = (1 << 64) - 1
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0xc96c5795d7870f42 if crc & 1 else 0)
    return (~crc & ((1 << 64) - 1)).to_bytes(8, "little")


@dataclass(frozen=True)
class Case:
    expected: int
    frame: bytes
    directory: bytes
    table: bytes
    key: bytes
    value: bytes
    schema: bytes
    profile: bytes
    block: bytes
    root: bytes
    height: int = 2

    def encode(self):
        result = bytearray((1, self.expected))
        for field in (self.frame, self.directory, self.table, self.key, self.value):
            result += len(field).to_bytes(2, "little") + field
        return result + self.schema + self.profile + self.block + self.root + bytes([self.height])


def cases(directory):
    def read(name):
        return (directory / name).read_bytes()

    for name, table, key, value in [
        ("empty-tree", b"world.assets", b"a", None),
        ("member", b"world.assets", b"abc", b"12345"),
        ("absent", b"world.assets", b"abd", None),
        ("empty-value", b"world.assets", b"a", b""),
        ("cell", b"world.cell", b"", b"cell"),
    ]:
        frame = read(name + ".nrt")
        assert frame[31:39] == crc64(frame[40:])
        actual = Case(1 if value is None else 2, frame, read("directory"), table, key,
                      value or b"", read("schema"), read("profile"), read("block"), read(name + ".root"))
        yield actual
        for field in ("frame", "directory", "table", "key", "schema", "profile", "block", "root"):
            original = getattr(actual, field)
            foreign = bytes([original[0] ^ 128]) + original[1:] if original else b"x"
            yield replace(actual, expected=0, **{field: foreign})
        yield replace(actual, expected=0, height=1)
        if name == "member":
            for index in range(len(frame)):
                damaged = bytearray(frame)
                damaged[index] ^= 1
                if index >= 40:
                    damaged[31:39] = crc64(damaged[40:])
                yield replace(actual, expected=0, frame=bytes(damaged))
            for length in range(len(frame)):
                yield replace(actual, expected=0, frame=frame[:length])
            for filename in ("multiple.nrt", "missing.nrt"):
                yield replace(actual, expected=0, frame=read(filename))


def batch_cases(directory):
    def load(name):
        return (directory / name).read_bytes()

    keys = sorted([(b"world.assets", k) for k in [b"a", b"abc", b"abd", b"z"] +
                   [f"b{i:02}".encode() for i in range(27)]] + [(b"world.cell", b"")])
    values = {keys[0]: b"", (b"world.assets", b"abc"): b"12345",
              (b"world.assets", b"z"): b"xyz", (b"world.cell", b""): b"cell"}
    def blob(value):
        return struct.pack("<H", len(value)) + value
    def case(frame, names, success=False, extra=b"", adjust=None):
        original = bytearray()
        ranges = []
        for t, k in names:
            original.extend(t)
            te = len(original)
            original.extend(k)
            ranges.append((te, len(original)))
        if adjust:
            ranges[adjust[0]] = adjust[1]
        original.extend(extra)
        fields = [bytes([2, int(success)]), blob(frame), blob(load("directory")), bytes([len(names)]),
                  blob(original), b"".join(struct.pack("<HH", *r) for r in ranges[:32]),
                  load("schema"), load("profile"), load("block"), load("member.root")]
        if success:
            fields.extend(bytes([int(k in values)]) + blob(values.get(k, b"")) for k in names)
        return b"".join(fields)

    frame = load("batch.nrt")
    yield case(frame, keys, True)
    for path in ("batch-unsorted.nrt", "batch-incomplete.nrt", "batch-foreign.nrt", "member.nrt", "empty-tree.nrt"):
        yield case(load(path), keys)
    for names in ([], keys[:-1], keys + [keys[-1]], keys[::-1], [keys[1], *keys[1:]],
                  [*keys[:-1], (b"world.cell", b"x")], [(b"world.other", k[1]) for k in keys]):
        yield case(frame, names)
    yield case(frame, keys, extra=b"x")
    for ranges in ((0, (0, 0)), (1, (0, 4096)), (25, (256, 255)), (31, (2234, 2234))):
        yield case(frame, keys, adjust=ranges)
    for index in (0, 5, 39, 40, 49, 81, 181, len(frame) // 2, len(frame) - 3, len(frame) - 1):
        changed = bytearray(frame)
        changed[index] ^= 1
        if index >= 40:
            changed[31:39] = crc64(changed[40:])
        yield case(bytes(changed), keys)
    for i in range(1, 33):
        yield case(frame[:-i], keys)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deps", type=Path, required=True)
    parser.add_argument("--kamotsu", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="makoto-keyed-lookup-") as tmp:
        root = Path(tmp).resolve()
        build_reference(args.deps.resolve(), root / "reference")
        subprocess.run([root / "reference", root], check=True)
        (root / "src").mkdir()
        (root / "src/main.mkt").write_bytes((HERE / "driver.mkt").read_bytes())
        library = json.dumps(os.path.relpath(HERE.parent.parent, root))
        (root / "Kamotsu.toml").write_text(
            '[package]\nname="keyed_check"\nversion="0.1.0"\nedition="2027"\n'
            '[toolchain]\nmakoto="0.1.0"\n[capabilities]\nio=true\n[dependencies]\n'
            f'iroha_data_model={{path={library}}}\n'
        )
        subprocess.run([args.kamotsu.resolve(), "--package", root, "build"], check=True)
        inputs = list(cases(root))
        batches = list(batch_cases(root))
        wire = b"".join(case.encode() for case in inputs) + b"".join(batches) + b"\x00"
        result = subprocess.run([root / "target/debug/keyed_check"], input=wire, capture_output=True)
        if result.returncode:
            raise AssertionError(f"native divergence at case {result.stdout.decode().strip()}: {result.stderr.decode().strip()}")
        print(f"{len(inputs)} single-row and {len(batches)} atomic batch cases matched the Rust row witnesses.")


if __name__ == "__main__":
    main()
