"""Compare stock signed-genesis selection and its typed JSON kernel with native Makoto."""

import argparse
import copy
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "keyed_lookup"))
from compare import artifacts


def build(root, deps, kamotsu):
    model, codec = artifacts(deps)
    fingerprints = deps.parent / ".fingerprint"
    profile = json.loads(
        (fingerprints / model.stem.removeprefix("lib") / "lib-iroha_data_model.json").read_text()
    )
    digest = (
        next(row[-1] for row in profile["deps"] if row[1] == "iroha_crypto")
        .to_bytes(8, "little")
        .hex()
    )
    crypto = next(
        deps / f"lib{p.parent.name}.rlib"
        for p in fingerprints.glob("iroha_crypto-*/lib-iroha_crypto")
        if p.read_text().strip() == digest and (deps / f"lib{p.parent.name}.rlib").is_file()
    )
    rust = root / "reference"
    subprocess.run(
        [
            "rustc",
            "--edition=2024",
            HERE / "reference.rs",
            "-L",
            f"dependency={deps}",
            "--extern",
            f"iroha_data_model={model}",
            "--extern",
            f"norito={codec}",
            "--extern",
            f"iroha_crypto={crypto}",
            "-o",
            rust,
        ],
        check=True,
    )
    package = HERE.parents[1]
    (root / "src").mkdir()
    shutil.copyfile(HERE / "driver.mkt", root / "src/main.mkt")
    dep = lambda p: json.dumps(os.path.relpath(p, root))
    (root / "Kamotsu.toml").write_text(
        '[package]\nname="metadata_check"\nversion="0.1.0"\nedition="2027"\n[toolchain]\nmakoto="0.1.0"\n[capabilities]\nio=true\n[dependencies]\n'
        + f'iroha_data_model={{path={dep(package)}}}\nnorito={{path={dep(package.parent/"norito")}}}\niroha_primitives={{path={dep(package.parent/"iroha_primitives")}}}\n'
    )
    subprocess.run([kamotsu, "--package", root, "build"], check=True)
    return rust, root / "target/debug/metadata_check"


def compare(root, programs, originals):
    fixture = root / "generated"
    fixture.mkdir()
    subprocess.run([programs[0], "fixtures", originals[0], fixture], check=True)
    totals = [0, 0]

    def case(label, mode, filepath, valid):
        got = []
        for command in programs:
            result = subprocess.run([command, mode, filepath], capture_output=True, timeout=60)
            got.append((result.returncode, result.stdout))
        if (
            got[0] != got[1]
            or got[0][0] != (0 if valid else 2)
            or (valid and mode in ("block", "json") and len(got[0][1].splitlines()) != 137)
        ):
            raise AssertionError(
                f"{label}: rust/native exit and output bounds {[(s,len(b)) for s,b in got]}, expected {valid}"
            )
        totals[0 if valid else 1] += 1

    for f in originals:
        case("stock " + str(f), "block", f, True)
        epoch = root / "epoch.nrt"
        frame = root / "configuration.nrt"
        reference = subprocess.check_output([programs[0], "config", f, epoch, frame])
        native = subprocess.check_output([programs[1], "config", f, epoch])
        assert len(reference.splitlines()) == 32 and native == reference
        original = epoch.read_bytes()
        for bad in (original[:-1], original+b"!", bytes(40), frame.read_bytes()):
            epoch.write_bytes(bad)
            assert subprocess.run([programs[1], "config", f, epoch], capture_output=True).returncode == 2
            totals[1] += 1
        totals[0] += 1
    subprocess.run([programs[0], "config-fixtures", originals[0], fixture], check=True)
    for name in ("copy", "valid-edit", "missing", "repeat", "clock", "retry", "capacity"):
        new = fixture / ("config-" + name)
        epoch = root / "epoch.nrt"
        # Missing or invalid parameters are rejected after Rust authenticated the genesis epoch.
        # Supply a valid stock epoch to the native refusal, so malformed epoch bytes cannot mask it.
        subprocess.check_output([programs[0], "config", originals[0], epoch, frame])
        reference = subprocess.run([programs[0], "config", new, epoch, frame], capture_output=True)
        native = subprocess.run([programs[1], "config", new, epoch], capture_output=True)
        assert reference.returncode == native.returncode == (0 if name in ("copy","valid-edit") else 2), (name, reference.stderr, native.stderr)
        assert reference.stdout == native.stdout, name
        totals[0 if native.returncode == 0 else 1] += 1
    for name in ("one", "foreign", "two", "separate", "preceded", "followed"):
        case("signed " + name, "block", fixture / name, name in ("one", "preceded", "followed"))
    source = (fixture / "metadata.json").read_bytes()
    template = json.loads(source)
    p = root / "query"

    def raw(label, b, valid):
        p.write_bytes(b)
        case(label, "json", p, valid)

    def obj(label, o, valid):
        raw(label, json.dumps(o, ensure_ascii=False, separators=(",", ":")).encode(), valid)

    obj("canonical", template, True)
    raw("key escape and spacing", source.replace(b'"mode":', b'"mo\\u0064e" : '), True)
    raw("trailing data", source + b"null", False)
    raw("missing end", source[:-1], False)
    for prefix in (
        "",
        "sumeragi_context.",
        "sumeragi_context.da_layout.",
        "sumeragi_context.da_layout.encoding.",
    ):
        keys = prefix.rstrip(".").split(".") if prefix else []
        node = template
        for k in keys:
            node = node[k]
        for name in node:
            values = copy.deepcopy(template)
            v = values
            for k in keys:
                v = v[k]
            del v[name]
            obj("missing " + prefix + name, values, False)
            # Insert a duplicate original key in the full signed JSON text.
            duplicate = json.dumps(node[name], separators=(",", ":")).encode()
            original = json.dumps(node, separators=(",", ":")).encode()
            needle = ('"' + name + '":').encode()
            duped = original.replace(needle, needle + duplicate + b"," + needle, 1)
            raw("duplicate " + prefix + name, source.replace(original, duped, 1), False)
        values = copy.deepcopy(template)
        v = values
        for k in keys:
            v = v[k]
        v["unexpected"] = 0
        obj("unknown " + prefix, values, False)

    def setval(path, x):
        t = copy.deepcopy(template)
        v = t
        for k in path[:-1]:
            v = v[k]
        v[path[-1]] = x
        return t

    for name, x in [
        ("mode", "NPoS"),
        ("block_cadence_ms", 0),
        ("block_cadence_ms", 2**64),
        ("wire_protocol_version", 2),
        ("consensus_fingerprint", "0x" + "BA" * 32),
        ("consensus_fingerprint", "00" * 32),
    ]:
        obj(str((name, x)), setval([name], x), False)
    obj("permissioned", setval(["mode"], "Permissioned"), True)
    for name in ("nexus_amx_context_hash", "execution_policy_hash"):
        for h, valid in [
            ("00" * 32, False),
            ("aa" * 32, False),
            ("aa" * 31 + "ab", True),
            ("ff" * 33, False),
        ]:
            obj(name + str(valid), setval(["sumeragi_context", name], h), valid)
    for key, value in [
        ("data_shards", 0),
        ("data_shards", 17),
        ("parity_shards", 17),
        ("max_chunk_count", 1),
        ("chunk_size_bytes", 127),
        ("max_payload_size_bytes", 16777217),
    ]:
        obj(key, setval(["sumeragi_context", "da_layout", key], value), False)
    scope = ["sumeragi_context", "root_scope"]
    obj(
        "unknown scope fields skipped",
        setval(scope, {"kind": "global", "value": None, "雪": {"field": [1.2, True, "𐍈", None]}}),
        True,
    )
    # Canonical checked parent genesis hash literal, independent of globally selected root.
    import binascii

    name = "hash:" + "15" * 32
    parent = name + f"#{binascii.crc_hqx(name.encode(),65535):04X}"
    scope_value = {
        "value": {"parent_network_id": parent, "dataspace_id": 2**64 - 1, "diagnostic": []},
        "kind": "dataspace",
    }
    obj("independent root", setval(scope, scope_value), True)
    for kind, x in [
        ("global", scope_value["value"]),
        ("dataspace", None),
        ("dataspace", {**scope_value["value"], "dataspace_id": 0}),
        ("dataspace", {**scope_value["value"], "parent_network_id": parent[:-1] + "?"}),
        ("other", None),
    ]:
        obj("invalid scope " + kind, setval(scope, {"kind": kind, "value": x}), False)
    for rawbytes in (b"{}", b"\xff", b"[]", b'"\\uD800"', b""):
        raw("malformed", rawbytes, False)
    block = originals[0].read_bytes()
    for label, data in [
        ("truncated", block[:-1]),
        ("trailing", block + b"\0"),
        ("corrupt payload", block[:100] + bytes([block[100] ^ 1]) + block[101:]),
    ]:
        p.write_bytes(data)
        case(label, "block", p, False)
    subprocess.run([programs[0], "election-fixtures", originals[0], fixture], check=True)
    for f in originals:
        case("stock initial " + str(f), "state", f, True)
    for name in (
        "required",
        "missing",
        "foreign-only",
        "duplicate-policy",
        "unrelated-included",
        "permissioned-empty",
        "permissioned-valid",
        "permissioned-duplicate",
        "permissioned-malformed",
        "permissioned-dust",
        "npos-dust",
    ):
        case(
            "signed policy " + name,
            "state",
            fixture / name,
            name
            in (
                "required",
                "unrelated-included",
                "permissioned-empty",
                "permissioned-valid",
                "permissioned-dust",
            ),
        )
    template = json.loads((fixture / "npos.json").read_text())

    def policy(label, patch, valid):
        p.write_text(json.dumps({**template, **patch}, separators=(",", ":")))
        case(label, "policy", p, valid)

    for name in template:
        gone = dict(template)
        del gone[name]
        p.write_text(json.dumps(gone))
        case("missing " + name, "policy", p, False)
        src = json.dumps(template, separators=(",", ":"))
        key = json.dumps(name) + ":"
        val = json.dumps(template[name])
        p.write_text(src.replace(key, key + val + "," + key, 1))
        case("duplicate " + name, "policy", p, False)
    policy("unknown election field", {"unrecognized": 42}, False)
    policy("max decimal", {"min_self_bond": str((1 << 511) - 1)}, True)
    policy("fractional XOR", {"min_nomination_bond": "0.000000001"}, True)
    for k, v in (
        ("epoch_seed", "00" * 32),
        ("epoch_seed", "ab" * 33),
        ("xor_asset_definition_id", (fixture / "synthetic-xor").read_text()),
        ("xor_asset_definition_id", template["xor_asset_definition_id"][:-1] + "0"),
        ("max_validators", 3),
        ("max_validators", 6),
        ("max_validators", 32),
        ("min_self_bond", str(1 << 511)),
        ("min_nomination_bond", "0"),
        ("min_nomination_bond", "1.0"),
        ("min_nomination_bond", "0.0000000001"),
        ("min_nomination_bond", 1),
        ("finality_margin_blocks", 0),
        ("evidence_horizon_blocks", 0),
        ("activation_lag_blocks", 0),
        ("slashing_delay_blocks", 0),
        ("epoch_length_blocks", 0),
        ("evidence_horizon_blocks", 2**64 - 1),
        ("epoch_length_blocks", 2**64 // 3 + 1),
    ):
        policy("invalid " + k, {k: v}, False)
    for count in range(4, 32, 3):
        policy("signed committee " + str(count), {"max_validators": count}, True)
    for length, window, valid in ((2, 2, False), (3, 8, True), (3, 9, False)):
        policy(
            "three epoch window",
            {
                "epoch_length_blocks": length,
                "evidence_horizon_blocks": window,
                "slashing_delay_blocks": 1,
            },
            valid,
        )
    policy("seed high even byte", {"epoch_seed": "a0" * 32}, True)
    print(
        f"{sum(totals)} Rust/native signed-block and typed metadata comparisons passed ({totals[0]} accepted, {totals[1]} refused).",
        flush=True,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deps", required=True, type=Path)
    parser.add_argument("--kamotsu", required=True, type=Path)
    parser.add_argument("originals", nargs="+", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        compare(
            root,
            build(root, args.deps.resolve(), args.kamotsu.resolve()),
            [p.resolve(strict=True) for p in args.originals],
        )


if __name__ == "__main__":
    main()
