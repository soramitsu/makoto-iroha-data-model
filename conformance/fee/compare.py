"""Check the Rust H3 direct fee burn and independent refusals against the native Makoto reader."""
import argparse
from pathlib import Path
import os
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
NETWORK = bytes.fromhex("65b774c999be086be51767de477d5e5fd33ee5ebf5d8f642b09276a7f7684709")


def fields(data, start, end):
    spans = []
    while start < end:
        size = shift = 0
        while True:
            b = data[start]
            start += 1
            size |= (b & 127) << shift
            if b < 128:
                break
            shift += 7
        spans.append((start, start + size))
        start += size
    assert start == end
    return spans


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu", type=Path, required=True)
    args = parser.parse_args()
    receipt = (HERE / "receipt.bin").read_bytes()
    entry = (HERE / "entry.bin").read_bytes()
    parts = fields(receipt, 0, len(receipt))
    schedule = fields(receipt, *parts[11])
    # Keep Norito field extents unchanged so the cases reach the corresponding checks.
    changes = {name: parts[index][0] + offset for name, index, offset in (
        ("version", 0, 0), ("transaction", 1, 2), ("data_space", 2, 1), ("lane", 3, 1),
        ("height", 4, 0), ("payer_controller", 5, 0),
        ("asset", 6, 1), ("revision", 7, 0), ("lease", 8, 0), ("quantity", 9, 5),
        ("settlement", 10, 0))}
    changes["payer_key"] = parts[5][1] - 1
    for index, name in enumerate(("meter_bytes", "meter_instructions", "meter_gas")):
        changes[name] = schedule[index][0]
    changes["gas_rate"] = fields(receipt, *schedule[6])[0][1] - 1
    lib = HERE.parents[1]
    with tempfile.TemporaryDirectory(prefix="makoto-fee-cases-") as temp:
        root = Path(temp).resolve()
        (root / "src").mkdir()
        (root / "Kamotsu.toml").write_text(f'''[package]
name = "fee_cases"
edition = "2027"
version = "0.1.0"
[toolchain]
makoto = "0.1.0"
[dependencies]
iroha_data_model = {{ path = "{os.path.relpath(lib, root)}" }}
[capabilities]
io = true
''')
        source = ["use payload::Span;", "fn main() -> u8 uses io {"]
        for name, value in (("entry", entry), ("fee", receipt), ("network", NETWORK)):
            source.append(f"let mut {name}: [u8; {len(value)}] = {list(value)};")
        def check(expected, label):
            return f'''if fee_receipt::matches(&fee, Span {{ start: 0, end: fee.len() }},
                      &entry, Span {{ start: 0, end: entry.len() }}, network, 3) != {expected} {{
                      print_str("{label}"); println(); return 1; }}'''
        source.append(check("true", "Rust original"))
        for name, index in changes.items():
            source += [f"fee[{index}] ^= 1;", check("false", name), f"fee[{index}] ^= 1;"]
        # 0.001 + 180 * 0.00005 = 0.01, exactly the signed maximum.
        # Double both rates and the amount so meter arithmetic remains internally consistent.
        amount_at = fields(receipt, *parts[9])[0][1] - 1
        instruction_at = fields(receipt, *schedule[5])[0][1] - 1
        gas_at = changes["gas_rate"]
        for index in (amount_at, instruction_at, gas_at):
            source.append(f"fee[{index}] = {receipt[index] * 2};")
        source.append(check("false", "charge exceeds signed maximum"))
        for index in (amount_at, instruction_at, gas_at):
            source.append(f"fee[{index}] = {receipt[index]};")
        source += ["network[0] ^= 1;", check("false", "foreign chain"), "network[0] ^= 1;"]
        asset = list(bytes.fromhex("875a0dfb5998416792b16e308295372d"))
        source += [
            "let zero = quantity::zero();",
            "let mut instruction = quantity::from_u64(1); instruction.scale = 3;",
            "let mut gas = quantity::from_u64(5); gas.scale = 5;",
            f"let mut policy = fee_receipt::Schedule {{ asset: {asset}, base: zero, per_byte: zero, per_instruction: instruction, per_gas: gas }};",
        ]
        def governed(option, expected, label):
            return f'''if fee_receipt::governed(&fee, {option}, &entry,
                    Span {{ start: 0, end: entry.len() }}, network, 3, policy) != {expected} {{
                    print_str("{label}"); println(); return 1; }}'''
        present = "Some(Span { start: 0, end: fee.len() })"
        source.append(governed(present, "true", "governed schedule"))
        source.append(governed("None", "false", "missing charge"))
        for field in ("base", "per_byte", "per_gas", "per_instruction"):
            source += [f"let before_{field} = policy.{field};", f"policy.{field} = quantity::from_u64(1);",
                       governed(present, "false", f"wrong governed {field}"), f"policy.{field} = before_{field};"]
        source += ["policy.asset[0] ^= 1;", governed(present, "false", "wrong governed asset"),
                   "policy.per_gas = zero; policy.per_instruction = zero;",
                   governed("None", "true", "zero cost"), "0\n}"]
        (root / "src/main.mkt").write_text("\n".join(source))
        subprocess.run([args.kamotsu.resolve(), "--package", root, "build"], check=True)
        subprocess.run([root / "target/debug/fee_cases"], check=True)
    print(f"Matched the Rust receipt and rejected {len(changes) + 8} inconsistent cases, including the signed cap and governed rates.")


if __name__ == "__main__":
    main()
