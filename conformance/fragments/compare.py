"""Compare the fragment entry points with the byte-wise parsers, and both with Rust.

Each case is a compact SignedBlockWire proposal WIRE with its genesis pin WIRE.pin
(32 bytes). Project a captured Kura block with the Rust decode reference
(`reference project EXECUTED WIRE`). The driver checks block_wire, block_entries
and signed_payload: every split offset of small inputs, strided and boundary
splits of large ones, fixed and reader-width fragment schedules, truncated and
oversized inputs, invalid extents and single-byte mutations. With
--rust-reference it also compares the block decision (height or refusal) of the
byte-wise and fragment readers with Rust, for the original, truncated, extended
and CRC-resealed mutated wires. Standalone transactions (--transaction FILE
with FILE.pin holding the network id) check signed_payload over the body.
"""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
FULL = 4096


def field(w, at):
    n = 0
    for shift in range(0, 70, 7):
        v = w[at]
        at += 1
        n |= (v & 127) << shift
        if v < 128:
            return at, at + n
    raise ValueError("unterminated length")


def layout(w):
    """Field extents of a compact proposal wire, its entries and each entry's payload."""
    bounds = {41}
    sig_start, sig_end = field(w, 41)
    payload_start, payload_end = field(w, sig_end)
    bounds |= {sig_start, sig_end, payload_start, payload_end}
    inner = []
    at = payload_start
    while at < payload_end:
        start, end = field(w, at)
        inner.append((start, end))
        bounds |= {at, start, end}
        at = end
    at = payload_end
    while at < len(w):
        start, end = field(w, at)
        bounds |= {at, start, end}
        at = end
    entries = inner[1]
    items = []
    at = entries[0] + 8
    while at < entries[1]:
        body, end = field(w, at)
        envelope, _ = field(w, body + 4)
        signature, signature_end = field(w, envelope)
        payload = field(w, signature_end)
        items.append((signature, payload))
        bounds |= {at, body, body + 4, envelope, signature, signature_end, *payload, end}
        at = end
    # The block reader leaves the last entry byte to its field transition.
    bounds |= {entries[1] - 1025, entries[1] - 1024, entries[1] - 1}
    return entries, items, sorted(bounds)


def windows(bounds, low, high, radius):
    lines = []
    for b in bounds:
        a, z = max(low, b - radius), min(high, b + radius)
        if a <= z:
            lines.append(f"A {a} {z} 1")
    return lines


def schedules(size):
    """Byte-sized fragments only where per-fragment state comparison stays affordable."""
    lines = ["1", "x", "w 1024", "w 65536", "w 16777216"]
    chunks = [1023, 1024, 1025, 4096, 65536]
    if size <= 262144:
        lines.insert(2, "w 1")
        chunks = [1, 2, 3, 7, 64] + chunks
    return lines + [f"c {c}" for c in chunks]


def script(start, end, loaded, bounds, size_limit, mutate):
    """Operations over the extent [start, end) of a loaded input."""
    size = end - start
    lines = schedules(size)
    inside = [b for b in bounds if start <= b <= end]
    if size <= size_limit:
        lines.append(f"A {start} {end} 1")
    else:
        heavy = size > 1 << 20
        lines.append(f"A {start} {end} {max(1, size // (96 if heavy else 1200)) | 1}")
        lines += windows(inside, start, end, 4 if heavy else 24)
    for cut in sorted({start + 1, (start + end) // 2, end - 1}):
        lines += [f"u {cut}", "1", "w 65536", "c 1024", f"A {max(start, cut - 2)} {cut} 1"]
    extra = 4096
    if end == loaded:
        lines += [f"f {extra} 0", f"u {end + 1}", "1", "w 65536", "c 1024", f"A {end - 1} {end + 1} 1",
                  f"u {end + extra}", "1", "w 65536", "c 1024", f"A {max(start, end - 2048)} {end + extra} 97",
                  f"f {extra} 255", "1", "w 65536"]
    else:
        over = min(loaded, end + extra)
        lines += [f"u {end + 1}", "1", "w 65536", "c 1024", f"A {end - 1} {end + 1} 1",
                  f"u {over}", "1", "w 65536", "c 1024", f"A {max(start, end - 2048)} {over} 97"]
    lines.append("u 0")
    if mutate:
        if size <= size_limit:
            lines += [f"M {start} {end - 1} 1 1", f"M {start} {end - 1} 1 128"]
        else:
            heavy = size > 1 << 20
            lines.append(f"M {start} {end - 1} {max(1, size // (16 if heavy else 64)) | 1} 1")
            radius = 1 if heavy else 2
            for b in inside[:8 if heavy else 24]:
                a, z = max(start, b - radius), min(end - 1, b + radius)
                if a <= z:
                    lines.append(f"M {a} {z} 1 1")
    return lines


def run_driver(driver, mode, path, pin, genesis, lines):
    child = subprocess.run([driver, mode, path, pin, "1" if genesis else "0"],
                           input=("\n".join(lines) + "\n").encode(), capture_output=True, check=True)
    out = child.stdout.decode().splitlines()
    assert out[0].startswith("ready "), out[:2]
    assert out[-1] == "differences 0", (path, mode, [l for l in out if " code 1" in l or "mutations" in l][:5], out[-1])
    stats = {"runs": 0, "splits": 0, "mutations": 0, "accepted": 0, "rejected": 0}
    decisions = [l.split()[1:] for l in out if l.startswith("decision ")]
    for line, op in zip([l for l in out[1:-1] if l.startswith(("op ", "mutations ", "decision "))], lines):
        if line.startswith("op "):
            code = int(line.split()[-1])
            assert code < 10, (path, mode, op, line)
            if op[0] == "A":
                a, b, step = map(int, op.split()[1:])
                stats["splits"] += len(range(a, b + 1, step))
            elif op[0] in "1kcw":
                stats["runs"] += 1
        elif line.startswith("mutations "):
            accepted, rejected, different = map(int, line.split()[1:])
            assert different == 0, (path, mode, op, line)
            stats["mutations"] += accepted + rejected
            stats["accepted"] += accepted
            stats["rejected"] += rejected
    return stats, decisions


def rust_decision(reference, wire, pin):
    child = subprocess.Popen([reference, "b", wire, pin], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    assert child.stdout.readline().strip() == b"ready"
    child.stdin.write(b"1\nb")
    child.stdin.flush()
    got = int(child.stdout.readline())
    child.stdin.close()
    child.stdout.close()
    assert child.wait() == 0
    return got


def crc64(data):
    state = 2**64 - 1
    for byte in data:
        state ^= byte
        for _ in range(8):
            state = (state >> 1) ^ ((-(state & 1)) & 0xC96C5795D7870F42)
    return state ^ (2**64 - 1)


def reseal(w):
    w = bytearray(w)
    w[32:40] = crc64(bytes(w[41:])).to_bytes(8, "little")
    return bytes(w)


def makoto_decision(driver, wire, pin):
    child = subprocess.run([driver, "b", wire, pin, "0"], input=b"d\n1\nw 65536\nw 1024\n",
                           capture_output=True, check=True)
    out = child.stdout.decode().splitlines()
    assert out[-1] == "differences 0", (wire, out)
    codes = [int(l.split()[-1]) for l in out if l.startswith("op ")]
    assert all(c < 10 for c in codes), (wire, out)
    bytewise, fragments = map(int, out[1].split()[1:])
    return bytewise, fragments


def rust_cases(driver, reference, wire, pin, mutate, temp):
    """Original, truncated, extended and every resealed single-byte mutation."""
    original = wire.read_bytes()
    assert reseal(original) == original
    cases = [("original", original), ("truncated", original[:-1]), ("trailing", original + b"\0")]
    if mutate:
        for at in range(len(original)):
            mutant = bytearray(original)
            mutant[at] ^= 1
            cases.append((f"xor1@{at}", reseal(mutant)))
    counts = {"cases": 0, "accepted": 0, "mismatch": 0}
    for name, data in cases:
        path = temp / "case.wire"
        path.write_bytes(data)
        rust = rust_decision(reference, path, pin)
        bytewise, fragments = makoto_decision(driver, path, pin)
        assert bytewise == fragments, (wire.name, name, bytewise, fragments, rust)
        counts["cases"] += 1
        counts["accepted"] += rust != 0
        if bytewise != rust:
            counts["mismatch"] += 1
            print(f"RUST DIFFERS {wire.name} {name}: Makoto {bytewise}, Rust {rust}", flush=True)
    return counts


def transaction_extent(w):
    signature, signature_end = field(w, 40)
    body = field(w, signature_end)
    assert len(w) - body[1] == 2 and signature_end - signature == 138
    return signature, body


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--kamotsu", type=Path)
    parser.add_argument("--rust-reference", type=Path, help="prebuilt Rust decode reference")
    parser.add_argument("--genesis", action="append", default=[], help="wire name decoded as height one")
    parser.add_argument("--rust-mutations", action="append", default=[],
                        help="wire name whose resealed mutations are also compared with Rust")
    parser.add_argument("--transaction", type=Path, action="append", default=[])
    parser.add_argument("--rust-only", action="store_true", help="only the Rust decision comparison")
    parser.add_argument("--driver", type=Path, help="use this built driver instead of building one")
    parser.add_argument("wires", type=Path, nargs="*")
    args = parser.parse_args()
    (HERE / "target").mkdir(exist_ok=True)
    driver = args.driver
    if driver is None:
        subprocess.run([args.kamotsu.resolve(), "--package", HERE, "build"], check=True)
        driver = HERE / "target/debug/fragments"
    total = {}

    def add(stats):
        for k, v in stats.items():
            total[k] = total.get(k, 0) + v

    for wire in args.wires:
        pin = wire.with_suffix(".pin")
        genesis = wire.stem in args.genesis
        w = wire.read_bytes()
        entries, items, bounds = layout(w)
        if args.rust_only:
            with tempfile.TemporaryDirectory(dir=HERE / "target") as tmp:
                counts = rust_cases(driver, args.rust_reference, wire, pin, wire.stem in args.rust_mutations, Path(tmp))
            add({"rust_" + k: v for k, v in counts.items()})
            print(f"{wire.name}: {counts['cases']} Rust decisions, {counts['mismatch']} differ", flush=True)
            continue
        stats, decisions = run_driver(driver, "b", wire, pin, genesis,
                                      ["d"] + script(41, len(w), len(w), bounds, FULL, True))
        assert decisions and decisions[0][0] == decisions[0][1], (wire, decisions)
        add({"block_" + k: v for k, v in stats.items()})
        lines = [f"R {entries[0]} {entries[1]} 0"] + script(entries[0], entries[1], len(w), bounds, FULL, True)
        add({"entries_" + k: v for k, v in run_driver(driver, "e", wire, pin, genesis, lines)[0].items()})
        for signature, (start, end) in items:
            lines = [f"R {start} {end} {signature}"] + script(start, end, len(w), bounds, FULL, True)
            add({"payload_" + k: v for k, v in run_driver(driver, "p", wire, pin, genesis, lines)[0].items()})
        print(f"{wire.name}: no differences; height {decisions[0][0]}; {len(items)} entries", flush=True)
        if args.rust_reference and not genesis:
            with tempfile.TemporaryDirectory(dir=HERE / "target") as tmp:
                counts = rust_cases(driver, args.rust_reference, wire, pin, wire.stem in args.rust_mutations, Path(tmp))
            add({"rust_" + k: v for k, v in counts.items()})
            print(f"{wire.name}: {counts['cases']} Rust decisions ({counts['accepted']} accepted by Rust), "
                  f"{counts['mismatch']} differ", flush=True)
    for tx in args.transaction:
        w = tx.read_bytes()
        signature, (start, end) = transaction_extent(w)
        lines = [f"R {start} {end} {signature}"] + script(start, end, len(w), [start, end], FULL, True)
        add({"transaction_" + k: v for k, v in run_driver(driver, "p", tx, tx.with_suffix(".pin"), False, lines)[0].items()})
        print(f"{tx.name}: no differences", flush=True)
    for k in sorted(total):
        print(k, total[k])
    if total.get("rust_mismatch"):
        raise SystemExit("block decisions differ from Rust (fragment and byte-wise readers agree)")


if __name__ == "__main__":
    main()
