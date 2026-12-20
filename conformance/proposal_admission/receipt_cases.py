"""Check measured fees against certified Rust outputs and canonical receipt variants."""

import argparse
from gzip import compress, decompress
import json
from pathlib import Path
from struct import pack, unpack_from
import subprocess

from call_cases import BOOL_FIXTURE, DENIED_FIXTURE, DRIVER, FIXTURE, HERE, REVISION

RECEIPTS = HERE / "receipts-834586358c.bin.gz"
ASSET = bytes.fromhex("875a0dfb5998416792b16e308295372d")
RATES = bytes([2, 0, 1, 1])


def cases():
    for path in (FIXTURE, BOOL_FIXTURE, DENIED_FIXTURE):
        corpus = json.loads(decompress(path.read_bytes()))
        assert (corpus["core"], corpus["driver"]) == (REVISION, DRIVER)
        for height in (2, 3, 4):
            if str(height) in corpus:
                yield path.stem, height, corpus, corpus[str(height)]


def oracle_inputs():
    for _, _, _, item in cases():
        for name in ("block.nrt", "receipt-0.bare"):
            wire = bytes.fromhex(item[name])
            yield pack("<I", len(wire)) + wire


def check(native, stream):
    offset = count = 0
    for label, height, corpus, item in cases():
        original = bytes.fromhex(item["receipt-0.bare"])
        assert original in bytes.fromhex(item["output-0.bare"])
        network = bytes.fromhex(item["network_id"])
        source = bytes.fromhex(item["source"])
        proposal = bytes.fromhex(item["block.nrt"])
        gas, decision = item["gas"], item["decisions"][0]
        boolean = "record" in corpus.get("3", {})
        deploy = height == 2
        profile = 3 if deploy else 4 if boolean else 2
        # Reuse the call probe. In receipt mode no parameters, cap, or
        # payload length are inferred from the supplied receipt or test.
        sizes = pack("<4Q", item["block_time_ms"], 0, len(proposal), 32)
        key = bytes.fromhex(corpus["2.signer"])
        code = bytes.fromhex(corpus["2.artifact.bare"])[-32:]
        address = bytes.fromhex(corpus["2.address.bare"])
        events = bytes.fromhex("".join(item.get("events", [])))
        if decision == 181:
            events = bytes(128)
        record = bytes.fromhex(item.get("record", ""))

        def run(name, ok, wire=original, *, at=height, verdict=decision, intent=source,
                used=gas, chain=network, asset=ASSET, rates=RATES):
            nonlocal count
            request = bytes([profile]) + chain + sizes + proposal + intent
            request += key + code + address + pack("<3QB", 0, used, 0, decision) + events + record
            request += pack("<BQB", 5, at, verdict) + asset + rates + pack("<Q", len(wire)) + wire
            result = subprocess.run([native], input=request, timeout=30)
            assert result.returncode == int(not ok), (label, height, name, result.returncode)
            count += 1

        for mode in range(14):
            structural, size = unpack_from("<BI", stream, offset)
            offset += 5
            wire = stream[offset:offset+size]
            offset += size
            assert len(wire) == size and ((wire == original) == (mode == 0))
            # The final three have correct arithmetic but differ from
            # the instruction count, execution meter or governed schedule.
            assert structural == int(mode == 0 or mode >= 11)
            run(f"Rust variant {mode}", mode == 0, wire)
        run("omitted", False, b"")
        run("no charge", True, b"", rates=bytes(4))
        run("unexpected debit", False, rates=bytes(4))
        run("other network", False, chain=bytes(32))
        run("other source", False, intent=bytes(32))
        run("other fee asset", False, asset=bytes(16))
        run("other policy", False, rates=bytes([2, 0, 2, 1]))
        run("other verdict", False, verdict=180 if decision == 1 else 1)
        run("other height", False, at=height + 1)
        run("other meter", False, used=gas - 1)
        run("truncated", False, original[:-1])
        run("trailing", False, original + b"\0")
    assert offset == len(stream)
    print(f"Matched {count} measured receipt checks across seven Rust certified transactions.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", type=Path, default=HERE / "target/debug/check_proposal_admission")
    parser.add_argument("--oracle", type=Path, help="compiled receipt_cases.rs")
    parser.add_argument("--write-fixture", action="store_true")
    args = parser.parse_args()
    if args.write_fixture and not args.oracle:
        parser.error("--write-fixture requires --oracle")
    if args.oracle:
        stream = subprocess.run([args.oracle.resolve(strict=True)], input=b"".join(oracle_inputs()),
                                check=True, stdout=subprocess.PIPE, timeout=60).stdout
    else:
        stream = decompress(RECEIPTS.read_bytes())
    check(args.native.resolve(strict=True), stream)
    if args.write_fixture:
        RECEIPTS.write_bytes(compress(stream, mtime=0))
    elif args.oracle:
        assert stream == decompress(RECEIPTS.read_bytes())
