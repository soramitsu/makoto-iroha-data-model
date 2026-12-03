"""Verify the Rust activation, retention, cancellation, and rejected authority projections."""

from hashlib import blake2b, sha256
from pathlib import Path
import struct
import subprocess

HERE = Path(__file__).resolve().parent


def fields(data, start, end):
    """Read compact lengths only to locate mutation sites in the original Rust fixture."""
    spans = []
    while start < end:
        length = 0
        shift = 0
        while True:
            byte = data[start]
            start += 1
            length |= (byte & 127) << shift
            if byte < 128:
                break
            shift += 7
        assert start + length <= end
        spans.append((start, start + length))
        start += length
    return spans


def checksum(data):
    crc = (1 << 64) - 1
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0xC96C5795D7870F42 if crc & 1 else 0)
    return crc ^ ((1 << 64) - 1)


def result_hash(data):
    body = bytearray(blake2b(b"iroha/sumeragi/result-body/v1" + data[221:], digest_size=32).digest())
    body[-1] |= 1
    return sha256(b"iroha/sumeragi/result/v1" + data[:221] + body).digest()


def run(data, trusted, expected=None):
    packet = trusted + struct.pack("<I", len(data)) + data
    proc = subprocess.run([HERE / "target/debug/epoch_probe"], input=packet, capture_output=True)
    if expected is None:
        assert proc.returncode == 1 and not proc.stdout, (proc.returncode, proc.stderr)
    else:
        assert proc.returncode == 0, (proc.returncode, proc.stderr)
        assert bytes(map(int, proc.stdout.split())) == expected


def check():
    for kind in ("activate", "retain", "cancel"):
        fixture = HERE / "fixtures" / kind
        original = (fixture / "preimage.bin").read_bytes()
        trusted = (fixture / "trusted.bin").read_bytes()
        assert trusted[32:] == result_hash(original)
        run(original, trusted, (fixture / "expected.bin").read_bytes())

    fixture = HERE / "fixtures/activate"
    original = (fixture / "preimage.bin").read_bytes()
    trusted = (fixture / "trusted.bin").read_bytes()
    run(original, bytes(32) + trusted[32:])  # Wrong checkpoint context.
    run(original, trusted[:32] + bytes(32))  # Wrong incumbent QC result.
    for n in (0, 220, 260, len(original) - 1):
        run(original[:n], trusted)

    root = fields(original, 261, len(original))
    schedule = fields(original, *root[2])
    boundary, = fields(original, schedule[2][0] + 1, schedule[2][1])
    b = fields(original, *boundary)
    incumbent = fields(original, *schedule[1])
    candidate = fields(original, *b[4])
    auth = fields(original, *candidate[4])
    member = fields(original, candidate[5][0] + 8, candidate[5][1])[0]
    possession = fields(original, *member)[1]
    mutations = {
        "network in X": 16,
        "committee in X": 149,
        "announced keys in X": 189,
        "result body height": root[0][0],
        "schedule height": schedule[0][0],
        "complete incumbent context": incumbent[6][0],
        "boundary height": b[1][0],
        "predecessor context": b[2][0],
        "next slot height": schedule[3][0] + 5,
        "immutable DA layout": candidate[0][0] + 1,
        "successor network": candidate[2][0],
        "epoch number": auth[2][0],
        "activation height": auth[3][0],
        "authority generation": auth[5][0],
        "ordered generation commitment": auth[6][0],
        "previous authorization": auth[8][0],
        "retain with changed credentials": auth[10][0],
        "successor possession": possession[0] + 8,
        "canonical optional preparation": b[5][0],
    }
    for label, offset in mutations.items():
        changed = bytearray(original)
        changed[offset] ^= 3 if label.startswith("retain") else 1
        # R and the root frame's CRC are correct so each independent semantic refusal is reached.
        changed[252:260] = struct.pack("<Q", checksum(changed[261:]))
        try:
            run(changed, trusted[:32] + result_hash(changed))
        except AssertionError as exc:
            raise AssertionError(label) from exc
    print(f"3 Rust decisions, 2 trust substitutions, 4 truncations and {len(mutations)} resealed mutations passed")


if __name__ == "__main__":
    check()
