"""Compare both pre-boundary pulses with stock input, including the elected successor seed."""

import argparse
import hashlib
from pathlib import Path
import struct
import subprocess

HERE = Path(__file__).resolve().parent


def fields(data):
    result = []
    at = 0
    while at < len(data):
        n = 0
        shift = 0
        while True:
            item = data[at]
            at += 1
            n |= (item & 127) << shift
            if item < 128:
                break
            shift += 7
        assert at + n <= len(data)
        result.append(data[at:at+n])
        at += n
    return result


def check(exe, stock, height, partials):
    current = stock / f"height-{height}"
    previous = stock / f"height-{height - 1}"
    new = stock / f"height-{height + 2}"
    pulse = (current / "pulse.nrt").read_bytes()
    pulse_parts = fields(pulse[40:])
    session = fields(fields((current / "beacon-session.bare").read_bytes())[0])
    network = (current / "network.bin").read_bytes()
    instance = (current / "instance.bin").read_bytes()
    epoch_original=(current/"epoch.bare").read_bytes()
    retained=(current/"beacon-session.bare").read_bytes()
    epoch = (current / "epoch.bin").read_bytes()
    ctx = (current / "context-id.bin").read_bytes()
    key = (current / "beacon-key.bin").read_bytes()
    core, result, iroha = ((previous / n).read_bytes() for n in
                           ("core-hash.bin", "result.bin", "iroha-hash.bin"))
    id_and_seed = pulse_parts[-1] + pulse_parts[-2]
    frozen = (new / "epoch.bare").read_bytes()
    frozen_seed = fields(frozen)[-1]
    bounds = fields(fields(frozen)[4])[3:5]
    period = 1 + int.from_bytes(bounds[1], "little") - int.from_bytes(bounds[0], "little")

    def run(accepted=False, net=network, roster=session[3], transcript=session[-1],
            members=int.from_bytes(session[4],"little"), parent=core, parent_r=result,
            anchor=iroha, data=pulse, length=period, boundary=height + 1, expected=frozen):
        buf = (net + session[2] + roster + transcript + key + struct.pack("<Q", members)
               + instance + epoch + ctx + struct.pack("<Q", height) + struct.pack("<Q",len(epoch_original)) + epoch_original
               + struct.pack("<Q",len(retained)) + retained + parent + parent_r
               + anchor + struct.pack("<Q", len(data)) + data + id_and_seed + frozen_seed
               + struct.pack("<QQQ", length, boundary, len(expected)) + expected)
        if accepted and partials:
            voters = (current / "voters.nrt").read_bytes()[40:]
            peers = [fields(row)[0] for row in fields(voters[8:])]

            def ordered_hash():
                encoded = voters[:8] + b"".join(bytes([len(peer)]) + peer for peer in peers)
                result = bytearray(hashlib.blake2b(encoded, digest_size=32).digest())
                result[-1] |= 1
                return result

            assert ordered_hash() == session[3]
            peers[0], peers[1] = peers[1], peers[0]
            buf += bytes([1]) + ordered_hash()
            other = (current / "partial-3.nrt").read_bytes()
            buf += struct.pack("<Q", len(other)) + other
            _, _, sigma, proof = fields(other[40:])
            x, y, *responses = fields(proof)
            buf += sigma + x + y + b"".join(responses)

            # Check the same six invalid commitments as the Rust aggregator
            # and independent affine vectors. The peer frames each proof itself.
            outside_g1 = bytes([128]) + bytes(46) + bytes([4])
            outside_g2 = bytes([128]) + bytes(46) + bytes([1]) + bytes(47) + bytes([1])
            for invalid in (bytes([192]) + bytes(47), outside_g1, bytes([255])*48):
                buf += sigma + x + invalid + b"".join(responses)
            for invalid in (bytes([192]) + bytes(95), outside_g2, bytes([255])*96):
                buf += sigma + invalid + y + b"".join(responses)
            for name in ("partial-3", "partial-3", "wrong-index", "wrong-response", "partial-1"):
                frame = (current / f"{name}.nrt").read_bytes()
                buf += struct.pack("<Q", len(frame)) + frame
        actual = subprocess.run([exe], input=buf).returncode
        assert actual == int(not accepted), (height, actual, accepted)

    run(accepted=True)
    run(length=2)
    run(length=(1 << 64) - 1)
    run(boundary=height)
    run(expected=epoch_original)
    run(net=bytes(32))
    run(roster=ctx)
    run(transcript=ctx)
    run(members=7)
    run(parent=iroha)
    run(parent_r=core)
    run(anchor=parent_hash(current))
    run(data=(stock / f"height-{19 if height==9 else 9}" / "pulse.nrt").read_bytes())


def parent_hash(directory):
    return (directory / "iroha-hash.bin").read_bytes()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--kamotsu",type=Path,required=True)
    p.add_argument("stock", type=Path, help="makoto_epoch_execution output")
    p.add_argument("--partials", action="store_true", help="check retry, rejection and recovery against Rust")
    a = p.parse_args()
    subprocess.run([a.kamotsu.resolve(),"--package",HERE,"build"],check=True)
    for height in (9,19):
        check(HERE / "target/debug/verify_beacon_pulse", a.stock, height, a.partials)
    if a.partials:
        print("Both reducers rejected invalid points, reordered rosters and same-height changed parents, preserved the original share after duplicate, wrong signer and changed response, then recovered quorum.")
    print("Both native Rust pulses, successor seeds and complete retained epoch contexts matched. Twenty-four substituted inputs were refused.")


if __name__ == "__main__":
    main()
