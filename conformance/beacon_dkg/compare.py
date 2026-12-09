"""Check complete public bootstrap records against the Rust transcript validator."""

import argparse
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

def compact(data):
    size = len(data)
    head = bytearray()
    while size >= 128:
        head.append(128 | (size & 127))
        size >>= 7
    return bytes(head) + bytes([size]) + data


def compare(directory, reference, out):
    native = HERE / 'target/debug/verify_beacon_dkg'
    epoch = (directory / 'epoch.bare').read_bytes()
    instance = (directory / 'instance.bin').read_bytes()
    block = (directory / 'block.nrt').read_bytes()
    retained = (directory / 'beacon-session.bare').read_bytes()
    session = fields(fields(retained)[0])
    start = block.index(b'NRT0\0\0' + bytes.fromhex('9bdff08f6cdb0a8d49628bb7dce41e6b'))
    end = start + 40 + int.from_bytes(block[start + 23:start + 31], 'little')
    frame = out / 'instruction.nrt'
    frame.write_bytes(block[start:end])
    records = subprocess.check_output(
        [reference, directory / 'beacon-session.bare', out, frame], text=True,
    ).splitlines()
    prefix = (session[1] + session[2] + session[-1] + instance
              + struct.pack('<QQ', 8, len(epoch)) + epoch + struct.pack('<Q', 0))
    # A squatted index leaves the target roster permanently incomplete. Every row
    # must match Rust (status 6 otherwise) before the participant lookup fails (11).
    squat = subprocess.run([native], input=prefix + (out / 'squat').read_bytes(), capture_output=True)
    assert squat.returncode == 11 and not squat.stdout, (squat.returncode, squat.stdout)
    for trace in ('complete', 'omitted', 'withheld', 'reordered', 'adversarial'):
        printed = subprocess.check_output([native], input=prefix + (out / trace).read_bytes())
        points = bytes(map(int, printed.splitlines()))
        if trace in ('omitted', 'withheld'):
            assert not points, f'{trace}: incomplete graph produced public shares'
            continue
        assert len(points) == 480
        record = out / (trace + '-record')
        candidate = out / 'candidate-points'
        for derived, expected in (
            (points, b'1'),
            (points[96:192] + points[96:], b'0'),
            (points[:96] + points[192:288] + points[96:192] + points[288:], b'0'),
        ):
            candidate.write_bytes(derived)
            result = subprocess.check_output(
                [reference, record, '--verify-derived', candidate],
            ).strip()
            assert result == expected, (trace, result, expected)
    print('Matched complete, missing-dealer and reordered next-generation Rust traces, both group keys and all eight public shares.')
    print('Matched the signed-refusal, withheld-edge and squatted-index traces row by row.')
    print('Rust accepted both Makoto public results and rejected a substituted group key and swapped shares for each.')
    assert len(records) == 22
    for line in records:
        kind, name, accepted = line.split()
        data = (out / name).read_bytes()
        if kind == 'certificate':
            wire = compact(b'iroha.consensus.threshold-key-lifecycle.apply.v1')
            data = compact(wire) + compact(struct.pack('<Q',len(data)) + data)
            parts, expected = session, retained
        else:
            parts, expected = fields(fields(data)[0]), b''
        if accepted == '1':
            assert data in block
        packet = (parts[1] + parts[2] + parts[-1] + instance
                  + struct.pack('<QQ', 8, len(epoch)) + epoch
                  + struct.pack('<Q', len(data)) + data
                  + struct.pack('<Q', len(expected)) + expected)
        status = subprocess.run([native], input=packet).returncode
        assert status == 1 - int(accepted), (name, status, accepted)
    print('Matched Rust on the record, quorum certificate, activation bytes and 20 refusals.')


def main():
    import runpy
    import tempfile
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path, help='height-8 from makoto_epoch_execution --signed-genesis')
    parser.add_argument('--kamotsu', type=Path, required=True)
    parser.add_argument('--core', type=Path, required=True)
    parser.add_argument('--iroha', type=Path, required=True)
    args = parser.parse_args()
    subprocess.run([args.kamotsu.resolve(), '--package', HERE, 'build'], check=True)
    compiler = runpy.run_path(str(HERE.parent / 'proposal_admission/compare.py'))['compile_reference']
    with tempfile.TemporaryDirectory(prefix='beacon-dkg-') as tmp:
        out = Path(tmp)
        reference = out / 'reference'
        compiler(args.core.resolve(), args.iroha.resolve(), reference, HERE / 'reference.rs',
                 extra=('iroha_allocation',))
        compare(args.capture, reference, out)


if __name__ == '__main__':
    main()
