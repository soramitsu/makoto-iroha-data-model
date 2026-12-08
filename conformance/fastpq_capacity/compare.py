"""Check canonical terminal sizes, complete source reservations, and arithmetic refusal with stock Rust."""
import argparse
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "proposal_admission"))
from compare import compile_reference


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("iroha", "core", "kamotsu"):
        p.add_argument("--" + name, type=Path, required=True)
    args = p.parse_args()
    subprocess.run([args.kamotsu.resolve(), "--package", HERE, "build"], check=True)
    with tempfile.TemporaryDirectory(prefix="fastpq-capacity-") as tmp:
        base = Path(tmp)
        oracle = base / "oracle"
        compile_reference(args.core.resolve(), args.iroha.resolve(), oracle, HERE / "reference.rs")
        ceilings = subprocess.check_output([oracle, base], text=True).split()
        assert list(map(int, ceilings)) == [135, 781, 791]
        valid = refused = 0
        rows = sorted((p for p in base.iterdir() if p.is_dir()), key=lambda p: int(p.name))
        for case in rows:
            expected = int((case / "maximum").read_text())
            output = (case / "output").read_bytes()
            source = (case / "source").read_bytes()
            proc = subprocess.run([HERE / "target/debug/check_fastpq_capacity"],
                                  input=bytes([len(output)]) + output + source, capture_output=True)
            assert proc.returncode in (0, 1), (case.name, proc.returncode)
            observed = int(proc.stdout) if proc.returncode == 0 else -1
            assert observed == expected, (case.name, expected, observed)
            if expected >= 0:
                valid += 1
            else:
                refused += 1
        assert valid > 0 and refused > 0 and (base / "0/maximum").read_text() == "11"
        print(f"{len(rows)} native resource policies agree ({valid} capacities, {refused} refusals).")

if __name__ == "__main__":
    main()
