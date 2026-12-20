"""Replay signed deployed calls captured by Rust's certified-world worker."""

import argparse
from gzip import compress, decompress
import json
from pathlib import Path
from struct import pack
import subprocess

HERE = Path(__file__).resolve().parent
FIXTURE = HERE / "calls-a1fce15b31.json.gz"
REVISION = "a1fce15b3107a013076970f0cba0b91b6e4fe681"
DRIVER = "431517d7432cce8ce86b9539fd0f92e5c831c5df"


def capture(root):
    corpus = {"core": REVISION, "driver": DRIVER}
    for source in ("2.address.bare", "2.artifact.bare"):
        corpus[source] = (root / source).read_bytes().hex()
    # The example signs the H2 deployment and both invocations with keys[0].
    corpus["2.signer"] = json.loads((root / "opening.json").read_text())["accounts"][0]["key"]
    for height in (3, 4):
        folder = root / f"fresh-height-{height}"
        manifest = json.loads((folder / "manifest.json").read_text())
        execution = json.loads((folder / "execution.json").read_text())
        assert manifest["height"] == height and len(execution["input_hashes"]) == 1
        assert "Invalid" in (folder / "missing-parent-service.txt").read_text()
        item = {key: manifest[key] for key in ("network_id", "block_time_ms", "decisions", "fees")}
        item["source"] = execution["input_hashes"][0]
        item["gas"] = int((folder / "gas-0.txt").read_text())
        for source in ("block.nrt", "parameters.bare", "missing-parent-service.nrt",
                       "receipt-0.bare", "output-0.bare"):
            item[source] = (folder / source).read_bytes().hex()
        corpus[str(height)] = item
    return corpus


def check(native, corpus):
    assert (corpus["core"], corpus["driver"]) == (REVISION, DRIVER)
    signer = bytes.fromhex(corpus["2.signer"])
    code = bytes.fromhex(corpus["2.artifact.bare"])[-32:]
    address = bytes.fromhex(corpus["2.address.bare"])
    assert len(signer) == 32 and len(address) == 61
    for height, cap, decision, gas in [(3, 1000, 1, 36), (4, 35, 180, 28)]:
        item = corpus[str(height)]
        assert item["decisions"] == [decision] and item["gas"] == gas
        assert item["fees"] == [str(2 + gas)]
        network, source = bytes.fromhex(item["network_id"]), bytes.fromhex(item["source"])
        params = bytes.fromhex(item["parameters.bare"])
        original = bytes.fromhex(item["block.nrt"])
        receipt = bytes.fromhex(item["receipt-0.bare"])
        output = bytes.fromhex(item["output-0.bare"])
        # The worker validates the original fee receipt against the exact
        # network input. Confirm the complete byte/instruction/gas triple.
        assert receipt in output and receipt[4:36] == source
        assert b"".join(b"\x08" + pack("<Q", n) for n in (407, 0, gas)) in receipt
        if decision == 180:
            assert code in output and b"\x0d\x01\0\0\0\x08" + pack("<Q", 36) in output

        def run(label, ok, proposal=original, intent=source, used=gas, profile=2, deploy=network):
            sizes = pack("<4Q", item["block_time_ms"], len(params), len(proposal), 32)
            inputs = bytes([profile]) + deploy + sizes + params + proposal + intent
            if profile == 2:
                inputs += signer + code + address + pack("<3QB", cap, used, 407, decision)
            result = subprocess.run([native], input=inputs, timeout=30)
            assert result.returncode == int(not ok), (height, label, result.returncode)

        run("certified", True)
        run("missing service", False, bytes.fromhex(item["missing-parent-service.nrt"]))
        run("other source", False, intent=bytes.fromhex(corpus[str(7 - height)]["source"]))
        run("above gas cap", False, used=cap + 1)
        run("other network", False, deploy=bytes(32))
        run("historical", False, profile=0)
        run("unmeasured", False, profile=1)
    print("Rust H3 completed and H4 paid OutOfGas calls, two missing-parent refusals "
          "and ten local binding controls matched.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", type=Path)
    parser.add_argument("--write-fixture", action="store_true")
    parser.add_argument("--native", type=Path, default=HERE / "target/debug/check_proposal_admission")
    args = parser.parse_args()
    if args.write_fixture and not args.capture:
        parser.error("--write-fixture requires --capture")
    data = capture(args.capture) if args.capture else json.loads(decompress(FIXTURE.read_bytes()))
    check(args.native.resolve(strict=True), data)
    if args.write_fixture:
        FIXTURE.write_bytes(compress(json.dumps(data, sort_keys=True).encode(), mtime=0))
