"""Replay a signed deployment and calls captured by Rust's certified-world worker."""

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
    for height in (2, 3, 4):
        folder = root if height == 2 else root / f"fresh-height-{height}"
        manifest = json.loads((folder / "manifest.json").read_text())
        execution = json.loads((folder / "execution.json").read_text())
        assert manifest["height"] == height and len(execution["input_hashes"]) == 1
        item = {key: manifest[key] for key in ("network_id", "block_time_ms", "decisions", "fees")}
        item["source"] = execution["input_hashes"][0]
        item["gas"] = int((folder / "gas-0.txt").read_text())
        files = ["block.nrt", "parameters.bare", "receipt-0.bare", "output-0.bare"]
        if height == 2:
            files.extend(["deployment-limit-2.bare", "deployment-limit-3.bare"])
            leaves = json.loads((folder / "event-leaves.json").read_text())
            item["events"] = [leaf["hash"] for leaf in leaves[:4]]
        else:
            assert "Invalid" in (folder / "missing-parent-service.txt").read_text()
            files.append("missing-parent-service.nrt")
        for source in files:
            item[source] = (folder / source).read_bytes().hex()
        corpus[str(height)] = item
    return corpus


def check(native, corpus):
    assert (corpus["core"], corpus["driver"]) == (REVISION, DRIVER)
    signer = bytes.fromhex(corpus["2.signer"])
    code = bytes.fromhex(corpus["2.artifact.bare"])[-32:]
    address = bytes.fromhex(corpus["2.address.bare"])
    assert len(signer) == 32 and len(address) == 61
    for height, cap, decision, gas in [(2, 0, 1, 719), (3, 1000, 1, 36), (4, 35, 180, 28)]:
        billed, count = (2591, 3) if height == 2 else (407, 0)
        mode = 3 if height == 2 else 2
        leaves = bytes.fromhex("".join(corpus[str(height)].get("events", [])))
        assert len(leaves) == (128 if height == 2 else 0)
        item = corpus[str(height)]
        assert item["decisions"] == [decision] and item["gas"] == gas
        assert item["fees"] == [str(2 + count + gas)]
        network, source = bytes.fromhex(item["network_id"]), bytes.fromhex(item["source"])
        params = bytes.fromhex(item["parameters.bare"])
        original = bytes.fromhex(item["block.nrt"])
        receipt = bytes.fromhex(item["receipt-0.bare"])
        output = bytes.fromhex(item["output-0.bare"])
        # The worker validates the original fee receipt against the exact
        # network input. Confirm the complete byte/instruction/gas triple.
        assert receipt in output and receipt[4:36] == source
        assert b"".join(b"\x08" + pack("<Q", n) for n in (billed, count, gas)) in receipt
        if decision == 180:
            assert code in output and b"\x0d\x01\0\0\0\x08" + pack("<Q", 36) in output

        def run(label, ok, proposal=original, intent=source, used=gas, profile=mode,
                deploy=network, limits=params, events=leaves):
            sizes = pack("<4Q", item["block_time_ms"], len(limits), len(proposal), 32)
            inputs = bytes([profile]) + deploy + sizes + limits + proposal + intent
            if profile in (2, 3):
                inputs += signer + code + address + pack("<3QB", cap, used, billed, decision) + events
            result = subprocess.run([native], input=inputs, timeout=30)
            assert result.returncode == int(not ok), (height, label, result.returncode)

        run("certified", True)
        run("other source", False, intent=bytes.fromhex(corpus["3" if height != 3 else "4"]["source"]))
        run("other network", False, deploy=bytes(32))
        run("historical", False, profile=0)
        if height == 2:
            for limit in (2, 3):
                run(f"max_instructions={limit}", limit == 3,
                    limits=bytes.fromhex(item[f"deployment-limit-{limit}.bare"]))
            run("missing controller write", False, used=576)
            run("excess gas", False, used=gas + 1)
            run("no deployment leaves", False, events=bytes(128))
            run("not an invocation", False, profile=2, events=b"")
        else:
            run("missing service", False, bytes.fromhex(item["missing-parent-service.nrt"]))
            run("above gas cap", False, used=cap + 1)
            run("unmeasured", False, profile=1)
    print("Rust H2 deployment and two instruction limits, H3 completed and H4 paid OutOfGas "
          "calls, two missing-parent refusals and 17 local binding controls matched.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", type=Path)
    parser.add_argument("--write-fixture", action="store_true")
    parser.add_argument("--limits", type=Path, help="compiled deployment_limits.rs oracle")
    parser.add_argument("--native", type=Path, default=HERE / "target/debug/check_proposal_admission")
    args = parser.parse_args()
    if args.write_fixture and not args.capture:
        parser.error("--write-fixture requires --capture")
    if args.limits:
        if not args.capture:
            parser.error("--limits requires --capture")
        subprocess.run([args.limits.resolve(strict=True), args.capture], check=True)
    data = capture(args.capture) if args.capture else json.loads(decompress(FIXTURE.read_bytes()))
    check(args.native.resolve(strict=True), data)
    if args.write_fixture:
        FIXTURE.write_bytes(compress(json.dumps(data, sort_keys=True).encode(), mtime=0))
