"""Replay a signed deployment and calls captured by Rust's certified-world worker."""

import argparse
from gzip import compress, decompress
import json
from pathlib import Path
from struct import pack
import subprocess

HERE = Path(__file__).resolve().parent
FIXTURE = HERE / "calls-a1fce15b31.json.gz"
BOOL_FIXTURE = HERE / "bool-calls-a1fce15b31.json.gz"
DENIED_FIXTURE = HERE / "alias-denied-a1fce15b31.json.gz"
REVISION = "a1fce15b3107a013076970f0cba0b91b6e4fe681"
DRIVER = "431517d7432cce8ce86b9539fd0f92e5c831c5df"


def capture(root):
    corpus = {"core": REVISION, "driver": DRIVER}
    denied = json.loads((root / "manifest.json").read_text())["decisions"] == [181]
    corpus["2.artifact.bare"] = (root / "2.artifact.bare").read_bytes().hex()
    if denied:
        # No deployed World address exists. Take the sole target from the
        # signed CommitContractDeployment for the span comparison.
        wire = (root / "block.nrt").read_bytes()
        prefix = b"\x3d\x3cirohac1"
        assert wire.count(prefix) == 1
        pos = wire.index(prefix) + 1
        corpus["2.address.bare"] = wire[pos:pos + 61].hex()
    else:
        corpus["2.address.bare"] = (root / "2.address.bare").read_bytes().hex()
    # The example signs the H2 deployment and both invocations with keys[0].
    corpus["2.signer"] = json.loads((root / "opening.json").read_text())["accounts"][0]["key"]
    boolean = (root / "true.record").exists()
    for height in ((2,) if denied else (2, 3, 4)):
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
            if denied:
                assert len(leaves) == 3 and not manifest["publication_changes"]
                for leaf, kind in zip(leaves, ("TotalQuantityChanged(", "Asset(Removed(", "Time(TimeEvent")):
                    assert kind in leaf["event"]
                assert {row["field"] for row in manifest["execution_changes"]} == {
                    "world.account_controllers", "world.asset_definitions",
                    "world.assets", "world.consensus_schedule",
                }
                item["events"] = []
            else:
                item["events"] = [leaf["hash"] for leaf in leaves[:4]]
        else:
            assert "Invalid" in (folder / "missing-parent-service.txt").read_text()
            files.append("missing-parent-service.nrt")
            if boolean:
                name = "true" if height == 3 else "false"
                item["record"] = (root / f"{name}.record").read_bytes().hex()
                if height == 3:
                    files.extend(["wrong-atom.nrt", "wrong-atom.hash"])
                    item["refusal"] = (folder / "wrong-atom.txt").read_text()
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
    denied = corpus["2"]["decisions"] == [181]
    boolean = "record" in corpus.get("3", {})
    if denied:
        cases = [(2, 0, 181, 719, 2591)]
    elif boolean:
        cases = [(2, 0, 1, 719, 2715), (3, 1000, 1, 253, 507), (4, 294, 1, 253, 507)]
    else:
        cases = [(2, 0, 1, 719, 2591), (3, 1000, 1, 36, 407), (4, 35, 180, 28, 407)]
    for height, cap, decision, gas, billed in cases:
        count = 3 if height == 2 else 0
        mode = 3 if height == 2 else 4 if boolean else 2
        leaves = bytes.fromhex("".join(corpus[str(height)].get("events", [])))
        if denied:
            assert not leaves
            leaves = bytes(128)
        assert len(leaves) == (128 if height == 2 else 0)
        item = corpus[str(height)]
        assert item["decisions"] == [decision] and item["gas"] == gas
        assert item["fees"] == [str(2 + count + gas)]
        network, source = bytes.fromhex(item["network_id"]), bytes.fromhex(item["source"])
        params = bytes.fromhex(item["parameters.bare"])
        original = bytes.fromhex(item["block.nrt"])
        record = bytes.fromhex(item.get("record", ""))
        if mode == 4:
            assert len(record) == 89 and record[-1] == (height == 3)
            assert record in original
        receipt = bytes.fromhex(item["receipt-0.bare"])
        output = bytes.fromhex(item["output-0.bare"])
        # The worker validates the original fee receipt against the exact
        # network input. Confirm the complete byte/instruction/gas triple.
        assert receipt in output and receipt[4:36] == source
        assert b"".join(b"\x08" + pack("<Q", n) for n in (billed, count, gas)) in receipt
        if denied:
            assert b"authority is not permitted to manage contract alias `state_probe::universal`" in output
        if decision == 180:
            assert code in output and b"\x0d\x01\0\0\0\x08" + pack("<Q", 36) in output

        def run(label, ok, proposal=original, intent=source, used=gas, profile=mode,
                deploy=network, limits=params, events=leaves, verdict=decision):
            sizes = pack("<4Q", item["block_time_ms"], len(limits), len(proposal), 32)
            inputs = bytes([profile]) + deploy + sizes + limits + proposal + intent
            if profile in (2, 3, 4):
                inputs += signer + code + address + pack("<3QB", cap, used, billed, verdict) + events + record
            result = subprocess.run([native], input=inputs, timeout=30)
            assert result.returncode == int(not ok), (height, label, result.returncode)

        run("certified", True)
        other = bytes(32) if denied else bytes.fromhex(corpus["3" if height != 3 else "4"]["source"])
        run("other source", False, intent=other)
        run("other network", False, deploy=bytes(32))
        run("historical", False, profile=0)
        if height == 2:
            for limit in (2, 3):
                run(f"max_instructions={limit}", limit == 3,
                    limits=bytes.fromhex(item[f"deployment-limit-{limit}.bare"]))
            run("missing controller write", False, used=576)
            run("excess gas", False, used=gas + 1)
            if denied:
                run("retained deployment leaves", False, events=bytes([1]) * 128)
            else:
                run("no deployment leaves", False, events=bytes(128))
            run("not an invocation", False, profile=2, events=b"", verdict=1)
        else:
            run("missing service", False, bytes.fromhex(item["missing-parent-service.nrt"]))
            run("above gas cap", False, used=cap + 1)
            run("unmeasured", False, profile=1)
            if boolean and height == 3:
                assert "invalid contract argument record: instruction decode error" in item["refusal"]
                assert item["refusal"].endswith("receipt=None")
                # Give the measured admission checker this specific signed
                # sibling's own input hash, preserving every valid binding.
                run("wrong atom", False, bytes.fromhex(item["wrong-atom.nrt"]),
                    intent=bytes.fromhex(item["wrong-atom.hash"]))
    if denied:
        print("Rust paid alias denial, both instruction limits and seven local controls matched.")
        return
    calls = "Bool true/false and signed wrong-atom refusal" if boolean else "Unit success and paid OutOfGas"
    print(f"Rust deployment and two instruction limits, {calls}, "
          "two missing-parent refusals and 17 local binding controls matched.")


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
    native = args.native.resolve(strict=True)
    if args.capture:
        data = capture(args.capture)
        check(native, data)
        if args.write_fixture:
            if data["2"]["decisions"] == [181]:
                path = DENIED_FIXTURE
            else:
                path = BOOL_FIXTURE if "record" in data["3"] else FIXTURE
            path.write_bytes(compress(json.dumps(data, sort_keys=True).encode(), mtime=0))
    else:
        for path in (FIXTURE, BOOL_FIXTURE, DENIED_FIXTURE):
            check(native, json.loads(decompress(path.read_bytes())))
