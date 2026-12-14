"""Compare the C++ heap of owning and DSM-slot policy engines on identical snapshots."""
import argparse
import copy
import json
import os
from pathlib import Path
import platform
import statistics
import subprocess
import tempfile
import uuid


PROBE = Path(os.environ.get("SDP_MEASURE_PROBE", Path(__file__).with_name("measure-pdp-objects")))


def distinct_policies(full, count):
    source = next((p for p in full["policies"] if "table" in p.get("resources", {})), None)
    if source is None:
        raise ValueError("the snapshot must contain a table policy for synthetic measurements")
    sample = dict(full, policies=[])
    for i in range(count):
        entry = copy.deepcopy(source)
        name = f"object-measure-{i:08d}"
        entry.update(id=10000 + i, name=name, guid=str(uuid.uuid5(uuid.NAMESPACE_OID, name)))
        entry.pop("resourceSignature", None)
        entry["resources"]["table"]["values"] = [f"object_table_{i:08d}"]
        sample["policies"].append(entry)
    return sample


def allocations(compiled, repeats, shared):
    # Tcache can count recently freed allocations as in use. Disable it for
    # this isolated attribution experiment before starting each C++ process.
    env = dict(os.environ, GLIBC_TUNABLES="glibc.malloc.tcache_count=0")

    def run(mode):
        if shared:
            mode += "-shared"
        data = subprocess.check_output([PROBE, mode, compiled], env=env, text=True)
        return json.loads(data)

    samples = [run("measure") for _ in range(repeats)]
    control = run("control")
    allocated = [sample["live_minus_before"] for sample in samples]
    freed = [sample["live_minus_destroyed"] for sample in samples]
    residuals = [sample["destroyed_minus_before"] for sample in samples]
    result = {
        "retained_bytes_median": statistics.median(allocated), "retained_bytes_range": [min(allocated), max(allocated)],
        "released_bytes_range": [min(freed), max(freed)], "residual_bytes_range": [min(residuals), max(residuals)],
        "control_bytes": control["live_minus_before"], "samples": samples,
    }
    if control["live_minus_before"] != 0 or control["destroyed_minus_before"] != 0:
        raise RuntimeError(f"unexplained allocation in empty control: {control}")
    return result


def measure(profile, source, directory, repeats):
    doc = json.loads(source.read_text())
    compiled = directory / (profile + ".cbor")
    image = directory / (profile + ".dsm")
    layout = json.loads(subprocess.check_output([PROBE, "compile", source, compiled, image], text=True))
    if layout["image_bytes"] != image.stat().st_size:
        raise RuntimeError(f"unexpected DSM image size: {layout}")
    owned = allocations(compiled, repeats, False)
    shared = allocations(image, repeats, True)
    tables = sum(len(p.get("resources", {}).get("table", {}).get("values", [])) for p in doc["policies"])
    result = {
        "profile": profile, "policy_count": len(doc["policies"]), "table_values": tables,
        "tag_policy_count": len((doc.get("tagPolicies") or {}).get("policies") or []),
        "policy_version": doc["policyVersion"], "owned_cbor_bytes": compiled.stat().st_size, "dsm": layout,
        "glibc": platform.libc_ver()[1], "thread_cache": "disabled", "fresh_processes_per_storage": repeats,
        "owning": owned, "shared_slots": shared,
        "private_bytes_saved": owned["retained_bytes_median"] - shared["retained_bytes_median"],
    }
    print(json.dumps(result, separators=(",", ":"), sort_keys=True), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--small", required=True, type=Path, help="actual ServicePolicies from the one-table stage")
    parser.add_argument("--large", type=Path, help="actual ServicePolicies from the 5,001-table stage")
    parser.add_argument("--counts", nargs="*", type=int, default=[100, 1000], help="synthetic counts of distinct policies")
    parser.add_argument("--repeats", type=int, default=5)
    args = parser.parse_args()
    if args.repeats < 1 or any(n < 1 for n in args.counts):
        parser.error("repeats and policy counts must be positive")
    with tempfile.TemporaryDirectory() as temp:
        directory = Path(temp)
        measure("ranger-small", args.small, directory, args.repeats)
        if args.large:
            measure("ranger-large", args.large, directory, args.repeats)
        template = json.loads(args.small.read_text())
        for count in args.counts:
            filename = directory / f"synthetic-{count}.json"
            filename.write_text(json.dumps(distinct_policies(template, count), separators=(",", ":")))
            measure(f"synthetic-{count}", filename, directory, args.repeats)


if __name__ == "__main__":
    main()
