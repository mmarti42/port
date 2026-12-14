"""Verify the decisions promised by one Greenplum fixture against a local CLI."""

import argparse
import json
import subprocess
from pathlib import Path


def fixture_cases(fixture, deny_javascript):
    for test in fixture["tests"]:
        request = test["request"].copy()
        request.setdefault("accessTime", "20250201-00:00:00.000+0000")
        if deny_javascript:
            # The upstream programs fixture records the result of executing each script.
            # This port rejects every applicable script, even one that would allow access.
            database = request["resource"]["elements"]["database"]
            policy, = (p for p in fixture["policies"] if p["resources"]["database"]["values"] == [database])
            yield test["name"], request, {
                "isAllowed": False,
                "isAccessDetermined": True,
                "isAudited": True,
                "policyId": policy["id"],
                "policyVersion": policy["version"],
                "reason": "JavaScript execution is disabled",
            }
            continue
        kinds = ("result", "dataMaskResult", "rowFilterResult")
        if not any(key in test for key in kinds):
            raise ValueError(f"{test['name']}: missing expected decision")
        for kind, key in enumerate(kinds):
            if key in test:
                yield f"{test['name']} ({key})", dict(request, policyType=kind), test[key]


def check_fields(case, expected, actual):
    if isinstance(expected, dict) and isinstance(actual, dict):
        for key, value in expected.items():
            if key not in actual:
                raise ValueError(f"{case}: missing {key} in {actual}")
            check_fields(f"{case}.{key}", value, actual[key])
    elif type(expected) != type(actual) or expected != actual:
        raise ValueError(f"{case}: expected {expected!r}, got {actual!r}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--deny-javascript", action="store_true")
    args = parser.parse_args()
    fixture = json.loads(args.fixture.read_text(encoding="utf-8"))
    cases = list(fixture_cases(fixture, args.deny_javascript))
    if not cases:
        raise ValueError(f"{args.fixture}: empty test suite")
    inputs = "".join(json.dumps(request) + "\n" for _, request, _ in cases)
    process = subprocess.run(
        [str(args.executable.resolve()), str(args.fixture)],
        input=inputs, stdout=subprocess.PIPE, encoding="utf-8",
    )
    outputs = process.stdout.splitlines()
    if len(outputs) != len(cases):
        raise ValueError(f"expected {len(cases)} decisions, got {len(outputs)} (exit {process.returncode})")
    for (name, _, expected), output in zip(cases, outputs):
        check_fields(name, expected, json.loads(output))
    process.check_returncode()
    print(f"{args.fixture.stem}: {len(cases)} decisions passed")


if __name__ == "__main__":
    main()
