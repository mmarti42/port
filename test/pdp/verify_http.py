"""Replay the Greenplum contract against a separately provisioned Ranger PDP."""
import argparse
import json
from pathlib import Path
import subprocess
from urllib.parse import urlsplit


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url", help="PDP base URL, including any deployment prefix")
    parser.add_argument("--curl-config", type=Path, help="curl config for authentication and TLS")
    args = parser.parse_args()
    base = urlsplit(args.url)
    if base.scheme not in ("http", "https") or not base.hostname or base.query or base.fragment:
        parser.error("Expected an HTTP(S) base URL without query or fragment")

    corpus = Path(__file__).parent / "greenplum/object-rights-http/http.json"
    cases = json.loads(corpus.read_text(encoding="utf-8"))["cases"]
    command = ["curl", "--disable", "--silent", "--show-error", "--max-time", "30"]
    if args.curl_config:
        command.extend(["--config", str(args.curl_config)])
    command.extend(["--header", "Content-Type: application/json", "--data-binary", "@-",
                    "--write-out", "\n%{http_code}\t%{content_type}"])

    for case in cases:
        endpoint = args.url.rstrip("/") + case["path"]
        response = subprocess.run(command + ["--url", endpoint], input=case["body"].encode(),
                                  stdout=subprocess.PIPE)
        if response.returncode:
            raise SystemExit(f"{case['name']}: curl failed ({response.returncode})")
        body, metadata = response.stdout.rsplit(b"\n", 1)
        status, content_type = metadata.decode().split("\t", 1)
        expected = case["expected"]
        if int(status) != expected["status"] or content_type.split(";")[0].strip() != expected["contentType"]:
            raise SystemExit(f"{case['name']}: HTTP {status}, {content_type}")
        try:
            actual = json.loads(body)
        except ValueError:
            raise SystemExit(f"{case['name']}: invalid JSON response") from None
        if json.dumps(actual, sort_keys=True) != json.dumps(expected["json"], sort_keys=True):
            raise SystemExit(f"{case['name']}: response differs from expected.json in {corpus}")
    print(f"Ranger PDP: {len(cases)} HTTP cases passed")


if __name__ == "__main__":
    main()
