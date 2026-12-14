"""Run selected, unmodified Apache Ranger 2.9.0 tests without the C++ port."""
import argparse
import csv
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from urllib.request import urlopen
import xml.etree.ElementTree as ET


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CACHE = ROOT / "out" / "ranger-junit"
MAVEN = "https://repo.maven.apache.org/maven2/"
RANGER = "https://raw.githubusercontent.com/apache/ranger/"
RESOURCES = (
    "agents-common/src/test/resources/policyengine/",
    "authz-embedded/src/test/resources/test_hive/",
    "authz-embedded/src/test/resources/test_s3/",
    "pdp/src/main/resources/ranger-pdp-default.xml",
)


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def dependency(path, url, expected, download):
    if not path.is_file():
        if not download:
            raise SystemExit(f"Missing {path}. Run with --download to fill the cache.")
        print(f"Downloading {url}", flush=True)
        path.parent.mkdir(parents=True, exist_ok=True)
        with urlopen(url, timeout=90) as response:
            data = response.read()
        if hashlib.sha256(data).hexdigest() != expected:
            raise SystemExit(f"SHA-256 mismatch for {url}")
        path.write_bytes(data)
    if sha256(path) != expected:
        raise SystemExit(f"SHA-256 mismatch for {path}")
    return path


def prepare(classes, download):
    # Some archived fixtures were flattened. Restore the upstream classpath by hash.
    local = {sha256(p): p for base in ("apache", "upstream/resource-paths/fixtures")
             for p in (HERE / base).rglob("*") if p.is_file()}
    sources = []
    with (ROOT / "docs/RANGER-2.9.0-INVENTORY.tsv").open(encoding="utf-8") as inventory:
        for row in csv.DictReader(inventory, delimiter="\t"):
            path, digest = row["path"], row["sha256"]
            name = Path(path).name
            if row["role"] == "test-java" and row["module"] in ("pdp", "authz-api", "authz-embedded"):
                folder = "upstream/embedded" if name == "TestEmbeddedAuthorizer.java" else "upstream/pdp/src"
                source = HERE / folder / name
            elif row["module"] == "agents-common" and name in ("TestPolicyEngine.java", "RangerSimpleMatcher.java"):
                source = HERE / "reference" / ("condition" if name == "RangerSimpleMatcher.java" else "") / name
            elif path.startswith(RESOURCES) and name != "README.txt":
                relative = path.split("/resources/", 1)[1]
                fixture = local.get(digest)
                if fixture is None:
                    fixture = dependency(CACHE / "resources" / relative,
                                         RANGER + row["git_commit"] + "/" + path, digest, download)
                target = classes / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(fixture, target)
                continue
            else:
                continue
            if sha256(source) != digest:
                raise SystemExit(f"Modified Apache source: {source}")
            sources.append(source)
    shutil.copyfile(HERE / "reference/logback-test.xml", classes / "logback-test.xml")
    return sources


def run(work, download):
    classes = work / "classes"
    classes.mkdir()
    sources = prepare(classes, download)
    jars, scripts = [], []
    for line in (HERE / "junit-libs.sha256").read_text(encoding="ascii").splitlines():
        digest, path = line.split()
        jar = dependency(CACHE / "lib" / Path(path).name, MAVEN + path, digest, download)
        # Only the original TestPolicyEngine needs a JavaScript implementation.
        group = scripts if path.startswith(("org/graalvm/", "com/ibm/icu/")) else jars
        group.append(jar)

    def classpath(libraries):
        return os.pathsep.join(map(str, [classes, *libraries]))

    subprocess.run(["java", "-m", "jdk.compiler/com.sun.tools.javac.Main", "-encoding", "UTF-8",
                    "-proc:none", "-cp", classpath(jars), "-d", classes, *sources],
                   cwd=work, check=True)

    def junit(label, expected, libraries, *selectors):
        print(f"\nRunning {label}", flush=True)
        reports = work / label
        subprocess.run(["java", "-Xmx1g", "-Duser.timezone=UTC", "-Dfile.encoding=UTF-8",
                        "-Duser.language=en", "-Duser.country=US", "-Dpolyglot.engine.WarnInterpreterOnly=false",
                        "-cp", classpath(libraries), "org.junit.platform.console.ConsoleLauncher",
                        "execute", "--disable-banner", "--disable-ansi-colors", "--fail-if-no-tests",
                        "--reports-dir", reports, "--details", "summary", *selectors], cwd=work, check=True)
        cases = [case for report in reports.glob("TEST-*.xml")
                 for case in ET.parse(report).iter("testcase")]
        if len(cases) != expected or any(c.find("skipped") is not None for c in cases):
            raise SystemExit(f"{label}: expected {expected} tests with no skips")
        print(f"PASS {label}: {expected}", flush=True)

    # TestAuthorizerFactory checks the case where no embedded provider is installed.
    api = [j for j in jars if not j.name.startswith(("authz-embedded-", "ranger-pdp-"))]
    junit("authz-api", 16, api, "--select-package", "org.apache.ranger.authz.api",
          "--select-package", "org.apache.ranger.authz.util")
    junit("authz-embedded", 12, jars, "--select-package", "org.apache.ranger.authz.embedded")
    junit("pdp", 26, jars, "--select-package", "org.apache.ranger.pdp")
    junit("TestPolicyEngine", 52, jars + scripts, "--select-class",
          "org.apache.ranger.plugin.policyengine.TestPolicyEngine")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--download", action="store_true", help="Fetch missing test dependencies and fixtures")
    options = parser.parse_args()
    try:
        with tempfile.TemporaryDirectory(prefix="ranger-junit-") as tmp:
            run(Path(tmp), options.download)
    except subprocess.CalledProcessError as error:
        raise SystemExit(error.returncode)
    except OSError as error:
        raise SystemExit(str(error))
