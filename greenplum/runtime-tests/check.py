"""Runs inside the dedicated runtime-test GP6 image, as gpadmin."""

import os
import select
import subprocess
import time
from pathlib import Path

os.environ.update(PGHOST="127.0.0.1", PGDATABASE="analytics", PGUSER="gpadmin",
                  PGPASSWORD=os.environ["GREENPLUM_PASSWORD"])
psql = ["psql", "-XqAt", "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose"]
allowed = "SET ROLE alice; SELECT count(*) FROM public.orders"
control_dir = Path("/tmp/gp-pdp-runtime-check")


def start(query, **settings):
    return subprocess.Popen(psql + ["-c", query], stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, env={**os.environ, **settings})


def sql(query):
    process = start(query)
    out, err = process.communicate(timeout=20)
    assert process.returncode == 0, (out, err)
    return out.strip()


def arm(fault):
    for name in ("entered", "release"):
        (control_dir / name).unlink(missing_ok=True)
    temporary = control_dir / "next.new"
    temporary.write_text(fault)
    temporary.replace(control_dir / "next")


def until(action, description, seconds=25):
    limit = time.monotonic() + seconds
    while time.monotonic() < limit:
        value = action()
        if value:
            return value
        time.sleep(0.05)
    raise AssertionError("timed out waiting for " + description)


def backend_pid(connection):
    connection.stdin.write(b"SELECT pg_backend_pid();\n")
    connection.stdin.flush()
    assert select.select([connection.stdout], [], [], 5)[0], "control session hung"
    return int(connection.stdout.readline())
