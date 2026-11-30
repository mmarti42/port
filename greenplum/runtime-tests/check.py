"""Runs inside the dedicated runtime-test GP6 image, as gpadmin."""

import os
import select
import signal
import subprocess
import time
from pathlib import Path

os.environ.update(PGHOST="127.0.0.1", PGDATABASE="analytics", PGUSER="gpadmin",
                  PGPASSWORD=os.environ["GREENPLUM_PASSWORD"])
psql = ["psql", "-XqAt", "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose"]
allowed = "SET ROLE alice; SELECT count(*) FROM public.orders"
denied = "SET ROLE bob; SELECT count(*) FROM public.orders"
control_dir = Path("/tmp/gp-pdp-runtime-check")


def start(query, **settings):
    return subprocess.Popen(psql + ["-c", query], stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, env={**os.environ, **settings})


def result(process, state=None):
    out, err = process.communicate(timeout=20)
    if state:
        assert process.returncode != 0 and state + ":" in err, (out, err)
    else:
        assert process.returncode == 0, (out, err)
    return out.strip()


def sql(query):
    return result(start(query))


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


def worker_after(old):
    def replacement():
        check = start("SELECT gp_pdp_pid()")
        out, _ = check.communicate(timeout=8)
        if check.returncode == 0 and int(out) != old:
            return int(out)
    return until(replacement, "a ready replacement for worker " + str(old))


def verify_decisions():
    assert sql(allowed) == "2"
    result(start(denied), "42501")


def backend_pid(connection):
    connection.stdin.write(b"SELECT pg_backend_pid();\n")
    connection.stdin.flush()
    assert select.select([connection.stdout], [], [], 5)[0], "control session hung"
    return int(connection.stdout.readline())


def check_runtime(control):
    worker = int(sql("SELECT gp_pdp_pid()"))
    data_directory = Path(sql("SHOW data_directory"))
    master_file = data_directory / "postmaster.pid"
    master = master_file.read_text().splitlines()[0]
    original_backend = backend_pid(control)

    def same_cluster():
        assert master_file.read_text().splitlines()[0] == master
        assert backend_pid(control) == original_backend
        verify_decisions()

    def entered():
        until((control_dir / "entered").exists, "entry into the Go evaluator")

    def ready():
        check = start("SELECT gp_pdp_pid()")
        check.communicate(timeout=8)
        return check.returncode == 0

    snapshot = data_directory / "gp_pdp.policies.json"
    original = snapshot.read_bytes()
    replacement = snapshot.with_suffix(".runtime-check")
    try:
        replacement.write_bytes(b"{")
        replacement.chmod(0o600)
        replacement.replace(snapshot)
        os.kill(worker, signal.SIGHUP)
        until(lambda: not ready(), "the evaluator to reject the invalid snapshot")
        result(start(allowed), "08006")
    finally:
        replacement.write_bytes(original)
        replacement.chmod(0o600)
        replacement.replace(snapshot)
        os.kill(worker, signal.SIGHUP)
    until(ready, "snapshot recovery")
    assert int(sql("SELECT gp_pdp_pid()")) == worker
    same_cluster()
    print("PASS ordinary Go snapshot error blocked SQL, same worker recovered", flush=True)

    for sig in (signal.SIGHUP, signal.SIGUSR1, signal.SIGUSR2):
        arm("pause")
        query = start(allowed)
        entered()
        os.kill(worker, sig)
        (control_dir / "release").touch()
        assert result(query) == "2"
        assert int(sql("SELECT gp_pdp_pid()")) == worker
        same_cluster()
        print(f"PASS {sig.name} inside Go, same worker {worker} and SQL session", flush=True)

    # Let the SQL backend abandon a request while the evaluator is still running.
    arm("pause")
    query = start(allowed, PGAPPNAME="gp_pdp_active_cancel")
    try:
        entered()
        assert sql("SELECT pg_cancel_backend(pid) FROM pg_stat_activity "
                   "WHERE application_name = 'gp_pdp_active_cancel'") == "t"
        result(query, "57014")
    finally:
        (control_dir / "release").touch()
    assert int(sql("SELECT gp_pdp_pid()")) == worker
    same_cluster()
    print("PASS pg_cancel_backend 57014, disconnected client handled, worker retained", flush=True)

    arm("pause")
    # GP6 starts the timeout before processing a multi-statement query string.
    # Supply it at connection startup so it covers the first evaluation.
    query = start(allowed, PGOPTIONS="-c statement_timeout=1000")
    try:
        entered()
        result(query, "57014")
    finally:
        (control_dir / "release").touch()
    assert int(sql("SELECT gp_pdp_pid()")) == worker
    same_cluster()
    print("PASS statement_timeout 57014, worker retained", flush=True)

    result(start("SET ROLE alice; SELECT 1 / (id - id) FROM public.orders"), "22012")
    assert int(sql("SELECT gp_pdp_pid()")) == worker
    same_cluster()
    print("PASS SQL executor error 22012 after permit, subsequent decisions intact", flush=True)

    for fault in ("panic", "bounds"):
        arm(fault)
        query = start(allowed)
        entered()
        result(query, "08006")
        old = worker
        worker = worker_after(old)
        same_cluster()
        print(f"PASS {fault}: 08006, worker {old} -> {worker}, "
              f"postmaster {master} and backend {original_backend} retained", flush=True)

    for sig in (signal.SIGINT, signal.SIGTERM):
        arm("pause")
        query = start(allowed)
        entered()
        os.kill(worker, sig)
        (control_dir / "release").touch()
        result(query, "08006")
        old = worker
        worker = worker_after(old)
        same_cluster()
        print(f"PASS {sig.name} inside Go, in-flight request blocked, "
              f"worker {old} -> {worker}, postmaster and control session retained", flush=True)

    # GP6 quick shutdown interrupts even a busy worker. Do not release the Go
    # call: the socket must close before that call can return by itself.
    arm("pause")
    query = start(allowed)
    entered()
    os.kill(worker, signal.SIGQUIT)
    _, err = query.communicate(timeout=2)
    assert query.returncode != 0 and "08006:" in err, err
    new = worker_after(worker)
    same_cluster()
    print(f"PASS SIGQUIT inside Go, 08006 before releasing call, worker {worker} -> {new}, "
          "control session retained", flush=True)

    # recover in an exported call cannot catch a panic on a different goroutine.
    worker = new
    arm("other-goroutine")
    query = start(allowed)
    entered()
    result(query, "08006")
    new = worker_after(worker)
    same_cluster()
    print(f"PASS unhandled panic in another goroutine, 08006, worker {worker} -> {new}, "
          f"postmaster {master} and backend {original_backend} retained", flush=True)


if __name__ == "__main__":
    control_dir.mkdir(mode=0o700, exist_ok=True)
    try:
        with subprocess.Popen(psql, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              bufsize=0) as control:
            try:
                check_runtime(control)
            finally:
                control.stdin.close()
    finally:
        # If an assertion failed inside a held Go call, let the worker finish.
        # The next arm() removes this flag before arranging another pause.
        (control_dir / "release").touch()
        for marker in ("next", "next.new", "entered"):
            (control_dir / marker).unlink(missing_ok=True)
