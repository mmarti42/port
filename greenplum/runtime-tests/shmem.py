"""Runs only in the dedicated GP6 BGWORKER_SHMEM_ACCESS fault-test image."""

import argparse
import json
import os
import re
import signal
import subprocess
import time
from contextlib import ExitStack
from pathlib import Path

from check import allowed, arm, backend_pid, control_dir, psql, sql, start, until, verify_decisions


CASES = ("SIGTERM", "panic", "bounds", "other-goroutine", "SIGQUIT", "SIGKILL")
CLEAN_EXIT = {"SIGTERM", "panic", "bounds"}


def assert_shmem_worker(data, pid, library="/opt/gp-pdp/libgp_pdp_go.so"):
    marker = Path("/opt/gp-pdp/runtime-tests/shmem.enabled")
    assert marker.read_text().strip() == "BGWORKER_SHMEM_ACCESS"
    master = int((data / "postmaster.pid").read_text().splitlines()[0])
    proc = Path("/proc") / str(pid)
    assert f"PPid:\t{master}" in (proc / "status").read_text().splitlines()
    assert (proc / "exe").resolve().name == "postgres"
    assert library in (proc / "maps").read_text()
    expected = f"gp_pdp shmem test worker pid={pid} bgw_flags=1 BGWORKER_SHMEM_ACCESS=1"
    assert any(expected in log.read_text(errors="replace") for log in (data / "pg_log").glob("*.csv")), expected
    return master


def session(stack, name):
    # -f - makes the client noninteractive. In addition, compare pg_backend_pid()
    # on the very same pipe before and after the fault to detect any reconnection.
    conn = stack.enter_context(subprocess.Popen(
        psql + ["-f", "-"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, bufsize=0, env={**os.environ, "PGAPPNAME": name}))
    return conn, backend_pid(conn)


def send(conn, command):
    conn.stdin.write((command + "\n").encode())
    conn.stdin.flush()


def outcome(process, out, err):
    lines = err.splitlines()
    states = re.findall(r"\b(?:ERROR|FATAL|WARNING|PANIC):\s+([A-Z0-9]{5}):", err)
    return {"rc": process.returncode, "states": states,
            "output": out.strip().splitlines(), "diagnostic": lines[:6]}


def finish(conn, pid, tail):
    out, err = conn.communicate(tail.encode(), timeout=20)
    info = outcome(conn, out.decode(), err.decode())
    info["original_pid"] = pid
    info["survived"] = str(pid) in info["output"] and conn.returncode == 0
    if conn.returncode == 0:
        assert info["survived"], ("session changed identity", info)
    return info


def replacement(old):
    probe = start("SELECT gp_pdp_pid()", PGCONNECT_TIMEOUT="2")
    out, _ = probe.communicate(timeout=10)
    if probe.returncode == 0 and int(out) != old:
        return int(out)


def open_sessions(stack, index, table):
    idle, idle_pid = session(stack, "shmem_idle")
    txn, txn_pid = session(stack, "shmem_transaction")
    active, active_pid = session(stack, "shmem_active")
    # Reuse the durable rows' distribution keys so this open transaction
    # writes to both primary segments, including for a single fault case.
    send(txn, f"BEGIN; INSERT INTO {table} SELECT {index}, 'pending', distkey "
              f"FROM {table} WHERE id=0;")
    assert backend_pid(txn) == txn_pid  # INSERT finished in an open transaction.
    assert sql(f"SELECT count(*) FROM {table} WHERE id={index}") == "0"
    send(active, "SELECT 'active-completed' FROM pg_sleep(4);")

    def established():
        return sql("SELECT count(*) FROM pg_stat_activity WHERE "
                   f"(pid={idle_pid} AND state='idle') OR "
                   f"(pid={txn_pid} AND state='idle in transaction') OR "
                   f"(pid={active_pid} AND state='active' AND query LIKE '%pg_sleep(4)%')") == "3"
    until(established, "idle, idle-in-transaction and active SQL sessions")
    return {"idle": (idle, idle_pid), "transaction": (txn, txn_pid), "active": (active, active_pid)}


def finish_sessions(sessions, index, table):
    observations = {}
    for name, (conn, pid) in sessions.items():
        tail = "SELECT pg_backend_pid();\n"
        if name == "transaction":
            tail += "COMMIT;\n"
        observations[name] = finish(conn, pid, tail)
    assert ("active-completed" in observations["active"]["output"]) == observations["active"]["survived"]
    rows = sql(f"SELECT kind, count(*), count(DISTINCT gp_segment_id) FROM {table} "
               f"WHERE id IN (0,{index}) GROUP BY kind ORDER BY kind").splitlines()
    committed = observations["transaction"]["survived"]
    assert rows == (["durable|32|2", "pending|32|2"] if committed else ["durable|32|2"]), rows
    return observations, rows, committed


def run_case(case, index, data, table):
    old = int(sql("SELECT gp_pdp_pid()"))
    master = assert_shmem_worker(data, old)
    verify_decisions()
    with ExitStack() as stack:
        sessions = open_sessions(stack, index, table)

        arm("pause" if case.startswith("SIG") else case)
        began = time.monotonic()
        query = start(allowed)
        until((control_dir / "entered").exists, "entry into the instrumented evaluator")
        if case.startswith("SIG"):
            os.kill(old, getattr(signal, case))
            if case == "SIGTERM":
                (control_dir / "release").touch()
        out, err = query.communicate(timeout=15)
        assert query.returncode != 0, (case, "protected SQL unexpectedly succeeded", out)
        caller = outcome(query, out, err)
        new = until(lambda: replacement(old), "a new ready worker after " + case, seconds=100)
        recovery_seconds = round(time.monotonic() - began, 3)
        master_after = assert_shmem_worker(data, new)
        observations, rows, committed = finish_sessions(sessions, index, table)
        verify_decisions()
        assert master == master_after, (case, "postmaster PID changed", master, master_after)
        for name, info in observations.items():
            assert info["survived"] == (case in CLEAN_EXIT), (case, name, info)
        print(json.dumps({"case": case, "worker": [old, new], "postmaster": [master, master_after],
                          "seconds_to_new_pdp": recovery_seconds, "request": caller,
                          "sessions": observations, "rows_by_kind": rows,
                          "open_transaction": "committed" if committed else "rolled_back",
                          "new_connections": {"alice": "PERMIT", "bob": "DENY 42501"}}), flush=True)


def create_ledger():
    schema = f"pdp_shmem_{time.time_ns()}"
    table = schema + ".ledger"
    sql(f"CREATE SCHEMA {schema}; CREATE TABLE {table}(id int, kind text, distkey int) "
        f"DISTRIBUTED BY(distkey); INSERT INTO {table} "
        "SELECT 0, 'durable', n FROM generate_series(1,32) AS s(n)")
    assert sql(f"SELECT count(DISTINCT gp_segment_id) FROM {table}") == "2"
    return table


def clear_markers():
    (control_dir / "release").touch()
    for marker in ("next", "next.new", "entered"):
        (control_dir / marker).unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cases", nargs="*", help="subset of " + ", ".join(CASES))
    cases = parser.parse_args().cases or CASES
    if any(case not in CASES for case in cases):
        parser.error("unknown case")
    data = Path(sql("SHOW data_directory"))
    assert_shmem_worker(data, int(sql("SELECT gp_pdp_pid()")))
    control_dir.mkdir(mode=0o700, exist_ok=True)
    table = create_ledger()
    print(json.dumps({"database": sql("SELECT version()"), "transaction_ledger": table}), flush=True)
    try:
        for index, case in enumerate(cases, 1):
            run_case(case, index, data, table)
    finally:
        clear_markers()


if __name__ == "__main__":
    main()
