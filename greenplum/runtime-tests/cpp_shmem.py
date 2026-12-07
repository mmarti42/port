"""SQL and process checks for the dedicated C++ BGWORKER_SHMEM_ACCESS image."""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import signal
import time

from check import allowed, arm, backend_pid, control_dir, sql, start, until
from shmem import (assert_shmem_worker, clear_markers, create_ledger, finish,
                   finish_sessions, open_sessions, replacement, send, session)


LIBRARY = "/opt/gp-pdp/libgp_pdp_cpp.so"
CASES = ("cpp-throw", "cpp-terminate", "SIGKILL")


def verify_access():
    assert sql(allowed) == "2"
    query = start("SET ROLE alice; INSERT INTO public.orders VALUES (991, 'must be denied')")
    out, err = query.communicate(timeout=10)
    assert query.returncode != 0 and "42501:" in err and "Policy ID 101" in err, (out, err)
    assert sql(allowed) == "2"
    return {"alice_select": "PERMIT, 2 rows", "alice_insert": "DENY 42501, policy 101"}


def log_offsets(data):
    return {log: log.stat().st_size for log in (data / "pg_log").glob("*.csv")}


def crash_messages(data, offsets, worker, signo):
    messages = []
    for log in (data / "pg_log").glob("*.csv"):
        with log.open("rb") as stream:
            stream.seek(offsets.get(log, 0))
            messages.append(stream.read().decode(errors="replace"))
    # Match the postmaster's record for this particular worker and the two
    # corresponding crash-recovery messages, even across a CSV log rotation.
    patterns = [rf"worker process: [^\n\"]*\(PID {worker}\) was terminated by signal {signo}\b",
                "terminating any other active server processes",
                "all server processes terminated; reinitializing"]
    log_text = "\n".join(messages)
    matches = [re.search(pattern, log_text) for pattern in patterns]
    return [match.group() for match in matches] if all(matches) else None


def run_case(case, index, data, table):
    old = int(sql("SELECT gp_pdp_pid()"))
    master = assert_shmem_worker(data, old, LIBRARY)
    offsets = log_offsets(data)
    caught = case == "cpp-throw"
    with ExitStack() as stack:
        caller, caller_pid = session(stack, "cpp_shmem_caller")
        # A statement reporting SQLSTATE 08006 need not disconnect the
        # client. Use one persistent, non-reconnecting psql process to tell.
        send(caller, "\\set ON_ERROR_STOP off\nSET ROLE alice;")
        assert backend_pid(caller) == caller_pid
        for pid in (master, caller_pid):
            assert LIBRARY not in Path(f"/proc/{pid}/maps").read_text()
        assert all(not children.read_text().strip() for children in Path(
            f"/proc/{old}/task").glob("*/children"))
        observers = open_sessions(stack, index, table)
        arm("pause" if case == "SIGKILL" else case)
        began = time.monotonic()
        send(caller, "SELECT count(*) FROM public.orders;")
        until((control_dir / "entered").exists, "entry into the C++ access check")
        if case == "SIGKILL":
            os.kill(old, signal.SIGKILL)

        if caught:
            new = int(sql("SELECT gp_pdp_pid()"))
            assert new == old, (case, "unexpected worker restart", old, new)
        else:
            new = until(lambda: replacement(old), "new C++ worker after " + case, seconds=100)
        seconds = round(time.monotonic() - began, 3)
        assert assert_shmem_worker(data, new, LIBRARY) == master
        request = finish(caller, caller_pid, "SELECT 'caller-recovered:' || count(*)::text "
                         "FROM public.orders;\nSELECT pg_backend_pid();\n")
        observations, rows, committed = finish_sessions(observers, index, table)

    assert request["survived"] == caught, (case, request)
    assert all(item["survived"] == caught for item in observations.values()), (case, observations)
    if caught:
        assert "08006" in request["states"], request
        assert "unsupported request policyType" in "\n".join(request["diagnostic"]), request
        assert request["output"] == ["caller-recovered:2", str(caller_pid)], request
        recovery = []
    else:
        assert not request["output"], (case, "protected statement returned data", request)
        signo = signal.SIGABRT if case == "cpp-terminate" else signal.SIGKILL
        recovery = until(lambda: crash_messages(data, offsets, old, int(signo)),
                         "postmaster crash and reinitialization messages")
    print(json.dumps({"case": case, "worker": [old, new], "postmaster": master,
                      "seconds_to_ready_pdp": seconds, "affected_request": request,
                      "other_sessions": observations, "rows_by_kind": rows,
                      "open_transaction": "committed" if committed else "rolled_back",
                      "postmaster_messages": recovery, "new_connections": verify_access()}), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cases", nargs="*", help="subset of " + ", ".join(CASES))
    cases = parser.parse_args().cases or CASES
    if any(case not in CASES for case in cases):
        parser.error("unknown case")
    data = Path(sql("SHOW data_directory"))
    assert sql("SELECT name, context FROM pg_settings WHERE name IN ('sdp_authz.service','gp_pdp.service')") == (
        "sdp_authz.service|postmaster")
    pid = int(sql("SELECT gp_pdp_pid()"))
    master = assert_shmem_worker(data, pid, LIBRARY)
    control_dir.mkdir(mode=0o700, exist_ok=True)
    clear_markers()
    assert sql("SHOW restart_after_crash") == "on"
    assert sql("SELECT has_table_privilege('alice','public.orders','INSERT')") == "t"
    table = create_ledger()
    try:
        print(json.dumps({"database": sql("SELECT version()"), "worker": pid, "postmaster": master,
                          "bgw_flags": "BGWORKER_SHMEM_ACCESS=1", "restart_after_crash": "on",
                          "transaction_ledger": table, "baseline": verify_access()}), flush=True)
        for index, case in enumerate(cases, 1):
            run_case(case, index, data, table)
    finally:
        clear_markers()


if __name__ == "__main__":
    main()
