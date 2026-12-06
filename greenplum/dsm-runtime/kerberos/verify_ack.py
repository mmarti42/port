"""Verify the GP6 SQL producer's ownership, cancellation and independence from the publisher."""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import signal
import socket
import threading
import time

from verify import Session, installed, report, stopped, wait_status
from verify_kafka import Consumer, delayed_bootstrap
from verify_keytab import prepare_ranger


def broker_sockets(pid):
    """Match this process's fd symlinks to established TCP connections to the Kafka listener."""
    descriptors = set()
    for fd in Path(f"/proc/{pid}/fd").iterdir():
        try:
            target = os.readlink(fd)
        except FileNotFoundError:
            continue
        if target.startswith("socket:["):
            descriptors.add(target[8:-1])
    owned = set()
    for table in (Path("/proc/net/tcp"), Path("/proc/net/tcp6")):
        if not table.exists():
            continue
        for line in table.read_text().splitlines()[1:]:
            fields = line.split()
            if fields[9] in descriptors and fields[3] == "01" and int(fields[2].split(":")[1], 16) == 9093:
                owned.add(fields[9])
    return owned


def direct_senders(consumer, control, permit_session, deny_session, policy):
    state = control.status()
    worker = state["worker_pid"]
    data_dir = Path(control.query("SHOW data_directory"))
    parent = int((data_dir / "postmaster.pid").read_text().splitlines()[0])
    assert f"PPid:\t{parent}" in Path(f"/proc/{worker}/status").read_text().splitlines()
    assert len({worker, permit_session.pid, deny_session.pid}) == 3
    # In the unlikely event we stop the publisher while it holds a policy lock,
    # always resume it, even when both foreground statements are still waiting.
    watchdog = threading.Timer(10, os.kill, args=(worker, signal.SIGCONT))
    watchdog.start()
    try:
        os.kill(worker, signal.SIGSTOP)
        deadline = time.monotonic() + 2
        while not stopped(worker):
            assert time.monotonic() < deadline, "publisher did not stop"
            time.sleep(0.01)
        with ThreadPoolExecutor(max_workers=2) as pool:
            permit = pool.submit(consumer.sql, permit_session, "directpermit", "select")
            deny = pool.submit(consumer.sql, deny_session, "directdeny", "insert", denied=True)
            permit.result(timeout=5)
            deny.result(timeout=5)
        records = consumer.records()
        consumer.check(records, "directpermit", "select", 1, policy["id"])
        consumer.check(records, "directdeny", "insert", 0, policy["id"])
        assert stopped(worker), "publisher resumed before both Kafka records were consumed"
        try:
            allowed = broker_sockets(permit_session.pid)
            denied = broker_sockets(deny_session.pid)
            publisher = broker_sockets(worker)
        except PermissionError:
            # Some container policies disallow /proc/<other pid>/fd reads.
            # The completed audit with the publisher still stopped is observable there too.
            sockets = None
        else:
            assert allowed and denied and allowed.isdisjoint(denied) and not publisher, (allowed, denied, publisher)
            sockets = {"permit_backend": len(allowed), "deny_backend": len(denied), "publisher": len(publisher)}
    finally:
        os.kill(worker, signal.SIGCONT)
        watchdog.cancel()
        watchdog.join()
    wait_status(control, "publisher resumed", lambda s: s["worker_pid"] == worker and s["polls"] > state["polls"])
    report("kafka_direct_sql_senders", backend_pids=[permit_session.pid, deny_session.pid], publisher_pid=worker,
           publisher_stopped_during_ack=True, confirmed_records=2, established_kafka_sockets=sockets)


def cancel_wait(consumer, control, reader, other, policy):
    with ThreadPoolExecutor(max_workers=1) as pool, delayed_bootstrap(control, reader, other) as (connected, release):
        waiting = pool.submit(consumer.sql, reader, "cancelled", "select", expect_error="57014")
        assert connected.wait(5), "audit producer never reached the bootstrap listener"
        assert not waiting.done() and other.query("SELECT 1") == "1"
        assert control.query(f"SELECT pg_cancel_backend({reader.pid})") == "t"
        waiting.result(timeout=5)
        assert not consumer.records().get("cancelled")
        release.set()
    consumer.sql(reader, "aftercancel", "select")
    consumer.sql(other, "unaffected", "insert", denied=True)
    records = consumer.records()
    consumer.check(records, "aftercancel", "select", 1, policy["id"])
    consumer.check(records, "unaffected", "insert", 0, policy["id"])
    assert "cancelled" not in records
    report("kafka_direct_cancel", cancel_sqlstate="57014", cancelled_before_broker_exchange=True,
           same_session_after_cancel="PERMIT", other_session="DENY 42501", replayed=0)


def run():
    assert socket.gethostname() == "gp-keytab"
    admin = prepare_ranger()
    consumer = Consumer()
    policy = admin.policy(0, True)
    with Session() as control:
        installed(control, policy)
        publisher = control.status()["worker_pid"]
        with Session() as reader, Session() as other:
            direct_senders(consumer, control, reader, other, policy)
            cancel_wait(consumer, control, reader, other, policy)
        deadline = time.monotonic() + 10
        while any(Path(f"/proc/{pid}").exists() for pid in (reader.pid, other.pid)):
            assert time.monotonic() < deadline, "SQL backend still running after producer shutdown"
            time.sleep(0.05)
        assert control.status()["worker_pid"] == publisher
        report("kafka_backend_shutdown", backends_exited=2, publisher_unchanged=True)


if __name__ == "__main__":
    run()
