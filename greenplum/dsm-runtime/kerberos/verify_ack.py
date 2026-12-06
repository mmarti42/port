"""Verify that GP6 backends wait for their own Kafka batch, including after query cancellation."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
import socket

from verify import Session, installed, report, wait_status
from verify_kafka import AUDIT_UNAVAILABLE, Consumer
from verify_keytab import prepare_ranger, temporary_setting


def spool_state(directory):
    """A retained directory from the former implementation must also stay untouched."""
    spool = directory / "gp_pdp_audit"
    if not spool.exists():
        return None
    return {entry.name: (entry.stat().st_size, entry.stat().st_mtime_ns) for entry in spool.iterdir()}


def capacity(control, sessions, policy):
    consumer = Consumer()
    before = wait_status(control, "all acknowledgments processed", lambda s: not s["audit_pending_batches"])
    writer = sessions[0]
    writer.query("SET ROLE alice")
    writer.query("CREATE TEMP TABLE capacity_effect (id integer) DISTRIBUTED BY (id)")
    writer.query("RESET ROLE")

    def write(label, expect_error=None):
        writer.query("SET ROLE alice")
        try:
            return writer.query(f"INSERT /* {consumer.marker} {label} */ INTO pg_temp.capacity_effect "
                                "SELECT id FROM public.orders", expect_error=expect_error)
        finally:
            writer.query("RESET ROLE")

    admitted = [f"slot{i}" for i in range(32)]
    with temporary_setting(control, "audit_kafka_timeout_ms", "500"), \
            temporary_setting(control, "audit_kafka_brokers", "127.0.0.1:1"), ThreadPoolExecutor(len(sessions)) as pool:
        wait_status(control, "apply admission settings", lambda s: s["polls"] > before["polls"] + 1)
        for start in range(0, len(admitted), len(sessions)):
            futures = [pool.submit(consumer.sql, sql, label, "select", expect_error=AUDIT_UNAVAILABLE)
                       for sql, label in zip(sessions, admitted[start:start + len(sessions)])]
            for future in futures:
                future.result(timeout=5)
        full = control.status()
        assert full["audit_pending_batches"] == len(admitted) and full["audit_enqueued"] == before["audit_enqueued"] + 32, full
        message = write("overflow", AUDIT_UNAVAILABLE)
        assert "queue" in message.lower() and "full" in message.lower(), message
        assert writer.query("SELECT count(*) FROM pg_temp.capacity_effect") == "0"
        assert control.status()["audit_enqueued"] == full["audit_enqueued"]
    drained = wait_status(control, "all 32 occupied slots freed", lambda s: not s["audit_pending_batches"])
    records = consumer.records()
    assert records.keys() == set(admitted) and drained["audit_sent"] == before["audit_sent"] + 32, records.keys()
    ids = {consumer.check(records, label, "select", 1, policy["id"])["id"] for label in admitted}
    assert len(ids) == len(admitted)
    with temporary_setting(control, "audit_kafka_brokers", "127.0.0.1:1"):
        reloaded = control.status()
        wait_status(control, "new request on a reused slot", lambda s: s["polls"] > reloaded["polls"] + 1)
        write("reused", AUDIT_UNAVAILABLE)
        assert writer.query("SELECT count(*) FROM pg_temp.capacity_effect") == "0"
    consumer.check(consumer.wait(["reused"]), "reused", "select", 1, policy["id"])
    write("healthy")
    consumer.check(consumer.records(), "healthy", "select", 1, policy["id"])
    assert writer.query("SELECT count(*) FROM pg_temp.capacity_effect") == "2"
    report("kafka_ack_queue_capacity", slots=len(admitted), overflow_sqlstate=AUDIT_UNAVAILABLE,
           overflow_rows=0, reused_slot_offline_rows=0, rows_after_ack=2, recovered_ids=len(ids))


def run():
    assert socket.gethostname() == "gp-keytab"
    admin = prepare_ranger()
    consumer = Consumer()
    policy = admin.policy(0, True)
    labels = ["cancelled", "permit1", "deny1", "permit2", "deny2", "permit3", "deny3", "permit4"]
    with Session() as control, ExitStack() as stack:
        installed(control, policy)
        directory = Path(control.query("SHOW data_directory"))
        original_spool = spool_state(directory)
        sessions = [stack.enter_context(Session()) for _ in labels]
        with temporary_setting(control, "audit_kafka_timeout_ms", "45000"), ThreadPoolExecutor(len(labels)) as pool:
            baseline = wait_status(control, "empty shared audit queue", lambda s: not s["audit_pending_batches"])
            wait_status(control, "publisher picked up timeout", lambda s: s["polls"] > baseline["polls"] + 1)
            for session in sessions:
                assert session.query("SHOW gp_pdp.audit_kafka_timeout_ms") == "45000"
            futures = []
            with temporary_setting(control, "audit_kafka_brokers", "127.0.0.1:1"):
                reloaded = control.status()
                wait_status(control, "publisher picked up unreachable broker", lambda s: s["polls"] > reloaded["polls"] + 1)
                for label, sql in zip(labels, sessions):
                    denied = label.startswith("deny")
                    futures.append(pool.submit(consumer.sql, sql, label, "insert" if denied else "select",
                                               denied=denied, expect_error="57014" if label == "cancelled" else None))
                queued = wait_status(control, "every backend waiting on its own audit batch",
                                     lambda s: s["audit_pending_batches"] == len(labels), timeout=10)
                assert all(not future.done() for future in futures)
                assert queued["audit_queue_bytes"] > 0 and queued["audit_sent"] == baseline["audit_sent"], queued
                assert not consumer.records() and spool_state(directory) == original_spool
                assert control.query(f"SELECT pg_cancel_backend({sessions[0].pid})") == "t"
                futures[0].result(timeout=5)
                assert all(not future.done() for future in futures[1:])
                assert control.status()["audit_pending_batches"] == len(labels)
            for future in futures[1:]:
                future.result(timeout=45)
            drained = wait_status(control, "all batches acknowledged", lambda s: not s["audit_pending_batches"])
        records = consumer.records()
        assert records.keys() == set(labels), records.keys()
        ids = set()
        for label in labels:
            denied = label.startswith("deny")
            event = consumer.check(records, label, "insert" if denied else "select", 0 if denied else 1, policy["id"])
            ids.add(event["id"])
        assert len(ids) == len(labels) and drained["audit_sent"] == baseline["audit_sent"] + len(labels)
        assert spool_state(directory) == original_spool
        report("kafka_ack_concurrent", waiting=len(labels), cancelled=1, permits=4, denies=3,
               acknowledged=len(ids), pending=drained["audit_pending_batches"], spool_unchanged=True)
        capacity(control, sessions, policy)
        assert spool_state(directory) == original_spool


if __name__ == "__main__":
    run()
