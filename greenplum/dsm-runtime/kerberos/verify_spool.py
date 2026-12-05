"""Restart the disposable GP6 coordinator with a full Kafka audit spool, then replay it."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import os
from pathlib import Path
import socket
import subprocess

from verify import Session, report, wait_status
from verify_kafka import Consumer


@contextmanager
def local_config(conf, content):
    # Keep the overrides across gpstop -ar. At exit, remove only our suffix.
    with conf.open("r+b") as output:
        output.seek(0, 2)
        start = output.tell()
        output.write(content)
        output.flush()
        try:
            with Session() as control:
                assert control.query("SELECT pg_reload_conf()") == "t"
            yield
        finally:
            output.seek(start)
            assert output.read() == content, "another process changed the test configuration"
            output.truncate(start)
            output.flush()
            with Session() as control:
                assert control.query("SELECT pg_reload_conf()") == "t"


def fill_and_restart(consumer, conf, directory, topic, baseline):
    # Start on an unreachable broker. New files are charged at least 4 KiB
    # apiece, giving the 1 MiB test spool exactly 256 small statement batches.
    settings = b"\ngp_pdp.audit_kafka_brokers='127.0.0.1:1'\ngp_pdp.audit_spool_max_mb=1\n"
    settings += f"gp_pdp.audit_kafka_topic='{topic}'\n".encode()
    persisted = set()
    with local_config(conf, settings):
        def produce(session_number):
            with Session() as sql:
                sql.query("SET ROLE alice")
                for n in range(34):
                    label = f"{session_number}x{n}"
                    assert sql.query(f"SELECT /* {consumer.marker} {label} */ count(*) FROM public.orders") == "2"
        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(produce, range(8)))
        with Session() as control:
            before = control.status()
            assert before["audit_pending_batches"] == 256 and before["audit_spool_bytes"] == 1048576, before
            assert before["audit_dropped"] == baseline["audit_dropped"] + 16, before
        spool = directory / "gp_pdp_audit"
        for path in spool.glob("batch-*"):
            target, payload = path.read_text().split("\n", 1)
            assert target == topic and path.stat().st_mode & 0o077 == 0
            (event,) = json.loads(payload)
            assert consumer.marker in event["reqData"]
            persisted.add(event["id"])
        assert len(persisted) == 256
        subprocess.run(["gpstop", "-ar"], env={**os.environ, "MASTER_DATA_DIRECTORY": str(directory),
                                              "USER": "gpadmin"}, timeout=180, check=True)
        with Session() as control:
            recovered = wait_status(control, "reconstructed spool", lambda s: s["audit_pending_batches"] == 256)
            assert recovered["audit_enqueued"] == 0 and recovered["audit_spool_bytes"] == 1048576
    return persisted


def run():
    assert socket.gethostname() == "gp-keytab"
    consumer = Consumer()
    with Session() as control:
        directory = Path(control.query("SHOW data_directory"))
        conf = (directory / control.query("SHOW config_file")).resolve()
        assert conf == directory / "postgresql.conf"
        baseline = wait_status(control, "empty spool", lambda s: s["audit_pending_batches"] == 0)
    topic = os.environ["GP_DSM_AUDIT_KAFKA_TOPIC"]
    assert topic == "ranger_audits"
    # The old files must keep their original destination even when the new
    # configuration names a different topic. Only tested files contain our marker.
    with local_config(conf, b"\ngp_pdp.audit_kafka_topic='next_audit_topic'\n"):
        persisted = fill_and_restart(consumer, conf, directory, topic, baseline)
        with Session() as control:
            drained = wait_status(control, "broker acknowledged recovered files",
                                  lambda s: s["audit_sent"] >= 256 and s["audit_pending_batches"] == 0, timeout=180)
        rows = [event for group in consumer.records().values() for event in group]
        assert len(rows) == len(persisted) and {e["id"] for e in rows} == persisted
        report("kafka_spool_postmaster_restart", sessions=8, sql_permits=272, saved=len(persisted),
               dropped_at_quota=16, recovered=len(persisted),
               acknowledged=drained["audit_sent"], original_topic=topic, duplicate_ids=0)


if __name__ == "__main__":
    run()
