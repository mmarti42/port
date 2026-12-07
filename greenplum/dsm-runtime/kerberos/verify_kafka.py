"""Verify GP6 access decisions against records read from an independent Kafka consumer."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import copy
import json
import os
import select
import socket
import socketserver
import subprocess
import threading
import time
import uuid

from ranger_lab import API, POLICY, SERVICE
from verify import Session, installed, report, wait_status
from verify_keytab import prepare_ranger, temporary_setting


AUDIT_UNAVAILABLE = "08006"


def wait_setting(session, name, expected):
    deadline = time.monotonic() + 10
    while True:
        actual = session.query(f"SHOW gp_pdp.{name}")
        if actual == expected:
            return
        assert time.monotonic() < deadline, (session.pid, name, expected, actual)
        time.sleep(0.05)


@contextmanager
def backend_setting(control, name, value, *sessions):
    # pg_reload_conf() signals the postmaster. Each backend applies SIGHUP independently.
    previous = [session.query(f"SHOW gp_pdp.{name}") for session in sessions]
    with temporary_setting(control, "gp_pdp." + name, value):
        for session in sessions:
            wait_setting(session, name, value)
        yield
    for session, original in zip(sessions, previous):
        wait_setting(session, name, original)


class Consumer:
    def __init__(self):
        self.marker = "gpaudit" + uuid.uuid4().hex

    def records(self):
        completed = subprocess.run(
            ["kafkacat", "-C", "-b", "kafka:9092", "-t", os.environ["GP_DSM_AUDIT_KAFKA_TOPIC"],
             "-o", "beginning", "-e", "-q", "-J"], capture_output=True, text=True, timeout=20)
        if completed.returncode:
            if "Unknown topic or partition" in completed.stderr:
                # The first poll can precede auto-creation by the producer.
                return {}
            raise RuntimeError(completed.stderr)
        matches = {}
        for line in completed.stdout.splitlines():
            record = json.loads(line)
            event = json.loads(record["payload"])
            sql = event.get("reqData") or ""
            if self.marker in sql:
                # SQL marker distinguishes repeated runs even on a persistent Kafka volume.
                label = sql.split(self.marker + " ", 1)[1].split(" */", 1)[0]
                assert record["key"] is None, record
                matches.setdefault(label, []).append(event)
        return matches

    def wait(self, labels):
        deadline = time.monotonic() + 45
        while True:
            found = self.records()
            if set(labels) <= found.keys():
                return found
            assert time.monotonic() < deadline, ("missing Kafka events", labels, found.keys())
            time.sleep(0.25)

    def sql(self, reader, label, action, denied=False, expect_error=None):
        comment = f"/* {self.marker} {label} */"
        reader.query("SET ROLE alice")
        try:
            if action == "select":
                result = reader.query(f"SELECT {comment} count(*) FROM public.orders", deny=denied, expect_error=expect_error)
                if not denied and not expect_error:
                    assert result == "2", result
            else:
                # Even an accidental grant cannot insert rows into the demo.
                result = reader.query(f"INSERT {comment} INTO public.orders SELECT 991,'denied' WHERE false",
                                      deny=denied, expect_error=expect_error)
            return result
        finally:
            reader.query("RESET ROLE")

    def check(self, records, label, right, result, policy_id):
        candidates = records[label]
        assert len(candidates) == 1, (label, candidates)
        event = candidates[0]
        assert event["reqUser"] == "alice" and event["repo"] == SERVICE, event
        assert event["resource"] == "analytics/public/orders" and event["resType"] == "table", event
        assert event["action"] == right and event["result"] == result and event["policy"] == policy_id, event
        assert event["id"] and event["evtTime"] and event["logType"] == "RangerAudit", event
        return event


def version_after(admin, previous, predicate):
    deadline = time.monotonic() + 40
    while True:
        snapshot, _ = admin.request("/service/plugins/secure/policies/download/" + SERVICE + "?lastKnownVersion=-1")
        if snapshot["policyVersion"] > previous and predicate(snapshot):
            return snapshot["policyVersion"]
        assert time.monotonic() < deadline, ("Ranger snapshot", previous, snapshot["policyVersion"], snapshot.get("serviceConfig"))
        time.sleep(0.15)


def demo(consumer, reader, policy):
    consumer.sql(reader, "allowed", "select")
    message = consumer.sql(reader, "denied", "insert", denied=True)
    assert "42501: sdp_authz denied access for role alice" in message, message
    records = consumer.wait(["allowed", "denied"])
    allowed = consumer.check(records, "allowed", "select", 1, policy["id"])
    denied = consumer.check(records, "denied", "insert", 0, policy["id"])
    assert allowed["id"] != denied["id"]
    assert allowed["policy_version"] == denied["policy_version"] and isinstance(allowed["policy_version"], int)
    report("kafka_demo", broker="kafka.pdp.test:9093", producer_auth="GSSAPI",
           topic=os.environ["GP_DSM_AUDIT_KAFKA_TOPIC"], records=[
               {k: event[k] for k in ("id", "reqUser", "action", "result", "policy", "policy_version", "resource")}
               for event in (allowed, denied)])


def suppression(admin, consumer, control, reader, policy):
    try:
        muted = admin.table_policy(["orders"], True, audited=False)
        installed(control, muted)
        sent = control.status()["audit_sent"]
        consumer.sql(reader, "mutedselect", "select")
        consumer.sql(reader, "mutedinsert", "insert", denied=True)
        assert control.status()["audit_sent"] == sent
    finally:
        restored = admin.table_policy(["orders"], True)
        installed(control, restored)
    consumer.sql(reader, "afterpolicy", "select")
    recorded = consumer.wait(["afterpolicy"])
    assert "mutedselect" not in recorded and "mutedinsert" not in recorded, recorded
    report("kafka_policy_audit_disabled", policy_id=policy["id"], sql=["PERMIT", "DENY 42501"], records=0)

    original, _ = admin.request(API + "/service/name/" + SERVICE)
    service = copy.deepcopy(original)
    key = "ranger.plugin.audit.filters"
    rule = json.dumps([{"users": ["alice"], "accessTypes": ["select"], "isAudited": False}])
    service["configs"][key] = rule
    before = control.status()["version"]
    try:
        admin.request(API + "/service/" + str(service["id"]), "PUT", service)
        filtered = version_after(admin, before, lambda s: s.get("serviceConfig", {}).get(key) == rule)
        installed(control, {"version": filtered})
        consumer.sql(reader, "filteredselect", "select")
        consumer.sql(reader, "filteredinsert", "insert", denied=True)
        events = consumer.wait(["filteredinsert"])
        consumer.check(events, "filteredinsert", "insert", 0, policy["id"])
        assert "filteredselect" not in events, events
    finally:
        previous = control.status()["version"]
        admin.request(API + "/service/" + str(original["id"]), "PUT", original)
        restored = version_after(admin, previous, lambda s: s.get("serviceConfig", {}).get(key) == original["configs"].get(key))
        installed(control, {"version": restored})
    consumer.sql(reader, "afterfilter", "select")
    events = consumer.wait(["afterfilter"])
    assert "filteredselect" not in events, events
    report("kafka_service_audit_filter", suppressed="select", retained="insert", sql=["PERMIT", "DENY 42501"])


def multiple_checks(consumer, control, reader, policy):
    baseline = control.status()["audit_sent"]
    reader.query("SET ROLE alice")
    try:
        rows = reader.query(f"SELECT /* {consumer.marker} join */ count(*) "
                            "FROM public.orders a JOIN public.orders b ON a.id=b.id")
        assert rows == "2", rows
    finally:
        reader.query("RESET ROLE")
    events = consumer.records()["join"]
    assert len(events) == 2 and len({event["id"] for event in events}) == 2, events
    for event in events:
        consumer.check({"join": [event]}, "join", "select", 1, policy["id"])
    assert control.status()["audit_sent"] == baseline + len(events)
    report("kafka_ack_batch", rows=2, acknowledged=len(events))


def refresh_failure(consumer, control, reader, policy):
    with temporary_setting(control, "sdp_authz.ranger_principal", "gp-untrusted@PDP.TEST"):
        fail = wait_status(control, "deny after a rejected download",
                           lambda s: s["refresh_blocked"] and s["last_http_status"] == 403)
        message = consumer.sql(reader, "refreshblocked", "select", denied=True)
        assert "Policy ID -1. Ranger policy refresh blocked:" in message, message
        events = consumer.wait(["refreshblocked"])
        rejected = consumer.check(events, "refreshblocked", "select", 0, -1)
        assert "refresh blocked" in rejected["reason"] and "403" in rejected["reason"], rejected
    installed(control, policy)
    consumer.sql(reader, "downloadrecovery", "select")
    events = consumer.wait(["downloadrecovery"])
    consumer.check(events, "downloadrecovery", "select", 1, policy["id"])
    report("kafka_refresh_fail_closed", http=fail["last_http_status"], policy=-1,
           result=rejected["result"], reason=rejected["reason"], recovered="PERMIT")


def transport_outage(consumer, control, reader, policy):
    baseline = control.status()["audit_sent"]
    reader.query("SET ROLE alice")
    try:
        # Only the source is protected. The temporary target exposes any SQL side effect.
        reader.query("CREATE TEMP TABLE audit_effect (id integer) DISTRIBUTED BY (id)")

        def copy_orders(label, expect_error=None):
            return reader.query(f"INSERT /* {consumer.marker} {label} */ INTO pg_temp.audit_effect "
                                "SELECT id FROM public.orders", expect_error=expect_error)

        with backend_setting(control, "audit_kafka_brokers", "127.0.0.1:1", reader):
            deadline_ms = int(reader.query("SHOW gp_pdp.audit_kafka_timeout_ms"))
            started = time.monotonic()
            message = copy_orders("offlinepermit", AUDIT_UNAVAILABLE)
            elapsed_ms = round(1000 * (time.monotonic() - started))
            assert "audit" in message.lower() and "timed out" in message.lower(), message
            assert deadline_ms - 100 <= elapsed_ms <= deadline_ms + 3000, (deadline_ms, elapsed_ms)
            assert reader.query("SELECT count(*) FROM pg_temp.audit_effect") == "0"
            reader.query(f"INSERT /* {consumer.marker} offlinedeny */ INTO public.orders VALUES (991, 'denied')",
                         expect_error=AUDIT_UNAVAILABLE)
            assert control.status()["audit_sent"] == baseline
        copy_orders("recoveredwrite")
        assert reader.query("SELECT count(*) FROM pg_temp.audit_effect") == "2"
        records = consumer.records()
        consumer.check(records, "recoveredwrite", "select", 1, policy["id"])
        assert {"offlinepermit", "offlinedeny"}.isdisjoint(records), records.keys()
        assert control.status()["audit_sent"] == baseline + 1
        report("kafka_ack_before_sql", sqlstate=AUDIT_UNAVAILABLE, rows_without_ack=0, rows_after_retry=2,
               deadline_ms=deadline_ms, elapsed_ms=elapsed_ms, replayed=0)
    finally:
        reader.query("RESET ROLE")


def rejected_audit_keytab(consumer, control, reader, policy):
    with backend_setting(control, "audit_kafka_keytab", "/client-keys/missing-audit.keytab", reader):
        message = consumer.sql(reader, "badkeytab", "select", expect_error=AUDIT_UNAVAILABLE)
        assert "keytab" in message.lower(), message
        assert not control.status()["refresh_blocked"]
    consumer.sql(reader, "restoredkeytab", "select")
    records = consumer.records()
    consumer.check(records, "restoredkeytab", "select", 1, policy["id"])
    assert "badkeytab" not in records
    report("kafka_keytab_recovery", sqlstate=AUDIT_UNAVAILABLE, acknowledged_after_retry=1, replayed=0)


def no_brokers(consumer, control, reader, policy):
    with backend_setting(control, "audit_kafka_brokers", "", reader):
        consumer.sql(reader, "unconfigured", "select", expect_error=AUDIT_UNAVAILABLE)
        consumer.sql(reader, "unconfigureddeny", "insert", expect_error=AUDIT_UNAVAILABLE)
    consumer.sql(reader, "configured", "select")
    records = consumer.records()
    consumer.check(records, "configured", "select", 1, policy["id"])
    assert {"unconfigured", "unconfigureddeny"}.isdisjoint(records)
    report("kafka_missing_brokers", attempted=2, sqlstate=AUDIT_UNAVAILABLE, replayed=0)


def audit_switch(consumer, control, reader, policy):
    baseline = control.status()["audit_sent"]
    assert control.query("SELECT boot_val FROM pg_settings WHERE name='gp_pdp.audit_enabled'") == "off"
    assert reader.query("SHOW gp_pdp.audit_enabled") == "on"
    reader.query("SET ROLE alice")
    try:
        reader.query("SET gp_pdp.audit_enabled = off", expect_error="55P02")
    finally:
        reader.query("RESET ROLE")
    with backend_setting(control, "audit_kafka_brokers", "127.0.0.1:1", reader), \
            backend_setting(control, "audit_enabled", "off", reader):
        consumer.sql(reader, "switchpermit", "select")
        consumer.sql(reader, "switchdeny", "insert", denied=True)
        assert control.status()["audit_sent"] == baseline
    assert reader.query("SHOW gp_pdp.audit_enabled") == "on"
    consumer.sql(reader, "afteron", "select")
    records = consumer.records()
    consumer.check(records, "afteron", "select", 1, policy["id"])
    assert {"switchpermit", "switchdeny"}.isdisjoint(records)
    report("kafka_admin_audit_switch", default="off", sql_while_off=["PERMIT", "DENY 42501"],
           new_events_while_off=0, acknowledged_after_on=1)


@contextmanager
def delayed_bootstrap(control, *sessions):
    """Hold the initial TCP exchange until released, then forward to the real Kafka test listener."""
    connected = threading.Event()
    release = threading.Event()

    class Relay(socketserver.BaseRequestHandler):
        def handle(self):
            connected.set()
            if not release.wait(30):
                return
            try:
                with socket.create_connection(("kafka", 9092), timeout=5) as broker:
                    while True:
                        readable, _, _ = select.select([self.request, broker], [], [], 5)
                        if not readable:
                            return
                        for source in readable:
                            data = source.recv(65536)
                            if not data:
                                return
                            target = broker if source is self.request else self.request
                            target.sendall(data)
            except (ConnectionError, TimeoutError):
                # Closing a cancelled SQL producer can interrupt its bootstrap exchange.
                return

    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Relay) as proxy:
        thread = threading.Thread(target=proxy.serve_forever)
        thread.start()
        address = f"127.0.0.1:{proxy.server_address[1]}"
        try:
            with backend_setting(control, "audit_kafka_timeout_ms", "30000", *sessions), \
                    backend_setting(control, "audit_kafka_security_protocol", "PLAINTEXT", *sessions), \
                    backend_setting(control, "audit_kafka_brokers", address, *sessions):
                yield connected, release
        finally:
            release.set()
            proxy.shutdown()
            thread.join()


def policy_change_during_kafka_ack(admin, consumer, control, reader, policy):
    try:
        with ThreadPoolExecutor(max_workers=1) as pool, delayed_bootstrap(control, reader) as (connected, release):
            waiting = pool.submit(consumer.sql, reader, "waitingpermit", "select", expect_error="40001")
            assert connected.wait(5), "the SQL producer never reached the delayed bootstrap listener"
            revoked = admin.policy(0, False)
            installed(control, revoked)
            assert not waiting.done()
            release.set()
            waiting.result(timeout=30)
        consumer.sql(reader, "revoked", "select", denied=True)
        records = consumer.records()
        before = consumer.check(records, "waitingpermit", "select", 1, policy["id"])
        after = consumer.check(records, "revoked", "select", 0, revoked["id"])
        assert before["policy_version"] < after["policy_version"]
        report("kafka_policy_refresh_while_waiting", waiting_sqlstate="40001",
               policy_version=revoked["version"], next_sqlstate="42501")
    finally:
        restored = admin.policy(0, True)
        installed(control, restored)


def refresh_failure_during_kafka_ack(consumer, control, reader, policy):
    reader.query("SET ROLE alice")
    try:
        reader.query("CREATE TEMP TABLE refresh_effect (id integer) DISTRIBUTED BY (id)")
        sql = (f"INSERT /* {consumer.marker} latefailure */ INTO pg_temp.refresh_effect "
               "SELECT id FROM public.orders")
        with ThreadPoolExecutor(max_workers=1) as pool, delayed_bootstrap(control, reader) as (connected, release):
            waiting = pool.submit(reader.query, sql, expect_error="42501")
            assert connected.wait(5), "the SQL producer never reached the delayed bootstrap listener"
            with temporary_setting(control, "sdp_authz.ranger_principal", "gp-untrusted@PDP.TEST"):
                wait_status(control, "refresh rejected before Kafka ACK",
                            lambda s: s["refresh_blocked"] and s["last_http_status"] == 403)
                assert not waiting.done()
                release.set()
                message = waiting.result(timeout=30)
                assert "Policy ID -1. Ranger policy refresh blocked:" in message, message
                assert reader.query("SELECT count(*) FROM pg_temp.refresh_effect") == "0"
        events = consumer.records()["latefailure"]
        assert len(events) == 2 and len({event["id"] for event in events}) == 2, events
        for result, policy_id in [(1, policy["id"]), (0, -1)]:
            event = consumer.check({"latefailure": [e for e in events if e["result"] == result]},
                                   "latefailure", "select", result, policy_id)
            if not result:
                assert "403" in event["reason"], event
        report("kafka_post_ack_refresh_failure", http=403, acknowledged=2, sqlstate="42501", rows=0)
    finally:
        reader.query("RESET ROLE")
    installed(control, policy)


def run(short):
    assert socket.gethostname() == "gp-keytab" and os.environ["GP_DSM_RANGER_URL"] == "http://ranger.pdp.test:6080"
    admin = prepare_ranger()
    consumer = Consumer()
    with Session() as control, Session() as reader:
        assert control.query("SHOW gp_pdp.audit_kafka_brokers") == "kafka.pdp.test:9093"
        assert control.query("SHOW gp_pdp.audit_kafka_security_protocol").upper() == "SASL_PLAINTEXT"
        snapshot, _ = admin.request("/service/plugins/secure/policies/download/" + SERVICE + "?lastKnownVersion=-1")
        existing = next((p for p in snapshot["policies"] if p["name"] == POLICY), None)
        if short and existing:
            policy = {"version": snapshot["policyVersion"], "id": existing["id"]}
        else:
            policy = admin.policy(0, True)
        installed(control, policy)
        demo(consumer, reader, policy)
        if not short:
            multiple_checks(consumer, control, reader, policy)
            suppression(admin, consumer, control, reader, policy)
            current = control.status()
            policy["version"] = current["version"]
            refresh_failure(consumer, control, reader, policy)
            rejected_audit_keytab(consumer, control, reader, policy)
            no_brokers(consumer, control, reader, policy)
            audit_switch(consumer, control, reader, policy)
            transport_outage(consumer, control, reader, policy)
            refresh_failure_during_kafka_ack(consumer, control, reader, policy)
            policy_change_during_kafka_ack(admin, consumer, control, reader, policy)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--demo", action="store_true", help="show one audited SELECT and one denied INSERT")
    run(parser.parse_args().demo)
