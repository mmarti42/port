"""Verify GP6 access decisions against records read from an independent Kafka consumer."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import copy
import json
import os
import signal
import socket
import subprocess
import time
import uuid

from ranger_lab import API, POLICY, SERVICE
from verify import Session, installed, report, wait_status
from verify_keytab import prepare_ranger, temporary_setting


AUDIT_UNAVAILABLE = "08006"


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
        enqueued = control.status()["audit_enqueued"]
        consumer.sql(reader, "mutedselect", "select")
        consumer.sql(reader, "mutedinsert", "insert", denied=True)
        assert control.status()["audit_enqueued"] == enqueued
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
    with temporary_setting(control, "ranger_principal", "gp-untrusted@PDP.TEST"):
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
    baseline = wait_status(control, "drain previous audit", lambda s: s["audit_pending_batches"] == 0)
    reader.query("SET ROLE alice")
    try:
        # Only public.orders is protected. The temporary target lets us observe
        # whether this normally permitted SELECT actually ran on the coordinator.
        reader.query("CREATE TEMP TABLE audit_effect (id integer) DISTRIBUTED BY (id)")
        def copy_orders(label, expect_error=None):
            return reader.query(f"INSERT /* {consumer.marker} {label} */ INTO pg_temp.audit_effect "
                                "SELECT id FROM public.orders", expect_error=expect_error)

        with temporary_setting(control, "audit_kafka_brokers", "127.0.0.1:1"):
            wait_status(control, "worker reloaded", lambda s: s["polls"] > baseline["polls"] + 1)
            message = copy_orders("offlinepermit", AUDIT_UNAVAILABLE)
            assert "audit" in message.lower() and reader.query("SELECT count(*) FROM pg_temp.audit_effect") == "0", message
            reader.query(f"INSERT /* {consumer.marker} offlinedeny */ INTO public.orders VALUES (991, 'denied')",
                         expect_error=AUDIT_UNAVAILABLE)
            down = wait_status(control, "two unacknowledged decisions",
                               lambda s: s["audit_pending_batches"] == 2 and
                               s["audit_wait_failures"] >= baseline["audit_wait_failures"] + 2)
            assert not down["refresh_blocked"] and down["audit_sent"] == baseline["audit_sent"], down
            pending = consumer.records()
            assert "offlinepermit" not in pending and "offlinedeny" not in pending, pending
            os.kill(down["worker_pid"], signal.SIGTERM)
            resumed = wait_status(control, "replacement worker sees both undelivered decisions",
                                  lambda s: s["worker_pid"] and s["worker_pid"] != down["worker_pid"]
                                  and not s["refresh_blocked"] and s["audit_pending_batches"] == 2)
        events = consumer.wait(["offlinepermit", "offlinedeny"])
        allowed = consumer.check(events, "offlinepermit", "select", 1, policy["id"])
        denied = consumer.check(events, "offlinedeny", "insert", 0, policy["id"])
        assert reader.query("SELECT count(*) FROM pg_temp.audit_effect") == "0"
        copy_orders("recoveredwrite")
        assert reader.query("SELECT count(*) FROM pg_temp.audit_effect") == "2"
        consumer.check(consumer.records(), "recoveredwrite", "select", 1, policy["id"])
        report("kafka_ack_before_sql", sqlstate=AUDIT_UNAVAILABLE, rows_without_ack=0, rows_after_ack=2,
               pending_at_failure=down["audit_pending_batches"], worker_restarted=resumed["worker_pid"] != down["worker_pid"],
               recovered_audit_ids=[allowed["id"], denied["id"]])
    finally:
        reader.query("RESET ROLE")


def rejected_audit_keytab(consumer, control, reader, policy):
    before = wait_status(control, "drain previous audit", lambda s: not s["audit_pending_batches"])
    with temporary_setting(control, "audit_kafka_keytab", "/client-keys/missing-audit.keytab"):
        wait_status(control, "reload audit keytab", lambda s: s["polls"] > before["polls"] + 1)
        consumer.sql(reader, "badkeytab", "select", expect_error=AUDIT_UNAVAILABLE)
        failed = wait_status(control, "audit login rejected",
                             lambda s: s["audit_errors"] > before["audit_errors"] and s["audit_pending_batches"] > 0)
        assert not failed["refresh_blocked"] and failed["last_http_status"] == 304, failed
        assert "badkeytab" not in consumer.records()
    event = consumer.check(consumer.wait(["badkeytab"]), "badkeytab", "select", 1, policy["id"])
    report("kafka_keytab_recovery", policy_http=failed["last_http_status"], sqlstate=AUDIT_UNAVAILABLE,
           credential_error=failed["audit_last_error"], delivered=event["id"])


def no_brokers(consumer, control, reader, policy):
    baseline = wait_status(control, "all prior batches acknowledged", lambda s: not s["audit_pending_batches"])
    with temporary_setting(control, "audit_kafka_brokers", ""):
        wait_status(control, "empty broker setting applied", lambda s: s["polls"] > baseline["polls"] + 1)
        assert reader.query("SHOW gp_pdp.audit_kafka_brokers") == ""
        reader.query("SET ROLE alice")
        try:
            reader.query("CREATE TEMP TABLE no_broker_effect (id integer) DISTRIBUTED BY (id)")
            reader.query(f"INSERT /* {consumer.marker} unconfigured */ INTO pg_temp.no_broker_effect "
                         "SELECT id FROM public.orders", expect_error=AUDIT_UNAVAILABLE)
            assert reader.query("SELECT count(*) FROM pg_temp.no_broker_effect") == "0"
        finally:
            reader.query("RESET ROLE")
        consumer.sql(reader, "unconfigureddeny", "insert", expect_error=AUDIT_UNAVAILABLE)
        state = control.status()
        assert state["audit_enqueued"] == baseline["audit_enqueued"] + 2 and state["audit_pending_batches"] == 2, state
        records = consumer.records()
        assert "unconfigured" not in records and "unconfigureddeny" not in records, records.keys()
    records = consumer.wait(["unconfigured", "unconfigureddeny"])
    consumer.check(records, "unconfigured", "select", 1, policy["id"])
    consumer.check(records, "unconfigureddeny", "insert", 0, policy["id"])
    report("kafka_missing_brokers", attempted=2, sqlstate=AUDIT_UNAVAILABLE, rows=0, recovered=2)


def audit_switch(consumer, control, reader, policy):
    baseline = wait_status(control, "empty queue before toggling audit", lambda s: not s["audit_pending_batches"])
    assert control.query("SELECT boot_val FROM pg_settings WHERE name='gp_pdp.audit_enabled'") == "off"
    assert reader.query("SHOW gp_pdp.audit_enabled") == "on"
    reader.query("SET ROLE alice")
    try:
        reader.query("SET gp_pdp.audit_enabled = off", expect_error="55P02")
        assert reader.query("SHOW gp_pdp.audit_enabled") == "on"
    finally:
        reader.query("RESET ROLE")
    good_broker = control.query("SHOW gp_pdp.audit_kafka_brokers")
    with temporary_setting(control, "audit_kafka_brokers", "127.0.0.1:1"):
        start = control.status()["polls"]
        wait_status(control, "publisher disconnected", lambda s: s["polls"] > start + 1)
        consumer.sql(reader, "beforeoff", "select", expect_error=AUDIT_UNAVAILABLE)
        queued = control.status()
        assert queued["audit_pending_batches"] == 1 and queued["audit_enqueued"] == baseline["audit_enqueued"] + 1, queued
        with temporary_setting(control, "audit_enabled", "off"):
            start = control.status()["polls"]
            wait_status(control, "publisher reloaded audit switch", lambda s: s["polls"] > start + 1)
            assert reader.query("SHOW gp_pdp.audit_enabled") == "off"
            with temporary_setting(control, "audit_kafka_brokers", good_broker):
                start = control.status()["polls"]
                wait_status(control, "valid broker restored during pause", lambda s: s["polls"] > start + 1)
                consumer.sql(reader, "switchpermit", "select")
                consumer.sql(reader, "switchdeny", "insert", denied=True)
                # Exercise a full publisher retry interval with a reachable broker.
                time.sleep(2)
                state = control.status()
                assert state["audit_pending_batches"] == 1 and state["audit_enqueued"] == queued["audit_enqueued"], state
                assert state["audit_sent"] == baseline["audit_sent"]
                assert {"beforeoff", "switchpermit", "switchdeny"}.isdisjoint(consumer.records())
    consumer.check(consumer.wait(["beforeoff"]), "beforeoff", "select", 1, policy["id"])
    assert reader.query("SHOW gp_pdp.audit_enabled") == "on"
    consumer.sql(reader, "afteron", "select")
    records = consumer.records()
    consumer.check(records, "afteron", "select", 1, policy["id"])
    assert {"switchpermit", "switchdeny"}.isdisjoint(records)
    state = control.status()
    assert state["audit_pending_batches"] == 0 and state["audit_sent"] == baseline["audit_sent"] + 2, state
    report("kafka_admin_audit_switch", default="off", configured="on", sql_while_off=["PERMIT", "DENY 42501"],
           new_events_while_off=0, preserved_pending=1, acknowledged_after_on=2, pending=0)


def policy_change_during_kafka_ack(admin, consumer, control, reader, policy):
    baseline = wait_status(control, "drain audit before the long timeout", lambda s: not s["audit_pending_batches"])
    try:
        with temporary_setting(control, "audit_kafka_timeout_ms", "30000"), ThreadPoolExecutor(max_workers=1) as pool:
            with temporary_setting(control, "audit_kafka_brokers", "127.0.0.1:1"):
                wait_status(control, "reload Kafka settings", lambda s: s["polls"] > baseline["polls"] + 1)
                assert reader.query("SHOW gp_pdp.audit_kafka_timeout_ms") == "30000"
                waiting_sql = pool.submit(consumer.sql, reader, "waitingpermit", "select", expect_error="40001")
                wait_status(control, "unacknowledged decision", lambda s: s["audit_inflight"], timeout=5)
                revoked = admin.policy(0, False)
                state = installed(control, revoked)
                assert not waiting_sql.done() and state["audit_inflight"] and state["worker_pid"] == baseline["worker_pid"], state
            waiting_sql.result(timeout=30)
        denied = consumer.sql(reader, "revoked", "select", denied=True)
        assert f"Policy ID {revoked['id']}" in denied, denied
        records = consumer.wait(["waitingpermit", "revoked"])
        before = consumer.check(records, "waitingpermit", "select", 1, policy["id"])
        after = consumer.check(records, "revoked", "select", 0, revoked["id"])
        assert before["policy_version"] < after["policy_version"]
        report("kafka_policy_refresh_while_waiting", waiting_sqlstate="40001",
               policy_update_during_wait=True, policy_version=revoked["version"], next_sqlstate="42501")
    finally:
        restored = admin.policy(0, True)
        installed(control, restored)


def refresh_failure_during_kafka_ack(consumer, control, reader, policy):
    baseline = wait_status(control, "healthy publisher with an empty audit queue",
                           lambda s: not s["audit_pending_batches"] and not s["refresh_blocked"])
    good_broker = control.query("SHOW gp_pdp.audit_kafka_brokers")
    reader.query("SET ROLE alice")
    try:
        reader.query("CREATE TEMP TABLE refresh_effect (id integer) DISTRIBUTED BY (id)")
        sql = (f"INSERT /* {consumer.marker} latefailure */ INTO pg_temp.refresh_effect "
               "SELECT id FROM public.orders")
        with temporary_setting(control, "audit_kafka_timeout_ms", "30000"), ThreadPoolExecutor(max_workers=1) as pool:
            with temporary_setting(control, "audit_kafka_brokers", "127.0.0.1:1"):
                previous_poll = control.status()["polls"]
                wait_status(control, "publisher disconnected", lambda s: s["polls"] > previous_poll + 1)
                waiting_sql = pool.submit(reader.query, sql, expect_error="42501")
                wait_status(control, "initial permit waiting for Kafka", lambda s: s["audit_inflight"], timeout=5)
                with temporary_setting(control, "ranger_principal", "gp-untrusted@PDP.TEST"):
                    blocked = wait_status(control, "refresh rejected before permit acknowledgment",
                                          lambda s: s["refresh_blocked"] and s["last_http_status"] == 403)
                    assert not waiting_sql.done() and blocked["audit_sent"] == baseline["audit_sent"], blocked
                    with temporary_setting(control, "audit_kafka_brokers", good_broker):
                        message = waiting_sql.result(timeout=30)
                        assert "Policy ID -1. Ranger policy refresh blocked:" in message, message
                        assert reader.query("SELECT count(*) FROM pg_temp.refresh_effect") == "0"
                        state = control.status()
                        assert not state["audit_pending_batches"] and state["audit_sent"] == baseline["audit_sent"] + 2, state
        events = consumer.records()["latefailure"]
        assert len(events) == 2 and len({event["id"] for event in events}) == 2, events
        for result, policy_id in [(1, policy["id"]), (0, -1)]:
            record = consumer.check({"latefailure": [e for e in events if e["result"] == result]},
                                    "latefailure", "select", result, policy_id)
            if not result:
                assert "refresh blocked" in record["reason"] and "403" in record["reason"], record
        report("kafka_post_ack_refresh_failure", http=403, audited_results=[1, 0],
               policies=[policy["id"], -1], acknowledged=2, sqlstate="42501", rows=0)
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
