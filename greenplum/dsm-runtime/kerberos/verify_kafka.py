"""Verify GP6 access decisions against records read from an independent Kafka consumer."""
import argparse
import copy
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import time
import uuid

from ranger_lab import API, POLICY, SERVICE
from verify import Session, installed, report, wait_status
from verify_keytab import prepare_ranger, temporary_setting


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

    def sql(self, reader, label, action, denied=False):
        comment = f"/* {self.marker} {label} */"
        reader.query("SET ROLE alice")
        try:
            if action == "select":
                result = reader.query(f"SELECT {comment} count(*) FROM public.orders", deny=denied)
                if not denied:
                    assert result == "2", result
            else:
                # Even an accidental grant cannot insert rows into the demo.
                result = reader.query(f"INSERT {comment} INTO public.orders SELECT 991,'denied' WHERE false", deny=denied)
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
    before = wait_status(control, "audit backlog drained", lambda s: not s["audit_pending_batches"])
    with temporary_setting(control, "audit_kafka_brokers", "127.0.0.1:1"):
        # SIGHUP is delivered to publisher and backend independently.
        wait_status(control, "worker reloaded", lambda s: s["polls"] > before["polls"] + 1)
        consumer.sql(reader, "offlinepermit", "select")
        consumer.sql(reader, "offlinedeny", "insert", denied=True)
        down = wait_status(control, "Kafka unavailable while permissions are healthy",
                           lambda s: s["audit_errors"] > before["audit_errors"] and s["audit_pending_batches"] > 0)
        assert not down["refresh_blocked"] and down["audit_last_error"], down
        pending = consumer.records()
        assert "offlinepermit" not in pending and "offlinedeny" not in pending, pending
        os.kill(down["worker_pid"], signal.SIGTERM)
        resumed = wait_status(control, "restarted worker sees pending audit",
                              lambda s: s["worker_pid"] and s["worker_pid"] != down["worker_pid"] and
                              not s["refresh_blocked"] and s["audit_pending_batches"] > 0)
    records = consumer.wait(["offlinepermit", "offlinedeny"])
    permit = consumer.check(records, "offlinepermit", "select", 1, policy["id"])
    deny = consumer.check(records, "offlinedeny", "insert", 0, policy["id"])
    after = wait_status(control, "delivered stored audit", lambda s: not s["audit_pending_batches"])
    assert after["audit_dropped"] == before["audit_dropped"], after
    report("kafka_outage_and_worker_restart", old_worker=down["worker_pid"], worker=resumed["worker_pid"],
           failed_deliveries=down["audit_errors"] - before["audit_errors"], remaining=after["audit_pending_batches"],
           records=[permit["id"], deny["id"]], sql=["PERMIT", "DENY 42501"])


def rejected_audit_keytab(consumer, control, reader, policy):
    before = wait_status(control, "drain previous audit", lambda s: not s["audit_pending_batches"])
    with temporary_setting(control, "audit_kafka_keytab", "/client-keys/missing-audit.keytab"):
        wait_status(control, "reload audit keytab", lambda s: s["polls"] > before["polls"] + 1)
        consumer.sql(reader, "badkeytab", "select")
        failed = wait_status(control, "audit login rejected",
                             lambda s: s["audit_errors"] > before["audit_errors"] and s["audit_pending_batches"] > 0)
        assert not failed["refresh_blocked"] and failed["last_http_status"] == 304, failed
        assert "badkeytab" not in consumer.records()
    delivered = consumer.check(consumer.wait(["badkeytab"]), "badkeytab", "select", 1, policy["id"])
    report("kafka_keytab_recovery", policy_http=failed["last_http_status"], decision="PERMIT",
           credential_error=failed["audit_last_error"], delivered=delivered["id"])


def policy_change_during_kafka_ack(admin, consumer, control, reader, policy):
    baseline = wait_status(control, "drain audit before the long timeout", lambda s: not s["audit_pending_batches"])
    deadline = 12.0
    with temporary_setting(control, "audit_kafka_timeout_ms", "30000"), \
            temporary_setting(control, "audit_kafka_brokers", "127.0.0.1:1"):
        first = control.status()
        wait_status(control, "apply both Kafka settings", lambda s: s["polls"] > first["polls"] + 1)
        assert control.query("SHOW gp_pdp.audit_kafka_timeout_ms") == "30000"
        started = time.monotonic()
        consumer.sql(reader, "beforechange", "select")
        active = wait_status(control, "unacknowledged Kafka batch", lambda s: s["audit_inflight"], timeout=5)
        assert time.monotonic() - started < 5
        try:
            changed_at = time.monotonic()
            revoked = admin.policy(0, False)
            installed_before_ack = wait_status(control, "apply revocation with Kafka pending",
                                               lambda s: s["version"] == revoked["version"] and not s["refresh_blocked"],
                                               timeout=max(0, deadline - (time.monotonic() - changed_at)))
            message = consumer.sql(reader, "duringchange", "select", denied=True)
            elapsed = time.monotonic() - changed_at
            assert elapsed < deadline and f"Policy ID {revoked['id']}" in message, (elapsed, message)
            state = control.status()
            assert state["worker_pid"] == baseline["worker_pid"] and state["audit_inflight"], state
            assert state["audit_sent"] == baseline["audit_sent"] and state["audit_errors"] == baseline["audit_errors"], state
            assert state["audit_pending_batches"] >= 2 and installed_before_ack["polls"] > active["polls"], state
            spool = Path(control.query("SHOW data_directory")) / "gp_pdp_audit"
            saved = set()
            for path in spool.glob("batch-*"):
                topic, payload = path.read_text().split("\n", 1)
                assert topic == os.environ["GP_DSM_AUDIT_KAFKA_TOPIC"]
                saved.update(row["id"] for row in json.loads(payload) if consumer.marker in (row.get("reqData") or ""))
            assert len(saved) == 2, saved
        finally:
            restored = admin.policy(0, True)
            installed(control, restored)
    consumer.sql(reader, "afterchange", "select")
    records = consumer.wait(["beforechange", "duringchange", "afterchange"])
    allowed = consumer.check(records, "beforechange", "select", 1, policy["id"])
    denied = consumer.check(records, "duringchange", "select", 0, revoked["id"])
    consumer.check(records, "afterchange", "select", 1, restored["id"])
    assert {allowed["id"], denied["id"]} == saved and allowed["policy_version"] < denied["policy_version"]
    report("kafka_ack_independent_policy_refresh", timeout_ms=30000, policy_change_to_sql_deny_ms=round(elapsed * 1000),
           sqlstate="42501", pending_at_deny=state["audit_pending_batches"], inflight_at_deny=state["audit_inflight"],
           acknowledged_during_change=state["audit_sent"] - baseline["audit_sent"], replayed_ids=sorted(saved),
           snapshot_version=revoked["version"], restored_snapshot_version=restored["version"])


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
            suppression(admin, consumer, control, reader, policy)
            current = control.status()
            policy["version"] = current["version"]
            refresh_failure(consumer, control, reader, policy)
            rejected_audit_keytab(consumer, control, reader, policy)
            transport_outage(consumer, control, reader, policy)
            policy_change_during_kafka_ack(admin, consumer, control, reader, policy)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--demo", action="store_true", help="show one audited SELECT and one denied INSERT")
    run(parser.parse_args().demo)
