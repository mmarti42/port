"""Compare the C++ publisher's Kafka values with Apache 2.9.0 KafkaAuditOracle.java."""
import ctypes as c
import json
import os
from pathlib import Path
import socket
import time
import uuid

from image_test import build, lib, Result


class Events(c.Structure):
    _fields_ = [("documents", c.c_void_p), ("length", c.c_size_t), ("count", c.c_size_t),
                ("error", c.c_char * 256)]


lib.gp_dsm_evaluate_audited.argtypes = lib.gp_dsm_evaluate.argtypes + [c.c_char_p, c.POINTER(Events)]
lib.gp_dsm_blocked_audit.argtypes = [c.c_char_p, c.c_size_t, c.c_char_p, c.c_char_p, c.POINTER(Events)]
lib.gp_dsm_blocked_audit.restype = None


def decode(events):
    try:
        assert not events.error, events.error
        if not events.documents:
            assert events.count == events.length == 0
            return []
        docs = json.loads(c.string_at(events.documents, events.length))
        assert len(docs) == events.count
        return docs
    finally:
        lib.gp_dsm_free(events.documents)


def batch(accesses):
    return {"version": 1, "backendPid": os.getpid(), "statementId": (1738368000123 - 946684800000) * 1000,
            "sessionId": "sample-session", "clientIP": "127.0.0.1", "clientType": "psql",
            "checks": [{"user": "alice", "accessType": right, "requestData": "SQL 'заказ' 🐈\n",
                        "resource": {"elements": {"schema": "public", "table": "orders", "database": "analytics"}}}
                       for right in accesses]}


def raw_evaluate(image, request, service=b"gpdb_dev"):
    source = json.dumps(request).encode()
    result, events = Result(), Events()
    err = lib.gp_dsm_evaluate_audited(image, len(image), source, len(source), os.getpid(), c.byref(result),
                                      service, c.byref(events))
    assert err == 0, result.text
    return result.decision, events


def evaluate(image, request):
    decision, events = raw_evaluate(image, request)
    return decision, decode(events)


def check_dropped_count(image):
    request = batch(["select"] * 3)
    # A non-string forwarded address fails only while constructing audit data.
    request["checks"][1].update(clientIPAddress="127.0.0.1", forwardedAddresses=[1])
    decision, events = raw_evaluate(image, request)
    assert decision == 1 and events.error and events.count == 3
    assert not events.documents and events.length == 0

    # A determined deny replaces the prior candidates and their audit error.
    request["checks"][-1]["accessType"] = "insert"
    decision, (event,) = evaluate(image, request)
    assert decision == 2 and event["result"] == 0 and event["id"].endswith("-2")
    request["checks"][-1].update(clientIPAddress="127.0.0.1", forwardedAddresses=[1])
    decision, events = raw_evaluate(image, request)
    assert decision == 2 and events.error and events.count == 1 and not events.documents

    # A service name supplied through the C ABI must be UTF-8 on the Kafka wire.
    decision, events = raw_evaluate(image, batch(["select"] * 3), service=b"\xff")
    assert decision == 1 and events.error and events.count == 3 and not events.documents


def check_tags(snapshot):
    fixtures = Path(__file__).parent / "audit_oracle" / "tag-events"
    tags = json.loads((fixtures / "tags.json").read_text())
    requests = json.loads((fixtures / "requests.json").read_text())
    for dedup in (True, False):
        tagged = build(dict(snapshot, serviceTags=tags, auditMode="audit-all",
                            pluginConfig={"ranger.plugin.greenplum.dedup.strings": dedup}))
        expected = json.loads((fixtures / ("expected.json" if dedup else "expected-no-dedup.json")).read_text())
        tables = 0
        for request, wanted in zip(requests, expected):
            kind, path = request["access"]["resource"]["name"].split(":", 1)
            if kind != "table":
                continue
            batch_request = batch(["select"])
            check = batch_request["checks"][0]
            check["user"] = request["user"]["name"]
            check["resource"]["elements"] = dict(zip(("database", "schema", "table"), path.split("/")))
            _, (event,) = evaluate(tagged, batch_request)
            assert sorted(event["tags"]) == sorted(wanted["tags"]), (dedup, path, event["tags"], wanted["tags"])
            tables += 1
        assert tables == 8


def main():
    os.environ["TZ"] = "UTC"
    time.tzset()
    expected = json.loads((Path(__file__).parent / "audit_oracle" / "expected.json").read_text())
    snapshot = json.loads(Path("/opt/gp-pdp/fixtures/policies.json").read_text())
    snapshot["serviceDef"]["id"] = 42
    active = build(snapshot)
    quiet = build(dict(snapshot, auditMode="audit-none"))
    mixed = "literal=\\ud800;replacement=\ufffd;hi=\ud800;lo=\udfff;question=?;pair=\U0001f600"
    resource = {"database": ["analytics"], "schema": ["public"], "table": ["orders"]}
    zone = {"zoneName": mixed, "resources": [resource], "policies": snapshot["policies"]}
    tags = {"tags": {"1": {"type": mixed}}, "serviceResources": [
        {"id": 1, "resourceElements": {name: {"values": values} for name, values in resource.items()}}],
        "resourceToTagIds": {"1": [1]}}
    unicode_image = build(dict(snapshot, securityZones={mixed: zone}, serviceTags=tags))
    unique = set()
    for name, image, accesses, decision in [
            ("allow", active, ["select"], 1), ("deny", active, ["insert"], 2),
            ("twoAllows", active, ["select", "select"], 1), ("allowThenDeny", active, ["select", "insert"], 2),
            ("quiet", quiet, ["select"], 1), ("unicode", unicode_image, ["select"], 1)]:
        actual, docs = evaluate(image, batch(accesses))
        assert actual == decision
        group = set()
        for doc in docs:
            prefix, suffix = doc["id"].rsplit("-", 1)
            assert uuid.UUID(prefix).version == 4 and doc["id"] not in unique
            group.add(prefix)
            unique.add(doc["id"])
            assert doc["agentHost"] == socket.gethostname()
            doc.update(id="<uuid>-" + suffix, agentHost="<hostname>")
        assert len(group) <= 1
        assert docs == expected[name], (name, docs, expected[name])

    source = json.dumps(batch(["select", "insert"])).encode()
    events = Events()
    lib.gp_dsm_blocked_audit(source, len(source), b"gpdb_dev", b"refresh failed", c.byref(events))
    denied, = decode(events)
    assert (denied["result"], denied["policy"], denied["policy_version"], denied["reason"]) == (0, -1, None, "refresh failed")
    assert denied["resource"] == "analytics/public/orders" and denied["reqUser"] == "alice"
    view_request = batch(["select"])
    elements = view_request["checks"][0]["resource"]["elements"]
    elements["view"] = elements.pop("table")
    decision, (event,) = evaluate(active, view_request)
    assert decision == 2 and event["policy"] == -1 and event["resType"] == "view"
    assert event["resource"] == "analytics/public/orders"
    assert event["reason"] == "Ranger service definition does not declare a view resource"
    check_dropped_count(active)
    check_tags(snapshot)
    print("PASS Apache 2.9.0 Kafka audit values, request grouping, unique IDs, suppression, refresh failure, dropped counts and 16 Java tag comparisons")


if __name__ == "__main__":
    main()
