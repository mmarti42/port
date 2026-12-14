"""Verify refresh failures and reconnects on a dedicated local GP6 coordinator."""
import calendar
import copy
import json
from pathlib import Path
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from verify import (Session, register_resource_probe, report, verify_guc_registration,
                    verify_public_api, verify_resize, wait_status)


PORT = 16080
TABLE_QUERY = "SELECT count(*) FROM public.orders"
# Each object grants exactly one operation. Numeric values are those of the
# calling extension's protocol, independent of the names in sdp_authz.h.
PROTOCOL_CASES = (
    (1, 1, "table", "select"), (1, 2, "table", "insert"), (1, 4, "table", "update"),
    (1, 8, "table", "delete"), (2, 16, "view", "rename"), (2, 32, "view", "set_schema"),
    (1, 64, "table", "truncate"), (3, 128, "schema", "create"), (3, 256, "schema", "drop"),
    (1, 512, "table", "copy_to"), (1, 1024, "table", "copy_from"), (2, 2048, "view", "ownerto"),
)


class Download(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != "/service/plugins/secure/policies/download/gpdb_dev":
            self.send_error(404)
            return
        query = parse_qs(url.query)
        with self.server.lock:
            label, status, body = self.server.response
            self.server.peers.setdefault(label, self.client_address)
            self.server.requests.setdefault(label, []).append((
                int(query["lastKnownVersion"][0]), int(query["lastActivationTime"][0]),
                query.get("supportsPolicyDeltas")))
            if label == "broken_transfer":
                self.close_connection = True
                self.server.response = ("after_break", 304, b"")
        self.send_response(status)
        if status not in (204, 304):
            length = len(body) + (1 if label == "broken_transfer" else 0)
            self.send_header("Content-Length", str(length))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def log_message(self, *_):
        pass


class Ranger(ThreadingHTTPServer):
    def __init__(self):
        super().__init__(("127.0.0.1", PORT), Download)
        self.lock = threading.Lock()
        self.requests = {}
        self.peers = {}
        self.response = ("cold_304", 304, b"")

    def respond(self, label, code, body=b""):
        with self.lock:
            self.response = (label, code, body)

    def seen(self, label):
        with self.lock:
            return list(self.requests.get(label, []))

    def peer(self, label):
        with self.lock:
            return self.peers[label]

    def await_poll(self, control, label, condition):
        return wait_status(control, label, lambda s: self.seen(label) and condition(s))

    def assert_full(self, label):
        first = self.seen(label)[0]
        assert first == (-1, 0, ["false"]), (label, first)


def assert_access(reader, expected):
    if expected == "permit":
        assert reader.query(TABLE_QUERY) == "2"
        return
    result = reader.query(TABLE_QUERY, deny=True)
    if expected == "blocked":
        assert "Policy ID -1" in result and "Ranger policy refresh blocked:" in result, result
    else:
        assert "Policy ID 101" in result and "refresh blocked:" not in result, result


def encoded(policy):
    return json.dumps(policy, separators=(",", ":")).encode()


def add_protocol_policies(snapshot):
    definition = snapshot["serviceDef"]
    definition["policyConditions"] = [{
        "name": "_expression",
        "evaluator": "org.apache.ranger.plugin.conditionevaluator.RangerScriptConditionEvaluator",
    }]
    # A true script would grant access if executed or silently ignored.
    snapshot["policies"].append({
        "id": 3001, "version": 1, "name": "scripted select",
        "resources": {"database": {"values": ["analytics"]}, "schema": {"values": ["public"]},
                      "table": {"values": ["orders2"]}},
        "policyItems": [{"users": ["alice"], "accesses": [{"type": "select", "isAllowed": True}],
                         "conditions": [{"type": "_expression", "values": ["true"]}]}],
    })
    definition["resources"].append({"name": "view", "parent": "schema", "level": 30})
    known = {item["name"] for item in definition["accessTypes"]}
    for _, bit, kind, access in PROTOCOL_CASES:
        if access not in known:
            definition["accessTypes"].append({"name": access})
        object_name = "probe_" + access
        resources = {"database": {"values": ["analytics"]}, "schema": {"values": ["api_test"]}}
        resources[kind] = {"values": [object_name]}
        snapshot["policies"].append({
            "id": 200 + bit, "name": object_name, "resources": resources,
            "policyItems": [{"users": ["alice"], "accesses": [{"type": access, "isAllowed": True}]}],
        })
    snapshot["policies"].append({
        "id": 3000, "name": "GP epoch boundary",
        "resources": {"database": {"values": ["analytics"]}, "schema": {"values": ["api_test"]},
                      "table": {"values": ["timed_orders"]}},
        "validitySchedules": [{"startTime": "1999/12/31 23:59:59", "endTime": "2000/01/01 00:00:01",
                               "timeZone": "UTC"}],
        "policyItems": [{"users": ["alice"], "accesses": [{"type": "select", "isAllowed": True}]}],
    })
    snapshot["policies"].append({
        "id": 3002, "name": "Vancouver winter offset",
        "resources": {"database": {"values": ["analytics"]}, "schema": {"values": ["api_test"]},
                      "table": {"values": ["vancouver_orders"]}},
        "validitySchedules": [{"timeZone": "America/Vancouver",
                               "startTime": "2027/01/05 10:00:00", "endTime": "2027/01/05 11:00:00"}],
        "policyItems": [{"users": ["alice"], "accesses": [{"type": "select", "isAllowed": True}]}],
    })


def verify_protocol_cases(control):
    register_resource_probe(control)
    for type_id, bit, kind, access in PROTOCOL_CASES:
        obj = "'probe_" + access + "'"
        resource = f"{obj},NULL" if kind == "schema" else f"'api_test',{obj}"
        call = f"pg_temp.probe_resource({type_id},{bit},{resource}"
        results = control.query(f"SELECT {call},'alice'), {call},'bob')")
        assert results == "t|f", (kind, access, results)
    # A view policy cannot grant the same privilege on a same-named table.
    assert control.query("SELECT pg_temp.probe_resource(1,16,'api_test','probe_rename','alice')") == "f"
    # With a view dimension present, a denied view must never retry as a table.
    assert control.query("SELECT pg_temp.probe_resource(2,1,'api_test','probe_select','alice')") == "f"
    # 946684800 Unix seconds corresponds to 2000-01-01 00:00:00 UTC exactly.
    timed = "pg_temp.probe_resource(1,1,'api_test','timed_orders','alice',"
    times = control.query(f"SELECT {timed}946684798), {timed}946684800), {timed}946684802)")
    assert times == "f|t|f", times
    report("protocol_unix_seconds", before="DENY", gp_epoch="PERMIT", after="DENY")
    # 2026e maps 10:30 in Vancouver to 17:30 UTC, one hour earlier than old tzdata.
    start = calendar.timegm((2027, 1, 5, 17, 0, 0))
    call = "pg_temp.probe_resource(1,1,'api_test','vancouver_orders','alice',"
    probes = [f"{call}{start + offset})" for offset in (-1, 0, 1800, 3600, 3601, 5400)]
    decisions = control.query("SELECT " + ", ".join(probes))
    assert decisions == "f|t|t|t|f|f", decisions
    report("named_zone_dsm", zone="America/Vancouver", decisions=decisions)
    report("protocol_resource_types_and_operations", tested=len(PROTOCOL_CASES), types=["table", "view", "schema"])


def run(server, control, reader):
    verify_guc_registration(control)
    verify_resize(control)
    reader.query("SET ROLE alice")
    initial = control.status()
    if initial["handle"]:
        # On a repeat run the old generation may be mapped. Never signal the worker.
        server.respond("warm_failure", 500)
        server.await_poll(control, "warm_failure", lambda s: s["refresh_blocked"] and s["last_http_status"] == 500)
        server.respond("warm_304", 304)
        cold = "warm_304"
    else:
        cold = "cold_304"
    cold_state = server.await_poll(control, cold, lambda s: s["refresh_blocked"] and
                                  s["last_http_status"] == 304 and s["last_error"])
    server.assert_full(cold)
    assert_access(reader, "blocked")
    report("fault_" + cold, status=304, known_version=-1, decision="DENY", sqlstate="42501",
           reason=cold_state["last_error"], backend=reader.pid)

    fixture = Path(__file__).resolve().parents[1] / "pdp" / "gp6" / "policies.json"
    base = json.loads(fixture.read_text(encoding="utf-8"))
    version = max(17, initial["version"])
    base["policyVersion"] = version
    allow = copy.deepcopy(base)
    add_protocol_policies(allow)
    deny = copy.deepcopy(allow)
    item = deny["policies"][0]["policyItems"].pop()
    deny["policies"][0]["denyPolicyItems"].append(item)

    def recover(label, before, policy, expected):
        server.respond(label, 200, encoded(policy))
        after = server.await_poll(control, label, lambda s: not s["refresh_blocked"] and not s["last_error"] and
                                  s["version"] == version and s["generation"] > before["generation"])
        server.assert_full(label)
        assert after["handle"] and after["handle"] != before["handle"], (before, after)
        assert_access(reader, expected)
        return after

    recover("first_full", cold_state, base, "permit")
    verify_public_api(control, 101)
    server.respond("before_view", 500)
    blocked = server.await_poll(control, "before_view", lambda s: s["refresh_blocked"])
    ready = recover("with_view", blocked, allow, "permit")
    refusal = reader.query("SELECT count(*) FROM public.orders2", expect_error="42501")
    assert "Policy ID 3001. JavaScript execution is disabled" in refusal, refusal
    assert_access(reader, "permit")
    report("script_disabled", policy=3001, scripted="DENY 42501", declarative="PERMIT")
    verify_protocol_cases(control)
    # Policy 102 grants SELECT on reports only through the GP group reporters.
    # Both roles already have native SELECT. Only group_reader is a member.
    control.query("SET ROLE group_reader")
    try:
        assert control.query("SELECT count(*) FROM public.reports") == "1"
    finally:
        control.query("RESET ROLE")
    control.query("SET ROLE bob")
    try:
        denied = control.query("SELECT count(*) FROM public.reports", expect_error="42501")
        assert "Policy ID -1" in denied, denied
    finally:
        control.query("RESET ROLE")
    report("catalog_group_membership", member="PERMIT", nonmember="DENY 42501")
    server.respond("healthy_304", 304)
    unchanged = server.await_poll(control, "healthy_304", lambda s: s["not_modified"] > ready["not_modified"])
    known, activation, deltas = server.seen("healthy_304")[0]
    assert (known, deltas) == (version, ["false"]) and activation > 0
    assert (unchanged["handle"], unchanged["generation"], unchanged["refresh_blocked"]) == (
        ready["handle"], ready["generation"], False)
    assert_access(reader, "permit")
    report("fault_healthy_304", known_version=known, handle=unchanged["handle"], decision="PERMIT")

    # Even a complete JSON document is unusable if the HTTP body was truncated.
    assert server.peer("with_view") == server.peer("healthy_304")
    server.respond("broken_transfer", 200, encoded(deny))
    interrupted = server.await_poll(control, "after_break", lambda s: s["refresh_blocked"] and
                                    s["last_http_status"] == 304 and
                                    s["refresh_errors"] >= unchanged["refresh_errors"] + 2)
    assert server.peer("broken_transfer") != server.peer("after_break")
    server.assert_full("after_break")
    assert interrupted["generation"] == ready["generation"]
    assert_access(reader, "blocked")
    ready = recover("reconnected", interrupted, allow, "permit")
    report("http_reconnect", reused=True, retry_known_version=-1, retry_304="DENY", full_200="PERMIT")

    for label, code, body, expected_reason in [
        ("http_500", 500, b"admin failed", "HTTP 500"),
        ("http_204", 204, b"", "HTTP 204"),
        ("invalid_json", 200, b"this is not a JSON object", ""),
        ("regressing_version", 200, encoded(dict(allow, policyVersion=version - 1)), "regressing"),
        ("overflow_version", 200, encoded(dict(allow, policyVersion=2 ** 63)), "policyVersion"),
    ]:
        server.respond(label, code, body)
        blocked = server.await_poll(control, label, lambda s: s["refresh_blocked"] and s["last_http_status"] == code
                                   and s["refresh_errors"] > ready["refresh_errors"] and s["last_error"])
        assert expected_reason in blocked["last_error"], blocked
        assert (blocked["handle"], blocked["generation"], blocked["version"]) == (
            ready["handle"], ready["generation"], version), blocked
        assert_access(reader, "blocked")
        # A new empty response cannot re-enable an engine that already saw an error.
        retry = label + "_304"
        server.respond(retry, 304)
        retained = server.await_poll(control, retry, lambda s: s["refresh_blocked"] and s["last_http_status"] == 304
                                     and s["refresh_errors"] > blocked["refresh_errors"])
        server.assert_full(retry)
        assert retained["generation"] == ready["generation"] and retained["not_modified"] == blocked["not_modified"]
        assert_access(reader, "blocked")
        # Changed bytes under the same version prove the new graph is used.
        changed = label == "http_500"
        ready = recover(label + "_full", retained, deny if changed else allow, "policy-deny" if changed else "permit")
        report("fault_" + label, status=code, reason=blocked["last_error"], version=version,
               blocked_decision="DENY 42501", retry_304_decision="DENY 42501", recovery_known_version=-1,
               replaced_handle=blocked["handle"], recovered_handle=ready["handle"], backend=reader.pid,
               recovered_decision="DENY 42501 policy 101" if changed else "PERMIT")

    # Replace the active generation twice without interrupting the reader.
    def publish(label, snapshot, previous, decision):
        server.respond(label, 200, encoded(snapshot))
        state = server.await_poll(control, label, lambda s: not s["refresh_blocked"] and
                                  s["version"] == snapshot["policyVersion"])
        assert state["generation"] > previous["generation"] and state["handle"] != previous["handle"]
        assert_access(reader, decision)
        return state

    large = copy.deepcopy(deny)
    large["policyVersion"] = version + 1
    names = large["policies"][0]["resources"]["table"]["values"]
    names.extend(f"native_dsm_{index:05d}" for index in range(5000))
    grown = publish("grow", large, ready, "policy-deny")
    small = publish("shrink", dict(allow, policyVersion=version + 2), grown, "permit")
    assert grown["bytes"] > max(ready["bytes"], small["bytes"]), (ready, grown, small)
    report("dsm_replace", sizes=[ready["bytes"], grown["bytes"], small["bytes"]],
           decisions=["PERMIT", "DENY", "PERMIT"], backend=reader.pid)


if __name__ == "__main__":
    with Session() as control, Session() as reader:
        expected = f"http://127.0.0.1:{PORT}"
        if (control.query("SELECT current_database(),host(inet_server_addr()),host(inet_client_addr())")
                != "analytics|127.0.0.1|127.0.0.1" or
                control.query("SHOW sdp_authz.ranger_url") != expected or
                control.query("SHOW sdp_authz.service") != "gpdb_dev" or
                control.query("SHOW sdp_authz.ranger_auth") != "none"):
            raise SystemExit("Expected the dedicated local GP6 stub configuration in test/gp6/native-test.md")
        with Ranger() as server:
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                run(server, control, reader)
            finally:
                server.shutdown()
                thread.join()
