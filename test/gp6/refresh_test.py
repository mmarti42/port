"""Poll four loopback endpoints with the publisher's C code and evaluate the resulting image."""
import ctypes as c
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from fetch_test import Config, RangerServer, lib
from image_test import check
from snapshots import ENDPOINTS, documents, hold_tag

RANGER, MERGE, GREENPLUM = range(3)
SERVICE = "gp db/dev"
ALL = (1, 1, 1, 1)
FULL = [-1] * 4
INITIAL = [1, 2, 3, 4]
Enabled = c.c_int * 4
Versions = c.c_int64 * 4


class Document(c.Structure):
    _fields_ = [("data", c.c_void_p), ("size", c.c_size_t)]


class Cache(c.Structure):
    _fields_ = [("docs", Document * 4), ("activated", Versions), ("group_source", c.c_int)]


class Update(c.Structure):
    _fields_ = [("received", Document * 4), ("versions", Versions), ("group_source", c.c_int),
                ("http_status", c.c_long), ("image", c.c_void_p), ("size", c.c_size_t)]


lib.gp_ranger_prepare.argtypes = [c.POINTER(Cache), c.POINTER(Config), c.c_char_p, c.POINTER(Enabled), c.c_int,
                                 c.POINTER(Versions), c.c_int, c.POINTER(Update), c.c_char_p, c.c_size_t]
lib.gp_ranger_prepare.restype = c.c_int
lib.gp_ranger_finish.argtypes = [c.POINTER(Cache), c.POINTER(Update), c.c_int64]
lib.gp_ranger_finish.restype = None
lib.gp_ranger_clear.argtypes = [c.POINTER(Cache)]
lib.gp_ranger_clear.restype = None


class Endpoint(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        paths = [f"/ranger/service/{path}/download/gp%20db%2Fdev" for path, _, _ in ENDPOINTS]
        i = paths.index(url.path)
        self.server.seen.append((i, query))
        doc = self.server.docs[i]
        version = int(query[ENDPOINTS[i][1]][0])
        status = self.server.forced.get(i, 304 if version == doc.get(ENDPOINTS[i][2]) else 200)
        body = b"" if status != 200 else json.dumps(doc).encode()
        self.send_response(status)
        if status != 304:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def log_message(self, *_):
        pass


class Refresh(unittest.TestCase):
    def setUp(self):
        proxy = patch.dict("os.environ", {"NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"})
        proxy.start()
        self.addCleanup(proxy.stop)
        self.server = RangerServer(("127.0.0.1", 0), Endpoint)
        self.server.docs = documents(SERVICE)
        self.server.forced = {}
        self.server.seen = []
        thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02})
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(self.server.shutdown)
        self.addCleanup(lib.gp_dsm_fetch_shutdown)
        base = f"http://127.0.0.1:{self.server.server_port}/ranger/"
        self.config = Config(base.encode(), SERVICE.encode(), None, None, None, b"none", 1500, 1 << 20)
        self.service_def = "greenplum"
        self.cache = Cache()
        self.addCleanup(lib.gp_ranger_clear, c.byref(self.cache))
        self.versions = Versions(*FULL)
        self.clock = 100
        self.blocked = True

    def poll(self, expected, enabled=ALL, source=RANGER, publish=True):
        self.server.seen.clear()
        update = Update()
        error = c.create_string_buffer(256)
        self.clock += 1
        status = lib.gp_ranger_prepare(c.byref(self.cache), c.byref(self.config), self.service_def.encode(),
                                       Enabled(*enabled), source, self.versions, self.blocked,
                                       c.byref(update), error, len(error))
        activation = 0
        try:
            self.assertEqual(status, expected, (error.value, self.server.seen))
            self.assertEqual(status < 0, bool(error.value))
            if status == 1 and publish:
                self.image = c.string_at(update.image, update.size)
                self.versions[:] = update.versions[:]
                self.blocked = False
                activation = self.clock
            elif status < 0 or not publish:
                self.blocked = True
            return error.value.decode()
        finally:
            lib.gp_ranger_finish(c.byref(self.cache), c.byref(update), activation)
            if self.blocked:
                lib.gp_ranger_clear(c.byref(self.cache))

    def decision(self, user="alice", groups=(), table="orders"):
        self.assertFalse(self.blocked)
        return check(self.image, len(self.image), user, "select", table=table, groups=groups)[:2]

    def requests(self, versions, activated):
        self.assertEqual([i for i, _ in self.server.seen], [i for i, v in enumerate(versions) if v is not None])
        for i, query in self.server.seen:
            expected = {ENDPOINTS[i][1]: [str(versions[i])], "lastActivationTime": [str(activated[i])],
                        "pluginId": ["gp6-dsm"], "pluginCapabilities": ["0"]}
            if i in (0, 2):
                expected["supportsPolicyDeltas" if i == 0 else "supportsTagDeltas"] = ["false"]
            self.assertEqual(query, expected)

    def test_custom_service_def(self):
        self.service_def = "sdp_gp6"
        self.assertIn("serviceDef.name", self.poll(-1))
        self.server.docs = documents(SERVICE, service_def=self.service_def)
        policy = self.server.docs[0]
        policy["pluginConfig"] = {"ranger.plugin.greenplum.super.users": "wrong",
                                  "ranger.plugin.sdp_gp6.super.users": "right"}
        self.poll(1)
        self.requests(FULL, [0] * 4)
        self.assertEqual(self.decision("wrong"), (2, -1))
        self.assertEqual(self.decision("right")[0], 1)
        self.assertEqual(self.decision(), (1, 101))
        self.server.docs[2] = hold_tag(SERVICE, 5)
        self.poll(1)
        self.assertEqual(self.decision(), (2, 203))
        policy.update(policyVersion=2, tagPolicies=documents(SERVICE)[0]["tagPolicies"])
        self.poll(1)
        self.assertEqual(self.decision(), (1, 101))
        policy["serviceDef"]["name"] = "SDP_GP6"
        policy["policyVersion"] += 1
        self.assertIn("serviceDef.name", self.poll(-1))
        policy["serviceDef"]["name"] = self.service_def
        policy["serviceName"] = "another-instance"
        self.assertIn("serviceName", self.poll(-1))
        policy["serviceName"] = SERVICE
        self.poll(1)
        self.requests(FULL, [0] * 4)

    def test_independent_refreshes(self):
        self.poll(1)
        self.requests(FULL, [0] * 4)
        self.assertEqual(self.versions[:], INITIAL)
        self.assertEqual(self.decision(), (1, 101))
        self.assertEqual(self.decision("bob", table="reports"), (1, 102))
        self.assertEqual(self.decision("other", ["research"]), (2, -1))
        self.poll(0)
        self.requests(INITIAL, [101] * 4)

        # Only the role changes. The other three documents are borrowed.
        self.server.docs[1] = {"serviceName": SERVICE, "roleVersion": 3}
        self.poll(1)
        self.assertEqual(self.decision(), (2, -1))
        self.server.docs[1] = dict(documents(SERVICE)[1], roleVersion=4)
        self.poll(1)
        self.requests([1, 3, 3, 4], [101, 103, 101, 101])
        self.assertEqual(self.decision(), (1, 101))
        self.server.docs[2] = hold_tag(SERVICE, 5)
        self.poll(1)
        self.assertEqual(self.decision(), (2, 203))
        self.server.docs[2] = dict(documents(SERVICE)[2], tagVersion=6)
        self.poll(1)
        self.assertEqual(self.decision(), (1, 101))
        self.server.docs[3] = {"userStoreVersion": 8, "userGroupMapping": {}}
        self.poll(1)
        self.assertEqual(self.decision(groups=["research"]), (2, -1))
        self.server.docs[0]["policyVersion"] = 2
        self.server.docs[0]["policies"][0]["policyItems"][0]["users"] = ["alice"]
        self.poll(1)
        self.assertEqual(self.decision(), (1, 101))
        self.poll(0)
        self.requests([2, 4, 6, 8], [108, 104, 106, 107])
        self.assertEqual(self.server.connections, 1)

    def test_switches_and_group_source(self):
        self.poll(1)
        self.poll(1, source=MERGE)
        self.requests(INITIAL, [101] * 4)
        self.assertEqual(self.decision(), (1, 101))
        self.assertEqual(self.decision("other", ["research"]), (1, 101))
        self.poll(1, source=GREENPLUM)
        self.assertEqual(self.decision(), (2, -1))
        self.assertEqual(self.decision(groups=["research"]), (1, 101))
        self.poll(1, enabled=(1, 1, 0, 0))
        self.requests([1, 2, None, None], [101, 101, 0, 0])
        self.assertEqual(self.decision(groups=["research"]), (1, 101))
        self.poll(1, enabled=(1, 0, 0, 0))
        self.assertEqual(self.versions[:], [1, -1, -1, -1])
        self.assertEqual(self.decision(groups=["research"]), (2, -1))
        self.assertEqual(self.decision("other", ["reporters"], "reports"), (1, 102))
        self.poll(0, enabled=(1, 0, 0, 0))
        self.poll(1)
        self.requests([1, -1, -1, -1], [101, 0, 0, 0])
        self.assertEqual(self.decision(), (1, 101))

    def test_partial_failure_and_full_recovery(self):
        self.poll(1)
        self.server.docs[1] = {"serviceName": SERVICE, "roleVersion": 7, "rangerRoles": []}
        self.server.forced = {3: 403}
        self.assertIn("RangerUserStore", self.poll(-1))
        self.assertEqual(self.versions[:], INITIAL)
        self.server.forced = {1: 304}
        self.assertIn("RangerRoles", self.poll(-1))
        self.server.forced.clear()
        self.poll(1, publish=False)  # Simulate a failed DSM allocation.
        self.assertEqual(self.versions[:], INITIAL)
        self.poll(1)
        self.requests(FULL, [0] * 4)
        self.assertEqual(self.decision(), (2, -1))
        self.assertEqual(self.versions[:], [1, 7, 3, 4])

    def test_incomplete_or_invalid_snapshots(self):
        for i in range(4):
            self.server.forced = {i: 304}
            self.assertIn("304", self.poll(-1))
        self.server.forced.clear()
        self.poll(1)
        for i, changes in [(1, {"roleVersion": 0}), (2, {"tagVersion": 0}), (3, {"userStoreVersion": 0}),
                           (1, {"roleVersion": -1}), (1, {"roleVersion": 2**63}),
                           (2, {"tagVersion": 6, "isDelta": True}),
                           (3, {"userStoreVersion": 5, "userGroupMapping": {"alice": "bad"}}),
                           (2, {"tagVersion": 4, "serviceName": "other"}),
                           (1, {"roleVersion": 6, "serviceName": "other"})]:
            self.server.docs[i].update(changes)
            self.poll(-1)
            self.assertEqual(self.versions[:], INITIAL)
            self.server.docs = documents(SERVICE)
            self.poll(1)
            self.requests(FULL, [0] * 4)


if __name__ == "__main__":
    unittest.main(verbosity=2)
