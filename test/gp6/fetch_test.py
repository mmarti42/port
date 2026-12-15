"""Exercise the publisher's HTTP client against a loopback server."""
import ctypes as c
import gzip
import os
import socket
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit


class Config(c.Structure):
    _fields_ = [(name, c.c_char_p) for name in ("base_url", "service", "username", "password", "ca_file", "auth")]
    _fields_ += [("timeout_ms", c.c_long), ("max_bytes", c.c_size_t)]
    _fields_ += [("keytab", c.c_char_p), ("principal", c.c_char_p)]


lib = c.CDLL(None)
lib.gp_ranger_fetch.argtypes = [c.POINTER(Config), c.c_int, c.c_int64, c.c_int64, c.POINTER(c.c_void_p),
                             c.POINTER(c.c_size_t), c.POINTER(c.c_long), c.c_char_p, c.c_size_t]
lib.gp_ranger_fetch.restype = c.c_int
lib.gp_dsm_http_disconnect.argtypes = []
lib.gp_dsm_http_disconnect.restype = None
lib.gp_dsm_fetch_shutdown.argtypes = []
lib.gp_dsm_fetch_shutdown.restype = None
DISCONNECTED = -2
lib.gp_dsm_compile.argtypes = [c.c_char_p, c.c_size_t, c.c_char_p, c.POINTER(c.c_void_p),
                               c.POINTER(c.c_size_t), c.POINTER(c.c_int64), c.c_char_p, c.c_size_t]
lib.gp_dsm_compile.restype = c.c_int
free_body = c.CDLL(None).free
free_body.argtypes = [c.c_void_p]
free_body.restype = None


class RangerServer(ThreadingHTTPServer):
    connections = 0
    requests = 0

    def get_request(self):
        client = super().get_request()
        self.connections += 1
        return client


class RangerStub(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.server.requests += 1
        self.server.peer = self.connection
        self.server.request_seen = (urlsplit(self.path), self.headers)
        if self.server.before_headers == "timeout":
            self.close_connection = True
            self.server.release.wait(5)
            return
        if self.server.before_headers == "close":
            self.close_connection = True
            return
        status, headers, body = self.server.response
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, str(value))
        if "Content-Length" not in headers and "Transfer-Encoding" not in headers and status not in (204, 304):
            self.send_header("Content-Length", str(len(body)))
        if int(headers.get("Content-Length", 0)) > len(body):
            self.close_connection = True
        self.end_headers()
        if body:
            self.wfile.write(body)

    def log_message(self, *_):
        pass


class NegotiateHeaderTest(unittest.TestCase):
    def test_fragmented_outgoing_headers(self):
        class Probe(c.Structure):
            _fields_ = [("matched", c.c_size_t), ("next_request", c.c_int), ("sent", c.c_int)]

        observe = lib.gp_keytab_observe_headers
        observe.argtypes = [c.POINTER(Probe), c.c_char_p, c.c_size_t]
        observe.restype = None
        probe = Probe()
        request = b"GET /service/plugins/secure/policies/download/gp HTTP/1.1\r\n"
        token = b"A" * (32 * 1024)
        # libcurl can split the name, value and terminating CRLF across writes.
        for chunk in [request + b"aUtH", b"oriZation: Nego", b"tiate ", token[:16384],
                      token[16384:], b"\r", b"\nHost: ranger\r\n\r", b"\n"]:
            observe(c.byref(probe), chunk, len(chunk))
        self.assertEqual(probe.sent, 1)

        # A following request only carries proxy auth and a similarly named
        # diagnostic header. Neither authenticates it to the origin server.
        for chunk in [b"G", request[1:], b"Proxy-Authorization: Negotiate QQ==\r\n",
                      b"X-Note: Authorization: Negotiate QQ==\r\n",
                      b"Authorization: Negotiate \r\n\r\n"]:
            observe(c.byref(probe), chunk, len(chunk))
        self.assertEqual(probe.sent, 0)


class FetchTest(unittest.TestCase):
    def setUp(self):
        # Keep test requests local even when the host uses a proxy.
        proxy = patch.dict(os.environ, {"NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"})
        proxy.start()
        self.addCleanup(proxy.stop)
        self.server = RangerServer(("127.0.0.1", 0), RangerStub)
        self.server.before_headers = None
        self.server.release = threading.Event()
        thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02})
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(self.server.shutdown)
        self.addCleanup(self.server.release.set)
        self.addCleanup(lib.gp_dsm_fetch_shutdown)

    def fetch(self, version=7, maximum=4096, timeout=1200, base=None, auth=b"none", keytab=None,
              principal=None, username=None, password=None):
        base = base or f"http://127.0.0.1:{self.server.server_port}/ranger/"
        config = Config(base.encode(), b"gp db/dev", username, password, None, auth, timeout, maximum, keytab, principal)
        ptr, length, http = c.c_void_p(1), c.c_size_t(123), c.c_long(-1)
        error = c.create_string_buffer(512)
        ret = lib.gp_ranger_fetch(c.byref(config), 0, version, 9753, c.byref(ptr), c.byref(length),
                               c.byref(http), error, len(error))
        if ret == 1:
            self.assertTrue(ptr.value)
            try:
                document = c.string_at(ptr, length.value)
            finally:
                free_body(ptr)
        else:
            self.assertIsNone(ptr.value)
            self.assertEqual(length.value, 0)
            document = None
        self.assertEqual(bool(error.value), ret < 0)
        return ret, http.value, document, error.value.decode()

    def test_one_connection_for_changed_and_unchanged_policies(self):
        self.server.response = 200, {}, b'{"policyVersion":7}'
        self.assertEqual(self.fetch(-1)[:3], (1, 200, b'{"policyVersion":7}'))
        self.server.response = 304, {}, b""
        for _ in range(10):
            self.assertEqual(self.fetch(7)[:3], (0, 304, None))
        self.server.response = 200, {}, b'{"policyVersion":8}'
        self.assertEqual(self.fetch(7)[:3], (1, 200, b'{"policyVersion":8}'))
        self.assertEqual((self.server.requests, self.server.connections), (12, 1))

    def test_reconnect_after_idle_disconnect_and_connection_close(self):
        self.server.response = 304, {}, b""
        self.assertEqual(self.fetch()[:2], (0, 304))
        # An idle timeout closes the server socket without a Connection header.
        self.server.peer.shutdown(socket.SHUT_RDWR)
        self.server.response = 200, {"Connection": "close"}, b"first"
        self.assertEqual(self.fetch()[:3], (1, 200, b"first"))
        self.assertEqual(self.server.connections, 2)
        self.server.response = 200, {}, b"second"
        self.assertEqual(self.fetch()[:3], (1, 200, b"second"))
        self.assertEqual(self.fetch()[:3], (1, 200, b"second"))
        self.assertEqual((self.server.requests, self.server.connections), (4, 3))

    def test_broken_transfer_discards_body_and_socket(self):
        self.server.response = 304, {}, b""
        self.assertEqual(self.fetch()[:2], (0, 304))
        self.server.response = 200, {"Content-Length": 200}, b"incomplete"
        self.assertEqual(self.fetch()[:3], (DISCONNECTED, 200, None))
        self.assertEqual(self.server.connections, 1)
        self.server.response = 200, {}, b"complete"
        self.assertEqual(self.fetch(-1)[:3], (1, 200, b"complete"))
        self.assertEqual(self.server.connections, 2)
        self.assertEqual(self.fetch()[:3], (1, 200, b"complete"))
        self.assertEqual(self.server.connections, 2)

    def test_reload_and_auth_mode_discard_connection(self):
        self.server.response = 200, {}, b"ok"
        config = dict(auth=b"basic", username=b"test", password=b"test")
        for _ in range(2):
            self.assertEqual(self.fetch(**config)[:2], (1, 200))
            self.assertEqual(self.server.request_seen[1]["Authorization"], "Basic dGVzdDp0ZXN0")
        self.assertEqual(self.server.connections, 1)
        lib.gp_dsm_http_disconnect()
        config["password"] = b"new"
        self.assertEqual(self.fetch(**config)[:2], (1, 200))
        self.assertEqual(self.server.request_seen[1]["Authorization"], "Basic dGVzdDpuZXc=")
        self.assertEqual(self.server.connections, 2)
        self.assertEqual(self.fetch()[:2], (1, 200))
        self.assertIsNone(self.server.request_seen[1].get("Authorization"))
        self.assertEqual(self.server.connections, 3)

    def test_statuses(self):
        for status, version, response, expected in [
            (304, 0, b"", 0), (304, 7, b"", 0), (304, -1, b"", -1),
            (204, 7, b"", -1), (204, -1, b"", -1), (500, 7, b"admin failed", -1),
            (401, 7, b"", -1), (403, 7, b"", -1),
            (302, 7, b"", -1), (200, 7, b"", -1), (200, -1, b'{"ok":true}', 1),
        ]:
            with self.subTest(status=status, version=version, length=len(response)):
                self.server.response = status, {"Content-Length": len(response)}, response
                before = self.server.requests
                ret, actual, document, error = self.fetch(version)
                self.assertEqual(self.server.requests, before + 1)
                self.assertEqual((ret, actual, document), (expected, status, response if expected == 1 else None), error)
                url, headers = self.server.request_seen
                self.assertEqual(url.path, "/ranger/service/plugins/secure/policies/download/gp%20db%2Fdev")
                query = parse_qs(url.query)
                self.assertEqual(query["lastKnownVersion"], [str(version)])
                self.assertEqual(query["lastActivationTime"], ["9753"])
                self.assertEqual(query["supportsPolicyDeltas"], ["false"])
                self.assertEqual(headers["Accept"], "application/json")
                self.assertIsNone(headers.get("Authorization"))

    def test_invalid_full_download_reaches_compiler(self):
        for response in [b"invalid JSON", b'{"policyVersion":8}', b"{}\0{}"]:
            with self.subTest(response=response):
                self.server.response = 200, {"Content-Length": len(response)}, response
                ret, status, document, error = self.fetch()
                self.assertEqual((ret, status, document), (1, 200, response), error)
                ptr, size, version = c.c_void_p(), c.c_size_t(), c.c_int64()
                reason = c.create_string_buffer(512)
                ret = lib.gp_dsm_compile(document, len(document), b"gp db/dev", c.byref(ptr), c.byref(size),
                                         c.byref(version), reason, len(reason))
                self.assertEqual(ret, -1)
                self.assertTrue(reason.value)
                self.assertEqual((ptr.value, size.value, version.value), (None, 0, -1))

    def test_invalid_keytab_credentials_fail_before_http(self):
        self.server.response = 200, {}, b'{"ok":true}'
        select = lib.gp_keytab_select
        select.argtypes = [c.c_char_p, c.c_char_p, c.c_char_p, c.c_size_t]
        select.restype = c.c_int
        missing = b"/dev/null/missing.keytab"
        for keytab, principal in [(None, b"reader@TEST"), (missing, None),
                                  (b"relative.keytab", b"reader@TEST"), (missing, b"reader@TEST")]:
            with self.subTest(keytab=keytab, principal=principal):
                # Exercise keytab validation even if libcurl rejects Negotiate first.
                error = c.create_string_buffer(512)
                self.assertEqual(select(keytab, principal, error, len(error)), -1)
                self.assertIn(b"keytab", error.value.lower())
                result, http, _, reason = self.fetch(auth=b"negotiate", keytab=keytab, principal=principal)
                self.assertEqual((result, http), (-1, 0))
                if lib.test_has_spnego():
                    self.assertIn("keytab", reason.lower())
                else:
                    self.assertEqual(reason, "libcurl lacks SPNEGO support (HTTP 0)")
                self.assertFalse(hasattr(self.server, "request_seen"))

    def test_basic_uses_only_basic_credentials(self):
        self.server.response = 200, {}, b'{"ok":true}'
        result, http, _, error = self.fetch(auth=b"basic", keytab=b"/missing.keytab", principal=b"reader@TEST",
                                            username=b"test", password=b"test")
        self.assertEqual((result, http), (1, 200), error)
        _, headers = self.server.request_seen
        self.assertEqual(headers["Authorization"], "Basic dGVzdDp0ZXN0")

    def test_transfer_errors(self):
        compressed = gzip.compress(b"x" * 2048)
        for name, headers, sent, limit in [
            ("truncated", {"Content-Length": 16}, b"partial", 64),
            ("declared-size", {"Content-Length": 65}, b"x" * 65, 64),
            ("streamed-size", {"Transfer-Encoding": "chunked"}, b"41\r\n" + b"x" * 65 + b"\r\n0\r\n\r\n", 64),
            ("decoded-size", {"Content-Encoding": "gzip", "Content-Length": len(compressed)}, compressed, 64),
        ]:
            with self.subTest(name=name):
                self.server.response = 200, headers, sent
                ret, status, _, error = self.fetch(maximum=limit)
                self.assertEqual((ret, status), (DISCONNECTED if name == "truncated" else -1, 200), error)
                if name != "truncated":
                    self.assertIn("ranger_max_bytes", error)
        for mode in ["close", "timeout"]:
            with self.subTest(mode=mode):
                self.server.before_headers = mode
                ret, status, _, error = self.fetch(timeout=200)
                self.assertEqual((ret, status), (DISCONNECTED if mode == "close" else -1, 0), error)
        # Reserving but not listening on the port prevents a race with another listener.
        with socket.socket() as unused:
            unused.bind(("127.0.0.1", 0))
            ret, status, _, error = self.fetch(base=f"http://127.0.0.1:{unused.getsockname()[1]}")
            self.assertEqual((ret, status), (-1, 0), error)


if __name__ == "__main__":
    unittest.main(verbosity=2)
