"""Exercise the GP6 publisher's real HTTP client. Run in the DSM image with --network none."""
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


lib = c.CDLL("/opt/gp-pdp/libgp_pdp_dsm.so")
lib.gp_dsm_fetch.argtypes = [c.POINTER(Config), c.c_int64, c.c_int64, c.POINTER(c.c_void_p),
                             c.POINTER(c.c_size_t), c.POINTER(c.c_long), c.c_char_p, c.c_size_t]
lib.gp_dsm_fetch.restype = c.c_int
lib.gp_dsm_compile.argtypes = [c.c_char_p, c.c_size_t, c.c_char_p, c.POINTER(c.c_void_p),
                               c.POINTER(c.c_size_t), c.POINTER(c.c_int64), c.c_char_p, c.c_size_t]
lib.gp_dsm_compile.restype = c.c_int
free_body = c.CDLL(None).free
free_body.argtypes = [c.c_void_p]
free_body.restype = None


class RangerStub(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.request_seen = (urlsplit(self.path), self.headers)
        if self.server.before_headers == "timeout":
            self.server.release.wait(5)
            return
        if self.server.before_headers == "close":
            return
        status, headers, body = self.server.response
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, str(value))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def log_message(self, *_):
        pass


class FetchTest(unittest.TestCase):
    def setUp(self):
        # libcurl inherits proxy settings even in a network-isolated test image.
        proxy = patch.dict(os.environ, {"NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"})
        proxy.start()
        self.addCleanup(proxy.stop)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), RangerStub)
        self.server.before_headers = None
        self.server.release = threading.Event()
        thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02})
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(self.server.shutdown)
        self.addCleanup(self.server.release.set)

    def fetch(self, version=7, maximum=4096, timeout=1200, base=None):
        base = base or f"http://127.0.0.1:{self.server.server_port}/ranger/"
        config = Config(base.encode(), b"gp db/dev", None, None, None, b"none", timeout, maximum)
        ptr, length, http = c.c_void_p(1), c.c_size_t(123), c.c_long(-1)
        error = c.create_string_buffer(512)
        ret = lib.gp_dsm_fetch(c.byref(config), version, 9753, c.byref(ptr), c.byref(length),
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

    def test_statuses(self):
        for status, version, response, expected in [
            (304, 0, b"", 0), (304, 7, b"", 0), (304, -1, b"", -1),
            (204, 7, b"", -1), (204, -1, b"", -1), (500, 7, b"admin failed", -1),
            (302, 7, b"", -1), (200, 7, b"", -1), (200, -1, b'{"ok":true}', 1),
        ]:
            with self.subTest(status=status, version=version, length=len(response)):
                self.server.response = status, {"Content-Length": len(response)}, response
                ret, actual, document, error = self.fetch(version)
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
                self.assertEqual((ret, status), (-1, 200), error)
                if name != "truncated":
                    self.assertIn("ranger_max_bytes", error)
        for mode in ["close", "timeout"]:
            with self.subTest(mode=mode):
                self.server.before_headers = mode
                ret, status, _, error = self.fetch(timeout=200)
                self.assertEqual((ret, status), (-1, 0), error)
        # Reserving but not listening on the port prevents a race with another listener.
        with socket.socket() as unused:
            unused.bind(("127.0.0.1", 0))
            ret, status, _, error = self.fetch(base=f"http://127.0.0.1:{unused.getsockname()[1]}")
            self.assertEqual((ret, status), (-1, 0), error)


if __name__ == "__main__":
    unittest.main(verbosity=2)
