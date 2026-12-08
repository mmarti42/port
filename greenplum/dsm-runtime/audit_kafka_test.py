"""Exercise the GP6 producer with librdkafka's local Kafka protocol test broker."""
import ctypes as c
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import threading
import time
import unittest


class Config(c.Structure):
    _fields_ = [(name, c.c_char_p) for name in (
        "brokers", "topic", "security_protocol", "sasl_mechanism", "principal",
        "keytab", "service_name", "ca_file", "username", "password")]
    _fields_ += [("timeout_ms", c.c_int)]


def bind(lib, name, returns, *args):
    fn = getattr(lib, name)
    fn.restype, fn.argtypes = returns, args
    return fn


native = c.CDLL("/opt/gp-pdp/dsm-tests/libsdp_authz_test_core.so")
if not hasattr(native, "gp_dsm_audit_kafka_send"):
    reason = "Kafka transport tests require a build with SDP_AUTHZ_WITH_KAFKA=ON"
    if __name__ == "__main__":
        print("SKIP:", reason)
        raise SystemExit(0)
    raise unittest.SkipTest(reason)
send_events = bind(native, "gp_dsm_audit_kafka_send", c.c_int, c.POINTER(Config),
                   c.c_char_p, c.c_size_t, c.c_char_p, c.c_size_t)
close = bind(native, "gp_dsm_audit_kafka_close", None)
shutdown = bind(native, "gp_dsm_audit_kafka_shutdown", None)
rk = c.CDLL("librdkafka.so.1")
ptr = c.c_void_p
new = bind(rk, "rd_kafka_new", ptr, c.c_int, ptr, c.c_char_p, c.c_size_t)
destroy = bind(rk, "rd_kafka_destroy", None, ptr)
cluster_new = bind(rk, "rd_kafka_mock_cluster_new", ptr, ptr, c.c_int)
cluster_destroy = bind(rk, "rd_kafka_mock_cluster_destroy", None, ptr)
bootstrap = bind(rk, "rd_kafka_mock_cluster_bootstraps", c.c_char_p, ptr)
topic_create = bind(rk, "rd_kafka_mock_topic_create", c.c_int, ptr, c.c_char_p, c.c_int, c.c_int)
inject = bind(rk, "rd_kafka_mock_push_request_errors_array", None, ptr, c.c_int16, c.c_size_t, c.POINTER(c.c_int))


class Transport(unittest.TestCase):
    def setUp(self):
        diag = c.create_string_buffer(512)
        owner = new(0, None, diag, len(diag))
        self.assertTrue(owner, diag.value)
        self.addCleanup(destroy, owner)
        self.cluster = cluster_new(owner, 1)
        self.assertTrue(self.cluster)
        self.addCleanup(cluster_destroy, self.cluster)
        self.addCleanup(shutdown)
        self.config = Config(bootstrap(self.cluster), b"ranger_audits", b"PLAINTEXT", None,
                             None, None, None, None, None, None, 3000)
        self.assertEqual(topic_create(self.cluster, self.config.topic, 1, 1), 0)

    def submit_or_poll(self, events):
        data = json.dumps(events, ensure_ascii=False).encode()
        error = c.create_string_buffer(512)
        ret = send_events(c.byref(self.config), data, len(data), error, len(error))
        self.assertEqual(bool(error.value), ret == -1)
        return ret, error.value.decode()

    def send(self, events):
        deadline = time.monotonic() + self.config.timeout_ms / 1000 + 2
        while time.monotonic() < deadline:
            result = self.submit_or_poll(events)
            if result[0] != 1:
                return result
            time.sleep(0.02)
        self.fail("producer never returned a terminal delivery result")

    def consume(self):
        output = subprocess.run(["kafkacat", "-C", "-b", self.config.brokers.decode(), "-t",
                                 self.config.topic.decode(), "-p", "0", "-o", "beginning", "-e", "-J"],
                                check=True, capture_output=True, timeout=15).stdout
        records = [json.loads(line) for line in output.splitlines()]
        self.assertTrue(all(record["key"] is None for record in records))
        return [json.loads(record["payload"]) for record in records]

    def test_batch_and_negative_ack(self):
        permit = {"id": "test-1", "result": 1, "reqUser": "алиса"}
        deny = {"id": "test-2", "result": 0}
        self.assertEqual(self.send([permit, deny]), (0, ""))
        self.assertEqual(self.send([permit, {}])[0], -1)
        self.assertEqual(self.send([permit, permit])[0], -1)
        # Fail one Produce request with TOPIC_AUTHORIZATION_FAILED. A local
        # produce() success alone must never authorize the SQL operation.
        inject(self.cluster, 0, 1, (c.c_int * 1)(29))
        again = {"id": "retry-same-id", "result": 1}
        ret, diagnostic = self.send([again])
        self.assertEqual(ret, -1, diagnostic)
        self.assertIn("authoriz", diagnostic.lower())
        self.assertEqual(self.send([again]), (0, ""))
        self.assertEqual(self.consume(), [permit, deny, again])

    def test_async_deadline_and_reconfiguration(self):
        event = [{"id": "in-flight"}]
        self.config.brokers = b"127.0.0.1:1"
        self.config.timeout_ms = 1200
        start = time.monotonic()
        self.assertEqual(self.submit_or_poll(event), (1, ""))
        self.assertLess(time.monotonic() - start, 0.4)
        self.assertEqual(self.submit_or_poll(event), (1, ""))
        self.assertEqual(self.send(event)[0], -1)
        self.assertLess(time.monotonic() - start, 2.5)
        self.assertEqual(self.submit_or_poll(event), (1, ""))
        self.config.brokers = bootstrap(self.cluster)
        self.assertEqual(self.submit_or_poll(event)[0], -1)  # previous destination cannot acknowledge this one
        self.config.timeout_ms = 3000
        self.assertEqual(self.send(event), (0, ""))
        self.assertEqual(self.consume(), event)

    def test_security_and_timeout(self):
        event = [{"id": "held"}]
        self.config.security_protocol = b"SASL_PLAINTEXT"
        self.config.sasl_mechanism = b"GSSAPI"
        self.config.keytab = b"/missing-ranger-audit.keytab"
        self.config.principal = b"audit@TEST"
        self.assertIn("Kafka authentication: Cannot access Kerberos client keytab", self.send(event)[1])
        self.config.sasl_mechanism = b"SCRAM-SHA-256"
        self.assertIn("username", self.send(event)[1])
        self.config.security_protocol = b"SSL"
        self.config.ca_file = b"/missing-ranger-ca.pem"
        self.assertEqual(self.send(event)[0], -1)
        self.config.security_protocol = b"PLAINTEXT"
        self.config.timeout_ms = 250
        self.config.brokers = b"127.0.0.1:1"
        start = time.monotonic()
        self.assertEqual(self.send(event)[0], -1)
        self.assertLess(time.monotonic() - start, 3)
        self.config.brokers = bootstrap(self.cluster)
        self.config.timeout_ms = 3000
        self.assertEqual(self.send(event), (0, ""))

    def test_slow_kdc_does_not_block_backend_poll_or_cancellation(self):
        release = threading.Event()
        received = threading.Event()
        with tempfile.TemporaryDirectory(dir="/dev/shm") as tmp, socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(4)
            port = listener.getsockname()[1]
            config = Path(tmp, "krb5.conf")
            config.write_text("[libdefaults]\n default_realm = SLOW.TEST\n dns_lookup_kdc = false\n"
                              " udp_preference_limit = 1\n[realms]\n"
                              f" SLOW.TEST = {{\n kdc = 127.0.0.1:{port}\n }}\n")
            keytab = os.path.join(tmp, "audit.keytab")
            env = dict(os.environ, KRB5_CONFIG=str(config))
            subprocess.run(["ktutil"], input=f"addent -password -p audit@SLOW.TEST -k 1 -e aes256-cts-hmac-sha1-96\n"
                                            f"test-only-password\nwkt {keytab}\nquit\n",
                           capture_output=True, text=True, env=env, check=True, timeout=5)
            self.assertTrue(os.path.getsize(keytab))

            def slow_kdc():
                with listener.accept()[0] as connection:
                    if connection.recv(4096):
                        received.set()
                        release.wait(15)

            server = threading.Thread(target=slow_kdc, daemon=True)
            server.start()
            old_config = os.environ.get("KRB5_CONFIG")
            os.environ["KRB5_CONFIG"] = str(config)
            event = [{"id": "cancelled-kerberos"}]
            try:
                self.config.security_protocol = b"SASL_PLAINTEXT"
                self.config.sasl_mechanism = b"GSSAPI"
                self.config.keytab = os.fsencode(keytab)
                self.config.principal = b"audit@SLOW.TEST"
                self.config.service_name = b"kafka"
                self.config.timeout_ms = 10000
                initial_mask = signal.pthread_sigmask(signal.SIG_BLOCK, [])
                original_tids = {p.name for p in Path("/proc/self/task").iterdir()}
                start = time.monotonic()
                self.assertEqual(self.submit_or_poll(event), (1, ""))
                self.assertLess(time.monotonic() - start, 0.4)
                self.assertTrue(received.wait(3), "MIT did not actually send an AS request")
                self.assertEqual(initial_mask, signal.pthread_sigmask(signal.SIG_BLOCK, []))
                new_threads = [p for p in Path("/proc/self/task").iterdir() if p.name not in original_tids]
                self.assertTrue(new_threads)
                for thread in new_threads:
                    status = (thread / "status").read_text().splitlines()
                    blocked = int(next(line.split()[1] for line in status if line.startswith("SigBlk:")), 16)
                    for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGUSR1, signal.SIGUSR2, signal.SIGINT):
                        self.assertTrue(blocked & (1 << (sig - 1)), f"{sig} unblocked in Kafka helper")
                start = time.monotonic()
                for _ in range(5):
                    self.assertEqual(self.submit_or_poll(event), (1, ""))
                close()
                self.assertLess(time.monotonic() - start, 0.4)
                self.config.security_protocol = b"PLAINTEXT"
                replacement = [{"id": "new-destination"}]
                self.assertEqual(self.send(replacement), (0, ""))
                self.assertTrue(server.is_alive(), "replacement should ACK while old KDC is waiting")
                self.assertEqual(self.consume(), replacement)
            finally:
                release.set()
                server.join(timeout=5)
                if old_config is None:
                    os.environ.pop("KRB5_CONFIG", None)
                else:
                    os.environ["KRB5_CONFIG"] = old_config


if __name__ == "__main__":
    unittest.main(verbosity=2)
