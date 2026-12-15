"""Test rotation on a keytab copy against a dedicated Kerberos-enabled Ranger."""
import ctypes as c
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import patch

from fetch_test import Config, free_body, lib


def fetch(path=None, principal=None, base=None, version=-1):
    config = Config((base or os.environ["GP_DSM_RANGER_URL"]).encode(), os.environ["GP_DSM_SERVICE"].encode(),
                    None, None, None,
                    b"negotiate", 5000, 1048576, os.fsencode(path) if path else None, principal)
    ptr, length, http = c.c_void_p(), c.c_size_t(), c.c_long()
    error = c.create_string_buffer(512)
    result = lib.gp_ranger_fetch(c.byref(config), 0, version, 0, c.byref(ptr), c.byref(length),
                                 c.byref(http), error, len(error))
    if ptr.value:
        free_body(ptr)
    return result, http.value, error.value.decode()


@patch.dict(os.environ, {"NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"})
def no_service_principal(keytab, principal):
    # The test KDC has no HTTP/127.0.0.1 principal. Even when an endpoint
    # volunteers a policy, an unauthenticated response cannot publish it.
    class OpenEndpoint(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(self.server.code)
            self.end_headers()
            if self.server.code == 200:
                self.wfile.write(b'{"policyVersion":123}')

        def log_message(self, *_):
            pass

    with HTTPServer(("127.0.0.1", 0), OpenEndpoint) as server:
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            for code in (200, 304):
                server.code = code
                response = fetch(keytab, principal, f"http://127.0.0.1:{server.server_port}", version=123)
                assert response[:2] == (-1, code) and "Negotiate token" in response[2], response
        finally:
            server.shutdown()
            thread.join()


def verify(directory):
    # kinit supplies ONLY the external cache for this regression. Production
    # keytab authentication must use the explicitly selected principal instead.
    source = os.environ["GP_DSM_RANGER_KEYTAB"]
    allowed = os.environ["GP_DSM_RANGER_PRINCIPAL"].encode()
    isolated = directory / "rotation.keytab"
    os.environ["KRB5CCNAME"] = "FILE:" + str(directory / "external.ccache")
    subprocess.run(["kinit", "-kt", source, allowed.decode()], check=True)
    ambient = fetch()
    assert ambient[:2] == (1, 200), ambient
    forbidden = fetch(source, os.environ["GP_DSM_DENIED_PRINCIPAL"].encode())
    assert forbidden[:2] == (-1, 403), forbidden

    shutil.copyfile(source, isolated)
    first = fetch(isolated, allowed)
    assert first[:2] == (1, 200), first
    repeated = fetch(isolated, allowed)
    assert repeated[:2] == (1, 200), repeated
    # A previous successful Negotiate session must not grant a different
    # principal access to the same URL on a subsequent poll.
    switched = fetch(isolated, os.environ["GP_DSM_DENIED_PRINCIPAL"].encode())
    assert switched[:2] == (-1, 403), switched
    allowed_again = fetch(isolated, allowed)
    assert allowed_again[:2] == (1, 200), allowed_again
    no_service_principal(isolated, allowed)
    other = directory / "replacement"
    other.write_bytes(b"invalid test keytab")
    other.replace(isolated)
    invalid = fetch(isolated, allowed)
    assert invalid[:2] == (-1, 0) and "keytab" in invalid[2].lower(), invalid
    shutil.copyfile(source, other)
    other.replace(isolated)
    restored = fetch(isolated, allowed)
    assert restored[:2] == (1, 200), restored
    isolated.unlink()
    missing = fetch(isolated, allowed)
    assert missing[:2] == (-1, 0) and "keytab" in missing[2].lower(), missing
    external_again = fetch()
    assert external_again[:2] == (1, 200), external_again
    print(f"PASS: external cache HTTP 200; unprivileged keytab HTTP {forbidden[1]}; "
          "missing service principal denied; same-path rotation, removal, recovery and return to external cache")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        verify(Path(work))
