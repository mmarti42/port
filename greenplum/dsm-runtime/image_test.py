"""C ABI checks for compiled DSM images. Run inside the GP6 DSM image."""
import ctypes as c
import json
import os
from pathlib import Path


class Result(c.Structure):
    _fields_ = [("policy_id", c.c_int64), ("policy_version", c.c_int64),
                ("decision", c.c_uint32), ("length", c.c_uint32), ("text", c.c_char * 16385)]


lib = c.CDLL("/opt/gp-pdp/libgp_pdp_dsm.so")
lib.gp_dsm_compile.argtypes = [c.c_char_p, c.c_size_t, c.c_char_p, c.POINTER(c.c_void_p),
                               c.POINTER(c.c_size_t), c.POINTER(c.c_int64), c.c_char_p, c.c_size_t]
lib.gp_dsm_free.argtypes = [c.c_void_p]
lib.gp_dsm_free.restype = None
lib.gp_dsm_evaluate.argtypes = [c.c_void_p, c.c_size_t, c.c_char_p, c.c_size_t, c.c_int32, c.POINTER(Result)]


def build(snapshot):
    source = json.dumps(snapshot).encode()
    image, size, revision = c.c_void_p(), c.c_size_t(), c.c_int64()
    error = c.create_string_buffer(1024)
    status = lib.gp_dsm_compile(source, len(source), b"gpdb_dev", c.byref(image), c.byref(size),
                                c.byref(revision), error, len(error))
    assert status == 0, error.value
    try:
        assert revision.value == snapshot["policyVersion"]
        return c.string_at(image, size.value)
    finally:
        lib.gp_dsm_free(image)


def check(image, size, user, access, table="orders", groups=(), peer=None):
    pid = os.getpid()
    request = json.dumps({"version": 1, "backendPid": pid, "statementId": 1000000, "checks": [{
        "user": user, "userGroups": groups, "accessType": access,
        "resource": {"elements": {"database": "analytics", "schema": "public", "table": table}}
    }]}).encode()
    result = Result()
    status = lib.gp_dsm_evaluate(image, size, request, len(request), peer if peer is not None else pid, c.byref(result))
    if status != 0:
        assert result.decision == 0 and result.length
    return result.decision, result.policy_id, result.policy_version


def main():
    snapshot = json.loads(Path("/opt/gp-pdp/fixtures/policies.json").read_text())
    snapshot["policies"][0]["description"] = "description_present_only_in_the_raw_service_policies"
    first = build(snapshot)
    assert snapshot["policies"][0]["description"].encode() not in first
    snapshot["policyVersion"] += 1
    snapshot["policies"][0]["policyItems"][0]["users"] = ["bob"]
    second = build(snapshot)
    memory = c.create_string_buffer(max(len(first), len(second)))

    def install(payload):
        c.memmove(memory, payload, len(payload))

    install(first)
    for user, right, table, groups, expected in [
        ("alice", "select", "orders", [], (1, 101, 1)),
        ("alice", "insert", "orders", [], (2, 101, 1)),
        ("bob", "select", "orders", [], (2, -1, -1)),
        ("member", "select", "reports", ["reporters"], (1, 102, 1)),
    ]:
        assert check(memory, len(first), user, right, table, groups) == expected

    install(second)  # Deliberately reuse exactly the same base address.
    assert check(memory, len(second), "alice", "select") == (2, -1, -1)
    assert check(memory, len(second), "bob", "select") == (1, 101, 1)
    assert check(memory, len(second), "alice", "select", peer=0)[0] == 0
    assert check(memory, len(second) - 1, "bob", "select")[0] == 0
    corrupt = bytearray(first)
    corrupt[32] = 0xff  # Invalid root CBOR item under a different generation identifier.
    install(bytes(corrupt))
    assert check(memory, len(first), "alice", "select")[0] == 0
    install(first)
    assert check(memory, len(first), "alice", "select") == (1, 101, 1)
    print("PASS compiled image relocation, same-address replacement, SQL group and deny decisions, bad input recovery")


if __name__ == "__main__":
    main()
