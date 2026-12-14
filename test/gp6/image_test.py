"""C ABI checks for compiled DSM images using the native test interpreter."""
import ctypes as c
import copy
import json
import os
from pathlib import Path
import struct


class Result(c.Structure):
    _fields_ = [("policy_id", c.c_int64), ("policy_version", c.c_int64),
                ("decision", c.c_uint32), ("length", c.c_uint32), ("text", c.c_char * 16385)]


lib = c.CDLL(None)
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


def check(image, size, user, access, table="orders", groups=(), peer=None, context=None, reason=None):
    pid = os.getpid()
    request = json.dumps({"version": 1, "backendPid": pid, "statementId": 1000000, "checks": [{
        "user": user, "userGroups": groups, "accessType": access,
        **({"context": context} if context is not None else {}),
        "resource": {"elements": {"database": "analytics", "schema": "public", "table": table}}
    }]}).encode()
    result = Result()
    status = lib.gp_dsm_evaluate(image, size, request, len(request), peer if peer is not None else pid, c.byref(result))
    if status != 0:
        assert result.decision == 0 and result.length
    if reason is not None:
        assert status == 0 and result.text.decode() == reason, (status, result.text)
    return result.decision, result.policy_id, result.policy_version


PREFIX = struct.Struct("=IIQ16s")
HEADER = struct.Struct("=IIQ16sQ")
SLOT = 64


def sections(image):
    magic, version, cbor_size, _, count = HEADER.unpack_from(image)
    assert magic == 0x52445047 and version == 2
    boundary = HEADER.size + cbor_size
    assert len(image) == boundary + count * SLOT
    return image[HEADER.size:boundary], [image[i:i + SLOT] for i in range(boundary, len(image), SLOT)]


def table_rules(original):
    snapshot = copy.deepcopy(original)
    policy = snapshot["policies"][0]
    snapshot["policies"] = [policy]
    field = next(x for x in snapshot["serviceDef"]["resources"] if x["name"] == "table")
    field["matcherOptions"] = {"wildCard": "true", "ignoreCase": "false"}
    selector = policy["resources"]["table"]
    ascii63, ascii64 = "x" * 63, "x" * 63 + "a"
    russian63, russian64 = "я" * 31 + "z", "я" * 32
    with_nul = "ab\0cd"
    selector["values"] = [ascii63, ascii64, russian63, russian64, with_nul, "audit_*", "журнал"]
    blob = build(snapshot)
    ir, slots = sections(blob)
    for name in (ascii63, russian63, "журнал"):
        encoded = name.encode("utf-8")
        assert encoded.ljust(SLOT, b"\0") in slots
    assert len(russian63.encode()) == 63 and len(russian64.encode()) == 64
    for name in (ascii64, russian64, with_nul):
        assert name.encode() in ir, name
    for table in (ascii63, ascii64, russian63, russian64, with_nul, "audit_2025", "журнал"):
        assert check(blob, len(blob), "alice", "select", table) == (1, 101, 1), table
    for table in (ascii63 + "b", russian64 + "q", "ab", "audit", "ЖУРНАЛ"):
        assert check(blob, len(blob), "alice", "select", table)[0] == 2, table
    selector["values"] = ["payroll_*", "архив"]
    selector["isExcludes"] = True
    excluded = build(snapshot)
    for table, expected in (("payroll_q1", 2), ("архив", 2), ("orders", 1)):
        assert check(excluded, len(excluded), "alice", "select", table)[0] == expected, table

    # A legacy header and an ordinary inline pattern exercise v1 reads. The
    # oversized pattern can only be represented inline, including in v2.
    selector["values"] = [ascii64]
    selector["isExcludes"] = False
    inline = build(snapshot)
    ir, slots = sections(inline)
    assert not slots
    legacy = PREFIX.pack(0x52445047, 1, len(ir), os.urandom(16)) + ir
    assert check(legacy, len(legacy), "alice", "select", ascii64) == (1, 101, 1)


def numeric_token(original):
    # Only the standalone request API can supply a custom token like tenant.
    snapshot = copy.deepcopy(original)
    snapshot["policies"] = snapshot["policies"][:1]
    snapshot["policies"][0]["resources"]["table"]["values"] = ["orders_{tenant}"]
    field = next(x for x in snapshot["serviceDef"]["resources"] if x["name"] == "table")
    field["matcherOptions"] = {"replaceTokens": "true"}
    image = build(snapshot)
    for tenant, match, miss in [("123.0", "orders_123.0", "orders_123"), ("123", "orders_123", "orders_123.0")]:
        ctx = {"token:tenant": tenant, "sdp.seg_id": 1, "token:unused": {"nested": [1.5]}}
        assert check(image, len(image), "alice", "select", match, context=ctx)[:2] == (1, 101)
        assert check(image, len(image), "alice", "select", miss, context=ctx)[0] == 2
    reason = "Numeric resource tokens are not supported"
    for tenant in (123, 123.0, -0.0, 0.1, 1e23, [1.5], {"nested": ["value", 7]}):
        assert check(image, len(image), "alice", "select", "orders_123.0",
                     context={"token:tenant": tenant}, reason=reason) == (2, -1, -1)

    # Skipping an unsupported deny rule would leave a separate grant in effect.
    grant = copy.deepcopy(snapshot["policies"][0])
    grant["id"] = 102
    grant["resources"]["table"]["values"] = ["orders_123.0"]
    block = snapshot["policies"][0]
    block["denyPolicyItems"] = block.pop("policyItems")
    snapshot["policies"].append(grant)
    image = build(snapshot)
    assert check(image, len(image), "alice", "select", "orders_123.0",
                 context={"token:tenant": "other"})[:2] == (1, 102)
    assert check(image, len(image), "alice", "select", "orders_123.0",
                 context={"token:tenant": 123}, reason=reason) == (2, -1, -1)


def table_list_resize(original):
    snapshot = copy.deepcopy(original)
    policy = snapshot["policies"][0]
    snapshot["policies"] = [policy]
    sizes = []
    for extra in (0, 5000, 0):
        names = ["orders"] + [f"native_dsm_{i:05d}" for i in range(extra)]
        policy["resources"]["table"]["values"] = names
        snapshot["policyVersion"] += 1
        image = build(snapshot)
        sizes.append(len(image))
        _, slots = sections(image)
        assert len(slots) == len(names)
        assert {slot.rstrip(b"\0").decode() for slot in slots} == set(names)
        assert check(image, len(image), "alice", "select", "orders")[0] == 1
        assert check(image, len(image), "alice", "select", "native_dsm_04999")[0] == (1 if extra else 2)
    assert sizes[1] > max(sizes[0], sizes[2]), sizes
    print("PASS 1 -> 5001 -> 1 table names, image sizes:", sizes)


def audit_and_zone_storage(original):
    snapshot = copy.deepcopy(original)
    audit_table, zone_table = "audit_filter_table_literal", "zone_boundary_table_literal"
    audit_resources = {"database": {"values": ["analytics"]}, "schema": {"values": ["public"]},
                       "table": {"values": [audit_table]}}
    snapshot["serviceConfig"] = {"ranger.plugin.audit.filters": json.dumps([
        {"resources": audit_resources, "isAudited": False}])}
    zone_policy = copy.deepcopy(snapshot["policies"][0])
    zone_policy.update(id=320, zoneName="special")
    zone_policy["resources"]["table"]["values"] = ["*"]
    zone_boundary = {"database": ["analytics"], "schema": ["public"], "table": [zone_table]}
    snapshot["securityZones"] = {"special": {"zoneName": "special", "resources": [zone_boundary],
                                            "policies": [zone_policy]}}
    image = build(snapshot)
    ir, slots = sections(image)
    # These names occur only in the audit filter and the zone descriptor.
    # Check that the ordinary CBOR part holds indexes even for the zone
    # prefix used to find candidates before evaluating its wildcard policy.
    for name in (audit_table.encode(), zone_table.encode()):
        assert name not in ir, name
        assert name.ljust(SLOT, b"\0") in slots, name
    assert check(image, len(image), "alice", "select", zone_table) == (1, 320, 1)
    assert check(image, len(image), "alice", "select", audit_table) == (2, -1, -1)
    assert check(image, len(image), "alice", "select", "orders") == (1, 101, 1)


def damaged_images(good):
    ir, slots = sections(good)
    bad = []
    for offset, fmt, value in [(0, "=I", 0), (4, "=I", 9),
                               (8, "=Q", (1 << 64) - 1), (32, "=Q", (1 << 64) - 1)]:
        image = bytearray(good)
        struct.pack_into(fmt, image, offset, value)
        bad.append(image)
    image = bytearray(good)
    image[HEADER.size] = 0xff
    bad.append(image)

    # CBOR of a selector's first table range: one [afterLocal, first, count]
    # triple with all three initial integers encoded in single bytes.
    marker = b"\x6btableRanges\x81\x83"
    first = HEADER.size + ir.index(marker) + len(marker)
    assert len(slots) < 23 and all(v < 24 for v in good[first:first + 3])
    for field, invalid in ((0, 23), (1, 23), (2, 0), (2, 23)):
        image = bytearray(good)
        image[first + field] = invalid
        bad.append(image)
    image = bytearray(good)
    start = HEADER.size + len(ir)
    image[start:] = b"x" * (len(slots) * SLOT)  # Force unterminated C strings.
    bad.append(image)
    for image in bad:
        image[16:32] = os.urandom(16)  # Require an independent materialization.
        assert check(bytes(image), len(image), "alice", "select")[0] == 0
    assert check(good, len(good), "alice", "select") == (1, 101, 1)
    # Keep the same identity and total byte count, but move the start of the
    # slot section into the policy bytecode. A cached engine must reject it.
    shifted = bytearray(good)
    struct.pack_into("=Q", shifted, 8, len(ir) - SLOT)
    struct.pack_into("=Q", shifted, 32, len(slots) + 1)
    assert check(bytes(shifted), len(shifted), "alice", "select")[0] == 0
    assert check(good, len(good), "alice", "select") == (1, 101, 1)


def main():
    fixture = Path(__file__).resolve().parents[1] / "pdp" / "gp6" / "policies.json"
    snapshot = json.loads(fixture.read_text(encoding="utf-8"))
    snapshot["policies"][0]["description"] = "description_present_only_in_the_raw_service_policies"
    first = build(snapshot)
    table_rules(snapshot)
    numeric_token(snapshot)
    table_list_resize(snapshot)
    audit_and_zone_storage(snapshot)
    damaged_images(first)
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

    # This second mapping holds the same UUID at a different address. Poison
    # the old slot bytes: a cached pointer into the previous mapping must fail.
    relocated = c.create_string_buffer(first)
    ir, slots = sections(first)
    assert slots and c.addressof(relocated) != c.addressof(memory)
    c.memset(c.addressof(memory) + HEADER.size + len(ir), 0xff, SLOT * len(slots))
    assert check(relocated, len(first), "alice", "select") == (1, 101, 1)

    install(second)  # Deliberately reuse exactly the same base address.
    assert check(memory, len(second), "alice", "select") == (2, -1, -1)
    assert check(memory, len(second), "bob", "select") == (1, 101, 1)
    assert check(memory, len(second), "alice", "select", peer=0)[0] == 0
    assert check(memory, len(second) - 1, "bob", "select")[0] == 0
    install(first)
    assert check(memory, len(first), "alice", "select") == (1, 101, 1)
    print("PASS v2 table slots in access, audit and zones, UTF-8 limits and fallback, wildcard/excludes, v1 reading, "
          "relocation, same-address replacement, invalid ranges, bounds and recovery")


if __name__ == "__main__":
    main()
