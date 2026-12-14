"""Verify Ranger download, compiled DSM publication and SQL decisions on the dedicated GP6 lab."""

import concurrent.futures
from contextlib import contextmanager
import json
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import tempfile
import threading
import time

from ranger_lab import Ranger, growth_table


class Session:
    """Keep the same psql pipe, backend PID and statement results for an entire phase."""

    def __init__(self):
        env = {**os.environ, "PGHOST": "127.0.0.1", "PGPORT": "5432", "PGDATABASE": "analytics",
               "PGUSER": "gpadmin", "PGPASSWORD": os.environ["GREENPLUM_PASSWORD"],
               "PGCONNECT_TIMEOUT": "5", "PGOPTIONS": "-c statement_timeout=105000"}
        self.proc = subprocess.Popen(["psql", "-XqAt", "-v", "VERBOSITY=verbose", "-f", "-"], env=env,
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                     text=True, bufsize=1)
        self.pid = int(self.query("SELECT pg_backend_pid()"))

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.proc.stdin.close()
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        self.proc.stdout.close()

    def query(self, query, deny=False, expect_error=None):
        self.proc.stdin.write(query + ";\n\\echo _dsm_result_end_\n")
        self.proc.stdin.flush()
        lines = []
        for line in self.proc.stdout:
            line = line.rstrip("\n")
            if line == "_dsm_result_end_":
                break
            lines.append(line)
        else:
            raise RuntimeError(f"lost SQL connection during {query}: {lines}")
        result = "\n".join(lines)
        if deny or expect_error:
            expected = expect_error or "42501"
            assert "ERROR:" in result and expected + ":" in result, (query, result)
        else:
            assert "ERROR:" not in result and "FATAL:" not in result, (query, result)
        return result

    def status(self):
        return json.loads(self.query("SELECT gp_pdp_dsm_status()"))

    def blocked(self):
        self.query("SET ROLE alice")
        try:
            diagnostics = {}
            for action, statement in (("select", "SELECT count(*) FROM public.orders"),
                                      ("insert", "INSERT INTO public.orders VALUES (991,'denied')")):
                message = self.query(statement, expect_error="42501")
                detail = next((line for line in message.splitlines() if "Policy ID -1. Ranger policy refresh blocked:" in line), None)
                assert detail, (statement, message)
                diagnostics[action] = detail
        finally:
            self.query("RESET ROLE")
        assert self.pid == int(self.query("SELECT pg_backend_pid()"))
        return {"pid": self.pid, "sqlstate": "42501", **diagnostics}

    def check(self, policy):
        self.query("SET ROLE alice")
        try:
            select = self.query("SELECT count(*) FROM public.orders", deny=not policy["allow"])
            if policy["allow"]:
                assert select == "2", select
            else:
                assert f'Policy ID {policy["id"]}' in select, select
            insert = self.query("INSERT INTO public.orders VALUES (991,'denied')", deny=True)
            assert f'Policy ID {policy["id"]}' in insert, insert
        finally:
            self.query("RESET ROLE")
        status = self.status()
        assert self.pid == int(self.query("SELECT pg_backend_pid()")) == status["eval_pid"]
        assert self.pid != status["worker_pid"] and status["eval_count"] >= 2, status
        return {"pid": self.pid, "eval_pid": status["eval_pid"], "eval_count": status["eval_count"],
                "select": "PERMIT" if policy["allow"] else "DENY 42501", "insert": "DENY 42501"}


def wait_status(control, description, predicate, timeout=70):
    deadline = time.monotonic() + timeout
    while True:
        status = control.status()
        if predicate(status):
            return status
        if time.monotonic() >= deadline:
            raise AssertionError((description, status))
        time.sleep(0.06)


def installed(control, policy):
    return wait_status(control, "waiting for Ranger version " + str(policy["version"]),
                       lambda state: not state["refresh_blocked"] and state["version"] == policy["version"]
                       and state["bytes"] > 0)


def blocked_readers(reader):
    with Session() as fresh:
        assert fresh.pid != reader.pid
        return {"existing": reader.blocked(), "fresh": fresh.blocked()}


def verify_guc_registration(control):
    expected = {
        "service": ("postmaster", "string"),
        "ranger_url": ("postmaster", "string"),
        "ranger_auth": ("sighup", "string"),
        "ranger_user": ("sighup", "string"),
        "ranger_password": ("sighup", "string"),
        "ranger_principal": ("sighup", "string"),
        "ranger_keytab": ("sighup", "string"),
        "ranger_ca_file": ("sighup", "string"),
        "refresh_ms": ("sighup", "integer"),
        "ranger_timeout_ms": ("sighup", "integer"),
        "ranger_max_bytes": ("sighup", "integer"),
    }
    # GP6 accepts SET on unregistered two-part names as placeholders.
    # Inspect the registered settings, including metadata only for the password.
    rows = control.query("SELECT name, context, vartype FROM pg_settings "
                         "WHERE split_part(name, '.', 1) IN ('gp_pdp', 'sdp_authz')")
    registered = {}
    for row in rows.splitlines():
        name, context, vartype = row.split("|")
        registered[name] = (context, vartype)
    authz = {name.split(".")[1]: meta for name, meta in registered.items() if name.startswith("sdp_authz.")}
    assert authz == expected, authz
    legacy = {"gp_pdp." + suffix for suffix in expected} & registered.keys()
    assert not legacy, legacy
    assert control.query("SHOW sdp_authz.ranger_url") == os.environ["GP_DSM_RANGER_URL"]
    assert registered["gp_pdp.audit_enabled"] == ("sighup", "bool")
    restart = [f"sdp_authz.{name}" for name, (context, _) in expected.items() if context == "postmaster"]
    for name in restart:
        control.query(f"SET {name} TO DEFAULT", expect_error="55P02")
    control.query("SET sdp_authz.refresh_ms TO DEFAULT", expect_error="55P02")
    control.query("SET ROLE alice")
    try:
        assert control.query("SELECT count(*) FROM pg_settings WHERE name = 'sdp_authz.ranger_password'") == "0"
    finally:
        control.query("RESET ROLE")
    report("guc_registration", registered=len(authz), restart=restart, reload=len(authz) - len(restart))


def verify_kafka_free_build(control):
    module_dir = subprocess.check_output(["pg_config", "--pkglibdir"], text=True).strip()
    linkage = subprocess.check_output(["ldd", str(Path(module_dir) / "sdp_authz.so")], text=True)
    libraries = [Path(row.split()[0]).name for row in linkage.splitlines() if row.strip()]
    assert "not found" not in linkage and not any(lib.startswith(("librdkafka", "libkafka")) for lib in libraries), linkage
    assert control.query("SHOW gp_pdp.audit_enabled") == "off"
    control.query("CREATE FUNCTION pg_temp.probe_audit_config() RETURNS void "
                  "AS '$libdir/sdp_authz','probe_audit_config' LANGUAGE C EXECUTE ON MASTER")
    diagnostic = control.query("SELECT pg_temp.probe_audit_config()", expect_error="0A000")
    assert "Kafka audit support is not built into sdp_authz" in diagnostic, diagnostic
    report("kafka_free_build", linked_kafka_libraries=0, audit_enabled=False, enable_sqlstate="0A000")


def unchanged(control, state, reader, policy):
    updated = wait_status(control, "healthy HTTP 304", lambda s: not s["refresh_blocked"] and
                          s["last_http_status"] == 304 and s["not_modified"] > state["not_modified"])
    assert (updated["handle"], updated["generation"], updated["version"]) == (
        state["handle"], state["generation"], state["version"]), updated
    report("unchanged", version=updated["version"], status=updated["last_http_status"],
           handle=updated["handle"], generation=updated["generation"], access=reader.check(policy))


@contextmanager
def rejected_ranger_user(control):
    # GP6 reloads this GUC in its publisher. Append a single temporary
    # coordinator setting and remove exactly that suffix on all exit paths.
    assert socket.gethostname() == "gp-dsm" and control.query("SHOW sdp_authz.ranger_auth") == "basic"
    original_user = control.query("SHOW sdp_authz.ranger_user")
    data_dir = Path(control.query("SHOW data_directory")).resolve()
    conf = (data_dir / control.query("SHOW config_file")).resolve()
    assert conf == data_dir / "postgresql.conf", conf
    override = b"\nsdp_authz.ranger_user = 'dsm-verify-missing-user'  # temporary fail-closed test\n"
    with conf.open("r+b") as config:
        assert override not in config.read(), "temporary Ranger login already configured"
        mark = config.tell()
        try:
            config.write(override)
            config.flush()
            assert control.query("SHOW sdp_authz.ranger_user") == original_user
            assert control.query("SELECT pg_reload_conf()") == "t"
            yield
            assert control.query("SHOW sdp_authz.ranger_user") == "dsm-verify-missing-user"
        finally:
            config.seek(mark)
            suffix = config.read()
            if not suffix.startswith(override):
                raise RuntimeError("coordinator configuration changed at the test override")
            config.seek(mark)
            config.write(suffix[len(override):])
            config.truncate()
            config.flush()
            assert control.query("SELECT pg_reload_conf()") == "t"


def authentication_failure(control, reader, policy):
    before = installed(control, policy)
    original = reader.check(policy)
    assert policy["allow"]
    with rejected_ranger_user(control):
        failed = wait_status(control, "Ranger rejects temporary Basic login", lambda s: s["refresh_blocked"]
                             and s["refresh_errors"] > before["refresh_errors"] and s["last_http_status"] in (401, 403))
        assert (failed["handle"], failed["generation"], failed["version"]) == (
            before["handle"], before["generation"], before["version"]), failed
        blocked = blocked_readers(reader)
    # Ranger received no policy PUT in this test. Only a fresh full download
    # and publication of the same version can unblock the worker.
    after = installed(control, policy)
    assert after["worker_pid"] == before["worker_pid"] and after["handle"] != before["handle"], after
    assert after["generation"] == before["generation"] + 1 and not after["last_error"], after
    reaped(before["handle"])
    report("authentication_failure_same_version", version=policy["version"], http_error=failed["last_http_status"],
           generations=[before["generation"], after["generation"]], handles=[before["handle"], after["handle"]],
           original_access=original, blocked=blocked, recovered_access=reader.check(policy))


def report(event, **details):
    print(json.dumps({"case": event, **details}, sort_keys=True), flush=True)


def segment(handle):
    return Path(f"/dev/shm/PostgreSQL.{handle}")


def reaped(handle):
    deadline = time.monotonic() + 10
    while segment(handle).exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not segment(handle).exists(), ("old POSIX DSM was not reclaimed", handle)


def assert_mapping(state):
    length = segment(state["handle"]).stat().st_size
    assert length >= state["bytes"] > 0, (length, state)
    return length


def image_tables(state):
    image = segment(state["handle"]).read_bytes()
    header = struct.Struct("=IIQ16sQ")
    magic, version, cbor_bytes, _, count = header.unpack_from(image)
    assert (magic, version) == (0x52445047, 2)
    start = header.size + cbor_bytes
    assert start + count * 64 == state["bytes"] == len(image)
    names = set()
    for offset in range(start, len(image), 64):
        name, nul, padding = image[offset:offset + 64].partition(b"\0")
        assert name and nul and not any(padding)
        names.add(name.decode("utf-8"))
    return names, count, image[header.size:start]


def check_table_decisions(reader, expected):
    # Test relations disappear on rollback. A missing-policy DENY has ID -1,
    # whereas a matched DENY must identify the policy that blocked SELECT.
    reader.query("BEGIN")
    try:
        for name in expected:
            reader.query(f'CREATE TABLE public."{name}" (id integer) DISTRIBUTED BY (id)')
            reader.query(f'GRANT SELECT ON public."{name}" TO alice')
        reader.query("SET LOCAL ROLE alice")
        for name, decision in expected.items():
            if decision == "PERMIT":
                assert reader.query(f'SELECT count(*) FROM public."{name}"') == "0"
                continue
            reader.query("SAVEPOINT before_check")
            failure = reader.query(f'SELECT id FROM public."{name}"', deny=True)
            reader.query("ROLLBACK TO SAVEPOINT before_check")
            reader.query("RELEASE SAVEPOINT before_check")
            assert f"Policy ID {decision}" in failure, (name, failure)
    finally:
        reader.query("ROLLBACK")


def shared_table_names(reader, state, policy):
    names, count, cbor = image_tables(state)
    assert count == policy["tables"] and names == {"orders", *(growth_table(i) for i in range(count - 1))}
    assert b"dsm_growth_" not in cbor
    decisions = {growth_table(i): policy["id"] for i in (0, (count - 1) // 2, count - 2)}
    decisions[growth_table(count - 1)] = -1
    check_table_decisions(reader, decisions)
    report("shared_table_names", version=state["version"], count=count, slot_bytes=count * 64,
           cbor_bytes=len(cbor), backend_pid=reader.pid, denied_by_policy=decisions)


def unicode_and_patterns(ranger, control, reader):
    ascii_name = "a" * 63
    unicode_name = "я" * 31 + "z"
    glob, long_value = "dsm_glob_*", "b" * 64
    policy = ranger.table_policy([ascii_name, unicode_name, glob, long_value], True)
    names, count, cbor = image_tables(installed(control, policy))
    assert count == 2 and names == {ascii_name, unicode_name}
    assert glob.encode() in cbor and long_value.encode() in cbor
    # A 64-byte Ranger value must not authorize its 63-byte prefix in GP6.
    cases = {ascii_name: "PERMIT", unicode_name: "PERMIT", "dsm_glob_hit": "PERMIT",
             long_value[:-1]: -1, "dsm_other": -1}
    check_table_decisions(reader, cases)
    report("utf8_and_pattern_fallback", version=policy["version"], byte_lengths=sorted(
           len(name.encode()) for name in names), count=count, backend_pid=reader.pid, decisions=cases)


def cancelled_hold(control, policy):
    with Session() as sql:
        sql.query("SET statement_timeout = '150ms'")
        diagnostic = sql.query("SELECT gp_pdp_dsm_hold(9223372036854775807,30000)", expect_error="57014")
        sql.query("RESET statement_timeout")
        status = wait_status(control, "cancelled reader released its DSM pin",
                             lambda s: s["active_holds"] == 0 and s["version"] == policy["version"])
        report("cancelled_reader", version=status["version"], handle=status["handle"], active_holds=0,
               diagnostic=diagnostic, same_connection=sql.check(policy))


def stopped(pid):
    status = Path(f"/proc/{pid}/status").read_text().splitlines()
    return any(line.startswith("State:") and "(stopped)" in line for line in status)


def paused_publisher(control, state, policy):
    worker = state["worker_pid"]
    # Check the library and parent. The supplied PID was returned by this
    # coordinator's publisher, which remains in our isolated container.
    data_dir = Path(control.query("SHOW data_directory"))
    postmaster = int((data_dir / "postmaster.pid").read_text().splitlines()[0])
    target = Path(f"/proc/{worker}")
    assert f"PPid:\t{postmaster}" in (target / "status").read_text().splitlines()
    maps = (target / "maps").read_text()
    assert any(line.endswith("/sdp_authz.so") for line in maps.splitlines())
    assert all(name not in maps for name in ("/gp_pdp.so", "/libsdp_authz_test_core.so", "/api_probe.so"))
    assert not (data_dir / ".gp_pdp.sock").exists()
    # A worker could be stopped in the brief LWLock publication interval.
    # Bound its pause independently even if the foreground SQL stalls.
    watchdog = threading.Timer(8, os.kill, args=(worker, signal.SIGCONT))
    watchdog.start()
    try:
        os.kill(worker, signal.SIGSTOP)
        deadline = time.monotonic() + 5
        while not stopped(worker):
            assert time.monotonic() < deadline, "publisher did not stop"
            time.sleep(0.01)
        with Session() as fresh:
            fresh.query("SET statement_timeout = '4s'")
            access = fresh.check(policy)
            assert stopped(worker) and fresh.status()["version"] == state["version"]
    finally:
        os.kill(worker, signal.SIGCONT)
        watchdog.cancel()
        watchdog.join()
    resumed = wait_status(control, "publisher polling again after SIGCONT",
                          lambda s: s["worker_pid"] == worker and s["polls"] > state["polls"])
    report("fresh_backend_while_publisher_stopped", pid=worker, version=resumed["version"],
           access=access, signal="SIGSTOP/SIGCONT", evaluation_socket=False)


def no_space(ranger, control, reader, executor, small):
    before = installed(control, small)
    original = reader.check(small)
    assert small["allow"]
    filesystem = os.statvfs("/dev/shm")
    total = filesystem.f_frsize * filesystem.f_blocks
    available = filesystem.f_frsize * filesystem.f_bavail
    # This injection is specific to the lab's bounded container-private tmpfs.
    # Release the anonymous file even on failure. No existing object is removed.
    assert socket.gethostname() == "gp-dsm" and 8 * 1024**2 <= total <= 40 * 1024**2, total
    reserve = 64 * 1024
    assert available > reserve + 1024**2, available
    with Session() as holder:
        future = executor.submit(holder.query, f"SELECT gp_pdp_dsm_hold({small['version'] + 1},90000)")
        try:
            wait_status(control, "permit snapshot pinned before failed allocation", lambda s: s["active_holds"] == 1)
            with tempfile.TemporaryFile(dir="/dev/shm") as allocation:
                os.posix_fallocate(allocation.fileno(), 0, available - reserve)
                candidate = ranger.policy(5000, False)
                assert candidate["download_bytes"] < 1048576
                failed = wait_status(control, "real ENOSPC during larger DSM allocation", lambda s: s["refresh_blocked"]
                                     and s["refresh_errors"] > before["refresh_errors"]
                                     and "No space left on device" in s["last_error"])
                assert (failed["version"], failed["handle"], failed["generation"], failed["worker_pid"]) == (
                    before["version"], before["handle"], before["generation"], before["worker_pid"]), failed
                assert_mapping(failed)
                blocked = blocked_readers(reader)
                assert not future.done()
            # The worker must retry the exact same candidate with no Ranger PUT.
            after = installed(control, candidate)
            held = json.loads(future.result(timeout=100))
        finally:
            if not future.done():
                control.query(f"SELECT pg_cancel_backend({holder.pid})")
        assert held["pid"] == holder.pid and held["decision"] == "DENY", held
        assert held["policy_id"] == -1 and held["version"] == -1, held
        assert held["reason"].startswith("Ranger policy refresh blocked:"), held
    assert after["worker_pid"] == before["worker_pid"] and after["handle"] != before["handle"]
    assert after["generation"] == before["generation"] + 1 and after["bytes"] > reserve
    assert_mapping(after)
    reaped(before["handle"])
    report("dsm_enospc_retry", tmpfs_bytes=total, space_reserved_for_system=reserve,
           previous=before["version"], previous_handle=before["handle"], candidate=candidate["version"],
           failed_status=failed["last_http_status"], error=failed["last_error"], worker_pid=after["worker_pid"],
           original_access=original, blocked=blocked, invalidated_pinned_read=held,
           retried_version=after["version"], new_handle=after["handle"],
           new_bytes=after["bytes"], new_access=reader.check(candidate))
    return candidate


def transition(ranger, control, reader, executor, old, target_tables, allow):
    before = installed(control, old)
    old_mapped_bytes = assert_mapping(before)
    with Session() as holder:
        future = executor.submit(holder.query, f"SELECT gp_pdp_dsm_hold({old['version'] + 1},90000)")
        wait_status(control, "reader pinned old DSM", lambda state: state["active_holds"] >= 1)
        # A long reader of the previous revision must not prevent unrelated
        # SQL backends from checking policy or keep publication locked.
        original = reader.check(old)
        assert segment(before["handle"]).exists()
        new = ranger.policy(target_tables, allow)
        after = installed(control, new)
        held = json.loads(future.result(timeout=100))
        assert held["pid"] == holder.pid and held["handle"] == before["handle"], held
        assert held["version"] == old["version"] and held["policy_id"] == old["id"], held
        assert held["decision"] == ("PERMIT" if old["allow"] else "DENY"), held
    assert after["worker_pid"] == before["worker_pid"] and after["handle"] != before["handle"], (before, after)
    assert after["generation"] > before["generation"] and new["version"] > old["version"], (before, after)
    if target_tables + 1 > old["tables"]:
        assert after["bytes"] > before["bytes"], (before, after)
    else:
        assert after["bytes"] < before["bytes"], (before, after)
    new_mapped_bytes = assert_mapping(after)
    assert (new_mapped_bytes > old_mapped_bytes) == (new["tables"] > old["tables"])
    assert old_mapped_bytes != new_mapped_bytes
    same = reader.check(new)
    with Session() as fresh:
        first = fresh.check(new)
        assert first["pid"] != original["pid"] == same["pid"]
    reaped(before["handle"])
    report("publish", previous=old, next=new, sizes=[before["bytes"], after["bytes"]],
           posix_sizes=[old_mapped_bytes, new_mapped_bytes], handles=[before["handle"], after["handle"]],
           generations=[before["generation"], after["generation"]], worker_pid=after["worker_pid"],
           pinned_read=held, original_reader=original, same_reader=same, new_reader=first,
           previous_segment_unlinked=True)
    return new


def register_resource_probe(control):
    control.query("CREATE FUNCTION pg_temp.probe_resource(integer,integer,text,text,text,bigint DEFAULT NULL) "
                  "RETURNS boolean AS '$libdir/sdp_authz','probe_resource' "
                  "LANGUAGE C EXECUTE ON MASTER")


def verify_public_api(control, policy_id):
    for signature in ("boolean,boolean", "boolean,boolean,text"):
        control.query(f"CREATE FUNCTION pg_temp.api_probe({signature}) RETURNS boolean "
                      "AS '$libdir/sdp_authz','probe_check' LANGUAGE C STRICT EXECUTE ON MASTER")
    assert control.query("SELECT pg_temp.api_probe(true,false), pg_temp.api_probe(true,true)") == "t|t"
    assert control.query("SELECT pg_temp.api_probe(false,false)") == "f"
    denial = control.query("SELECT pg_temp.api_probe(false,true)", expect_error="42501")
    assert f"Policy ID {policy_id}" in denial, denial
    assert control.query("SELECT pg_temp.api_probe(true,false,'second_denied')") == "f"
    denial = control.query("SELECT pg_temp.api_probe(true,true,'second_denied')", expect_error="42501")
    assert f"Policy ID {policy_id}" in denial, denial
    assert control.query("SELECT pg_temp.api_probe(true,false,'executor_bob')") == "t"
    assert control.query("SELECT pg_temp.api_probe(true,false,'executor_alice')") == "f"
    assert control.query("SELECT pg_temp.api_probe(true,false,'combined')") == "f"
    register_resource_probe(control)
    # This Ranger service defines only table. Even a matching table permit
    # must not authorize SELECT on a view with the same name.
    view = control.query("SELECT pg_temp.probe_resource(2,1,'public','orders','alice'), "
                         "pg_temp.probe_resource(2,2,'public','orders','alice')")
    assert view == "f|f", view
    denial = control.query("SELECT pg_temp.api_probe(true,true,'view')", expect_error="42501")
    assert "Policy ID -1. Ranger service definition does not declare a view resource" in denial, denial
    assert control.query("SELECT pg_temp.api_probe(true,false,'epoch')") == "t"
    temp_schema = control.query("SELECT quote_ident(nspname) FROM pg_namespace WHERE oid = pg_my_temp_schema()")
    control.query(f"GRANT USAGE ON SCHEMA {temp_schema} TO alice, bob")
    for role, expected in (("alice", "t"), ("bob", "f")):
        control.query(f"SET ROLE {role}")
        try:
            assert control.query("SELECT pg_temp.api_probe(true,false,'session_role')") == expected
        finally:
            control.query("RESET ROLE")
    invalid = ["unknown_operation", "unknown_type", "unknown_role", "empty_resources", "no_type", "no_operation"]
    for scenario in invalid:
        control.query(f"SELECT pg_temp.api_probe(true,false,'{scenario}')", expect_error="22023")
    assert control.query("SELECT pg_temp.api_probe(true,false)") == "t"
    report("public_c_api", permit=True, deny=False, sqlstate="42501", policy=policy_id,
           second_resource="DENY", executor_is_metadata=True, combined="DENY", session_role_checked=True,
           epoch_timestamp_checked=True, invalid_input=invalid, invalid_sqlstate="22023")


def main():
    ranger = Ranger()
    with Session() as control, Session() as reader, concurrent.futures.ThreadPoolExecutor(1) as executor:
        verify_guc_registration(control)
        verify_kafka_free_build(control)
        assert control.query("SHOW dynamic_shared_memory_type") == "posix"
        probe = json.loads(control.query("SELECT gp_pdp_dsm_resize_probe(4096,1048576)"))
        assert [probe[key] for key in ("initial_bytes", "expanded_bytes", "final_bytes",
                                       "expanded_last_byte", "preserved")] == [4096, 1048576, 4096, 199, True], probe
        reaped(probe["handle"])
        report("native_dsm_resize", **probe)
        data_dir = Path(control.query("SHOW data_directory"))
        assert not (data_dir / ".gp_pdp.sock").exists()
        maximum = int(control.query("SHOW sdp_authz.ranger_max_bytes"))
        assert maximum == 1048576, ("run in the dedicated 1 MiB DSM test profile", maximum)
        assert control.query("SELECT has_table_privilege('alice','public.orders','INSERT')") == "t"
        cold = control.status()
        if cold["handle"] == 0:
            assert cold["refresh_blocked"], cold
            report("before_initial_publication", state=cold, blocked=blocked_readers(reader))
        ranger.prepare()
        initial = ranger.policy(0, True)
        state = installed(control, initial)
        report("baseline", database=control.query("SELECT version()"), snapshot=initial, state=state,
               mapped_bytes=assert_mapping(state), access=reader.check(initial), evaluation_socket=False)
        verify_public_api(control, initial["id"])
        reader.query("SET ROLE alice")
        try:
            denial = reader.query("SELECT count(*) FROM public.orders_view", expect_error="42501")
            assert "Ranger service definition does not declare a view resource" in denial, denial
        finally:
            reader.query("RESET ROLE")
        try:
            unchanged(control, state, reader, initial)
            authentication_failure(control, reader, initial)
            cancelled_hold(control, initial)
            large = transition(ranger, control, reader, executor, initial, 5000, False)
            state = installed(control, large)
            shared_table_names(reader, state, large)
            small = transition(ranger, control, reader, executor, large, 0, True)
            state = installed(control, small)

            # Use a valid larger policy from the real Admin. This response is
            # intentionally too large for this worker's configured 1 MiB limit.
            over = ranger.policy(20000, True)
            assert over["download_bytes"] > maximum and large["download_bytes"] < maximum, (large, over)
            failed = wait_status(control, "oversized policy rejected", lambda s: s["refresh_blocked"]
                                 and s["refresh_errors"] > state["refresh_errors"] and "ranger_max_bytes" in s["last_error"])
            assert (failed["version"], failed["handle"], failed["generation"]) == (
                state["version"], state["handle"], state["generation"]), failed
            blocked = blocked_readers(reader)
            final = ranger.policy(0, True)
            recovered = installed(control, final)
            assert recovered["handle"] != failed["handle"] and recovered["generation"] == failed["generation"] + 1
            reaped(failed["handle"])
            report("failed_refresh", rejected=over, limit=maximum, error=failed["last_error"],
                   kept_version=failed["version"], generation=failed["generation"], handle=failed["handle"],
                   blocked=blocked, recovered_version=recovered["version"], recovered_access=reader.check(final))
            assert not (data_dir / ".gp_pdp.sock").exists()
            paused_publisher(control, installed(control, final), final)
            retried = no_space(ranger, control, reader, executor, final)
            final = transition(ranger, control, reader, executor, retried, 0, True)
            unicode_and_patterns(ranger, control, reader)
            final = ranger.policy(0, True)
            installed(control, final)
            report("final", version=final["version"], access=reader.check(final))
        except BaseException:
            # Return the dedicated demo to its documented size and access rules
            # after partial progress as well as after a normal completed run.
            ranger.policy(0, True)
            raise


if __name__ == "__main__":
    main()
