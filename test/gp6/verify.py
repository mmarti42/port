"""Reusable checks for the dedicated native GP6 test cluster."""

import json
import os
import subprocess
import time


class Session:
    """Keep the same psql pipe, backend PID and statement results for an entire phase."""

    def __init__(self):
        env = {**os.environ, "PGCONNECT_TIMEOUT": "5", "PGOPTIONS": "-c statement_timeout=105000"}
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


def wait_status(control, description, predicate, timeout=70):
    deadline = time.monotonic() + timeout
    while True:
        status = control.status()
        if predicate(status):
            return status
        if time.monotonic() >= deadline:
            raise AssertionError((description, status))
        time.sleep(0.06)


def verify_guc_registration(control):
    expected = {
        "service": ("postmaster", "string"),
        "service_def": ("postmaster", "string"),
        "ranger_url": ("postmaster", "string"),
        "ranger_auth": ("sighup", "string"),
        "ranger_user": ("sighup", "string"),
        "ranger_password": ("sighup", "string"),
        "ranger_principal": ("postmaster", "string"),
        "ranger_keytab": ("sighup", "string"),
        "ranger_ca_file": ("sighup", "string"),
        "ranger_roles": ("sighup", "bool"),
        "ranger_tags": ("sighup", "bool"),
        "ranger_userstore": ("sighup", "bool"),
        "group_source": ("sighup", "enum"),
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
    assert not any(name.startswith("gp_pdp.audit_") for name in registered), registered.keys()
    assert not any(name.startswith("audit_") for name in control.status())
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


def report(event, **details):
    print(json.dumps({"case": event, **details}, sort_keys=True), flush=True)


def register_resource_probe(control):
    control.query("CREATE OR REPLACE FUNCTION pg_temp.probe_resource(integer,integer,text,text,text,bigint DEFAULT NULL) "
                  "RETURNS boolean AS '$libdir/sdpgp-author1','probe_resource' "
                  "LANGUAGE C EXECUTE ON MASTER")


def verify_public_api(control, policy_id):
    for signature in ("boolean,boolean", "boolean,boolean,text"):
        control.query(f"CREATE FUNCTION pg_temp.api_probe({signature}) RETURNS boolean "
                      "AS '$libdir/sdpgp-author1','probe_check' LANGUAGE C STRICT EXECUTE ON MASTER")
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


def verify_resize(control):
    probe = json.loads(control.query("SELECT gp_pdp_dsm_resize_probe(4096,1048576)"))
    assert [probe[key] for key in ("initial_bytes", "expanded_bytes", "final_bytes",
                                   "expanded_last_byte", "preserved")] == [4096, 1048576, 4096, 199, True], probe
    report("native_dsm_resize", **probe)
