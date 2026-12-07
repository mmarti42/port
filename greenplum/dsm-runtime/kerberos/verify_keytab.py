"""Exercise the GP6 publisher against Apache Ranger Admin with a disposable MIT realm."""
from contextlib import contextmanager
import os
from pathlib import Path
import socket
import time
import urllib.error
import urllib.request

from ranger_lab import API, SERVICE, Ranger
from verify import Session, blocked_readers, installed, report, unchanged, wait_status


@contextmanager
def temporary_setting(control, name, value):
    directory = Path(control.query("SHOW data_directory")).resolve()
    conf = (directory / control.query("SHOW config_file")).resolve()
    assert conf == directory / "postgresql.conf"
    line = f"\n{name} = '{value}'  # Kerberos lab only\n".encode()
    with conf.open("r+b") as output:
        assert line not in output.read()
        start = output.tell()
        output.write(line)
        output.flush()
        try:
            assert control.query("SELECT pg_reload_conf()") == "t"
            yield
        finally:
            output.seek(start)
            assert output.read() == line, "coordinator configuration changed concurrently"
            output.truncate(start)
            output.flush()
            assert control.query("SELECT pg_reload_conf()") == "t"


def prepare_ranger():
    admin = Ranger()
    url = admin.base + "/service/plugins/secure/policies/download/" + SERVICE
    try:
        with urllib.request.urlopen(url, timeout=10):
            raise AssertionError("policy download accepted an anonymous client")
    except urllib.error.HTTPError as error:
        assert error.code == 401 and error.headers.get("WWW-Authenticate") == "Negotiate", error
        report("keytab_anonymous_challenge", http_status=error.code, scheme="Negotiate")
    admin.prepare()
    service, _ = admin.request(API + "/service/name/" + SERVICE)
    if service["configs"].get("policy.download.auth.users") != "admin,gp-publisher":
        service["configs"]["policy.download.auth.users"] = "admin,gp-publisher"
        admin.request(API + "/service/" + str(service["id"]), "PUT", service)
    for name in ("gp-publisher", "gp-untrusted"):
        admin.ensure("/service/xusers/users/userName/" + name, "/service/xusers/users/external", {"name": name})
    return admin


def check_failure(control, reader, policy, setting, value, http_status):
    before = installed(control, policy)
    with temporary_setting(control, "sdp_authz." + setting, value):
        state = wait_status(control, setting, lambda s: s["refresh_blocked"] and
                            s["refresh_errors"] > before["refresh_errors"] and s["last_http_status"] == http_status)
        assert state["last_error"] and state["generation"] == before["generation"], state
        denied = blocked_readers(reader)
    recovered = installed(control, policy)
    assert recovered["worker_pid"] == before["worker_pid"] and recovered["handle"] != before["handle"], recovered
    access = reader.check(policy)
    report("keytab_" + setting, http_status=state["last_http_status"], cause=state["last_error"],
           backend=reader.pid, denied={name: details["sqlstate"] for name, details in denied.items()},
           recovered=access["select"], version=policy["version"])


def run():
    assert socket.gethostname() == "gp-keytab" and os.environ["GP_DSM_RANGER_URL"] == "http://ranger.pdp.test:6080"
    admin = prepare_ranger()
    with Session() as control, Session() as reader:
        assert control.query("SHOW sdp_authz.ranger_auth") == "negotiate"
        assert control.query("SHOW sdp_authz.ranger_principal") == "gp-publisher@PDP.TEST"
        assert control.query("SHOW sdp_authz.ranger_keytab") == "/client-keys/plugin.keytab"
        policy = admin.policy(0, True)
        ready = installed(control, policy)
        report("keytab_initial_download", worker=ready["worker_pid"], version=policy["version"], access=reader.check(policy))
        unchanged(control, ready, reader, policy)
        check_failure(control, reader, policy, "ranger_principal", "gp-untrusted@PDP.TEST", 403)
        check_failure(control, reader, policy, "ranger_keytab", "/client-keys/missing.keytab", 0)

        # A fresh full download after the original 90-second TGT has expired
        # proves that the same running publisher obtained another service ticket.
        start = installed(control, policy)
        time.sleep(96)
        after = control.status()
        assert not after["refresh_blocked"] and after["refresh_errors"] == start["refresh_errors"], after
        assert after["worker_pid"] == start["worker_pid"] and after["not_modified"] > start["not_modified"], after
        updated = admin.policy(0, False)
        state = installed(control, updated)
        assert updated["version"] > policy["version"] and state["worker_pid"] == start["worker_pid"], state
        report("keytab_after_ticket_expiry", lifetime_seconds=90, elapsed_seconds=96, worker=state["worker_pid"],
               version=updated["version"], access=reader.check(updated))
        demo = admin.policy(0, True)
        installed(control, demo)
        report("keytab_restored_demo", version=demo["version"], access=reader.check(demo))


if __name__ == "__main__":
    run()
