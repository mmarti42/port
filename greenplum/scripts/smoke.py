"""Isolated GP6 SQL assertions; changes only this Compose volume's test snapshot."""
import copy
import concurrent.futures
import json
import os
import signal
import stat
import subprocess
import threading
import time
from pathlib import Path

PSQL = ["psql", "-XqAt", "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose"]

def sql(text, state=None, message=None, detail=None):
    result = subprocess.run(PSQL + ["-c", text], text=True, capture_output=True, timeout=15)
    if state is None:
        assert result.returncode == 0, result.stderr
    else:
        assert result.returncode != 0 and state + ":" in result.stderr, result.stderr
        if message:
            assert message in result.stderr, result.stderr
        if detail:
            assert any(line.startswith("DETAIL:") and detail in line for line in result.stderr.splitlines()), result.stderr
    return result.stdout.strip()

def passed(name):
    print("PASS " + name, flush=True)

data_dir = sql("SHOW data_directory")
policy_path = os.path.join(data_dir, "gp_pdp.policies.json")
with open("/opt/gp-pdp/fixtures/policies.json") as source:
    baseline = json.load(source)
version = int(time.time() * 1000)

def install(document):
    global version
    version += 1
    document = copy.deepcopy(document)
    document["policyVersion"] = version
    temporary = policy_path + ".new"
    with open(temporary, "w") as target:
        json.dump(document, target)
    os.chmod(temporary, 0o600)
    os.replace(temporary, policy_path)
    time.sleep(0.6)
    sql("SELECT gp_pdp_pid()")

install(baseline)
assert stat.S_IMODE(os.stat(os.path.join(data_dir, ".gp_pdp.sock")).st_mode) == 0o600
assert "Greenplum Database 6.27.1" in sql("SELECT version()")
sql("ALTER DATABASE analytics SET optimizer=off")
assert sql("SET ROLE alice; SELECT count(*) FROM public.orders") == "2"
passed("SET ROLE alice SELECT allowed by Go PDP")
sql("SET ROLE alice; INSERT INTO public.orders VALUES(9,'denied')", "42501", "Go PDP denied")
sql("SET ROLE bob; SELECT * FROM public.orders", "42501", "Go PDP denied")
sql("SET ROLE alice; UPDATE public.orders SET customer='denied'", "42501", "Go PDP denied")
sql("SET ROLE alice; DELETE FROM public.orders", "42501", "Go PDP denied")
passed("native grants present, INSERT/UPDATE/DELETE and bob denied by Go PDP")

library = "/opt/gp-pdp/libgp_pdp_go.so"
postmaster = int((Path(data_dir) / "postmaster.pid").read_text().splitlines()[0])

def has_go_library(pid):
    return any(line.endswith(" " + library) for line in Path(f"/proc/{pid}/maps").read_text().splitlines())

def worker_threads(worker):
    tasks = list(Path(f"/proc/{worker}/task").iterdir())
    assert tasks
    for task in tasks:
        children = (task / "children").read_text().split()
        assert not children, (worker, children)
    return len(tasks)

def in_process_worker():
    worker = int(sql("SELECT gp_pdp_pid()"))
    proc = Path("/proc") / str(worker)
    assert f"PPid:\t{postmaster}" in (proc / "status").read_text().splitlines()
    assert (proc / "exe").resolve().name == "postgres"
    assert has_go_library(worker)
    assert not has_go_library(postmaster)
    return worker

worker = in_process_worker()
with subprocess.Popen(PSQL, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as backend:
    backend.stdin.write("SELECT pg_backend_pid();\n")
    backend.stdin.flush()
    backend_pid = int(backend.stdout.readline())
    try:
        assert not has_go_library(backend_pid)
    finally:
        backend.communicate("\\q\n", timeout=10)
passed(f"Go library mapped in postgres worker PID {worker}, absent in postmaster {postmaster} and SQL backend {backend_pid}; no children, {worker_threads(worker)} OS threads")

# Each psql invocation opens a distinct GP session. Release all clients together
# and check that both identities receive their own decision from the same worker.
clients = 8
gate = threading.Barrier(clients + 1, timeout=15)

def concurrent_select(index):
    gate.wait()
    if index % 2:
        sql("SET ROLE bob; SELECT count(*) FROM public.orders", "42501", "Go PDP denied")
    else:
        assert sql("SET ROLE alice; SELECT count(*) FROM public.orders") == "2"

with concurrent.futures.ThreadPoolExecutor(max_workers=clients) as pool:
    futures = [pool.submit(concurrent_select, index) for index in range(clients)]
    gate.wait()
    observed_threads = {worker_threads(worker)}
    while not all(job.done() for job in futures):
        observed_threads.add(worker_threads(worker))
        time.sleep(0.01)
    for job in futures:
        job.result()
assert in_process_worker() == worker
passed(f"{clients} concurrent SQL sessions, distinct permit/deny outcomes, same worker PID, no children, OS threads sampled {sorted(observed_threads)}")

scripted = copy.deepcopy(baseline)
scripted["serviceDef"]["policyConditions"] = [{"itemId": 1, "name": "expression",
    "evaluator": "org.apache.ranger.plugin.conditionevaluator.RangerScriptConditionEvaluator"}]
scripted["policies"][0]["conditions"] = [{"type": "expression", "values": ["true"]}]
install(scripted)
sql("SET ROLE alice; SELECT * FROM public.orders", "42501", "Go PDP denied", detail="JavaScript execution is disabled")
install(baseline)
passed("applicable JavaScript policy fails closed with SQLSTATE 42501 and the PDP reason in DETAIL")

sql("SET ROLE no_native_acl; SELECT * FROM public.orders", "42501", "permission denied")
passed("Ranger ALLOW does not bypass native SQL ACL")
assert sql("SET ROLE group_reader; SELECT count(*) FROM public.reports") == "1"
passed("Greenplum role membership passed as Ranger groups")
assert sql("SET ROLE alice; SELECT count(*) FROM public.orders_view") == "2"
sql("SET ROLE bob; SELECT * FROM public.orders_view", "42501", "Go PDP denied")
assert sql("SET ROLE alice; SELECT public.owner_count()") == "2"
sql("SET ROLE bob; SELECT public.owner_count()", "42501", "Go PDP denied")
passed("view/checkAsUser and SECURITY DEFINER retain selected session role for Ranger")
assert sql("SET ROLE alice; SELECT count(*) FROM public.orders a JOIN public.orders2 b ON a.id=b.id") == "1"
sql("SET ROLE alice; SELECT count(*) FROM public.orders a JOIN public.blocked b ON a.id=b.id", "42501", "Go PDP denied")
passed("all protected relations checked in one query")
assert sql("SET ROLE alice; SELECT count(*) FROM public.orders GROUP BY gp_segment_id")
passed("coordinator authorization protects a distributed segment query")
assert "Alice order" in sql("SET ROLE alice; COPY public.orders TO STDOUT")
sql("SET ROLE alice; COPY public.orders FROM STDIN", "42501", "Go PDP denied")
passed("COPY TO/FROM reaches permissions hook")

prepared = subprocess.Popen(PSQL, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
prepared.stdin.write("SET ROLE alice; PREPARE gp_p AS SELECT count(*) FROM public.orders; EXECUTE gp_p;\n\\echo FIRST_EXECUTION_DONE\n")
prepared.stdin.flush()
lines = []
while True:
    line = prepared.stdout.readline()
    assert line, "prepared session exited before first execution: " + "".join(lines)
    lines.append(line)
    if "FIRST_EXECUTION_DONE" in line:
        break
revoked = copy.deepcopy(baseline)
revoked["policies"][0]["policyItems"] = []
install(revoked)
output, _ = prepared.communicate("EXECUTE gp_p;\n", timeout=15)
assert prepared.returncode != 0 and "42501:" in output and "Go PDP denied" in output, output
passed("policy revocation blocks second execution of the same prepared statement")
install(baseline)
with open(policy_path + ".new", "w") as target:
    target.write("invalid snapshot")
os.replace(policy_path + ".new", policy_path)
time.sleep(0.6)
sql("SET ROLE alice; SELECT * FROM public.orders", "08006", "access blocked")
install(baseline)
assert sql("SET ROLE alice; SELECT count(*) FROM public.orders") == "2"
passed("invalid refresh fails closed; corrected snapshot recovers without restart")

os.kill(worker, signal.SIGSTOP)
try:
    sql("SET ROLE alice; SELECT * FROM public.orders", "08006", "access blocked")
finally:
    os.kill(worker, signal.SIGCONT)
time.sleep(0.2)
assert sql("SET ROLE alice; SELECT count(*) FROM public.orders") == "2"
passed("native worker timeout fails closed and recovery succeeds")

os.kill(worker, signal.SIGTERM)
expires = time.monotonic() + 10
while Path(f"/proc/{worker}").exists():
    assert time.monotonic() < expires, f"worker {worker} did not exit after SIGTERM"
    time.sleep(0.01)
sql("SET ROLE alice; SELECT * FROM public.orders", "08006", "access blocked")
expires = time.monotonic() + 30
while True:
    try:
        recovered_worker = in_process_worker()
        assert recovered_worker != worker
        assert sql("SET ROLE alice; SELECT count(*) FROM public.orders") == "2"
        break
    except (AssertionError, FileNotFoundError):
        if time.monotonic() >= expires:
            raise
        time.sleep(0.2)
sql("SET ROLE bob; SELECT * FROM public.orders", "42501", "Go PDP denied")
passed(f"SIGTERM blocks SQL during restart; replacement worker PID {recovered_worker} serves permit/deny, no children, {worker_threads(recovered_worker)} OS threads")

column_policy = copy.deepcopy(baseline)
column = {"name": "column", "parent": "table", "level": 40}
column_policy["serviceDef"]["resources"].append(column)
column_policy["serviceDef"]["dataMaskDef"]["resources"].append(column)
for policy in column_policy["policies"]:
    policy["resources"]["column"] = {"values": ["*"]}
mask = {"id": 301, "version": 1, "name": "customer must be masked", "policyType": 1,
        "resources": {"database": {"values": ["analytics"]}, "schema": {"values": ["public"]}, "table": {"values": ["orders"]}, "column": {"values": ["customer"]}},
        "dataMaskPolicyItems": [{"users": ["alice"], "accesses": [{"type": "select", "isAllowed": True}], "dataMaskInfo": {"dataMaskType": "CUSTOM", "valueExpr": "'redacted'"}}]}
column_policy["policies"].append(mask)
install(column_policy)
assert sql("SET ROLE alice; SELECT id FROM public.orders ORDER BY id") == "1\n2"
for query in ["SELECT customer FROM public.orders", "SELECT * FROM public.orders", "SELECT upper(customer) FROM public.orders", "SELECT id FROM public.orders WHERE customer='Alice order'", "SELECT a.id FROM public.orders a JOIN public.orders2 b ON a.customer=b.id::text"]:
    sql("SET ROLE alice; " + query, "0A000", "masking or row filtering")
passed("actual masked column is blocked in projection, star, expression, WHERE and JOIN")

filtered = copy.deepcopy(baseline)
filtered["policies"].append({"id": 401, "version": 1, "name": "row restriction", "policyType": 2,
    "resources": {"database": {"values": ["analytics"]}, "schema": {"values": ["public"]}, "table": {"values": ["orders"]}},
    "rowFilterPolicyItems": [{"users": ["alice"], "accesses": [{"type": "select", "isAllowed": True}], "rowFilterInfo": {"filterExpr": "id=1"}}]})
install(filtered)
assert sql("SET ROLE alice; SELECT id FROM public.orders") == "1"
assert sql("SET ROLE alice; SELECT count(*) FROM public.orders") == "1"
assert sql("SET ROLE alice; SELECT count(*) FROM public.orders a JOIN public.orders2 b ON a.id=b.id") == "1"
assert sql("SET ROLE alice; SELECT id FROM public.orders WHERE id=2") == ""
assert sql("SET ROLE alice; SELECT count(*) FROM public.orders_view") == "1"
assert sql("SET ROLE alice; SELECT public.owner_count()") == "1"
sql("SET optimizer=on; SET ROLE alice; SELECT id FROM public.orders", "0A000", "optimizer=off")
passed("row-filter changes actual rows, JOIN, aggregate, view and SECURITY DEFINER results")

def prepared_obligation_change(before, after, expected):
    install(before)
    connection = subprocess.Popen(PSQL, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
    connection.stdin.write("SET ROLE alice; PREPARE gp_filter AS SELECT string_agg(id::text,',' ORDER BY id) FROM public.orders; EXECUTE gp_filter;\n\\echo PLAN_READY\n")
    connection.stdin.flush()
    seen = []
    while True:
        line = connection.stdout.readline()
        assert line, "prepared obligation connection exited: " + "".join(seen)
        seen.append(line)
        if "PLAN_READY" in line:
            break
    assert expected in "".join(seen).splitlines(), seen
    install(after)
    output, _ = connection.communicate("EXECUTE gp_filter;\n", timeout=15)
    assert connection.returncode != 0 and "0A000:" in output and "replan required" in output, output

changed_filter = copy.deepcopy(filtered)
changed_filter["policies"][-1]["rowFilterPolicyItems"][0]["rowFilterInfo"]["filterExpr"] = "id=2"
prepared_obligation_change(baseline, filtered, "1,2")
prepared_obligation_change(filtered, changed_filter, "1")
prepared_obligation_change(filtered, baseline, "1")
install(changed_filter)
assert sql("SET ROLE alice; SELECT id FROM public.orders") == "2"
passed("prepared plans fail closed when a filter is added, changed or removed while ACCESS stays allowed")

def prepared_role_change(before_role, after_role, expected):
    connection = subprocess.Popen(PSQL, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
    connection.stdin.write("SET ROLE " + before_role + "; PREPARE gp_role AS SELECT string_agg(id::text,',' ORDER BY id) FROM public.orders; EXECUTE gp_role;\n\\echo ROLE_PLAN_READY\n")
    connection.stdin.flush()
    seen = []
    while True:
        line = connection.stdout.readline()
        assert line, "prepared role connection exited: " + "".join(seen)
        seen.append(line)
        if "ROLE_PLAN_READY" in line:
            break
    assert expected in "".join(seen).splitlines(), seen
    output, _ = connection.communicate("RESET ROLE; SET ROLE " + after_role + "; EXECUTE gp_role;\n", timeout=15)
    assert connection.returncode != 0 and "0A000:" in output and "replan required" in output, output

install(filtered)
prepared_role_change("view_owner", "alice", "1,2")
prepared_role_change("alice", "view_owner", "1")
passed("same-snapshot SET ROLE change rechecks actual obligations before executing a prepared plan")
install(baseline)
print("GP6 Go PDP SQL smoke passed", flush=True)
