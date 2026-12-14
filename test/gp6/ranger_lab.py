"""Prepare and change one Greenplum Ranger service in the dedicated Compose lab."""

import base64
import json
import os
import time
import urllib.error
import urllib.request


SERVICE = "gpdb_dev"
POLICY = "dsm-orders-access"
API = "/service/public/v2/api"


def growth_table(index):
    return f"dsm_growth_{index:08d}_financial_reporting_line_items_by_customer"


class Ranger:
    def __init__(self):
        self.base = os.environ["GP_DSM_RANGER_URL"].rstrip("/")
        credentials = os.environ["GP_DSM_RANGER_USER"] + ":" + os.environ["GP_DSM_RANGER_PASSWORD"]
        self.auth = "Basic " + base64.b64encode(credentials.encode()).decode()

    def request(self, path, method="GET", body=None, missing_ok=False):
        headers = {"Accept": "application/json", "Authorization": self.auth}
        data = None
        if body is not None:
            data = json.dumps(body, separators=(",", ":")).encode()
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(self.base + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=45) as response:
                data = response.read()
                return (json.loads(data) if data else None), len(data)
        except urllib.error.HTTPError as error:
            diagnostic = error.read(2048).decode(errors="replace")
            if missing_ok and (error.code == 404 or (error.code == 400 and "DATA_NOT_FOUND" in diagnostic)):
                return None, 0
            raise RuntimeError(f"Ranger {method} {path}: HTTP {error.code}, {diagnostic}") from error

    def ensure(self, lookup, create, body):
        document, _ = self.request(lookup, missing_ok=True)
        if document is None:
            document, _ = self.request(create, "POST", body)
            if document is None:
                document, _ = self.request(lookup)
        return document

    def prepare(self):
        resources = []
        for index, name in enumerate(("database", "schema", "table"), 1):
            entry = {"itemId": index, "name": name, "label": name, "type": "string",
                     "level": index * 10, "mandatory": True, "isValidLeaf": name == "table"}
            if resources:
                entry["parent"] = resources[-1]["name"]
            resources.append(entry)
        definition = self.ensure(API + "/servicedef/name/greenplum", API + "/servicedef/",
                                 {"name": "greenplum", "label": "Greenplum", "displayName": "Greenplum",
                                  "options": {"enableDenyAndExceptionsInPolicies": "true"},
                                  "resources": resources,
                                  "accessTypes": [{"itemId": i, "name": right, "label": right}
                                                  for i, right in enumerate(("select", "insert"), 1)]})
        assert [r["name"] for r in definition["resources"]] == ["database", "schema", "table"], definition["name"]
        self.ensure(API + "/service/name/" + SERVICE, API + "/service/",
                    {"name": SERVICE, "type": "greenplum", "isEnabled": True,
                     "configs": {"policy.download.auth.users": os.environ["GP_DSM_RANGER_USER"]}})
        self.ensure("/service/xusers/users/userName/alice", "/service/xusers/users/external", {"name": "alice"})

    def policy(self, extra_tables, allow):
        # Distinct table names fit in the GP6 identifier limit. Size changes
        # are real policy predicates, not descriptions or JSON padding.
        return self.table_policy(["orders"] + [growth_table(i) for i in range(extra_tables)], allow)

    def table_policy(self, tables, allow, audited=True):
        get_path = API + f"/service/{SERVICE}/policy/{POLICY}"
        old, _ = self.request(get_path, missing_ok=True)
        body = {"name": POLICY, "service": SERVICE, "policyType": 0, "isEnabled": True, "isAuditEnabled": audited,
                "resources": {"database": {"values": ["analytics"]}, "schema": {"values": ["public"]},
                              "table": {"values": tables}},
                "policyItems": [{"users": ["alice"], "accesses": [{"type": "select", "isAllowed": True}]}] if allow else [],
                "denyPolicyItems": [{"users": ["alice"], "accesses": [
                    {"type": right, "isAllowed": True} for right in (["insert"] if allow else ["select", "insert"])]}]}
        if old is None:
            obj, _ = self.request(API + "/policy/", "POST", body)
        else:
            body["id"] = old["id"]
            obj, _ = self.request(API + "/policy/" + str(old["id"]), "PUT", body)
        if obj is None:
            obj, _ = self.request(get_path)
        # Confirm Ranger has published the requested policy in its download
        # cache. An admin PUT response carries a policy version, while polling
        # needs the version of the entire ServicePolicies document.
        url = "/service/plugins/secure/policies/download/" + SERVICE + "?lastKnownVersion=-1&supportsPolicyDeltas=false"
        end = time.monotonic() + 40
        while time.monotonic() < end:
            snapshot, size = self.request(url)
            for policy in snapshot["policies"]:
                if (policy["id"] == obj["id"] and set(policy["resources"]["table"]["values"]) == set(tables)
                        and bool(policy.get("policyItems")) == allow and bool(policy.get("isAuditEnabled")) == audited):
                    return {"version": snapshot["policyVersion"], "id": policy["id"],
                            "download_bytes": size, "tables": len(tables), "allow": allow}
            time.sleep(0.1)
        raise RuntimeError("Ranger did not publish the updated test policy")
