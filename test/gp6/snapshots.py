"""Full Ranger Admin documents used by the native and GP6 refresh tests."""
import json
from pathlib import Path


ENDPOINTS = (
    ("plugins/secure/policies", "lastKnownVersion", "policyVersion"),
    ("roles/secure", "lastKnownRoleVersion", "roleVersion"),
    ("tags/secure", "lastKnownVersion", "tagVersion"),
    ("xusers/secure", "lastKnownUserStoreVersion", "userStoreVersion"),
)


def documents(service="gpdb_dev", version=1, service_def="greenplum"):
    root = Path(__file__).resolve().parents[1] / "pdp"
    policy = json.loads((root / "gp6/policies.json").read_text(encoding="utf-8"))
    policy.update(serviceName=service, policyVersion=version)
    policy["serviceDef"]["name"] = service_def
    item = policy["policies"][0]["policyItems"][0]
    del item["users"]
    item["roles"] = ["readers"]
    tag_policy = json.loads((root / "greenplum/greenplum_tags.json").read_text(encoding="utf-8"))["tagPolicies"]
    tag_policy["policies"] = [p for p in tag_policy["policies"] if p["id"] == 203]
    for access in tag_policy["serviceDef"]["accessTypes"]:
        access["name"] = access["name"].replace("greenplum:", service_def + ":")
    tag_policy["policies"][0]["denyPolicyItems"][0]["accesses"][0]["type"] = service_def + ":select"
    policy["tagPolicies"] = tag_policy
    roles = {"serviceName": service, "roleVersion": version + 1, "rangerRoles": [
        {"name": "readers", "roles": [{"name": "analysts"}]},
        {"name": "analysts", "groups": [{"name": "research"}]}]}
    tags = {"serviceName": service, "tagVersion": version + 2, "isDelta": False}
    # RangerUserStore has no serviceName. Deliberately differ from GP6 membership.
    users = {"userStoreVersion": version + 3, "userGroupMapping": {"alice": ["research"], "bob": ["reporters"]}}
    return [policy, roles, tags, users]


def hold_tag(service, version):
    return {"serviceName": service, "tagVersion": version, "isDelta": False,
            "tags": {"1": {"id": 1, "type": "HOLD"}},
            "serviceResources": [{"id": 2, "serviceName": service, "resourceElements": {
                "database": {"values": ["analytics"]}, "schema": {"values": ["public"]},
                "table": {"values": ["orders"]}}}],
            "resourceToTagIds": {"2": [1]}}
