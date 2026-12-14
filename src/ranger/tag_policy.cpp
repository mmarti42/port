#include "ranger/tag_policy.hpp"

#include <algorithm>
#include <set>
#include <stdexcept>

namespace ranger {
namespace {
using nlohmann::json;

const json& field(const json& object, const char* key) {
    static const json absent;
    const auto it = object.find(key);
    return it == object.end() ? absent : *it;
}

std::optional<std::string> componentName(const std::string& name, const std::string& component) {
    const auto colon = name.find(':');
    if (colon == std::string::npos) return name;
    if (name.substr(0, colon) != component) return {};
    return name.substr(colon + 1);
}

json projectAccessTypes(const json& source, const std::string& component) {
    json selected = json::array();
    for (auto type : source) {
        const auto name = componentName(type.at("name").get<std::string>(), component);
        if (!name) continue;
        type["name"] = *name;
        std::vector<std::string> grants;
        for (const auto& implied : field(type, "impliedGrants")) {
            const auto mapped = componentName(implied.get<std::string>(), component);
            if (mapped && std::find(grants.begin(), grants.end(), *mapped) == grants.end())
                grants.push_back(*mapped);
        }
        type["impliedGrants"] = grants;
        selected.push_back(std::move(type));
    }
    return selected;
}
} // namespace

nlohmann::json tagServiceDef(const json& definition, const std::string& component) {
    json result = definition;
    for (const auto& enricher : field(definition, "contextEnrichers")) {
        if (field(enricher, "enricher") != "org.apache.ranger.plugin.contextenricher.RangerTagEnricher")
            throw std::invalid_argument("unsupported tag service context enricher");
    }
    result.erase("contextEnrichers");
    for (auto key : {"accessTypes", "markerAccessTypes"})
        result[key] = projectAccessTypes(field(definition, key), component);
    for (auto key : {"dataMaskDef", "rowFilterDef"}) {
        if (field(definition, key).is_object())
            result[key]["accessTypes"] = projectAccessTypes(field(definition.at(key), "accessTypes"), component);
    }
    return result;
}

std::optional<json> componentTagPolicy(const json& source, const std::string& component) {
    json result = source;
    bool hasItems = false;
    for (auto key : {"policyItems", "denyPolicyItems", "allowExceptions", "denyExceptions",
                     "dataMaskPolicyItems", "rowFilterPolicyItems"}) {
        if (field(source, key).is_null()) continue;
        json selected = json::array();
        for (auto item : source.at(key)) {
            json accesses = json::array();
            for (auto access : field(item, "accesses")) {
                const auto type = componentName(access.at("type").get<std::string>(), component);
                if (!type) continue;
                access["type"] = *type;
                accesses.push_back(std::move(access));
            }
            if (accesses.empty() && !field(item, "accesses").empty() && field(item, "delegateAdmin") != true) continue;
            item["accesses"] = std::move(accesses);
            const auto& maskType = field(field(item, "dataMaskInfo"), "dataMaskType");
            if (!maskType.is_null()) {
                const auto name = componentName(maskType.get<std::string>(), component);
                if (!name) continue;
                item["dataMaskInfo"]["dataMaskType"] = *name;
            }
            selected.push_back(std::move(item));
        }
        hasItems = hasItems || !selected.empty();
        result[key] = std::move(selected);
    }
    if (!hasItems && field(source, "isAuditEnabled") == false) return {};
    return result;
}

json tagAccessRequest(const json& resourceRequest, const json& tag) {
    json request = resourceRequest;
    request.erase("clusterName");
    request.erase("clusterType");
    request.erase("resourceElementMatchingScopes");
    request["currentTag"] = tag;
    request["context"]["TAG_OBJECT"] = tag;
    request["context"]["RESOURCE"] = resourceRequest.at("resource");
    request["resource"] = {{"elements", {{"tag", tag.at("type")}}}};
    if (resourceRequest.at("resource").contains("ownerUser"))
        request["resource"]["ownerUser"] = resourceRequest.at("resource").at("ownerUser");
    return request;
}

int tagMatchRank(const json& tag) {
    const auto& scope = field(tag, "matchType");
    if (scope == "SELF" || scope.is_null() || scope == "") return 0;
    if (scope == "SELF_AND_ALL_DESCENDANTS") return 1;
    if (scope == "ANCESTOR") return 2;
    if (scope == "DESCENDANT") return 3;
    if (scope == "NONE") return 4;
    throw std::invalid_argument("invalid tag match type: " + scope.dump());
}

ResourceMatch tagMatchScope(const json& tag, bool includeDescendants) {
    const int rank = tagMatchRank(tag);
    if (rank <= 2) return ResourceMatch::self;
    return rank == 3 && includeDescendants ? ResourceMatch::descendant : ResourceMatch::none;
}
} // namespace ranger
