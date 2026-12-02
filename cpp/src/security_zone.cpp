#include "ranger/security_zone.hpp"
#include "ranger/java_hash_order.hpp"

#include <algorithm>
#include <stdexcept>
#include <nlohmann/json.hpp>

namespace ranger {

using nlohmann::json;

RangerSecurityZoneMatcher::RangerSecurityZoneMatcher(const json& serviceDef, const json& zones,
                                                     const std::vector<std::string>& zoneOrder)
    : matcher_(serviceDef) {
    if (!zones.is_object()) throw std::invalid_argument("securityZones must be an object");
    std::map<std::string, bool> recursive;
    for (const auto& resource : serviceDef.at("resources")) {
        recursive[resource.at("name").get<std::string>()] = resource.value("recursiveSupported", false);
    }
    for (const auto& name : zoneOrder) {
        const auto& zone = zones.at(name);
        if (name.empty() || !zone.is_object()) throw std::invalid_argument("invalid security zone: " + name);
        names_.push_back(name);
        if (!zone.contains("resources") || zone.at("resources").is_null()) continue;
        if (!zone.at("resources").is_array()) throw std::invalid_argument("zone resources must be an array: " + name);
        for (const auto& selector : zone.at("resources")) {
            if (!selector.is_object()) throw std::invalid_argument("invalid zone resource: " + name);
            if (selector.empty()) continue;
            json fields = json::object();
            for (const auto& [key, values] : selector.items()) {
                fields[key] = {{"values", values}, {"isRecursive", recursive[key]}};
            }
            if (auto resource = matcher_.compileServiceResource(fields)) {
                selectors_.push_back({name, std::move(*resource)});
            }
        }
    }
    javaHashSetOrder(names_);
}

ZoneSelection RangerSecurityZoneMatcher::select(const json& request) const {
    ZoneSelection plan;
    const auto& resource = request.at("resource");
    const bool empty = resource.at("elements").empty();
    const auto access = request.value("accessType", std::string{});
    const bool any = access.empty() || access == "_any";
    // RangerSecurityZoneMatcher receives a resource, independent of the
    // requesting identity and its token context.
    const json probe{{"resource", resource}, {"accessType", "_any"}};
    std::size_t candidates = 0;
    const auto add = [&](const std::string& zone) {
        if (std::find(plan.matched.begin(), plan.matched.end(), zone) == plan.matched.end())
            plan.matched.push_back(zone);
    };
    for (const auto& selector : selectors_) {
        if (empty) {
            plan.scriptSelector |= selector.resources.usesJavaScript;
            continue;
        }
        const auto relation = matcher_.matchServiceResource(selector.resources, probe);
        if (relation == ServiceResourceMatch::none) continue;
        if (selector.resources.usesJavaScript) {
            plan.scriptSelector = true;
            continue;
        }
        ++candidates;
        if (relation == ServiceResourceMatch::descendant) add("");
        add(selector.zone);
    }
    javaHashSetOrder(plan.matched, candidates);
    if (plan.matched.empty() || (!any && plan.matched.size() > 1)) plan.primary.emplace_back("");
    else plan.primary = plan.matched;
    if (empty && any) plan.fallback = names_;
    return plan;
}

} // namespace ranger
