#include "ranger/security_zone.hpp"
#include "ranger/java_text.hpp"
#include "ranger/java_hash_order.hpp"

#include <algorithm>
#include <stdexcept>
#include <set>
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
                Selector compiled{name, std::move(*resource), {}, {}};
                std::set<std::string> parents;
                for (const auto& [key, values] : selector.items()) {
                    const auto& def = matcher_.fields_.at(key);
                    parents.insert(def.parent);
                    std::u16string special;
                    if (def.wildcard) special = u"*?";
                    if (def.replaceTokens) { special += def.start; special += def.end; special += def.escape; }
                    if (def.expressions) special += u'$';
                    auto& prefixes = compiled.prefixes[key];
                    for (const auto& value : values) {
                        auto text = javaString(value.get<std::string>());
                        auto stop = text.find_first_of(special);
                        const bool subtree = stop != text.npos || text.empty() || recursive[key];
                        if (stop != text.npos) text.resize(stop);
                        if (def.ignoreCase) std::transform(text.begin(),text.end(),text.begin(),java_text::lowerChar);
                        prefixes.push_back({std::move(text),subtree});
                    }
                    if (prefixes.empty()) prefixes.push_back({{},true});
                }
                for (const auto& [key, values] : selector.items())
                    if (!parents.count(key)) compiled.leaf = key;
                selectors_.push_back(std::move(compiled));
            }
        }
    }
    javaHashSetOrder(names_);
}

json RangerSecurityZoneMatcher::freeze() const {
    auto selectors = json::array();
    for (const auto& s : selectors_) {
        auto prefixes = json::object();
        for (const auto& [key, entries] : s.prefixes) {
            auto& out = prefixes[key] = json::array();
            for (const auto& entry : entries) out.push_back(json::array({fromJavaString(entry.text), entry.subtree}));
        }
        selectors.push_back({{"zone", s.zone}, {"leaf", s.leaf}, {"resources", s.resources.freeze()}, {"prefixes", prefixes}});
    }
    return {{"matcher", matcher_.freeze()}, {"selectors", selectors}, {"names", names_}};
}

RangerSecurityZoneMatcher RangerSecurityZoneMatcher::thaw(const json& raw) {
    RangerSecurityZoneMatcher result(RangerPolicyResourceMatcher::thaw(raw.at("matcher")));
    raw.at("names").get_to(result.names_);
    for (const auto& spec : raw.at("selectors")) {
        Selector selector{spec.at("zone").get<std::string>(), CompiledResources::thaw(spec.at("resources")),
                          spec.at("leaf").get<std::string>(), {}};
        for (const auto& [key, entries] : spec.at("prefixes").items()) {
            for (const auto& entry : entries)
                selector.prefixes[key].push_back({javaString(entry.at(0).get_ref<const std::string&>()), entry.at(1).get<bool>()});
        }
        result.selectors_.push_back(std::move(selector));
    }
    return result;
}

// RangerResourceTrie indexes a literal prefix up to the first wildcard/token.
// The retriever intersects potential matches for all supplied dimensions before
// RangerSecurityZoneMatcher tests the full policy pattern.
bool RangerSecurityZoneMatcher::candidate(const Selector& selector, const json& elements) const {
    for (const auto& [key,value] : elements.items()) {
        auto def = matcher_.fields_.find(key);
        if (def == matcher_.fields_.end()) return false;
        const auto entries = selector.prefixes.find(key);
        if (entries == selector.prefixes.end()) {
            std::string ancestor = def->second.parent;
            while (!ancestor.empty() && ancestor != selector.leaf) ancestor = matcher_.fields_.at(ancestor).parent;
            if (ancestor.empty()) return false;
            continue;
        }
        const auto matches = [&](const json& val) {
            if (!val.is_string()) return false;
            auto text = javaString(val.get_ref<const std::string&>());
            if (def->second.ignoreCase) std::transform(text.begin(),text.end(),text.begin(),java_text::lowerChar);
            return std::any_of(entries->second.begin(),entries->second.end(),[&](const auto& p) {
                return p.subtree ? text.compare(0,p.text.size(),p.text)==0 : text==p.text;
            });
        };
        if (!(value.is_array() ? std::any_of(value.begin(),value.end(),matches) : matches(value))) return false;
    }
    return !elements.empty();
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
        const bool possible = candidate(selector,resource.at("elements"));
        if (possible) ++candidates;
        if (!possible && !selector.resources.usesJavaScript) continue;
        const auto relation = matcher_.matchServiceResource(selector.resources, probe);
        if (relation == ServiceResourceMatch::none) continue;
        if (selector.resources.usesJavaScript) {
            plan.scriptSelector = true;
            continue;
        }
        if (relation == ServiceResourceMatch::descendant) add("");
        add(selector.zone);
    }
    javaHashSetOrder(plan.matched, candidates);
    plan.hasCandidates = candidates != 0;
    if (plan.matched.empty() || (!any && plan.matched.size() > 1)) plan.primary.emplace_back("");
    else plan.primary = plan.matched;
    if (empty && any) plan.fallback = names_;
    return plan;
}

} // namespace ranger
