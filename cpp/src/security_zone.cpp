#include "ranger/security_zone.hpp"
#include "ranger/java_text.hpp"
#include "ranger/java_hash_order.hpp"
#include "ranger/table_names.hpp"

#include <algorithm>
#include <stdexcept>
#include <set>
#include <nlohmann/json.hpp>

namespace ranger {

using nlohmann::json;

namespace {
std::u16string_view zonePrefix(std::string_view utf8, bool ignoreCase, std::array<char16_t, 63>& buffer) {
    const auto text = utf16FromUtf8(utf8, buffer.data(), buffer.size());
    if (ignoreCase)
        std::transform(text.begin(), text.end(), buffer.begin(), java_text::lowerChar);
    return text;
}
}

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
                Selector compiled{name, std::move(*resource), {}, {}, {}};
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
        auto resources = s.resources.freeze(&matcher_);
        // The trie normalizes UTF-16 code units with Java lowerChar, which
        // differs from equalsIgnoreCase. Reuse an emitted selector slot when
        // it supplies the same normalized prefix, including for mixed lists.
        std::map<std::u16string,std::size_t,std::less<>> tableSlots;
        const auto table = matcher_.fields_.find("table");
        const bool ignoreCase = table != matcher_.fields_.end() && table->second.ignoreCase;
        std::array<char16_t, 63> scratch;
        for (const auto& set : resources.at("sets")) {
            if (!set.contains("table") || !set.at("table").contains("tableRanges")) continue;
            const auto& output = *TableNameScope::writer_->output_;
            for (const auto& range : set.at("table").at("tableRanges")) {
                const auto first = range.at(1).get<std::size_t>(), count = range.at(2).get<std::size_t>();
                for (std::size_t i = first; i - first < count; ++i)
                    tableSlots.emplace(zonePrefix(output.at(i).data(), ignoreCase, scratch), i);
            }
        }
        auto prefixes = json::object();
        auto ranges = json::array();
        for (const auto& [key, entries] : s.prefixes) {
            auto& out = prefixes[key] = json::array();
            const auto append = [&](std::u16string_view text, bool subtree) {
                auto slot = key == "table" ? tableSlots.find(text) : tableSlots.end();
                if (slot == tableSlots.end()) {
                    out.push_back(json::array({fromJavaString(text), subtree}));
                } else if (!ranges.empty() && ranges.back().at(2) == subtree &&
                           ranges.back().at(0).get<std::size_t>() + ranges.back().at(1).get<std::size_t>() == slot->second) {
                    auto& count = ranges.back().at(1);
                    count = count.get<std::size_t>() + 1;
                } else ranges.push_back(json::array({slot->second, 1, subtree}));
            };
            for (const auto& entry : entries) append(entry.text, entry.subtree);
            if (key == "table") {
                for (const auto& range : s.tablePrefixes) {
                    CompiledResources::validateRange(range.first, range.count);
                    for (std::size_t i = 0; i < range.count; ++i)
                        append(zonePrefix(CompiledResources::tableName(range.first + i), ignoreCase, scratch), range.subtree);
                }
            }
        }
        json encoded{{"zone", s.zone}, {"leaf", s.leaf}, {"resources", std::move(resources)}, {"prefixes", std::move(prefixes)}};
        if (!ranges.empty()) encoded["tablePrefixRanges"] = std::move(ranges);
        selectors.push_back(std::move(encoded));
    }
    return {{"matcher", matcher_.freeze()}, {"selectors", selectors}, {"names", names_}};
}

RangerSecurityZoneMatcher RangerSecurityZoneMatcher::thaw(const json& raw) {
    RangerSecurityZoneMatcher result(RangerPolicyResourceMatcher::thaw(raw.at("matcher")));
    raw.at("names").get_to(result.names_);
    for (const auto& spec : raw.at("selectors")) {
        Selector selector{spec.at("zone").get<std::string>(), CompiledResources::thaw(spec.at("resources")),
                          spec.at("leaf").get<std::string>(), {}, {}};
        for (const auto& [key, entries] : spec.at("prefixes").items()) {
            auto& local = selector.prefixes[key];
            for (const auto& entry : entries)
                local.push_back({javaString(entry.at(0).get_ref<const std::string&>()), entry.at(1).get<bool>()});
        }
        if (const auto ranges = spec.find("tablePrefixRanges"); ranges != spec.end()) {
            if (!selector.prefixes.count("table") || !ranges->is_array()) throw std::invalid_argument("invalid zone table prefixes");
            for (const auto& r : *ranges) {
                if (!r.is_array() || r.size() != 3) throw std::invalid_argument("invalid zone table prefix range");
                TablePrefixes range{CompiledResources::tableIndex(r.at(0)), CompiledResources::tableIndex(r.at(1)), r.at(2).get<bool>()};
                CompiledResources::validateRange(range.first, range.count);
                selector.tablePrefixes.push_back(range);
            }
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
            if (std::any_of(entries->second.begin(),entries->second.end(),[&](const auto& p) {
                return p.subtree ? text.compare(0,p.text.size(),p.text)==0 : text==p.text;
            })) return true;
            if (key == "table") {
                std::array<char16_t, 63> scratch;
                for (const auto& range : selector.tablePrefixes) {
                    CompiledResources::validateRange(range.first, range.count);
                    for (std::size_t i = 0; i < range.count; ++i) {
                        const auto prefix = zonePrefix(CompiledResources::tableName(range.first + i), def->second.ignoreCase, scratch);
                        if (range.subtree ? text.compare(0, prefix.size(), prefix) == 0 : text == prefix) return true;
                    }
                }
            }
            return false;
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
