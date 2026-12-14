#include "ranger/tag_enricher.hpp"
#include "ranger/engine.hpp"
#include "ranger/java_hash_order.hpp"
#include "ranger/java_value.hpp"
#include "ranger/frozen.hpp"
#include "ranger/java_json.hpp"

#include <algorithm>
#include <charconv>
#include <set>
#include <stdexcept>

namespace ranger {
namespace {

using nlohmann::json;

const char* matchName(ServiceResourceMatch relation) {
    switch (relation) {
    case ServiceResourceMatch::ancestor: return "ANCESTOR";
    case ServiceResourceMatch::self: return "SELF";
    case ServiceResourceMatch::descendant: return "DESCENDANT";
    case ServiceResourceMatch::selfAndAllDescendants: return "SELF_AND_ALL_DESCENDANTS";
    default: throw std::logic_error("tag has no resource match");
    }
}

const json& fieldOr(const json& object, const char* field, const json& fallback) {
    const auto it = object.find(field);
    return it == object.end() || it->is_null() ? fallback : *it;
}

// AuthzAuditEvent.tags contains Jackson JSON *strings*. Preserve nested Gson
// map order and Double formatting before the policy compiler sorts JSON keys.
std::string jacksonString(std::string_view text) {
    static constexpr char hex[] = "0123456789ABCDEF";
    std::string out = "\"";
    for (unsigned char c : text) {
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\b': out += "\\b"; break;
        case '\t': out += "\\t"; break;
        case '\n': out += "\\n"; break;
        case '\f': out += "\\f"; break;
        case '\r': out += "\\r"; break;
        default:
            if (c < 0x20) { out += "\\u00"; out += hex[c >> 4]; out += hex[c & 15]; }
            else out += static_cast<char>(c);
        }
    }
    return out + '"';
}

std::string auditValue(const nlohmann::ordered_json& value, bool rehash = false) {
    if (value.is_string()) return jacksonString(value.get_ref<const std::string&>());
    if (value.is_number()) return javaValueString(json(value));
    if (!value.is_structured()) return value.dump();
    std::string out = value.is_object() ? "{" : "[";
    if (value.is_object()) {
        std::vector<std::string> keys;
        for (auto it = value.begin(); it != value.end(); ++it) keys.push_back(it.key());
        if (rehash) javaHashSetOrder(keys, keys.size());
        for (const auto& key : keys) {
            if (out.size() > 1) out += ',';
            out += jacksonString(key) + ':' + auditValue(value.at(key));
        }
    } else {
        for (const auto& member : value) {
            if (out.size() > 1) out += ',';
            out += auditValue(member);
        }
    }
    return out + (value.is_object() ? '}' : ']');
}

std::string tagAuditPrefix(const nlohmann::ordered_json& tag, bool dedup) {
    std::string out = "{";
    for (const auto* key : {"type", "attributes", "options"}) {
        const auto it = tag.find(key);
        if (it == tag.end() || it->is_null() || it->empty() || *it == "") continue;
        out += jacksonString(key) + ':' + auditValue(*it, dedup) + ',';
    }
    return out + "\"matchType\":\"";
}

} // namespace

RangerTagEnricher::RangerTagEnricher(const json& def, const json& document, const nlohmann::ordered_json* ordered,
                                     bool dedup) : matcher_(def) {
    const json none = json::object(), empty = json::array();
    if (!document.is_object()) throw std::invalid_argument("serviceTags must be an object");
    if (document.value("isDelta", false)) throw std::invalid_argument("a full ServiceTags snapshot is required");
    const auto& resources = fieldOr(document, "serviceResources", empty);
    if (!resources.is_array()) throw std::invalid_argument("serviceResources must be an array");
    if (resources.empty()) return;

    for (const auto& [key, raw] : fieldOr(document, "tags", none).items()) {
        std::int64_t id;
        const auto parsed = std::from_chars(key.data(), key.data() + key.size(), id);
        if (parsed.ec != std::errc{} || parsed.ptr != key.data() + key.size())
            throw std::invalid_argument("invalid tag id: " + key);
        Tag tag;
        tag.value = {{"type", raw.at("type")}, {"attributes", fieldOr(raw, "attributes", none)},
                     {"options", fieldOr(raw, "options", none)}};
        auto periods = fieldOr(raw, "validityPeriods", empty);
        const auto& options = tag.value.at("options");
        if (periods.empty() && options.contains("TAG_VALIDITY_PERIODS")) {
            const auto& encoded = options.at("TAG_VALIDITY_PERIODS");
            if (encoded.is_string() && encoded != "") periods = parseJavaJson(encoded.get_ref<const std::string&>());
        }
        if (!periods.is_array()) throw std::invalid_argument("tag validityPeriods must be an array");
        for (const auto& period : periods) tag.periods.emplace_back(period);
        tag.identity = dumpJavaJson(json::array({tag.value, periods}));
        tag.auditPrefix = ordered ? tagAuditPrefix(ordered->at("tags").at(key), dedup) : tagAuditPrefix(raw, dedup);
        tags_.emplace(id, std::move(tag));
    }
    const auto& bindings = fieldOr(document, "resourceToTagIds", none);
    for (const auto& resource : resources) {
        if (!resource.contains("id") || resource.at("id").is_null()) continue;
        auto selector = matcher_.compileServiceResource(fieldOr(resource, "resourceElements", none));
        if (!selector) continue;
        const auto key = std::to_string(resource.at("id").get<std::int64_t>());
        hasScriptSelector_ |= selector->usesJavaScript;
        Assignment assignment{std::move(*selector), {}};
        if (bindings.contains(key) && !bindings.at(key).is_null())
            assignment.tagIds = bindings.at(key).get<std::vector<std::int64_t>>();
        assignments_.push_back(std::move(assignment));
    }
}

json RangerTagEnricher::freeze() const {
    auto tags = json::array(), assignments = json::array();
    for (const auto& [id, tag] : tags_) {
        tags.push_back({{"id", id}, {"value", tag.value}, {"identity", tag.identity}, {"auditPrefix", tag.auditPrefix},
                        {"periods", frozen::list(tag.periods)}});
    }
    for (const auto& binding : assignments_)
        assignments.push_back({{"selector", binding.selector.freeze(&matcher_)}, {"ids", binding.tagIds}});
    return {{"matcher", matcher_.freeze()}, {"tags", tags}, {"assignments", assignments}, {"js", hasScriptSelector_}};
}

RangerTagEnricher RangerTagEnricher::thaw(const json& raw) {
    RangerTagEnricher result(RangerPolicyResourceMatcher::thaw(raw.at("matcher")));
    for (const auto& item : raw.at("tags")) {
        auto& tag = result.tags_[item.at("id").get<std::int64_t>()];
        tag.value = item.at("value");
        item.at("identity").get_to(tag.identity);
        const auto prefix = item.find("auditPrefix");
        tag.auditPrefix = prefix == item.end() ? tagAuditPrefix(tag.value, true) : prefix->get<std::string>();
        tag.periods = frozen::readList<RangerValidityScheduleEvaluator>(item.at("periods"));
    }
    for (const auto& item : raw.at("assignments")) {
        result.assignments_.push_back({CompiledResources::thaw(item.at("selector")),
                                       item.at("ids").get<std::vector<std::int64_t>>()});
    }
    raw.at("js").get_to(result.hasScriptSelector_);
    return result;
}

TagSelection RangerTagEnricher::enrich(const json& request, RangerAuditContext* audit) const {
    TagSelection result;
    std::set<std::pair<std::string, ServiceResourceMatch>> seen;
    const auto instant = requestTimeMillis(request);
    const auto applicable = [&](const Tag& tag) {
        return tag.periods.empty() || std::any_of(tag.periods.begin(), tag.periods.end(),
            [instant](const auto& period) { return period.isApplicable(instant); });
    };
    const auto add = [&](const Tag& tag, ServiceResourceMatch relation, bool active) {
        if (!seen.emplace(tag.identity, relation).second) return;
        if (audit && !audit->incompleteTags) {
            try { audit->tagStrings.push_back(tag.auditPrefix + matchName(relation) + "\"}"); }
            catch (const std::bad_alloc&) { audit->incompleteTags = true; }
            catch (const std::length_error&) { audit->incompleteTags = true; }
        }
        auto value = tag.value;
        value["matchType"] = matchName(relation);
        value["hasValidityPeriods"] = !tag.periods.empty();
        value["applicableAtAccessTime"] = active;
        result.tags.push_back(std::move(value));
    };
    const auto access = request.value("accessType", std::string{});
    const bool any = access.empty() || access == "_any";
    if (any && request.at("resource").at("elements").empty()) {
        result.scriptSelector = hasScriptSelector_;
        for (const auto& [id, tag] : tags_) add(tag, ServiceResourceMatch::descendant, applicable(tag));
        return result;
    }
    const bool includeChildren = any || request.value("resourceMatchingScope", std::string{}) == "SELF_OR_DESCENDANTS";
    for (const auto& assignment : assignments_) {
        const auto relation = matcher_.matchServiceResource(assignment.selector, request);
        if (relation == ServiceResourceMatch::none || (relation == ServiceResourceMatch::descendant && !includeChildren)) continue;
        if (assignment.selector.usesJavaScript) {
            result.scriptSelector = true;
            continue;
        }
        for (const auto id : assignment.tagIds) {
            const auto it = tags_.find(id);
            if (it == tags_.end()) continue;
            const auto& tag = it->second;
            if (applicable(tag)) add(tag, relation, true);
        }
    }
    return result;
}

} // namespace ranger
