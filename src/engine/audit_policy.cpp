#include "engine/audit_policy.hpp"
#include "engine/frozen.hpp"
#include "engine/service_def.hpp"

#include <algorithm>
#include <iterator>
#include <stdexcept>

namespace ranger {
namespace {
using nlohmann::json;
using Names = std::set<std::string>;

const json& field(const json& obj, const std::string& key) {
    static const json absent;
    auto it = obj.find(key);
    return it == obj.end() ? absent : *it;
}

std::string text(const json& obj, const char* key) {
    const auto& val = field(obj, key);
    return val.is_null() ? std::string{} : val.get<std::string>();
}

Names csv(const json& config, const char* key) {
    Names names;
    std::string chars = text(config, key);
    std::size_t begin = 0;
    while (begin < chars.size()) {
        std::size_t end = chars.find(',', begin);
        std::string name = chars.substr(begin, end - begin);
        const auto first = name.find_first_not_of(" \t\r\n\v\f");
        if (first != std::string::npos) names.insert(name.substr(first, name.find_last_not_of(" \t\r\n\v\f") - first + 1));
        if (end == std::string::npos) break;
        begin = end + 1;
    }
    return names;
}

bool intersects(const Names& names, const json& array) {
    for (const auto& member : array) if (member.is_string() && names.count(member.get_ref<const std::string&>())) return true;
    return false;
}

Names nameSet(const json& obj, const char* key) {
    const auto& list = field(obj, key);
    if (list.is_null()) return {};
    if (!list.is_array()) throw std::invalid_argument(std::string("expected audit filter array: ") + key);
    Names names;
    for (const auto& s : list) if (!s.is_null()) names.insert(s.get<std::string>());
    return names;
}

// Jackson's service metadata parser permits single-quoted string literals.
std::string jsonQuotes(const std::string& source) {
    std::string out;
    char quote = 0;
    for (std::size_t i = 0; i < source.size(); ++i) {
        const char ch = source[i];
        if (!quote && (ch == '\'' || ch == '"')) { quote = ch; out += '"'; }
        else if (ch == quote && quote) { quote = 0; out += '"'; }
        else if (quote && ch == '\\' && i + 1 < source.size()) {
            const char next = source[++i];
            if (quote != '\'' || next != '\'') out += '\\';
            out += next;
        } else {
            if (quote == '\'' && ch == '"') out += '\\';
            out += ch;
        }
    }
    return out;
}

struct Filter {
    Names users, groups, roles, actions, accesses;
    std::string outcome;
    std::optional<bool> audited;
    std::optional<CompiledResources> resources;

    json freeze(const RangerPolicyResourceMatcher* matcher) const {
        return {{"users", users}, {"groups", groups}, {"roles", roles}, {"actions", actions}, {"accesses", accesses},
                {"outcome", outcome}, {"audited", audited ? json(*audited) : json(nullptr)},
                {"resources", resources ? resources->freeze(matcher) : json(nullptr)}};
    }

    static Filter thaw(const json& raw) {
        Filter f;
        raw.at("users").get_to(f.users);
        raw.at("groups").get_to(f.groups);
        raw.at("roles").get_to(f.roles);
        raw.at("actions").get_to(f.actions);
        raw.at("accesses").get_to(f.accesses);
        raw.at("outcome").get_to(f.outcome);
        if (!raw.at("audited").is_null()) f.audited = raw.at("audited").get<bool>();
        f.resources = frozen::readOptional<CompiledResources>(raw.at("resources"));
        return f;
    }

    bool matchesIdentity(const json& request) const {
        const auto user = text(request, "user");
        const auto& owner = field(field(request, "resource"), "ownerUser");
        return (users.empty() && groups.empty() && roles.empty()) || users.count(user) || users.count("{USER}") ||
               groups.count("public") || (users.count("{OWNER}") && !owner.is_null() && owner == user) ||
               intersects(groups, field(request, "userGroups")) || intersects(roles, field(request, "userRoles"));
    }

    bool matchesRight(const json& request) const {
        auto access = text(request, "accessType");
        if (access.empty()) access = "_any";
        return (accesses.empty() && actions.empty()) || accesses.count(access) || actions.count(text(request, "action"));
    }

    bool matchesResult(const json& result) const {
        if (outcome.empty()) return true;
        const bool determined = result.at("isAccessDetermined");
        if (outcome == "NOT_DETERMINED") return !determined;
        return determined && (result.at("isAllowed").get<bool>() == (outcome == "ALLOWED"));
    }
};
} // namespace

RangerResourceAuditCache::RangerResourceAuditCache(const json& snapshot, bool disabledTrie) {
    const auto& config = field(snapshot, "pluginConfig");
    const auto& enabled = field(config, pluginPrefix(snapshot) + "policyengine.option.cache.audit.results");
    const auto mode = text(snapshot, "auditMode");
    if (!disabledTrie || mode == "audit-all" || mode == "audit-none" || enabled == false ||
        (enabled.is_string() && RangerPolicyResourceMatcher::sameAccess(enabled.get<std::string>(), "false"))) return;
    const std::string setting = "ranger.plugin." + text(snapshot, "serviceName") + ".policyengine.auditcachesize";
    const auto& size = field(config, setting);
    int limit = 65536;
    if (!size.is_null()) {
        std::string number = size.is_string() ? size.get<std::string>() : size.dump();
        const auto first = number.find_first_not_of(" \t\r\n");
        if (first == std::string::npos) throw std::invalid_argument("invalid audit cache size");
        number = number.substr(first, number.find_last_not_of(" \t\r\n") - first + 1);
        const auto digits = number.front() == '-' || number.front() == '+' ? 1U : 0U;
        const bool hex = number.compare(digits,2,"0x") == 0 || number.compare(digits,2,"0X") == 0;
        std::size_t end;
        limit = std::stoi(number,&end,hex ? 16 : 10);
        if (end != number.size()) throw std::invalid_argument("invalid audit cache size");
    }
    if (limit < 0) throw std::invalid_argument("negative audit cache size");
    capacity_ = static_cast<std::size_t>(limit);
    for (const auto& dimension : snapshot.at("serviceDef").at("resources"))
        dimensions_.push_back(dimension.at("name").get<std::string>());
}

std::optional<std::string> RangerResourceAuditCache::keyFor(const json& request) const {
    if (!capacity_) return std::nullopt;
    std::string key;
    const auto& elements = request.at("resource").at("elements");
    for (const auto& name : dimensions_) {
        auto value = elements.find(name);
        if (value == elements.end() || value->is_null()) continue;
        if (!key.empty()) key += '/';
        if (value->is_array()) {
            key += '[';
            bool first = true;
            for (const auto& item : *value) {
                if (!first) key += ", ";
                key += item.get<std::string>();
                first = false;
            }
            key += ']';
        } else key += value->get<std::string>();
    }
    return key;
}

bool RangerResourceAuditCache::get(const std::string& key) {
    auto it = entries_.find(key);
    if (it == entries_.end()) return false;
    order_.splice(order_.end(),order_,it->second);
    return true;
}

void RangerResourceAuditCache::put(const std::string& key) {
    if (!capacity_ || get(key)) return;
    order_.push_back(key);
    try {
        entries_.emplace(key,std::prev(order_.end()));
    } catch (...) {
        order_.pop_back();
        throw;
    }
    if (entries_.size() > capacity_) {
        entries_.erase(order_.front());
        order_.pop_front();
    }
}

RangerServiceConfig::RangerServiceConfig(const json& snapshot) {
    const auto& config = field(snapshot, "serviceConfig");
    const auto& plugin = field(snapshot, "pluginConfig");
    const auto prefix = pluginPrefix(snapshot);
    const auto principals = [&](const std::string& setting) {
        Names names = csv(config, ("ranger.plugin." + setting).c_str());
        names.merge(csv(plugin, (prefix + setting).c_str()));
        return names;
    };
    superUsers_ = principals("super.users");
    superGroups_ = principals("super.groups");
    excludedUsers_ = principals("audit.exclude.users");
    excludedGroups_ = principals("audit.exclude.groups");
    excludedRoles_ = principals("audit.exclude.roles");
}

bool RangerServiceConfig::superUser(const json& request) const {
    return superUsers_.count(text(request, "user")) || intersects(superGroups_, field(request, "userGroups"));
}

bool RangerServiceConfig::excludesAudit(const json& request) const {
    return excludedUsers_.count(text(request, "user")) || intersects(excludedGroups_, field(request, "userGroups")) ||
           intersects(excludedRoles_, field(request, "userRoles"));
}

struct RangerAuditPolicyEvaluator::Rules {
    std::optional<RangerPolicyResourceMatcher> matcher;
    std::vector<Filter> rules;
    bool tags;

    explicit Rules(const json& image)
        : matcher(frozen::readOptional<RangerPolicyResourceMatcher>(image.at("matcher"))),
          rules(frozen::readList<Filter>(image.at("rules"))), tags(image.at("tags").get<bool>()) {}

    json freeze() const {
        auto encoded = json::array();
        for (const auto& rule : rules)
            encoded.push_back(rule.freeze(matcher ? &*matcher : nullptr));
        return {{"matcher", frozen::optional(matcher)}, {"rules", std::move(encoded)}, {"tags", tags}};
    }

    Rules(const json& snapshot, bool tags) : tags(tags) {
        auto encoded = text(field(snapshot, "serviceConfig"), "ranger.plugin.audit.filters");
        if (encoded.empty()) return;
        // JsonUtils.jsonToAuditFilterList returns null on a Jackson parse failure.
        auto array = json::parse(jsonQuotes(encoded), nullptr, false);
        if (!array.is_array()) return;
        for (const auto& raw : array) {
            Filter f;
            f.outcome = text(raw, "accessResult");
            if (!f.outcome.empty() && f.outcome != "ALLOWED" && f.outcome != "DENIED" && f.outcome != "NOT_DETERMINED") {
                rules.clear();
                return;
            }
            f.users = nameSet(raw, "users");
            f.groups = nameSet(raw, "groups");
            f.roles = nameSet(raw, "roles");
            f.accesses = nameSet(raw, "accessTypes");
            f.actions = nameSet(raw, "actions");
            const auto& audit = field(raw, "isAudited");
            if (!audit.is_null()) f.audited = audit.get<bool>();
            if (!field(raw, "resources").empty()) {
                if (!matcher) matcher.emplace(snapshot.at("serviceDef"));
                f.resources = matcher->compile(raw);
            }
            rules.push_back(std::move(f));
        }
    }

    bool match(const Filter& filter, const json& request) const {
        const auto access = text(request, "accessType");
        bool descendants = access.empty() || access == "_any" || text(request, "resourceMatchingScope") == "SELF_OR_DESCENDANTS";
        const auto resourceMatch = [&](const json& r) {
            if (!filter.resources) return true;
            auto m = matcher->match(*filter.resources, r);
            return m == ResourceMatch::self || (m == ResourceMatch::descendant && descendants);
        };
        if (!tags) return resourceMatch(request);
        for (const auto& tag : field(request, "tags")) {
            if (!tag.value("applicableAtAccessTime", true)) continue;
            if (filter.resources && !descendants && field(tag, "matchType") == "DESCENDANT") continue;
            json r = request;
            r["resource"]["elements"] = {{"tag", tag.at("type")}};
            if (resourceMatch(r)) return true;
        }
        return false;
    }

    bool restricted(const json& request, bool acl) const {
        for (const auto& rule : rules) {
            if (rule.resources && rule.resources->usesJavaScript &&
                (acl || (rule.matchesIdentity(request) && rule.matchesRight(request))) && match(rule, request)) return true;
        }
        return false;
    }

    std::optional<bool> overrideFor(const json& request, const json& result) const {
        for (const auto& rule : rules) {
            if (rule.audited && !(rule.resources && rule.resources->usesJavaScript) && rule.matchesResult(result) &&
                rule.matchesIdentity(request) && rule.matchesRight(request) && match(rule, request)) return rule.audited;
        }
        return std::nullopt;
    }
};

RangerAuditPolicyEvaluator::RangerAuditPolicyEvaluator(const json& snapshot)
    : config_(snapshot), auditMode_(text(snapshot, "auditMode")), resource_(std::make_shared<Rules>(snapshot, false)),
      tag_(std::make_shared<Rules>(field(snapshot, "tagPolicies"), true)) {}

json RangerResourceAuditCache::freeze() const {
    return {{"capacity", capacity_}, {"dimensions", dimensions_}};
}

RangerResourceAuditCache RangerResourceAuditCache::thaw(const json& raw) {
    RangerResourceAuditCache result;
    raw.at("capacity").get_to(result.capacity_);
    raw.at("dimensions").get_to(result.dimensions_);
    return result;
}

json RangerServiceConfig::freeze() const {
    return {{"superUsers", superUsers_}, {"superGroups", superGroups_}, {"excludedUsers", excludedUsers_},
            {"excludedGroups", excludedGroups_}, {"excludedRoles", excludedRoles_}};
}

RangerServiceConfig RangerServiceConfig::thaw(const json& raw) {
    RangerServiceConfig result;
    raw.at("superUsers").get_to(result.superUsers_);
    raw.at("superGroups").get_to(result.superGroups_);
    raw.at("excludedUsers").get_to(result.excludedUsers_);
    raw.at("excludedGroups").get_to(result.excludedGroups_);
    raw.at("excludedRoles").get_to(result.excludedRoles_);
    return result;
}

json RangerAuditPolicyEvaluator::freeze() const {
    return {{"config", config_.freeze()}, {"mode", auditMode_}, {"resource", resource_->freeze()}, {"tag", tag_->freeze()}};
}

RangerAuditPolicyEvaluator RangerAuditPolicyEvaluator::thaw(const json& raw) {
    RangerAuditPolicyEvaluator result(RangerServiceConfig::thaw(raw.at("config")));
    raw.at("mode").get_to(result.auditMode_);
    result.resource_ = std::make_shared<Rules>(raw.at("resource"));
    result.tag_ = std::make_shared<Rules>(raw.at("tag"));
    return result;
}

bool RangerAuditPolicyEvaluator::scriptRestriction(const json& request, bool acl) const {
    return tag_->restricted(request, acl) || resource_->restricted(request, acl);
}

void RangerAuditPolicyEvaluator::apply(const json& request, json& result) const {
    if (auditMode_ == "audit-all") result["isAudited"] = true;
    if (auditMode_ == "audit-none" || config_.excludesAudit(request)) result["isAudited"] = false;
    auto flag = tag_->overrideFor(request, result);
    if (!flag) flag = resource_->overrideFor(request, result);
    if (flag) result["isAudited"] = *flag;
}
} // namespace ranger
