#include "ranger/policy_repository.hpp"
#include "ranger/frozen.hpp"
#include "ranger/java_text.hpp"
#include "ranger/java_json.hpp"
#include "ranger/audit_policy.hpp"
#include "ranger/resource_acls.hpp"
#include "ranger/resource_matcher.hpp"
#include "ranger/conditions.hpp"
#include "ranger/validity_schedule.hpp"
#include "ranger/transforms.hpp"
#include "ranger/tag_policy.hpp"
#include "ranger/requested_access.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <codecvt>
#include <cstdint>
#include <ctime>
#include <limits>
#include <locale>
#include <map>
#include <mutex>
#include <optional>
#include <regex>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

namespace ranger {
namespace {

using nlohmann::json;
using Names = std::vector<std::string>;
using Milliseconds = std::int64_t;

const json& field(const json& object, const std::string& key) {
    static const json absent;
    if (!object.is_object()) {
        throw std::invalid_argument("expected an object containing " + key);
    }
    const auto it = object.find(key);
    return it == object.end() ? absent : *it;
}

template<typename T>
T value(const json& object, const std::string& key, T fallback) {
    const auto& v = field(object, key);
    return v.is_null() ? fallback : v.get<T>();
}

std::string str(const json& object, const char* key) {
    return value<std::string>(object, key, {});
}

std::int64_t integer(const json& v, const char* key) {
    if (!isJsonInteger(v) ||
        (v.is_number_unsigned() && v.get<std::uint64_t>() > static_cast<std::uint64_t>(INT64_MAX))) {
        throw std::invalid_argument(std::string(key) + " must be a signed 64-bit integer");
    }
    return v.get<std::int64_t>();
}

int intField(const json& object, const char* key) {
    const auto& raw = field(object, key);
    if (raw.is_null()) return 0;
    const auto num = integer(raw, key);
    if (num < std::numeric_limits<int>::min() || num > std::numeric_limits<int>::max()) {
        throw std::invalid_argument(std::string(key) + " must be a 32-bit integer");
    }
    return static_cast<int>(num);
}

const json& list(const json& object, const char* key) {
    static const json empty = json::array();
    const auto& v = field(object, key);
    if (v.is_null()) return empty;
    if (!v.is_array()) throw std::invalid_argument(std::string(key) + " must be an array");
    return v;
}

void rejectPresent(const json& object, const char* feature) {
    if (!field(object, feature).empty()) {
        throw std::invalid_argument(std::string("unsupported ") + feature);
    }
}

std::string lowerAscii(std::string s) {
    for (char& ch : s) {
        if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch + ('a' - 'A'));
    }
    return s;
}

bool option(const json& settings, const char* key, bool fallback) {
    if (settings.is_null()) return fallback;
    const auto& v = field(settings, key);
    if (v.is_null() || v == "") return fallback;
    return v.is_boolean() ? v.get<bool>() : lowerAscii(v.get<std::string>()) == "true";
}

bool contains(const Names& names, const std::string& name) {
    return std::find(names.begin(), names.end(), name) != names.end();
}

bool intersects(const Names& first, const Names& second) {
    return std::any_of(first.begin(), first.end(), [&](const auto& name) { return contains(second, name); });
}



struct Identity {
    const json& request;
    Milliseconds time;
    std::optional<std::string> user;
    Names groups;
    Names roles;
    std::optional<std::string> owner;
};

Names requestNames(const json& request, const char* field) {
    Names result;
    for (const auto& member : list(request, field)) {
        if (!member.is_null()) result.push_back(member.get<std::string>());
    }
    return result;
}

Identity requestIdentity(const json& request) {
    Identity id{request, requestTimeMillis(request), {}, requestNames(request, "userGroups"), requestNames(request, "userRoles"), {}};
    const auto& user = field(request, "user");
    if (!user.is_null()) id.user = user.get<std::string>();
    const auto& owner = field(request.at("resource"), "ownerUser");
    if (!owner.is_null()) id.owner = owner.get<std::string>();
    return id;
}


struct RangerDefaultPolicyItemEvaluator {
    Names users, groups, roles, grants;
    RangerPolicyConditions conditions;
    json additionalInfo;
    bool delegateAdmin = false;
    // The optimized Java evaluator installs its case-sensitive prefilter lazily.
    mutable bool visited = false;

    json freeze() const {
        return {{"users", users}, {"groups", groups}, {"roles", roles}, {"grants", grants},
                {"conditions", conditions.freeze()}, {"info", additionalInfo}, {"delegate", delegateAdmin}};
    }

    static RangerDefaultPolicyItemEvaluator thaw(const json& raw) {
        RangerDefaultPolicyItemEvaluator item;
        raw.at("users").get_to(item.users);
        raw.at("groups").get_to(item.groups);
        raw.at("roles").get_to(item.roles);
        raw.at("grants").get_to(item.grants);
        raw.at("delegate").get_to(item.delegateAdmin);
        item.additionalInfo = raw.at("info");
        item.conditions = RangerPolicyConditions::thaw(raw.at("conditions"));
        return item;
    }

    bool hasSubject(const Identity& id) const {
        return contains(groups, "public") ||
               (id.user && (contains(users, "{USER}") || contains(users, *id.user))) ||
               (id.owner && id.user == id.owner && contains(users, "{OWNER}")) ||
               intersects(groups, id.groups) || intersects(roles, id.roles);
    }

    bool matches(const Identity& id, const std::string& access, const RangerPolicyResourceMatcher& matcher,
                 bool recordVisit) const {
        if (!hasSubject(id)) return false;
        if (access == "_admin") return delegateAdmin;
        if (recordVisit) visited = true;
        const bool granted = std::any_of(grants.begin(), grants.end(), [&](const auto& grant) {
            return matcher.sameAccess(grant, access);
        });
        return granted && (!recordVisit || conditions.matches(id.request,id.time));
    }
};

enum ItemList : std::size_t { allowItems, denyItems, allowExceptions, denyExceptions, transformItems };
constexpr std::array<const char*, 4> itemNames{"policyItems", "denyPolicyItems", "allowExceptions", "denyExceptions"};
using ConditionDefs = std::map<std::string, json>;

ConditionDefs conditionDefs(const json& def) {
    ConditionDefs defs;
    for (const auto& c : list(def, "policyConditions")) {
        if (!defs.emplace(c.at("name").get<std::string>(), c).second)
            throw std::invalid_argument("duplicate policy condition");
    }
    if (option(field(def, "options"), "enableImplicitConditionExpression", false)) {
        defs.emplace("_expression", json{{"evaluator", "org.apache.ranger.plugin.conditionevaluator.RangerScriptConditionEvaluator"}});
    }
    return defs;
}

bool hasScripts(const json& source, const ConditionDefs& defs) {
    bool hasScript = false;
    for (const auto& condition : list(source, "conditions")) {
        const auto name = condition.at("type").get<std::string>();
        const auto it = defs.find(name);
        if (it == defs.end()) throw std::invalid_argument("undeclared policy condition: " + name);
        const auto& def = it->second;
        const auto className = str(def, "evaluator");
        const bool isTemplate = className == "org.apache.ranger.plugin.conditionevaluator.RangerScriptTemplateConditionEvaluator";
        if (!isTemplate && className != "org.apache.ranger.plugin.conditionevaluator.RangerScriptConditionEvaluator") {
            continue;
        }
        if (isTemplate) {
            const auto& opts = field(def, "evaluatorOptions");
            if (opts.is_null() || javaBlank(str(opts, "scriptTemplate"))) continue;
        }
        for (const auto& raw : list(condition, "values")) {
            if (raw.is_null()) continue;
            const auto text = raw.get<std::string>();
            if (javaBlank(text)) continue;
            hasScript = true;
        }
    }
    return hasScript;
}

struct RangerDefaultPolicyEvaluator {
    json aclPolicy;
    mutable std::optional<json> aclSummary;
    std::int64_t id;
    json version;
    std::u16string name;
    int kind = 0, priority = 0, order = 0;
    bool audit = true, denyAllElse = false, hasDeny = false, blocked = false;
    CompiledResources resources;
    std::vector<RangerValidityScheduleEvaluator> windows;
    RangerPolicyConditions conditions;
    std::array<std::vector<RangerDefaultPolicyItemEvaluator>, 5> items;
    std::set<std::string> permissions;
    bool allPermissions = false;
    bool hasPolicyConditions = false;

    json freeze(const json& definition, const RangerRolesUtil* roles, const RangerPolicyResourceMatcher* matcher) const {
        auto itemLists = json::array();
        for (const auto& group : items) itemLists.push_back(frozen::list(group));
        auto summary = aclSummary ? *aclSummary : RangerResourceACLs::summarize(aclPolicy, definition, blocked, roles);
        return {{"id", id}, {"version", version}, {"kind", kind}, {"priority", priority},
            {"audit", audit}, {"denyAllElse", denyAllElse}, {"hasDeny", hasDeny}, {"blocked", blocked},
            {"order", order}, {"name", fromJavaString(name)}, {"resources", resources.freeze(matcher)},
            {"windows", frozen::list(windows)}, {"conditions", conditions.freeze()}, {"items", std::move(itemLists)},
            {"permissions", permissions}, {"allPermissions", allPermissions}, {"acl", std::move(summary)},
            {"hasPolicyConditions", hasPolicyConditions}};
    }

    static RangerDefaultPolicyEvaluator thaw(const json& raw) {
        RangerDefaultPolicyEvaluator p;
        raw.at("id").get_to(p.id);
        p.version = raw.at("version");
        raw.at("kind").get_to(p.kind);
        raw.at("priority").get_to(p.priority);
        raw.at("audit").get_to(p.audit);
        raw.at("denyAllElse").get_to(p.denyAllElse);
        raw.at("hasDeny").get_to(p.hasDeny);
        raw.at("blocked").get_to(p.blocked);
        raw.at("order").get_to(p.order);
        p.name = javaString(raw.at("name").get_ref<const std::string&>());
        p.resources = CompiledResources::thaw(raw.at("resources"));
        p.windows = frozen::readList<RangerValidityScheduleEvaluator>(raw.at("windows"));
        p.conditions = RangerPolicyConditions::thaw(raw.at("conditions"));
        for (std::size_t k = 0; k < p.items.size(); ++k)
            p.items[k] = frozen::readList<RangerDefaultPolicyItemEvaluator>(raw.at("items").at(k));
        raw.at("permissions").get_to(p.permissions);
        raw.at("allPermissions").get_to(p.allPermissions);
        p.aclSummary = raw.at("acl");
        raw.at("hasPolicyConditions").get_to(p.hasPolicyConditions);
        return p;
    }

    bool appliesConditions(const Identity& id) const {
        return conditions.matches(id.request,id.time);
    }

    bool validAt(Milliseconds instant) const {
        return windows.empty() || std::any_of(windows.begin(), windows.end(), [&](const auto& w) {
            return w.isApplicable(instant);
        });
    }
};

int resourceDiscount(const json& resources) {
    int total = 0;
    for (const auto& dimension : resources) {
        int discount = 0;
        for (const auto& raw : list(dimension, "values")) {
            const auto v = raw.get<std::string>();
            if (v.empty() || v == "*") discount = 25;
            else if (v.find('*') != std::string::npos) discount = std::max(discount, 10);
            else if (v.find('?') != std::string::npos) discount = std::max(discount, 5);
        }
        if (discount < 25 && !list(dimension, "values").empty()) {
            if (value(dimension, "isExcludes", false)) discount += 5;
            if (value(dimension, "isRecursive", false)) discount += 5;
        }
        total += discount;
    }
    return std::min(total, 100);
}

RangerDefaultPolicyEvaluator compilePolicy(const json& raw, const RangerPolicyResourceMatcher& matcher,
                                          const ConditionDefs& defs, bool denyEnabled, bool disableConditions) {
    RangerDefaultPolicyEvaluator p;
    p.aclPolicy = raw;
    if (disableConditions) p.aclPolicy.erase("conditions");
    p.hasPolicyConditions = !list(p.aclPolicy, "conditions").empty();
    p.id = integer(raw.at("id"), "id");
    p.version = field(raw, "version");
    if (!p.version.is_null()) p.version = integer(p.version, "version");
    p.name = javaString(str(raw, "name"));
    p.priority = intField(raw, "policyPriority");
    p.audit = value(raw, "isAuditEnabled", true);
    p.denyAllElse = value(raw, "isDenyAllElse", false);
    p.hasDeny = p.denyAllElse || !list(raw, "denyPolicyItems").empty();
    p.kind = intField(raw, "policyType");
    p.resources = matcher.compile(raw, p.kind != 0);
    p.blocked = hasScripts(raw, defs) || p.resources.usesJavaScript;
    if (!disableConditions) p.conditions = RangerPolicyConditions(list(raw,"conditions"),defs);
    int conditionCount = static_cast<int>(list(raw, "conditions").size());
    std::set<std::string> users, groups;
    bool everyone = p.denyAllElse;
    for (const auto& w : list(raw, "validitySchedules")) p.windows.emplace_back(w);
    for (std::size_t k = 0; k < p.items.size(); ++k) {
        if (k == transformItems && p.kind == 0) continue;
        const char* inputList = k < itemNames.size() ? itemNames[k] :
                                p.kind == 1 ? "dataMaskPolicyItems" : "rowFilterPolicyItems";
        for (const auto& source : list(raw, inputList)) {
            RangerDefaultPolicyItemEvaluator item;
            if (!disableConditions) item.conditions = RangerPolicyConditions(list(source,"conditions"),defs);
            item.users = list(source, "users").get<Names>();
            item.groups = list(source, "groups").get<Names>();
            item.roles = list(source, "roles").get<Names>();
            item.delegateAdmin = value(source, "delegateAdmin", false);
            if (hasScripts(source, defs)) p.blocked = true;
            if (k == transformItems) {
                auto obligation = compileTransformObligation(source, p.kind);
                item.additionalInfo = std::move(obligation.additionalInfo);
                p.blocked = p.blocked || obligation.usesJavaScript;
            }
            if (k == allowItems || k == transformItems || denyEnabled) conditionCount += static_cast<int>(list(source, "conditions").size());
            for (const auto& user : item.users) {
                users.insert(user);
                everyone = everyone || lowerAscii(user) == "{user}";
            }
            for (const auto& group : item.groups) {
                groups.insert(group);
                everyone = everyone || lowerAscii(group) == "public";
            }
            for (const auto& grant : list(source, "accesses")) {
                const auto type = grant.at("type").get<std::string>();
                if (!value(grant, "isAllowed", true)) continue;
                p.permissions.insert(type);
            }
            item.grants = matcher.allowedAccesses(list(source, "accesses"));
            p.items[k].push_back(std::move(item));
        }
    }
    const auto& accessTypes = matcher.accessTypes();
    const auto score = accessTypes.empty() ? 0 : std::lround(25.0F * p.permissions.size() / accessTypes.size());
    p.order = 10000 - resourceDiscount(raw.at("resources")) - static_cast<int>(score) -
        (everyone ? 25 : std::min(25, static_cast<int>(users.size() + groups.size()))) -
        std::max(0, 25 - 5 * (p.blocked ? 0 : conditionCount));
    if (p.resources.dynamic) p.order += 20;
    p.allPermissions = std::all_of(accessTypes.begin(), accessTypes.end(), [&](const auto& a) {
        return p.permissions.count(a) != 0;
    });
    // The optimized prefilter also registers implied grants from active item lists.
    for (std::size_t k = 0; k < p.items.size(); ++k) {
        if (k != allowItems && k != transformItems && !denyEnabled) continue;
        for (const auto& item : p.items[k]) {
            p.permissions.insert(item.grants.begin(), item.grants.end());
        }
    }
    return p;
}

bool matches(const RangerDefaultPolicyEvaluator& p, ItemList k, const Identity& id, const std::string& access,
             const RangerPolicyResourceMatcher& matcher, bool recordVisit = true) {
    return std::any_of(p.items[k].begin(), p.items[k].end(), [&](const auto& item) {
        return item.matches(id, access, matcher, recordVisit);
    });
}

enum class Decision { noMatch, deny, denyAllElse, allow };
bool isDenied(Decision decision) {
    return decision == Decision::deny || decision == Decision::denyAllElse;
}

bool hasMatchableItem(const RangerDefaultPolicyEvaluator& p, const Identity& id, const std::string& outerAccess,
                      const Names& requested, bool denyEnabled) {
    bool ready = true, subject = false, delegated = false;
    for (std::size_t k = 0; k < p.items.size(); ++k) {
        if (k != allowItems && k != transformItems && !denyEnabled) continue;
        for (const auto& item : p.items[k]) {
            ready = ready && item.visited;
            subject = subject || item.hasSubject(id);
            delegated = delegated || item.delegateAdmin;
        }
    }
    if (!ready || p.denyAllElse) return true;
    if (!subject) return false;
    return p.allPermissions || outerAccess == "_any" || p.permissions.count(outerAccess) ||
           (outerAccess == "_admin" && delegated) ||
           std::any_of(requested.begin(), requested.end(), [&](const auto& a) { return p.permissions.count(a); });
}

Decision decide(const RangerDefaultPolicyEvaluator& p, const Identity& id, const std::string& access,
                const RangerPolicyResourceMatcher& matcher, bool denyEnabled) {
    if (denyEnabled && matches(p, denyItems, id, access, matcher) && !matches(p, denyExceptions, id, access, matcher)) {
        return Decision::deny;
    }
    if (matches(p, allowItems, id, access, matcher) && !(denyEnabled && matches(p, allowExceptions, id, access, matcher))) {
        return Decision::allow;
    }
    return p.denyAllElse ? Decision::denyAllElse : Decision::noMatch;
}

struct PolicyDecision {
    Decision decision = Decision::noMatch;
    const RangerDefaultPolicyEvaluator* origin = nullptr;
};

struct CompositeResults {
    std::map<std::string, bool> allowed;
    std::map<std::string, PolicyDecision> origins;

    PolicyDecision evaluate(const RequestedAccess& wanted, const RangerDefaultPolicyEvaluator& p, const Identity& id,
                            const RangerPolicyResourceMatcher& matcher, bool denyEnabled,
                            bool ignoreDescendantDeny, ResourceMatch match) {
        for (const auto& access : wanted.types) {
            const auto outcome = decide(p, id, access, matcher, denyEnabled);
            if (outcome == Decision::noMatch || (isDenied(outcome) && ignoreDescendantDeny &&
                                                 match == ResourceMatch::descendant)) continue;
            const bool permit = outcome == Decision::allow;
            const auto previous = origins.find(access);
            if (previous == origins.end() || p.priority > previous->second.origin->priority ||
                (p.priority == previous->second.origin->priority && allowed.at(access) != permit && (!permit || wanted.any))) {
                allowed[access] = permit;
                origins[access] = {outcome,&p};
            }
            if (wanted.any && permit == ignoreDescendantDeny) break;
        }
        const auto [permit, origin] = wanted.combine(allowed);
        if (!permit.has_value()) return {};
        return origin.empty() ? PolicyDecision{Decision::allow,nullptr} : origins.at(origin);
    }
};

struct TransformDecision {
    const RangerDefaultPolicyEvaluator* policy;
    const json* info;
};

std::optional<TransformDecision> matchTransform(const RangerDefaultPolicyEvaluator& p, const Identity& id,
                                                const std::string& access, const RangerPolicyResourceMatcher& matcher) {
    for (const auto& item : p.items[transformItems]) {
        if (!item.matches(id, access, matcher, true)) continue;
        // A matching item with absent info terminates this policy's item loop.
        if (item.additionalInfo.is_null()) return std::nullopt;
        return TransformDecision{&p, &item.additionalInfo};
    }
    return std::nullopt;
}

struct CompositeTransforms {
    std::map<std::string, bool> allowed;
    std::map<std::string, TransformDecision> origins;

    std::optional<TransformDecision> evaluate(const RequestedAccess& wanted, const RangerDefaultPolicyEvaluator& p,
                                               const Identity& id, const RangerPolicyResourceMatcher& matcher,
                                               bool ignoreDescendantDeny) {
        for (const auto& right : wanted.types) {
            const auto outcome = matchTransform(p, id, right, matcher);
            if (!outcome) continue;
            auto previous = origins.find(right);
            if (previous == origins.end() || p.priority > previous->second.policy->priority) {
                allowed[right] = true;
                origins.insert_or_assign(right, *outcome);
            }
            if (wanted.any && ignoreDescendantDeny) break;
        }
        const auto [permit, origin] = wanted.combine(allowed);
        if (!permit.value_or(false)) return std::nullopt;
        return origin.empty() ? TransformDecision{nullptr, nullptr} : origins.at(origin);
    }
};

} // namespace

struct RangerPolicyRepository::State {
    using PolicySets = std::array<std::vector<RangerDefaultPolicyEvaluator>, 3>;
    struct TagEvaluators {
        std::optional<RangerPolicyResourceMatcher> matcher;
        json definition;
        PolicySets policies;
        bool denyEnabled = true, hasJavaScript = false;
        mutable std::mutex evaluation;
    };

    using TypedMatchers = std::array<std::optional<RangerPolicyResourceMatcher>, 2>;
    static json encodeSets(const PolicySets& sets, const json& def, const RangerRolesUtil* roles,
                           const RangerPolicyResourceMatcher* matcher, const TypedMatchers* typed = nullptr) {
        auto result = json::array();
        for (std::size_t k = 0; k < sets.size(); ++k) {
            auto group = json::array();
            const auto* active = k && typed && (*typed)[k - 1] ? &*(*typed)[k - 1] : matcher;
            for (const auto& policy : sets[k]) group.push_back(policy.freeze(def, roles, active));
            result.push_back(std::move(group));
        }
        return result;
    }

    static PolicySets decodeSets(const json& encoded) {
        PolicySets result;
        for (std::size_t k = 0; k < result.size(); ++k)
            result[k] = frozen::readList<RangerDefaultPolicyEvaluator>(encoded.at(k));
        return result;
    }

    json freeze(const RangerRolesUtil* roles, const State* base) const {
        json tag;
        if (!base || base->tags != tags) {
            tag = {{"matcher", frozen::optional(tags->matcher)}, {"definition", tags->definition},
                   {"sets", encodeSets(tags->policies, tags->definition, roles, tags->matcher ? &*tags->matcher : nullptr)},
                   {"deny", tags->denyEnabled}, {"js", tags->hasJavaScript}};
        }
        return {{"matcher", matcher.freeze()}, {"typed", json::array({frozen::optional(typedMatchers[0]), frozen::optional(typedMatchers[1])})},
            {"config", config.freeze()}, {"cache", auditCache.freeze()}, {"auditEmpty", auditEmptyService},
            {"definition", definition}, {"hierarchies", aclHierarchies}, {"flags", {{"fallback", fallbackSupported},
                {"trieDisabled", disabledTrie}, {"deny", denyEnabled}, {"repository", hasRepository}, {"js", hasJavaScript}}},
            {"auditMode", auditMode}, {"sets", encodeSets(policies, definition, roles, &matcher, &typedMatchers)}, {"tags", std::move(tag)}};
    }

    State(const json& image, const State* base)
        : matcher(RangerPolicyResourceMatcher::thaw(image.at("matcher"))), definition(image.at("definition")),
          aclHierarchies(image.at("hierarchies").get<RangerResourceACLs::Hierarchies>()),
          config(RangerServiceConfig::thaw(image.at("config"))), auditEmptyService(image.at("auditEmpty").get<bool>()),
          policies(decodeSets(image.at("sets"))), disabledTrie(image.at("flags").at("trieDisabled").get<bool>()),
          auditCache(RangerResourceAuditCache::thaw(image.at("cache"))), auditMode(image.at("auditMode").get<std::string>()) {
        for (std::size_t k = 0; k < typedMatchers.size(); ++k)
            typedMatchers[k] = frozen::readOptional<RangerPolicyResourceMatcher>(image.at("typed").at(k));
        const auto& flags = image.at("flags");
        flags.at("fallback").get_to(fallbackSupported);
        flags.at("deny").get_to(denyEnabled);
        flags.at("repository").get_to(hasRepository);
        flags.at("js").get_to(hasJavaScript);
        const auto& tag = image.at("tags");
        if (tag.is_null()) {
            if (!base) throw std::invalid_argument("missing shared compiled tag repository");
            tags = base->tags;
        } else {
            tags = std::make_shared<TagEvaluators>();
            tags->matcher = frozen::readOptional<RangerPolicyResourceMatcher>(tag.at("matcher"));
            tags->definition = tag.at("definition");
            tags->policies = decodeSets(tag.at("sets"));
            tag.at("deny").get_to(tags->denyEnabled);
            tag.at("js").get_to(tags->hasJavaScript);
        }
    }

    State(const json& snapshot, bool auditEmptyService, const State* shared)
        : matcher(snapshot.at("serviceDef")), config(snapshot), auditEmptyService(auditEmptyService),
          tags(shared ? shared->tags : std::make_shared<TagEvaluators>()),
          disabledTrie(option(field(snapshot, "pluginConfig"),
            "ranger.plugin.greenplum.policyengine.option.disable.trie.lookup.prefilter", false)),
          auditCache(snapshot, disabledTrie) {
        definition = snapshot.at("serviceDef");
        aclHierarchies = RangerResourceACLs::compileHierarchies(definition);
        const auto& def = definition;
        const bool disableConditions = option(field(snapshot,"pluginConfig"),
                "ranger.plugin.greenplum.policyengine.option.disable.custom.conditions", false);
        fallbackSupported = option(field(snapshot, "pluginConfig"), "ranger.plugin.greenplum.is.fallback.supported", false);
        if (str(def, "name") != "greenplum") throw std::invalid_argument("expected serviceDef.name greenplum");
        if (!snapshot.contains("policies") || !snapshot.at("policies").is_array()) {
            throw std::invalid_argument("full ServicePolicies.policies array is required");
        }
        if (!field(snapshot, "policyDeltas").is_null()) throw std::invalid_argument("unsupported policyDeltas");
        rejectPresent(def, "contextEnrichers");
        const auto& config = field(snapshot, "serviceConfig");
        if (!config.is_null() && !config.is_object()) throw std::invalid_argument("serviceConfig must be an object");
        auditMode = str(snapshot, "auditMode");
        denyEnabled = option(field(def, "options"), "enableDenyAndExceptionsInPolicies", true);
        const auto defs = conditionDefs(def);
        hasRepository = !snapshot.at("policies").empty();
        for (const auto& raw : snapshot.at("policies")) {
            if (!value(raw, "isEnabled", true)) continue;
            try {
                const int kind = intField(raw, "policyType");
                if (kind < 0 || kind > 2) throw std::invalid_argument("unsupported policyType");
                if (kind && !typedMatchers[kind - 1])
                    typedMatchers[kind - 1].emplace(transformServiceDef(def, kind));
                auto policy = compilePolicy(raw, matcherFor(kind), defs, denyEnabled, disableConditions);
                hasJavaScript = hasJavaScript || policy.blocked;
                policies[kind].push_back(std::move(policy));
            } catch (const std::exception& e) {
                throw std::invalid_argument("policy " + field(raw, "id").dump() + ": " + e.what());
            }
        }
        const auto& tagDocument = field(snapshot, "tagPolicies");
        if (!shared && !tagDocument.is_null()) {
            const auto component = str(def, "name");
            tags->definition = tagServiceDef(tagDocument.at("serviceDef"), component);
            const auto& tagDef = tags->definition;
            tags->matcher.emplace(tagDef);
            tags->denyEnabled = option(field(tagDef, "options"), "enableDenyAndExceptionsInPolicies", true);
            const auto tagDefs = conditionDefs(tagDef);
            for (const auto& raw : list(tagDocument, "policies")) {
                if (!value(raw, "isEnabled", true)) continue;
                auto projected = componentTagPolicy(raw, component);
                if (!projected) continue;
                const int kind = intField(raw, "policyType");
                if (kind < 0 || kind > 2) throw std::invalid_argument("unsupported tag policyType");
                auto p = compilePolicy(*projected, *tags->matcher, tagDefs, tags->denyEnabled, disableConditions);
                // A script in a pruned foreign-component item still quarantines the
                // whole policy. Only the surviving items define its subject scope.
                for (auto key : {"policyItems", "denyPolicyItems", "allowExceptions", "denyExceptions",
                                 "dataMaskPolicyItems", "rowFilterPolicyItems"}) {
                    for (const auto& item : list(raw, key)) {
                        if (hasScripts(item, tagDefs)) p.blocked = true;
                        if (std::string_view(key) == "dataMaskPolicyItems" || std::string_view(key) == "rowFilterPolicyItems") {
                            const int type = std::string_view(key) == "dataMaskPolicyItems" ? 1 : 2;
                            if (compileTransformObligation(item, type).usesJavaScript) p.blocked = true;
                        }
                    }
                }
                tags->hasJavaScript |= p.blocked;
                tags->policies[kind].push_back(std::move(p));
            }
            for (auto& policies : tags->policies) std::stable_sort(policies.begin(), policies.end(), ordered);
        }
        hasJavaScript |= tags->hasJavaScript;
        for (auto& evaluators : policies) std::stable_sort(evaluators.begin(), evaluators.end(), ordered);
    }

    static bool ordered(const RangerDefaultPolicyEvaluator& a, const RangerDefaultPolicyEvaluator& b) {
        if (a.priority != b.priority) return a.priority > b.priority;
        if (a.hasDeny != b.hasDeny) return a.hasDeny;
        if (a.kind == 0 && a.order != b.order) return a.order < b.order;
        return a.name < b.name;
    }

    struct TagCandidate {
        const RangerDefaultPolicyEvaluator* policy;
        json request;
        ResourceMatch scope;
        int rank;
    };

    bool matchesTag(const RangerDefaultPolicyEvaluator& policy, const json& projected, bool inScope) const {
        const bool matches = tags->matcher->match(policy.resources, projected) != ResourceMatch::none;
        // The default tag evaluator trusts its repository's candidate selection.
        // A disabled trie cannot establish that selection for a different tag.
        if (!matches && disabledTrie && inScope)
            throw std::invalid_argument("tag policy applicability is ambiguous with trie lookup disabled");
        return matches;
    }

    std::vector<TagCandidate> tagCandidates(int kind, const json& request, Milliseconds instant,
                                             bool descendants) const {
        std::vector<TagCandidate> ret;
        for (const auto& p : tags->policies[kind]) {
            if (!p.validAt(instant)) continue;
            for (const auto& tag : list(request, "tags")) {
                if (!value(tag, "applicableAtAccessTime", true)) continue;
                const auto scope = tagMatchScope(tag, descendants);
                if (scope == ResourceMatch::none) continue;
                json projected = tagAccessRequest(request, tag);
                if (!matchesTag(p, projected, true)) continue;
                ret.push_back({&p, std::move(projected), scope, tagMatchRank(tag)});
            }
        }
        if (kind == 1) {
            // DATAMASK compares tag match type before evaluator priority/name.
            std::stable_sort(ret.begin(), ret.end(), [](const auto& a, const auto& b) { return a.rank < b.rank; });
        }
        return ret;
    }

    const RangerPolicyResourceMatcher& matcherFor(int kind) const {
        return kind && typedMatchers[kind - 1] ? *typedMatchers[kind - 1] : matcher;
    }

    bool audited(bool policyFlag) const {
        if (auditMode == "audit-all") return true;
        if (auditMode == "audit-none") return false;
        return policyFlag;
    }

    RangerPolicyResourceMatcher matcher;
    json definition;
    RangerResourceACLs::Hierarchies aclHierarchies;
    RangerServiceConfig config;
    bool auditEmptyService;
    bool fallbackSupported = false;
    TypedMatchers typedMatchers;
    PolicySets policies;
    std::shared_ptr<TagEvaluators> tags;
    bool disabledTrie;
    mutable RangerResourceAuditCache auditCache;
    std::string auditMode;
    bool denyEnabled = true, hasRepository = false, hasJavaScript = false;
};

const json& RangerPolicyRepository::serviceDefinition() const { return state_->definition; }

json RangerPolicyRepository::getResourceACLs(const json& request, const RangerRolesUtil* roles, bool denyService) const {
    const State& s = *state_;
    if (denyService) return RangerResourceACLs::deniedService(s.definition);
    RangerResourceACLs result;
    struct Candidate {
        const RangerDefaultPolicyEvaluator* policy;
        const json* definition;
        bool conditional;
    };
    const auto& elements = request.at("resource").at("elements");
    s.matcher.validateRequest(request, false);
    const bool descendants = str(request,"resourceMatchingScope") == "SELF_OR_DESCENDANTS";
    const auto instant = requestTimeMillis(request);
    std::lock_guard<std::mutex> lock(s.tags->evaluation);
    for (int kind = 0; kind < 3; ++kind) {
        if (!field(request,"policyType").is_null() && intField(request,"policyType") != kind) continue;
        if (!RangerResourceACLs::validHierarchy(s.aclHierarchies, kind, elements)) continue;
        std::vector<Candidate> candidates;
        for (const auto& p : s.tags->policies[kind]) {
            if (p.blocked && !p.validAt(instant)) continue;
            bool matched = false, temporal = false;
            for (const auto& tag : list(request,"tags")) {
                const bool inScope = tagMatchScope(tag,descendants) != ResourceMatch::none;
                if (!s.matchesTag(p,tagAccessRequest(request,tag),inScope)) continue;
                temporal |= value(tag,"hasValidityPeriods",false);
                matched |= inScope;
            }
            if (matched) candidates.push_back({&p,&s.tags->definition,temporal});
        }
        for (const auto& p : s.policies[kind]) {
            if (p.blocked && !p.validAt(instant)) continue;
            auto [matched, conditional] = s.matcherFor(kind).aclMatch(p.resources,request);
            if (matched) candidates.push_back({&p,&s.definition,conditional});
        }
        std::stable_sort(candidates.begin(),candidates.end(),[](const auto& a, const auto& b) {
            return State::ordered(*a.policy,*b.policy);
        });
        std::optional<int> priority;
        for (const auto& candidate : candidates) {
            const auto& policy = *candidate.policy;
            if (!policy.aclSummary) policy.aclSummary = RangerResourceACLs::summarize(policy.aclPolicy,*candidate.definition,policy.blocked,roles);
            if (!policy.blocked && !kind) {
                if (priority && *priority != policy.priority) result.finalize();
                priority = policy.priority;
            }
            const bool conditional = !policy.blocked && (candidate.conditional || !policy.windows.empty() ||
                                                        policy.hasPolicyConditions);
            result.merge(*policy.aclSummary,conditional,policy.id,policy.version);
        }
        result.finalize();
    }
    return result.result();
}

RangerPolicyRepository::RangerPolicyRepository(const json& snapshot, bool auditEmptyService,
                                               const RangerPolicyRepository* sharedTagRepository)
    : state_(std::make_shared<State>(snapshot, auditEmptyService,
                                    sharedTagRepository ? sharedTagRepository->state_.get() : nullptr)) {}

json RangerPolicyRepository::freeze(const RangerRolesUtil* roles, const RangerPolicyRepository* base) const {
    std::lock_guard<std::mutex> lock(state_->tags->evaluation);
    return state_->freeze(roles, base ? base->state_.get() : nullptr);
}

RangerPolicyRepository RangerPolicyRepository::thaw(const json& image, const RangerPolicyRepository* base) {
    RangerPolicyRepository result;
    result.state_ = std::make_shared<State>(image, base ? base->state_.get() : nullptr);
    return result;
}

std::optional<json> RangerPolicyRepository::disabledJavaScriptResult(const json& request) const {
    const auto& s = *state_;
    if (!s.hasJavaScript) return std::nullopt;
    const auto id = requestIdentity(request);
    const auto instant = requestTimeMillis(request);
    auto access = str(request, "accessType");
    if (access.empty()) access = "_any";
    const auto wanted = RequestedAccess::fromRequest(request, s.matcher.accessTypes());
    const auto rights = wanted.scriptAccesses();
    const bool includeDescendants = access == "_any" || str(request, "resourceMatchingScope") == "SELF_OR_DESCENDANTS";
    // Product contract: an applicable script in any policy type blocks ACCESS,
    // DATAMASK and ROWFILTER before priority/fallback/zone short circuits.
    const auto refusal = [&](const RangerDefaultPolicyEvaluator& p) {
        json result{{"isAllowed", false}, {"isAccessDetermined", true}, {"isAudited", s.audited(p.audit)},
                    {"policyId", p.id}, {"policyVersion", p.version}, {"reason", "JavaScript execution is disabled"}};
        if (intField(request, "policyType") != 0) result["additionalInfo"] = nullptr;
        return result;
    };
    const auto scoped = [&](const RangerDefaultPolicyEvaluator& p, const Identity& identity, const auto& matcher) {
        return p.denyAllElse || std::any_of(rights.begin(), rights.end(), [&](const auto& right) {
            return matches(p, allowItems, identity, right, matcher, false) || matches(p, denyItems, identity, right, matcher, false) ||
                   matches(p, transformItems, identity, right, matcher, false);
        });
    };
    for (int kind = 0; kind <= 2; ++kind) {
        for (const auto& p : s.policies[kind]) {
            if (!p.blocked || !p.validAt(instant)) continue;
            const auto& matcher = s.matcherFor(p.kind);
            const auto match = matcher.match(p.resources, request);
            if (match == ResourceMatch::none || (match == ResourceMatch::descendant && !includeDescendants)) continue;
            if (scoped(p, id, matcher)) return refusal(p);
        }
        for (const auto& p : s.tags->policies[kind]) {
            if (!p.blocked || !p.validAt(instant)) continue;
            for (const auto& tag : list(request, "tags")) {
                if (!value(tag, "applicableAtAccessTime", true)) continue;
                if (tagMatchScope(tag, includeDescendants) == ResourceMatch::none) continue;
                const auto projected = tagAccessRequest(request, tag);
                if (s.tags->matcher->match(p.resources, projected) != ResourceMatch::none &&
                    scoped(p, requestIdentity(projected), *s.tags->matcher)) return refusal(p);
            }
        }
    }
    return std::nullopt;
}

json RangerPolicyRepository::evaluate(const json& request) const {
    const auto& s = *state_;
    s.matcher.validateRequest(request);
    for (const auto* key : {"fallbackSupported", "isFallbackSupported"}) {
        if (!field(request, key).is_null()) throw std::invalid_argument(std::string(key) + " is a plugin option, not a native request field");
    }
    const int kind = intField(request, "policyType");
    if (kind < 0 || kind > 2) throw std::invalid_argument("unsupported request policyType");
    auto access = str(request, "accessType");
    if (access.empty()) access = "_any";
    const bool super = s.config.superUser(request);
    const bool hasInitial = super || access == "_super_user";
    const auto wanted = RequestedAccess::fromRequest(request, s.matcher.accessTypes());
    const bool composite = wanted.compositeFor(access);
    const auto id = requestIdentity(request);
    const auto instant = requestTimeMillis(request);
    const bool includeDescendants = access == "_any" || str(request, "resourceMatchingScope") == "SELF_OR_DESCENDANTS";
    const bool ignoreDescendantDeny = value(request, "isDescendantDenyIgnored", true);
    bool audit = s.auditEmptyService && !s.tags->matcher;
    json result{{"isAllowed", super}, {"isAccessDetermined", hasInitial || (s.hasRepository && !s.fallbackSupported)}, {"isAudited", s.audited(audit)},
                {"policyId", -1}, {"policyVersion", nullptr}};
    if (hasInitial) result["reason"] = "superuser";
    if (kind) result["additionalInfo"] = nullptr;
    if (!s.hasRepository && !s.tags->matcher) return result;
    if (auto refusal = disabledJavaScriptResult(request)) return *refusal;
    std::lock_guard<std::mutex> lock(s.tags->evaluation);
    const auto tagCandidates = s.tagCandidates(kind, request, instant, includeDescendants);
    std::optional<std::string> cacheKey;
    bool cacheHit = false;
    const auto lookupAudit = [&] {
        if (audit || !s.hasRepository || s.config.excludesAudit(request)) return;
        cacheKey = s.auditCache.keyFor(request);
        cacheHit = cacheKey && s.auditCache.get(*cacheKey);
        audit = cacheHit;
    };
    const auto finishAudit = [&] {
        if (audit && cacheKey && !cacheHit) s.auditCache.put(*cacheKey);
        result["isAudited"] = s.audited(audit);
    };
    int winningPriority = hasInitial ? std::numeric_limits<int>::max() : 0;
    if (kind != 0) {
        const auto& matcher = s.matcherFor(kind);
        bool final = hasInitial;
        CompositeTransforms transforms;
        const auto choose = [&](const RangerDefaultPolicyEvaluator& p, const Identity& identity, const auto& resources,
                                bool denyEnabled) {
            if (p.blocked || !hasMatchableItem(p, identity, access, wanted.types, denyEnabled)) return false;
            const auto outcome = composite ? transforms.evaluate(wanted, p, identity, resources, ignoreDescendantDeny)
                                           : matchTransform(p, identity, access, resources);
            if (!outcome) return false;
            result["isAllowed"] = true;
            result["isAccessDetermined"] = true;
            result["policyId"] = outcome->policy ? outcome->policy->id : -1;
            result["policyVersion"] = outcome->policy ? outcome->policy->version : json(nullptr);
            result["additionalInfo"] = outcome->info ? *outcome->info : json::object();
            result.erase("reason");
            return true;
        };
        bool tagSelected = hasInitial;
        for (const auto& candidate : tagCandidates) {
            const auto& p = *candidate.policy;
            const auto tagId = requestIdentity(candidate.request);
            if (!p.blocked && !p.appliesConditions(tagId)) continue;
            audit = audit || p.audit;
            if (!tagSelected && choose(p, tagId, *s.tags->matcher, s.tags->denyEnabled)) {
                tagSelected = true;
                winningPriority = p.priority;
            }
            if (tagSelected && audit) break;
        }
        lookupAudit();
        for (const auto& p : s.policies[kind]) {
            if (!p.validAt(instant)) continue;
            const auto match = matcher.match(p.resources, request);
            if (match == ResourceMatch::none || (match == ResourceMatch::descendant && !includeDescendants)) continue;
            if (!p.blocked && !p.appliesConditions(id)) continue;
            audit = audit || p.audit;
            if (tagSelected && winningPriority >= p.priority) final = true;
            if (!final) {
                choose(p, id, matcher, s.denyEnabled);
                if (result["isAllowed"] == true && !p.hasDeny) final = true;
            }
            if (final && audit) break;
        }
        finishAudit();
        return result;
    }
    CompositeResults memberResults;
    bool allowed = super, determined = hasInitial;
    const auto applyAccess = [&](const RangerDefaultPolicyEvaluator& p, const Identity& identity, const auto& resources,
                                 bool denyEnabled, ResourceMatch match) {
        if (determined || p.blocked || !hasMatchableItem(p, identity, access, wanted.types, denyEnabled)) return;
        PolicyDecision outcome;
        if (composite) {
            outcome = memberResults.evaluate(wanted, p, identity, resources, denyEnabled, ignoreDescendantDeny, match);
        } else {
            outcome = {decide(p, identity, access, resources, denyEnabled), &p};
            if (isDenied(outcome.decision) && match == ResourceMatch::descendant && ignoreDescendantDeny)
                outcome.decision = Decision::noMatch;
        }
        if (isDenied(outcome.decision) || (outcome.decision == Decision::allow && (!allowed || composite))) {
            allowed = outcome.decision == Decision::allow;
            winningPriority = outcome.origin ? outcome.origin->priority : 0;
            result["policyId"] = outcome.origin ? outcome.origin->id : -1;
            result["policyVersion"] = outcome.origin ? outcome.origin->version : json(nullptr);
            if (outcome.decision == Decision::denyAllElse) result["reason"] = "matched deny-all-else policy";
            else result.erase("reason");
            // Even the usual singleton access runs through an intermediate
            // RangerAccessResult. setAccessResultFrom copies null info to an empty map.
            if (!wanted.types.empty()) result["additionalInfo"] = json::object();
        }
        if (isDenied(outcome.decision) || (allowed && !p.hasDeny)) determined = true;
    };
    for (const auto& candidate : tagCandidates) {
        const auto& p = *candidate.policy;
        const auto tagId = requestIdentity(candidate.request);
        if (!p.blocked && !p.appliesConditions(tagId)) continue;
        audit = audit || p.audit;
        const bool wasDetermined = determined, wasAllowed = allowed;
        applyAccess(p, tagId, *s.tags->matcher, s.tags->denyEnabled, candidate.scope);
        if (!wasDetermined && (determined || (!wasAllowed && allowed)))
            result["additionalInfo"] = json::object();
        if (determined && audit) break;
    }
    const bool deniedByTag = determined && !allowed;
    determined = false;
    lookupAudit();
    for (const auto& p : s.policies[0]) {
        if (!p.validAt(instant)) continue;
        if ((deniedByTag && p.priority <= winningPriority) || (allowed && p.priority < winningPriority)) determined = true;
        if (determined && audit) break;
        const auto match = s.matcher.match(p.resources, request);
        if (match == ResourceMatch::none || (match == ResourceMatch::descendant && !includeDescendants)) continue;
        if (!p.blocked && !p.appliesConditions(id)) continue;
        audit = audit || p.audit;
        applyAccess(p, id, s.matcher, s.denyEnabled, match);
    }
    result["isAllowed"] = allowed;
    result["isAccessDetermined"] = (s.hasRepository && !s.fallbackSupported) || allowed || determined || deniedByTag || hasInitial;
    finishAudit();
    return result;
}

} // namespace ranger
