#include "ranger/engine.hpp"
#include "ranger/resource_matcher.hpp"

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
    if (!v.is_number_integer() ||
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

std::u16string javaString(const std::string& text) {
    return std::wstring_convert<std::codecvt_utf8_utf16<char16_t>, char16_t>{}.from_bytes(text);
}

bool javaBlank(const std::string& text) {
    const auto units = javaString(text);
    return std::all_of(units.begin(), units.end(), [](char16_t ch) {
        return (ch >= 9 && ch <= 13) || (ch >= 0x1c && ch <= 0x20) || ch == 0x1680 ||
               (ch >= 0x2000 && ch <= 0x200a && ch != 0x2007) || ch == 0x2028 ||
               ch == 0x2029 || ch == 0x205f || ch == 0x3000;
    });
}

// Ranger accepts local schedule bounds, and access times with a numeric offset.
// The C++ subset uses UTC schedule bounds and never alters the process timezone.
Milliseconds parseTimestamp(const std::string& input, bool bound) {
    static const std::regex schedule(R"(^([0-9]{4})/([0-9]{2})/([0-9]{2}) ([0-9]{2}):([0-9]{2}):([0-9]{2})$)");
    static const std::regex fixture(R"(^([0-9]{4})([0-9]{2})([0-9]{2})-([0-9]{2}):([0-9]{2}):([0-9]{2})\.([0-9]{3})([+-])([0-9]{2})([0-9]{2})$)");
    static const std::regex iso(R"(^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?(?:Z|([+-])([0-9]{2}):([0-9]{2}))$)");
    std::smatch m;
    if (!(bound ? std::regex_match(input, m, schedule) :
          std::regex_match(input, m, fixture) || std::regex_match(input, m, iso))) {
        throw std::invalid_argument("invalid Ranger timestamp: " + input);
    }
    std::tm t{};
    t.tm_year = std::stoi(m[1]) - 1900;
    t.tm_mon = std::stoi(m[2]) - 1;
    t.tm_mday = std::stoi(m[3]);
    t.tm_hour = std::stoi(m[4]);
    t.tm_min = std::stoi(m[5]);
    t.tm_sec = std::stoi(m[6]);
    const auto original = t;
    // POSIX timegm normalizes invalid dates. Check the normalization explicitly.
    const auto epoch = timegm(&t);
    if (t.tm_year != original.tm_year || t.tm_mon != original.tm_mon || t.tm_mday != original.tm_mday ||
        t.tm_hour != original.tm_hour || t.tm_min != original.tm_min || t.tm_sec != original.tm_sec) {
        throw std::invalid_argument("invalid calendar date: " + input);
    }
    Milliseconds out = static_cast<Milliseconds>(epoch) * 1000;
    if (m.size() > 7 && m[7].matched) out += std::stoi((m[7].str() + "00").substr(0, 3));
    if (m.size() > 8 && m[8].matched) {
        const int hours = std::stoi(m[9]);
        const int minutes = std::stoi(m[10]);
        if (hours > 23 || minutes > 59) throw std::invalid_argument("invalid UTC offset: " + input);
        const int offset = (hours * 60 + minutes) * 60000;
        out += m[8] == "+" ? -offset : offset;
    }
    return out;
}

struct ValidityWindow {
    Milliseconds start = std::numeric_limits<Milliseconds>::min();
    Milliseconds end = std::numeric_limits<Milliseconds>::max();
};

ValidityWindow compileWindow(const json& raw) {
    rejectPresent(raw, "recurrences");
    const auto zone = str(raw, "timeZone");
    if (!zone.empty() && zone != "UTC" && zone != "Etc/UTC" && zone != "GMT") {
        throw std::invalid_argument("unsupported validity timeZone: " + zone);
    }
    const auto start = str(raw, "startTime");
    const auto end = str(raw, "endTime");
    if (start.empty() && end.empty()) throw std::invalid_argument("empty validity schedule");
    ValidityWindow window;
    if (!start.empty()) window.start = parseTimestamp(start, true);
    if (!end.empty()) window.end = parseTimestamp(end, true);
    if (window.end <= window.start) throw std::invalid_argument("endTime must be later than startTime");
    return window;
}

struct Identity {
    std::string user;
    Names groups;
    Names roles;
    std::optional<std::string> owner;
};

struct RangerDefaultPolicyItemEvaluator {
    Names users, groups, roles, grants;
    bool delegateAdmin = false;
    // The optimized Java evaluator installs its case-sensitive prefilter lazily.
    mutable bool visited = false;

    bool hasSubject(const Identity& id) const {
        return contains(users, "{USER}") || contains(groups, "public") || contains(users, id.user) ||
               (id.owner && id.user == *id.owner && contains(users, "{OWNER}")) ||
               intersects(groups, id.groups) || intersects(roles, id.roles);
    }

    bool matches(const Identity& id, const std::string& access, const RangerPolicyResourceMatcher& matcher,
                 bool recordVisit) const {
        if (!hasSubject(id)) return false;
        if (access == "_admin") return delegateAdmin;
        if (recordVisit) visited = true;
        return std::any_of(grants.begin(), grants.end(), [&](const auto& grant) {
            return matcher.sameAccess(grant, access);
        });
    }
};

enum ItemList : std::size_t { allowItems, denyItems, allowExceptions, denyExceptions };
constexpr std::array<const char*, 4> itemNames{"policyItems", "denyPolicyItems", "allowExceptions", "denyExceptions"};
using ConditionDefs = std::map<std::string, json>;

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
            throw std::invalid_argument("unsupported condition evaluator: " + className);
        }
        bool blankTemplate = false;
        if (isTemplate) {
            const auto& opts = field(def, "evaluatorOptions");
            blankTemplate = opts.is_null() || javaBlank(str(opts, "scriptTemplate"));
        }
        for (const auto& raw : list(condition, "values")) {
            const auto text = raw.get<std::string>();
            if (javaBlank(text)) continue;
            if (blankTemplate) throw std::invalid_argument("unsupported empty scriptTemplate for " + name);
            hasScript = true;
        }
    }
    return hasScript;
}

struct RangerDefaultPolicyEvaluator {
    std::int64_t id;
    json version;
    std::u16string name;
    int priority = 0, order = 0;
    bool audit = true, denyAllElse = false, hasDeny = false, blocked = false;
    CompiledResources resources;
    std::vector<ValidityWindow> windows;
    std::array<std::vector<RangerDefaultPolicyItemEvaluator>, 4> items;
    std::set<std::string> permissions;
    bool allPermissions = false;

    bool validAt(Milliseconds instant) const {
        return windows.empty() || std::any_of(windows.begin(), windows.end(), [&](const auto& w) {
            return w.start <= instant && instant <= w.end;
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
                                          const ConditionDefs& defs, bool denyEnabled) {
    RangerDefaultPolicyEvaluator p;
    p.id = integer(raw.at("id"), "id");
    p.version = field(raw, "version");
    if (!p.version.is_null()) p.version = integer(p.version, "version");
    p.name = javaString(str(raw, "name"));
    p.priority = intField(raw, "policyPriority");
    p.audit = value(raw, "isAuditEnabled", true);
    p.denyAllElse = value(raw, "isDenyAllElse", false);
    p.hasDeny = p.denyAllElse || !list(raw, "denyPolicyItems").empty();
    if (intField(raw, "policyType") != 0) throw std::invalid_argument("unsupported policyType (only ACCESS is implemented)");
    if (!str(raw, "zoneName").empty()) throw std::invalid_argument("unsupported zoneName");
    rejectPresent(raw, "dataMaskPolicyItems");
    rejectPresent(raw, "rowFilterPolicyItems");
    p.resources = matcher.compile(raw);
    p.blocked = hasScripts(raw, defs) || p.resources.usesJavaScript;
    int conditionCount = static_cast<int>(list(raw, "conditions").size());
    std::set<std::string> users, groups;
    bool everyone = p.denyAllElse;
    for (const auto& w : list(raw, "validitySchedules")) p.windows.push_back(compileWindow(w));
    for (std::size_t k = 0; k < itemNames.size(); ++k) {
        for (const auto& source : list(raw, itemNames[k])) {
            RangerDefaultPolicyItemEvaluator item;
            item.users = list(source, "users").get<Names>();
            item.groups = list(source, "groups").get<Names>();
            item.roles = list(source, "roles").get<Names>();
            item.delegateAdmin = value(source, "delegateAdmin", false);
            if (hasScripts(source, defs)) p.blocked = true;
            if (k == allowItems || denyEnabled) conditionCount += static_cast<int>(list(source, "conditions").size());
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
    for (std::size_t k = 0; k < itemNames.size() && (k == allowItems || denyEnabled); ++k) {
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

enum class Decision { noMatch, deny, allow };

Decision decide(const RangerDefaultPolicyEvaluator& p, const Identity& id, const std::string& access,
                const RangerPolicyResourceMatcher& matcher, bool denyEnabled) {
    bool ready = true, subject = false, delegated = false;
    for (std::size_t k = 0; k < itemNames.size() && (k == allowItems || denyEnabled); ++k) {
        for (const auto& item : p.items[k]) {
            ready = ready && item.visited;
            subject = subject || item.hasSubject(id);
            delegated = delegated || item.delegateAdmin;
        }
    }
    if (ready && !p.denyAllElse &&
        (!subject || !(p.allPermissions || p.permissions.count(access) || (access == "_admin" && delegated)))) {
        return Decision::noMatch;
    }
    if (denyEnabled && matches(p, denyItems, id, access, matcher) && !matches(p, denyExceptions, id, access, matcher)) {
        return Decision::deny;
    }
    if (matches(p, allowItems, id, access, matcher) && !(denyEnabled && matches(p, allowExceptions, id, access, matcher))) {
        return Decision::allow;
    }
    return p.denyAllElse ? Decision::deny : Decision::noMatch;
}

} // namespace

struct RangerPolicyEngine::State {
    explicit State(const json& snapshot) : matcher(snapshot.at("serviceDef")) {
        const auto& def = snapshot.at("serviceDef");
        if (str(def, "name") != "greenplum") throw std::invalid_argument("expected serviceDef.name greenplum");
        if (!snapshot.contains("policies") || !snapshot.at("policies").is_array()) {
            throw std::invalid_argument("full ServicePolicies.policies array is required");
        }
        if (!field(snapshot, "policyDeltas").is_null()) throw std::invalid_argument("unsupported policyDeltas");
        if (!field(snapshot, "tagPolicies").is_null()) throw std::invalid_argument("unsupported tagPolicies");
        rejectPresent(snapshot, "securityZones");
        rejectPresent(def, "contextEnrichers");
        const auto& config = field(snapshot, "serviceConfig");
        if (!config.is_null()) {
            if (!config.is_object()) throw std::invalid_argument("serviceConfig must be an object");
            for (auto it = config.begin(); it != config.end(); ++it) {
                if (it->is_null() || *it == "") continue;
                // RangerPolicyEngineImpl.ServiceConfig and the repository's audit
                // filters use fixed keys independently of the service instance name.
                // Principal transformation normally runs before the native evaluator.
                const auto& key = it.key();
                if (key == "ranger.plugin.super.users" || key == "ranger.plugin.super.groups" ||
                    key == "ranger.plugin.audit.exclude.users" || key == "ranger.plugin.audit.exclude.groups" ||
                    key == "ranger.plugin.audit.exclude.roles" || key == "ranger.plugin.audit.filters" ||
                    key.rfind("ranger.plugins.conf.ldap.", 0) == 0 || key.rfind("ranger.plugins.conf.mapping.", 0) == 0) {
                    throw std::invalid_argument("unsupported serviceConfig key: " + key);
                }
            }
        }
        auditMode = str(snapshot, "auditMode");
        denyEnabled = option(field(def, "options"), "enableDenyAndExceptionsInPolicies", true);
        ConditionDefs defs;
        for (const auto& c : list(def, "policyConditions")) {
            if (!defs.emplace(c.at("name").get<std::string>(), c).second) throw std::invalid_argument("duplicate policy condition");
        }
        // Admin can materialize this implicit condition in a downloaded service
        // definition. Quarantine it also when a producer supplies only the option.
        if (option(field(def, "options"), "enableImplicitConditionExpression", false)) {
            defs.emplace("_expression", json{{"evaluator", "org.apache.ranger.plugin.conditionevaluator.RangerScriptConditionEvaluator"}});
        }
        hasRepository = !snapshot.at("policies").empty();
        for (const auto& raw : snapshot.at("policies")) {
            if (!value(raw, "isEnabled", true)) continue;
            try {
                policies.push_back(compilePolicy(raw, matcher, defs, denyEnabled));
            } catch (const std::exception& e) {
                throw std::invalid_argument("policy " + field(raw, "id").dump() + ": " + e.what());
            }
        }
        std::stable_sort(policies.begin(), policies.end(), [](const RangerDefaultPolicyEvaluator& a, const RangerDefaultPolicyEvaluator& b) {
            if (a.priority != b.priority) return a.priority > b.priority;
            if (a.hasDeny != b.hasDeny) return a.hasDeny;
            if (a.order != b.order) return a.order < b.order;
            return a.name < b.name;
        });
    }

    bool audited(bool policyFlag) const {
        if (auditMode == "audit-all") return true;
        if (auditMode == "audit-none") return false;
        return policyFlag;
    }

    RangerPolicyResourceMatcher matcher;
    std::vector<RangerDefaultPolicyEvaluator> policies;
    std::string auditMode;
    bool denyEnabled = true, hasRepository = false;
    mutable std::mutex evaluation;
};

RangerPolicyEngine::RangerPolicyEngine(const json& snapshot)
    : state_(std::make_shared<State>(snapshot)) {}

json RangerPolicyEngine::evaluate(const json& request) const {
    const auto& s = *state_;
    s.matcher.validateRequest(request);
    for (const auto* key : {"fallbackSupported", "isFallbackSupported"}) {
        if (!field(request, key).is_null()) throw std::invalid_argument(std::string(key) + " is a plugin option, not a native request field");
    }
    if (intField(request, "policyType") != 0) throw std::invalid_argument("unsupported request policyType");
    const auto access = str(request, "accessType");
    if (access.empty() || access == "_any" || access == "_super_user") {
        throw std::invalid_argument("unsupported accessType: " + access);
    }
    const auto& context = field(request, "context");
    if (!context.is_null()) {
        for (const char* key : {"ALLACCESSTYPES", "ALLACCESSTYPEGROUPS", "IGNOREIFNOTDENIEDACCESSTYPES", "ISANYACCESS"}) {
            if (!field(context, key).is_null()) throw std::invalid_argument(std::string("unsupported composite request: ") + key);
        }
    }
    Identity id{str(request, "user"), list(request, "userGroups").get<Names>(), list(request, "userRoles").get<Names>(), {}};
    const auto& owner = field(request.at("resource"), "ownerUser");
    if (!owner.is_null()) id.owner = owner.get<std::string>();
    const auto& time = field(request, "accessTime");
    const Milliseconds instant = time.is_null() ?
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count() :
        parseTimestamp(time.get<std::string>(), false);
    const bool includeDescendants = str(request, "resourceMatchingScope") == "SELF_OR_DESCENDANTS";
    const bool ignoreDescendantDeny = value(request, "isDescendantDenyIgnored", true);
    json result{{"isAllowed", false}, {"isAccessDetermined", s.hasRepository}, {"isAudited", s.audited(!s.hasRepository)},
                {"policyId", -1}, {"policyVersion", nullptr}};
    if (!s.hasRepository) return result;

    // A disabled script is a structural restriction across priorities. Test its
    // base items before allowing ordinary evaluators to short-circuit.
    for (const auto& p : s.policies) {
        if (!p.blocked || !p.validAt(instant)) continue;
        const auto match = s.matcher.match(p.resources, request);
        if (match == ResourceMatch::none || (match == ResourceMatch::descendant && !includeDescendants)) continue;
        if (p.denyAllElse || matches(p, allowItems, id, access, s.matcher, false) || matches(p, denyItems, id, access, s.matcher, false)) {
            result["policyId"] = p.id;
            result["policyVersion"] = p.version;
            result["isAudited"] = s.audited(p.audit);
            result["reason"] = "JavaScript execution is disabled";
            return result;
        }
    }

    std::lock_guard<std::mutex> lock(s.evaluation);
    bool allowed = false, determined = false, audit = false;
    int winningPriority = 0;
    for (const auto& p : s.policies) {
        if (!p.validAt(instant)) continue;
        if (allowed && p.priority < winningPriority) determined = true;
        if (determined && audit) break;
        const auto match = s.matcher.match(p.resources, request);
        if (match == ResourceMatch::none || (match == ResourceMatch::descendant && !includeDescendants)) continue;
        audit = audit || p.audit;
        if (determined || p.blocked) continue;
        auto decision = decide(p, id, access, s.matcher, s.denyEnabled);
        if (decision == Decision::deny && match == ResourceMatch::descendant && ignoreDescendantDeny) decision = Decision::noMatch;
        if (decision == Decision::deny || (decision == Decision::allow && !allowed)) {
            allowed = decision == Decision::allow;
            winningPriority = p.priority;
            result["policyId"] = p.id;
            result["policyVersion"] = p.version;
        }
        if (decision == Decision::deny || (allowed && !p.hasDeny)) determined = true;
    }
    result["isAllowed"] = allowed;
    result["isAudited"] = s.audited(audit);
    return result;
}

} // namespace ranger
