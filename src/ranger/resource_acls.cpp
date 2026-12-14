#include "ranger/resource_acls.hpp"
#include "ranger/resource_matcher.hpp"
#include "ranger/java_text.hpp"
#include "ranger/transforms.hpp"

#include <algorithm>
#include <set>

namespace ranger {
namespace {
using nlohmann::json;
struct JavaStringOrder {
    bool operator()(const std::string& a, const std::string& b) const { return javaString(a) < javaString(b); }
};
using Names = std::set<std::string, JavaStringOrder>;
constexpr int denied = -1, undetermined = 0, allowed = 1, conditional = 2;
enum class Kind { deny, denyException, allow, allowException };
constexpr auto disabled = "JavaScript execution is disabled";
const json empty = json::array();

const json& field(const json& obj, const char* key) {
    const auto it = obj.find(key);
    return it == obj.end() || it->is_null() ? empty : *it;
}

bool has(const json& names, const char* name) { return std::find(names.begin(), names.end(), name) != names.end(); }
bool isPublic(const json& item) { return has(field(item, "users"), "{USER}") || has(field(item, "groups"), "public"); }
bool hasConditions(const json& item) { return !field(item, "conditions").empty(); }
json blank() {
    return {{"users", json::object()}, {"groups", json::object()}, {"roles", json::object()},
            {"dataMasks", json::array()}, {"rowFilters", json::array()}};
}

void prunePublic(json& acls) {
    auto& groups = acls["groups"];
    if (!groups.contains("public")) return;
    for (const auto& [right, entry] : groups.at("public").items()) {
        const auto result = entry.at("result").get<int>();
        if (result != allowed && result != denied) continue;
        for (auto key : {"users", "groups"}) {
            auto& principals = acls[key];
            for (auto it = principals.begin(); it != principals.end();) {
                if (std::string_view(key) == "groups" && it.key() == "public") { ++it; continue; }
                auto old = it->find(right);
                if (old != it->end()) {
                    if (entry.contains("reason") && !old->contains("reason")) *old = entry;
                    if (!old->value("isFinal", false)) it->erase(old);
                }
                if (it->empty()) it = principals.erase(it); else ++it;
            }
        }
    }
}

void add(json& block, const std::string& name, const std::string& right, Kind kind, int value) {
    auto& permissions = block.emplace(name, json::object()).first.value();
    if (!permissions.contains(right)) {
        if (kind == Kind::allow || kind == Kind::deny) permissions[right] = {{"result", value}};
        return;
    }
    auto& previous = permissions[right]["result"];
    int old = previous.get<int>();
    if (value == denied) previous = old == conditional ? denied : std::max(kind == Kind::deny ? denied : undetermined, old-1);
    if (value == allowed) {
        if (old != conditional) previous = std::min(kind == Kind::allow ? allowed : undetermined, old+1);
        else if (kind == Kind::allow) previous = allowed;
    }
    if (value == conditional && old == undetermined) previous = conditional;
}

Names accessNames(const json& item, const json& def, bool scripted) {
    Names names;
    for (const auto& grant : field(item, "accesses")) {
        if (scripted && grant.contains("isAllowed") && grant.at("isAllowed") == false) continue;
        const auto name = grant.at("type").get<std::string>();
        names.insert(name);
        for (const auto& access : field(def, "accessTypes")) {
            if (RangerPolicyResourceMatcher::sameAccess(name, access.at("name").get<std::string>()))
                for (const auto& implied : field(access, "impliedGrants")) names.insert(implied.get<std::string>());
        }
    }
    if (field(item, "delegateAdmin") == true) names.insert("_admin");
    return names;
}

void process(json& result, const json& items, Kind kind, bool uncertain, const json& def, bool scripted) {
    const bool exception = kind == Kind::denyException || kind == Kind::allowException;
    for (const auto& item : items) {
        int value = kind == Kind::deny || kind == Kind::allowException ? denied : allowed;
        if (!scripted && (uncertain || hasConditions(item))) {
            if (exception) continue;
            value = conditional;
        }
        for (const auto& right : accessNames(item, def, scripted)) {
            for (const auto& user : field(item, "users")) {
                auto name = user.get<std::string>();
                if (name != "{USER}" && !javaBlank(name)) add(result["users"], name, right, kind, value);
            }
            for (const auto& group : field(item, "groups")) {
                if (group != "public") add(result["groups"], group.get<std::string>(), right, kind, value);
            }
            if (isPublic(item)) add(result["groups"], "public", right, kind, value);
            for (const auto& role : field(item, "roles")) add(result["roles"], role.get<std::string>(), right, kind, value);
        }
    }
}

bool uncertainExceptions(const json& items, const json& exceptions) {
    if (exceptions.empty()) return false;
    for (const auto& item : exceptions)
        if (hasConditions(item) || (!field(item, "groups").empty() && !has(field(item,"groups"),"public"))) return true;
    return std::any_of(items.begin(), items.end(), isPublic) && !std::any_of(exceptions.begin(), exceptions.end(), isPublic);
}

void denyElse(json& result, const json& def) {
    for (const auto& access : field(def, "accessTypes")) {
        auto right = access.at("name").get<std::string>();
        if (RangerPolicyResourceMatcher::sameAccess(right, "all")) continue;
        for (auto key : {"users", "groups"})
            for (auto& rights : result[key])
                if (!rights.contains(right) || rights.at(right).at("result") == undetermined) rights[right] = {{"result", denied}};
    }
    auto& pub = result["groups"]["public"];
    for (const auto& access : field(def, "accessTypes")) {
        auto right = access.at("name").get<std::string>();
        if (RangerPolicyResourceMatcher::sameAccess(right, "all")) continue;
        if (pub.contains(right)) continue;
        int decision = denied;
        for (auto key : {"users", "groups"})
            for (const auto& [name, rights] : result[key].items())
                if ((std::string_view(key) != "groups" || name != "public") && rights.at(right).at("result") != denied) decision = conditional;
        pub[right] = {{"result", decision}};
    }
}

json typed(const json& item, int kind) {
    auto names = [&](const char* key) { Names set; for (const auto& s : field(item,key)) set.insert(s.get<std::string>()); return set; };
    Names users=names("users"), groups=names("groups"), rights;
    if (users.erase("{USER}")) groups.insert("public");
    for (const auto& grant : field(item,"accesses")) rights.insert(grant.at("type").get<std::string>());
    json out{{"users",users},{"groups",groups},{"roles",names("roles")},{"accessTypes",rights},
             {"isConditional",hasConditions(item) || users.count("{OWNER}") != 0}};
    if (kind == 1) {
        auto mask = compileTransformObligation(item, kind).additionalInfo;
        if (!mask.is_null()) out["maskInfo"] = {{"dataMaskType",mask.at("maskType")},
            {"conditionExpr",mask.at("maskCondition")},{"valueExpr",mask.at("maskedValue")}};
    } else {
        auto filter = item.find("rowFilterInfo");
        if (filter != item.end() && filter->is_object())
            out["filterInfo"] = {{"filterExpr",filter->value("filterExpr",json(nullptr))}};
    }
    return out;
}
} // namespace

RangerResourceACLs::RangerResourceACLs() : result_(blank()) {}

RangerResourceACLs::Hierarchies RangerResourceACLs::compileHierarchies(const json& def) {
    Hierarchies hierarchies;
    std::map<std::string,std::string> parents;
    for (const auto& d : field(def, "resources")) {
        const auto parent = d.find("parent");
        parents[d.at("name").get<std::string>()] = parent != d.end() && parent->is_string() ? parent->get<std::string>() : "";
    }
    for (int kind = 0; kind < 3; ++kind) {
        const auto& spec = kind == 0 ? def : field(def, kind == 1 ? "dataMaskDef" : "rowFilterDef");
        const auto& dimensions = field(spec, "resources");
        std::set<std::string> branches;
        for (const auto& d : dimensions) branches.insert(parents[d.at("name").get<std::string>()]);
        for (const auto& d : dimensions) {
            std::string name = d.at("name").get<std::string>();
            if (branches.count(name) && field(d, "isValidLeaf") != true) continue;
            std::set<std::string> keys;
            while (!name.empty() && keys.insert(name).second) name = parents[name];
            if (name.empty()) hierarchies[kind].push_back(std::move(keys));
        }
    }
    return hierarchies;
}

bool RangerResourceACLs::validHierarchy(const Hierarchies& hierarchies, int kind, const json& elements) {
    if (!elements.is_object()) return false;
    for (const auto& allowed : hierarchies[kind]) {
        if (kind != 0 && elements.size() != allowed.size()) continue;
        auto it = elements.begin();
        while (it != elements.end() && allowed.count(it.key())) ++it;
        if (it == elements.end()) return true;
    }
    return false;
}

json RangerResourceACLs::summarize(const json& source, const json& def, bool blocked, const RangerRolesUtil* roles) {
    json resolved;
    if (roles) {
        resolved = source;
        for (auto key : {"policyItems","denyPolicyItems","denyExceptions","allowExceptions","dataMaskPolicyItems","rowFilterPolicyItems"}) {
            if (resolved.contains(key)) for (auto& item : resolved[key]) roles->expandPolicyItem(item);
        }
    }
    const auto& p = roles ? resolved : source;
    auto result = blank();
    int kind = p.contains("policyType") && !p.at("policyType").is_null() ? p.at("policyType").get<int>() : 0;
    if (blocked) {
        if (kind == 0) {
            process(result, field(p,"denyPolicyItems"), Kind::deny, false, def, true);
            process(result, field(p,"policyItems"), Kind::deny, false, def, true);
        } else process(result, field(p,kind == 1 ? "dataMaskPolicyItems" : "rowFilterPolicyItems"), Kind::deny, false, def, true);
    } else if (kind) {
        for (const auto& item : field(p, kind == 1 ? "dataMaskPolicyItems" : "rowFilterPolicyItems")) {
            result[kind == 1 ? "dataMasks" : "rowFilters"].push_back(typed(item,kind));
        }
        return result;
    } else {
        for (bool deny : {true,false}) {
            const auto& items = field(p, deny ? "denyPolicyItems" : "policyItems");
            const auto& except = field(p, deny ? "denyExceptions" : "allowExceptions");
            bool uncertain = uncertainExceptions(items,except);
            process(result,items,deny ? Kind::deny : Kind::allow,uncertain,def,false);
            if (!uncertain) process(result,except,deny ? Kind::denyException : Kind::allowException,false,def,false);
        }
        prunePublic(result);
    }
    if (field(p,"isDenyAllElse") == true) denyElse(result,def);
    if (blocked) {
        for (auto key : {"users","groups","roles"})
            for (auto& rights : result[key])
                for (auto& value : rights) value = {{"result",denied},{"reason",disabled},{"isFinal",true}};
    }
    return result;
}

void RangerResourceACLs::merge(const json& part, bool temporal, std::int64_t id, const json& version) {
    for (auto key : {"users","groups","roles"}) {
        for (const auto& [name, rights] : part.at(key).items()) {
            for (const auto& [right, entry] : rights.items()) {
                auto& dest = result_[key][name][right];
                if (dest.contains("reason")) continue;
                if (entry.contains("reason")) dest = entry;
                else {
                    int decision = temporal ? conditional : entry.at("result").get<int>();
                    if (decision == undetermined) decision = denied;
                    if (!dest.is_null() && decision == conditional) continue;
                    if (dest.is_null() || !dest.value("isFinal", false)) dest = {{"result",decision},{"isFinal",decision==denied}};
                }
                dest["policyId"] = id;
                dest["policyVersion"] = version;
            }
        }
    }
    for (auto key : {"dataMasks","rowFilters"}) {
        for (auto item : part.at(key)) {
            if (temporal) item["isConditional"] = true;
            result_[key].push_back(std::move(item));
        }
    }
}

void RangerResourceACLs::finalize() {
    prunePublic(result_);
    for (auto key : {"users","groups","roles"})
        for (auto& principal : result_[key])
            for (auto& right : principal) right["isFinal"] = true;
}

json RangerResourceACLs::deniedService(const json& def, const char* reason) {
    RangerResourceACLs acl;
    auto summary = blank();
    denyElse(summary, def);
    for (auto& entry : summary["groups"]["public"]) {
        entry["reason"] = reason ? reason : disabled;
        entry["isFinal"] = true;
    }
    acl.merge(summary, false, -1, nullptr);
    return acl.result();
}
} // namespace ranger
