#include "ranger/roles.hpp"
#include "ranger/java_hash_order.hpp"
#include "ranger/resource_matcher.hpp"
#include <algorithm>
#include <stdexcept>
#include <nlohmann/json.hpp>

namespace ranger {
namespace {

using nlohmann::json;
const json& members(const json& role, const char* field) {
    static const json empty = json::array();
    const auto it = role.find(field);
    if (it == role.end() || it->is_null()) return empty;
    if (!it->is_array()) throw std::invalid_argument(std::string(field) + " must be an array");
    return *it;
}

void appendDistinct(std::vector<std::string>& values, const std::string& value) {
    if (std::find(values.begin(), values.end(), value) == values.end()) values.push_back(value);
}

} // namespace

void RangerRolesUtil::expandPolicyItem(json& item) const {
    const auto& roles = members(item, "roles");
    if (roles.empty()) return;
    const auto resolve = [&](const char* key, const Index& forward) {
        std::set<std::string> names;
        for (const auto& member : members(item, key)) names.insert(member.get<std::string>());
        for (const auto& [member, effective] : forward) {
            for (const auto& role : roles) {
                if (std::find(effective.begin(), effective.end(), role.get<std::string>()) != effective.end()) {
                    names.insert(member);
                    break;
                }
            }
        }
        item[key] = names;
    };
    resolve("users", byUser_);
    resolve("groups", byGroup_);
    item["roles"] = json::array();
}

RangerRolesUtil::RangerRolesUtil(const json& roles) {
    if (!roles.is_object()) throw std::invalid_argument("roles must be a RangerRoles document");
    std::map<std::string, const json*> definitions;
    for (const auto& role : members(roles, "rangerRoles")) {
        definitions.emplace(role.at("name").get<std::string>(), &role);
    }
    // A user of an inner role acquires every enclosing role. Resolve cycles
    // once per root before publishing the two forward membership indexes.
    for (const auto& roleEntry : members(roles, "rangerRoles")) {
        const auto& root = roleEntry.at("name").get_ref<const std::string&>();
        std::vector<std::string> pending{root};
        std::set<std::string> visited;
        while (!pending.empty()) {
            std::string name = std::move(pending.back());
            pending.pop_back();
            auto it = definitions.find(name);
            if (it == definitions.end() || !visited.insert(name).second) continue;
            const auto& role = *it->second;
            const auto add = [&](Index& index, const char* field) {
                for (const auto& principal : members(role, field)) {
                    const auto member = principal.find("name");
                    if (member != principal.end() && !member->is_null() && *member != "")
                        appendDistinct(index[member->get<std::string>()], root);
                }
            };
            add(byUser_, "users");
            add(byGroup_, "groups");
            for (const auto& inner : members(role, "roles")) {
                if (inner.contains("name") && inner.at("name").is_string())
                    pending.push_back(inner.at("name").get<std::string>());
            }
        }
    }
    for (auto* index : {&byUser_, &byGroup_})
        for (auto& pair : *index) javaHashSetOrder(pair.second);
}

std::vector<std::string> RangerRolesUtil::forUserAndGroups(const std::string& user, const json& groups) const {
    std::vector<std::string> result;
    const auto collect = [&](const Index& map, const std::string& name) {
        const auto it = map.find(name);
        if (it != map.end()) {
            for (const auto& role : it->second) appendDistinct(result, role);
        }
    };
    if (!user.empty()) collect(byUser_, user);
    if (!groups.is_null() && !groups.is_array()) throw std::invalid_argument("userGroups must be an array");
    for (const auto& group : groups) if (!group.is_null()) collect(byGroup_, group.get<std::string>());
    collect(byGroup_, "public");
    javaHashSetOrder(result);
    return result;
}

json RangerRolesUtil::freeze() const {
    return {{"byUser", byUser_}, {"byGroup", byGroup_}};
}

RangerRolesUtil RangerRolesUtil::thaw(const json& raw) {
    RangerRolesUtil result;
    raw.at("byUser").get_to(result.byUser_);
    raw.at("byGroup").get_to(result.byGroup_);
    return result;
}

} // namespace ranger
