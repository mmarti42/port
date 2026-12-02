#include "ranger/requested_access.hpp"
#include "ranger/java_text.hpp"
#include "ranger/java_hash_order.hpp"

#include <algorithm>
#include <cstdint>
#include <stdexcept>
#include <nlohmann/json.hpp>

namespace ranger {
namespace {
using Names = RequestedAccess::Names;
using nlohmann::json;

const json& field(const json& object, const char* key) {
    static const json absent;
    const auto it = object.find(key);
    return it == object.end() ? absent : *it;
}

void appendUnique(Names& names, const std::string& value) {
    if (std::find(names.begin(), names.end(), value) == names.end()) names.push_back(value);
}

Names nameSet(const json& list, bool sortAsJavaList) {
    Names ret;
    for (const auto& member : list) appendUnique(ret, member.get<std::string>());
    if (sortAsJavaList) {
        std::sort(ret.begin(), ret.end(), [&](const auto& a, const auto& b) {
            return javaString(a) < javaString(b);
        });
    }
    return ret;
}

} // namespace

RequestedAccess RequestedAccess::fromRequest(const json& request, const Names& serviceTypes) {
    RequestedAccess wanted;
    const auto& outer = field(request, "accessType");
    wanted.outer_ = outer.is_null() || outer == "" ? "_any" : outer.get<std::string>();
    const auto& context = field(request, "context");
    if (!context.is_null() && !context.is_object()) throw std::invalid_argument("context must be an object");
    const auto& ignore = field(context, "IGNOREIFNOTDENIEDACCESSTYPES");
    if (ignore.is_array()) wanted.ignoreUnlessDenied = nameSet(ignore, true);
    if (outer.is_null() || outer == "" || outer == "_any") {
        wanted.types = serviceTypes;
        wanted.any = true;
        if (field(request, "isDescendantDenyIgnored") == false) {
            for (const auto& name : serviceTypes) wanted.groups.push_back({name});
        }
    } else {
        const auto& flag = field(context, "ISANYACCESS");
        wanted.any = !flag.is_null() && flag.get<bool>();
        const auto& types = field(context, "ALLACCESSTYPES");
        wanted.types = types.is_array() ? nameSet(types, true) : Names{outer.get<std::string>()};
    }
    // Ranger's TestPolicyEngine binding decodes these into HashSet<TreeSet<String>>.
    // Their iteration order determines which member supplies the returned policy ID.
    const auto& groups = field(context, "ALLACCESSTYPEGROUPS");
    if (wanted.groups.empty() && !groups.is_null()) {
        if (!groups.is_array()) throw std::invalid_argument("ALLACCESSTYPEGROUPS requires an array of access groups");
        for (const auto& group : groups) {
            if (!group.is_array()) throw std::invalid_argument("each access group must be an array");
            auto names = nameSet(group, true);
            if (std::find(wanted.groups.begin(), wanted.groups.end(), names) == wanted.groups.end()) wanted.groups.push_back(std::move(names));
        }
    }
    javaAccessGroupOrder(wanted.groups);
    return wanted;
}

bool RequestedAccess::compositeFor(const std::string& outerAccess) const {
    return !types.empty() && (outerAccess.empty() || outerAccess == "_any" || types.size() != 1 ||
                             types.front() != outerAccess || !groups.empty() || !ignoreUnlessDenied.empty());
}

RequestedAccess::Names RequestedAccess::scriptAccesses() const {
    Names ret = types;
    if (ret.empty()) ret.push_back(outer_);
    for (const auto& type : ignoreUnlessDenied) appendUnique(ret, type);
    for (const auto& group : groups) {
        for (const auto& type : group) appendUnique(ret, type);
    }
    return ret;
}

RequestedAccess::Combined RequestedAccess::combine(const std::map<std::string, bool>& decisions) const {
    std::optional<std::string> allowedBy;
    bool allSatisfied = true;
    const auto checkGroup = [&](const Names& group) -> std::optional<std::string> {
        std::optional<std::string> deniedBy;
        bool complete = true, exempt = !ignoreUnlessDenied.empty();
        for (const auto& member : group) {
            const auto it = decisions.find(member);
            if (it == decisions.end()) complete = false;
            else if (it->second) {
                if (!allowedBy) allowedBy = member;
                return {};
            } else if (!deniedBy) deniedBy = member;
            if (std::find(ignoreUnlessDenied.begin(), ignoreUnlessDenied.end(), member) == ignoreUnlessDenied.end()) {
                exempt = false;
            }
        }
        if (complete && deniedBy) return deniedBy;
        if (!exempt) allSatisfied = false;
        return {};
    };
    if (groups.empty()) {
        if (auto denied = checkGroup(types)) return {false, *denied};
    } else {
        for (const auto& group : groups) {
            if (auto denied = checkGroup(group)) return {false, *denied};
        }
    }
    if (!allSatisfied) return {std::nullopt, {}};
    return {true, allowedBy.value_or("")};
}

} // namespace ranger
