#pragma once

#include <map>
#include <set>
#include <string>
#include <vector>
#include <nlohmann/json_fwd.hpp>

namespace ranger {

class RangerRolesUtil {
public:
    explicit RangerRolesUtil(const nlohmann::json& roles);
    std::vector<std::string> forUserAndGroups(const std::string& user, const nlohmann::json& groups) const;
    void expandPolicyItem(nlohmann::json& item) const;

private:
    using Index = std::map<std::string, std::vector<std::string>>;
    Index byUser_, byGroup_;
};

} // namespace ranger
