#pragma once

#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>
#include <nlohmann/json_fwd.hpp>

namespace ranger {

// RangerAccessRequestUtil's requested access sets. Each group is an OR;
// all groups must be satisfied. The origin identifies the member result to copy.
struct RequestedAccess {
    using Names = std::vector<std::string>;
    using Combined = std::pair<std::optional<bool>, std::string>;

    Names types, ignoreUnlessDenied;
    std::vector<Names> groups;
    bool any = false;

    static RequestedAccess fromRequest(const nlohmann::json& request, const Names& serviceTypes);
    bool compositeFor(const std::string& outerAccess) const;
    Names scriptAccesses() const;
    Combined combine(const std::map<std::string, bool>& decisions) const;
private:
    std::string outer_;
};

} // namespace ranger
