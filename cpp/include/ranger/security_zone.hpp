#pragma once

#include "ranger/resource_matcher.hpp"

namespace ranger {

struct ZoneSelection {
    std::vector<std::string> primary;
    std::vector<std::string> fallback;
    std::vector<std::string> matched;
    bool scriptSelector = false;
};

class RangerSecurityZoneMatcher {
public:
    RangerSecurityZoneMatcher(const nlohmann::json& serviceDef, const nlohmann::json& zones,
                              const std::vector<std::string>& zoneOrder);
    ZoneSelection select(const nlohmann::json& request) const;

private:
    struct Selector {
        std::string zone;
        CompiledResources resources;
    };
    RangerPolicyResourceMatcher matcher_;
    std::vector<Selector> selectors_;
    std::vector<std::string> names_;
};

} // namespace ranger
