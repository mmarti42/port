#pragma once

#include "ranger/resource_matcher.hpp"

namespace ranger {

struct ZoneSelection {
    std::vector<std::string> primary;
    std::vector<std::string> fallback;
    std::vector<std::string> matched;
    bool scriptSelector = false;
    bool hasCandidates = false;
};

class RangerSecurityZoneMatcher {
public:
    RangerSecurityZoneMatcher(const nlohmann::json& serviceDef, const nlohmann::json& zones,
                              const std::vector<std::string>& zoneOrder);
    ZoneSelection select(const nlohmann::json& request) const;

private:
    struct Prefix {
        std::u16string text;
        bool subtree;
    };
    struct Selector {
        std::string zone;
        CompiledResources resources;
        std::string leaf;
        std::map<std::string,std::vector<Prefix>> prefixes;
    };
    bool candidate(const Selector& selector, const nlohmann::json& elements) const;
    RangerPolicyResourceMatcher matcher_;
    std::vector<Selector> selectors_;
    std::vector<std::string> names_;
};

} // namespace ranger
