#pragma once

#include "ranger/resource_matcher.hpp"
#include <optional>
#include <nlohmann/json.hpp>

namespace ranger {

// RangerPolicyRepository prunes tag service definitions and policies to the names
// of the component service before constructing item/resource evaluators.
nlohmann::json tagServiceDef(const nlohmann::json& definition, const std::string& component);
std::optional<nlohmann::json> componentTagPolicy(const nlohmann::json& source, const std::string& component);
nlohmann::json tagAccessRequest(const nlohmann::json& resourceRequest, const nlohmann::json& tag);
int tagMatchRank(const nlohmann::json& tag);
ResourceMatch tagMatchScope(const nlohmann::json& tag, bool includeDescendants);

} // namespace ranger
