#pragma once

#include <memory>
#include <optional>
#include <nlohmann/json.hpp>

namespace ranger {

class RangerRolesUtil;

// Policies and evaluator state belonging to one security zone, or the default repository.
class RangerPolicyRepository {
public:
    RangerPolicyRepository(const nlohmann::json& snapshot, bool auditEmptyService,
                           const RangerPolicyRepository* sharedTagRepository = nullptr);
    nlohmann::json evaluate(const nlohmann::json& request) const;
    nlohmann::json getResourceACLs(const nlohmann::json& request, const RangerRolesUtil* roles,
                                   bool denyService) const;
    std::optional<nlohmann::json> disabledJavaScriptResult(const nlohmann::json& request) const;

private:
    struct State;
    std::shared_ptr<const State> state_;
};

} // namespace ranger
