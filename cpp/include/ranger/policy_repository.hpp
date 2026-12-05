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
    nlohmann::json freeze(const RangerRolesUtil* aclRoles, const RangerPolicyRepository* defaultRepository) const;
    static RangerPolicyRepository thaw(const nlohmann::json& image, const RangerPolicyRepository* defaultRepository);
    nlohmann::json evaluate(const nlohmann::json& request) const;
    const nlohmann::json& serviceDefinition() const;
    nlohmann::json getResourceACLs(const nlohmann::json& request, const RangerRolesUtil* roles,
                                   bool denyService) const;
    std::optional<nlohmann::json> disabledJavaScriptResult(const nlohmann::json& request) const;

private:
    RangerPolicyRepository() = default;
    struct State;
    std::shared_ptr<const State> state_;
};

} // namespace ranger
