#pragma once

#include <memory>
#include <nlohmann/json.hpp>

namespace ranger {

// An in-process ACCESS evaluator for a complete Greenplum ServicePolicies document.
// The caller supplies resolved identity and owns enforcement of the result.
class RangerPolicyEngine {
public:
    explicit RangerPolicyEngine(const nlohmann::json& snapshot);
    nlohmann::json evaluate(const nlohmann::json& request) const;

private:
    struct State;
    std::shared_ptr<const State> state_;
};

} // namespace ranger
