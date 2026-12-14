#pragma once

#include <memory>
#include <string>
#include <vector>
#include <nlohmann/json.hpp>

namespace ranger {

struct RangerEngineInputs {
    nlohmann::ordered_json servicePolicies;
    nlohmann::ordered_json roles, serviceTags, userStore;
    nlohmann::ordered_json pluginConfig, geoData;
};

// In-process policy evaluation from fully materialized Greenplum snapshots.
class RangerPolicyEngine {
public:
    explicit RangerPolicyEngine(const nlohmann::json& snapshot);
    static RangerPolicyEngine fromOrderedJson(const nlohmann::ordered_json& snapshot);
    static RangerPolicyEngine fromSnapshots(RangerEngineInputs inputs);
    // Export compiled evaluators, including selector programs and grant indexes.
    // thaw binds process-local objects without invoking the policy compiler.
    nlohmann::json freeze() const;
    static RangerPolicyEngine thaw(const nlohmann::json& image);
    nlohmann::json evaluate(const nlohmann::json& request) const;
    nlohmann::json getResourceACLs(const nlohmann::json& request) const;
    nlohmann::json evaluateOrdered(const nlohmann::ordered_json& request) const;
    const nlohmann::json& serviceDefinition() const;
    nlohmann::json getResourceACLsOrdered(const nlohmann::ordered_json& request) const;

private:
    RangerPolicyEngine() = default;
    RangerPolicyEngine(const nlohmann::json& snapshot, const std::vector<std::string>& userOrder,
                       const std::vector<std::string>& zoneOrder);
    nlohmann::json evaluate(const nlohmann::json&, const nlohmann::json& tokenText) const;
    nlohmann::json getResourceACLs(const nlohmann::json&, const nlohmann::json& tokenText) const;
    struct State;
    std::shared_ptr<const State> state_;
};

} // namespace ranger
