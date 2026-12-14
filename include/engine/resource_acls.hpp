#pragma once

#include "engine/roles.hpp"
#include <array>
#include <nlohmann/json.hpp>

namespace ranger {

// RangerResourceACLs and RangerDefaultPolicyEvaluator.PolicyACLSummary.
// Enum values mirror RangerPolicyEvaluator.ACCESS_*.
class RangerResourceACLs {
public:
    using Json = nlohmann::json;
    RangerResourceACLs();
    static Json summarize(const Json& policy, const Json& serviceDef, bool blocked, const RangerRolesUtil* roles);
    static Json deniedService(const Json& serviceDef, const char* reason = nullptr);
    using Hierarchies = std::array<std::vector<std::set<std::string>>, 3>;
    static Hierarchies compileHierarchies(const Json& serviceDef);
    static bool validHierarchy(const Hierarchies& hierarchies, int kind, const Json& elements);
    void merge(const Json& summary, bool conditional, std::int64_t id, const Json& version);
    void finalize();
    const Json& result() const { return result_; }
private:
    Json result_;
};

} // namespace ranger
