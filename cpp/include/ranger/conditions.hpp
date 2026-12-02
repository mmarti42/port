#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <vector>
#include <nlohmann/json.hpp>

namespace ranger {

// Standard Greenplum evaluators from org.apache.ranger.plugin.conditionevaluator.
class RangerPolicyConditions {
  public:
    using Definitions = std::map<std::string, nlohmann::json>;
    using Predicate = std::function<bool(const nlohmann::json &, std::int64_t)>;
    RangerPolicyConditions() = default;
    RangerPolicyConditions(const nlohmann::json &conditions, const Definitions &definitions);
    bool matches(const nlohmann::json &request, std::int64_t instantMillis) const;

  private:
    std::vector<Predicate> predicates_;
};

} // namespace ranger
