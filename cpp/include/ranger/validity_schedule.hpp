#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>
#include <nlohmann/json_fwd.hpp>

namespace ranger {

std::int64_t requestTimeMillis(const nlohmann::json &request);

// The optional reference is Ranger Admin's lower year bound when startTime is
// absent. Installed policies can still be evaluated after their expiration.
class RangerValidityScheduleValidator {
  public:
    static std::vector<std::string> validate(const nlohmann::json &schedule,
                                             std::optional<std::int64_t> referenceMillis = {});
};

class RangerValidityScheduleEvaluator {
  public:
    explicit RangerValidityScheduleEvaluator(const nlohmann::json &schedule);
    static RangerValidityScheduleEvaluator fromCondition(const nlohmann::json &schedule);
    bool isApplicable(std::int64_t instantMillis) const;
    nlohmann::json freeze() const;
    static RangerValidityScheduleEvaluator thaw(const nlohmann::json &image);

  private:
    struct State;
    explicit RangerValidityScheduleEvaluator(std::shared_ptr<const State> state) : state_(std::move(state)) {}
    std::shared_ptr<const State> state_;
};

} // namespace ranger
