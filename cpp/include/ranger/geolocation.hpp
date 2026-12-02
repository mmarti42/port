#pragma once

#include <memory>
#include <nlohmann/json_fwd.hpp>

namespace ranger {

class RangerFileBasedGeolocationProvider {
  public:
    explicit RangerFileBasedGeolocationProvider(const nlohmann::json &snapshot);
    void enrich(nlohmann::json &request) const;

  private:
    struct State;
    std::shared_ptr<const State> state_;
};

} // namespace ranger
