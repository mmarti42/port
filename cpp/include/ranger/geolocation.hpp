#pragma once

#include <memory>
#include <nlohmann/json_fwd.hpp>

namespace ranger {

class RangerFileBasedGeolocationProvider {
  public:
    nlohmann::json freeze() const;
    static RangerFileBasedGeolocationProvider thaw(const nlohmann::json&);
    explicit RangerFileBasedGeolocationProvider(const nlohmann::json &snapshot);
    void enrich(nlohmann::json &request) const;

  private:
    RangerFileBasedGeolocationProvider() = default;
    struct State;
    std::shared_ptr<const State> state_;
};

} // namespace ranger
