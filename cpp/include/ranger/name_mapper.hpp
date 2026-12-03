#pragma once

#include <memory>
#include <nlohmann/json.hpp>

namespace ranger {

// RangerDefaultRequestProcessor name normalization and the built-in RegEx mapper.
class RangerNameMapper {
public:
    nlohmann::json freeze() const;
    static RangerNameMapper thaw(const nlohmann::json&);
    RangerNameMapper(const nlohmann::json& snapshot, const nlohmann::json& pluginConfig);
    void transform(nlohmann::json& request) const;

private:
    class State;
    std::shared_ptr<const State> state_;
};

} // namespace ranger
