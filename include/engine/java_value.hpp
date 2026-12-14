#pragma once

#include <nlohmann/json.hpp>
#include <stdexcept>
#include <string>

namespace ranger {
// Unsupported substitutions must stop the decision, including for deny rules.
struct NumericResourceToken final : std::runtime_error {
    NumericResourceToken() : std::runtime_error("Numeric resource tokens are not supported") {}
};

// Object.toString for the supported nonnumeric Gson context values.
std::string javaValueString(const nlohmann::json& value);
nlohmann::json orderedTokenStrings(const nlohmann::ordered_json& request);
}
