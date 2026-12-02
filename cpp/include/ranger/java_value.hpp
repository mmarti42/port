#pragma once

#include <nlohmann/json.hpp>
#include <string>

namespace ranger {
// Object.toString for values in the native Gson Map<String,Object> adapter.
std::string javaValueString(const nlohmann::json& value);
nlohmann::json orderedTokenStrings(const nlohmann::ordered_json& request);
}
