#pragma once

#include <nlohmann/json.hpp>
#include <string>
#include <string_view>

namespace ranger {
// Gson accepts escaped unpaired UTF-16 units. The DOM represents them in WTF-8.
nlohmann::ordered_json parseJavaJson(std::string_view input);
std::string dumpJavaJson(const nlohmann::json& value);
bool isJsonInteger(const nlohmann::json& value);
}
