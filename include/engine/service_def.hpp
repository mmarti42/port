#pragma once

#include <string>
#include <nlohmann/json.hpp>

namespace ranger {

inline constexpr char defaultServiceDef[] = "greenplum";

inline std::string pluginPrefixForType(const std::string& name) {
    return "ranger.plugin." + name + ".";
}

inline std::string pluginPrefix(const nlohmann::json& snapshot) {
    // Isolated name-mapper tests and restored mapper state have no ServiceDef.
    const auto def = snapshot.find("serviceDef");
    if (def == snapshot.end()) return pluginPrefixForType(defaultServiceDef);
    return pluginPrefixForType(def->at("name").get_ref<const std::string&>());
}

} // namespace ranger
