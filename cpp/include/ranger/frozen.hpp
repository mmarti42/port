#pragma once

#include <optional>
#include <vector>
#include <nlohmann/json.hpp>

namespace ranger::frozen {

// The DSM wire format contains values only. Locks, addresses and mutable
// evaluation caches are process-local and are never placed in the image.
template<class T> nlohmann::json list(const std::vector<T>& values) {
    auto encoded = nlohmann::json::array();
    for (const auto& value : values) encoded.push_back(value.freeze());
    return encoded;
}

template<class T> std::vector<T> readList(const nlohmann::json& values) {
    const auto& array = values.get_ref<const nlohmann::json::array_t&>();
    std::vector<T> result;
    result.reserve(array.size());
    for (const auto& value : array) result.push_back(T::thaw(value));
    return result;
}

template<class T> nlohmann::json optional(const std::optional<T>& value) {
    return value ? value->freeze() : nlohmann::json(nullptr);
}

template<class T> std::optional<T> readOptional(const nlohmann::json& value) {
    if (value.is_null()) return {};
    return T::thaw(value);
}

} // namespace ranger::frozen
