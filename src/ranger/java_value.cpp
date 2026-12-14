#include "ranger/java_value.hpp"

#include <utility>

namespace ranger {
namespace {

// A JSON number in a token, including an integer nested in a collection,
// would require Gson's Double.toString semantics. Do not silently substitute
// a different spelling or drop a selector from a deny policy.
template<typename Json>
bool appendTokenValue(const Json& value, std::string& out) {
    if (value.is_number()) return false;
    if (value.is_string()) {
        out += value.template get_ref<const std::string&>();
    } else if (value.is_structured()) {
        out += value.is_object() ? '{' : '[';
        for (auto it = value.begin(); it != value.end(); ++it) {
            if (it != value.begin()) out += ", ";
            if (value.is_object()) {
                out += it.key();
                out += '=';
            }
            if (!appendTokenValue(*it, out)) return false;
        }
        out += value.is_object() ? '}' : ']';
    } else {
        out += value.dump();
    }
    return true;
}

} // namespace

std::string javaValueString(const nlohmann::json& value) {
    std::string result;
    if (!appendTokenValue(value, result)) throw NumericResourceToken{};
    return result;
}

nlohmann::json orderedTokenStrings(const nlohmann::ordered_json& value) {
    auto result = nlohmann::json::object();
    const auto context = value.find("context");
    if (context == value.end() || !context->is_object()) return result;
    for (auto it = context->begin(); it != context->end(); ++it) {
        if (it.key().compare(0, 6, "token:") != 0 || !it->is_structured()) continue;
        // Preserve insertion order for supported collections. Leave unsupported
        // values to javaValueString so unused tokens cannot block a request.
        std::string text;
        if (appendTokenValue(*it, text)) result[it.key()] = std::move(text);
    }
    return result;
}
} // namespace ranger
