#include "ranger/java_json.hpp"
#include "ranger/java_text.hpp"

#include <cmath>
#include <stdexcept>

namespace ranger {
namespace {
constexpr std::string_view marker = "\xee\x80\x80"; // U+E000, doubled when it is a literal
constexpr char hex[] = "0123456789abcdef";

bool at(std::string_view input, std::size_t pos, std::string_view what) {
    return input.substr(pos, what.size()) == what;
}

int hexUnit(std::string_view digits) {
    if (digits.size() != 4) return -1;
    int result = 0;
    for (char c : digits) {
        int digit;
        if (c >= '0' && c <= '9') digit = c - '0';
        else if (c >= 'A' && c <= 'F') digit = c - 'A' + 10;
        else if (c >= 'a' && c <= 'f') digit = c - 'a' + 10;
        else return -1;
        result = result * 16 + digit;
    }
    return result;
}

bool high(int unit) { return unit >= 0xd800 && unit <= 0xdbff; }
bool low(int unit) { return unit >= 0xdc00 && unit <= 0xdfff; }

// Preserve the two distinctions lost by a scalar-only JSON parser: lone
// UTF-16 units and the sign of a JSON integer spelled -0.
std::string shieldForParser(std::string_view input, bool& changed) {
    std::string out;
    out.reserve(input.size());
    bool quoted = false;
    for (std::size_t i = 0; i < input.size();) {
        if (input[i] == '"') quoted = !quoted;
        if (!quoted && at(input, i, "-0") &&
            (i == 0 || std::string_view(" \t\r\n[,:").find(input[i - 1]) != input.npos) &&
            (i + 2 == input.size() || std::string_view(" \t\r\n,]}").find(input[i + 2]) != input.npos)) {
            out.append("-0.0");
            changed = true;
            i += 2;
        } else if (quoted && at(input, i, marker)) {
            out.append(marker).append(marker);
            i += marker.size();
        } else if (quoted && input[i] == '\\' && i + 1 < input.size()) {
            if (input[i + 1] == 'u') {
                const int unit = hexUnit(input.substr(i + 2, 4));
                if (high(unit) && at(input, i + 6, "\\u") && low(hexUnit(input.substr(i + 8, 4)))) {
                    out.append(input.substr(i, 12));
                    i += 12;
                    continue;
                }
                if (high(unit) || low(unit)) {
                    changed = true;
                    out.append(marker).append(input.substr(i + 2, 4));
                    i += 6;
                    continue;
                }
                if (unit == 0xe000) {
                    out.append(marker).append(marker);
                    i += 6;
                    continue;
                }
            }
            out.append(input.substr(i, 2));
            i += 2;
        } else out.push_back(input[i++]);
    }
    return out;
}

std::string unshield(std::string_view input, bool onWire) {
    std::string out;
    std::size_t i = 0;
    while (i < input.size()) {
        const auto next = input.find(marker, i);
        out.append(input.substr(i, next == input.npos ? input.npos : next - i));
        if (next == input.npos) break;
        i = next + marker.size();
        if (at(input, i, marker)) {
            out.append(marker);
            i += marker.size();
        } else {
            const auto digits = input.substr(i, 4);
            const int unit = hexUnit(digits);
            if (!high(unit) && !low(unit)) throw std::logic_error("invalid escaped Java string");
            if (onWire) out.append("\\u").append(digits);
            else out += fromJavaString(std::u16string(1, static_cast<char16_t>(unit)));
            i += 4;
        }
    }
    return out;
}

std::string shieldString(std::string_view text) {
    const auto units = javaString(text);
    std::string result;
    std::size_t start = 0;
    for (std::size_t i = 0; i < units.size(); ++i) {
        const auto unit = units[i];
        if (high(unit) && i + 1 < units.size() && low(units[i + 1])) {
            ++i;
            continue;
        }
        if (unit != 0xe000 && !high(unit) && !low(unit)) continue;
        result += fromJavaString(std::u16string_view(units).substr(start, i - start));
        result.append(marker);
        if (unit == 0xe000) result.append(marker);
        else for (int shift = 12; shift >= 0; shift -= 4) result += hex[(unit >> shift) & 15];
        start = i + 1;
    }
    result += fromJavaString(std::u16string_view(units).substr(start));
    return result;
}

template <typename Json, typename Transform>
Json mapStrings(const Json& value, const Transform& transform) {
    if (value.is_string()) return transform(value.template get_ref<const std::string&>());
    if (value.is_array()) {
        auto result = Json::array();
        for (const auto& entry : value) result.push_back(mapStrings(entry, transform));
        return result;
    }
    if (value.is_object()) {
        auto result = Json::object();
        for (auto it = value.begin(); it != value.end(); ++it)
            result[transform(it.key())] = mapStrings(it.value(), transform);
        return result;
    }
    return value;
}
}

nlohmann::ordered_json parseJavaJson(std::string_view input) {
    if (input.find("\\u") != input.npos || input.find("-0") != input.npos) {
        bool changed = false;
        auto safe = shieldForParser(input, changed);
        if (changed) return mapStrings(nlohmann::ordered_json::parse(safe),
                                      [](const auto& text) { return unshield(text, false); });
    }
    return nlohmann::ordered_json::parse(input.begin(), input.end());
}

bool isJsonInteger(const nlohmann::json& value) {
    if (value.is_number_integer()) return true;
    if (!value.is_number_float()) return false;
    const auto number = value.get<double>();
    return number == 0 && std::signbit(number);
}

std::string dumpJavaJson(const nlohmann::json& value) {
    try {
        return value.dump();
    } catch (const nlohmann::json::type_error& error) {
        if (error.id != 316) throw;
    }
    return unshield(mapStrings(value, shieldString).dump(), true);
}
} // namespace ranger
