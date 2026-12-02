#include "ranger/java_value.hpp"

#include <boost/multiprecision/cpp_int.hpp>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <optional>
#include <stdexcept>

namespace ranger {
namespace {

using Big = boost::multiprecision::cpp_int;
using UInt = std::uint64_t;

struct Decimal {
    std::string digits;
    int exponent;
};

Decimal scientific(double n, int precision = -1) {
    char buffer[40];
    auto converted = precision < 0
        ? std::to_chars(buffer, buffer + sizeof(buffer), n, std::chars_format::scientific)
        : std::to_chars(buffer, buffer + sizeof(buffer), n, std::chars_format::scientific, precision);
    if (converted.ec != std::errc{}) throw std::runtime_error("double conversion failed");
    const std::string s(buffer, converted.ptr);
    const auto at = s.find('e');
    std::string digits = s.substr(0, at);
    if (digits.size() > 1) digits.erase(1, 1);
    return {std::move(digits), std::stoi(s.substr(at + 1))};
}

int bitLength(UInt n) {
    int bits = 0;
    while (n) { n >>= 1; ++bits; }
    return bits;
}

std::int64_t signedBits(UInt n) {
    std::int64_t result;
    std::memcpy(&result, &n, sizeof(n));
    return result;
}

// FloatingDecimal's fast signed-long branch in JDK 17 intentionally wraps
// the remainder and the margin. Unsigned arithmetic makes that defined in C++.
std::optional<Decimal> longQuotient(UInt mantissa, int binaryPower, int e) {
    int shift = binaryPower - e;
    int marginPower = shift - 1 - (mantissa == (UInt{1} << 52));
    int scale = std::max(0, -marginPower);
    UInt divisor = 1;
    for (int i = 0; i < e; ++i) divisor *= 5;
    if (bitLength(10 * divisor) + scale >= 64 || bitLength(mantissa) + shift + scale >= 64) return {};
    divisor <<= scale;
    UInt numerator = mantissa << (shift + scale);
    if (numerator < divisor) return {};
    UInt margin = UInt{1} << (marginPower + scale);
    UInt coefficient = 0;
    for (int i = 0; i < 18; ++i) {
        coefficient = 10 * coefficient + numerator / divisor;
        numerator = 10 * (numerator % divisor);
        margin *= 10;
        bool low = signedBits(margin) <= 0 || numerator < margin;
        bool high = signedBits(margin) <= 0 || signedBits(numerator + margin) > signedBits(10 * divisor);
        if (i == 0 || (!low && !high)) continue;
        auto diff = signedBits(2 * numerator - 10 * divisor);
        if (high && (!low || diff > 0 || (diff == 0 && coefficient % 2))) ++coefficient;
        auto digits = std::to_string(coefficient);
        if (static_cast<int>(digits.size()) > i + 1) ++e;
        return Decimal{std::move(digits), e};
    }
    return {};
}

bool insideMargin(const Decimal& candidate, UInt mantissa, int binaryPower, int marginPower) {
    Big denominator = 1, numerator(candidate.digits);
    const int power = candidate.exponent - static_cast<int>(candidate.digits.size()) + 1;
    Big ten = boost::multiprecision::pow(Big(10), static_cast<unsigned>(std::abs(power)));
    if (power < 0) denominator = ten;
    else numerator *= ten;
    // Scale decimal, exact binary value and strict half-ULP margin to integers.
    const auto scale = std::max({0, -binaryPower, -marginPower});
    Big delta = (numerator << scale) - ((denominator * mantissa) << (binaryPower + scale));
    if (delta < 0) delta = -delta;
    return delta < (denominator << (marginPower + scale));
}

Decimal javaScientific(double n) {
    UInt word;
    std::memcpy(&word, &n, sizeof(word));
    const auto rawExponent = static_cast<int>(word >> 52);
    const UInt fraction = word & ((UInt{1} << 52) - 1);
    const UInt mantissa = fraction | (rawExponent ? (UInt{1} << 52) : 0);
    const int power = rawExponent ? rawExponent - 1023 - 52 : -1074;
    if (n >= 0x1p53 && n < 0x1p63) {
        UInt scale = 1;
        const auto half = UInt{1} << std::max(0, power - 2);
        while (half / scale >= 10) scale *= 10;
        auto digits = std::to_string((static_cast<UInt>(n) + scale / 2) / scale * scale);
        const int e = static_cast<int>(digits.size()) - 1;
        return {std::move(digits), e};
    }
    auto decimal = scientific(n);
    if (n >= 0x1p63 && n < 1e27) {
        if (auto fast = longQuotient(mantissa, power, decimal.exponent)) return *fast;
    }
    if (decimal.digits.size() == 1 && decimal.digits != "1") decimal = scientific(n, 1);
    const bool powerOfTwo = (mantissa & (mantissa - 1)) == 0;
    if (!powerOfTwo && (word & 1)) return decimal;
    int marginPower = power - (powerOfTwo ? 2 : 1);
    for (int p = static_cast<int>(decimal.digits.size()); p <= 18; ++p) {
        if (insideMargin(decimal, mantissa, power, marginPower)) break;
        decimal = scientific(n, p);
    }
    return decimal;
}

std::string javaDouble(double value) {
    if (!std::isfinite(value))
        return std::isnan(value) ? "NaN" : std::signbit(value) ? "-Infinity" : "Infinity";
    const std::string sign = std::signbit(value) ? "-" : "";
    const double n = std::abs(value);
    if (n == 0) return sign + "0.0";
    if (n >= .001 && n < 1e7) {
        char buffer[48];
        auto end = std::to_chars(buffer, buffer + sizeof(buffer), n, std::chars_format::fixed);
        std::string digits(buffer, end.ptr);
        return sign + digits + (digits.find('.') == std::string::npos ? ".0" : "");
    }
    auto decimal = javaScientific(n);
    auto& digits = decimal.digits;
    while (digits.size() > 1 && digits.back() == '0') digits.pop_back();
    return sign + digits.substr(0, 1) + "." + (digits.size() == 1 ? "0" : digits.substr(1)) + "E" + std::to_string(decimal.exponent);
}

template<typename Json>
std::string render(const Json& value) {
    if (value.is_string()) return value.template get<std::string>();
    if (value.is_number()) return javaDouble(value.template get<double>());
    if (!value.is_structured()) return value.dump();
    std::string out = value.is_object() ? "{" : "[";
    bool first = true;
    for (auto it = value.begin(); it != value.end(); ++it) {
        if (!first) out += ", ";
        first = false;
        if (value.is_object()) out += it.key() + "=";
        out += render(*it);
    }
    return out + (value.is_object() ? "}" : "]");
}
} // namespace

std::string javaValueString(const nlohmann::json& value) { return render(value); }

nlohmann::json orderedTokenStrings(const nlohmann::ordered_json& value) {
    auto result = nlohmann::json::object();
    const auto context = value.find("context");
    if (context == value.end() || !context->is_object()) return result;
    for (auto it = context->begin(); it != context->end(); ++it) {
        // Only token keys are consumed by StringTokenReplacer. Preserve the
        // insertion order of nested LinkedTreeMaps before converting the request.
        if (it.key().compare(0, 6, "token:") == 0 && it->is_structured())
            result[it.key()] = render(*it);
    }
    return result;
}
} // namespace ranger
