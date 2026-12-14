#pragma once

#include <algorithm>
#include <string>
#include <string_view>

namespace ranger {

// UTF-8 for Unicode scalars, WTF-8 for an unpaired Java UTF-16 code unit.
std::u16string javaString(std::string_view text);
// Decode scalar UTF-8 directly into caller-provided temporary storage.
std::u16string_view utf16FromUtf8(std::string_view text, char16_t* buffer, std::size_t capacity);
std::string fromJavaString(std::u16string_view text);

inline bool javaBlank(const std::string &text) {
    const auto units = javaString(text);
    return std::all_of(units.begin(), units.end(), [](char16_t ch) {
        return (ch >= 9 && ch <= 13) || (ch >= 0x1c && ch <= 0x20) || ch == 0x1680 ||
               (ch >= 0x2000 && ch <= 0x200a && ch != 0x2007) || ch == 0x2028 || ch == 0x2029 ||
               ch == 0x205f || ch == 0x3000;
    });
}

} // namespace ranger

namespace ranger::java_text {
int nextUtf8(std::string_view text, std::size_t& pos);
char16_t lowerChar(char16_t value);
std::string lower(const std::string &value);
std::string convertNameCase(const std::string &value, bool upper, const std::string &locale);
std::string trim(const std::string &value);
} // namespace ranger::java_text
