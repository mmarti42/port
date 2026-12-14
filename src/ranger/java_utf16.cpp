#include "ranger/java_text.hpp"

#include <cstdint>
#include <stdexcept>
#include <unicode/utf8.h>

namespace ranger {
namespace {
void appendUtf8(std::string& out, std::uint32_t cp) {
    if (cp <= 0x7f) {
        out.push_back(static_cast<char>(cp));
        return;
    }
    const unsigned tails = cp < 0x800 ? 1 : (cp < 0x10000 ? 2 : 3);
    out.push_back(static_cast<char>((0xffu << (7 - tails)) | (cp >> (6 * tails))));
    for (unsigned i = tails; i > 0; --i)
        out.push_back(static_cast<char>(0x80 | ((cp >> (6 * (i - 1))) & 0x3f)));
}
template<class Emit>
void decodeUtf8(std::string_view text, bool allowSurrogates, Emit emit) {
    for (std::size_t i = 0; i < text.size();) {
        const auto first = static_cast<unsigned char>(text[i++]);
        std::uint32_t cp = first;
        if (first >= 0x80) {
            unsigned tails;
            if (first >= 0xc2 && first <= 0xdf) tails = 1;
            else if (first >= 0xe0 && first <= 0xef) tails = 2;
            else if (first >= 0xf0 && first <= 0xf4) tails = 3;
            else throw std::invalid_argument("invalid UTF-8 leading byte");
            cp &= 0x7f >> (tails + 1);
            if (text.size() - i < tails) throw std::invalid_argument("truncated UTF-8 sequence");
            for (unsigned k = 0; k < tails; ++k) {
                const auto next = static_cast<unsigned char>(text[i++]);
                if ((next & 0xc0) != 0x80) throw std::invalid_argument("invalid UTF-8 continuation");
                cp = (cp << 6) | (next & 0x3f);
            }
            if ((tails == 2 && cp < 0x800) || (tails == 3 && cp < 0x10000) || cp > 0x10ffff)
                throw std::invalid_argument("invalid UTF-8 code point");
        }
        if (!allowSurrogates && cp >= 0xd800 && cp <= 0xdfff)
            throw std::invalid_argument("surrogate in UTF-8 table name");
        if (cp > 0xffff) {
            cp -= 0x10000;
            emit(static_cast<char16_t>(0xd800 + (cp >> 10)));
            cp = 0xdc00 + (cp & 0x3ff);
        }
        emit(static_cast<char16_t>(cp));
    }
}
}

int java_text::nextUtf8(std::string_view text, std::size_t& pos) {
    if (pos >= text.size()) return U_SENTINEL;
    // Older ICU releases pass the index by address and require an int32_t.
    const auto length = static_cast<int32_t>(std::min<std::size_t>(text.size() - pos, U8_MAX_LENGTH));
    int32_t consumed = 0;
    UChar32 cp;
    U8_NEXT(text.data() + pos, consumed, length, cp);
    pos += consumed;
    return cp;
}

std::u16string javaString(std::string_view text) {
    std::u16string result;
    result.reserve(text.size());
    decodeUtf8(text, true, [&](char16_t ch) { result.push_back(ch); });
    return result;
}

std::u16string_view utf16FromUtf8(std::string_view text, char16_t* buffer, std::size_t capacity) {
    if (text.size() > capacity) throw std::length_error("table name exceeds conversion buffer");
    std::size_t used = 0;
    decodeUtf8(text, false, [&](char16_t ch) { buffer[used++] = ch; });
    return {buffer, used};
}

std::string fromJavaString(std::u16string_view text) {
    std::string result;
    result.reserve(text.size());
    for (std::size_t i = 0; i < text.size(); ++i) {
        std::uint32_t cp = text[i];
        if (cp >= 0xd800 && cp <= 0xdbff && i + 1 < text.size() &&
                text[i + 1] >= 0xdc00 && text[i + 1] <= 0xdfff)
            cp = 0x10000 + ((cp - 0xd800) << 10) + (text[++i] - 0xdc00);
        appendUtf8(result, cp);
    }
    return result;
}
} // namespace ranger
