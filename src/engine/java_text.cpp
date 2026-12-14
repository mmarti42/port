#include "engine/java_text.hpp"

#include <algorithm>
#include <iterator>
#include <string_view>

namespace ranger::java_text {
namespace {

struct WordRange {
    char32_t from;
    int lowerDelta;
    int category;
    bool cased;
};
struct WordAcceptance {
    bool end, lookahead;
};
#include "ranger_lowercase.inc"
struct UpperMapping {
    char32_t from;
    std::u32string_view to;
};
struct CombiningRange {
    char32_t from;
    int category;
};
#include "ranger_namecase.inc"

auto upperMapping(char32_t cp) {
    return std::lower_bound(std::begin(uppercase), std::end(uppercase), cp,
                            [](const UpperMapping &row, char32_t key) { return row.from < key; });
}

int combiningClass(char32_t cp) {
    auto it = std::upper_bound(std::begin(combiningRanges), std::end(combiningRanges), cp,
                               [](char32_t key, const CombiningRange &row) { return key < row.from; });
    return std::prev(it)->category;
}

char32_t combiningBoundary(const std::u32string &name, std::size_t pos, bool forward) {
    while (forward ? pos < name.size() : pos > 0) {
        const auto cp = forward ? name[pos++] : name[--pos];
        if (combiningClass(cp) != 1)
            return cp;
    }
    return 0;
}

const WordRange &properties(char32_t cp) {
    auto it = std::upper_bound(std::begin(wordRanges), std::end(wordRanges), cp,
                               [](char32_t c, const WordRange &r) { return c < r.from; });
    return *std::prev(it);
}

// All locales use the JDK root word boundaries, including for Thai names.
// Capital sigma's lowercase form depends on other cased characters in its word.
std::size_t nextWord(const std::u32string &value, std::size_t begin) {
    unsigned state = 1;
    std::size_t end = begin + 1, lookahead = 0, pos = begin;
    while (state && pos < value.size() && value[pos] != 0xffff) {
        const auto cp = value[pos++];
        const auto category = properties(cp).category;
        if (category >= 0)
            state = wordTransitions[state][category];
        const auto accept = wordAcceptance[state];
        if (accept.lookahead) {
            if (accept.end)
                end = lookahead;
            else
                lookahead = pos;
        } else if (accept.end)
            end = pos;
    }
    if (pos == value.size() && lookahead == value.size())
        return lookahead;
    return std::max(begin + 1, end);
}

} // namespace

std::string convertNameCase(const std::string &value, bool upper, const std::string &locale) {
    const bool turkic = locale == "tr" || locale == "az";
    const bool lithuanian = locale == "lt";
    if (!upper && !turkic && !lithuanian &&
        std::all_of(value.begin(), value.end(), [](unsigned char c) { return c < 128; })) {
        std::string out = value;
        for (char &ch : out)
            if (ch >= 'A' && ch <= 'Z')
                ch = static_cast<char>(ch + 'a' - 'A');
        return out;
    }
    const auto units = javaString(value);
    std::u32string text;
    for (size_t i = 0; i < units.size(); ++i) {
        char32_t cp = units[i];
        if (cp >= 0xd800 && cp <= 0xdbff && i+1 < units.size() && units[i+1] >= 0xdc00 && units[i+1] <= 0xdfff)
            cp = 0x10000 + ((cp - 0xd800) << 10) + (units[++i] - 0xdc00);
        text.push_back(cp);
    }
    std::u32string out;
    const bool usesSigma = !upper && text.find(0x03a3) != text.npos;
    bool unchangedPrefix = upper && lithuanian;
    for (std::size_t begin = 0; begin < text.size();) {
        const auto end = usesSigma ? nextWord(text, begin) : text.size();
        std::size_t firstCased = end, lastCased = end;
        if (usesSigma) {
            for (auto i = begin; i < end; ++i)
                if (properties(text[i]).cased) {
                    firstCased = std::min(firstCased, i);
                    lastCased = i;
                }
        }
        for (auto i = begin; i < end; ++i) {
            const auto cp = text[i];
            if (upper) {
                const auto row = upperMapping(cp);
                const bool changed = row != std::end(uppercase) && row->from == cp;
                unchangedPrefix = unchangedPrefix && !changed && !(cp >= 0xd800 && cp <= 0xdfff);
                if (turkic && cp == U'i')
                    out.push_back(0x0130);
                else if (lithuanian && cp == 0x0307 && !unchangedPrefix &&
                         std::u32string_view(U"ij\u012f\u0268\u0456\u0458\u1d62\u1e2d\u1ecb\u2071")
                                 .find(combiningBoundary(text, i, false)) != std::u32string_view::npos)
                    continue;
                else if (changed)
                    out += row->to;
                else
                    out.push_back(cp);
            } else if (turkic && cp == U'I')
                out.push_back(combiningBoundary(text, i + 1, true) == 0x0307 ? U'i' : 0x0131);
            else if (turkic && cp == 0x0130)
                out.push_back(U'i');
            else if (turkic && cp == 0x0307 && combiningBoundary(text, i, false) == U'I')
                continue;
            else if (lithuanian && (cp == 0x00cc || cp == 0x00cd || cp == 0x0128)) {
                out += U"i\u0307";
                out.push_back(cp == 0x00cc ? 0x0300 : cp == 0x00cd ? 0x0301 : 0x0303);
            } else if (lithuanian && (cp == U'I' || cp == U'J' || cp == 0x012e) &&
                       combiningClass(combiningBoundary(text, i + 1, true)) == 230) {
                out.push_back(cp + properties(cp).lowerDelta);
                out.push_back(0x0307);
            } else if (cp == 0x0130) {
                out.push_back(U'i');
                out.push_back(0x0307);
            } else if (cp == 0x03a3 && firstCased < i && lastCased == i)
                out.push_back(0x03c2);
            else
                out.push_back(cp + properties(cp).lowerDelta);
        }
        begin = end;
    }
    std::u16string result;
    for (char32_t cp : out) {
        if (cp <= 0xffff) result.push_back(static_cast<char16_t>(cp));
        else {
            result.push_back(static_cast<char16_t>(0xd800 + ((cp-0x10000) >> 10)));
            result.push_back(static_cast<char16_t>(0xdc00 + ((cp-0x10000) & 0x3ff)));
        }
    }
    return fromJavaString(result);
}

std::string lower(const std::string &value) {
    return convertNameCase(value, false, "root");
}

char16_t lowerChar(char16_t value) {
    return static_cast<char16_t>(value + properties(value).lowerDelta);
}

std::string trim(const std::string &value) {
    std::size_t begin = 0, end = value.size();
    while (begin < end && static_cast<unsigned char>(value[begin]) <= 0x20)
        ++begin;
    while (end > begin && static_cast<unsigned char>(value[end - 1]) <= 0x20)
        --end;
    return value.substr(begin, end - begin);
}

} // namespace ranger::java_text
