#include "ranger/java_canonical.hpp"

#include <unicode/utf16.h>
#include <unicode/uniset.h>
#include <algorithm>
#include <array>
#include <charconv>
#include <map>
#include <memory>
#include <stdexcept>

namespace ranger {
namespace {

#include "ranger_regex_canonical.inc"

int cpAt(const icu::UnicodeString& value, int index) {
    const auto c = value[index];
    return U16_IS_LEAD(c) && index+1 < value.length() && U16_IS_TRAIL(value[index+1])
        ? U16_GET_SUPPLEMENTARY(c,value[index+1]) : c;
}

int kind(int cp) {
    auto range = std::lower_bound(std::begin(graphemeClasses),std::end(graphemeClasses),cp,
                                  [](const auto& range,int cp) {return range.hi < cp;});
    return range->kind;
}

bool matches(const icu::RegexPattern& predicate, int cp) {
    UErrorCode status = U_ZERO_ERROR;
    const icu::UnicodeString input(static_cast<UChar32>(cp));
    std::unique_ptr<icu::RegexMatcher> matcher(predicate.matcher(input,status));
    const bool match = U_SUCCESS(status) && matcher->matches(status);
    if (U_FAILURE(status)) throw std::runtime_error(u_errorName(status));
    return match;
}

std::string escape(int cp) {
    char hex[9];
    auto end = std::to_chars(hex,hex+sizeof(hex),cp,16).ptr;
    return "\\x{" + std::string(hex,end) + "}";
}

std::string render(const icu::UnicodeSet& set) {
    std::string out = "[";
    for (int i = 0; i < set.getRangeCount(); ++i) {
        const auto lo = set.getRangeStart(i), hi = set.getRangeEnd(i);
        out += escape(lo);
        if (hi != lo) out += "-" + escape(hi);
    }
    return out + "]";
}

struct CanonicalTrie {
    bool terminal = false;
    std::map<int,CanonicalTrie> children;

    std::string regex() const {
        std::map<std::string,icu::UnicodeSet> bySuffix;
        for (const auto& pair : children) bySuffix[pair.second.regex()].add(pair.first);
        if (bySuffix.empty()) return {};
        std::string alternatives;
        for (const auto& row : bySuffix) {
            if (!alternatives.empty()) alternatives += '|';
            alternatives += render(row.second) + row.first;
        }
        return "(?:" + alternatives + (terminal ? ")?" : ")");
    }
};

} // namespace

CanonicalEnds canonicalLeafChoices(const icu::UnicodeString& value, int start, const icu::RegexPattern& predicate) {
    CanonicalEnds result;
    const auto first = cpAt(value,start);
    int pos = start + U16_LENGTH(first);
    if (pos == value.length() || !(joins[kind(first)] & (1 << kind(cpAt(value,pos))))) {
        if (matches(predicate,first)) result.ends[result.count++] = pos;
        return result;
    }
    std::array<int,4> chars{first,-1,-1,-1};
    for (size_t n = 1; n < chars.size() && pos < value.length(); ++n) {
        const auto next = cpAt(value,pos);
        chars[n] = next;
        pos += U16_LENGTH(next);
        const auto row = std::lower_bound(std::begin(compositions),std::end(compositions),chars,
                                          [](const auto& row, const auto& text) {return row.text < text;});
        if (row != std::end(compositions) && row->text == chars && matches(predicate,row->cp))
            result.ends[result.count++] = pos;
    }
    return result;
}

int canonicalLeafEnd(const icu::UnicodeString& value, int start, const icu::RegexPattern& predicate) {
    auto choices = canonicalLeafChoices(value,start,predicate);
    return choices.count ? choices.ends[choices.count-1] : start;
}

std::string canonicalPredicate(const icu::UnicodeString& input) {
    UErrorCode status = U_ZERO_ERROR;
    auto syntax = input;
    syntax.findAndReplace(u"&&",u"&");
    const icu::UnicodeSet predicate(syntax,status);
    if (U_FAILURE(status))
        throw std::invalid_argument("unsupported Java name-mapping pattern: canonical character set syntax");
    CanonicalTrie root;
    for (const auto& sequence : compositions) {
        if (!predicate.contains(sequence.cp)) continue;
        auto* node = &root;
        for (int cp : sequence.text) {
            if (cp < 0) break;
            node = &node->children[cp];
        }
        node->terminal = true;
    }
    std::map<int,icu::UnicodeSet> starts;
    for (const auto& span : graphemeClasses)
        starts[joins[span.kind]].add(span.lo,span.hi);
    auto regex = root.regex();
    for (auto& start : starts) {
        start.second.retainAll(predicate);
        if (start.second.isEmpty()) continue;
        if (!regex.empty()) regex += '|';
        regex += render(start.second);
        if (start.first) {
            icu::UnicodeSet suffix;
            for (const auto& span : graphemeClasses)
                if (start.first & (1 << span.kind)) suffix.add(span.lo,span.hi);
            regex += "(?!" + render(suffix) + ")";
        }
    }
    return regex.empty() ? "(?!)" : "(?:" + regex + ")";
}

} // namespace ranger
