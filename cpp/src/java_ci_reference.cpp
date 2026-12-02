#include "java_ci_reference.hpp"

#include <unicode/utf16.h>
#include <unicode/utf8.h>
#include <algorithm>
#include <charconv>
#include <stdexcept>

namespace ranger {
namespace {

using Mode = JavaCIReference::Mode;

int unicodeFold(int cp) {
    static constexpr struct {int cp, folded;} table[]{
#include "ranger_casefold.inc"
    };
    const auto row = std::lower_bound(std::begin(table), std::end(table), cp,
                                      [](const auto& map, int value) { return map.cp < value; });
    return row != std::end(table) && row->cp == cp ? row->folded : cp;
}

int codePointAt(const icu::UnicodeString& value, int i) {
    const auto unit = value[i];
    return U16_IS_LEAD(unit) && i+1 < value.length() && U16_IS_TRAIL(value[i+1])
        ? U16_GET_SUPPLEMENTARY(unit, value[i+1]) : unit;
}

int fold(int cp, Mode mode) {
    if (mode == Mode::unicode) return unicodeFold(cp);
    return cp >= 'A' && cp <= 'Z' ? cp+32 : cp;
}

bool flagMode(std::string_view flags, Mode& mode) {
    bool insensitive = false, unicode = false;
    for (char c : flags) {
        if (c == 'i') insensitive = true;
        else if (c == 'u' || c == 'U') unicode = true;
        else return false;
    }
    mode = insensitive ? (unicode ? Mode::unicode : Mode::ascii) : Mode::exact;
    return true;
}

bool decimal(const std::string& text, size_t& pos, int& number) {
    if (pos == text.size() || text[pos] < '0' || text[pos] > '9') return false;
    auto parsed = std::from_chars(text.data()+pos, text.data()+text.size(), number);
    if (parsed.ec != std::errc{}) return false;
    pos = static_cast<size_t>(parsed.ptr-text.data());
    return true;
}

} // namespace

std::optional<JavaCIReference> JavaCIReference::parse(const std::string& expr) {
    JavaCIReference plan;
    size_t pos = 0;
    Mode mode = Mode::exact;
    if (expr.compare(0, 3, "(?i") == 0) {
        const auto close = expr.find(')');
        if (close == expr.npos || !flagMode(std::string_view(expr).substr(2, close-2), mode)) return {};
        plan.atomPattern = expr.substr(0, close+1);
        pos = close+1;
    }
    if (expr.compare(pos, 3, "(?=") == 0) { plan.lookahead = true; pos += 3; }
    while (pos < expr.size() && expr[pos] == '(') {
        ++pos;
        ++plan.captures;
        if (expr.compare(pos, 2, "?<") == 0) {
            const auto close = expr.find('>', pos+2);
            if (close == expr.npos) return {};
            const auto name = expr.substr(pos+2, close-pos-2);
            if (name.empty() || !((name.front() >= 'a' && name.front() <= 'z') || (name.front() >= 'A' && name.front() <= 'Z')) ||
                name.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") != name.npos ||
                !plan.names.emplace(name,plan.captures).second) return {};
            pos = close+1;
        }
    }
    if (!plan.captures || pos == expr.size()) return {};
    const auto start = pos;
    UChar32 cp;
    U8_NEXT(expr.data(), pos, expr.size(), cp);
    if (cp < 0 || (cp < 128 && cp != '.' && !(cp >= '0' && cp <= '9') &&
        !(cp >= 'a' && cp <= 'z') && !(cp >= 'A' && cp <= 'Z'))) return {};
    plan.atomPattern += expr.substr(start,pos-start);
    if (pos < expr.size() && expr[pos] == '?') {
        ++pos; plan.minimum = 0;
    } else if (pos < expr.size() && expr[pos] == '{') {
        ++pos;
        if (!decimal(expr,pos,plan.minimum)) return {};
        plan.maximum = plan.minimum;
        if (pos < expr.size() && expr[pos] == ',') {
            ++pos;
            if (!decimal(expr,pos,plan.maximum)) return {};
        }
        if (pos == expr.size() || expr[pos++] != '}' || plan.minimum > plan.maximum) return {};
    }
    for (int i = 0; i < plan.captures + (plan.lookahead ? 1 : 0); ++i)
        if (pos == expr.size() || expr[pos++] != ')') return {};
    if (pos < expr.size() && expr[pos] == '?') {
        if (plan.lookahead || plan.minimum == 0) return {};
        ++pos; // The following reference fails when the optional capture is unset.
    }
    while (pos < expr.size()) {
        Mode current = mode;
        const bool scoped = expr.compare(pos,2,"(?") == 0;
        if (scoped) {
            const auto colon = expr.find(':', pos+2);
            if (colon == expr.npos || !flagMode(std::string_view(expr).substr(pos+2,colon-pos-2), current)) return {};
            pos = colon+1;
        }
        if (pos == expr.size() || expr[pos++] != '\\' || pos == expr.size()) return {};
        int group = 0;
        if (expr.compare(pos,2,"k<") == 0) {
            const auto close = expr.find('>', pos+2);
            if (close == expr.npos) return {};
            const auto entry = plan.names.find(expr.substr(pos+2,close-pos-2));
            if (entry == plan.names.end()) return {};
            group = entry->second;
            pos = close+1;
        } else if (expr[pos] == '0' || !decimal(expr,pos,group)) return {};
        if (group < 1 || group > plan.captures) return {};
        if (scoped && (pos == expr.size() || expr[pos++] != ')')) return {};
        plan.references.push_back(current);
    }
    if (std::none_of(plan.references.begin(), plan.references.end(), [](Mode entry) {return entry != Mode::exact;})) return {};
    return plan;
}

JavaCIReference::Status JavaCIReference::find(const icu::UnicodeString& value, icu::RegexMatcher& atom,
                                              int from, Match& match) const {
    const int n = value.length();
    UErrorCode status = U_ZERO_ERROR;
    for (int start = from; start <= n;) {
        std::vector<int> ends{start};
        while (static_cast<int>(ends.size()) <= maximum && ends.back() < n) {
            const int pos = ends.back(), next = pos + U16_LENGTH(codePointAt(value,pos));
            atom.region(pos, next, status);
            const bool yes = atom.matches(status);
            if (U_FAILURE(status)) throw std::runtime_error(u_errorName(status));
            if (!yes) break;
            ends.push_back(next);
        }
        for (int count = static_cast<int>(ends.size())-1; count >= minimum; --count) {
            const int captureEnd = ends[count], width = captureEnd-start;
            int pos = lookahead ? start : captureEnd;
            bool matches = true;
            for (const auto mode : references) {
                if (width > n-pos) { matches = false; break; }
                if (mode == Mode::exact) matches = value.compare(start,width,value,pos,width) == 0;
                else {
                    int left = start, right = pos;
                    for (int iter = 0; iter < width; ++iter) {
                        if (left >= n || right >= n) return Status::bounds;
                        const int a = codePointAt(value,left), b = codePointAt(value,right);
                        if (fold(a,mode) != fold(b,mode)) { matches = false; break; }
                        left += U16_LENGTH(a);
                        right += U16_LENGTH(b);
                    }
                }
                if (!matches) break;
                pos += width;
            }
            if (matches) { match = {start,captureEnd,pos}; return Status::found; }
        }
        if (start == n) break;
        start += U16_LENGTH(codePointAt(value,start));
    }
    return Status::absent;
}

} // namespace ranger
