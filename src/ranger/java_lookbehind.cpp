#include "ranger/java_lookbehind.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace ranger::java_text {
namespace {

using View = std::string_view;
// No java.lang.String may contain more UTF-16 units than Integer.MAX_VALUE.
constexpr std::int64_t impossible = std::int64_t(INT32_MAX) + 1;

struct Width {
    std::int64_t minimum = 0;
    bool deterministic = true;
    bool valid = true;
    bool bmpSensitive = false;
};

bool digit(char c) { return c >= '0' && c <= '9'; }

std::size_t runeEnd(View re, std::size_t at) {
    while (++at < re.size() && (static_cast<unsigned char>(re[at]) & 0xC0) == 0x80) {
    }
    return at;
}

class Study {
  public:
    explicit Study(View re) : re_(re) {}
    std::vector<std::string> captures;

    Width sequence(std::size_t& pos, unsigned depth) {
        if (depth > 256)
            throw std::invalid_argument("unsupported Java name-mapping pattern: deep lookbehind");
        Width sequence;
        std::int64_t branch = 0, shortest = impossible;
        while (pos < re_.size() && re_[pos] != ')') {
            if (re_[pos] == '|') {
                shortest = std::min(shortest, branch);
                sequence.deterministic = false;
                branch = 0;
                ++pos;
                continue;
            }
            bool group = false;
            auto item = atom(pos, depth, group);
            quantify(pos, group, item);
            sequence.valid &= item.valid;
            sequence.deterministic &= item.deterministic;
            sequence.bmpSensitive |= item.bmpSensitive;
            branch = std::min(impossible, branch + item.minimum);
        }
        sequence.minimum = std::min(shortest, branch);
        return sequence;
    }

    bool externalAlternation(std::size_t start, std::size_t end) const {
        for (std::size_t i = 0; i < re_.size();) {
            if (i == start) {
                i = end + 1;
                continue;
            }
            const char ch = re_[i++];
            if (ch == '|')
                return true;
            if (ch == '[')
                skipSet(i);
            if (ch == '\\' && i < re_.size()) {
                if (re_[i++] == 'Q')
                    quotedEnd(i);
            }
        }
        return false;
    }

  private:
    View re_;

    void skipSet(std::size_t& p) const {
        unsigned nesting = 1;
        while (p < re_.size() && nesting) {
            char c = re_[p++];
            if (c == '\\' && p < re_.size())
                ++p;
            else if (c == ']')
                --nesting;
            else if (c == '[')
                ++nesting;
        }
    }

    void quotedEnd(std::size_t& p) const {
        auto end = re_.find("\\E", p);
        p = end == View::npos ? re_.size() : end + 2;
    }

    Width atom(std::size_t& p, unsigned depth, bool& group) {
        Width item;
        const char ch = re_[p++];
        if (ch == '^' || ch == '$')
            return item;
        if (ch == '[') {
            skipSet(p);
            item.minimum = 1;
            item.bmpSensitive = true;
            return item;
        }
        if (ch == '(') {
            bool assertion = false;
            bool capture = p == re_.size() || re_[p] != '?';
            std::string name;
            if (!capture) {
                ++p;
                if (p < re_.size() && re_[p] == '<') {
                    if (++p < re_.size() && (re_[p] == '=' || re_[p] == '!')) {
                        ++p;
                        assertion = true;
                    } else {
                        auto end = re_.find('>', p);
                        if (end == View::npos) {
                            p = re_.size();
                            item.valid = false;
                            return item;
                        }
                        name = re_.substr(p, end - p);
                        p = end + 1;
                        capture = true;
                    }
                } else if (p < re_.size() && (re_[p] == '=' || re_[p] == '!')) {
                    ++p;
                    assertion = true;
                } else if (p < re_.size() && (re_[p] == ':' || re_[p] == '>'))
                    ++p;
                else {
                    auto options = re_.find_first_of(":)", p);
                    if (options == View::npos) {
                        p = re_.size();
                        item.valid = false;
                        return item;
                    }
                    if (re_.substr(p, options - p).find('x') != View::npos)
                        throw std::invalid_argument(
                            "unsupported Java name-mapping pattern: comments inside lookbehind");
                    p = options + 1;
                    if (re_[options] == ')')
                        return item;
                }
            }
            if (capture)
                captures.push_back(std::move(name));
            auto inside = sequence(p, depth + 1);
            if (p == re_.size()) {
                item.valid = false;
                return item;
            }
            ++p;
            if (assertion)
                return item;
            group = true;
            return inside;
        }
        if (ch == '\\' && p < re_.size()) {
            char code = re_[p++];
            if ((digit(code) && code != '0') || code == 'k') {
                item.valid = false; // BackRef.study has no statically known maximum.
                return item;
            }
            if (code == 'Q') {
                // Quoted metacharacters do not introduce captures or alternatives.
                // Use a lower bound of zero rather than overestimating the width.
                quotedEnd(p);
                return item;
            }
            if (View("bBAGZz").find(code) != View::npos)
                return item;
            item.bmpSensitive = View("dDsSwWpPhHvVRXxNu").find(code) != View::npos;
            if (p < re_.size() && re_[p] == '{' && View("pPxN").find(code) != View::npos) {
                auto close = re_.find('}', p);
                p = close == View::npos ? re_.size() : close + 1;
            } else if (code == 'u')
                p += std::min<std::size_t>(4, re_.size() - p);
            else if (code == 'x')
                p += std::min<std::size_t>(2, re_.size() - p);
        } else {
            p = runeEnd(re_, p - 1);
            item.bmpSensitive = ch == '.';
        }
        item.minimum = 1;
        return item;
    }

    void quantify(std::size_t& p, bool group, Width& item) const {
        if (p == re_.size())
            return;
        const auto start = p;
        const char symbol = re_[p];
        std::int64_t min = 0, max = impossible;
        if (symbol == '?') {
            ++p;
            max = 1;
        } else if (symbol == '*' || symbol == '+') {
            ++p;
            min = symbol == '+';
        } else if (symbol == '{' && p + 1 < re_.size() && digit(re_[p + 1])) {
            ++p;
            const auto number = [&]() {
                std::int64_t n = 0;
                while (p < re_.size() && digit(re_[p]))
                    n = std::min(impossible, n * 10 + re_[p++] - '0');
                return n;
            };
            min = max = number();
            if (p < re_.size() && re_[p] == ',') {
                ++p;
                max = p < re_.size() && digit(re_[p]) ? number() : impossible;
            }
            if (p == re_.size() || re_[p] != '}') {
                p = start;
                return;
            }
            ++p;
        } else
            return;
        const bool possessive = p < re_.size() && re_[p] == '+';
        if (possessive || (p < re_.size() && re_[p] == '?'))
            ++p;
        // A quantified nondeterministic group becomes a Loop in OpenJDK,
        // even for {1}. Behind rejects loops without a determinate maximum.
        if (group && symbol != '?' && !possessive && !item.deterministic)
            item.valid = false;
        item.minimum = std::min(impossible, item.minimum * min);
        item.deterministic &= min == max;
    }
};

} // namespace

LookbehindInfo inspectLookbehind(const std::string& regex, std::size_t open) {
    Study study(regex);
    auto end = open + 4;
    auto width = study.sequence(end, 0);
    auto validity = LookbehindValidity::supported;
    if (!width.valid || end == regex.size())
        validity = LookbehindValidity::invalidJava;
    else if (width.minimum >= impossible)
        validity = LookbehindValidity::neverMatches;
    else if (!study.captures.empty() && (regex[open + 3] == '!' || study.externalAlternation(open, end)))
        throw std::invalid_argument("unsupported Java name-mapping pattern: retained lookbehind capture state");
    return {end, validity, std::move(study.captures), width.bmpSensitive};
}

std::optional<LeadingLookbehind> LeadingLookbehind::parse(const std::string& re) {
    if (re.compare(0, 4, "(?<=") != 0 || re.size() < 7 || re[re.size() - 2] != ')')
        return {};
    LeadingLookbehind out;
    out.suffix = re.back();
    const auto letter = [](unsigned char ch) {
        return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || digit(ch);
    };
    if (!letter(out.suffix))
        return {};
    out.body = re.substr(4, re.size() - 6);
    const View body = out.body;
    unsigned nesting = 0;
    for (std::size_t pos = 0; pos < body.size();) {
        const auto ch = static_cast<unsigned char>(body[pos++]);
        if (ch == '(') {
            ++nesting;
            if (body.substr(pos, 2) == "?:")
                pos += 2;
            else if (body.substr(pos, 2) == "?<") {
                auto close = body.find('>', pos + 2);
                if (close == View::npos || close == pos + 2 ||
                    !std::all_of(body.begin() + pos + 2, body.begin() + close, letter))
                    return {};
                pos = close + 1;
            } else if (pos < body.size() && body[pos] == '?')
                return {};
            continue;
        }
        if (ch == ')') {
            if (!nesting)
                return {};
            --nesting;
            // A capture under a quantified group can retain state from an
            // earlier iteration. This path requires every group to participate.
            if (pos < body.size() && View("+?*{").find(body[pos]) != View::npos)
                return {};
            continue;
        }
        if (ch == '[') {
            auto close = body.find(']', pos);
            if (close == pos || close == View::npos || body.substr(pos, close - pos).find_first_of("\\[") != View::npos)
                return {};
            pos = close + 1;
        } else if (ch >= 128) {
            pos = runeEnd(body, pos - 1);
        } else if (!letter(ch) && ch != '.')
            return {};
        int min = 1, max = 1;
        char mode = 0;
        bool unbounded = false;
        if (pos < body.size()) {
            auto q = body[pos];
            if (q == '+' || q == '*') {
                ++pos;
                min = q == '+';
                max = INT32_MAX;
                unbounded = true;
            } else if (q == '?') {
                ++pos;
                min = 0;
            } else if (q == '{') {
                auto close = body.find('}', ++pos);
                if (close == View::npos)
                    return {};
                auto number = [&](int& v) {
                    if (pos == close || !digit(body[pos]))
                        return false;
                    std::int64_t n = 0;
                    while (pos < close && digit(body[pos])) {
                        n = n * 10 + body[pos++] - '0';
                        if (n > INT32_MAX)
                            return false;
                    }
                    v = static_cast<int>(n);
                    return true;
                };
                if (!number(min))
                    return {};
                max = min;
                if (pos < close && body[pos] == ',') {
                    ++pos;
                    if (pos == close) {
                        max = INT32_MAX;
                        unbounded = true;
                    } else if (!number(max))
                        return {};
                }
                if (pos != close || min > max)
                    return {};
                ++pos;
            }
            if (View("+?*{").find(q) != View::npos && pos < body.size() && (body[pos] == '?' || body[pos] == '+'))
                mode = body[pos++];
        }
        // Possessive atoms can inspect beyond the assertion's end, even if an
        // ordinary substring match succeeds. Let the general engine handle them.
        if (mode == '+')
            return {};
        const auto previous = out.maximum;
        out.minimum = std::min(impossible, out.minimum + min);
        out.maximum = static_cast<std::int32_t>(std::uint32_t(previous) + std::uint32_t(max));
        // CharPropertyGreedy.study adds MAX_REPS without testing overflow.
        // Curly.study rejects overflow in its signed maximum calculation.
        if (max > 1 && (!unbounded || mode == '?') && out.maximum < previous)
            out.valid = false;
    }
    if (nesting)
        return {};
    out.supplementary = std::any_of(body.begin(), body.end(), [](unsigned char c) { return c >= 0xf0; });
    return out;
}

int LeadingLookbehind::find(const icu::UnicodeString& value, icu::RegexMatcher& forward, int offset,
                            std::vector<icu::UnicodeString>& groups) const {
    if (minimum > value.length())
        return -1;
    UErrorCode status = U_ZERO_ERROR;
    for (int i = value.indexOf(static_cast<char16_t>(suffix), offset); i >= 0;
         i = value.indexOf(static_cast<char16_t>(suffix), i + 1)) {
        int from, candidate;
        if (supplementary) {
            // BehindS measures widths in code points. countChars() only
            // returns the number of available UTF-16 units on the chosen side.
            const auto back = [&](int length) {
                if (length == INT32_MIN)
                    return i; // JDK countChars negates this in 32 bits.
                length = std::clamp(length, -value.length(), value.length());
                int j = value.moveIndex32(i, length);
                return i - std::abs(j - i);
            };
            const auto distance = static_cast<std::int32_t>(0u - std::uint32_t(maximum));
            from = std::max(0, back(distance));
            candidate = back(-static_cast<int>(minimum));
        } else {
            // JDK Behind computes this subtraction as a signed Java int.
            from = std::max(0, static_cast<std::int32_t>(std::uint32_t(i) - std::uint32_t(maximum)));
            candidate = i - static_cast<int>(minimum);
        }
        while (candidate >= from) {
            auto window = value.tempSubStringBetween(candidate, i);
            forward.reset(window);
            if (forward.matches(status)) {
                groups.clear();
                groups.emplace_back(value.tempSubStringBetween(i, i + 1));
                for (int n = 1; n <= forward.groupCount(); ++n)
                    groups.emplace_back(forward.group(n, status));
                if (U_FAILURE(status))
                    throw std::runtime_error(u_errorName(status));
                return i;
            }
            if (U_FAILURE(status))
                throw std::runtime_error(u_errorName(status));
            if (candidate == from)
                break;
            candidate = supplementary ? value.moveIndex32(candidate, -1) : candidate - 1;
        }
    }
    return -1;
}

} // namespace ranger::java_text
