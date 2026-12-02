#include "ranger/java_lookbehind.hpp"

#include <algorithm>
#include <cstdint>
#include <stdexcept>
#include <string_view>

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
    while (++at < re.size() && (static_cast<unsigned char>(re[at]) & 0xC0) == 0x80) {}
    return at;
}

class Study {
public:
    explicit Study(View re) : re_(re) {}
    std::vector<std::string> captures;

    Width sequence(std::size_t& pos, unsigned depth) {
        if (depth > 256) throw std::invalid_argument("unsupported Java name-mapping pattern: deep lookbehind");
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
            if (i == start) { i = end + 1; continue; }
            const char ch = re_[i++];
            if (ch == '|') return true;
            if (ch == '[') skipSet(i);
            if (ch == '\\' && i < re_.size()) {
                if (re_[i++] == 'Q') quotedEnd(i);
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
            if (c == '\\' && p < re_.size()) ++p;
            else if (c == ']') --nesting;
            else if (c == '[') ++nesting;
        }
    }

    void quotedEnd(std::size_t& p) const {
        auto end = re_.find("\\E",p);
        p = end == View::npos ? re_.size() : end + 2;
    }

    Width atom(std::size_t& p, unsigned depth, bool& group) {
        Width item;
        const char ch = re_[p++];
        if (ch == '^' || ch == '$') return item;
        if (ch == '[') { skipSet(p); item.minimum = 1; item.bmpSensitive = true; return item; }
        if (ch == '(') {
            bool assertion = false;
            bool capture = p == re_.size() || re_[p] != '?';
            std::string name;
            if (!capture) {
                ++p;
                if (p < re_.size() && re_[p] == '<') {
                    if (++p < re_.size() && (re_[p] == '=' || re_[p] == '!')) { ++p; assertion = true; }
                    else {
                        auto end = re_.find('>',p);
                        if (end == View::npos) { p = re_.size(); item.valid = false; return item; }
                        name = re_.substr(p,end-p); p = end+1; capture = true;
                    }
                } else if (p < re_.size() && (re_[p] == '=' || re_[p] == '!')) {
                    ++p; assertion = true;
                } else if (p < re_.size() && (re_[p] == ':' || re_[p] == '>')) ++p;
                else {
                    auto options = re_.find_first_of(":)",p);
                    if (options == View::npos) { p = re_.size(); item.valid = false; return item; }
                    if (re_.substr(p,options-p).find('x') != View::npos)
                        throw std::invalid_argument("unsupported Java name-mapping pattern: comments inside lookbehind");
                    p = options+1;
                    if (re_[options] == ')') return item;
                }
            }
            if (capture) captures.push_back(std::move(name));
            auto inside = sequence(p,depth+1);
            if (p == re_.size()) { item.valid = false; return item; }
            ++p;
            if (assertion) return item;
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
            if (View("bBAGZz").find(code) != View::npos) return item;
            item.bmpSensitive = View("dDsSwWpPhHvVRXxNu").find(code) != View::npos;
            if (p < re_.size() && re_[p] == '{' && View("pPxN").find(code) != View::npos) {
                auto close = re_.find('}',p);
                p = close == View::npos ? re_.size() : close+1;
            } else if (code == 'u') p += std::min<std::size_t>(4, re_.size()-p);
            else if (code == 'x') p += std::min<std::size_t>(2, re_.size()-p);
        } else {
            p = runeEnd(re_,p-1);
            item.bmpSensitive = ch == '.';
        }
        item.minimum = 1;
        return item;
    }

    void quantify(std::size_t& p, bool group, Width& item) const {
        if (p == re_.size()) return;
        const auto start = p;
        const char symbol = re_[p];
        std::int64_t min = 0, max = impossible;
        if (symbol == '?') { ++p; max = 1; }
        else if (symbol == '*' || symbol == '+') { ++p; min = symbol == '+'; }
        else if (symbol == '{' && p+1 < re_.size() && digit(re_[p+1])) {
            ++p;
            const auto number = [&]() {
                std::int64_t n = 0;
                while (p < re_.size() && digit(re_[p])) n = std::min(impossible,n*10+re_[p++]-'0');
                return n;
            };
            min = max = number();
            if (p < re_.size() && re_[p] == ',') {
                ++p;
                max = p < re_.size() && digit(re_[p]) ? number() : impossible;
            }
            if (p == re_.size() || re_[p] != '}') { p = start; return; }
            ++p;
        } else return;
        const bool possessive = p < re_.size() && re_[p] == '+';
        if (possessive || (p < re_.size() && re_[p] == '?')) ++p;
        // A quantified nondeterministic group becomes a Loop in OpenJDK,
        // even for {1}. Behind rejects loops without a determinate maximum.
        if (group && symbol != '?' && !possessive && !item.deterministic) item.valid = false;
        item.minimum = std::min(impossible, item.minimum * min);
        item.deterministic &= min == max;
    }
};

} // namespace

LookbehindInfo inspectLookbehind(const std::string& regex, std::size_t open) {
    Study study(regex);
    auto end = open + 4;
    auto width = study.sequence(end,0);
    auto validity = LookbehindValidity::supported;
    if (!width.valid || end == regex.size()) validity = LookbehindValidity::invalidJava;
    else if (width.minimum >= impossible) validity = LookbehindValidity::neverMatches;
    else if (!study.captures.empty() && study.externalAlternation(open,end))
        throw std::invalid_argument("unsupported Java name-mapping pattern: lookbehind capture state across alternatives");
    return {end,validity,std::move(study.captures),width.bmpSensitive};
}

} // namespace ranger::java_text
