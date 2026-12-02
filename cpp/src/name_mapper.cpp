#include "ranger/name_mapper.hpp"
#include "ranger/java_hash_order.hpp"
#include "ranger/java_lookbehind.hpp"
#include "ranger/java_text.hpp"
#include "ranger/resource_matcher.hpp"
#include "java_ci_reference.hpp"

#include <unicode/regex.h>
#include <unicode/utf16.h>
#include <unicode/utf8.h>

#include <algorithm>
#include <charconv>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace ranger {
namespace {

using nlohmann::json;
using icu::RegexMatcher;
using icu::RegexPattern;
using icu::UnicodeString;
constexpr const char* mapping = "ranger.plugins.conf.mapping.";
constexpr const char* handlerClass = "org.apache.ranger.ugsyncutil.transform.RegEx";

UnicodeString icuString(const std::string& value) {
    const auto units = javaString(value);
    if (units.size() > INT32_MAX) throw std::length_error("name-mapping string exceeds ICU length");
    return UnicodeString(units.data(), static_cast<int32_t>(units.size()));
}

std::string nativeString(const UnicodeString& value) {
    if (value.isEmpty()) return {};
    return fromJavaString(std::u16string_view(value.getBuffer(),value.length()));
}

#include "ranger_regex_properties.inc"
#include "ranger_regex_names.inc"

int namedCodePoint(const std::string& raw) {
    const auto name = java_text::convertNameCase(java_text::trim(raw), true, "root");
    const auto row = std::lower_bound(std::begin(jdkNames), std::end(jdkNames), name,
                                      [](const auto& entry, const auto& wanted) { return entry.name < wanted; });
    if (row != std::end(jdkNames) && row->name == name) return row->cp;
    const auto space = name.rfind(' ');
    if (space == name.npos) return -1;
    const auto block = name.substr(0, space), hex = name.substr(space + 1);
    if (hex.empty() || (hex.size() > 1 && hex.front() == '0')) return -1;
    int cp;
    const auto result = std::from_chars(hex.data(), hex.data() + hex.size(), cp, 16);
    if (result.ec != std::errc{} || result.ptr != hex.data() + hex.size()) return -1;
    auto range = std::lower_bound(std::begin(jdkNamedRanges), std::end(jdkNamedRanges), block,
                                  [](const auto& entry, const auto& wanted) { return entry.name < wanted; });
    for (; range != std::end(jdkNamedRanges) && range->name == block; ++range)
        if (range->lo <= cp && cp <= range->hi) return cp;
    return -1;
}

std::string codePointEscape(int cp) {
    char hex[9];
    auto finish = std::to_chars(hex, hex + sizeof(hex), cp, 16).ptr;
    return "\\x{" + std::string(hex, finish) + "}";
}

const char* propertySet(std::string key) {
    const auto row = std::lower_bound(std::begin(regexProperties), std::end(regexProperties), key,
                                      [](const auto& entry, const auto& wanted) { return entry.name < wanted; });
    return row != std::end(regexProperties) && row->name == key ? regexSets[row->index] : nullptr;
}

std::string asciiUpper(std::string text) {
    for (char& ch : text) if (ch >= 'a' && ch <= 'z') ch -= 32;
    return text;
}

const char* property(const std::string& name, bool unicodeClasses, bool insensitive) {
    const std::string p = insensitive ? "pi:" : "p:", u = insensitive ? "ui:" : "u:";
    auto equal = name.find('=');
    if (equal != name.npos) {
        const auto key = asciiUpper(name.substr(0, equal)), value = name.substr(equal + 1);
        if (key == "SC" || key == "SCRIPT") return propertySet("sc:" + asciiUpper(value));
        if (key == "BLK" || key == "BLOCK") return propertySet("blk:" + asciiUpper(value));
        return key == "GC" || key == "GENERAL_CATEGORY" ? propertySet(p + value) : nullptr;
    }
    if (name.compare(0, 2, "In") == 0) return propertySet("blk:" + asciiUpper(name.substr(2)));
    if (name.compare(0, 2, "Is") == 0) {
        const auto suffix = name.substr(2);
        auto upper = asciiUpper(suffix);
        upper.erase(std::remove(upper.begin(), upper.end(), '_'), upper.end());
        if (auto set = propertySet(u + upper)) return set;
        if (auto set = propertySet(p + suffix)) return set;
        return propertySet("sc:" + asciiUpper(suffix));
    }
    if (unicodeClasses) {
        const auto upper = asciiUpper(name);
        const std::string posix = "|ALNUM|ALPHA|BLANK|CNTRL|DIGIT|GRAPH|LOWER|PRINT|PUNCT|SPACE|UPPER|XDIGIT|";
        if (posix.find("|" + upper + "|") != posix.npos)
            if (const auto* set = propertySet(u + upper)) return set;
    }
    return propertySet(p + name);
}

std::string folded(int first, int last, bool range, bool slice, bool unicode) {
    std::string out = "[" + codePointEscape(first);
    if (first < last) out += "-" + codePointEscape(last);
    auto inside = [&](int cp) { return first <= cp && cp <= last; };
    if (unicode) {
        int key = first;
        const auto row = std::lower_bound(std::begin(jdkSimpleCase), std::end(jdkSimpleCase), first,
                                          [](const auto& map, int cp) { return map.cp < cp; });
        if (row != std::end(jdkSimpleCase) && row->cp == first) key = row->folded;
        if (range || slice || (row != std::end(jdkSimpleCase) && row->cp == first && row->upper != row->folded)) {
            if (!range && !inside(key)) out += codePointEscape(key);
            for (const auto& m : jdkSimpleCase)
                if (!inside(m.cp) && (range ? inside(m.upper) || inside(m.folded) : m.folded == key))
                    out += codePointEscape(m.cp);
        }
    } else {
        for (int c = 'A'; c <= 'Z'; ++c) {
            if (inside(c) && !inside(c + 32)) out += codePointEscape(c + 32);
            if (inside(c + 32) && !inside(c)) out += codePointEscape(c);
        }
    }
    return out + "]";
}

bool plainLetter(const std::string& input, size_t i) {
    if (i >= input.size()) return false;
    const auto c = static_cast<unsigned char>(input[i]);
    return c >= 128 || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

int readScalar(const std::string& input, size_t& pos) {
    const auto* bytes = reinterpret_cast<const unsigned char*>(input.data());
    if (pos+2 < input.size() && bytes[pos] == 0xed && (bytes[pos+1] & 0xe0) == 0xa0) {
        const int surrogate = 0xd000 | ((bytes[pos+1] & 63) << 6) | (bytes[pos+2] & 63);
        pos += 3;
        return surrogate;
    }
    UChar32 cp;
    U8_NEXT(input.data(), pos, input.size(), cp);
    return cp;
}

bool quantified(const std::string& input, size_t at) {
    return at < input.size() && std::string("*+?{").find(input[at]) != std::string::npos;
}

std::optional<std::string> setting(const json& config, const std::string& key) {
    const auto item = config.find(key);
    if (item == config.end() || item->is_null()) return {};
    return item->get<std::string>();
}

void check(UErrorCode code) {
    if (U_FAILURE(code)) throw std::runtime_error(std::string("Ranger RegEx: ") + u_errorName(code));
}

[[noreturn]] void unsupported(const std::string& feature) {
    throw std::invalid_argument("unsupported Java name-mapping pattern: " + feature);
}

// ICU and Java use different definitions for the unflagged predefined classes,
// dot and end anchors. Rewrite those nodes before handing the pattern to ICU.
struct PatternRequirements { bool ascii = false, unicode = false, compoundGrapheme = false, bmpLookbehind = false; };

std::optional<std::string> translate(const std::string& input, PatternRequirements* references) {
    struct Flags {
        bool dotAll = false, multiline = false, unixOnly = false, unicodeClasses = false, comments = false;
        bool insensitive = false, unicodeCase = false, canonical = false;
    };
    auto endAnchor = [](const Flags& mode, bool multiline) {
        if (mode.unixOnly) return multiline ? R"((?=\n|\z))" : R"((?=\n?\z))";
        return multiline ? R"((?=\z|\r|(?<!\r)\n|[\x85\u2028\u2029]))" :
                           R"((?=\z|(?:\r\n|(?<!\r)\n|[\r\x85\u2028\u2029])\z))";
    };
    std::string out;
    std::vector<Flags> flags;
    Flags mode;
    bool quoted = false;
    unsigned set = 0;
    size_t previousLiteralEnd = input.npos;
    int captures = 0;
    struct LastCapture {int number = 0, cp = -1; size_t referenceAt = std::string::npos;} lastCapture;
    for (size_t i = 0; i < input.size(); ++i) {
        const char ch = input[i];
        if (mode.comments && !quoted) {
            if (std::string(" \t\r\n\f\v").find(ch) != std::string::npos) continue;
            if (ch == '#') {
                while (i + 1 < input.size() && input[i+1] != '\n' &&
                       (mode.unixOnly || input[i+1] != '\r' && input.compare(i+1, 2, "\xc2\x85") != 0 &&
                        input.compare(i+1, 3, "\xe2\x80\xa8") != 0 && input.compare(i+1, 3, "\xe2\x80\xa9") != 0)) ++i;
                continue;
            }
        }
        if (ch == '\\' && i + 1 < input.size()) {
            const char code = input[++i];
            if (quoted) {
                if (code == 'E') quoted = false;
                out += '\\';
                out += code;
                continue;
            }
            if (code == 'Q') {
                if (mode.insensitive) unsupported("case-insensitive quoted literals");
                quoted = true;
            }
            const std::string classes = "dDsSwW";
            if (mode.canonical && std::string("dDsSwWpPhHvV").find(code) != std::string::npos)
                unsupported("canonical-equivalent character predicate");
            if (classes.find(code) != classes.npos) {
                if (set && i >= 4 && input[i-2] == '-' && input[i-3] != '\\' && input[i-3] != '[') return {};
                const bool negated = code < 'a';
                if (mode.unicodeClasses) {
                    const auto* cls = propertySet((code|32) == 'd' ? "u:DIGIT" : (code|32) == 's' ? "u:WHITESPACE" : "u:WORD");
                    out += negated ? std::string("[^") + cls + "]" : cls;
                    continue;
                }
                out += negated ? "[^" : "[";
                switch (code | 32) {
                    case 'd': out += "0-9"; break;
                    case 's': out += R"(\u0009-\u000D\u0020)"; break;
                    case 'w': out += "A-Za-z0-9_"; break;
                }
                out += ']';
            } else if (code == 'Z' && !set) out += endAnchor(mode, false);
            else if (code == 'e') out += R"(\x1b)";
            else if (code == 'a') out += R"(\x07)";
            else if (code == 'v' || code == 'V')
                out += code == 'v' ? R"([\n\x0b\f\r\x85\u2028\u2029])" : R"([^\n\x0b\f\r\x85\u2028\u2029])";
            else if (code == 'h' || code == 'H')
                out += code == 'h' ? R"([\t \u00a0\u1680\u180e\u2000-\u200a\u202f\u205f\u3000])"
                                   : R"([^\t \u00a0\u1680\u180e\u2000-\u200a\u202f\u205f\u3000])";
            else if (code == 'p' || code == 'P') {
                if (++i == input.size()) return {};
                std::string name;
                if (input[i] == '{') {
                    const auto close = input.find('}', i + 1);
                    if (close == input.npos) return {};
                    name = input.substr(i + 1, close - i - 1);
                    i = close;
                } else name = input[i];
                const auto resolved = property(name, mode.unicodeClasses, mode.insensitive);
                if (!resolved) return {};
                out += code == 'p' ? resolved : std::string("[^") + resolved + "]";
            } else if (code == 'N') {
                if (mode.comments)
                    while (i+1 < input.size() && std::string(" \t\r\n\f\v").find(input[i+1]) != std::string::npos) ++i;
                if (++i == input.size() || input[i] != '{') return {};
                const auto close = input.find('}', i + 1);
                if (close == input.npos) return {};
                const int cp = namedCodePoint(input.substr(i + 1, close - i - 1));
                if (cp < 0) return {};
                if (mode.insensitive && set && close + 2 < input.size() && input[close+1] == '-' && input[close+2] != ']') {
                    size_t end = close+2;
                    int upper = -1;
                    if (input.compare(end, 3, R"(\N{)") == 0) {
                        const auto endBrace = input.find('}', end+3);
                        if (endBrace == input.npos) return {};
                        upper = namedCodePoint(input.substr(end+3, endBrace-end-3));
                        end = endBrace+1;
                    } else if (plainLetter(input, end)) upper = readScalar(input, end);
                    else unsupported("mixed named case-insensitive range");
                    if (upper < cp) return {};
                    out += folded(cp, upper, true, false, mode.unicodeCase);
                    i = end-1;
                    continue;
                }
                const bool slice = !set && !quantified(input, close+1) &&
                                   (previousLiteralEnd == i-2 || plainLetter(input, close+1));
                out += mode.insensitive ? folded(cp, cp, false, slice, mode.unicodeCase) : codePointEscape(cp);
                previousLiteralEnd = close + 1;
                i = close;
            } else if (code == 'X') {
                if (set) return {};
                if (references) references->compoundGrapheme = true;
                out += jdkGrapheme;
            } else if (std::string("bBG").find(code) != std::string::npos)
                unsupported("JDK property, boundary or stateful escape \\" + std::string(1, code));
            else {
                if (mode.insensitive && lastCapture.cp >= 0 && lastCapture.cp < 0x10000 &&
                    code >= '1' && code <= '9' && i-1 == lastCapture.referenceAt &&
                    code-'0' == lastCapture.number && (i+1 == input.size() || input[i+1] < '0' || input[i+1] > '9')) {
                    out += folded(lastCapture.cp, lastCapture.cp, false, true, mode.unicodeCase);
                    continue;
                }
                if (mode.insensitive && (code == 'k' || (code >= '1' && code <= '9'))) {
                    if (!references) unsupported("case-insensitive reference in rule separator");
                    if (mode.unicodeCase) references->unicode = true;
                    else references->ascii = true;
                    const size_t start = i-1;
                    if (code == 'k') {
                        if (i+1 == input.size() || input[i+1] != '<') return {};
                        const auto end = input.find('>', i+2);
                        if (end == input.npos) return {};
                        i = end;
                    } else {
                        int group = code - '0';
                        while (i+1 < input.size() && input[i+1] >= '0' && input[i+1] <= '9') {
                            if (10LL * group + input[i+1] - '0' > captures) break;
                            group = 10 * group + input[++i] - '0';
                        }
                    }
                    out += "(?i:" + input.substr(start, i-start+1) + ")";
                    continue;
                }
                if (mode.insensitive && (code == 'x' || code == 'u' || code == '0'))
                    unsupported("case-insensitive escaped literal or backreference");
                out += '\\';
                out += code;
            }
        } else if (quoted) out += ch;
        else if (ch == '[') {
            if (mode.canonical) unsupported("canonical-equivalent character class");
            ++set;
            out += ch;
        }
        else if (ch == ']' && set) { --set; out += ch; }
        else if (set && input.compare(i, 2, "&&") == 0 &&
                 (i > 0 && (input[i-1] == '[' || i > 1 && input[i-1] == '^' && input[i-2] == '[') ||
                  i + 2 < input.size() && input[i+2] == ']')) ++i;
        else if (mode.insensitive && plainLetter(input, i)) {
            size_t next = i;
            const int cp = readScalar(input, next);
            const bool range = set && next < input.size() && input[next] == '-' && next+1 < input.size() && input[next+1] != ']';
            int last = cp;
            if (range) {
                ++next;
                if (!plainLetter(input, next)) unsupported("mixed case-insensitive range");
                last = readScalar(input, next);
                if (last < cp) return {};
            }
            const bool slice = !set && !quantified(input, next) && (previousLiteralEnd == i || plainLetter(input, next));
            out += folded(cp, last, range, slice, mode.unicodeCase);
            previousLiteralEnd = next;
            i = next-1;
        } else if (set) out += ch;
        else if (ch == '$') out += endAnchor(mode, mode.multiline);
        else if (ch == '^') out += !mode.multiline ? R"(\A)" : mode.unixOnly ? R"((?!\z)(?:\A|(?<=\n)))" :
                                   R"((?!\z)(?:\A|(?<=[\n\x85\u2028\u2029])|(?<=\r)(?!\n)))";
        else if (ch == '.') out += mode.dotAll ? R"([\x{0}-\x{10ffff}])" :
                                   mode.unixOnly ? R"([^\n])" : R"([^\n\r\x85\u2028\u2029])";
        else if (ch == '{' && mode.comments && i + 1 < input.size() &&
                 std::string(" \t\r\n\f\v#").find(input[i+1]) != std::string::npos) return {};
        else if (ch == '(') {
            if (input.compare(i, 3, "(?#") == 0) return {};
            const bool lookbehind = input.compare(i, 4, "(?<=") == 0 || input.compare(i, 4, "(?<!") == 0;
            if (lookbehind) {
                const auto analysis = java_text::inspectLookbehind(input, i);
                if (analysis.validity == java_text::LookbehindValidity::invalidJava) return {};
                if (analysis.validity == java_text::LookbehindValidity::neverMatches) {
                    out += input[i+3] == '!' ? "(?!(?!)" : "(?:(?!)";
                    for (const auto& name : analysis.captures) {
                        out += name.empty() ? "()" : "(?<" + name + ">)";
                        ++captures;
                    }
                    out += ')';
                    i = analysis.end;
                    continue;
                }
                if (references && analysis.requiresBmp) references->bmpLookbehind = true;
                auto body = i+4;
                if (input.compare(body, 1, "\\") == 0 && body+2 < input.size() &&
                    input[body+1] >= '1' && input[body+1] <= '9' && input[body+2] == ')')
                    return {}; // JDK 17 rejects a consuming backreference inside lookbehind.
                const bool capture = body < input.size() && input[body] == '(';
                if (capture) ++body;
                if (body+2 < input.size() && plainLetter(input, body) && static_cast<unsigned char>(input[body]) < 128 &&
                    input[body+1] == '+' && input[body+2] == ')' && (!capture || (body+3 < input.size() && input[body+3] == ')'))) {
                    // Behind tries the closest start first. A single repeated letter
                    // consumes exactly one letter there, including its capture.
                    out += input.substr(i, body-i);
                    out += mode.insensitive ? folded(input[body],input[body],false,false,mode.unicodeCase) : codePointEscape(input[body]);
                    out += capture ? "))" : ")";
                    if (capture) ++captures;
                    i = body + (capture ? 3 : 2);
                    continue;
                }
            }
            if (input.compare(i, 2, "(?") == 0 && i + 2 < input.size() &&
                std::string("idmsuxUc-").find(input[i + 2]) != std::string::npos) {
                size_t pos = i + 2;
                bool enabled = true;
                Flags next = mode;
                for (; pos < input.size() && input[pos] != ')' && input[pos] != ':'; ++pos) {
                    if (input[pos] == '-') enabled = false;
                    else if (input[pos] == 's') next.dotAll = enabled;
                    else if (input[pos] == 'm') next.multiline = enabled;
                    else if (input[pos] == 'd') next.unixOnly = enabled;
                    else if (input[pos] == 'U') next.unicodeClasses = next.unicodeCase = enabled;
                    else if (input[pos] == 'u') next.unicodeCase = enabled;
                    else if (input[pos] == 'i') next.insensitive = enabled;
                    else if (input[pos] == 'c') next.canonical = enabled;
                    else if (input[pos] == 'x') next.comments = enabled;
                    else unsupported("inline flag " + std::string(1, input[pos]));
                }
                if (pos == input.size()) return {};
                if (input[pos] == ':') {
                    out += "(?:";
                    flags.push_back(mode);
                }
                mode = next;
                i = pos;
            } else {
                flags.push_back(mode);
                if (input.compare(i, 3, "(?<") == 0 && i+3 < input.size() &&
                    input[i+3] != '=' && input[i+3] != '!') {
                    ++captures;
                    const auto close = input.find('>', i+3);
                    if (close == input.npos) return {};
                    out += input.substr(i, close-i+1);
                    i = close;
                } else {
                    if (i+1 < input.size() && input[i+1] != '?') {
                        ++captures;
                        if (plainLetter(input, i+1)) {
                            auto next = i+1;
                            const int cp = readScalar(input, next);
                            if (next < input.size() && input[next] == ')') lastCapture = {captures, cp, next+1};
                        }
                    }
                    out += ch;
                }
            }
        } else if (ch == ')') {
            if (!flags.empty()) {
                mode = flags.back();
                flags.pop_back();
            }
            out += ch;
        } else out += ch;
    }
    return out;
}

std::unique_ptr<RegexPattern> compileICU(const std::string& converted) {
    UErrorCode status = U_ZERO_ERROR;
    std::unique_ptr<RegexPattern> pattern(RegexPattern::compile(icuString(converted),
                                                UREGEX_ERROR_ON_UNKNOWN_ESCAPES, status));
    if (status == U_REGEX_LOOK_BEHIND_LIMIT) unsupported("variable-width lookbehind");
    if (U_FAILURE(status)) {
        if (status < U_REGEX_ERROR_START || status >= U_REGEX_ERROR_LIMIT) {
            if (status != U_MALFORMED_SET && status != U_ILLEGAL_CHAR_IN_SEGMENT) check(status);
        }
        return nullptr;
    }
    return pattern;
}

std::unique_ptr<RegexPattern> compile(const std::string& text, PatternRequirements* references = nullptr) {
    auto converted = translate(text, references);
    return converted ? compileICU(*converted) : nullptr;
}

struct StandaloneExpression {
    std::string body;
    std::string flags;
    bool unicodeWord = false;

    explicit StandaloneExpression(const std::string& source) : body(source) {
        while (body.compare(0, 2, "(?") == 0) {
            const auto delim = body.find_first_not_of("ismdxuU-", 2);
            if (delim == body.npos || (body[delim] != ')' && body[delim] != ':')) break;
            const auto groupFlags = body.substr(2, delim-2);
            if (body[delim] == ':') {
                if (body.back() != ')') break;
                body = body.substr(delim+1, body.size()-delim-2);
            } else {
                if (groupFlags.empty()) break;
                body.erase(0, delim+1);
            }
            if (!groupFlags.empty()) flags += "(?" + groupFlags + ")";
            bool enabled = true;
            for (const char flag : groupFlags) {
                if (flag == '-') enabled = false;
                if (flag == 'U') unicodeWord = enabled;
            }
        }
    }

    std::optional<std::string> lookaheadAtom() const {
        if (body.size() < 5 || (body.compare(0,3,"(?=") && body.compare(0,3,"(?!")) || body.back() != ')') return {};
        auto atom = body.substr(3,body.size()-4);
        const auto units = javaString(atom);
        if (units.empty()) return {};
        if (units.size() == 1 && (units[0] >= 128 || std::string("*+?{}[]()|^$\\").find(static_cast<char>(units[0])) == std::string::npos))
            return flags + atom;
        if (units.size() == 2 && U16_IS_LEAD(units[0]) && U16_IS_TRAIL(units[1])) return flags + atom;
        return {};
    }
};

struct Rule {
    std::unique_ptr<RegexPattern> pattern;
    UnicodeString replacement;
    enum class Boundary { none, word, nonword, wordRun, grapheme, everywhere, lookahead, negativeLookahead };
    Boundary boundary = Boundary::none;
    bool unicodeWord = false;
    bool textAnchor = false;
    PatternRequirements references;
    std::optional<JavaCIReference> referencePlan;

    template <class Ranges>
    static bool contains(const Ranges& ranges, int cp) {
        const auto row = std::lower_bound(std::begin(ranges), std::end(ranges), cp,
                                         [](const auto& range, int value) { return range.hi < value; });
        return row != std::end(ranges) && row->lo <= cp;
    }

    bool word(int cp) const { return unicodeWord ? contains(unicodeWords, cp) : cp == '_' || contains(lettersDigits, cp); }

    // At a low surrogate, JDK codePointAt(i) returns that unit. ICU char32At
    // can look backward to the paired high surrogate, so read explicitly.
    static int codePointAt(const UnicodeString& value, int i) {
        UChar32 cp = value[i];
        if (U16_IS_LEAD(cp) && i+1 < value.length() && U16_IS_TRAIL(value[i+1]))
            cp = U16_GET_SUPPLEMENTARY(cp, value[i+1]);
        return cp;
    }

    void validateInput(const UnicodeString& value) const {
        if (!references.ascii && !references.unicode && !references.compoundGrapheme && !references.bmpLookbehind) return;
        std::map<int,int> javaToICU[2], icuToJava[2];
        for (int i = 0; i < value.length(); ++i) {
            const int cp = value[i];
            if (U16_IS_SURROGATE(cp)) unsupported("UTF-16 supplementary search in a compound predicate");
            if (!references.ascii && !references.unicode) continue;
            UnicodeString icuFolded(cp);
            icuFolded.foldCase();
            if (icuFolded.length() != 1) unsupported("full Unicode case expansion in a backreference");
            const int icuKey = icuFolded[0];
            const auto row = std::lower_bound(std::begin(jdkSimpleCase), std::end(jdkSimpleCase), cp,
                                              [](const auto& map, int value) { return map.cp < value; });
            const int javaKeys[]{cp >= 'A' && cp <= 'Z' ? cp + 32 : cp,
                                 row != std::end(jdkSimpleCase) && row->cp == cp ? row->folded : cp};
            // ICU can compare the saved capture directly when its scalar-to-scalar
            // folds induce precisely the JDK equivalence classes on this input.
            for (int mode = 0; mode < 2; ++mode) {
                if (!(mode ? references.unicode : references.ascii)) continue;
                if (javaToICU[mode].emplace(javaKeys[mode], icuKey).first->second != icuKey ||
                    icuToJava[mode].emplace(icuKey, javaKeys[mode]).first->second != javaKeys[mode])
                    unsupported("ICU/JDK fold difference in a captured reference");
            }
        }
    }

    bool replaceBoundary(UnicodeString& value) const {
        const int n = value.length();
        std::vector<bool> offsets(n + 1);
        bool previousWord = false, previousBase = false;
        for (int i = 0; i <= n; ++i) {
            if (boundary == Boundary::everywhere) { offsets[i] = true; continue; }
            if (boundary == Boundary::lookahead || boundary == Boundary::negativeLookahead) {
                bool matches = false;
                if (i < n) {
                    UErrorCode status = U_ZERO_ERROR;
                    const auto scalar = value.tempSubStringBetween(i,i+U16_LENGTH(codePointAt(value,i)));
                    std::unique_ptr<RegexMatcher> atom(pattern->matcher(scalar,status));
                    check(status);
                    matches = atom->matches(status);
                    check(status);
                }
                offsets[i] = matches != (boundary == Boundary::negativeLookahead);
                continue;
            }
            bool right = false, base = false;
            if (i < n) {
                const int cp = codePointAt(value, i);
                base = contains(lettersDigits, cp) || (contains(nonspacingMarks, cp) && previousBase);
                right = word(cp) || (contains(nonspacingMarks, cp) && base);
            }
            offsets[i] = previousWord != right;
            if (i < n) {
                const int left = U16_IS_TRAIL(value[i]) && i > 0 && U16_IS_LEAD(value[i-1])
                    ? U16_GET_SUPPLEMENTARY(value[i-1], value[i]) : value[i];
                previousWord = word(left) || (contains(nonspacingMarks, left) && base);
            }
            previousBase = base;
        }
        UnicodeString result;
        int last = 0;
        for (int i = 0; i <= n; ++i) {
            if (offsets[i] == (boundary == Boundary::nonword)) continue;
            int end = i;
            if (boundary == Boundary::wordRun) {
                while (end < n) {
                    int cp = codePointAt(value, end);
                    bool consuming = unicodeWord ? contains(unicodeWords, cp) :
                        cp == '_' || (cp >= '0' && cp <= '9') || (cp >= 'A' && cp <= 'Z') || (cp >= 'a' && cp <= 'z');
                    if (!consuming) break;
                    end += U16_LENGTH(cp);
                }
                while (end > i && !offsets[end]) --end;
                if (end == i) continue;
            }
            result += value.tempSubStringBetween(last, i);
            if (!append(result, nullptr, value.tempSubStringBetween(i, end))) return false;
            last = end;
            if (end > i) i = end-1;
        }
        result += value.tempSubString(last);
        value = std::move(result);
        return true;
    }

    // Matcher.appendReplacement accepts $0, named groups and the longest valid
    // numeric group prefix. It validates the replacement only when a match exists.
    bool append(UnicodeString& target, const RegexMatcher* match, const UnicodeString& whole,
                const UnicodeString* captured = nullptr) const {
        UErrorCode status = U_ZERO_ERROR;
        const auto count = match ? match->groupCount() : (captured ? referencePlan->captures : 0);
        for (int32_t i = 0; i < replacement.length(); ++i) {
            UChar ch = replacement[i];
            if (ch == '\\') {
                if (++i == replacement.length()) return false;
                target += replacement[i];
            } else if (ch == '$') {
                if (++i == replacement.length()) return false;
                int32_t group;
                if (replacement[i] == '{') {
                    auto close = replacement.indexOf(u'}', i + 1);
                    if (close < 0) return false;
                    const auto name = replacement.tempSubStringBetween(i+1, close);
                    if (match) {
                        group = pattern->groupNumberFromName(name, status);
                        if (U_FAILURE(status)) return false;
                    } else if (captured) {
                        const auto found = referencePlan->names.find(nativeString(name));
                        if (found == referencePlan->names.end()) return false;
                        group = found->second;
                    } else return false;
                    i = close;
                } else {
                    if (replacement[i] < '0' || replacement[i] > '9') return false;
                    group = replacement[i] - '0';
                    if (group > count) return false;
                    while (i+1 < replacement.length() && replacement[i+1] >= '0' && replacement[i+1] <= '9') {
                        const int64_t next = 10LL * group + replacement[i+1] - '0';
                        if (next > count) break;
                        group = static_cast<int32_t>(next);
                        ++i;
                    }
                }
                target += match ? match->group(group, status) : (group ? *captured : whole);
                check(status);
            } else target += ch;
        }
        return true;
    }

    bool replace(UnicodeString& value) const {
        if (boundary != Boundary::none && boundary != Boundary::grapheme) return replaceBoundary(value);
        if (!pattern) return false;
        validateInput(value);
        UErrorCode status = U_ZERO_ERROR;
        std::unique_ptr<RegexMatcher> match(pattern->matcher(value, status));
        check(status);
        UnicodeString result;
        if (referencePlan) {
            int last = 0, pos = 0;
            while (pos <= value.length()) {
                JavaCIReference::Match bounds{};
                switch (referencePlan->find(value, *match, pos, bounds)) {
                    case JavaCIReference::Status::bounds: return false;
                    case JavaCIReference::Status::absent:
                        result += value.tempSubString(last);
                        value = std::move(result);
                        return true;
                    case JavaCIReference::Status::found: break;
                }
                result += value.tempSubStringBetween(last, bounds.start);
                const auto group = value.tempSubStringBetween(bounds.start, bounds.captureEnd);
                if (!append(result, nullptr, value.tempSubStringBetween(bounds.start,bounds.end), &group)) return false;
                last = bounds.end;
                pos = last + (last == bounds.start ? 1 : 0);
            }
            result += value.tempSubString(last);
            value = std::move(result);
            return true;
        }
        if (boundary == Boundary::grapheme) {
            UnicodeString insertion;
            if (!append(insertion, nullptr, {})) return false;
            result += insertion;
            while (match->find(status)) {
                result += match->group(status);
                result += insertion;
            }
            check(status);
            value = std::move(result);
            return true;
        }
        int32_t last = 0;
        while (match->find(status)) {
            const auto start = match->start(status), end = match->end(status);
            if (!textAnchor && start == end && start < value.length() && U16_IS_LEAD(value[start]))
                unsupported("zero-width search inside a supplementary UTF-16 pair");
            result += value.tempSubStringBetween(last, start);
            if (!append(result, match.get(), {})) return false;
            last = end;
        }
        check(status);
        result += value.tempSubString(last);
        value = std::move(result);
        return true;
    }
};

struct PrincipalMapper {
    std::string mode;
    bool configured = false;
    std::vector<Rule> rules;

    PrincipalMapper(const json& config, const std::string& name, bool enabled) {
        mode = java_text::lower(setting(config, "ranger.plugins.conf.ldap." + name + ".caseconversion").value_or(""));
        const auto base = mapping + name;
        const auto handler = setting(config, base + ".handler");
        if (handler && *handler != handlerClass)
            throw std::invalid_argument("unsupported name mapping handler " + *handler);
        configured = handler.has_value() && enabled;
        if (!configured) return;
        const auto sep = setting(config, std::string(mapping) + "regex.separator").value_or("null");
        auto parser = compile("s" + sep + "([^" + sep + "]*)" + sep + "([^" + sep + "]*)" + sep + "(g)?");
        if (!parser) return;
        std::vector<std::pair<std::string,UnicodeString>> entries;
        std::map<std::string, size_t> indices;
        for (unsigned index = 0; ; ++index) {
            const auto text = setting(config, base + ".regex" + (index ? "." + std::to_string(index) : ""));
            if (!text) break;
            const auto input = icuString(*text);
            UErrorCode status = U_ZERO_ERROR;
            std::unique_ptr<RegexMatcher> match(parser->matcher(input, status));
            check(status);
            while (match->find(status) && match->groupCount() >= 2) {
                const auto search = nativeString(match->group(1, status));
                auto replacement = match->group(2, status);
                check(status);
                if (search.empty()) continue;
                auto [it, added] = indices.emplace(search, entries.size());
                if (added) entries.emplace_back(search, replacement);
                else entries[it->second].second = replacement;
            }
            check(status);
        }
        for (auto& entry : entries) {
            Rule rule{nullptr, std::move(entry.second)};
            StandaloneExpression parsed(entry.first);
            const auto& expr = parsed.body;
            rule.unicodeWord = parsed.unicodeWord;
            if (expr == R"(\b)") rule.boundary = Rule::Boundary::word;
            else if (expr == R"(\B)") rule.boundary = Rule::Boundary::nonword;
            else if (expr == R"(\b\w+\b)") rule.boundary = Rule::Boundary::wordRun;
            else if (expr.empty()) rule.boundary = Rule::Boundary::everywhere;
            else if (const auto atom = parsed.lookaheadAtom()) {
                rule.pattern = compile(*atom);
                rule.boundary = expr[2] == '=' ? Rule::Boundary::lookahead : Rule::Boundary::negativeLookahead;
            }
            else if (expr == R"(\X)" || expr == R"(\b{g})") {
                rule.pattern = compileICU(jdkGrapheme);
                if (!rule.pattern) throw std::logic_error("failed to compile generated JDK grapheme expression");
                if (expr == R"(\b{g})") rule.boundary = Rule::Boundary::grapheme;
            }
            else if ((rule.referencePlan = JavaCIReference::parse(entry.first))) {
                rule.pattern = compile(rule.referencePlan->atomPattern);
            } else {
                rule.pattern = compile(entry.first, &rule.references);
                rule.textAnchor = expr == "^" || expr == "$" || expr == R"(\A)" || expr == R"(\Z)" || expr == R"(\z)";
            }
            rules.push_back(std::move(rule));
        }
    }

    bool changesCase() const { return mode == "lower" || mode == "upper"; }

    std::string transform(std::string value, const std::string& locale) const {
        if (changesCase()) value = java_text::convertNameCase(value, mode == "upper", locale);
        if (rules.empty()) return value;
        auto current = icuString(value);
        for (const auto& rule : rules)
            if (!rule.replace(current)) break;
        return nativeString(current);
    }
};

bool enabled(const json& config) {
    auto flag = config.find("ranger.plugin.greenplum.supports.name.transformation");
    return flag != config.end() && (flag->is_boolean() ? flag->get<bool>() :
           flag->is_string() && java_text::lower(flag->get<std::string>()) == "true");
}

} // namespace

class RangerNameMapper::State {
public:
    State(const json& config, const json& plugin)
        : active(enabled(plugin)), locale(java_text::lower(setting(plugin, "ranger.cpp.name.case.locale").value_or("root"))),
          user(config, "username", active), group(config, "groupname", active) {
        locale = locale.substr(0, locale.find_first_of("-_"));
        if (locale.empty() || locale == "und") locale = "root";
        if (locale != "root" && locale != "en" && locale != "lt" && locale != "tr" && locale != "az")
            throw std::invalid_argument("unsupported name case locale " + locale);
    }
    bool active;
    std::string locale;
    PrincipalMapper user, group;
};

RangerNameMapper::RangerNameMapper(const json& snapshot, const json& plugin)
    : state_(std::make_shared<State>(snapshot.value("serviceConfig", json::object()), plugin)) {}

void RangerNameMapper::transform(json& request) const {
    if (!state_->active) return;
    auto user = request.find("user");
    if (user != request.end() && !user->is_null())
        *user = state_->user.transform(user->get<std::string>(), state_->locale);
    auto groups = request.find("userGroups");
    if (groups == request.end() || groups->is_null() ||
        (!state_->group.configured && !state_->group.changesCase())) return;
    if (!groups->is_array()) throw std::invalid_argument("userGroups must be an array");
    std::vector<std::string> mapped;
    for (const auto& group : *groups) {
        if (group.is_null()) continue;
        if (!state_->group.configured)
            throw std::invalid_argument("group case conversion requires a configured group name mapper (Ranger 2.9)");
        auto value = state_->group.transform(group.get<std::string>(), state_->locale);
        if (std::find(mapped.begin(), mapped.end(), value) == mapped.end()) mapped.push_back(value);
    }
    javaHashSetOrder(mapped);
    *groups = std::move(mapped);
}

} // namespace ranger
