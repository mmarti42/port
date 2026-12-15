#include "engine/name_mapper.hpp"
#include "engine/service_def.hpp"
#include "engine/java_hash_order.hpp"
#include "engine/java_lookbehind.hpp"
#include "engine/java_text.hpp"
#include "engine/resource_matcher.hpp"
#include "engine/java_utf16_pattern.hpp"
#include "engine/java_canonical.hpp"
#include "engine/java_predicate.hpp"
#include "engine/java_grapheme.hpp"

#include <unicode/regex.h>
#include <unicode/utf16.h>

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

std::string surrogateAtom(int cp) {
    // ICU coalesces adjacent singleton sets and literals back into a pair.
    // JDK codePointAt can see an isolated surrogate only at a position where
    // no complete supplementary scalar begins.
    return R"((?:(?![\x{10000}-\x{10ffff}])[)" + codePointEscape(cp) + "])";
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
    return java_text::nextUtf8(input, pos);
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
struct PatternRequirements {
    bool ascii = false, unicode = false, compoundGrapheme = false, bmpLookbehind = false, compoundCanonical = false;
};

size_t classEnd(const std::string& text, size_t start) {
    unsigned depth = 1;
    bool quote = false;
    for (size_t i = start+1; i < text.size(); ++i) {
        if (text[i] == '\\' && i+1 < text.size()) {
            if (text[++i] == 'Q') quote = true;
            else if (text[i] == 'E') quote = false;
        } else if (!quote && text[i] == '[') ++depth;
        else if (!quote && text[i] == ']' && --depth == 0) return i;
    }
    return text.npos;
}

std::optional<std::string> translate(const std::string& input, PatternRequirements* references) {
    struct Flags {
        bool dotAll = false, multiline = false, unixOnly = false, unicodeClasses = false, comments = false;
        bool insensitive = false, unicodeCase = false, canonical = false, inLookbehind = false;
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
                std::string predicate = code == 'p' ? resolved : std::string("[^") + resolved + "]";
                if (mode.canonical && !set) {
                    if (mode.inLookbehind) unsupported("canonical-equivalent lookbehind length window");
                    if (references) references->compoundCanonical = true;
                    predicate = canonicalPredicate(icuString(predicate));
                }
                out += predicate;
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
                out += mode.insensitive ? folded(cp, cp, false, slice, mode.unicodeCase) :
                       !set && U16_IS_SURROGATE(cp) ? surrogateAtom(cp) : codePointEscape(cp);
                previousLiteralEnd = close + 1;
                i = close;
            } else if (code == 'X') {
                if (set) return {};
                if (references) references->compoundGrapheme = true;
                out += jdkGrapheme;
            } else if (std::string("bBG").find(code) != std::string::npos)
                unsupported("JDK property, boundary or stateful escape \\" + std::string(1, code));
            else {
                if (!set && code == 'x' && i+1 < input.size() && input[i+1] == '{') {
                    auto close = input.find('}', i+2);
                    if (close == input.npos) return {};
                    int cp;
                    auto parsed = std::from_chars(input.data()+i+2,input.data()+close,cp,16);
                    if (parsed.ec == std::errc{} && parsed.ptr == input.data()+close && cp >= 0xd800 && cp <= 0xdfff) {
                        // Only two adjacent Java u-escapes combine into one scalar.
                        // A named/hex high surrogate must stay a separate predicate.
                        out += surrogateAtom(cp);
                        i = close;
                        continue;
                    }
                }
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
                if (mode.insensitive && code == 'u' && i+4 < input.size()) {
                    const auto atomStart = i-1;
                    int cp;
                    auto end = input.data()+i+5;
                    auto hex = std::from_chars(input.data()+i+1,end,cp,16);
                    if (hex.ptr != end || hex.ec != std::errc{}) return {};
                    i += 4;
                    if (U16_IS_LEAD(cp) && input.compare(i+1,2,"\\u") == 0 && i+6 < input.size()) {
                        int low;
                        end = input.data()+i+7;
                        hex = std::from_chars(input.data()+i+3,end,low,16);
                        if (hex.ptr == end && hex.ec == std::errc{} && U16_IS_TRAIL(low)) {
                            cp = U16_GET_SUPPLEMENTARY(cp,low);
                            i += 6;
                        }
                    }
                    if (set && i+1 < input.size() && input[i+1] == '-') unsupported("mixed case-insensitive escaped range");
                    if (U16_IS_SURROGATE(cp)) out += set ? codePointEscape(cp) : surrogateAtom(cp);
                    else {
                        const bool slice = !set && !quantified(input,i+1) && (previousLiteralEnd == atomStart || plainLetter(input,i+1));
                        out += folded(cp,cp,false,slice,mode.unicodeCase);
                    }
                    previousLiteralEnd = i+1;
                    continue;
                }
                if (mode.insensitive && (code == 'x' || code == 'u' || code == '0'))
                    unsupported("case-insensitive escaped literal or backreference");
                out += '\\';
                out += code;
            }
        } else if (quoted) out += ch;
        else if (ch == '[') {
            if (mode.canonical && !set) {
                if (mode.inLookbehind) unsupported("canonical-equivalent lookbehind length window");
                const auto close = classEnd(input,i);
                if (close == input.npos) return {};
                std::string options;
                if (mode.insensitive) options += 'i';
                if (mode.unicodeClasses) options += 'U';
                if (mode.unicodeCase) options += 'u';
                if (mode.comments) options += 'x';
                if (mode.unixOnly) options += 'd';
                std::string fragment = input.substr(i,close-i+1);
                if (!options.empty()) fragment = "(?" + options + ")" + fragment;
                auto scalar = translate(fragment, references);
                if (!scalar) return {};
                if (references) references->compoundCanonical = true;
                out += canonicalPredicate(icuString(*scalar));
                i = close;
                continue;
            }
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
                mode.inLookbehind = mode.inLookbehind || lookbehind;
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
    bool unicodeWord = false, canonical = false;

    explicit StandaloneExpression(const std::string& source) : body(source) {
        while (body.compare(0, 2, "(?") == 0) {
            const auto delim = body.find_first_not_of("ismdxuUc-", 2);
            if (delim == body.npos || (body[delim] != ')' && body[delim] != ':')) break;
            const auto groupFlags = body.substr(2, delim-2);
            if (body[delim] == ':') {
                if (body.back() != ')') break;
                body = body.substr(delim+1, body.size()-delim-2);
            } else {
                if (groupFlags.empty()) break;
                body.erase(0, delim+1);
            }
            auto plain = groupFlags;
            plain.erase(std::remove(plain.begin(), plain.end(), 'c'), plain.end());
            if (!plain.empty() && plain.back() == '-') plain.pop_back();
            if (!plain.empty()) flags += "(?" + plain + ")";
            bool enabled = true;
            for (const char flag : groupFlags) {
                if (flag == '-') enabled = false;
                if (flag == 'U') unicodeWord = enabled;
                if (flag == 'c') canonical = enabled;
            }
        }
    }

    bool canonicalLeaf() const {
        if (!canonical || body.empty()) return false;
        if (body[0] == '[') return classEnd(body,0) == body.size()-1;
        return body.size() >= 3 && body[0] == '\\' && (body[1] == 'p' || body[1] == 'P') &&
               (body[2] == '{' ? body.find('}',3) == body.size()-1 : body.size() == 3);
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

// A matcher on a suffix can start at a low surrogate, as JDK Start does.
// The optimization applies to forward-only patterns whose Start/StartS choice
// is known. Backward/contextual predicates must retain the original input.
std::optional<bool> suffixScan(const std::string& expr) {
    bool scalarStep = false;
    for (size_t i = 0; i < expr.size(); ++i) {
        char ch = expr[i];
        if (static_cast<unsigned char>(ch) > 127 || ch == '[' || ch == '^' || ch == '$' ||
            expr.compare(i,4,"(?<=") == 0 || expr.compare(i,4,"(?<!") == 0) return {};
        if (ch == '(' && expr.compare(i,2,"(?") == 0 && i+2 < expr.size() &&
            std::string("ismduxUc-").find(expr[i+2]) != std::string::npos) {
            const auto delim = expr.find_first_of(":)",i+2);
            if (delim == expr.npos) return {};
            auto flags = expr.substr(i+2,delim-i-2);
            if (flags.find_first_of("uUc") != flags.npos) return {};
        }
        if (ch != '\\') continue;
        if (++i == expr.size()) return {};
        ch = expr[i];
        if (ch == 'p' || ch == 'P') {
            if (++i == expr.size()) return {};
            std::string name;
            if (expr[i] == '{') {
                const auto close = expr.find('}',i+1);
                if (close == expr.npos) return {};
                name = expr.substr(i+1,close-i-1);
                i = close;
            } else name = expr[i];
            const std::string bmp = "|L1|ASCII|Alnum|Alpha|Blank|Cntrl|Digit|Graph|Lower|Print|Punct|Space|Upper|XDigit|";
            scalarStep |= ch == 'P' || bmp.find("|" + name + "|") == bmp.npos;
        } else if (ch == 'u' || ch == 'x' || ch == 'N') {
            int cp = -1;
            const size_t from = i+1;
            if (ch == 'u' && from+4 <= expr.size()) {
                auto result = std::from_chars(expr.data()+from,expr.data()+from+4,cp,16);
                if (result.ec != std::errc{} || result.ptr != expr.data()+from+4) return {};
                i += 4;
            } else if (from < expr.size() && expr[from] == '{') {
                const auto close = expr.find('}',from+1);
                if (close == expr.npos) return {};
                if (ch == 'N') cp = namedCodePoint(expr.substr(from+1,close-from-1));
                else {
                    auto result = std::from_chars(expr.data()+from+1,expr.data()+close,cp,16);
                    if (result.ec != std::errc{} || result.ptr != expr.data()+close) return {};
                }
                i = close;
            } else return {};
            if (cp < 0) return {};
            scalarStep |= cp >= 0xd800 && cp <= 0xdfff || cp > 0xffff;
        } else if (std::string("DWHSV").find(ch) != std::string::npos) scalarStep = true;
        else if (std::string("Xk123456789dwhsvaenrtf.\\(){}+*?|").find(ch) == std::string::npos) return {};
    }
    return scalarStep;
}

struct Rule {
    std::unique_ptr<RegexPattern> pattern;
    UnicodeString replacement;
    enum class Boundary { none, word, nonword, wordRun, grapheme, everywhere, lookahead, negativeLookahead };
    Boundary boundary = Boundary::none;
    bool unicodeWord = false;
    bool textAnchor = false;
    PatternRequirements references;
    std::optional<bool> suffixScalarStep;
    std::optional<JavaUtf16Pattern> utf16Plan;
    std::vector<std::unique_ptr<RegexPattern>> utf16Atoms;
    bool canonicalLeaf = false, skipPairs = false;
    std::optional<java_text::LeadingLookbehind> lookbehindPlan;
    std::optional<java_text::CapturingLookbehind> capturePlan;

    template <class Ranges>
    static bool contains(const Ranges& ranges, int cp) {
        const auto row = std::lower_bound(std::begin(ranges), std::end(ranges), cp,
                                         [](const auto& range, int value) { return range.hi < value; });
        return row != std::end(ranges) && row->lo <= cp;
    }

    // At a low surrogate, JDK codePointAt(i) returns that unit. ICU char32At
    // can look backward to the paired high surrogate, so read explicitly.
    static int codePointAt(const UnicodeString& value, int i) {
        UChar32 cp = value[i];
        if (U16_IS_LEAD(cp) && i+1 < value.length() && U16_IS_TRAIL(value[i+1]))
            cp = U16_GET_SUPPLEMENTARY(cp, value[i+1]);
        return cp;
    }

    void validateInput(const UnicodeString& value) const {
        if (!references.ascii && !references.unicode && !references.compoundGrapheme && !references.bmpLookbehind &&
            !references.compoundCanonical) return;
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
        std::vector<bool> offsets;
        if (boundary == Boundary::everywhere) offsets.assign(n + 1,true);
        else if (boundary == Boundary::lookahead || boundary == Boundary::negativeLookahead) {
            offsets.resize(n + 1);
            for (int i = 0; i <= n; ++i) {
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
            }
        } else offsets = javaWordBoundaries(value,unicodeWord);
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
                const std::vector<UnicodeString>* groups = nullptr) const {
        UErrorCode status = U_ZERO_ERROR;
        const auto count = groups ? static_cast<int>(groups->size()-1) : match ? match->groupCount() : 0;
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
                    if (capturePlan) {
                        group = capturePlan->groupNumber(nativeString(name));
                        if (group < 0) return false;
                    } else if (utf16Plan) {
                        const auto found = utf16Plan->names.find(nativeString(name));
                        if (found == utf16Plan->names.end()) return false;
                        group = found->second;
                    } else if (match || groups) {
                        group = pattern->groupNumberFromName(name, status);
                        if (U_FAILURE(status)) return false;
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
                target += groups ? groups->at(group) : match ? match->group(group, status) : whole;
                check(status);
            } else target += ch;
        }
        return true;
    }

    bool replace(UnicodeString& value) const {
        if (boundary != Boundary::none && boundary != Boundary::grapheme) return replaceBoundary(value);
        if (capturePlan) {
            if (!capturePlan->valid()) return false;
            UnicodeString result;
            int last = 0, pos = 0;
            while (const auto found = capturePlan->find(value,pos,last)) {
                if (found->start < 0) return false;
                result += value.tempSubStringBetween(last,found->start);
                if (!append(result,nullptr,{},&found->groups)) return false;
                last = found->end;
                if (last == value.length() && last == found->start) break;
                pos = last + (last == found->start ? 1 : 0);
            }
            result += value.tempSubString(last);
            value = std::move(result);
            return true;
        }
        if (utf16Plan) {
            JavaUtf16Pattern::Matchers matchers;
            UErrorCode status = U_ZERO_ERROR;
            for (const auto& atom : utf16Atoms) {
                if (!atom) return false;
                matchers.emplace_back(atom->matcher(value,status));
                check(status);
            }
            UnicodeString result;
            int last = 0, pos = 0;
            while (pos <= value.length()) {
                JavaUtf16Pattern::Match found;
                const auto outcome = utf16Plan->find(value,matchers,pos,last,found);
                if (outcome == JavaUtf16Pattern::Status::bounds) return false;
                if (outcome == JavaUtf16Pattern::Status::absent) break;
                result += value.tempSubStringBetween(last,found.start);
                if (!append(result,nullptr,{},&found.groups)) return false;
                last = found.end;
                if (last == value.length() && last == found.start) break;
                pos = last + (last == found.start ? 1 : 0);
            }
            result += value.tempSubString(last);
            value = std::move(result);
            return true;
        }
        if (!pattern) return false;
        if (canonicalLeaf) {
            UnicodeString result;
            int last = 0;
            for (int pos = 0; pos < value.length();) {
                const int next = canonicalLeafEnd(value,pos,*pattern);
                if (next == pos) { pos += skipPairs ? U16_LENGTH(codePointAt(value,pos)) : 1; continue; }
                result += value.tempSubStringBetween(last,pos);
                if (!append(result,nullptr,value.tempSubStringBetween(pos,next))) return false;
                last = pos = next;
            }
            result += value.tempSubString(last);
            value = std::move(result);
            return true;
        }
        const auto hasSurrogates = [&] {
            for (int i = 0; i < value.length(); ++i) if (U16_IS_SURROGATE(value[i])) return true;
            return false;
        };
        if (suffixScalarStep && !references.ascii && !references.unicode && !references.compoundCanonical &&
            !references.bmpLookbehind && hasSurrogates()) {
            UnicodeString result;
            UErrorCode status = U_ZERO_ERROR;
            int last = 0, pos = 0;
            while (pos <= value.length()) {
                const auto suffix = value.tempSubString(pos);
                std::unique_ptr<RegexMatcher> candidate(pattern->matcher(suffix,status));
                check(status);
                if (candidate->lookingAt(status)) {
                    const int end = pos+candidate->end(status);
                    result += value.tempSubStringBetween(last,pos);
                    if (!append(result,candidate.get(),{})) return false;
                    last = end;
                    if (end > pos) { pos = end; continue; }
                    if (pos == value.length()) break;
                    ++pos;
                } else {
                    check(status);
                    if (pos == value.length()) break;
                    pos += *suffixScalarStep ? U16_LENGTH(codePointAt(value,pos)) : 1;
                }
            }
            result += value.tempSubString(last);
            value = std::move(result);
            return true;
        }
        validateInput(value);
        UErrorCode status = U_ZERO_ERROR;
        std::unique_ptr<RegexMatcher> match(pattern->matcher(value, status));
        check(status);
        UnicodeString result;
        if (lookbehindPlan) {
            std::vector<UnicodeString> groups;
            int last = 0;
            for (;;) {
                const int start = lookbehindPlan->find(value, *match, last, groups);
                if (start < 0) break;
                result += value.tempSubStringBetween(last,start);
                if (!append(result,nullptr,{},&groups)) return false;
                last = start + 1;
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
            if (parsed.canonicalLeaf()) {
                rule.canonicalLeaf = true;
                rule.pattern = compile(parsed.flags + expr, &rule.references);
                const auto units = javaString(entry.first);
                rule.skipPairs = entry.first.find(R"(\P)") != std::string::npos ||
                    std::adjacent_find(units.begin(), units.end(), [](char16_t a, char16_t b) {
                        return U16_IS_LEAD(a) && U16_IS_TRAIL(b);
                    }) != units.end();
            } else if (expr == R"(\b)") rule.boundary = Rule::Boundary::word;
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
            else if ((rule.utf16Plan = JavaUtf16Pattern::parse(entry.first, [](int cp) {
                    const auto row = std::lower_bound(std::begin(jdkSimpleCase),std::end(jdkSimpleCase),cp,
                                                      [](const auto& map,int value) { return map.cp < value; });
                    return row != std::end(jdkSimpleCase) && row->cp == cp && row->upper != row->folded;
                }))) {
                for (const auto& atom : rule.utf16Plan->atomPatterns) rule.utf16Atoms.push_back(compile(atom));
            } else {
                rule.lookbehindPlan = java_text::LeadingLookbehind::parse(entry.first);
                if (rule.lookbehindPlan) {
                    if (rule.lookbehindPlan->valid)
                        rule.pattern = rule.lookbehindPlan->minimum > INT32_MAX ? compileICU("(?!)")
                                                                               : compile(rule.lookbehindPlan->body, &rule.references);
                } else if (!(rule.capturePlan = java_text::CapturingLookbehind::parse(entry.first))) {
                    rule.pattern = compile(entry.first, &rule.references);
                    if (rule.references.compoundGrapheme || entry.first.find("(?=") != std::string::npos ||
                        entry.first.find("(?!") != std::string::npos || entry.first.find_first_of("*?") != std::string::npos)
                        rule.suffixScalarStep = suffixScan(entry.first);
                    if (rule.references.compoundCanonical &&
                        (entry.first.find("(?<=") != std::string::npos || entry.first.find("(?<!") != std::string::npos))
                        unsupported("canonical-equivalent character set in lookbehind");
                }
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

bool enabled(const json& config, const std::string& prefix) {
    auto flag = config.find(prefix + "supports.name.transformation");
    return flag != config.end() && (flag->is_boolean() ? flag->get<bool>() :
           flag->is_string() && java_text::lower(flag->get<std::string>()) == "true");
}

} // namespace

bool javaPropertyStartsOnScalars(const std::string& name, bool negative) {
    const std::string bmp = "|L1|ASCII|Alnum|Alpha|Blank|Cntrl|Digit|Graph|Lower|Print|Punct|Space|Upper|XDigit|";
    return negative || bmp.find("|" + name + "|") == bmp.npos;
}

std::shared_ptr<const icu::RegexPattern> javaCharacterPredicate(const std::string& atom,
                                                               bool insensitive, bool unicodeCase,
                                                               bool unicodeClasses, bool comments) {
    std::string flags;
    if (insensitive) flags += 'i';
    if (unicodeCase) flags += 'u';
    if (unicodeClasses) flags += 'U';
    if (comments) flags += 'x';
    return compile((flags.empty() ? std::string{} : "(?"+flags+")") + atom);
}

int javaNamedCodePoint(const std::string& name) { return namedCodePoint(name); }

std::vector<bool> javaWordBoundaries(const UnicodeString& value, bool unicode) {
    const auto word = [&](int cp) { return unicode ? Rule::contains(unicodeWords, cp) : cp == '_' || Rule::contains(lettersDigits, cp); };
    const int size = value.length();
    std::vector<bool> boundaries(size + 1);
    bool previousWord = false, previousBase = false;
    for (int i = 0; i <= size; ++i) {
        bool right = false, base = false;
        if (i < size) {
            const int cp = Rule::codePointAt(value, i);
            base = Rule::contains(lettersDigits, cp) || (Rule::contains(nonspacingMarks, cp) && previousBase);
            right = word(cp) || (Rule::contains(nonspacingMarks, cp) && base);
        }
        boundaries[i] = previousWord != right;
        if (i < size) {
            const int left = U16_IS_TRAIL(value[i]) && i > 0 && U16_IS_LEAD(value[i-1])
                ? U16_GET_SUPPLEMENTARY(value[i-1], value[i]) : value[i];
            previousWord = word(left) || (Rule::contains(nonspacingMarks, left) && base);
        }
        previousBase = base;
    }
    return boundaries;
}

int javaGraphemeAt(const icu::UnicodeString& value, int start) {
    if (start >= value.length()) return start;
    static const auto pattern = compileICU(jdkGrapheme);
    if (!pattern) throw std::logic_error("failed to compile generated JDK grapheme expression");
    const auto suffix = value.tempSubString(start);
    UErrorCode status = U_ZERO_ERROR;
    std::unique_ptr<icu::RegexMatcher> matcher(pattern->matcher(suffix,status));
    check(status);
    const bool found = matcher->lookingAt(status);
    check(status);
    if (!found) throw std::logic_error("generated JDK grapheme expression did not consume its first scalar");
    const int end = matcher->end(status);
    check(status);
    return start + end;
}

class RangerNameMapper::State {
public:
    State(const json& config, const json& plugin, const std::string& prefix)
        : active(enabled(plugin, prefix)), locale(java_text::lower(setting(plugin, "ranger.cpp.name.case.locale").value_or("root"))),
          user(config, "username", active), group(config, "groupname", active) {
        // ICU regex handles belong to this address space. Preserve only mapper
        // configuration needed to bind those handles in a reader process.
        for (const auto& [key, value] : config.items()) {
            if (key.rfind(mapping, 0) == 0 || key == "ranger.plugins.conf.ldap.username.caseconversion" ||
                key == "ranger.plugins.conf.ldap.groupname.caseconversion") settings[key] = value;
        }
        locale = locale.substr(0, locale.find_first_of("-_"));
        if (locale.empty() || locale == "und") locale = "root";
    }
    bool active;
    json settings = json::object();
    std::string locale;
    PrincipalMapper user, group;
};

RangerNameMapper::RangerNameMapper(const json& snapshot, const json& plugin)
    : state_(std::make_shared<State>(snapshot.value("serviceConfig", json::object()), plugin, pluginPrefix(snapshot))) {}

json RangerNameMapper::freeze() const {
    return {{"settings", state_->settings}, {"active", state_->active}, {"locale", state_->locale}};
}

RangerNameMapper RangerNameMapper::thaw(const json& raw) {
    return RangerNameMapper({{"serviceConfig", raw.at("settings")}},
                            {{pluginPrefixForType(defaultServiceDef) + "supports.name.transformation", raw.at("active")},
                             {"ranger.cpp.name.case.locale", raw.at("locale")}});
}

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
