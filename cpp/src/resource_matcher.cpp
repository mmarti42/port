#include "ranger/resource_matcher.hpp"
#include "ranger/java_hash_order.hpp"
#include "ranger/java_value.hpp"
#include "ranger/java_text.hpp"
#include "ranger/table_names.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <iterator>
#include <limits>
#include <set>
#include <stdexcept>
#include <string_view>

#include <nlohmann/json.hpp>

namespace ranger {

thread_local const TableNameScope* TableNameScope::writer_ = nullptr;
thread_local const TableNameScope* TableNameScope::reader_ = nullptr;

TableNameScope::TableNameScope(std::vector<TableNameSlot>& output)
    : writing_(true), previous_(writer_), output_(&output) { writer_ = this; }

TableNameScope::TableNameScope(const void* slots, std::size_t count)
    : writing_(false), previous_(reader_), data_(static_cast<const char*>(slots)), count_(count) {
    if ((!slots && count) || count > std::numeric_limits<std::size_t>::max() / sizeof(TableNameSlot))
        throw std::invalid_argument("invalid compiled table name mapping");
    reader_ = this;
}

TableNameScope::~TableNameScope() {
    (writing_ ? writer_ : reader_) = previous_;
}

void CompiledResources::validateRange(std::size_t first, std::size_t count) {
    const auto* reader = TableNameScope::reader_;
    if (!reader || !count || first > reader->count_ || count > reader->count_ - first)
        throw std::invalid_argument("compiled table name range outside active mapping");
}

std::string_view CompiledResources::tableName(std::size_t index) {
    validateRange(index, 1);
    const char* text = TableNameScope::reader_->data_ + index * sizeof(TableNameSlot);
    const auto* end = static_cast<const char*>(std::memchr(text, 0, sizeof(TableNameSlot)));
    if (!end || end == text || std::any_of(end + 1, text + sizeof(TableNameSlot), [](char c) { return c != 0; }))
        throw std::invalid_argument("invalid compiled table name slot");
    return {text, static_cast<std::size_t>(end - text)};
}

template<class Local, class Shared>
bool CompiledResources::Selector::anyPattern(Local&& localMatch, Shared&& sharedMatch) const {
    std::size_t local = 0;
    for (const auto& range : tableRanges) {
        while (local < range.afterLocal)
            if (localMatch(std::u16string_view(patterns[local++]))) return true;
        CompiledResources::validateRange(range.first, range.count);
        for (std::size_t i = 0; i < range.count; ++i) {
            const auto utf8 = CompiledResources::tableName(range.first + i);
            if (sharedMatch(utf8)) return true;
        }
    }
    while (local < patterns.size())
        if (localMatch(std::u16string_view(patterns[local++]))) return true;
    return false;
}

namespace {

using json = nlohmann::json;
using Text = std::u16string;
using View = std::u16string_view;

Text units(const std::string& value) {
    return javaString(value);
}

std::string utf8(const Text& value) {
    return fromJavaString(value);
}

std::uint32_t nextCodePoint(View s, std::size_t& i) {
    std::uint32_t high = s[i++];
    if (high >= 0xd800 && high <= 0xdbff && i < s.size() &&
        s[i] >= 0xdc00 && s[i] <= 0xdfff) {
        return 0x10000 + ((high - 0xd800) << 10) + s[i++] - 0xdc00;
    }
    return high;
}

// Character.toLowerCase(Character.toUpperCase(cp)) from the pinned Java oracle.
std::uint32_t fold(std::uint32_t cp) {
    if (cp < 128) return cp >= 'A' && cp <= 'Z' ? cp + 32 : cp;
    struct Mapping { std::uint32_t source, folded; };
    static constexpr Mapping table[] = {
#include "ranger_casefold.inc"
    };
    auto it = std::lower_bound(std::begin(table), std::end(table), cp,
                               [](Mapping m, auto key) { return m.source < key; });
    return it != std::end(table) && it->source == cp ? it->folded : cp;
}

bool equalText(View a, View b, bool ignoreCase) {
    if (a == b) return true;
    if (!ignoreCase || a.size() != b.size()) return false;
    std::size_t i = 0, j = 0;
    while (i < a.size() && j < b.size()) {
        if (fold(nextCodePoint(a, i)) != fold(nextCodePoint(b, j))) return false;
    }
    return i == a.size() && j == b.size();
}

// Equal Java text when the input is ASCII. A non-ASCII policy byte may fold
// to an ASCII letter; delegate that case to the existing Unicode matcher.
std::optional<bool> asciiLiteral(std::string_view pattern, View value, bool ignoreCase) {
    for (std::size_t i = 0; i < pattern.size(); ++i) {
        const auto ch = static_cast<unsigned char>(pattern[i]);
        if (ch >= 128) return std::nullopt;
        if (i == value.size()) return false;
        if (ch != value[i] && (!ignoreCase || fold(ch) != fold(value[i]))) return false;
    }
    return pattern.size() == value.size();
}

bool equalName(const std::string& a, const std::string& b) {
    return a == b || equalText(units(a), units(b), true);
}

template<typename T>
T optional(const json& object, const char* key, T fallback) {
    const auto it = object.find(key);
    return it == object.end() || it->is_null() ? fallback : it->get<T>();
}

const json& array(const json& object, const char* key) {
    static const json empty = json::array();
    const auto it = object.find(key);
    if (it == object.end() || it->is_null()) return empty;
    if (!it->is_array()) throw std::invalid_argument(std::string(key) + " must be an array");
    return *it;
}

bool hasExpression(View text) {
    // Ranger's request expression is ${{...}} with no Java line terminator.
    for (auto i = text.find(u"${{"); i != View::npos; i = text.find(u"${{", i + 3)) {
        const auto end = text.find(u"}}", i + 3);
        const auto newline = text.find_first_of(u"\r\n\u0085\u2028\u2029", i + 3);
        if (end != View::npos && end < newline) return true;
    }
    return false;
}

bool wildcardMatch(View pattern, View value, bool ignoreCase) {
    // Commons IO FilenameUtils consumes one Java char for '?'. A star before
    // '?' does not start a search for the next literal token.
    std::size_t p = 0, v = 0, retryPattern = View::npos, retryValue = 0;
    for (;;) {
        if (p == pattern.size()) {
            if (v == value.size()) return true;
        } else if (pattern[p] == u'*') {
            while (p < pattern.size() && pattern[p] == u'*') ++p;
            if (p == pattern.size()) return true;
            if (pattern[p] != u'?') {
                retryPattern = p;
                retryValue = v;
            }
            continue;
        } else if (pattern[p] == u'?') {
            if (v < value.size()) { ++v; ++p; continue; }
        } else {
            const auto next = pattern.find_first_of(u"*?", p);
            const View literal = pattern.substr(p, next == View::npos ? View::npos : next - p);
            if (equalText(literal, value.substr(v, literal.size()), ignoreCase)) {
                v += literal.size();
                p += literal.size();
                continue;
            }
        }
        if (retryPattern == View::npos || retryValue == value.size()) return false;
        p = retryPattern;
        v = ++retryValue;
    }
}

// Ranger's prefix variant truncates a literal at the remaining request length
// and accepts a trailing unmatched star. '?' still consumes a Java UTF-16 unit.
bool wildcardPrefixMatch(View pattern, View value, bool ignoreCase) {
    std::vector<View> tokens;
    for (std::size_t pos = 0; pos < pattern.size();) {
        std::size_t end = pos + 1;
        if (pattern[pos] == u'*') {
            while (end < pattern.size() && pattern[end] == u'*') ++end;
            tokens.push_back(pattern.substr(pos, 1));
        } else {
            if (pattern[pos] != u'?') {
                end = pattern.find_first_of(u"*?", pos);
                if (end == View::npos) end = pattern.size();
            }
            tokens.push_back(pattern.substr(pos, end - pos));
        }
        pos = end;
    }
    const auto indexOf = [&](View token, std::size_t start) {
        for (auto k = start; k <= value.size() && token.size() <= value.size() - k; ++k)
            if (equalText(value.substr(k, token.size()), token, ignoreCase)) return k;
        return View::npos;
    };
    std::vector<std::pair<std::size_t, std::size_t>> retries;
    bool star = false;
    std::size_t i = 0, pos = 0;
    for (;;) {
        for (; i < tokens.size(); ++i) {
            if (tokens[i] == u"?") {
                if (++pos > value.size()) break;
                star = false;
            } else if (tokens[i] == u"*") {
                star = true;
                if (i + 1 == tokens.size()) pos = value.size();
            } else {
                auto literal = tokens[i].substr(0, value.size() - pos);
                if (star) {
                    pos = indexOf(literal, pos);
                    if (pos == View::npos) break;
                    auto repeat = indexOf(literal, pos + 1);
                    if (repeat != View::npos) retries.emplace_back(i, repeat);
                } else if (!equalText(value.substr(pos, literal.size()), literal, ignoreCase)) {
                    break;
                }
                pos += literal.size();
                star = false;
            }
        }
        if (i == tokens.size() || pos == value.size()) return true;
        if (retries.empty()) return star;
        std::tie(i, pos) = retries.back();
        retries.pop_back();
        star = true;
    }
}

std::vector<View> splitPath(View path, char16_t separator) {
    std::vector<View> parts;
    std::size_t i = 0;
    while (i < path.size()) {
        const auto end = path.find(separator, i);
        if (end != i) parts.push_back(path.substr(i, end == View::npos ? View::npos : end - i));
        if (end == View::npos) break;
        i = end + 1;
    }
    return parts;
}

bool recursivePath(View value, View pattern, char16_t separator, bool ignoreCase) {
    const auto parts = splitPath(value, separator);
    if (parts.empty()) return !value.empty() && wildcardMatch(pattern, value, ignoreCase);
    const auto expected = splitPath(pattern, separator);
    Text prefix;
    if (value.front() == separator) prefix.push_back(separator);
    bool literal = true;
    for (std::size_t i = 0; i < parts.size(); ++i) {
        prefix.append(parts[i]);
        if (literal) {
            literal = i < expected.size() && expected[i].find_first_of(u"*?") == View::npos;
            if (literal && !equalText(parts[i], expected[i], ignoreCase)) return false;
        }
        if (!literal && wildcardMatch(pattern, prefix, ignoreCase)) return true;
        prefix.push_back(separator);
    }
    return literal && (parts.size() == expected.size() ||
                       (value.back() == separator && parts.size() + 1 == expected.size() &&
                        expected.back() == u"*"));
}

bool recursiveUrl(View input, View pattern, char16_t separator, bool ignoreCase) {
    View url = input;
    while (!url.empty() && url.front() <= 32) url.remove_prefix(1);
    while (!url.empty() && url.back() <= 32) url.remove_suffix(1);
    if (url.find(u"://") == View::npos || url.find(u":///") != View::npos) return false;
    const auto colon = url.find(u':');
    const auto parts = splitPath(url.substr(colon + 2), separator);
    if (parts.empty()) return wildcardMatch(pattern, input, ignoreCase);
    Text prefix(url.substr(0, colon + 3));
    if (!input.empty() && input.front() == separator) prefix.push_back(separator);
    for (std::size_t i = 0; i < parts.size(); ++i) {
        prefix.append(parts[i]);
        if (wildcardMatch(pattern, prefix, ignoreCase)) return true;
        if (i + 1 < parts.size() || url.back() == separator) prefix.push_back(separator);
    }
    return wildcardMatch(pattern, prefix, ignoreCase);
}

} // namespace

RangerPolicyResourceMatcher::RangerPolicyResourceMatcher(const json& def) {
    const std::string base = "org.apache.ranger.plugin.resourcematcher.";
    for (const auto& resource : array(def, "resources")) {
        const auto name = resource.at("name").get<std::string>();
        Field field;
        field.parent = optional(resource, "parent", std::string{});
        const auto matcher = optional(resource, "matcher", std::string{});
        if (matcher == base + "RangerPathResourceMatcher") field.kind = Kind::path;
        else if (matcher == base + "RangerURLResourceMatcher") field.kind = Kind::url;
        else if (!matcher.empty() && matcher != base + "RangerDefaultResourceMatcher")
            throw std::invalid_argument("unsupported resource matcher: " + matcher);

        const auto options = optional(resource, "matcherOptions", json::object());
        if (!options.is_object()) throw std::invalid_argument("matcherOptions must be an object");
        for (const auto& [key, val] : options.items()) {
            // Gson's Map<String,String> adapter also turns JSON booleans into
            // the text seen by the Java resource matcher.
            const auto str = val.is_boolean() ? val.dump() : val.get<std::string>();
            const auto text = units(str);
            const bool enabled = equalText(text, u"true", true);
            const auto delimiter = [&](char16_t fallback) {
                return text.empty() ? fallback : text.front();
            };
            if (key == "wildCard") field.wildcard = enabled;
            else if (key == "ignoreCase") field.ignoreCase = enabled;
            else if (key == "quotedCaseSensitive") field.quoted = enabled;
            else if (key == "quoteChars") field.quoteChars = text;
            else if (key == "replaceReqExpressions") field.expressions = enabled;
            else if (key == "replaceTokens") field.replaceTokens = enabled;
            else if (key == "tokenDelimiterStart") field.start = delimiter(u'{');
            else if (key == "tokenDelimiterEnd") field.end = delimiter(u'}');
            else if (key == "tokenDelimiterEscape") field.escape = delimiter(u'\\');
            else if (key == "tokenDelimiterPrefix") field.prefix = text;
            else if (key == "pathSeparatorChar") field.separator = delimiter(u'/');
        }
        if (field.start == field.escape || field.end == field.escape ||
            field.prefix.find_first_of(Text{field.start, field.end, field.escape}) != Text::npos)
            field.replaceTokens = false;
        if (field.wildcard) field.indexMetacharacters = u"*?";
        if (field.replaceTokens) field.indexMetacharacters.append({field.start, field.end, field.escape});
        if (field.expressions) field.indexMetacharacters += u'$';
        if (name.empty() || !fields_.emplace(name, std::move(field)).second)
            throw std::invalid_argument("invalid or duplicate resource definition: " + name);
    }
    for (const auto& [name, field] : fields_) {
        std::set<std::string> seen;
        for (std::string key = name; !key.empty(); key = fields_.at(key).parent) {
            if (!fields_.count(key) || !seen.insert(key).second)
                throw std::invalid_argument("missing parent or cycle in resource hierarchy: " + key);
        }
    }
    std::vector<std::string> implyingNames;
    std::map<std::string, std::vector<std::string>> grants;
    for (auto key : {"accessTypes", "markerAccessTypes"}) {
        for (const auto& access : array(def, key)) {
            const auto name = access.at("name").get<std::string>();
            if (name.empty()) throw std::invalid_argument("access name must be nonempty");
            if (std::string_view(key) == "accessTypes") {
                if (std::any_of(accessTypes_.begin(), accessTypes_.end(), [&](auto& a) { return equalName(name, a); }))
                    throw std::invalid_argument("duplicate access definition: " + name);
                accessTypes_.push_back(name);
            }
            const auto& implied = array(access, "impliedGrants");
            if (implied.empty()) continue;
            if (!grants.count(name)) implyingNames.push_back(name);
            for (const auto& grant : implied) grants[name].push_back(grant.get<std::string>());
        }
    }
    javaHashSetOrder(accessTypes_);
    javaHashSetOrder(implyingNames);
    for (const auto& name : implyingNames) implied_.emplace_back(name, std::move(grants.at(name)));
}

void RangerPolicyResourceMatcher::validateHierarchy(const json& fields) const {
    if (!fields.is_object() || fields.empty()) throw std::invalid_argument("empty or invalid resource hierarchy");
    std::set<std::string> parents;
    for (const auto& [key, value] : fields.items()) {
        const auto it = fields_.find(key);
        if (it == fields_.end()) throw std::invalid_argument("unknown resource: " + key);
        const auto& parent = it->second.parent;
        if (!parent.empty() && !fields.contains(parent))
            throw std::invalid_argument("missing resource parent for " + key + ": " + parent);
        if (!parents.insert(parent).second) throw std::invalid_argument("resource hierarchy spans branches at " + key);
    }
}

bool RangerPolicyResourceMatcher::containsRequestExpression(const std::string& text) {
    return hasExpression(units(text));
}

CompiledResources RangerPolicyResourceMatcher::compile(const json& policy, bool typed) const {
    CompiledResources compiled;
    const auto compileSet = [&](const json& fields) {
        // A stored typed policy can outlive a resource in its typed service
        // definition. Other resource sets on the same policy stay eligible.
        if (typed && fields.is_object()) {
            for (auto it = fields.begin(); it != fields.end(); ++it)
                if (!fields_.count(it.key())) return;
        }
        if (!fields.is_object() || !fields.empty()) validateHierarchy(fields);
        auto& set = compiled.sets.emplace_back();
        for (const auto& [key, spec] : fields.items()) {
            if (!spec.is_object()) throw std::invalid_argument("resource selector must be an object: " + key);
            auto& selector = set[key];
            const auto& def = fields_.at(key);
            selector.excludes = optional(spec, "isExcludes", false);
            selector.recursive = optional(spec, "isRecursive", false) && def.kind != Kind::plain;
            bool scripted = false;
            bool hasStaticValue = false;
            for (const auto& item : array(spec, "values")) {
                auto pattern = units(item.get<std::string>());
                if (def.expressions && hasExpression(pattern)) {
                    scripted = true;
                    continue;
                }
                hasStaticValue = true;
                if (pattern.empty()) continue;
                if (def.wildcard && pattern.find_first_not_of(u'*') == Text::npos) selector.any = true;
                if (selector.recursive && def.wildcard && pattern.back() == def.separator) pattern += u'*';
                selector.patterns.push_back(std::move(pattern));
            }
            selector.any = selector.any || selector.patterns.empty();
            if (scripted) {
                compiled.usesJavaScript = true;
                // An unevaluated expression can name any resource. For a deny
                // barrier, literal exclusions still rule out their own values.
                if (!selector.excludes || !hasStaticValue) {
                    selector.any = true;
                    selector.excludes = false;
                }
            }
            if (!selector.any && def.replaceTokens) {
                for (const auto& pattern : selector.patterns) {
                    if (pattern.find(def.escape) != Text::npos ||
                        (pattern.find(def.start) != Text::npos && pattern.find(def.end) != Text::npos))
                        compiled.dynamic = true;
                }
            }
        }
    };
    compileSet(policy.at("resources"));
    for (const auto& fields : array(policy, "additionalResources")) compileSet(fields);
    return compiled;
}

void RangerPolicyResourceMatcher::validateRequest(const json& request, bool requireComplete) const {
    const auto scope = optional(request, "resourceMatchingScope", std::string{});
    if (!scope.empty() && scope != "SELF" && scope != "SELF_OR_DESCENDANTS")
        throw std::invalid_argument("unsupported resource matching scope: " + scope);
    const auto& fields = request.at("resource").at("elements");
    if (!fields.is_object()) throw std::invalid_argument("resource.elements must be an object");
    const auto scopes = request.find("resourceElementMatchingScopes");
    if (scopes != request.end() && !scopes->is_null()) {
        if (!scopes->is_object()) throw std::invalid_argument("resourceElementMatchingScopes must be an object");
        for (const auto& [key, val] : scopes->items()) {
            if (!val.is_null() && val != "SELF" && val != "SELF_OR_PREFIX" && val != "SELF_OR_CHILD")
                throw std::invalid_argument("unsupported resource element matching scope: " + key);
            if (val == "SELF_OR_CHILD" && fields.contains(key)) {
                const auto& input = fields.at(key);
                if (input == "" || (input.is_array() && (input.empty() ||
                        std::find(input.begin(), input.end(), json("")) != input.end())))
                    throw std::invalid_argument("SELF_OR_CHILD needs a nonempty resource value: " + key);
            }
        }
    }
    if (fields.empty()) return;
    if (requireComplete) validateHierarchy(fields);
    for (const auto& [key, val] : fields.items()) {
        if (!val.is_string() && !(val.is_array() && std::all_of(val.begin(), val.end(),
                [](const json& entry) { return entry.is_string(); })))
            throw std::invalid_argument("resource value must be a string or an array of strings: " + key);
    }
}

Text RangerPolicyResourceMatcher::substitute(const Field& f, const Text& source, const json& request, bool wildcardTokens) {
    if (!f.replaceTokens || (source.find(f.escape) == Text::npos &&
        (source.find(f.start) == Text::npos || source.find(f.end) == Text::npos))) return source;
    Text result, token;
    bool inside = false;
    for (std::size_t i = 0; i < source.size(); ++i) {
        const auto ch = source[i];
        Text& destination = inside ? token : result;
        if (ch == f.escape && i + 1 < source.size()) {
            const auto next = source[++i];
            if (next != f.escape && next != (inside ? f.end : f.start)) destination += ch;
            destination += next;
        } else if (!inside && ch == f.start) {
            token.clear();
            inside = true;
        } else if (inside && ch == f.end) {
            inside = false;
            const Text literal = Text(1, f.start) + token + f.end;
            if (token.compare(0, f.prefix.size(), f.prefix) != 0) {
                result += literal;
                continue;
            }
            const auto name = utf8(token.substr(f.prefix.size()));
            if (wildcardTokens) { result += u'*'; continue; }
            if (name == "ROLES" && request.contains("userRoles") && !request.at("userRoles").empty()) {
                json roles = json::array();
                for (const auto& role : array(request, "userRoles")) {
                    if (std::find(roles.begin(), roles.end(), role) == roles.end()) roles.push_back(role);
                }
                result += units(javaValueString(roles));
            } else {
                const auto ctx = request.find("context");
                const auto key = "token:" + name;
                if (ctx == request.end() || !ctx->contains(key) || ctx->at(key).is_null()) {
                    result += literal;
                    continue;
                }
                const auto& value = ctx->at(key);
                const auto rendered = request.find("_orderedTokenText");
                if (value.is_structured() && rendered != request.end() && rendered->contains(key))
                    result += units(rendered->at(key).get<std::string>());
                else result += units(javaValueString(value));
            }
        } else destination += ch;
    }
    if (inside) { result += f.start; result += token; }
    return result;
}

bool RangerPolicyResourceMatcher::matchesPattern(const Field& f, View pattern, const Text& value,
                                                bool recursive, ElementScope scope, const json& request) {
    const bool quoted = f.quoted && f.kind != Kind::path && !(f.kind == Kind::url && recursive) &&
                        !value.empty() && f.quoteChars.find(value.front()) != Text::npos;
    const bool ignoreCase = f.ignoreCase && !quoted;
    const bool isGlob = f.wildcard && pattern.find_first_of(u"*?") != Text::npos;
    // Ranger chooses its matcher before replacing tokens. A star supplied by
    // a token stays literal for exact, starts-with and ends-with matchers.
    enum Shape { literal, startsWith, endsWith, wildcard };
    Shape shape = literal;
    View source = pattern;
    if (isGlob) {
        const auto first = source.find_first_not_of(u'*');
        const auto last = source.find_last_not_of(u'*');
        if (!recursive && first == View::npos) return true;
        if (!recursive && first > 0 && source.find_first_of(u"*?", first) == View::npos) {
            shape = endsWith;
            source.remove_prefix(first);
        } else if (!recursive && last + 1 < source.size() && source.find_first_of(u"*?") > last) {
            shape = startsWith;
            source = source.substr(0, last + 1);
        } else shape = wildcard;
    }
    Text storage;
    View expanded = source;
    if (f.replaceTokens && (source.find(f.escape) != View::npos ||
        (source.find(f.start) != View::npos && source.find(f.end) != View::npos))) {
        storage = substitute(f, Text(source), request);
        expanded = storage;
    }
    View expected = expanded;
    View candidate = value;
    if (recursive && shape == literal && !expected.empty() && expected.back() == f.separator)
        expected.remove_suffix(1);
    const auto ordinaryMatch = [&](View input, View policyText) {
        switch (shape) {
        case literal: return equalText(policyText, input, ignoreCase);
        case startsWith: return equalText(policyText, input.substr(0, policyText.size()), ignoreCase);
        case endsWith: return policyText.size() <= input.size() &&
                              equalText(policyText, input.substr(input.size() - policyText.size()), ignoreCase);
        case wildcard:
            if (!recursive) return wildcardMatch(policyText, input, ignoreCase);
            return f.kind == Kind::url ? recursiveUrl(input, policyText, f.separator, ignoreCase)
                                       : recursivePath(input, policyText, f.separator, ignoreCase);
        }
        return false;
    };
    if (ordinaryMatch(candidate, expected)) return true;
    if (recursive && shape == literal && candidate.size() > expected.size() &&
        candidate[expected.size()] == f.separator &&
        equalText(expected, candidate.substr(0, expected.size()), ignoreCase)) return true;
    if (scope == ElementScope::prefix) {
        if (shape == endsWith) return true;
        if (shape == wildcard || (f.kind == Kind::path && recursive))
            return wildcardPrefixMatch(expanded, value, ignoreCase);
        return equalText(candidate, View(expanded).substr(0, candidate.size()), ignoreCase);
    }
    if (scope == ElementScope::child && f.kind == Kind::path) {
        const auto separator = expected.rfind(f.separator);
        if (separator == View::npos || candidate.empty()) return false;
        if (candidate.back() == f.separator) candidate.remove_suffix(1);
        return ordinaryMatch(candidate, expected.substr(0, separator));
    }
    return false;
}

bool RangerPolicyResourceMatcher::indexedForScope(const Field& def, const CompiledResources::Selector& selector,
                                                  const Text& input, ElementScope scope) {
    // RangerResourceTrie indexes literal prefixes before running any element matcher.
    // E.g. PathStartsWithResourceMatcher sees "alpha/x/y" as a possible child of
    // "alpha/bravo*", but the trie never selects that policy for this input.
    const auto indexed = [&](View pattern) {
        const auto stop = pattern.find_first_of(def.indexMetacharacters);
        const auto prefix = View(pattern).substr(0, stop);
        if (equalText(input, prefix, def.ignoreCase)) return true;
        if ((selector.recursive || stop != Text::npos) &&
            equalText(prefix, View(input).substr(0, prefix.size()), def.ignoreCase)) return true;
        if (scope == ElementScope::self || !equalText(input, prefix.substr(0, input.size()), def.ignoreCase))
            return false;
        if (scope == ElementScope::prefix) return true;
        if (input.empty()) return false;
        View child = prefix.substr(input.size());
        if (input.back() != def.separator) {
            if (child.empty() || child.front() != def.separator) return false;
            child.remove_prefix(1);
        }
        const auto boundary = child.find(def.separator);
        if (boundary == View::npos || boundary + 1 == child.size()) return true;
        return false;
    };
    std::array<char16_t, 63> scratch;
    return selector.anyPattern(indexed, [&](std::string_view utf8) {
        return indexed(utf16FromUtf8(utf8, scratch.data(), scratch.size()));
    });
}

bool RangerPolicyResourceMatcher::matchesElement(const Field& def, const CompiledResources::Selector& selector,
                                                const json& element, ElementScope scope, const json& request) {
    if (selector.any) return !selector.excludes;
    const bool all = element.is_string() && (element == "" || element == "*");
    if (all && scope != ElementScope::prefix) return false;

    // A collection is a request for any one member. The trie and matcher may
    // qualify different members, so collect both results before applying exclusions.
    bool indexed = selector.excludes || (scope == ElementScope::self && !selector.recursive);
    bool matched = false;
    const auto visit = [&](const json& candidate) {
        const auto input = units(candidate.get_ref<const std::string&>());
        if (!indexed) indexed = indexedForScope(def, selector, input, scope);
        if (!matched) {
            const auto ordinary = [&](View p) { return matchesPattern(def, p, input, selector.recursive, scope, request); };
            const bool exactAscii = !selector.tableRanges.empty() && scope == ElementScope::self && def.kind == Kind::plain &&
                std::all_of(input.begin(), input.end(), [](char16_t ch) { return ch < 128; });
            const bool ignoreCase = def.ignoreCase && !(def.quoted && !input.empty() && def.quoteChars.find(input.front()) != View::npos);
            std::array<char16_t, 63> scratch;
            matched = selector.anyPattern(ordinary, [&](std::string_view utf8) {
                if (exactAscii && (!def.wildcard || utf8.find_first_of("*?") == std::string_view::npos)) {
                    if (const auto result = asciiLiteral(utf8, input, ignoreCase)) return *result;
                }
                return ordinary(utf16FromUtf8(utf8, scratch.data(), scratch.size()));
            });
        }
    };
    if (element.is_array()) {
        for (const auto& candidate : element) {
            visit(candidate);
            if (indexed && matched) break;
        }
    } else visit(element);
    if (!indexed) return false;
    return selector.excludes && !all ? !matched : matched;
}

ResourceMatch RangerPolicyResourceMatcher::match(const CompiledResources& policy, const json& request) const {
    const auto& elements = request.at("resource").at("elements");
    // RangerDefaultPolicyResourceMatcher.isHierarchyValidForResources rejects
    // a supplied child after a missing level, even for an ACL descendant query.
    for (const auto& [key, value] : elements.items()) {
        const auto def = fields_.find(key);
        if (def == fields_.end() || (!def->second.parent.empty() && !elements.contains(def->second.parent)))
            return ResourceMatch::none;
    }
    ResourceMatch best = ResourceMatch::none;
    for (const auto& set : policy.sets) {
        ResourceMatch match = ResourceMatch::self;
        for (const auto& [name, rawValue] : elements.items()) {
            auto it = set.find(name);
            if (it == set.end()) { match = ResourceMatch::none; break; }
            const auto& selector = it->second;
            const auto& def = fields_.at(name);
            ElementScope scope = ElementScope::self;
            const auto scopes = request.find("resourceElementMatchingScopes");
            if (scopes != request.end() && scopes->is_object()) {
                const auto element = scopes->find(name);
                if (element != scopes->end()) {
                    if (*element == "SELF_OR_PREFIX") scope = ElementScope::prefix;
                    else if (*element == "SELF_OR_CHILD") scope = ElementScope::child;
                }
            }
            if (!matchesElement(def, selector, rawValue, scope, request)) { match = ResourceMatch::none; break; }
        }
        if (match == ResourceMatch::none) continue;
        for (const auto& [name, selector] : set) {
            if (elements.contains(name)) continue;
            if (!selector.any) match = ResourceMatch::descendant;
            else if (selector.excludes) { match = ResourceMatch::none; break; }
        }
        if (match == ResourceMatch::self) return match;
        if (match == ResourceMatch::descendant) best = match;
    }
    return best;
}

std::optional<CompiledResources> RangerPolicyResourceMatcher::compileServiceResource(const json& elements) const {
    if (!elements.is_object()) throw std::invalid_argument("service resource elements must be an object");
    try {
        validateHierarchy(elements);
    } catch (const std::invalid_argument&) {
        // RangerTagEnricher omits attachments outside an initialized hierarchy.
        return std::nullopt;
    }
    return compile(json{{"resources", elements}});
}

std::pair<bool,bool> RangerPolicyResourceMatcher::aclMatch(const CompiledResources& selectors, const json& request) const {
    const bool descendants = optional(request, "resourceMatchingScope", std::string{}) == "SELF_OR_DESCENDANTS";
    const auto accepts = [descendants](ResourceMatch m) {
        return m == ResourceMatch::self || (m == ResourceMatch::descendant && descendants);
    };
    if (!selectors.dynamic) return {accepts(match(selectors, request)), false};
    bool conditional = false;
    auto wildMatcher = *this;
    for (auto& [key, field] : wildMatcher.fields_) field.wildcard = true;
    for (const auto& set : selectors.sets) {
        CompiledResources single;
        single.sets.push_back(set);
        if (accepts(match(single, request))) return {true, conditional};
        if (conditional) continue;
        bool changed = false;
        for (auto& [key, selector] : single.sets.front()) {
            for (auto& pattern : selector.patterns) {
                auto replaced = substitute(fields_.at(key), pattern, request, true);
                changed |= pattern != replaced;
                pattern = std::move(replaced);
                if (!pattern.empty() && pattern.find_first_not_of(u'*') == Text::npos) selector.any = true;
            }
        }
        if (changed) conditional = accepts(wildMatcher.match(single, request));
    }
    return {conditional, conditional};
}

ServiceResourceMatch RangerPolicyResourceMatcher::matchServiceResource(const CompiledResources& selector,
                                                                      const json& request) const {
    // Tags and security zones attach to a service resource. An attachment at
    // schema level also matches requests for tables within that schema.
    const auto& set = selector.sets.at(0);
    const auto& elements = request.at("resource").at("elements");
    if (elements.size() > set.size()) {
        json ancestor = request;
        auto& common = ancestor["resource"]["elements"];
        common = json::object();
        for (const auto& entry : set) {
            if (!elements.contains(entry.first)) return ServiceResourceMatch::none;
            common[entry.first] = elements.at(entry.first);
        }
        return match(selector, ancestor) == ResourceMatch::self
            ? ServiceResourceMatch::ancestor : ServiceResourceMatch::none;
    }
    const auto relation = match(selector, request);
    if (relation == ResourceMatch::none) return ServiceResourceMatch::none;
    if (relation == ResourceMatch::descendant) return ServiceResourceMatch::descendant;
    return elements.size() == set.size() ? ServiceResourceMatch::self : ServiceResourceMatch::selfAndAllDescendants;
}

std::vector<std::string> RangerPolicyResourceMatcher::allowedAccesses(const json& accesses) const {
    using Grant = std::pair<std::string, bool>;
    std::vector<Grant> grants;
    if (!accesses.is_array() && !accesses.is_null()) throw std::invalid_argument("accesses must be an array");
    for (const auto& access : accesses) {
        grants.emplace_back(access.at("type").get<std::string>(), optional(access, "isAllowed", true));
    }
    const auto find = [&](const std::string& name) {
        return std::find_if(grants.begin(), grants.end(), [&](const Grant& grant) { return equalName(name, grant.first); });
    };
    // RangerAbstractPolicyItemEvaluator performs one pass in Java HashMap
    // order. Taking a transitive closure instead grants extra permissions.
    for (const auto& [name, implied] : implied_) {
        const auto source = find(name);
        if (source == grants.end()) continue;
        const bool allowed = source->second;
        for (const auto& target : implied) {
            const auto existing = find(target);
            if (existing == grants.end()) grants.emplace_back(target, allowed);
            else if (allowed) existing->second = true;
        }
    }
    std::vector<std::string> result;
    for (const auto& [name, allowed] : grants) if (allowed) result.push_back(name);
    return result;
}

bool RangerPolicyResourceMatcher::sameAccess(const std::string& a, const std::string& b) {
    return equalName(a, b);
}

bool rangerFilenameMatches(const std::string& pattern, const std::string& candidate) {
    return wildcardMatch(units(pattern),units(candidate),false);
}

namespace {
bool isSlotName(View text, std::string_view utf8) {
    if (utf8.empty() || utf8.size() >= sizeof(TableNameSlot) || utf8.find('\0') != std::string_view::npos ||
        text.find_first_not_of(u'*') == View::npos)
        return false;
    // The local representation also supports isolated Java surrogates (WTF-8).
    // Only Unicode scalar UTF-8 is permitted in a shared table name.
    for (std::size_t i = 0; i < text.size();) {
        const auto cp = nextCodePoint(text, i);
        if (cp >= 0xd800 && cp <= 0xdfff) return false;
    }
    return true;
}

}

std::size_t CompiledResources::tableIndex(const json& field) {
    if (!field.is_number_integer() || (!field.is_number_unsigned() && field.get<std::int64_t>() < 0))
        throw std::invalid_argument("invalid compiled table range index");
    const auto index = field.get<std::uint64_t>();
    if (index > std::numeric_limits<std::size_t>::max()) throw std::invalid_argument("compiled table index overflow");
    return static_cast<std::size_t>(index);
}

json CompiledResources::freeze(const RangerPolicyResourceMatcher* matcher) const {
    auto encoded = json::array();
    for (const auto& set : sets) {
        auto fields = json::object();
        for (const auto& [key, selector] : set) {
            auto patterns = json::array();
            auto ranges = json::array();
            auto* slots = TableNameScope::writer_ && matcher && key == "table" ? TableNameScope::writer_->output_ : nullptr;
            const auto* def = slots ? &matcher->fields_.at(key) : nullptr;
            const auto store = [&](View text) {
                auto utf8 = fromJavaString(text);
                // Match the evaluator's switches. For example a lone '$' is
                // an index prefix boundary but not a request expression.
                const bool literal = def && !(def->wildcard && text.find_first_of(u"*?") != View::npos) &&
                    !(def->replaceTokens && (text.find(def->escape) != View::npos ||
                        (text.find(def->start) != View::npos && text.find(def->end) != View::npos))) &&
                    !(def->expressions && hasExpression(text));
                if (literal && isSlotName(text, utf8)) {
                    if (ranges.empty() || ranges.back().at(0) != patterns.size())
                        ranges.push_back(json::array({patterns.size(), slots->size(), 0}));
                    auto& count = ranges.back().at(2);
                    count = count.get<std::size_t>() + 1;
                    auto& slot = slots->emplace_back();
                    slot.fill(0);
                    std::memcpy(slot.data(), utf8.data(), utf8.size());
                } else patterns.push_back(std::move(utf8));
                return false;
            };
            std::array<char16_t, 63> scratch;
            selector.anyPattern(store, [&](std::string_view utf8) {
                return store(utf16FromUtf8(utf8, scratch.data(), scratch.size()));
            });
            auto& field = fields[key];
            field = {{"patterns", std::move(patterns)}, {"any", selector.any},
                     {"excludes", selector.excludes}, {"recursive", selector.recursive}};
            if (!ranges.empty()) field["tableRanges"] = std::move(ranges);
        }
        encoded.push_back(std::move(fields));
    }
    return {{"sets", encoded}, {"js", usesJavaScript}, {"dynamic", dynamic}};
}

CompiledResources CompiledResources::thaw(const json& image) {
    CompiledResources result;
    image.at("js").get_to(result.usesJavaScript);
    image.at("dynamic").get_to(result.dynamic);
    for (const auto& raw : image.at("sets")) {
        auto& set = result.sets.emplace_back();
        for (const auto& [key, spec] : raw.items()) {
            auto& selector = set[key];
            spec.at("any").get_to(selector.any);
            spec.at("excludes").get_to(selector.excludes);
            spec.at("recursive").get_to(selector.recursive);
            for (const auto& text : spec.at("patterns"))
                selector.patterns.push_back(javaString(text.get_ref<const std::string&>()));
            const auto ranges = spec.find("tableRanges");
            if (ranges == spec.end()) continue;
            if (key != "table" || !ranges->is_array()) throw std::invalid_argument("unexpected compiled table ranges");
            for (const auto& raw : *ranges) {
                if (!raw.is_array() || raw.size() != 3) throw std::invalid_argument("invalid compiled table range");
                Selector::Range range{tableIndex(raw.at(0)), tableIndex(raw.at(1)), tableIndex(raw.at(2))};
                if (range.afterLocal > selector.patterns.size() ||
                    (!selector.tableRanges.empty() && range.afterLocal <= selector.tableRanges.back().afterLocal))
                    throw std::invalid_argument("invalid order of compiled table ranges");
                validateRange(range.first, range.count);
                std::array<char16_t, 63> scratch;
                for (std::size_t i = 0; i < range.count; ++i)
                    (void)utf16FromUtf8(tableName(range.first + i), scratch.data(), scratch.size());
                selector.tableRanges.push_back(range);
            }
        }
    }
    return result;
}

json RangerPolicyResourceMatcher::freeze() const {
    auto fields = json::object();
    for (const auto& [name, f] : fields_) {
        fields[name] = {{"parent", f.parent}, {"kind", f.kind}, {"wildcard", f.wildcard},
            {"ignoreCase", f.ignoreCase}, {"quoted", f.quoted}, {"expressions", f.expressions},
            {"replaceTokens", f.replaceTokens}, {"quoteChars", fromJavaString(f.quoteChars)},
            {"meta", fromJavaString(f.indexMetacharacters)}, {"prefix", fromJavaString(f.prefix)},
            {"separator", f.separator}, {"start", f.start}, {"end", f.end}, {"escape", f.escape}};
    }
    return {{"fields", fields}, {"accessTypes", accessTypes_}, {"implied", implied_}};
}

RangerPolicyResourceMatcher RangerPolicyResourceMatcher::thaw(const json& raw) {
    RangerPolicyResourceMatcher result;
    raw.at("accessTypes").get_to(result.accessTypes_);
    raw.at("implied").get_to(result.implied_);
    for (const auto& [key, spec] : raw.at("fields").items()) {
        auto& f = result.fields_[key];
        spec.at("parent").get_to(f.parent);
        spec.at("kind").get_to(f.kind);
        spec.at("wildcard").get_to(f.wildcard);
        spec.at("ignoreCase").get_to(f.ignoreCase);
        spec.at("quoted").get_to(f.quoted);
        spec.at("expressions").get_to(f.expressions);
        spec.at("replaceTokens").get_to(f.replaceTokens);
        f.quoteChars = javaString(spec.at("quoteChars").get_ref<const std::string&>());
        f.indexMetacharacters = javaString(spec.at("meta").get_ref<const std::string&>());
        f.prefix = javaString(spec.at("prefix").get_ref<const std::string&>());
        spec.at("separator").get_to(f.separator);
        spec.at("start").get_to(f.start);
        spec.at("end").get_to(f.end);
        spec.at("escape").get_to(f.escape);
    }
    return result;
}

} // namespace ranger
