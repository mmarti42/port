#include "ranger/resource_matcher.hpp"

#include <algorithm>
#include <codecvt>
#include <cstdint>
#include <iterator>
#include <locale>
#include <set>
#include <stdexcept>
#include <string_view>

#include <nlohmann/json.hpp>

namespace ranger {
namespace {

using json = nlohmann::json;
using Text = std::u16string;
using View = std::u16string_view;

Text units(const std::string& value) {
    std::wstring_convert<std::codecvt_utf8_utf16<char16_t>, char16_t> codec;
    return codec.from_bytes(value);
}

std::string utf8(const Text& value) {
    std::wstring_convert<std::codecvt_utf8_utf16<char16_t>, char16_t> codec;
    return codec.to_bytes(value);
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

bool equalName(const std::string& a, const std::string& b) {
    return a == b || equalText(units(a), units(b), true);
}

std::uint32_t javaHash(const std::string& s) {
    std::uint32_t hash = 0;
    for (auto unit : units(s)) hash = hash * 31 + unit;
    return hash ^ (hash >> 16);
}

void hashSetOrder(std::vector<std::string>& names) {
    // A heavily colliding Java HashMap can resize or treeify a bucket before
    // reaching its normal load threshold. Its iteration order is then different.
    std::size_t capacity = 16;
    std::vector<unsigned> buckets(capacity);
    for (std::size_t i = 0; i < names.size(); ++i) {
        if (++buckets[javaHash(names[i]) & (capacity - 1)] > 8)
            throw std::invalid_argument("unsupported Java hash collision ordering for " + names[i]);
        if (i + 1 > capacity * 3 / 4) {
            capacity *= 2;
            buckets.assign(capacity, 0);
            for (std::size_t j = 0; j <= i; ++j) ++buckets[javaHash(names[j]) & (capacity - 1)];
        }
    }
    std::stable_sort(names.begin(), names.end(), [capacity](const auto& a, const auto& b) {
        return (javaHash(a) & (capacity - 1)) < (javaHash(b) & (capacity - 1));
    });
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
                if (text.size() > 1) throw std::invalid_argument("unsupported multichar matcher option: " + key);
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
            else throw std::invalid_argument("unsupported resource matcher option: " + key);
        }
        if (field.start == field.escape || field.end == field.escape ||
            field.prefix.find_first_of(Text{field.start, field.end, field.escape}) != Text::npos)
            field.replaceTokens = false;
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
    hashSetOrder(accessTypes_);
    hashSetOrder(implyingNames);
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

CompiledResources RangerPolicyResourceMatcher::compile(const json& policy) const {
    CompiledResources compiled;
    const auto compileSet = [&](const json& fields) {
        validateHierarchy(fields);
        auto& set = compiled.sets.emplace_back();
        for (const auto& [key, spec] : fields.items()) {
            if (!spec.is_object()) throw std::invalid_argument("resource selector must be an object: " + key);
            for (const auto& [attr, value] : spec.items()) {
                if (attr != "values" && attr != "isExcludes" && attr != "isRecursive")
                    throw std::invalid_argument("unsupported resource selector field: " + attr);
            }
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

void RangerPolicyResourceMatcher::validateRequest(const json& request) const {
    const auto scope = optional(request, "resourceMatchingScope", std::string{});
    if (!scope.empty() && scope != "SELF" && scope != "SELF_OR_DESCENDANTS")
        throw std::invalid_argument("unsupported resource matching scope: " + scope);
    const auto& fields = request.at("resource").at("elements");
    if (!fields.is_object()) throw std::invalid_argument("resource.elements must be an object");
    const auto scopes = request.find("resourceElementMatchingScopes");
    if (scopes != request.end() && !scopes->is_null()) {
        if (!scopes->is_object()) throw std::invalid_argument("resourceElementMatchingScopes must be an object");
        for (const auto& [key, val] : scopes->items()) {
            if (val != "SELF") throw std::invalid_argument("unsupported resource element matching scope: " + key);
        }
    }
    if (fields.empty() && optional(request, "accessType", std::string{}) == "_any") return;
    validateHierarchy(fields);
    for (const auto& [key, val] : fields.items()) {
        if (!val.is_string()) throw std::invalid_argument("resource value must be a string: " + key);
    }
}

Text RangerPolicyResourceMatcher::substitute(const Field& f, const Text& source, const json& request) {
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
            const auto& resource = request.at("resource");
            if (name == "USER") {
                result += units(optional(request, "user", std::string{}));
            } else if (name == "OWNER" && resource.contains("ownerUser") && !resource.at("ownerUser").is_null()) {
                result += units(resource.at("ownerUser").get<std::string>());
            } else if (name == "ROLES" && request.contains("userRoles") && !request.at("userRoles").is_null()) {
                std::vector<std::string> roles;
                for (const auto& role : array(request, "userRoles")) {
                    const auto value = role.get<std::string>();
                    if (std::find(roles.begin(), roles.end(), value) == roles.end()) roles.push_back(value);
                }
                hashSetOrder(roles);
                result += u'[';
                for (std::size_t r = 0; r < roles.size(); ++r) {
                    if (r != 0) result += u", ";
                    result += units(roles[r]);
                }
                result += u']';
            } else {
                const auto ctx = request.find("context");
                const auto key = "token:" + name;
                if (ctx == request.end() || !ctx->contains(key) || ctx->at(key).is_null()) {
                    result += literal;
                    continue;
                }
                const auto& value = ctx->at(key);
                if (value.is_string()) result += units(value.get<std::string>());
                else if (value.is_boolean()) result += units(value.dump());
                // Gson's native request adapter reads JSON numbers as Double.
                // JSON formatting here would change the resource selected.
                else throw std::invalid_argument("unsupported resource token value type: " + key);
            }
        } else destination += ch;
    }
    if (inside) { result += f.start; result += token; }
    return result;
}

bool RangerPolicyResourceMatcher::matchesPattern(const Field& f, const Text& pattern, const Text& value,
                                                bool recursive, const json& request) {
    std::size_t quoteUnits = 0;
    if (!value.empty()) nextCodePoint(value, quoteUnits);
    const bool quoted = f.quoted && f.kind != Kind::path && !(f.kind == Kind::url && recursive) &&
                        quoteUnits != 0 && f.quoteChars.find(View(value).substr(0, quoteUnits)) != Text::npos;
    const bool ignoreCase = f.ignoreCase && !quoted;
    const bool isGlob = f.wildcard && pattern.find_first_of(u"*?") != Text::npos;
    if (recursive) {
        auto expected = substitute(f, pattern, request);
        if (isGlob)
            return f.kind == Kind::url ? recursiveUrl(value, expected, f.separator, ignoreCase)
                                       : recursivePath(value, expected, f.separator, ignoreCase);
        if (!expected.empty() && expected.back() == f.separator) expected.pop_back();
        return equalText(expected, value, ignoreCase) ||
               (value.size() > expected.size() && value[expected.size()] == f.separator &&
                equalText(expected, View(value).substr(0, expected.size()), ignoreCase));
    }
    if (!isGlob) return equalText(substitute(f, pattern, request), value, ignoreCase);

    // Ranger picks the matcher class before substituting request tokens. A
    // wildcard in an attribute inserted into a prefix or suffix stays literal.
    const auto first = pattern.find_first_not_of(u'*');
    const auto last = pattern.find_last_not_of(u'*');
    if (first == Text::npos) return true;
    if (first > 0 && pattern.find_first_of(u"*?", first) == Text::npos) {
        const auto suffix = substitute(f, pattern.substr(first), request);
        return suffix.size() <= value.size() &&
               equalText(suffix, View(value).substr(value.size() - suffix.size()), ignoreCase);
    }
    if (last + 1 < pattern.size() && pattern.find_first_of(u"*?") > last) {
        const auto prefix = substitute(f, pattern.substr(0, last + 1), request);
        return equalText(prefix, View(value).substr(0, prefix.size()), ignoreCase);
    }
    return wildcardMatch(substitute(f, pattern, request), value, ignoreCase);
}

ResourceMatch RangerPolicyResourceMatcher::match(const CompiledResources& policy, const json& request) const {
    const auto& elements = request.at("resource").at("elements");
    ResourceMatch best = ResourceMatch::none;
    for (const auto& set : policy.sets) {
        ResourceMatch match = ResourceMatch::self;
        for (const auto& [name, rawValue] : elements.items()) {
            auto it = set.find(name);
            if (it == set.end()) { match = ResourceMatch::none; break; }
            const auto& selector = it->second;
            const auto& def = fields_.at(name);
            const auto value = units(rawValue.get_ref<const std::string&>());
            bool matched = selector.any;
            if (value.empty() || value == u"*") {
                matched = selector.any && !selector.excludes;
            } else {
                if (!matched) {
                    matched = std::any_of(selector.patterns.begin(), selector.patterns.end(), [&](const Text& p) {
                        return matchesPattern(def, p, value, selector.recursive, request);
                    });
                }
                if (selector.excludes) matched = !matched;
            }
            if (!matched) { match = ResourceMatch::none; break; }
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

} // namespace ranger
