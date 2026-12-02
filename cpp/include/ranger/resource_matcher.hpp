#pragma once

#include <map>
#include <string>
#include <vector>

#include <nlohmann/json_fwd.hpp>

namespace ranger {

enum class ResourceMatch { none, descendant, self };

struct CompiledResources {
    bool usesJavaScript = false;
    bool dynamic = false;

private:
    friend class RangerPolicyResourceMatcher;
    struct Selector {
        std::vector<std::u16string> patterns;
        bool any = false;
        bool excludes = false;
        bool recursive = false;
    };
    using ResourceSet = std::map<std::string, Selector>;
    std::vector<ResourceSet> sets;
};

// RangerDefaultPolicyResourceMatcher with the resource definitions and
// implied access grants prepared by RangerServiceDefHelper.
class RangerPolicyResourceMatcher {
public:
    explicit RangerPolicyResourceMatcher(const nlohmann::json& serviceDef);
    CompiledResources compile(const nlohmann::json& policy) const;
    void validateRequest(const nlohmann::json& request) const;
    ResourceMatch match(const CompiledResources& policy, const nlohmann::json& request) const;
    std::vector<std::string> allowedAccesses(const nlohmann::json& accesses) const;
    static bool sameAccess(const std::string& a, const std::string& b);
    const std::vector<std::string>& accessTypes() const noexcept { return accessTypes_; }

private:
    enum class Kind { plain, path, url };
    struct Field {
        std::string parent;
        Kind kind = Kind::plain;
        bool wildcard = true;
        bool ignoreCase = true;
        bool quoted = false;
        bool expressions = true;
        bool replaceTokens = true;
        std::u16string quoteChars = u"\"";
        char16_t separator = u'/';
        char16_t start = u'{';
        char16_t end = u'}';
        char16_t escape = u'\\';
        std::u16string prefix;
    };
    std::map<std::string, Field> fields_;
    std::vector<std::string> accessTypes_;
    std::vector<std::pair<std::string, std::vector<std::string>>> implied_;

    void validateHierarchy(const nlohmann::json& fields) const;
    static std::u16string substitute(const Field&, const std::u16string&, const nlohmann::json&);
    static bool matchesPattern(const Field&, const std::u16string&, const std::u16string&,
                               bool recursive, const nlohmann::json&);
};

} // namespace ranger
