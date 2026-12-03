#pragma once

#include <map>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json_fwd.hpp>

namespace ranger {

bool rangerFilenameMatches(const std::string& pattern, const std::string& candidate);

enum class ResourceMatch { none, descendant, self };
enum class ServiceResourceMatch { none, ancestor, self, descendant, selfAndAllDescendants };

struct CompiledResources {
    nlohmann::json freeze() const;
    static CompiledResources thaw(const nlohmann::json&);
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
    friend class RangerSecurityZoneMatcher;
public:
    explicit RangerPolicyResourceMatcher(const nlohmann::json& serviceDef);
    nlohmann::json freeze() const;
    static RangerPolicyResourceMatcher thaw(const nlohmann::json&);
    CompiledResources compile(const nlohmann::json& policy, bool typed = false) const;
    static bool containsRequestExpression(const std::string& text);
    void validateRequest(const nlohmann::json& request, bool requireComplete = true) const;
    ResourceMatch match(const CompiledResources& policy, const nlohmann::json& request) const;
    std::pair<bool,bool> aclMatch(const CompiledResources& policy, const nlohmann::json& request) const;
    ServiceResourceMatch matchServiceResource(const CompiledResources& selector, const nlohmann::json& request) const;
    std::optional<CompiledResources> compileServiceResource(const nlohmann::json& elements) const;
    std::vector<std::string> allowedAccesses(const nlohmann::json& accesses) const;
    static bool sameAccess(const std::string& a, const std::string& b);
    const std::vector<std::string>& accessTypes() const noexcept { return accessTypes_; }

private:
    RangerPolicyResourceMatcher() = default;
    enum class Kind { plain, path, url };
    enum class ElementScope { self, prefix, child };
    struct Field {
        std::string parent;
        Kind kind = Kind::plain;
        bool wildcard = true;
        bool ignoreCase = true;
        bool quoted = false;
        bool expressions = true;
        bool replaceTokens = true;
        std::u16string quoteChars = u"\"";
        std::u16string indexMetacharacters;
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
    static std::u16string substitute(const Field&, const std::u16string&, const nlohmann::json&, bool wildcardTokens = false);
    static bool matchesPattern(const Field&, const std::u16string&, const std::u16string&,
                               bool recursive, ElementScope, const nlohmann::json&);
    static bool matchesElement(const Field&, const CompiledResources::Selector&, const nlohmann::json&,
                               ElementScope, const nlohmann::json&);
    static bool indexedForScope(const Field&, const CompiledResources::Selector&, const std::u16string&,
                                ElementScope);
};

} // namespace ranger
