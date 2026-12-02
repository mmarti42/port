#include "ranger/transforms.hpp"
#include "ranger/resource_matcher.hpp"

#include <algorithm>
#include <regex>
#include <string>

namespace ranger {
namespace {
using nlohmann::json;

const json& field(const json& object, const char* key) {
    static const json absent;
    auto it = object.find(key);
    return it == object.end() ? absent : *it;
}

json textField(const json& object, const char* key) {
    const auto& text = field(object, key);
    if (!text.is_null() && !text.is_string())
        throw std::invalid_argument(std::string(key) + " must be a string");
    return text;
}

// Ranger JavaScriptEdits.replaceDoubleBrackets is a textual preprocessing step.
// The resulting SQL is returned verbatim unless it contains a request expression.
std::string expandRowFilter(const std::string& sql) {
    static const std::regex brackets(R"pat(\[\[([}{$"a-zA-Z0-9_.\[\]]+)(?:,['"]([^\r\n]+?)['"])*\]\])pat");
    if (sql.find("[[") == std::string::npos) return sql;
    std::string result;
    auto tail = sql.cbegin();
    for (std::sregex_iterator it(sql.begin(), sql.end(), brackets), end; it != end; ++it) {
        const auto& match = *it;
        result.append(tail, match[0].first);
        result += match[1].str() + ".split(\"" + (match[2].matched ? match[2].str() : ",") + "\")";
        tail = match[0].second;
    }
    return result.append(tail, sql.cend());
}
} // namespace

nlohmann::json transformServiceDef(const json& base, int policyType) {
    if (field(base, "name") == "tag") return base;
    json result = base;
    result["resources"] = json::array();
    const auto& spec = field(base, policyType == 1 ? "dataMaskDef" : "rowFilterDef");
    const auto& baseFields = field(base, "resources");
    for (const auto& typed : field(spec, "resources")) {
        auto original = std::find_if(baseFields.begin(), baseFields.end(), [&](const json& resource) {
            return resource.at("name") == typed.at("name");
        });
        if (original == baseFields.end()) {
            result["resources"].push_back(typed);
            continue;
        }
        json merged = *original;
        const auto& matcher = field(typed, "matcher");
        if (matcher.is_string() && matcher != "") merged["matcher"] = matcher;
        const auto& options = field(typed, "matcherOptions");
        if (!options.empty()) {
            if (merged["matcherOptions"].is_null()) merged["matcherOptions"] = json::object();
            merged["matcherOptions"].update(options);
        }
        if (!field(typed, "accessTypeRestrictions").empty())
            merged["accessTypeRestrictions"] = typed.at("accessTypeRestrictions");
        if (field(typed, "mandatory") == true) merged["mandatory"] = true;
        merged["isValidLeaf"] = field(typed, "isValidLeaf");
        result["resources"].push_back(std::move(merged));
    }
    return result;
}

TransformObligation compileTransformObligation(const json& item, int policyType) {
    TransformObligation result;
    if (policyType == 1) {
        const auto& mask = field(item, "dataMaskInfo");
        // The Java constructor creates an empty dataMaskInfo. Gson leaves that
        // object in place for an omitted member and replaces it for explicit null.
        if (item.contains("dataMaskInfo") && mask.is_null()) return result;
        if (!mask.is_null() && !mask.is_object()) throw std::invalid_argument("dataMaskInfo must be an object");
        result.additionalInfo = {{"maskType", textField(mask, "dataMaskType")},
                                 {"maskCondition", textField(mask, "conditionExpr")},
                                 {"maskedValue", textField(mask, "valueExpr")}};
        for (auto key : {"maskCondition", "maskedValue"}) {
            const auto& text = result.additionalInfo.at(key);
            if (text.is_string() && RangerPolicyResourceMatcher::containsRequestExpression(text.get_ref<const std::string&>()))
                result.usesJavaScript = true;
        }
    } else {
        const auto& filter = field(item, "rowFilterInfo");
        if (filter.is_null()) return result;
        if (!filter.is_object()) throw std::invalid_argument("rowFilterInfo must be an object");
        const auto text = textField(filter, "filterExpr");
        if (!text.is_null()) {
            const auto expanded = expandRowFilter(text.get_ref<const std::string&>());
            result.additionalInfo = {{"filterExpr", expanded}};
            result.usesJavaScript = RangerPolicyResourceMatcher::containsRequestExpression(expanded);
        }
    }
    return result;
}
} // namespace ranger
