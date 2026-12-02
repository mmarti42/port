#include "ranger/conditions.hpp"
#include "ranger/java_text.hpp"
#include "ranger/resource_matcher.hpp"
#include "ranger/validity_schedule.hpp"

#include <algorithm>
#include <regex>
#include <set>
#include <stdexcept>
#include <utility>
#include <cctz/time_zone.h>

namespace ranger {
namespace {

using nlohmann::json;
using Strings = std::vector<std::string>;
using Test = RangerPolicyConditions::Predicate;

const json &field(const json &obj, const std::string &key) {
    static const json absent;
    const auto it = obj.find(key);
    return it == obj.end() ? absent : *it;
}

bool has(const Strings &values, const std::string &value) {
    return std::find(values.begin(), values.end(), value) != values.end();
}

bool prefix(const std::string &value, const std::string &prefix) {
    return value.compare(0, prefix.size(), prefix) == 0;
}

Test ip(const Strings &values) {
    std::set<std::string> exact;
    Strings prefixes;
    bool any = values.empty();
    static const std::regex all(R"(^(\*(\.\*)*|\*(:\*)*)$)");
    static const std::regex dotted(R"((\.\*)+$)"), v6(R"((:\*)+$)");
    for (const auto &value : values) {
        std::string digest;
        if (!std::regex_match(value, all)) {
            if (value.find('.') != value.npos)
                digest = std::regex_replace(value, dotted, ".");
            else
                digest = java_text::lower(std::regex_replace(value, v6, ":"));
        }
        if (digest.empty())
            any = true;
        else if (digest == value)
            exact.insert(value);
        else
            prefixes.push_back(digest);
    }
    return [exact = std::move(exact), prefixes = std::move(prefixes), any](const json &r, std::int64_t) {
        const auto &input = field(r, "clientIPAddress");
        if (any || input.is_null())
            return true;
        const auto &value = input.get_ref<const std::string &>();
        bool v4 = value.find('.') != value.npos;
        const auto lower = java_text::lower(value);
        return exact.count(v4 ? value : lower) != 0 ||
               std::any_of(prefixes.begin(), prefixes.end(),
                           [&](const auto &p) { return (v4 && prefix(value, p)) || prefix(lower, p); });
    };
}

Test action(const Strings &values) {
    std::set<std::string> exact;
    Strings prefixes;
    bool any = false;
    for (const auto &value : values) {
        auto text = java_text::lower(java_text::trim(value));
        if (text.empty())
            continue;
        if (text.back() == '*') {
            text = java_text::trim(text.substr(0, text.size() - 1));
            any = any || text.empty();
            prefixes.push_back(text);
        } else
            exact.insert(text);
    }
    any = any || (exact.empty() && prefixes.empty());
    return [exact = std::move(exact), prefixes = std::move(prefixes), any](const json &r, std::int64_t) {
        const auto &v = field(r, "action");
        if (any || v.is_null())
            return any;
        const auto &raw = v.get_ref<const std::string &>();
        if (javaBlank(raw))
            return false;
        const auto x = java_text::lower(raw);
        return exact.count(x) != 0 ||
               std::any_of(prefixes.begin(), prefixes.end(), [&](const auto &p) { return prefix(x, p); });
    };
}

Test timeOfDay(const Strings &values) {
    static const std::regex pattern(
        R"(^ *([0-9]{1,2})(?::([0-9]{1,2}))? *([ap])\.?m\.? *- *([0-9]{1,2})(?::([0-9]{1,2}))? *([ap])\.?m\.? *$)",
        std::regex::icase);
    std::vector<std::pair<int, int>> ranges;
    for (const auto &s : values) {
        std::smatch m;
        if (!std::regex_match(s, m, pattern))
            continue;
        auto minutes = [&](int i) {
            int h = std::stoi(m[i]);
            if (h == 12)
                h = 0;
            if (m[i + 2] == "p" || m[i + 2] == "P")
                h += 12;
            return 60 * h + (m[i + 1].matched ? std::stoi(m[i + 1]) : 0);
        };
        ranges.emplace_back(minutes(1), minutes(4));
    }
    const auto local = cctz::local_time_zone();
    return [local, ranges = std::move(ranges)](const json &, std::int64_t at) {
        if (ranges.empty())
            return true;
        auto t = local.lookup(cctz::time_point<cctz::seconds>(cctz::seconds(at / 1000 - (at % 1000 < 0)))).cs;
        int now = 60 * t.hour() + t.minute();
        return std::any_of(ranges.begin(), ranges.end(), [&](auto span) {
            auto [lo, hi] = span;
            return lo < hi ? now >= lo && now <= hi : now >= lo || now <= hi;
        });
    };
}

Test makePredicate(const json &def, const Strings &values) {
    static const std::string package = "org.apache.ranger.plugin.conditionevaluator.";
    const auto cls = def.at("evaluator").get<std::string>();
    if (!prefix(cls, package))
        throw std::invalid_argument("unsupported condition evaluator: " + cls);
    const auto name = cls.substr(package.size());
    const auto &options = field(def, "evaluatorOptions");
    if (name == "RangerIpMatcher")
        return ip(values);
    if (name == "RangerActionMatcher")
        return action(values);
    if (name == "RangerTimeOfDayMatcher")
        return timeOfDay(values);
    if (name == "RangerScriptTemplateConditionEvaluator") {
        // A missing/blank template has no runnable code. Java's default boolean
        // result is true, with false/no in the first condition value reversing it.
        if (!values.empty() && (java_text::lower(values.front()) == "false" || java_text::lower(values.front()) == "no"))
            return [](const json&, std::int64_t) { return false; };
        return {};
    }
    if (name == "RangerScriptConditionEvaluator" ||
        name == "RangerHiveResourcesAccessedTogetherCondition" ||
        name == "RangerHiveResourcesNotAccessedTogetherCondition")
        return {}; // JS is handled by the structural deny gate. The Hive classes always match Greenplum.
    if (name == "RangerSimpleMatcher") {
        const auto &key = field(options, "CONTEXT_NAME");
        if (values.empty() || key.is_null() || key == "")
            return {};
        return [key = key.get<std::string>(), values](const json &r, std::int64_t) {
            const auto &v = field(field(r, "context"), key);
            if (v.is_null())
                return false;
            const auto text = v.get<std::string>();
            return !javaBlank(text) && std::any_of(values.begin(), values.end(), [&](const auto &p) {
                return rangerFilenameMatches(p, text);
            });
        };
    }
    if (name == "RangerValidityScheduleConditionEvaluator") {
        std::vector<RangerValidityScheduleEvaluator> schedules;
        for (const auto &v : values) {
            auto parsed = json::parse(v, nullptr, false);
            if (!parsed.is_object()) continue;
            try {
                schedules.push_back(RangerValidityScheduleEvaluator::fromCondition(parsed));
            } catch (const std::exception&) {
                // Ranger skips this value if the JSON mapping or recurrence constructor fails.
            }
        }
        return [schedules = std::move(schedules)](const json &, std::int64_t at) {
            return schedules.empty() || std::any_of(schedules.begin(), schedules.end(),
                                                    [&](const auto &s) { return s.isApplicable(at); });
        };
    }
    if (name == "RangerContextAttributeValueInCondition" ||
        name == "RangerContextAttributeValueNotInCondition") {
        const auto &key = field(options, "attributeName");
        if (key.is_null() || values.empty())
            return {};
        return [key = key.get<std::string>(), values,
                negative = name == "RangerContextAttributeValueNotInCondition"](const json &r, std::int64_t) {
            const auto &v = field(field(r, "context"), key);
            if (v.is_null())
                return true;
            return (v.is_string() && has(values, v.get_ref<const std::string &>())) != negative;
        };
    }
    if (name == "RangerAccessedFromClusterCondition" || name == "RangerAccessedNotFromClusterCondition" ||
        name == "RangerAccessedFromClusterTypeCondition" ||
        name == "RangerAccessedNotFromClusterTypeCondition") {
        if (values.empty())
            return {};
        const bool negative = name.find("NotFrom") != name.npos;
        const char *key = name.find("ClusterType") == name.npos ? "clusterName" : "clusterType";
        return [key, values, negative](const json &r, std::int64_t) {
            const auto &v = field(r, key);
            return (v.is_string() && has(values, v.get_ref<const std::string &>())) != negative;
        };
    }
    if (name == "RangerAnyOfExpectedTagsPresentConditionEvaluator" ||
        name == "RangerNoneOfExpectedTagsPresentConditionEvaluator" ||
        name == "RangerTagsAllPresentConditionEvaluator") {
        Strings expected;
        for (const auto &v : values)
            expected.push_back(java_text::trim(v));
        return [expected = std::move(expected), name](const json &r, std::int64_t) {
            const auto &tags = field(r, "tags");
            auto present = [&](const auto &value) {
                return std::any_of(tags.begin(), tags.end(),
                                   [&](const json &tag) { return field(tag, "type") == value; });
            };
            if (name == "RangerTagsAllPresentConditionEvaluator")
                return std::all_of(expected.begin(), expected.end(), present);
            return std::any_of(expected.begin(), expected.end(), present) !=
                   (name == "RangerNoneOfExpectedTagsPresentConditionEvaluator");
        };
    }
    throw std::invalid_argument("unsupported condition evaluator: " + cls);
}

} // namespace

RangerPolicyConditions::RangerPolicyConditions(const json &conditions, const Definitions &defs) {
    for (const auto &raw : conditions) {
        const auto name = raw.at("type").get<std::string>();
        const auto it = defs.find(name);
        if (it == defs.end())
            throw std::invalid_argument("undeclared policy condition: " + name);
        const auto &values = field(raw, "values");
        auto predicate = makePredicate(it->second, values.is_null() ? Strings{} : values.get<Strings>());
        if (predicate)
            predicates_.push_back(std::move(predicate));
    }
}

bool RangerPolicyConditions::matches(const json &request, std::int64_t at) const {
    return std::all_of(predicates_.begin(), predicates_.end(),
                       [&](const auto &test) { return test(request, at); });
}

} // namespace ranger
