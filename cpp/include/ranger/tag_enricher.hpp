#pragma once

#include "ranger/resource_matcher.hpp"
#include "ranger/validity_schedule.hpp"
#include <nlohmann/json.hpp>

namespace ranger {

struct TagSelection {
    nlohmann::json tags = nlohmann::json::array();
    bool scriptSelector = false;
};

class RangerTagEnricher {
public:
    nlohmann::json freeze() const;
    static RangerTagEnricher thaw(const nlohmann::json&);
    RangerTagEnricher(const nlohmann::json& serviceDef, const nlohmann::json& serviceTags);
    TagSelection enrich(const nlohmann::json& request) const;

private:
    explicit RangerTagEnricher(RangerPolicyResourceMatcher m) : matcher_(std::move(m)) {}
    struct Tag {
        nlohmann::json value;
        std::string identity;
        std::vector<RangerValidityScheduleEvaluator> periods;
    };
    struct Assignment {
        CompiledResources selector;
        std::vector<std::int64_t> tagIds;
    };
    RangerPolicyResourceMatcher matcher_;
    std::map<std::int64_t, Tag> tags_;
    std::vector<Assignment> assignments_;
    bool hasScriptSelector_ = false;
};

} // namespace ranger
