#pragma once

#include "ranger/resource_matcher.hpp"
#include "ranger/validity_schedule.hpp"
#include <nlohmann/json.hpp>

namespace ranger {

struct RangerAuditContext;

struct TagSelection {
    nlohmann::json tags = nlohmann::json::array();
    bool scriptSelector = false;
};

class RangerTagEnricher {
public:
    nlohmann::json freeze() const;
    static RangerTagEnricher thaw(const nlohmann::json&);
    RangerTagEnricher(const nlohmann::json& serviceDef, const nlohmann::json& serviceTags,
                      const nlohmann::ordered_json* orderedTags = nullptr, bool dedup = true);
    TagSelection enrich(const nlohmann::json& request, RangerAuditContext* audit = nullptr) const;

private:
    explicit RangerTagEnricher(RangerPolicyResourceMatcher m) : matcher_(std::move(m)) {}
    struct Tag {
        nlohmann::json value;
        std::string identity;
        std::string auditPrefix;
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
