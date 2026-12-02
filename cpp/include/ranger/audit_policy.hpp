#pragma once

#include "ranger/resource_matcher.hpp"

#include <memory>
#include <list>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>
#include <nlohmann/json.hpp>

namespace ranger {

// A repository's pre-filter audit cache records resource-policy determinations
// before audit filters. The key in 2.9.0 is RangerAccessResource.getAsString().
class RangerResourceAuditCache {
public:
    explicit RangerResourceAuditCache(const nlohmann::json& snapshot, bool disabledTrie);
    std::optional<std::string> keyFor(const nlohmann::json& request) const;
    bool get(const std::string& key);
    void put(const std::string& key);
private:
    std::size_t capacity_ = 0;
    std::vector<std::string> dimensions_;
    std::list<std::string> order_;
    std::map<std::string,std::list<std::string>::iterator> entries_;
};

// Service-side identity settings of RangerPolicyEngineImpl.ServiceConfig.
class RangerServiceConfig {
public:
    explicit RangerServiceConfig(const nlohmann::json& snapshot);
    bool superUser(const nlohmann::json& request) const;
    bool excludesAudit(const nlohmann::json& request) const;

private:
    std::set<std::string> superUsers_, superGroups_, excludedUsers_, excludedGroups_, excludedRoles_;
};

// RangerPolicyEngineImpl.evaluateAuditPolicies visits ordered tag filters
// before resource filters, after the access decision has been made.
class RangerAuditPolicyEvaluator {
public:
    explicit RangerAuditPolicyEvaluator(const nlohmann::json& snapshot);
    bool scriptRestriction(const nlohmann::json& request, bool acl = false) const;
    void apply(const nlohmann::json& request, nlohmann::json& result) const;

private:
    struct Rules;
    RangerServiceConfig config_;
    std::string auditMode_;
    std::shared_ptr<const Rules> resource_, tag_;
};

} // namespace ranger
