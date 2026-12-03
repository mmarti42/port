#pragma once
#include "ranger/name_mapper.hpp"

#include <map>
#include <string>
#include <vector>
#include <nlohmann/json.hpp>

namespace ranger {

class RangerDefaultRequestProcessor {
public:
    nlohmann::json freeze() const;
    static RangerDefaultRequestProcessor thaw(const nlohmann::json&);
    RangerDefaultRequestProcessor(const nlohmann::json& snapshot, const std::vector<std::string>& userOrder);
    void prepareIdentity(nlohmann::json& request) const;

private:
    explicit RangerDefaultRequestProcessor(RangerNameMapper m) : names_(std::move(m)) {}
    RangerNameMapper names_;
    nlohmann::json groups_;
    std::map<std::string, std::string> emails_;
    std::vector<std::string> proxies_;
    std::string clusterName_, clusterType_;
    bool useForwarded_, convertEmail_, useGroups_, onlyGroups_;
};

} // namespace ranger
