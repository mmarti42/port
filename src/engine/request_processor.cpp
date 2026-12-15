#include "engine/request_processor.hpp"
#include "engine/java_text.hpp"
#include "engine/resource_matcher.hpp"
#include "engine/service_def.hpp"

#include <algorithm>
#include <sstream>

namespace ranger {
namespace {

using nlohmann::json;
std::string setting(const json& config, const std::string& key) {
    const auto it = config.find(key);
    if (it == config.end() || it->is_null()) return {};
    if (it->is_boolean()) return it->get<bool>() ? "true" : "false";
    return it->get<std::string>();
}

bool enabled(const json& config, const std::string& key) {
    return RangerPolicyResourceMatcher::sameAccess(setting(config, key), "true");
}

std::vector<std::string> addresses(const std::string& csv) {
    std::vector<std::string> result;
    std::istringstream input(csv);
    std::string part;
    while (std::getline(input, part, ',')) {
        const auto first = part.find_first_not_of(" \t\r\n");
        if (first != std::string::npos) result.push_back(part.substr(first, part.find_last_not_of(" \t\r\n") - first + 1));
    }
    return result;
}

bool missing(const json& record, const char* key) {
    return !record.contains(key) || record.at(key).is_null();
}

} // namespace

RangerDefaultRequestProcessor::RangerDefaultRequestProcessor(const json& snapshot, const std::vector<std::string>& userOrder)
    : names_(snapshot, snapshot.value("pluginConfig", json::object())) {
    const auto config = snapshot.value("pluginConfig", json::object());
    if (!config.is_object()) throw std::invalid_argument("pluginConfig must be an object");
    const auto prefix = pluginPrefix(snapshot);
    useForwarded_ = enabled(config, prefix + "use.x-forwarded-for.ipaddress");
    proxies_ = addresses(setting(config, prefix + "trusted.proxy.ipaddresses"));
    clusterName_ = setting(config, prefix + "access.cluster.name");
    clusterType_ = setting(config, prefix + "access.cluster.type");
    convertEmail_ = enabled(config, prefix + "convert.emailToUser");
    useGroups_ = enabled(config, prefix + "use.rangerGroups");
    onlyGroups_ = enabled(config, prefix + "use.only.rangerGroups");
    const auto store = snapshot.find("userStore");
    if (store == snapshot.end() || store->is_null()) return;
    if (!store->is_object()) throw std::invalid_argument("userStore must be a RangerUserStore document");
    if (useGroups_) groups_ = store->value("userGroupMapping", json::object());
    if (!convertEmail_) return;
    const auto users = store->find("userAttrMapping");
    if (users == store->end() || users->is_null()) return;
    for (const auto& user : userOrder) {
        const auto& attrs = users->at(user);
        const auto email = attrs.find("_emailAddress");
        if (email != attrs.end() && email->is_string() && !javaBlank(email->get_ref<const std::string&>()))
            emails_[email->get<std::string>()] = user;
    }
}

json RangerDefaultRequestProcessor::freeze() const {
    return {{"names", names_.freeze()}, {"groups", groups_}, {"emails", emails_}, {"proxies", proxies_},
            {"clusterName", clusterName_}, {"clusterType", clusterType_}, {"useForwarded", useForwarded_},
            {"convertEmail", convertEmail_}, {"useGroups", useGroups_}, {"onlyGroups", onlyGroups_}};
}

RangerDefaultRequestProcessor RangerDefaultRequestProcessor::thaw(const json& raw) {
    RangerDefaultRequestProcessor result(RangerNameMapper::thaw(raw.at("names")));
    result.groups_ = raw.at("groups");
    raw.at("emails").get_to(result.emails_);
    raw.at("proxies").get_to(result.proxies_);
    raw.at("clusterName").get_to(result.clusterName_);
    raw.at("clusterType").get_to(result.clusterType_);
    raw.at("useForwarded").get_to(result.useForwarded_);
    raw.at("convertEmail").get_to(result.convertEmail_);
    raw.at("useGroups").get_to(result.useGroups_);
    raw.at("onlyGroups").get_to(result.onlyGroups_);
    return result;
}

void RangerDefaultRequestProcessor::prepareIdentity(json& request) const {
    if (missing(request, "clientIPAddress")) {
        if (!missing(request, "remoteIPAddress")) request["clientIPAddress"] = request.at("remoteIPAddress");
        const auto forwarded = request.find("forwardedAddresses");
        if (useForwarded_ && forwarded != request.end() && forwarded->is_array() && !forwarded->empty()) {
            const bool trusted = proxies_.empty() || (!missing(request, "remoteIPAddress") &&
                std::find(proxies_.begin(), proxies_.end(), request.at("remoteIPAddress").get<std::string>()) != proxies_.end());
            if (trusted) request["clientIPAddress"] = forwarded->front();
        }
    }
    if (missing(request, "clusterName") && !clusterName_.empty()) request["clusterName"] = clusterName_;
    if (missing(request, "clusterType") && !clusterType_.empty()) request["clusterType"] = clusterType_;
    names_.transform(request);
    if (missing(request, "user")) return;
    auto user = request.at("user").get<std::string>();
    auto at = user.find('@');
    if (convertEmail_ && at != std::string::npos && at != 0) {
        const auto found = emails_.find(user);
        user = found == emails_.end() || javaBlank(found->second) ? user.substr(0, at) : found->second;
        request["user"] = user;
    }
    if (useGroups_) {
        const auto entry = groups_.find(user);
        const bool present = entry != groups_.end() && !entry->is_null() && !entry->empty();
        if (onlyGroups_) request["userGroups"] = present ? *entry : json::array();
        else if (present) {
            auto& target = request["userGroups"];
            if (target.is_null()) target = json::array();
            if (!target.is_array() || !entry->is_array()) throw std::invalid_argument("user group list must be an array");
            for (const auto& group : *entry)
                if (std::find(target.begin(), target.end(), group) == target.end()) target.push_back(group);
        }
    }
}

} // namespace ranger
