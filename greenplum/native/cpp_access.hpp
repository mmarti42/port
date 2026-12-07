#pragma once

#include "gp_pdp_abi.h"
#include "ranger/engine.hpp"
#include <algorithm>
#include <cstring>
#include <stdexcept>

namespace gp_access {
using Json = nlohmann::ordered_json;

inline void checkPolicies(const Json& repository) {
    auto policies = repository.find("policies");
    if (policies == repository.end()) return;
    for (const auto& policy : *policies) {
        const auto kind = policy.find("policyType");
        if (kind != policy.end() && !kind->is_null() && *kind != 0)
            throw std::invalid_argument("the test worker accepts only ACCESS policies");
    }
}

inline void checkSnapshot(const Json& snapshot, const char* service) {
    if (!service || snapshot.at("serviceName") != service)
        throw std::invalid_argument("snapshot serviceName differs from sdp_authz.service");
    for (const auto& resource : snapshot.at("serviceDef").at("resources")) {
        const auto& name = resource.at("name");
        if (name != "database" && name != "schema" && name != "table" && name != "view")
            throw std::invalid_argument("the test worker accepts only database, schema, table and view resources");
    }
    checkPolicies(snapshot);
    if (snapshot.contains("securityZones"))
        for (const auto& zone : snapshot.at("securityZones")) checkPolicies(zone);
    if (snapshot.contains("tagPolicies")) checkPolicies(snapshot.at("tagPolicies"));
}

inline size_t copyText(char* target, size_t capacity, const char* message) noexcept {
    if (!target || capacity == 0) return 0;
    const size_t count = std::min(capacity - 1, std::strlen(message));
    std::memcpy(target, message, count);
    target[count] = '\0';
    return count;
}

using BeforeAccess = void (*)(const Json&);

class AuditHandler {
public:
    virtual void record(const ranger::RangerAuditContext& context, const nlohmann::json& decision) noexcept = 0;
protected:
    ~AuditHandler() = default;
};

inline constexpr char missingViewResource[] = "Ranger service definition does not declare a view resource";

inline void evaluateBatch(const ranger::RangerPolicyEngine& engine, const Json& batch, int32_t peer,
                          gp_pdp_result_v1& out, BeforeAccess beforeAccess = nullptr, AuditHandler* audit = nullptr) {
    if (batch.at("version") != 1)
        throw std::invalid_argument("expected initialized PDP and protocol version 1");
    if (batch.value("ping", false)) {
        out.decision = GP_PDP_READY;
        return;
    }
    const auto& checks = batch.at("checks");
    const auto statement = batch.at("statementId").get<int64_t>();
    if (peer <= 0 || batch.at("backendPid") != peer ||
        !batch.value("mode", std::string{}).empty() || !checks.is_array() || checks.empty())
        throw std::invalid_argument("invalid ACCESS request from test backend");
    // The wire timestamp is GP6 microseconds since 2000-01-01. Use the same
    // Unix-millisecond instant for all permissions checked by a SQL statement.
    constexpr int64_t postgresEpochMillis = 946684800000LL;
    for (auto check : checks) {
        if (check.at("user").get_ref<const std::string&>().empty() ||
            check.at("accessType").get_ref<const std::string&>().empty() ||
            check.contains("userRoles") || check.contains("policyType"))
            throw std::invalid_argument("invalid ACCESS check");
        // This GP6 path checks the object as a whole.
        check.erase("columns");
        check["accessTime"] = statement / 1000 + postgresEpochMillis;
        if (beforeAccess) beforeAccess(check);
        if (check.at("resource").at("elements").contains("view")) {
            const auto& dimensions = engine.serviceDefinition().at("resources");
            if (std::none_of(dimensions.begin(), dimensions.end(), [](const auto& dimension) {
                    return dimension.at("name") == "view";
                })) {
                out.decision = GP_PDP_DENY;
                out.policy_id = out.policy_version = -1;
                out.text_len = copyText(out.text, sizeof(out.text), missingViewResource);
                if (audit) audit->record({check, {}}, {{"isAccessDetermined", true}, {"isAllowed", false},
                    {"policyId", -1}, {"reason", missingViewResource}});
                return;
            }
        }
        ranger::RangerAuditContext effective;
        const auto decision = audit ? engine.evaluateOrdered(check, effective) : engine.evaluateOrdered(check);
        if (audit && decision.at("isAudited").get<bool>()) audit->record(effective, decision);
        out.policy_id = decision.at("policyId").get<int64_t>();
        const auto version = decision.find("policyVersion");
        out.policy_version = version == decision.end() || version->is_null() ? -1 : version->get<int64_t>();
        if (!decision.at("isAccessDetermined").get<bool>() || !decision.at("isAllowed").get<bool>()) {
            out.decision = GP_PDP_DENY;
            const auto reason = decision.find("reason");
            if (reason != decision.end() && reason->is_string()) {
                const auto& text = reason->get_ref<const std::string&>();
                if (text.size() > GP_PDP_MAX_TEXT || text.find('\0') != std::string::npos)
                    throw std::runtime_error("PDP result text exceeds the wire format");
                out.text_len = copyText(out.text, sizeof(out.text), text.c_str());
            }
            return;
        }
    }
    out.decision = GP_PDP_PERMIT;
}
} // namespace gp_access
