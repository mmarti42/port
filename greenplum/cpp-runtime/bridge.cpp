// Test adapter for the GP6 coordinator's single-threaded, ACCESS-only bgworker.
// The C interface carries plain data; no PostgreSQL error can unwind a C++ frame.
extern "C" {
#include "gp_pdp_go.h"
}

#include "ranger/engine.hpp"
#include "ranger/java_json.hpp"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iterator>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <unistd.h>

namespace {
using ranger::RangerPolicyEngine;
using Json = nlohmann::ordered_json;
std::optional<RangerPolicyEngine> engine;

Json readDocument(const char* path) {
    if (!path || !*path) return nullptr;
    std::ifstream input(path);
    if (!input) throw std::runtime_error(std::string("cannot open snapshot: ") + path);
    std::string bytes{std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
    if (input.bad()) throw std::runtime_error(std::string("cannot read snapshot: ") + path);
    return ranger::parseJavaJson(bytes);
}

void checkPolicies(const Json& repository) {
    auto policies = repository.find("policies");
    if (policies == repository.end()) return;
    for (const auto& policy : *policies) {
        const auto kind = policy.find("policyType");
        if (kind != policy.end() && !kind->is_null() && *kind != 0)
            throw std::invalid_argument("the test worker accepts only ACCESS policies");
    }
}

void checkSnapshot(const Json& snapshot, const char* service) {
    if (!service || snapshot.at("serviceName") != service)
        throw std::invalid_argument("snapshot serviceName differs from gp_pdp.service");
    for (const auto& resource : snapshot.at("serviceDef").at("resources")) {
        const auto& name = resource.at("name");
        if (name != "database" && name != "schema" && name != "table")
            throw std::invalid_argument("the test worker accepts only database, schema and table resources");
    }
    checkPolicies(snapshot);
    if (snapshot.contains("securityZones"))
        for (const auto& zone : snapshot.at("securityZones")) checkPolicies(zone);
    if (snapshot.contains("tagPolicies")) checkPolicies(snapshot.at("tagPolicies"));
}

size_t copyText(char* target, size_t capacity, const char* message) noexcept {
    if (!target || capacity == 0) return 0;
    const size_t count = std::min(capacity - 1, std::strlen(message));
    std::memcpy(target, message, count);
    target[count] = '\0';
    return count;
}

// The identical invalid request is used by both exception tests. Crossing
// this deliberately noexcept frame exercises the default terminate handler.
void evaluateWithoutUnwinding(const Json& request) noexcept {
    (void)engine->evaluateOrdered(request);
}

void applyTestFault(const Json& check) {
    if (check.at("user") != "alice") return;
    constexpr char next[] = "/tmp/gp-pdp-runtime-check/next";
    constexpr char entered[] = "/tmp/gp-pdp-runtime-check/entered";
    if (std::rename(next, entered) != 0) {
        if (errno == ENOENT) return;
        throw std::system_error(errno, std::generic_category(), "claim test marker");
    }
    std::ifstream input(entered);
    if (!input) throw std::runtime_error("cannot read test marker");
    std::string fault;
    std::getline(input, fault);
    if (fault == "pause") {
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (std::chrono::steady_clock::now() < deadline) {
            if (::access("/tmp/gp-pdp-runtime-check/release", F_OK) == 0) return;
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        throw std::runtime_error("timed out waiting for the test driver");
    }
    if (fault != "cpp-throw" && fault != "cpp-terminate")
        throw std::invalid_argument("unknown C++ worker test marker");
    Json invalid = check;
    invalid["policyType"] = 99;
    if (fault == "cpp-terminate") evaluateWithoutUnwinding(invalid);
    else (void)engine->evaluateOrdered(invalid);
    throw std::logic_error("PDP unexpectedly accepted test policyType 99");
}

void evaluateBatch(const Json& batch, int32_t peer, gp_pdp_result_v1& out) {
    if (!engine || batch.at("version") != 1)
        throw std::invalid_argument("expected initialized PDP and protocol version 1");
    if (batch.value("ping", false)) {
        out.decision = GP_PDP_READY;
        return;
    }
    const auto& checks = batch.at("checks");
    const auto statement = batch.at("statementId").get<int64_t>();
    if (peer <= 0 || batch.at("backendPid") != peer || !statement ||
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
        // The snapshot's service definition was validated as table-level.
        check.erase("columns");
        check["accessTime"] = statement / 1000 + postgresEpochMillis;
        applyTestFault(check);
        const auto decision = engine->evaluateOrdered(check);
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
} // namespace

extern "C" int gp_pdp_open_v1(const char* service, const char* policies, const char* roles,
                              const char* tags, const char* userstore, char* error, size_t capacity) {
    try {
        if (engine) throw std::logic_error("PDP is already open");
        ranger::RangerEngineInputs inputs;
        inputs.servicePolicies = readDocument(policies);
        checkSnapshot(inputs.servicePolicies, service);
        inputs.roles = readDocument(roles);
        inputs.serviceTags = readDocument(tags);
        inputs.userStore = readDocument(userstore);
        engine.emplace(RangerPolicyEngine::fromSnapshots(std::move(inputs)));
        return 0;
    } catch (const std::exception& e) {
        copyText(error, capacity, e.what());
    } catch (...) {
        copyText(error, capacity, "unknown C++ exception during snapshot initialization");
    }
    return -1;
}

extern "C" int gp_pdp_reload_v1(char*, size_t) {
    // All checks in this experiment share the immutable startup snapshot.
    return engine ? 0 : -1;
}

extern "C" int gp_pdp_evaluate_v1(const char* bytes, size_t size, int32_t peer, gp_pdp_result_v1* out) {
    if (!out) return -1;
    *out = {};
    out->policy_id = out->policy_version = -1;
    try {
        if (!bytes || size == 0 || size > GP_PDP_MAX_REQUEST)
            throw std::invalid_argument("invalid IPC request length");
        evaluateBatch(ranger::parseJavaJson(std::string_view(bytes, size)), peer, *out);
        return 0;
    } catch (const std::exception& e) {
        out->text_len = copyText(out->text, sizeof(out->text), e.what());
    } catch (...) {
        out->text_len = copyText(out->text, sizeof(out->text), "unknown C++ exception during evaluation");
    }
    // A fully encoded ERROR reply, including its diagnostic. A PostgreSQL
    // backend raises ERROR only after C++ unwinding has finished in the worker.
    out->policy_id = out->policy_version = -1;
    out->decision = GP_PDP_ERROR;
    return 0;
}
