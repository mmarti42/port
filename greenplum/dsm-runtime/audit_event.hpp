#pragma once

#include "image.h"
#include "../native/cpp_access.hpp"
#include "ranger/java_json.hpp"
#include "ranger/java_text.hpp"

#include <array>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <set>
#include <unistd.h>

namespace gp_dsm {

// RangerAuthzAuditHandler groups decisions from one authorization request.
// Only the resulting records are sent, after the backend's final refresh check.
class AuditGroup final : public gp_access::AuditHandler {
public:
    using Json = nlohmann::json;
    using Batch = nlohmann::ordered_json;

    AuditGroup(GpDsmAuditEvents& out, const Batch& batch, const char* service, const Json& definition,
               const char* refreshFailure = nullptr)
            : out_(out), batch_(batch), service_(service), definition_(definition), refreshFailure_(refreshFailure) {}

    void record(const ranger::RangerAuditContext& context, const Json& result) noexcept override {
        if (denied_) return;
        try {
            const auto& access = result.at("isAllowed");
            if (result.at("isAccessDetermined").get<bool>() && !access.get<bool>()) {
                // This decision replaces all earlier permits, even a permit
                // whose optional audit data could not be represented.
                denied_ = true;
                events_.clear();
                out_.count = 0;
                out_.error[0] = '\0';
            }
            // Count the records the group should publish even if constructing
            // one fails or finish() cannot serialize the complete group.
            ++out_.count;
            const auto ordinal = sequence_++;
            if (out_.error[0]) return;
            if (context.incompleteTags) throw std::runtime_error("could not capture Ranger audit tags");
            if (groupId_.empty()) groupId_ = newAuditId();
            const auto& request = context.request;
            const auto& elements = request.at("resource").at("elements");
            std::string path, leaf;
            for (const auto& dimension : definition_.at("resources")) {
                const auto& name = dimension.at("name").get_ref<const std::string&>();
                const auto it = elements.find(name);
                if (it == elements.end() || it->is_null()) continue;
                if (!path.empty()) path += '/';
                path += it->get_ref<const std::string&>();
                leaf = name;
            }
            const bool missingView = value(result, "reason") == gp_access::missingViewResource;
            if (missingView) {
                if (!path.empty()) path += '/';
                path += elements.at("view").get_ref<const std::string&>();
                leaf = "view";
            }
            const auto& serviceId = value(definition_, "id");
            const auto& enforcer = value(value(request, "context"), "_ACL_ENFORCER");
            const std::set<std::string> tagNames(context.tagStrings.begin(), context.tagStrings.end());
            // Apache's default handler leaves AuthzAuditEvent.reason unset.
            // Preserve reasons supplied by the local GP6 adapter.
            Json reason = refreshFailure_ ? Json(refreshFailure_) : Json(nullptr);
            if (missingView || value(result, "reason") == "JavaScript execution is disabled") reason = result.at("reason");
            Json event = {
                {"repoType", serviceId.is_number_integer() ? serviceId.get<int32_t>() : -1},
                {"repo", service_}, {"reqUser", request.at("user")}, {"evtTime", eventTime(request.at("accessTime"))},
                {"access", value(request, "action")}, {"resource", path.empty() ? Json(nullptr) : Json(path)},
                {"resType", leaf.empty() ? Json(nullptr) : Json(leaf)}, {"action", request.at("accessType")},
                {"result", access.get<bool>() ? 1 : 0}, {"agent", definition_.value("name", std::string("greenplum"))},
                {"policy", result.at("policyId")}, {"reason", std::move(reason)},
                {"enforcer", enforcer.is_string() && enforcer != "" ? enforcer : Json("ranger-acl")},
                {"sess", metadata(request, "sessionId", "sessionId")}, {"cliType", metadata(request, "clientType", "clientType")},
                {"cliIP", metadata(request, "clientIPAddress", "clientIP")}, {"reqData", value(request, "requestData")},
                {"agentHost", hostname()}, {"logType", "RangerAudit"}, {"id", groupId_ + "-" + std::to_string(ordinal)},
                {"event_count", 1}, {"event_dur_ms", 0}, {"tags", tagNames}, {"datasets", nullptr}, {"projects", nullptr},
                {"additional_info", additionalInfo(request)},
                {"cluster_name", value(request, "clusterName").is_string() ? request.at("clusterName") : Json("")},
                {"zone_name", value(result, "zoneName")}, {"policy_version", value(result, "policyVersion")}
            };
            events_.push_back(std::move(event));
        } catch (const std::exception& e) {
            gp_access::copyText(out_.error, sizeof(out_.error), e.what());
        } catch (...) {
            gp_access::copyText(out_.error, sizeof(out_.error), "could not create Ranger audit event");
        }
    }

    void finish() noexcept {
        if (events_.empty() || out_.error[0]) return;
        try {
            // populateDefaults assigns sequence numbers at creation and again
            // at delivery; an audited denial keeps its original unique ID.
            for (auto& event : events_) event["seq_num"] = sequence_++;
            kafkaUtf8(events_);
            const auto text = events_.dump();
            out_.documents = static_cast<char*>(std::malloc(text.size() + 1));
            if (!out_.documents) throw std::bad_alloc();
            std::memcpy(out_.documents, text.c_str(), text.size() + 1);
            out_.length = text.size();
        } catch (const std::exception& e) {
            gp_access::copyText(out_.error, sizeof(out_.error), e.what());
        } catch (...) {
            gp_access::copyText(out_.error, sizeof(out_.error), "could not serialize Ranger audit events");
        }
    }

private:
    static std::string newAuditId();
    // MiscUtil emits Java strings, then Kafka StringSerializer uses UTF-8.
    // Convert raw unpaired UTF-16 units, before JSON escaping, so a literal
    // backslash followed by "ud800" and an actual replacement character survive.
    static void kafkaUtf8(Json& node) {
        if (node.is_string()) {
            auto& text = node.get_ref<std::string&>();
            if (text.find(static_cast<char>(0xed)) == std::string::npos) return;
            auto units = ranger::javaString(text);
            for (size_t i = 0; i < units.size(); ++i) {
                if (units[i] < 0xd800 || units[i] > 0xdfff) continue;
                if (units[i] <= 0xdbff && i + 1 < units.size() && units[i+1] >= 0xdc00 && units[i+1] <= 0xdfff) ++i;
                else units[i] = '?';
            }
            text = ranger::fromJavaString(units);
        } else if (node.is_structured()) {
            for (auto& child : node) kafkaUtf8(child);
        }
    }

    static const Json& value(const Json& source, const char* key) {
        static const Json empty;
        const auto it = source.find(key);
        return it == source.end() ? empty : *it;
    }

    Json metadata(const Json& request, const char* requestKey, const char* batchKey) const {
        const auto& field = value(request, requestKey);
        if (!field.is_null()) return field;
        const auto at = batch_.find(batchKey);
        return at == batch_.end() ? Json(nullptr) : Json(*at);
    }

    static Json additionalInfo(const Json& request) {
        const auto& remote = value(request, "remoteIPAddress");
        const auto& addresses = value(request, "forwardedAddresses");
        if ((!remote.is_string() || remote.get_ref<const std::string&>().find_first_not_of(" \t\r\n") == std::string::npos) &&
            addresses.empty()) return nullptr;
        std::string forwarded = "[";
        for (const auto& address : addresses) {
            if (forwarded.size() > 1) forwarded += ", ";
            forwarded += address.get_ref<const std::string&>();
        }
        return ranger::dumpJavaJson(Json{{"forwarded-ip-addresses", forwarded + "]"}, {"remote-ip-address", remote}});
    }

    static std::string eventTime(int64_t millis) {
        time_t instant = millis / 1000;
        int remainder = static_cast<int>(millis % 1000);
        if (remainder < 0) { remainder += 1000; --instant; }
        struct tm local{};
        char date[48], fraction[6];
        if (!localtime_r(&instant, &local) || !strftime(date, sizeof(date), "%Y-%m-%d %H:%M:%S", &local))
            throw std::runtime_error("invalid Ranger audit time");
        std::snprintf(fraction, sizeof(fraction), ".%03d", remainder);
        return std::string(date) + fraction;
    }

    static const std::string& hostname() {
        static const std::string name = [] {
            std::array<char, 256> buffer{};
            if (gethostname(buffer.data(), buffer.size() - 1) != 0) return std::string{};
            return std::string(buffer.data());
        }();
        return name;
    }

    GpDsmAuditEvents& out_;
    const Batch& batch_;
    const char* service_;
    const Json& definition_;
    const char* refreshFailure_;
    Json events_; // lazy: no allocation for unaudited requests
    std::string groupId_;
    size_t sequence_ = 0;
    bool denied_ = false;
};
} // namespace gp_dsm
