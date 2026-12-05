#include "ranger/engine.hpp"
#include "ranger/frozen.hpp"
#include "ranger/java_value.hpp"
#include "ranger/audit_policy.hpp"
#include "ranger/geolocation.hpp"
#include "ranger/policy_repository.hpp"
#include "ranger/security_zone.hpp"
#include "ranger/roles.hpp"
#include "ranger/request_processor.hpp"
#include "ranger/tag_enricher.hpp"

#include <map>
#include <stdexcept>

namespace ranger {

using nlohmann::json;

namespace {

struct PreparedRequest {
    json request;
    ZoneSelection zones;
    bool scriptSelector = false;
};

template<typename Document>
std::vector<std::string> userNames(const Document& snapshot) {
    std::vector<std::string> names;
    const auto store = snapshot.find("userStore");
    if (store == snapshot.end() || !store->is_object()) return names;
    const auto users = store->find("userAttrMapping");
    if (users != store->end() && users->is_object()) {
        for (auto it = users->begin(); it != users->end(); ++it) names.push_back(it.key());
    }
    return names;
}

template<typename Document>
std::vector<std::string> zoneNames(const Document& snapshot) {
    std::vector<std::string> result;
    const auto zones = snapshot.find("securityZones");
    if (zones != snapshot.end() && zones->is_object())
        for (auto it = zones->begin(); it != zones->end(); ++it) result.push_back(it.key());
    return result;
}

bool flag(const json& values, const char* key, bool fallback) {
    const auto it = values.find(key);
    if (it == values.end() || it->is_null()) return fallback;
    if (it->is_boolean()) return it->get<bool>();
    return RangerPolicyResourceMatcher::sameAccess(it->get<std::string>(), "true");
}

struct EnricherPlan {
    bool tags = false, explicitTagDeclaration = false, users = false;
    json locations = json::array();
};

void consumeEnrichers(json& definition, bool disabled, EnricherPlan& plan) {
    const auto entries = definition.find("contextEnrichers");
    if (entries == definition.end() || entries->is_null()) return;
    if (!entries->is_array()) throw std::invalid_argument("contextEnrichers must be an array");
    for (const auto& entry : *entries) {
        if (disabled || entry.is_null()) continue;
        const auto name = entry.at("enricher").get<std::string>();
        const bool tags = name == "org.apache.ranger.plugin.contextenricher.RangerTagEnricher";
        plan.explicitTagDeclaration |= tags;
        const auto opts = entry.find("enricherOptions");
        if (opts != entry.end() && opts->is_object()) {
            const auto enabled = opts->find("IsEnabled");
            if (enabled != opts->end() && (*enabled == false || (enabled->is_string() &&
                RangerPolicyResourceMatcher::sameAccess(enabled->get<std::string>(), "false")))) continue;
        }
        if (tags) plan.tags = true;
        else if (name == "org.apache.ranger.plugin.contextenricher.RangerUserStoreEnricher") plan.users = true;
        else if (name == "org.apache.ranger.plugin.contextenricher.RangerFileBasedGeolocationProvider")
            plan.locations.push_back(entry);
        else throw std::invalid_argument("unsupported context enricher: " + name);
    }
    definition.erase("contextEnrichers");
}

json tagRepository(const json& source, const std::string& zone) {
    if (!source.is_object()) throw std::invalid_argument("tagPolicies must be an object");
    auto repository = source;
    repository["policies"] = json::array();
    const auto policies = source.find("policies");
    if (policies != source.end() && !policies->is_null()) {
        if (!policies->is_array()) throw std::invalid_argument("tagPolicies.policies must be an array");
        for (auto policy : *policies) {
            const auto name = policy.find("zoneName");
            if ((name == policy.end() || name->is_null() ? std::string{} : name->get<std::string>()) != zone) continue;
            policy.erase("zoneName");
            repository["policies"].push_back(std::move(policy));
        }
    }
    return repository;
}

} // namespace

struct RangerPolicyEngine::State {
    explicit State(const json& image)
        : audit(frozen::readOptional<RangerAuditPolicyEvaluator>(image.at("audit"))),
          processor(RangerDefaultRequestProcessor::thaw(image.at("processor"))),
          geolocation(frozen::readOptional<RangerFileBasedGeolocationProvider>(image.at("geo"))),
          zoneMatcher(frozen::readOptional<RangerSecurityZoneMatcher>(image.at("zones"))),
          tagEnricher(frozen::readOptional<RangerTagEnricher>(image.at("tags"))),
          roles(frozen::readOptional<RangerRolesUtil>(image.at("roles"))),
          resolveACLRoles(image.at("resolveACLRoles").get<bool>()),
          attachUserStore(image.at("attachUserStore").get<bool>()), hasTagPolicies(image.at("hasTagPolicies").get<bool>()) {
        const auto& encoded = image.at("repositories");
        auto base = repositories.emplace("", RangerPolicyRepository::thaw(encoded.at(""), nullptr)).first;
        for (const auto& [name, repository] : encoded.items()) {
            if (!name.empty()) repositories.emplace(name, RangerPolicyRepository::thaw(repository, &base->second));
        }
    }

    json freeze() const {
        auto encoded = json::object();
        const auto& base = repositories.at("");
        const auto* aclRoles = resolveACLRoles && roles ? &*roles : nullptr;
        for (const auto& [name, repository] : repositories)
            encoded[name] = repository.freeze(aclRoles, name.empty() ? nullptr : &base);
        return {{"format", 1}, {"audit", frozen::optional(audit)}, {"processor", processor.freeze()},
                {"geo", frozen::optional(geolocation)}, {"zones", frozen::optional(zoneMatcher)},
                {"tags", frozen::optional(tagEnricher)}, {"roles", frozen::optional(roles)},
                {"resolveACLRoles", resolveACLRoles}, {"attachUserStore", attachUserStore},
                {"hasTagPolicies", hasTagPolicies}, {"repositories", std::move(encoded)}};
    }

    State(const json& snapshot, const std::vector<std::string>& userOrder, const std::vector<std::string>& zoneOrder,
          const nlohmann::ordered_json* orderedTags)
        : processor(snapshot, userOrder) {
        const auto tags = snapshot.find("serviceTags");
        const auto roleDoc = snapshot.find("roles");
        if (roleDoc != snapshot.end() && !roleDoc->is_null()) roles.emplace(*roleDoc);
        const auto options = snapshot.value("pluginConfig", json::object());
        resolveACLRoles = !flag(options, "ranger.plugin.greenplum.policyengine.option.disable.role.resolution", true);
        const bool skipEnrichers = flag(options, "ranger.plugin.greenplum.policyengine.option.disable.context.enrichers", false);
        const bool skipTagPolicies = flag(options, "ranger.plugin.greenplum.policyengine.option.disable.tagpolicy.evaluation", false);
        if (resolveACLRoles && !roles) roles.emplace(json::object());
        json base = snapshot;
        auto tagPolicies = base.find("tagPolicies");
        const bool hasTagDocument = tagPolicies != base.end() && !tagPolicies->is_null();
        const bool hasTagRepository = hasTagDocument && !skipTagPolicies && tagPolicies->contains("serviceDef") &&
            tagPolicies->at("serviceDef").is_object() && tagPolicies->contains("serviceName") &&
            tagPolicies->at("serviceName").is_string() && tagPolicies->at("serviceName") != "";
        EnricherPlan enrichers;
        if (hasTagRepository) consumeEnrichers(tagPolicies->at("serviceDef"), skipEnrichers, enrichers);
        consumeEnrichers(base.at("serviceDef"), skipEnrichers, enrichers);
        const bool implicitTags = !skipEnrichers && !skipTagPolicies && !enrichers.explicitTagDeclaration &&
            (!hasTagDocument || hasTagRepository);
        if ((enrichers.tags || implicitTags) && tags != snapshot.end() && !tags->is_null())
            tagEnricher.emplace(base.at("serviceDef"), *tags, orderedTags, flag(options, "ranger.plugin.greenplum.dedup.strings", true));
        attachUserStore = enrichers.users && snapshot.contains("userStore") && snapshot.at("userStore").is_object();
        if (!enrichers.locations.empty()) {
            json inputs{{"serviceDef", {{"contextEnrichers", std::move(enrichers.locations)}}}};
            if (snapshot.contains("geoData")) inputs["geoData"] = snapshot.at("geoData");
            geolocation.emplace(inputs);
        }
        base.erase("securityZones");
        base.erase("serviceTags");
        base.erase("tests");
        const bool auditEmpty = snapshot.at("policies").empty() && !hasTagRepository;
        hasTagPolicies = hasTagRepository;
        json fullTags;
        if (hasTagRepository) {
            fullTags = std::move(*tagPolicies);
            base["tagPolicies"] = tagRepository(fullTags, "");
        } else base.erase("tagPolicies");
        audit.emplace(base);
        const auto& defaultRepository = repositories.try_emplace("", base, auditEmpty).first->second;
        const auto zones = snapshot.find("securityZones");
        if (zones != snapshot.end() && !zones->is_null()) {
            zoneMatcher.emplace(snapshot.at("serviceDef"), *zones, zoneOrder);
            // Build each repository from its own policy array. A zone is
            // identified by the map key even if a policy embeds another name.
            json scoped = base;
            for (const auto& [name, zone] : zones->items()) {
                if (zone.contains("policyDeltas") && !zone.at("policyDeltas").is_null())
                    throw std::invalid_argument("zone " + name + " requires a full policy snapshot");
                scoped["policies"] = zone.value("policies", json::array());
                if (scoped["policies"].is_null()) scoped["policies"] = json::array();
                if (!scoped["policies"].is_array()) throw std::invalid_argument("invalid zone policies: " + name);
                for (auto& policy : scoped["policies"]) policy.erase("zoneName");
                bool shareTags = hasTagRepository && !zone.value("containsAssociatedTagService", false);
                if (hasTagRepository && !shareTags) scoped["tagPolicies"] = tagRepository(fullTags, name);
                repositories.try_emplace(name, scoped, auditEmpty, shareTags ? &defaultRepository : nullptr);
            }
        }
    }

    PreparedRequest prepare(const json& source, const json& tokenText, RangerAuditContext* auditContext = nullptr) const {
        if (!source.is_object()) throw std::invalid_argument("request must be an object");
        PreparedRequest prepared{source, {}, false};
        auto& request = prepared.request;
        // Token rendering is derived solely from the parsed input. Other evaluators
        // still see the original JSON types of context attributes.
        request.erase("_orderedTokenText");
        if (!tokenText.empty()) request["_orderedTokenText"] = tokenText;
        request["accessTime"] = requestTimeMillis(source);
        processor.prepareIdentity(request);
        if (roles && (!request.contains("userRoles") || request.at("userRoles").empty())) {
            const auto effective = roles->forUserAndGroups(request.contains("user") && !request.at("user").is_null()
                ? request.at("user").get<std::string>() : std::string{},
                request.value("userGroups", json::array()));
            if (!effective.empty()) request["userRoles"] = effective;
        }
        auto& context = request["context"];
        if (context.is_null()) context = json::object();
        if (!context.is_object()) throw std::invalid_argument("request context must be an object");
        context["token:USER"] = request.contains("user") ? request.at("user") : json(nullptr);
        const auto& resource = request.at("resource");
        if (resource.contains("ownerUser") && resource.at("ownerUser").is_string() && resource.at("ownerUser") != "")
            context["token:OWNER"] = resource.at("ownerUser");
        if (request.contains("userRoles") && !request.at("userRoles").empty()) context["token:ROLES"] = request.at("userRoles");
        if (zoneMatcher) prepared.zones = zoneMatcher->select(request);
        else prepared.zones.primary.emplace_back("");
        request["resourceZones"] = prepared.zones.matched;
        context["RESOURCE_ZONE_NAMES"] = prepared.zones.hasCandidates ? json(prepared.zones.matched) : json(nullptr);
        // A RangerUserStore is an opaque Java object to nonscript conditions.
        // Its nullness and object type matter; copying every member per check does not.
        context["USERSTORE"] = attachUserStore ? json::object() : json(nullptr);
        if (geolocation) geolocation->enrich(request);
        TagSelection selected;
        if (tagEnricher) selected = tagEnricher->enrich(request, auditContext);
        request["tags"] = std::move(selected.tags);
        if (request.at("tags").empty()) context.erase("TAGS");
        else {
            context["TAGS"] = request.at("tags");
            // RangerTagAccessRequest publishes the current tag and original resource
            // into the same context used by the following resource evaluation.
            if (hasTagPolicies) {
                for (const auto& tag : request.at("tags")) {
                    if (tag.value("applicableAtAccessTime", true)) {
                        context["TAG_OBJECT"] = tag;
                        context["RESOURCE"] = resource;
                        break;
                    }
                }
            }
        }
        context["ISREQUESTPREPROCESSED"] = true;
        prepared.scriptSelector = prepared.zones.scriptSelector || selected.scriptSelector;
        return prepared;
    }

    std::optional<RangerAuditPolicyEvaluator> audit;
    RangerDefaultRequestProcessor processor;
    std::optional<RangerFileBasedGeolocationProvider> geolocation;
    std::optional<RangerSecurityZoneMatcher> zoneMatcher;
    std::optional<RangerTagEnricher> tagEnricher;
    std::optional<RangerRolesUtil> roles;
    bool resolveACLRoles = false;
    bool attachUserStore = false;
    bool hasTagPolicies = false;
    std::map<std::string, RangerPolicyRepository> repositories;
};

RangerPolicyEngine::RangerPolicyEngine(const json& snapshot)
    : RangerPolicyEngine(snapshot, userNames(snapshot), zoneNames(snapshot)) {}

RangerPolicyEngine::RangerPolicyEngine(const json& snapshot, const std::vector<std::string>& userOrder,
                                     const std::vector<std::string>& zoneOrder, const nlohmann::ordered_json* orderedTags)
    : state_(std::make_shared<State>(snapshot, userOrder, zoneOrder, orderedTags)) {}

RangerPolicyEngine RangerPolicyEngine::fromOrderedJson(const nlohmann::ordered_json& snapshot) {
    const auto tags = snapshot.find("serviceTags");
    return RangerPolicyEngine(json(snapshot), userNames(snapshot), zoneNames(snapshot), tags == snapshot.end() ? nullptr : &*tags);
}

RangerPolicyEngine RangerPolicyEngine::fromSnapshots(RangerEngineInputs inputs) {
    auto& snapshot = inputs.servicePolicies;
    const auto install = [&](const char* key, nlohmann::ordered_json& value) {
        if (!value.is_null()) snapshot[key] = std::move(value);
    };
    install("roles", inputs.roles);
    install("serviceTags", inputs.serviceTags);
    install("userStore", inputs.userStore);
    install("pluginConfig", inputs.pluginConfig);
    install("geoData", inputs.geoData);
    return fromOrderedJson(snapshot);
}

json RangerPolicyEngine::freeze() const { return state_->freeze(); }

RangerPolicyEngine RangerPolicyEngine::thaw(const json& image) {
    if (image.at("format") != 1) throw std::invalid_argument("unsupported compiled Ranger engine image");
    RangerPolicyEngine result;
    result.state_ = std::make_shared<State>(image);
    return result;
}

json RangerPolicyEngine::getResourceACLs(const json& source) const { return getResourceACLs(source, nullptr); }
json RangerPolicyEngine::evaluate(const json& request) const { return evaluate(request, nullptr); }

json RangerPolicyEngine::evaluateOrdered(const nlohmann::ordered_json& request) const {
    return evaluate(json(request), orderedTokenStrings(request));
}

json RangerPolicyEngine::evaluateOrdered(const nlohmann::ordered_json& request, RangerAuditContext& auditContext) const {
    auditContext.tagStrings.clear();
    auditContext.incompleteTags = false;
    return evaluate(json(request), orderedTokenStrings(request), &auditContext);
}

const json& RangerPolicyEngine::serviceDefinition() const { return state_->repositories.at("").serviceDefinition(); }

json RangerPolicyEngine::getResourceACLsOrdered(const nlohmann::ordered_json& request) const {
    return getResourceACLs(json(request), orderedTokenStrings(request));
}

json RangerPolicyEngine::getResourceACLs(const json& source, const json& tokenText) const {
    const auto& s = *state_;
    const auto prepared = s.prepare(source, tokenText);
    const auto& zones = prepared.zones.matched;
    const auto& repository = s.repositories.at(zones.size() == 1 ? zones.front() : "");
    return repository.getResourceACLs(prepared.request, s.resolveACLRoles ? &*s.roles : nullptr,
        prepared.scriptSelector || s.audit->scriptRestriction(prepared.request, true));
}

json RangerPolicyEngine::evaluate(const json& sourceRequest, const json& tokenText, RangerAuditContext* auditContext) const {
    const auto& state = *state_;
    auto prepared = state.prepare(sourceRequest, tokenText, auditContext);
    if (auditContext) auditContext->request.swap(prepared.request);
    const auto& request = auditContext ? auditContext->request : prepared.request;
    const auto& selection = prepared.zones;
    const auto& context = request.at("context");
    // createAccessResult reads this key as a java.util.Set. A JSON value
    // supplied in context does not have that type. The request processor
    // constructs the set from userRoles or role membership when available.
    if ((!request.contains("userRoles") || request.at("userRoles").empty()) &&
        context.contains("token:ROLES") && !context.at("token:ROLES").is_null())
        throw std::invalid_argument("token:ROLES requires a role set supplied through userRoles");

    const auto resultFor = [&](json result, const std::string& zone) {
        const auto access = request.value("accessType", std::string{});
        const bool selectedByName = !selection.matched.empty() &&
            (selection.matched.size() == 1 || access.empty() || access == "_any");
        result["zoneName"] = !zone.empty() || selectedByName ? json(zone) : json(nullptr);
        state.audit->apply(request, result);
        return result;
    };
    for (const auto* candidates : {&selection.primary, &selection.fallback}) {
        for (const auto& name : *candidates) {
            if (auto blocked = state.repositories.at(name).disabledJavaScriptResult(request))
                return resultFor(std::move(*blocked), name);
        }
    }
    if (prepared.scriptSelector || state.audit->scriptRestriction(request)) {
        json denied{{"isAllowed", false}, {"isAccessDetermined", true}, {"isAudited", true},
                    {"policyId", -1}, {"policyVersion", nullptr}, {"reason", "JavaScript execution is disabled"}};
        if (request.value("policyType", 0) != 0) denied["additionalInfo"] = nullptr;
        return resultFor(std::move(denied), selection.primary.empty() ? "" : selection.primary.front());
    }
    json result;
    for (const auto& name : selection.primary) {
        result = resultFor(state.repositories.at(name).evaluate(request), name);
        if (result.at("isAllowed").get<bool>()) return result;
    }
    for (const auto& name : selection.fallback) {
        auto candidate = state.repositories.at(name).evaluate(request);
        if (candidate.at("isAllowed").get<bool>()) return resultFor(std::move(candidate), name);
    }
    return result;
}

} // namespace ranger
