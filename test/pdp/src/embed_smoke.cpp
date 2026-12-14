#include "ranger/engine.hpp"
#include "ranger/java_json.hpp"
#include "ranger/java_text.hpp"

#include <fstream>
#include <cmath>
#include <future>
#include <iostream>
#include <stdexcept>
#include <vector>

namespace {
void checkResourceTokens(nlohmann::ordered_json snapshot, nlohmann::ordered_json request) {
    snapshot["policies"].erase(snapshot["policies"].begin() + 1, snapshot["policies"].end());
    snapshot["policies"][0]["resources"]["table"]["values"] = {"orders_{tenant}"};
    snapshot["serviceDef"]["resources"][2]["matcherOptions"] = {{"replaceTokens", "true"}};
    const auto engine = ranger::RangerPolicyEngine::fromOrderedJson(snapshot);
    request["resource"]["elements"]["table"] = "orders_123.0";
    request["context"]["token:tenant"] = 123;
    const auto reason = "Numeric resource tokens are not supported";
    for (const auto& decision : {engine.evaluateOrdered(request), engine.evaluate(nlohmann::json(request))}) {
        if (decision.at("isAllowed") != false || decision.at("isAccessDetermined") != true ||
            decision.at("reason") != reason || decision.at("policyId") != -1)
            throw std::runtime_error("numeric resource token was not rejected");
    }
    for (const auto& acl : {engine.getResourceACLsOrdered(request), engine.getResourceACLs(nlohmann::json(request))}) {
        const auto& right = acl.at("groups").at("public").at("select");
        if (right.at("result") != -1 || right.at("reason") != reason || right.at("isFinal") != true)
            throw std::runtime_error("numeric resource token did not block the ACL");
    }
    request["context"]["token:tenant"] = "123.0";
    if (engine.evaluateOrdered(request).at("isAllowed") != true)
        throw std::runtime_error("a numeric-looking string must remain a literal");
}

void checkJavaJson() {
    const auto text = R"({"z":["\uD800","\udfff","\ue000\ud800","\udc00","\\ud800","\ud83d\ude00"],"\ud800":2,"a":3})";
    const auto original = ranger::parseJavaJson(text);
    if (original.begin().key() != "z") throw std::runtime_error("lost JSON source order");
    const char16_t high = 0xd800;
    const auto lone = ranger::fromJavaString(std::u16string(1, high));
    if (original.at("z")[0] != lone || original.at(lone) != 2 ||
        original.at("z")[4] != R"(\ud800)" || original.at("z")[5] != "😀")
        throw std::runtime_error("invalid Java JSON string decoding");
    const nlohmann::json result = original;
    if (nlohmann::json(ranger::parseJavaJson(ranger::dumpJavaJson(result))) != result)
        throw std::runtime_error("Java JSON round trip changed strings or keys");
    const nlohmann::json numbers = ranger::parseJavaJson(R"({"v":[-0,0,1e-0,"-0",-0.0]})").at("v");
    if (!ranger::isJsonInteger(numbers[0]) || !std::signbit(numbers[0].get<double>()) ||
        numbers[1] != 0 || numbers[2] != 1 || numbers[3] != "-0" || !std::signbit(numbers[4].get<double>()))
        throw std::runtime_error("Java JSON number decoding changed a token");
    for (const auto& invalid : {R"(["\ud800","\uZZZZ"])", R"("\ud800\q")"}) {
        try { ranger::parseJavaJson(invalid); }
        catch (const nlohmann::json::parse_error&) { continue; }
        throw std::runtime_error("invalid JSON escape accepted");
    }
}
}

int main(int argc, char** argv) {
    try {
        checkJavaJson();
        if (argc != 2) throw std::invalid_argument("expected Greenplum test snapshot");
        std::ifstream file(argv[1]);
        auto source = nlohmann::ordered_json::parse(file);
        auto allow = source.at("tests").at(0).at("request");
        auto deny = source.at("tests").at(1).at("request");
        source.erase("tests");
        checkResourceTokens(source, allow);
        auto& allowItem = source["policies"][0]["policyItems"][0];
        allowItem.erase("users");
        allowItem["roles"] = {"reader"};
        ranger::RangerEngineInputs inputs;
        inputs.servicePolicies = std::move(source);
        inputs.roles = nlohmann::ordered_json::parse(R"({"rangerRoles":[{"name":"reader","groups":[{"name":"reporting"}]}]})");
        inputs.userStore = nlohmann::ordered_json::parse(R"({"userGroupMapping":{"alice":["reporting"]}})");
        inputs.serviceTags = nlohmann::ordered_json::object();
        inputs.pluginConfig = {{"ranger.plugin.greenplum.use.rangerGroups", true},
            {"ranger.plugin.greenplum.policyengine.option.disable.trie.lookup.prefilter",true},
            {"ranger.plugin.greenplum.policyengine.option.cache.audit.results",true}};
        const auto engine = ranger::RangerPolicyEngine::fromSnapshots(inputs);
        // A newly constructed snapshot must not change earlier instances holding the old version.
        inputs.roles["rangerRoles"] = nlohmann::ordered_json::array();
        const auto replacement = ranger::RangerPolicyEngine::fromSnapshots(std::move(inputs));
        std::vector<std::future<void>> readers;
        for (int i = 0; i < 8; ++i) {
            readers.push_back(std::async(std::launch::async, [&] {
                for (int round = 0; round < 40; ++round) {
                    auto permitted = engine.evaluateOrdered(allow);
                    auto denied = engine.evaluateOrdered(deny);
                    if (permitted.at("isAllowed") != true || permitted.at("policyId") != 101 ||
                        denied.at("isAllowed") != false || denied.at("policyId") != 101 ||
                        replacement.evaluateOrdered(allow).at("isAllowed") != false ||
                        engine.getResourceACLsOrdered(allow).empty())
                        throw std::runtime_error("inconsistent decision in native reader");
                }
            }));
        }
        for (auto& reader : readers) reader.get();
        auto typed = allow;
        typed["policyType"] = 1;
        readers.clear();
        for (int i = 0; i < 8; ++i) {
            readers.emplace_back(std::async(std::launch::async,[&] {
                for (int round = 0; round < 40; ++round) {
                    if (engine.evaluateOrdered(typed).at("isAudited") != true)
                        throw std::runtime_error("cached ACCESS audit missing in concurrent mask request");
                }
            }));
        }
        for (auto& reader : readers) reader.get();
        std::cout << "Audit cache: 320 concurrent typed reads after an audited access.\n";
        std::cout << "In-process C++ API: 8 readers, 960 decisions and 320 ACL reads on two snapshots.\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
