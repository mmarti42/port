#include "ranger/name_mapper.hpp"
#include "ranger/java_json.hpp"
#include "ranger/java_lookbehind.hpp"
#include "ranger/java_text.hpp"

#include <iostream>

namespace {
using nlohmann::json;

// Matcher.find(int) resets state. Subsequent find() calls reuse the previous
// match end and advance one UTF-16 unit after an empty match.
json loopSearches(const json& query) {
    const auto plan = ranger::java_text::CapturingLookbehind::parse(query.at("pattern").get<std::string>());
    if (!plan || !plan->valid()) throw std::invalid_argument("loop fixture has no native matcher");
    const auto units = ranger::javaString(query.at("text").get<std::string>());
    const icu::UnicodeString value(units.data(), static_cast<int>(units.size()));
    json results = json::array();
    int from = 0, last = 0;
    for (const auto& operation : query.at("operations")) {
        if (operation.is_number_integer()) {
            from = operation.get<int>();
            last = 0;
        } else if (operation == "first") {
            from = last = 0;
        }
        const auto match = plan->find(value,from,last);
        if (!match) results.push_back({{"match","none"}});
        else if (match->start < 0) results.push_back({{"match","bounds"}});
        else {
            json groups = json::array();
            for (const auto& captured : match->groups) {
                groups.push_back(ranger::fromJavaString(
                        std::u16string_view(captured.getBuffer(),captured.length())));
            }
            results.push_back({{"match",std::to_string(match->start)+":"+std::to_string(match->end)},{"groups",std::move(groups)}});
            last = match->end;
            from = last + (match->start == last ? 1 : 0);
        }
    }
    return results;
}
}

int main() {
    using nlohmann::json;
    std::string line;
    while (std::getline(std::cin, line)) {
        try {
            const json group = ranger::parseJavaJson(line);
            if (group.contains("loopSearches")) {
                std::cout << ranger::dumpJavaJson(loopSearches(group.at("loopSearches"))) << '\n';
                continue;
            }
            ranger::RangerNameMapper mapper(group.at("snapshot"), group.at("pluginConfig"));
            auto results = json::array();
            for (const auto& value : group.at("names")) {
                try {
                    json input = {{"user", value}};
                    mapper.transform(input);
                    results.push_back(input.at("user"));
                } catch (const std::exception& e) {
                    results.push_back({{"error", e.what()}});
                }
            }
            std::cout << ranger::dumpJavaJson(results) << '\n';
        } catch (const std::exception& e) {
            std::cout << ranger::dumpJavaJson(json({{"error", e.what()}})) << '\n';
        }
    }
}
