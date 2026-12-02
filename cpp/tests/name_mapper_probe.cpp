#include "ranger/name_mapper.hpp"
#include "ranger/java_json.hpp"

#include <iostream>

int main() {
    using nlohmann::json;
    std::string line;
    while (std::getline(std::cin, line)) {
        try {
            const json group = ranger::parseJavaJson(line);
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
