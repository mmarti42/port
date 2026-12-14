#include "ranger/engine.hpp"
#include "ranger/java_json.hpp"
#include "ranger/table_names.hpp"

#include <nlohmann/json.hpp>

#include <cstdlib>
#include <exception>
#include <fstream>
#include <iostream>
#include <iterator>
#include <optional>
#include <string>

int main(int argc, char** argv) {
    const bool acl = argc == 3 && std::string(argv[2]) == "--acl";
    if (argc != 2 && !acl) {
        std::cerr << "usage: " << argv[0] << " SNAPSHOT.json [--acl] < requests.jsonl\n";
        return 2;
    }

    try {
        std::ifstream file(argv[1]);
        if (!file) {
            std::cerr << "cannot open snapshot: " << argv[1] << '\n';
            return 2;
        }
        const std::string document{std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
        auto engine = ranger::RangerPolicyEngine::fromOrderedJson(ranger::parseJavaJson(document));
        std::vector<ranger::TableNameSlot> slots;
        std::optional<ranger::TableNameScope> reader;
        const char* compiled = std::getenv("RANGER_TEST_COMPILED");
        if (compiled && std::string(compiled) == "1") {
            std::vector<std::uint8_t> image;
            {
                ranger::TableNameScope writer(slots);
                image = nlohmann::json::to_cbor(engine.freeze());
            }
            reader.emplace(slots.data(), slots.size());
            engine = ranger::RangerPolicyEngine::thaw(nlohmann::json::from_cbor(image));
        }

        bool had_error = false;
        std::string line;
        while (std::getline(std::cin, line)) {
            try {
                const auto request = ranger::parseJavaJson(line);
                auto result = acl ? engine.getResourceACLsOrdered(request) : engine.evaluateOrdered(request);
                std::cout << ranger::dumpJavaJson(result) << '\n';
            } catch (const std::exception& error) {
                std::cout << ranger::dumpJavaJson(nlohmann::json{{"error", error.what()}}) << '\n';
                had_error = true;
            }
        }
        return had_error || std::cin.bad() || !std::cout ? 1 : 0;
    } catch (const std::exception& error) {
        std::cerr << "cannot load snapshot: " << error.what() << '\n';
        return 2;
    }
}
