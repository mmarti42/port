#include "ranger/engine.hpp"
#include "ranger/java_json.hpp"
#ifdef RANGER_VERIFY_COMPILED_IMAGE
#include "ranger/table_names.hpp"
#endif

#include <nlohmann/json.hpp>

#include <exception>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>

int main(int argc, char** argv) {
    const bool acl = argc == 3 && std::string(argv[2]) == "--acl";
    if (argc != 2 && !acl) {
        std::cerr << "usage: greenplum-pdp SNAPSHOT.json [--acl] < requests.jsonl\n";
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
#ifdef RANGER_VERIFY_COMPILED_IMAGE
        std::vector<ranger::TableNameSlot> slots;
        std::vector<std::uint8_t> image;
        {
            ranger::TableNameScope writer(slots);
            image = nlohmann::json::to_cbor(engine.freeze());
        }
        ranger::TableNameScope reader(slots.data(), slots.size());
        engine = ranger::RangerPolicyEngine::thaw(nlohmann::json::from_cbor(image));
#endif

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
