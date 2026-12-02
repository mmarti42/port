#include "ranger/engine.hpp"

#include <nlohmann/json.hpp>

#include <exception>
#include <fstream>
#include <iostream>
#include <string>

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "usage: greenplum-pdp SNAPSHOT.json < requests.jsonl\n";
        return 2;
    }

    try {
        std::ifstream file(argv[1]);
        if (!file) {
            std::cerr << "cannot open snapshot: " << argv[1] << '\n';
            return 2;
        }
        ranger::RangerPolicyEngine engine(nlohmann::json::parse(file));

        bool had_error = false;
        std::string line;
        while (std::getline(std::cin, line)) {
            try {
                auto result = engine.evaluate(nlohmann::json::parse(line));
                std::cout << result.dump() << '\n';
            } catch (const std::exception& error) {
                std::cout << nlohmann::json{{"error", error.what()}}.dump() << '\n';
                had_error = true;
            }
        }
        return had_error || std::cin.bad() || !std::cout ? 1 : 0;
    } catch (const std::exception& error) {
        std::cerr << "cannot load snapshot: " << error.what() << '\n';
        return 2;
    }
}
