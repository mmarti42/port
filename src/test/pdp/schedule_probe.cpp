#include "ranger/validity_schedule.hpp"

#include <algorithm>
#include <iostream>
#include <string>
#include <vector>
#include <nlohmann/json.hpp>

int main() {
    using nlohmann::json;
    for (std::string line; std::getline(std::cin, line);) {
        try {
            const auto row = json::parse(line);
            std::vector<ranger::RangerValidityScheduleEvaluator> evaluators;
            std::size_t count = 0;
            for (const auto &raw : row.at("schedules")) {
                const auto errors = ranger::RangerValidityScheduleValidator::validate(
                    raw, row.at("reference").get<std::int64_t>());
                count += errors.size();
                if (errors.empty())
                    evaluators.emplace_back(raw);
            }
            std::string bits;
            for (auto at : row.at("at").get<std::vector<std::int64_t>>()) {
                const bool applicable =
                    !count && std::any_of(evaluators.begin(), evaluators.end(),
                                          [at](const auto &evaluator) { return evaluator.isApplicable(at); });
                bits += applicable ? '1' : '0';
            }
            std::cout << json{{"errors", count}, {"bits", bits}}.dump() << '\n';
        } catch (const std::exception &e) {
            std::cerr << e.what() << '\n';
            return 1;
        }
    }
}
