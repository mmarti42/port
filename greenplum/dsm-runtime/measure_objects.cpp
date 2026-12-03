// Test-only, single-process heap measurements for the GP6 glibc image.
#include "ranger/engine.hpp"
#include "ranger/java_json.hpp"

#include <cstdint>
#include <fstream>
#include <iostream>
#include <iterator>
#include <malloc.h>
#include <optional>
#include <stdexcept>
#include <string>

namespace {
using ranger::RangerPolicyEngine;
using Json = nlohmann::json;

struct Used {
    std::int64_t arena;
    std::int64_t mapped;

    static Used sample() {
        const auto info = mallinfo2();
        return {static_cast<std::int64_t>(info.uordblks), static_cast<std::int64_t>(info.hblkhd)};
    }

    std::int64_t bytes() const { return arena + mapped; }
    Json json() const { return {{"arena_in_use", arena}, {"mmapped", mapped}}; }
};

std::ifstream openInput(const char* path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) throw std::runtime_error(std::string("cannot read ") + path);
    return input;
}

void compile(const char* sourcePath, const char* destination) {
    auto input = openInput(sourcePath);
    const std::string source{std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
    if (input.bad()) throw std::runtime_error("snapshot read failed");
    const auto engine = RangerPolicyEngine::fromOrderedJson(ranger::parseJavaJson(source));
    std::ofstream output(destination, std::ios::binary);
    output.exceptions(std::ios::badbit | std::ios::failbit);
    Json::to_cbor(engine.freeze(), output);
    output.close();
}

void measure(const char* compiledPath, bool control) {
    Json ir;
    {
        auto input = openInput(compiledPath);
        ir = Json::from_cbor(input);
    }
    // The full decoded IR remains live for all three samples. The caller
    // starts a fresh process for every observation. Output allocation happens
    // only after the final sample.
    std::optional<RangerPolicyEngine> engine;
    const auto before = Used::sample();
    if (!control) engine.emplace(RangerPolicyEngine::thaw(ir));
    const auto live = Used::sample();
    engine.reset();
    const auto destroyed = Used::sample();
    const Json observation = {
        {"before", before.json()}, {"live", live.json()}, {"destroyed", destroyed.json()},
        {"live_minus_before", live.bytes() - before.bytes()}, {"live_minus_destroyed", live.bytes() - destroyed.bytes()},
        {"destroyed_minus_before", destroyed.bytes() - before.bytes()}, {"control", control}
    };
    std::cout << observation.dump() << '\n';
}
} // namespace

int main(int argc, char** argv) {
    try {
        const std::string mode = argc > 1 ? argv[1] : "";
        if (argc == 4 && mode == "compile") compile(argv[2], argv[3]);
        else if (argc == 3 && (mode == "measure" || mode == "control")) measure(argv[2], mode == "control");
        else throw std::invalid_argument("usage: measure-pdp-objects compile SNAPSHOT CBOR | {measure|control} CBOR");
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
    return 0;
}
