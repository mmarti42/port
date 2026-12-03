// Test-only, single-process heap measurements for the GP6 glibc image.
#include "image.hpp"
#include "ranger/engine.hpp"
#include "ranger/java_json.hpp"
#include "ranger/table_names.hpp"

#include <cstdint>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <iterator>
#include <malloc.h>
#include <optional>
#include <stdexcept>
#include <string>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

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

class ReadOnlyMapping {
public:
    explicit ReadOnlyMapping(const char* path) {
        const int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) throw std::runtime_error(std::string("cannot open image: ") + path);
        struct stat info{};
        if (fstat(fd, &info) == 0 && info.st_size > 0) {
            size = static_cast<std::size_t>(info.st_size);
            data = mmap(nullptr, size, PROT_READ, MAP_PRIVATE, fd, 0);
        }
        close(fd);
        if (data == MAP_FAILED) throw std::runtime_error(std::string("cannot map image: ") + path);
    }

    ~ReadOnlyMapping() { munmap(data, size); }
    ReadOnlyMapping(const ReadOnlyMapping&) = delete;
    ReadOnlyMapping& operator=(const ReadOnlyMapping&) = delete;
    void* data = MAP_FAILED;
    std::size_t size = 0;
};

struct TableRanges {
    std::size_t selectors = 0, ranges = 0, references = 0;
    std::size_t zonePrefixRanges = 0, zonePrefixReferences = 0;

    void count(const Json& value) {
        if (!value.is_structured()) return;
        if (value.contains("patterns") && value.contains("excludes") && value.contains("tableRanges")) {
            const auto& entries = value.at("tableRanges");
            if (!entries.empty()) ++selectors;
            ranges += entries.size();
            for (const auto& entry : entries) references += entry.at(2).get<std::size_t>();
        }
        if (value.contains("zone") && value.contains("prefixes") && value.contains("tablePrefixRanges")) {
            const auto& entries = value.at("tablePrefixRanges");
            zonePrefixRanges += entries.size();
            for (const auto& entry : entries) zonePrefixReferences += entry.at(1).get<std::size_t>();
        }
        for (const auto& child : value) count(child);
    }
};

void compile(const char* sourcePath, const char* destination, const char* sharedPath) {
    auto input = openInput(sourcePath);
    const std::string source{std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
    if (input.bad()) throw std::runtime_error("snapshot read failed");
    const auto engine = RangerPolicyEngine::fromOrderedJson(ranger::parseJavaJson(source));
    std::ofstream output(destination, std::ios::binary);
    output.exceptions(std::ios::badbit | std::ios::failbit);
    Json::to_cbor(engine.freeze(), output);
    output.close();
    if (!sharedPath) return;
    const auto bytes = gp_dsm::compileImage(engine);
    std::ofstream shared(sharedPath, std::ios::binary);
    shared.exceptions(std::ios::failbit | std::ios::badbit);
    shared.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    shared.close();
    const gp_dsm::ImageView view(bytes.data(), bytes.size());
    TableRanges counts;
    counts.count(view.decoded());
    const Json layout = {{"format", view.version()}, {"image_bytes", bytes.size()}, {"header_bytes", view.headerSize()},
        {"metadata_cbor_bytes", view.cborSize()}, {"slot_count", view.slotCount()},
        {"bytes_per_slot", sizeof(ranger::TableNameSlot)}, {"slot_bytes", view.slotCount() * sizeof(ranger::TableNameSlot)},
        {"selectors_with_slots", counts.selectors}, {"slot_ranges", counts.ranges}, {"slot_references", counts.references},
        {"zone_prefix_slot_ranges", counts.zonePrefixRanges}, {"zone_prefix_slot_references", counts.zonePrefixReferences}};
    std::cout << layout.dump() << '\n';
}

template<typename Restore>
void measure(Restore restore, bool control) {
    // The decoded input lives across all three samples. In shared mode its
    // string slots are in a read-only mapping, outside the glibc heap.
    std::optional<RangerPolicyEngine> engine;
    const auto before = Used::sample();
    if (!control) engine.emplace(restore());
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
        if ((argc == 4 || argc == 5) && mode == "compile") {
            compile(argv[2], argv[3], argc == 5 ? argv[4] : nullptr);
        } else if (argc == 3 && (mode == "measure" || mode == "control")) {
            Json ir;
            { auto input = openInput(argv[2]); ir = Json::from_cbor(input); }
            measure([&] { return RangerPolicyEngine::thaw(ir); }, mode == "control");
        } else if (argc == 3 && (mode == "measure-shared" || mode == "control-shared")) {
            const ReadOnlyMapping mapped(argv[2]);
            const gp_dsm::ImageView view(mapped.data, mapped.size);
            const auto ir = view.decoded();
            measure([&] { return view.thaw(ir); }, mode == "control-shared");
        } else {
            throw std::invalid_argument("usage: measure-pdp-objects compile SNAPSHOT CBOR [DSM_IMAGE] | "
                                        "{measure|control} CBOR | {measure-shared|control-shared} DSM_IMAGE");
        }
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
    return 0;
}
