#include "image.h"
#include "../native/cpp_access.hpp"
#include "ranger/java_json.hpp"

#include <array>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <optional>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <sys/random.h>

namespace {
using ranger::RangerPolicyEngine;
using Json = nlohmann::json;
constexpr uint32_t magic = 0x52445047; // readable as "GPDR" on the GP6 test platform
constexpr uint32_t format = 1;
struct Header {
    uint32_t magic, format;
    uint64_t payload;
    std::array<unsigned char, 16> build;
};
static_assert(sizeof(Header) == 32);

void identify(Header& header) {
    size_t written = 0;
    while (written < header.build.size()) {
        const auto count = getrandom(header.build.data() + written, header.build.size() - written, 0);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) throw std::system_error(errno, std::generic_category(), "DSM generation identifier");
        written += static_cast<size_t>(count);
    }
}

const RangerPolicyEngine& engineFor(const void* image, size_t size) {
    Header header;
    if (!image || size < sizeof(header)) throw std::invalid_argument("missing compiled policy image");
    std::memcpy(&header, image, sizeof(header));
    if (header.magic != magic || header.format != format || header.payload != size - sizeof(header))
        throw std::invalid_argument("invalid compiled policy image header");

    // dsm_attach() may choose an address used by a previous generation, or a
    // different address on each statement. Never use the address as a cache key.
    static thread_local std::optional<RangerPolicyEngine> engine;
    static thread_local std::array<unsigned char, 16> current;
    if (!engine || current != header.build) {
        const auto* payload = static_cast<const uint8_t*>(image) + sizeof(header);
        engine = RangerPolicyEngine::thaw(Json::from_cbor(payload, payload + header.payload));
        current = header.build;
    }
    return *engine;
}
} // namespace

extern "C" int gp_dsm_compile(const char* bytes, size_t len, const char* service, void** out,
                              size_t* size, int64_t* version, char* error, size_t capacity) {
    if (!out || !size || !version) return -1;
    *out = nullptr;
    *size = 0;
    *version = -1;
    try {
        if (!bytes || !len) throw std::invalid_argument("empty Ranger download");
        auto snapshot = ranger::parseJavaJson(std::string_view(bytes, len));
        gp_access::checkSnapshot(snapshot, service);
        const auto& rev = snapshot.at("policyVersion");
        if (!rev.is_number_integer() || (rev.is_number_unsigned() && rev.get<uint64_t>() > INT64_MAX) ||
            rev.get<int64_t>() < 0) throw std::invalid_argument("expected nonnegative ServicePolicies.policyVersion");
        const auto revision = rev.get<int64_t>();
        auto payload = Json::to_cbor(RangerPolicyEngine::fromOrderedJson(snapshot).freeze());
        Header header{magic, format, payload.size(), {}};
        identify(header);
        if (payload.size() > std::numeric_limits<size_t>::max() - sizeof(header)) throw std::length_error("DSM image too large");
        const size_t total = sizeof(header) + payload.size();
        auto* result = static_cast<uint8_t*>(std::malloc(total));
        if (!result) throw std::bad_alloc();
        std::memcpy(result, &header, sizeof(header));
        std::memcpy(result + sizeof(header), payload.data(), payload.size());
        *out = result;
        *size = total;
        *version = revision;
        return 0;
    } catch (const std::exception& e) {
        gp_access::copyText(error, capacity, e.what());
    } catch (...) {
        gp_access::copyText(error, capacity, "unknown exception compiling policy image");
    }
    return -1;
}

extern "C" void gp_dsm_free(void* image) { std::free(image); }

extern "C" int gp_dsm_evaluate(const void* image, size_t size, const char* batch, size_t length,
                               int32_t pid, gp_pdp_result_v1* out) {
    if (!out) return -1;
    *out = {};
    out->policy_id = out->policy_version = -1;
    try {
        if (!batch || !length || length > GP_PDP_MAX_REQUEST) throw std::invalid_argument("invalid backend batch length");
        gp_access::evaluateBatch(engineFor(image, size), ranger::parseJavaJson(std::string_view(batch, length)), pid, *out);
        return 0;
    } catch (const std::exception& e) {
        out->text_len = gp_access::copyText(out->text, sizeof(out->text), e.what());
    } catch (...) {
        out->text_len = gp_access::copyText(out->text, sizeof(out->text), "unknown exception evaluating policy image");
    }
    out->policy_id = out->policy_version = -1;
    out->decision = GP_PDP_ERROR;
    return -1;
}
