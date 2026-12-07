#include "image.h"
#include "image.hpp"
#include "audit_event.hpp"
#include "../native/cpp_access.hpp"
#include "ranger/java_json.hpp"

#include <array>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <new>
#include <optional>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <sys/random.h>

namespace {
using ranger::RangerPolicyEngine;
using Json = nlohmann::json;
constexpr uint32_t magic = 0x52445047; // readable as "GPDR" on the GP6 test platform
// Fixed-width, native-endian fields shared by processes on the same host.
// In v1 the entire payload was CBOR. In v2 the CBOR is followed by fixed-size
// table names, referenced by record indexes, with no pointers or alignment gap.
struct Prefix {
    uint32_t magic, format;
    uint64_t cborBytes;
    std::array<uint8_t, 16> generation;
};
struct Header {
    Prefix prefix;
    uint64_t slotCount;
};
static_assert(sizeof(Prefix) == 32 && sizeof(Header) == 40);
static_assert(sizeof(ranger::TableNameSlot) == 64);

void identify(std::array<uint8_t, 16>& generation) {
    size_t written = 0;
    while (written < generation.size()) {
        const auto count = getrandom(generation.data() + written, generation.size() - written, 0);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) throw std::system_error(errno, std::generic_category(), "DSM generation identifier");
        written += static_cast<size_t>(count);
    }
}

struct EncodedImage {
    std::vector<uint8_t> cbor;
    std::vector<ranger::TableNameSlot> slots;
    Header header{};
    size_t size;

    explicit EncodedImage(const RangerPolicyEngine& engine) {
        ranger::TableNameScope collect(slots);
        cbor = Json::to_cbor(engine.freeze());
        header.prefix = {magic, 2, cbor.size(), {}};
        identify(header.prefix.generation);
        header.slotCount = slots.size();
        const auto max = std::numeric_limits<size_t>::max();
        if (cbor.size() > max - sizeof(header) ||
            slots.size() > (max - sizeof(header) - cbor.size()) / sizeof(ranger::TableNameSlot))
            throw std::length_error("compiled DSM policy image too large");
        size = sizeof(header) + cbor.size() + slots.size() * sizeof(ranger::TableNameSlot);
    }

    void write(uint8_t* output) const noexcept {
        std::memcpy(output, &header, sizeof(header));
        std::memcpy(output + sizeof(header), cbor.data(), cbor.size());
        if (!slots.empty())
            std::memcpy(output + sizeof(header) + cbor.size(), slots.data(),
                        slots.size() * sizeof(ranger::TableNameSlot));
    }
};

const RangerPolicyEngine& engineFor(const gp_dsm::ImageView& view) {
    struct Cached {
        std::optional<RangerPolicyEngine> engine;
        std::array<uint8_t, 16> generation{};
        size_t cborBytes = 0, slots = 0;
        uint32_t format = 0;
    };
    static thread_local Cached cache;
    if (!cache.engine || cache.generation != view.generation()) {
        cache.engine = view.thaw(view.decoded());
        cache.generation = view.generation();
        cache.cborBytes = view.cborSize();
        cache.slots = view.slotCount();
        cache.format = view.version();
    } else if (cache.cborBytes != view.cborSize() || cache.slots != view.slotCount() ||
               cache.format != view.version()) {
        throw std::invalid_argument("compiled policy generation changed its section bounds");
    }
    return *cache.engine;
}
} // namespace

namespace gp_dsm {

std::string AuditGroup::newAuditId() {
    std::array<uint8_t, 16> bytes;
    identify(bytes);
    bytes[6] = (bytes[6] & 15) | 0x40;
    bytes[8] = (bytes[8] & 63) | 0x80;
    constexpr char hex[] = "0123456789abcdef";
    std::string id;
    id.reserve(36);
    for (size_t i = 0; i < bytes.size(); ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) id += '-';
        id += hex[bytes[i] >> 4];
        id += hex[bytes[i] & 15];
    }
    return id;
}

std::vector<uint8_t> compileImage(const RangerPolicyEngine& engine) {
    const EncodedImage encoded(engine);
    std::vector<uint8_t> image(encoded.size);
    encoded.write(image.data());
    return image;
}

ImageView::ImageView(const void* image, size_t size) {
    Prefix prefix;
    if (!image || size < sizeof(prefix)) throw std::invalid_argument("missing compiled policy image");
    const auto* base = static_cast<const uint8_t*>(image);
    std::memcpy(&prefix, base, sizeof(prefix));
    if (prefix.magic != magic || (prefix.format != 1 && prefix.format != 2))
        throw std::invalid_argument("invalid compiled policy image version");
    format_ = prefix.format;
    headerSize_ = format_ == 1 ? sizeof(Prefix) : sizeof(Header);
    if (size < headerSize_ || !prefix.cborBytes || prefix.cborBytes > size - headerSize_)
        throw std::invalid_argument("invalid compiled policy CBOR size");
    cborSize_ = static_cast<size_t>(prefix.cborBytes);
    cbor_ = base + headerSize_;
    const size_t slotBytes = size - headerSize_ - cborSize_;
    uint64_t records = 0;
    if (format_ == 2) std::memcpy(&records, base + sizeof(Prefix), sizeof(records));
    if (slotBytes % sizeof(ranger::TableNameSlot) || records != slotBytes / sizeof(ranger::TableNameSlot))
        throw std::invalid_argument("invalid compiled policy table section");
    slotCount_ = static_cast<size_t>(records);
    generation_ = prefix.generation;
}

nlohmann::json ImageView::decoded() const {
    return Json::from_cbor(cbor_, cbor_ + cborSize_);
}

ranger::TableNameScope ImageView::bindTables() const {
    return ranger::TableNameScope(cbor_ + cborSize_, slotCount_);
}

RangerPolicyEngine ImageView::thaw(const Json& decoded) const {
    const auto scope = bindTables();
    return RangerPolicyEngine::thaw(decoded);
}

} // namespace gp_dsm

extern "C" int gp_dsm_compile(const char* bytes, size_t len, const char* service, void** out,
                              size_t* size, int64_t* version, char* error, size_t capacity) noexcept {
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
        const EncodedImage encoded(RangerPolicyEngine::fromOrderedJson(snapshot));
        auto* result = static_cast<uint8_t*>(std::malloc(encoded.size));
        if (!result) throw std::bad_alloc();
        encoded.write(result);
        *out = result;
        *size = encoded.size;
        *version = revision;
        return 0;
    } catch (const std::exception& e) {
        gp_access::copyText(error, capacity, e.what());
    } catch (...) {
        gp_access::copyText(error, capacity, "unknown exception compiling policy image");
    }
    return -1;
}

extern "C" void gp_dsm_free(void* image) noexcept { std::free(image); }

extern "C" int gp_dsm_evaluate(const void* image, size_t size, const char* batch, size_t length,
                               int32_t pid, gp_pdp_result_v1* out) noexcept {
    return gp_dsm_evaluate_audited(image, size, batch, length, pid, out, nullptr, nullptr);
}

extern "C" int gp_dsm_evaluate_audited(const void* image, size_t size, const char* batch, size_t length,
                                       int32_t pid, gp_pdp_result_v1* out, const char* service,
                                       GpDsmAuditEvents* events) noexcept {
    if (events) *events = {};
    if (!out) return -1;
    *out = {};
    out->policy_id = out->policy_version = -1;
    try {
        if (!batch || !length || length > GP_PDP_MAX_REQUEST) throw std::invalid_argument("invalid backend batch length");
        const gp_dsm::ImageView view(image, size);
        const auto& engine = engineFor(view);
        const auto scope = view.bindTables();
        auto input = ranger::parseJavaJson(std::string_view(batch, length));
        if (events) {
            gp_dsm::AuditGroup group(*events, input, service ? service : "", engine.serviceDefinition());
            gp_access::evaluateBatch(engine, input, pid, *out, nullptr, &group);
            group.finish();
        } else {
            gp_access::evaluateBatch(engine, input, pid, *out);
        }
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

extern "C" void gp_dsm_blocked_audit(const char* batch, size_t length, const char* service, const char* reason,
                                     GpDsmAuditEvents* events) noexcept {
    if (!events) return;
    *events = {};
    try {
        if (!batch || !length || length > GP_PDP_MAX_REQUEST) throw std::invalid_argument("invalid blocked audit batch");
        const auto input = ranger::parseJavaJson(std::string_view(batch, length));
        const auto& checks = input.at("checks");
        if (!checks.is_array() || checks.empty()) throw std::invalid_argument("expected blocked table access");
        // A refresh failure denies the statement before any trusted policy can
        // evaluate it. Report the first attempted check and the SQL-side reason.
        Json request = checks.at(0);
        request["accessTime"] = input.at("statementId").get<int64_t>() / 1000 + INT64_C(946684800000);
        static const Json gpDefinition = {{"name","greenplum"}, {"resources", {
            {{"name", "database"}}, {{"name", "schema"}}, {{"name", "table"}}, {{"name", "view"}}}}};
        gp_dsm::AuditGroup group(*events, input, service ? service : "", gpDefinition,
                                 reason ? reason : "Ranger policy refresh blocked");
        group.record({std::move(request), {}}, {{"isAccessDetermined", true}, {"isAllowed", false}, {"policyId", -1},
                                                {"policyVersion", nullptr}});
        group.finish();
    } catch (const std::exception& e) {
        gp_access::copyText(events->error, sizeof(events->error), e.what());
    } catch (...) {
        gp_access::copyText(events->error, sizeof(events->error), "could not create blocked Ranger audit event");
    }
}
