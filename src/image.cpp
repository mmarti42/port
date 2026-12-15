#include "image.h"
#include "image.hpp"
#include "cpp_access.hpp"
#include "engine/java_json.hpp"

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

namespace {
using Document = nlohmann::ordered_json;

int64_t revision(const Document& snapshot, const char* key) {
    const auto rev = snapshot.find(key);
    if (rev == snapshot.end() || !rev->is_number_integer() ||
        (rev->is_number_unsigned() && rev->get<uint64_t>() > INT64_MAX) || rev->get<int64_t>() < 0)
        throw std::invalid_argument(std::string("expected nonnegative ") + key);
    return rev->get<int64_t>();
}

void encode(const RangerPolicyEngine& engine, void** out, size_t* size) {
    const EncodedImage encoded(engine);
    auto* result = static_cast<uint8_t*>(std::malloc(encoded.size));
    if (!result) throw std::bad_alloc();
    encoded.write(result);
    *out = result;
    *size = encoded.size;
}

Document readSnapshot(const GpDocument& doc, const char* service, const char* key, int64_t& version) {
    if (!doc.data && !doc.size) return nullptr;
    if (!doc.data || !doc.size) throw std::invalid_argument("empty Ranger snapshot");
    Document value;
    try {
        value = ranger::parseJavaJson(std::string_view(doc.data, doc.size));
    } catch (const nlohmann::json::exception&) {
        throw std::invalid_argument(std::string(key) + ": invalid snapshot JSON");
    }
    if (!value.is_object()) throw std::invalid_argument("expected a Ranger snapshot object");
    // RangerUserStore is global and has no serviceName in Apache Ranger 2.9.
    if (value.contains("serviceName") && value.at("serviceName") != service)
        throw std::invalid_argument(std::string(key) + ": serviceName differs from sdp_authz.service");
    version = revision(value, key);
    return value;
}

void configureGroups(ranger::RangerEngineInputs& inputs, int source, const char* serviceDef) {
    if (source < GP_GROUPS_RANGER || source > GP_GROUPS_GREENPLUM)
        throw std::invalid_argument("invalid group source");
    auto& store = inputs.userStore;
    if (!store.is_null()) {
        const auto mapping = store.find("userGroupMapping");
        if (mapping != store.end()) {
            if (!mapping->is_object()) throw std::invalid_argument("invalid userGroupMapping");
            for (const auto& groups : *mapping) {
                if (!groups.is_array()) throw std::invalid_argument("invalid UserStore group list");
                for (const auto& group : groups)
                    if (!group.is_string()) throw std::invalid_argument("invalid UserStore group name");
            }
        }
    }
    const bool useStore = !store.is_null() && source != GP_GROUPS_GREENPLUM;
    auto& options = inputs.servicePolicies["pluginConfig"];
    const auto prefix = ranger::pluginPrefixForType(serviceDef);
    options[prefix + "use.rangerGroups"] = useStore;
    options[prefix + "use.only.rangerGroups"] = useStore && source == GP_GROUPS_RANGER;
}
} // namespace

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
        const auto versionNumber = revision(snapshot, "policyVersion");
        encode(RangerPolicyEngine::fromOrderedJson(snapshot), out, size);
        *version = versionNumber;
        return 0;
    } catch (const std::exception& e) {
        gp_access::copyText(error, capacity, e.what());
    } catch (...) {
        gp_access::copyText(error, capacity, "unknown exception compiling policy image");
    }
    return -1;
}

extern "C" int gp_dsm_compile_snapshots(const GpDocument* docs, const char* service, int groupSource,
                                        void** out, size_t* size, GpVersions* versions,
                                        char* error, size_t capacity) noexcept {
    return gp_dsm_compile_snapshots_v2(docs, service, ranger::defaultServiceDef, groupSource,
                                       out, size, versions, error, capacity);
}

extern "C" int gp_dsm_compile_snapshots_v2(const GpDocument* docs, const char* service, const char* serviceDef,
                                           int groupSource, void** out, size_t* size, GpVersions* versions,
                                           char* error, size_t capacity) noexcept {
    if (!docs || !out || !size || !versions) return -1;
    *out = nullptr;
    *size = 0;
    GpVersions candidate{{-1, -1, -1, -1}};
    *versions = candidate;
    try {
        ranger::RangerEngineInputs inputs;
        auto& policies = inputs.servicePolicies;
        if (!service || !*service || !docs[GP_POLICIES].data)
            throw std::invalid_argument("service and ServicePolicies are required");
        if (!serviceDef || !*serviceDef)
            throw std::invalid_argument("sdp_authz.service_def must not be empty");
        policies = readSnapshot(docs[GP_POLICIES], service, "policyVersion", candidate.value[GP_POLICIES]);
        gp_access::checkSnapshot(policies, service);
        // Never allow embedded fields to re-enable a disabled endpoint.
        for (const char* key : {"roles", "serviceTags", "userStore"}) policies.erase(key);
        inputs.roles = readSnapshot(docs[GP_ROLES], service, "roleVersion", candidate.value[GP_ROLES]);
        inputs.serviceTags = readSnapshot(docs[GP_TAGS], service, "tagVersion", candidate.value[GP_TAGS]);
        if (!inputs.serviceTags.is_null() && inputs.serviceTags.value("isDelta", false))
            throw std::invalid_argument("a full ServiceTags snapshot is required");
        inputs.userStore = readSnapshot(docs[GP_USERSTORE], service, "userStoreVersion", candidate.value[GP_USERSTORE]);
        configureGroups(inputs, groupSource, serviceDef);
        encode(RangerPolicyEngine::fromSnapshots(std::move(inputs), serviceDef), out, size);
        *versions = candidate;
        return 0;
    } catch (const nlohmann::json::exception&) {
        // The text of a JSON exception may contain input from the user directory.
        gp_access::copyText(error, capacity, "invalid Ranger snapshot JSON or field type");
    } catch (const std::exception& e) {
        gp_access::copyText(error, capacity, e.what());
    } catch (...) {
        gp_access::copyText(error, capacity, "unknown exception compiling Ranger snapshots");
    }
    return -1;
}

extern "C" void gp_dsm_free(void* image) noexcept { std::free(image); }

extern "C" int gp_dsm_evaluate(const void* image, size_t size, const char* batch, size_t length,
                               int32_t pid, SdpAuthzResult* out) noexcept {
    if (!out) return -1;
    *out = {};
    out->policy_id = out->policy_version = -1;
    try {
        if (!batch || !length || length > SDP_AUTHZ_MAX_REQUEST) throw std::invalid_argument("invalid backend batch length");
        const gp_dsm::ImageView view(image, size);
        const auto& engine = engineFor(view);
        const auto scope = view.bindTables();
        const auto input = ranger::parseJavaJson(std::string_view(batch, length));
        gp_access::evaluateBatch(engine, input, pid, *out);
        return 0;
    } catch (const std::exception& e) {
        out->text_len = gp_access::copyText(out->text, sizeof(out->text), e.what());
    } catch (...) {
        out->text_len = gp_access::copyText(out->text, sizeof(out->text), "unknown exception evaluating policy image");
    }
    out->policy_id = out->policy_version = -1;
    out->decision = SDP_AUTHZ_ERROR;
    return -1;
}
