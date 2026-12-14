#pragma once

#include "ranger/engine.hpp"
#include "ranger/table_names.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace gp_dsm {

// The benchmark and the publisher encode exactly the same DSM representation.
std::vector<uint8_t> compileImage(const ranger::RangerPolicyEngine& engine);

// Borrows a single live attachment. Only the generation identifier and the
// thawed objects (which contain slot indexes) may survive its detach.
class ImageView {
public:
    ImageView(const void* image, size_t size);
    uint32_t version() const { return format_; }
    size_t headerSize() const { return headerSize_; }
    size_t cborSize() const { return cborSize_; }
    size_t slotCount() const { return slotCount_; }
    const std::array<uint8_t, 16>& generation() const { return generation_; }
    nlohmann::json decoded() const;
    ranger::TableNameScope bindTables() const;
    ranger::RangerPolicyEngine thaw(const nlohmann::json& decoded) const;

private:
    uint32_t format_;
    size_t headerSize_, cborSize_, slotCount_;
    const uint8_t* cbor_;
    std::array<uint8_t, 16> generation_;
};

} // namespace gp_dsm
