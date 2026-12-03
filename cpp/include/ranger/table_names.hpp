#pragma once

#include <array>
#include <cstddef>
#include <vector>

namespace ranger {

// Each record contains 1..63 bytes of UTF-8, a NUL and zero padding.
using TableNameSlot = std::array<char, 64>;

// The caller owns the output vector or the read-only mapping for this scope.
// Compiled evaluators retain slot indexes only, never this mapping's address.
class TableNameScope {
public:
    explicit TableNameScope(std::vector<TableNameSlot>& output);
    TableNameScope(const void* slots, std::size_t count);
    ~TableNameScope();
    TableNameScope(const TableNameScope&) = delete;
    TableNameScope& operator=(const TableNameScope&) = delete;

private:
    bool writing_;
    const TableNameScope* previous_;
    std::vector<TableNameSlot>* output_ = nullptr;
    const char* data_ = nullptr;
    std::size_t count_ = 0;
    static thread_local const TableNameScope* writer_;
    static thread_local const TableNameScope* reader_;
    friend struct CompiledResources;
    friend class RangerSecurityZoneMatcher;
};

} // namespace ranger
