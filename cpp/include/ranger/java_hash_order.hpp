#pragma once

#include <cstddef>
#include <string>
#include <vector>

namespace ranger {
void javaHashSetOrder(std::vector<std::string>& names, std::size_t initialCapacity = 16);
void javaAccessGroupOrder(std::vector<std::vector<std::string>>& groups);
}
