#pragma once

#include <string_view>
#include <vector>

namespace ranger::java_text {

// Refine one Thai word interval at UTF-16 offsets; first is its first dictionary character.
std::vector<std::size_t> thaiWordBreaks(std::u16string_view text, std::size_t begin, std::size_t end, std::size_t first);

} // namespace ranger::java_text
