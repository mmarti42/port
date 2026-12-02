#pragma once

#include <cstddef>
#include <string>
#include <vector>

namespace ranger::java_text {

enum class LookbehindValidity { supported, invalidJava, neverMatches };

struct LookbehindInfo {
    std::size_t end;
    LookbehindValidity validity;
    // Empty names denote ordinary numbered captures in declaration order.
    std::vector<std::string> captures;
    bool requiresBmp;
};

LookbehindInfo inspectLookbehind(const std::string& regex, std::size_t open);

} // namespace ranger::java_text
