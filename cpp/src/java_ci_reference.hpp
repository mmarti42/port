#pragma once

#include <unicode/regex.h>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace ranger {

// JDK Pattern.CIBackRef counts the units in a saved group, then performs
// that many *code-point* comparisons. A standard ICU backreference cannot
// reproduce the read beyond a supplementary capture.
struct JavaCIReference {
    enum class Mode { exact, ascii, unicode };
    enum class Status { found, absent, bounds };
    struct Match { int start, captureEnd, end; };

    static std::optional<JavaCIReference> parse(const std::string& source);
    Status find(const icu::UnicodeString& value, icu::RegexMatcher& atom, int from, Match& match) const;

    std::string atomPattern;
    std::map<std::string,int> names;
    std::vector<Mode> references;
    int captures = 0, minimum = 1, maximum = 1;
    bool lookahead = false;
};

} // namespace ranger
