#pragma once

#include "java_ci_reference.hpp"
#include <unicode/regex.h>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace ranger {

// Program for Java nodes that need UTF-16 candidate positions, saved capture
// spans, the previous match end, or an atomic NFCCharProperty.
struct JavaUtf16Pattern {
    using Mode = JavaCIReference::Mode;
    enum class Status { found, absent, bounds };
    struct Match { int start, end; std::vector<icu::UnicodeString> groups; };
    using Matchers = std::vector<std::unique_ptr<icu::RegexMatcher>>;

    static std::optional<JavaUtf16Pattern> parse(const std::string& source, bool (*unicodeSingle)(int));
    Status find(const icu::UnicodeString& value, Matchers& atoms, int from, int previousEnd, Match& match) const;

    std::vector<std::string> atomPatterns;
    std::map<std::string,int> names;
private:
    enum class Op { atom, canonical, grapheme, startAnchor, endAnchor, absoluteEnd, previousEnd, lineStart, lineEnd,
                    reference, captureStart, captureEnd, alternative, lazyAlternative, jump, fail,
                    startAtomic, finishAtomic, startAssertion, finishAssertion };
    struct Instruction { Op op; int arg = 0; Mode mode = Mode::exact; };
    std::vector<Instruction> program;
    int captures = 0;
    bool skipPairs = false;
    friend class JavaUtf16PatternParser;
};


} // namespace ranger
