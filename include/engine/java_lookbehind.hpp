#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>
#include <unicode/regex.h>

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

// Fast path for a positive leading assertion with ordinary captures and a
// consuming literal suffix. ICU runs its body forwards on each JDK window.
struct LeadingLookbehind {
    std::string body;
    char suffix = 0;
    bool valid = true;
    bool supplementary = false;
    std::int64_t minimum = 0;
    std::int32_t maximum = 0;

    static std::optional<LeadingLookbehind> parse(const std::string& source);
    int find(const icu::UnicodeString& value, icu::RegexMatcher& forward, int offset,
             std::vector<icu::UnicodeString>& groups) const;
};

// JDK lookarounds commit group values when their own subexpression succeeds.
// Those values can be read by a later branch even after a consuming suffix fails.
class CapturingLookbehind {
  public:
    struct Node;
    struct Match {
        int start, end;
        std::vector<icu::UnicodeString> groups;
    };
    static std::optional<CapturingLookbehind> parse(const std::string& source);
    std::optional<Match> find(const icu::UnicodeString& value, int from, int lastMatch = 0) const;
    int groupNumber(const std::string& name) const;
    bool valid() const;

  private:
    std::shared_ptr<const Node> root_;
    std::map<std::string, int> names_;
    int captures_ = 0;
    int minimumSearch_ = 0;
    bool valid_ = true, supplementary_ = false;
};

} // namespace ranger::java_text
