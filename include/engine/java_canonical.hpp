#pragma once

#include <unicode/regex.h>
#include <array>
#include <string>

namespace ranger {

// JDK Pattern.NFCCharProperty matches a composed scalar or the longest
// canonical prefix of a grapheme that normalizes to a member of its set.
int canonicalLeafEnd(const icu::UnicodeString& value, int start, const icu::RegexPattern& predicate);
// Endpoints of matching canonical compositions, in increasing UTF-16 order.
// The following node can make JDK NFCCharProperty retry a shorter prefix.
struct CanonicalEnds { std::array<int,3> ends{}; int count = 0; };
CanonicalEnds canonicalLeafChoices(const icu::UnicodeString& value, int start, const icu::RegexPattern& predicate);
std::string canonicalPredicate(const icu::UnicodeString& setPattern);

} // namespace ranger
