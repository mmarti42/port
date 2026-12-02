#pragma once

#include <unicode/regex.h>
#include <memory>
#include <string>
#include <vector>

namespace ranger {
std::shared_ptr<const icu::RegexPattern> javaCharacterPredicate(const std::string& javaAtom,
                                                               bool insensitive, bool unicodeCase,
                                                               bool unicodeClasses = false, bool comments = false);
bool javaPropertyStartsOnScalars(const std::string& name, bool negative);
int javaNamedCodePoint(const std::string& name);
std::vector<bool> javaWordBoundaries(const icu::UnicodeString& value, bool unicode);
} // namespace ranger
