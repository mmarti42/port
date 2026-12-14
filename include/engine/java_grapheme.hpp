#pragma once

#include <unicode/unistr.h>

namespace ranger {
// Absolute UTF-16 end of a JDK 17 extended grapheme cluster starting at
// the supplied offset. An offset on a low surrogate starts a separate cluster.
int javaGraphemeAt(const icu::UnicodeString& value, int start);
}
