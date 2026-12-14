#pragma once

#include <unicode/unistr.h>

namespace ranger {

struct JavaCIReference {
    enum class Mode { exact, ascii, unicode };
    // Returns 1 for a match, 0 for a mismatch, and -1 for a JDK bounds exception.
    static int compare(const icu::UnicodeString& value, int start, int width, int pos, Mode mode);
};

int javaReferenceFold(int codePoint, JavaCIReference::Mode mode);

} // namespace ranger
