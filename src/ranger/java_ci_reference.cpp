#include "ranger/java_ci_reference.hpp"

#include <unicode/utf16.h>
#include <algorithm>

namespace ranger {
namespace {

using Mode = JavaCIReference::Mode;

int unicodeFold(int cp) {
    static constexpr struct {int cp, folded;} table[]{
#include "ranger_casefold.inc"
    };
    const auto row = std::lower_bound(std::begin(table), std::end(table), cp,
                                      [](const auto& map, int value) { return map.cp < value; });
    return row != std::end(table) && row->cp == cp ? row->folded : cp;
}

int codePointAt(const icu::UnicodeString& value, int i) {
    const auto unit = value[i];
    return U16_IS_LEAD(unit) && i+1 < value.length() && U16_IS_TRAIL(value[i+1])
        ? U16_GET_SUPPLEMENTARY(unit, value[i+1]) : unit;
}

} // namespace

int javaReferenceFold(int cp, Mode mode) {
    if (mode == Mode::unicode) return unicodeFold(cp);
    if (mode == Mode::ascii && cp >= 'A' && cp <= 'Z') return cp+32;
    return cp;
}

int JavaCIReference::compare(const icu::UnicodeString& value, int start, int width, int pos, Mode mode) {
    const int n = value.length();
    if (mode == Mode::exact) return value.compare(start,width,value,pos,width) == 0 ? 1 : 0;
    // JDK measures the width in char units but advances each cursor by code point.
    int left = start, right = pos;
    for (int i = 0; i < width; ++i) {
        if (left >= n || right >= n) return -1;
        const int a = codePointAt(value,left), b = codePointAt(value,right);
        if (javaReferenceFold(a,mode) != javaReferenceFold(b,mode)) return 0;
        left += U16_LENGTH(a);
        right += U16_LENGTH(b);
    }
    return 1;
}

} // namespace ranger
