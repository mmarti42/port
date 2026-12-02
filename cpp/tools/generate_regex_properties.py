"""Export java.util.regex.Pattern character classes from the pinned JDK 17 tables."""
import gzip
import json
import sys

with gzip.open(sys.argv[1], "rt", encoding="utf-8") as source:
    data = json.load(source)
with gzip.open(sys.argv[3], "rt", encoding="utf-8") as source:
    graphemes = json.load(source)["sets"]

def grapheme_set(*names):
    parts = []
    for name in names:
        ranges = graphemes[name]
        for start, end in zip(ranges[::2], ranges[1::2]):
            parts.append(r"\x{%x}" % start)
            if start != end:
                parts.append(r"-\x{%x}" % end)
    return "[" + "".join(parts) + "]"

def grapheme_atom():
    # JDK17 Pattern.XGrapheme. GB11 retains EP across spacing marks, and
    # prepending to a cluster clears the initial pictographic state.
    l, v, t = (grapheme_set(key) for key in ("L", "V", "T"))
    hangul = l + "*(?:" + grapheme_set("LV") + v + "*" + t + "*|" + grapheme_set("LVT") + t + "*|" + v + "+" + t + "*)|" + l + "+|" + t + "+"
    ri = grapheme_set("RI")
    controls = grapheme_set("CONTROL", "CR", "LF")
    glue = grapheme_set("EXTEND", "SPACINGMARK", "ZWJ")
    ordinary = "(?:" + hangul + "|" + ri + ri + "?|[^" + controls + "])" + glue + "*"
    pict = grapheme_set("EXTENDED_PICTOGRAPHIC")
    pict_cluster = pict + "(?:" + grapheme_set("EXTEND", "SPACINGMARK") + "|" + grapheme_set("ZWJ") + pict + "?)*"
    return r"(?>\r\n|" + controls + "|" + grapheme_set("PREPEND") + "+(?:" + ordinary + ")?|" + pict_cluster + "|" + ordinary + ")"

sets = data["sets"]
aliases = data["aliases"]
unique = {}
keys = {}
for name, ranges in sets.items():
    pairs = tuple(ranges)
    if pairs not in unique:
        unique[pairs] = len(unique)
    keys[name] = unique[pairs]
for alias, target in aliases.items():
    if target in keys:
        keys[alias] = keys[target]

with open(sys.argv[2], "w", encoding="ascii") as output:
    output.write('constexpr const char* jdkGrapheme = R"gr(' + grapheme_atom() + ')gr";\n')
    output.write("constexpr const char* const regexSets[]{\n")
    for ranges in unique:
        parts = []
        for start, end in zip(ranges[::2], ranges[1::2]):
            parts.append(r"\x{%x}" % start)
            if start != end:
                parts.append(r"-\x{%x}" % end)
        output.write('R"([' + ("".join(parts) or r"\u0000&&[^\u0000]") + '])",\n')
    output.write("};\nconstexpr struct {std::string_view name; size_t index;} regexProperties[]{\n")
    for name in sorted(keys):
        output.write("{%s,%d},\n" % (json.dumps(name), keys[name]))
    output.write("};\n")
    output.write("constexpr struct {int cp, upper, folded;} jdkSimpleCase[]{\n")
    for cp, upper, folded in sorted(data["caseMappings"]):
        output.write("{%d,%d,%d},\n" % (cp, upper, folded))
    output.write("};\n")
    for key, name in (("p:LD", "lettersDigits"), ("p:Mn", "nonspacingMarks"), ("u:WORD", "unicodeWords")):
        output.write("constexpr struct {int lo, hi;} %s[]{\n" % name)
        ranges = sets[key]
        for lo, hi in zip(ranges[::2], ranges[1::2]):
            output.write("{%d,%d},\n" % (lo, hi))
        output.write("};\n")
