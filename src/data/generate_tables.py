"""Build the native headers from the pinned JDK 17 data next to this script."""

import argparse
import gzip
import json
from pathlib import Path
import shutil


DATA = Path(__file__).resolve().parent
UNICODE = DATA / "unicode"


def load_unicode(name):
    with gzip.open(UNICODE / name, "rt", encoding="utf-8") as source:
        return json.load(source)


def pairs(ranges):
    return zip(ranges[::2], ranges[1::2])


def write_casefold(output, mappings):
    for codepoint, _, lower_upper in sorted(mappings):
        if codepoint != lower_upper:
            output.write(f"{{0x{codepoint:X}, 0x{lower_upper:X}}},\n")


def write_canonical(output, canonical, classes):
    output.write("constexpr int joins[]{" + ",".join(map(str, canonical["joins"])) + "};\n")
    all_ranges = []
    for index, name in enumerate(canonical["classes"]):
        all_ranges.extend((lo, hi, index) for lo, hi in pairs(classes[name]))
    output.write("constexpr struct {int lo, hi, kind;} graphemeClasses[]{\n")
    for span in sorted(all_ranges):
        output.write("{%d,%d,%d},\n" % span)
    output.write("};\nconstexpr struct {std::array<int,4> text; int cp;} compositions[]{\n")
    if canonical["maxLength"] > 4:
        raise ValueError("JDK composition no longer fits in std::array<int,4>")
    for text, cp in sorted(canonical["sequences"].items()):
        key = list(map(ord, text)) + [-1] * (4 - len(text))
        output.write("{{%s},%d},\n" % (",".join(map(str, key)), cp))
    output.write("};\n")


def write_names(output, data):
    output.write("constexpr struct {const char* name; int cp;} jdkNames[]{\n")
    for name, cp in sorted(data["names"].items()):
        output.write("{%s,%d},\n" % (json.dumps(name), cp))
    output.write("};\nconstexpr struct {const char* name; int lo; int hi;} jdkNamedRanges[]{\n")
    for name, ranges in sorted(data["byBlock"].items()):
        for start, end in pairs(ranges):
            output.write("{%s,%d,%d},\n" % (json.dumps(name), start, end))
    output.write("};\n")


def regex_ranges(ranges):
    parts = []
    for start, end in pairs(ranges):
        parts.append(r"\x{%x}" % start)
        if start != end:
            parts.append(r"-\x{%x}" % end)
    return "".join(parts)


def grapheme_atom(graphemes):
    def group(*names):
        return "[" + "".join(regex_ranges(graphemes[name]) for name in names) + "]"

    # JDK17 Pattern.XGrapheme. GB11 retains EP across spacing marks, and
    # prepending to a cluster clears the initial pictographic state.
    leading, vowel, trailing = (group(key) for key in ("L", "V", "T"))
    hangul = (f"{leading}*(?:{group('LV')}{vowel}*{trailing}*|{group('LVT')}{trailing}*|"
              f"{vowel}+{trailing}*)|{leading}+|{trailing}+")
    ri = group("RI")
    controls = group("CONTROL", "CR", "LF")
    glue = group("EXTEND", "SPACINGMARK", "ZWJ")
    ordinary = f"(?:{hangul}|{ri}{ri}?|[^{controls}]){glue}*"
    pict = group("EXTENDED_PICTOGRAPHIC")
    pict_cluster = f"{pict}(?:{group('EXTEND', 'SPACINGMARK')}|{group('ZWJ')}{pict}?)*"
    return rf"(?>\r\n|{controls}|{group('PREPEND')}+(?:{ordinary})?|{pict_cluster}|{ordinary})"


def write_properties(output, data, graphemes):
    sets = data["sets"]
    unique = {}
    keys = {}
    for name, ranges in sets.items():
        keys[name] = unique.setdefault(tuple(ranges), len(unique))
    for alias, target in data["aliases"].items():
        if target in keys:
            keys[alias] = keys[target]

    output.write('constexpr const char* jdkGrapheme = R"gr(' + grapheme_atom(graphemes) + ')gr";\n')
    output.write("constexpr const char* const regexSets[]{\n")
    for ranges in unique:
        pattern = regex_ranges(ranges) or r"\u0000&&[^\u0000]"
        output.write('R"([' + pattern + '])",\n')
    output.write("};\nconstexpr struct {std::string_view name; size_t index;} regexProperties[]{\n")
    for name in sorted(keys):
        output.write("{%s,%d},\n" % (json.dumps(name), keys[name]))
    output.write("};\nconstexpr struct {int cp, upper, folded;} jdkSimpleCase[]{\n")
    for cp, upper, folded in sorted(data["caseMappings"]):
        output.write("{%d,%d,%d},\n" % (cp, upper, folded))
    output.write("};\n")
    for key, name in (("p:LD", "lettersDigits"), ("p:Mn", "nonspacingMarks"), ("u:WORD", "unicodeWords")):
        output.write("constexpr struct {int lo, hi;} %s[]{\n" % name)
        for lo, hi in pairs(sets[key]):
            output.write("{%d,%d},\n" % (lo, hi))
        output.write("};\n")


def write_zone_offsets(output):
    zones = {}
    for line in (DATA / "tzdb/jdk17-raw-offsets.txt").read_text(encoding="ascii").splitlines():
        seconds, *names = line.split()
        for name in names:
            zones[name] = int(seconds)
    for name, seconds in sorted(zones.items()):
        output.write("{" + json.dumps(name) + ", " + str(seconds) + "},\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output_dir", type=Path)
    directory = parser.parse_args().output_dir
    directory.mkdir(parents=True, exist_ok=True)

    def header(name):
        return (directory / f"ranger_{name}.inc").open("w", encoding="ascii", newline="\n")

    data = load_unicode("unicode17.json.gz")
    graphemes = load_unicode("grapheme17.json.gz")["sets"]
    with header("casefold") as output:
        write_casefold(output, data["caseMappings"])
    with header("regex_properties") as output:
        write_properties(output, data, graphemes)
    with header("regex_canonical") as output:
        write_canonical(output, load_unicode("canonical17.json.gz"), graphemes)
    with header("regex_names") as output:
        write_names(output, load_unicode("unicode17_names.json.gz"))
    with header("zone_offsets") as output:
        write_zone_offsets(output)
    for name in ("lowercase", "namecase"):
        with gzip.open(UNICODE / f"jdk17-{name}.inc.gz", "rb") as source:
            with (directory / f"ranger_{name}.inc").open("wb") as output:
                shutil.copyfileobj(source, output)


if __name__ == "__main__":
    main()
