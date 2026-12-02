"""Export canonical compositions and first-grapheme joins measured on JDK 17."""
import gzip
import json
import sys

with gzip.open(sys.argv[1], "rt", encoding="utf-8") as source:
    canonical = json.load(source)
with gzip.open(sys.argv[2], "rt", encoding="utf-8") as source:
    classes = json.load(source)["sets"]

with open(sys.argv[3], "w", encoding="ascii") as output:
    output.write("constexpr int joins[]{" + ",".join(map(str, canonical["joins"])) + "};\n")
    all_ranges = []
    for index, name in enumerate(canonical["classes"]):
        ranges = classes[name]
        all_ranges.extend((lo, hi, index) for lo, hi in zip(ranges[::2], ranges[1::2]))
    output.write("constexpr struct {int lo, hi, kind;} graphemeClasses[]{\n")
    for span in sorted(all_ranges):
        output.write("{%d,%d,%d},\n" % span)
    output.write("};\nconstexpr struct {std::array<int,4> text; int cp;} compositions[]{\n")
    assert canonical["maxLength"] <= 4
    for text, cp in sorted(canonical["sequences"].items()):
        key = list(map(ord, text)) + [-1] * (4-len(text))
        output.write("{{%s},%d},\n" % (",".join(map(str,key)), cp))
    output.write("};\n")
