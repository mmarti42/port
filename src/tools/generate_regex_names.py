"""Export java.lang.Character.codePointOf names and algorithmic blocks."""
import gzip
import json
import sys

with gzip.open(sys.argv[1], "rt", encoding="utf-8") as source:
    data = json.load(source)
with open(sys.argv[2], "w", encoding="ascii") as output:
    output.write("constexpr struct {const char* name; int cp;} jdkNames[]{\n")
    for name, cp in sorted(data["names"].items()):
        output.write("{%s,%d},\n" % (json.dumps(name), cp))
    output.write("};\nconstexpr struct {const char* name; int lo; int hi;} jdkNamedRanges[]{\n")
    for name, ranges in sorted(data["byBlock"].items()):
        for start, end in zip(ranges[::2], ranges[1::2]):
            output.write("{%s,%d,%d},\n" % (json.dumps(name), start, end))
    output.write("};\n")
