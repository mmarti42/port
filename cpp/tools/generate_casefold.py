"""Export simple case folds from the project's pinned Java 17 character tables."""

import gzip
import json
import sys


with gzip.open(sys.argv[1], "rt", encoding="utf-8") as source:
    mappings = json.load(source)["caseMappings"]

with open(sys.argv[2], "w", encoding="ascii") as output:
    for codepoint, _, lower_upper in sorted(mappings):
        if codepoint != lower_upper:
            output.write(f"{{0x{codepoint:X}, 0x{lower_upper:X}}},\n")
