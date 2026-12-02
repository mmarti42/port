"""Convert the pinned java.util.TimeZone raw offsets to a sorted native table."""
import json
import sys
from pathlib import Path

zones = {}
for line in Path(sys.argv[1]).read_text(encoding="ascii").splitlines():
    seconds, *names = line.split()
    for name in names:
        zones[name] = int(seconds)
with open(sys.argv[2], "w", encoding="ascii") as output:
    for name, seconds in sorted(zones.items()):
        output.write("{" + json.dumps(name) + ", " + str(seconds) + "},\n")
