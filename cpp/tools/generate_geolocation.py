"""Embed the two unchanged Apache Ranger GeolocationFileStore resources."""
import json
import sys
from pathlib import Path

with open(sys.argv[1], "w", encoding="ascii") as output:
    for symbol, source in zip(("stockDotted", "stockNumeric"), sys.argv[2:]):
        data = Path(source).read_text(encoding="utf-8")
        output.write(f"constexpr const char* {symbol} = {json.dumps(data)};\n")
