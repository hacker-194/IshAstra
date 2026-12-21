#!/usr/bin/env python3
import json
import sys
from pathlib import Path


def rewrap(path: Path) -> None:
    data = json.loads(path.read_text())
    if "keys" in data and isinstance(data["keys"], list):
        return
    wrapped = {"keys": list(data.values()) if isinstance(data, dict) else [data]}
    path.write_text(json.dumps(wrapped, indent=2) + "\n")


if __name__ == "__main__":
    for path in sys.argv[1:]:
        rewrap(Path(path))
