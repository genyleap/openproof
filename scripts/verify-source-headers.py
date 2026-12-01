#!/usr/bin/env python3
"""Check the canonical file-level Doxygen header on tracked core C++ sources."""

from datetime import datetime
from pathlib import Path
import re
import subprocess
import sys


def main():
    root = Path(__file__).resolve().parents[1]
    paths = subprocess.check_output(
        ["git", "ls-files", "-z", "src", "apps"], cwd=root
    ).decode("utf-8").split("\0")
    files = [p for p in paths if Path(p).suffix in {".cpp", ".cppm", ".hpp"}]
    failures = []
    fields = ("file", "brief", "details", "author", "since", "copyright", "license")
    for name in files:
        text = (root / name).read_text(encoding="utf-8")
        match = re.match(r"/\*!\n([\s\S]*?)\n \*/\n", text)
        if not match:
            failures.append(f"{name}: missing leading Doxygen block")
            continue
        header = match.group(1)
        values = {}
        for field in fields:
            matches = re.findall(rf"^ \* @{field}(?:[ \t]+(.*))?$", header, re.M)
            if len(matches) != 1:
                failures.append(f"{name}: expected exactly one @{field}")
            elif field != "details" and not matches[0].strip():
                failures.append(f"{name}: empty @{field}")
            else:
                values[field] = matches[0].strip()
        if values.get("file") != name:
            failures.append(f"{name}: @file must match the repository-relative path")
        if values.get("author") != "Kambiz Asadzadeh":
            failures.append(f"{name}: incorrect project author")
        if values.get("copyright") != "Copyright (c) 2026 Genyleap.":
            failures.append(f"{name}: incorrect copyright notice")
        if values.get("license") != "See LICENSE in repository root (MIT).":
            failures.append(f"{name}: incorrect license notice")
        if not re.search(r"^ \* @details\n \* \S", header, re.M):
            failures.append(f"{name}: missing details text")
        try:
            datetime.strptime(values.get("since", ""), "%d %b %Y")
        except ValueError:
            failures.append(f"{name}: invalid @since date")
    if not files:
        failures.append("No core C++ sources found")
    if failures:
        print("\n".join(failures), file=sys.stderr)
        return 1
    print(f"PASS: {len(files)} core C++ source headers")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
