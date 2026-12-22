#!/usr/bin/env python3
"""Enforce the named-module boundary; permit only audited third-party ABI bridges."""
from __future__ import annotations

import hashlib
from pathlib import Path
import sys

# Canonical ai-for-modern-cpp MOD-007/008 allow isolated/documented third-party
# ABI and textual compatibility boundaries, NOT ordinary internal production
# headers (MOD-001/009). These exact Boost.Asio explicit-instantiation bridges
# must be included in the global module fragment under GCC 16. The definitions
# are in ordinary TUs asio_service_ids.cpp and asio_thread_context.cpp; importing
# them attaches the third-party linkage differently. They contain only
# declarations in the third-party namespace and no domain logic.
# Pin their audited bytes: any edit or additional header requires real review.
APPROVED = {
    "src/gateway/asio_service_ids_extern.hpp":
        "12bdf7dde4bcae41b401c270498c49c1a9584c2dd0107ce0e8863328c0c8381a",
    "src/gateway/asio_thread_context_extern.hpp":
        "16c729105eda5bbb655a3f86911ea0d6e19ba62b804609f5be10aaac0659cb58",
}


def violations(root: Path) -> list[str]:
    failures: list[str] = []
    for scope in ("src", "sdk/cpp"):
        source = root / scope
        if not source.is_dir() or source.is_symlink() or (scope == "sdk/cpp" and (root / "sdk").is_symlink()):
            failures.append(f"missing or unsafe source root: {scope}")
            continue
        for path in source.rglob("*"):
            if path.is_symlink():
                failures.append(f"symlink in source root: {path.relative_to(root)}")
                continue
            if not path.is_file() or path.suffix.lower() not in {".h", ".hpp", ".hh", ".hxx", ".h++"}:
                continue
            relative = path.relative_to(root).as_posix()
            approved_hash = APPROVED.get(relative)
            if approved_hash is None:
                failures.append(f"unapproved project header: {relative}")
            elif hashlib.sha256(path.read_bytes()).hexdigest() != approved_hash:
                failures.append(f"audited ABI bridge changed without review: {relative}")
    return sorted(failures)


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent
    failures = violations(root)
    if failures:
        for failure in failures:
            print(f"header boundary: {failure}", file=sys.stderr)
        sys.exit(1)
    print("header boundary: named modules and exact approved Asio ABI bridges verified")
