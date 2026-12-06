#!/usr/bin/env python3
"""Standing contract: keywordpro must be Unbrowse-only (no DataForSEO HTTP client or credentials)."""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]

REQUIRED_FILES = [
    REPO / "src" / "lib" / "research" / "clients" / "unbrowseSign.ts",
    REPO / "src" / "lib" / "research" / "clients" / "unbrowse.ts",
]

FORBIDDEN_PATHS = [
    REPO / "src" / "lib" / "research" / "clients" / "dataforseo.ts",
]

FORBIDDEN_RX = re.compile(
    r"api\.dataforseo\.com|sandbox\.dataforseo\.com|"
    r"\bDATAFORSEO_LOGIN\b|\bDATAFORSEO_PASSWORD\b|"
    r"clients/dataforseo",
)


def main() -> int:
    errors: list[str] = []
    for req in REQUIRED_FILES:
        if not req.is_file():
            errors.append(f"MISSING required file: {req.relative_to(REPO)}")
    for path in FORBIDDEN_PATHS:
        if path.exists():
            errors.append(f"FORBIDDEN legacy file still exists: {path.relative_to(REPO)}")

    targets = [REPO / ".env.example"] + sorted(
        p for p in (REPO / "src").rglob("*")
        if p.is_file() and p.suffix in (".ts", ".tsx", ".js", ".mjs")
    )
    for p in targets:
        if not p.is_file():
            continue
        rel = p.relative_to(REPO).as_posix()
        txt = p.read_text(encoding="utf-8", errors="ignore")
        for m in FORBIDDEN_RX.finditer(txt):
            ln = txt.count("\n", 0, m.start()) + 1
            errors.append(f"FORBIDDEN token {m.group(0)!r} in {rel}:{ln}")
            if len(errors) > 40:
                break

    if errors:
        print(f"FAIL: keywordpro unbrowse-only check found {len(errors)} issue(s):")
        for e in errors[:40]:
            print(f"  - {e}")
        return 1

    print(
        f"PASS: keywordpro is Unbrowse-only "
        f"(dataforseo.ts removed, {len(targets)} files scanned, zero DataForSEO API endpoints/env vars)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
