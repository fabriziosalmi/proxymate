#!/usr/bin/env python3
"""CITATION.cff names the version in the Xcode project and the day of its
docs/release-notes.md section.

GitHub's "Cite this repository" reads the file, and the tagged tree is what people
cite, so run this while preparing the release, before the tag.

    python3 scripts/sync_citation.py           rewrite the two lines
    python3 scripts/sync_citation.py --check   fail if they are behind
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def only(name, pattern, root):
    """The one value a file states for a pattern, however many times it says it."""
    found = sorted(set(re.findall(pattern, (root / name).read_text(encoding="utf-8"), re.M)))
    if len(found) != 1:
        raise ValueError(f"{name}: expected one value for {pattern}, found {found}")
    return found[0]


def release(root):
    """The current version and the day it was released."""
    version = only("proxymate.xcodeproj/project.pbxproj", r"MARKETING_VERSION = (.*);$", root)
    day = only("docs/release-notes.md", rf"^## {re.escape(version)}\b(?!\.).*\n\n\*Released (\d{{4}}-\d{{2}}-\d{{2}})\*$", root)
    return {"version": version, "date-released": day}


def main(argv, root=ROOT):
    path = root / "CITATION.cff"
    try:
        expected = release(root)
        cited = {field: only("CITATION.cff", rf'^{field}: "(.*)"$', root) for field in expected}
    except ValueError as error:
        print(error, file=sys.stderr)
        return 1
    behind = [field for field in expected if cited[field] != expected[field]]
    if "--check" in argv:
        for field in behind:
            print(f"CITATION.cff: {field} is {cited[field]}, expected {expected[field]}", file=sys.stderr)
        if behind:
            print("Run: python3 scripts/sync_citation.py", file=sys.stderr)
            return 1
    else:
        text = path.read_text(encoding="utf-8")
        for field in behind:
            text = re.sub(rf'(?m)^{field}: ".*"$', f'{field}: "{expected[field]}"', text)
        path.write_text(text, encoding="utf-8")
    print(f"CITATION.cff names {expected['version']}, released {expected['date-released']}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
