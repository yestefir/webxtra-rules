"""Validate a release tag against published stable and hot rules versions."""
import json
import re
import sys


def parse_tag(tag):
    match = re.fullmatch(r"v([1-9][0-9]*)(?:\.([1-9][0-9]*))?", tag)
    if not match:
        return None
    major, revision = (int(part) if part else 0 for part in match.groups())
    if max(major, revision) >= 1 << 64:
        return None
    return major, revision


def validate(tag, releases):
    target = parse_tag(tag)
    if target is None:
        raise ValueError("tag must be vN or vN.R with positive integer components")
    published = []
    for release in releases:
        version = parse_tag(release["tag_name"])
        if version and not release["draft"] and release["prerelease"] == bool(version[1]):
            published.append(version)
    latest_stable = max((major for major, revision in published if not revision), default=0)
    major, revision = target
    if not revision:
        if major <= latest_stable:
            raise ValueError(f"stable tag must be greater than v{latest_stable}")
        return "stable"
    if major != latest_stable:
        raise ValueError(f"hot tags must extend the current stable release v{latest_stable}")
    latest_revision = max((patch for base, patch in published if base == major), default=0)
    if revision != latest_revision + 1:
        raise ValueError(f"next hot tag must be v{major}.{latest_revision + 1}")
    return "hot"


if __name__ == "__main__":
    try:
        pages = json.load(sys.stdin)
        print(validate(sys.argv[1], (release for page in pages for release in page)))
    except ValueError as error:
        sys.exit(str(error))
