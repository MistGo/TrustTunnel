#!/usr/bin/env python3

"""
This script intended to collect all the changes between the specific versions.

Usage:
    extract_changelog.py [v]X [[v]Y]

`X` is the oldest version number from which the records start (the changes
from `X` itself are not included).
`Y` is the latest version number on which the records end (the changes
from `Y` itself are not included).
In case `Y` is omitted, the script collects all the records until the latest version.
`v` before the version number is optional, that is, `v1.1.1` is the same as `1.1.1`.
"""

import re
import sys


def parse_version(s: str):
    s = s.strip().removeprefix('v')
    match = re.match(r'^(\d+(?:\.\d+)*)', s)
    if match is None:
        raise ValueError(f'invalid version: {s!r}')
    return tuple(map(int, match.group(1).split('.')))


def parse_heading(line: str):
    """Return a version tuple for a version heading, or None for other headings."""
    match = re.match(r'^##\s+\[?(?:v)?(\d+(?:\.\d+)*)', line)
    if match is None:
        return None
    return parse_version(match.group(1))


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__.strip(), file=sys.stderr)
        return 2

    oldest_version = parse_version(sys.argv[1])
    latest_version = (
        parse_version(sys.argv[2]) if len(sys.argv) > 2 else None
    )

    output = []
    recording = False
    with open('CHANGELOG.md', 'r', encoding='UTF-8') as file:
        for line in map(str.rstrip, file):
            if line.startswith('## '):
                found_version = parse_heading(line)
                if found_version is None:
                    # Headings such as [Unreleased] are not version sections.
                    recording = False
                    continue
                recording = oldest_version < found_version and (
                    latest_version is None or found_version <= latest_version
                )
            elif recording and len(line) > 0:
                output.append(line)

    print('\n'.join(output))
    return 0


if __name__ == '__main__':
    sys.exit(main())
