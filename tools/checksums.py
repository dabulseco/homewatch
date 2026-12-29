"""
checksums.py - Check that your copy of HomeWatch matches the published one.

WHAT A CHECKSUM IS
------------------
A checksum is a fingerprint of a file: a long code worked out from every
byte in it. Change one character of the file and the code changes
completely. The file SHA256SUMS lists the fingerprint of every file in
HomeWatch as it was published. This tool works out the fingerprints of
YOUR copy and compares.

HOW TO RUN IT (from the HomeWatch folder; works on Mac, Windows and Linux)
--------------------------------------------------------------------------
    python3 tools/checksums.py            # check your copy

It prints "OK" for a copy that matches, or names each file that differs.

WHAT THIS CAN AND CANNOT PROVE
------------------------------
It catches a damaged download, and files changed by accident. By itself
it cannot catch a copy that someone altered ON PURPOSE, because they
could alter SHA256SUMS (or this tool) to match. To guard against that,
compare the checksum of the release you downloaded with the one printed
in the book and on the book's website: two places an impostor would
both have to change. SECURITY.md explains how.

FOR THE MAINTAINER
------------------
    python3 tools/checksums.py --write    # rewrite SHA256SUMS before a release

This uses only Python's built-in standard library.
"""

import argparse
import hashlib
import subprocess
import sys
from pathlib import Path

# The HomeWatch folder (one level above this file), and the list inside it.
PROJECT_FOLDER = Path(__file__).resolve().parent.parent
LIST_FILE = PROJECT_FOLDER / "SHA256SUMS"


def fingerprint(path: Path) -> str:
    """Work out the SHA-256 checksum of one file, as 64 letters and digits."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_list() -> dict:
    """
    Read SHA256SUMS into a dictionary of {file name: checksum}.
    Each line looks like:   <checksum>  <file name>
    """
    published = {}
    for line in LIST_FILE.read_text(encoding="utf-8").splitlines():
        if line.strip():
            checksum, name = line.split(maxsplit=1)
            published[name.strip().lstrip("*")] = checksum.lower()
    return published


def check() -> int:
    """Compare every listed file with its published checksum. Returns the number of problems."""
    if not LIST_FILE.exists():
        print("SHA256SUMS is missing, so this copy cannot be checked.")
        return 1
    published = read_list()
    problems = 0
    for name, checksum in sorted(published.items()):
        path = PROJECT_FOLDER / name
        if not path.is_file():
            print(f"MISSING    {name}")
            problems += 1
        elif fingerprint(path) != checksum:
            print(f"DIFFERENT  {name}")
            problems += 1

    # A program file that is NOT on the list is worth knowing about too:
    # in the tools themselves, and in the two folders beside them (this
    # folder and the self-checks), since those are run as programs as well.
    for folder in ("homewatch", "tools", "tests"):
        for path in sorted((PROJECT_FOLDER / folder).glob("*.py")):
            name = path.relative_to(PROJECT_FOLDER).as_posix()
            if name not in published:
                print(f"NOT LISTED {name}")
                problems += 1

    if problems:
        print(f"\n{problems} file(s) do not match the published list. If you did not change them yourself, "
              "download HomeWatch again from the official repository.")
    else:
        print(f"OK: all {len(published)} files match SHA256SUMS.")
    return problems


def write() -> None:
    """
    Rewrite SHA256SUMS from the files Git tracks (maintainer only).
    The fixed command below asks Git for its list of files; nothing typed
    by a person is passed to it.
    """
    listed = subprocess.run(["git", "ls-files"], cwd=PROJECT_FOLDER, capture_output=True,
                            text=True, check=True).stdout.splitlines()
    names = sorted(name for name in listed if name != LIST_FILE.name and (PROJECT_FOLDER / name).is_file())
    lines = [f"{fingerprint(PROJECT_FOLDER / name)}  {name}" for name in names]
    # newline="\n": the same file on every system, whatever its own habit.
    with open(LIST_FILE, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(lines) + "\n")
    print(f"Wrote {len(lines)} checksums to {LIST_FILE.name}.")


def main() -> None:
    """Read the command-line options and run."""
    parser = argparse.ArgumentParser(description="Check this copy of HomeWatch against its published checksums.")
    parser.add_argument("--write", action="store_true", help="Maintainer: rewrite SHA256SUMS from the tracked files.")
    options = parser.parse_args()
    if options.write:
        write()
    else:
        sys.exit(1 if check() else 0)


if __name__ == "__main__":
    main()
