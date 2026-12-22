#!/usr/bin/env python3
"""Checks the database migrations inside a controller package before release.

SQLx keeps the SHA-384 of every migration it has applied and stops the
controller at start when the program holds another one, so a single changed
byte (a line ending is enough) makes a package unusable on every installed
appliance. The programs hold the checksums themselves, so this looks at the
package that would be released, not at the source it should have come from:

  - every migration in migrations.sha384, the ones already released, is in it
    unchanged;
  - every migration of the source tree is in it as it is there, and nothing
    released is missing from the tree;
  - each --released package holds the released ones up to its own version, so
    an appliance that runs it can take the new one.

  check-migrations.py NEW.deb [--released OLD.deb ...] [--schema N]
  check-migrations.py --record RELEASED.deb    adds what it released to the list
"""
import argparse
import hashlib
import io
from pathlib import Path
import re
import sys
import tarfile

HERE = Path(__file__).resolve().parent
LIST = HERE / "migrations.sha384"
TREE = HERE.parents[1] / "crates/zt-controller/migrations"
PROGRAM = "./usr/bin/zt-controller"


class Problem(Exception):
    """What is wrong with a package, for the person who releases it."""


def program(deb):
    """The controller inside a Debian package (read without dpkg)."""
    data = Path(deb).read_bytes()
    if data[:8] != b"!<arch>\n":
        raise Problem(f"{deb} is not a Debian package")
    at = 8
    while at + 60 <= len(data):
        name = data[at:at + 16].decode("ascii").strip().rstrip("/")
        size = int(data[at + 48:at + 58])
        if name.startswith("data.tar"):
            with tarfile.open(fileobj=io.BytesIO(data[at + 60:at + 60 + size])) as files:
                try:
                    return files.extractfile(PROGRAM).read()
                except KeyError:
                    break
        at += 60 + size + size % 2
    raise Problem(f"{deb} holds no {PROGRAM[1:]}")


def released(path=LIST):
    """The checksums of the migrations already released, by version."""
    out = {}
    for line in Path(path).read_text(encoding="ascii").splitlines():
        if line and not line.startswith("#"):
            version, digest = line.split()
            if version in out or not re.fullmatch(r"[0-9]{4} [0-9a-f]{96}", line):
                raise Problem(f"{path}: cannot read {line!r}")
            out[version] = digest
    return out


def tree(path=TREE):
    """The migrations of the source tree, by version."""
    return {f.name[:4]: f.read_bytes() for f in sorted(Path(path).glob("*.sql"))}


def digest(sql):
    return hashlib.sha384(sql).hexdigest()


def holds(binary, checksum):
    return bytes.fromhex(checksum) in binary


def check(new, sources, known, old=()):
    """What is wrong with program `new`, as lines. `old`: (name, program) of
    packages already released."""
    wrong = []
    for version, checksum in known.items():
        if version not in sources:
            wrong.append(f"{version} was released and is no longer in the source")
        elif digest(sources[version]) != checksum:
            wrong.append(f"{version} in the source is not what was released")
        if not holds(new, checksum):
            wrong.append(f"{version} in this package is not what was released: "
                         "installed controllers would not start")
    for version, sql in sources.items():
        if version not in known and not holds(new, digest(sql)):
            wrong.append(f"{version} in this package is not the one in the source")
    for name, binary in old:
        theirs = [v for v, c in known.items() if holds(binary, c)]
        for version in known:
            if version not in theirs and version <= max(theirs, default="9999"):
                wrong.append(f"{version} in {name} is not the one on the list: "
                             "an appliance installed with it cannot take this package")
        for version, sql in sources.items():
            if version not in known and holds(binary, digest(sql)):
                wrong.append(f"{version} was released in {name} and is not on the list (--record)")
    return wrong


def record(binary, sources, known):
    """The list with what a released program holds added."""
    out = dict(known)
    for version, sql in sources.items():
        if holds(binary, digest(sql)):
            out.setdefault(version, digest(sql))
    return out


def write(known, path=LIST):
    head = [line for line in Path(path).read_text(encoding="ascii").splitlines() if line.startswith("#")]
    lines = head + [f"{v} {c}" for v, c in sorted(known.items())]
    Path(path).write_bytes(("\n".join(lines) + "\n").encode("ascii"))


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    cli.add_argument("deb", type=Path)
    cli.add_argument("--released", type=Path, nargs="+", default=[], help="Packages already released")
    cli.add_argument("--schema", type=int, help="The database version the release is signed with")
    cli.add_argument("--record", action="store_true", help="Add the migrations of this released package to the list")
    args = cli.parse_args(argv)
    try:
        new, sources, known = program(args.deb), tree(), released()
        wrong = check(new, sources, known, [(p.name, program(p)) for p in args.released])
        schema = int(max(sources))
        if args.schema not in (None, schema):
            wrong.append(f"the package ends on database version {schema}, not {args.schema}")
        if wrong:
            raise Problem("\n".join(wrong))
    except (Problem, OSError) as e:
        print(f"{args.deb}: do not release\n{e}", file=sys.stderr)
        return 1
    if args.record:
        write(record(new, sources, known))
    added = sorted(set(sources) - set(known))
    print(f"migrations ok: {len(known)} released ones unchanged, "
          f"{len(added)} new{' (' + ', '.join(added) + ')' if added else ''}, database version {schema}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
