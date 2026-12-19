"""Offline release builder. Provide an Ed25519 private key via an offline key file."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess as sp
import time


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("deb", type=Path)
    cli.add_argument("destination", type=Path)
    cli.add_argument("--channel", choices=["lab", "pilot", "stable"], required=True)
    cli.add_argument("--sequence", type=int, required=True)
    cli.add_argument("--schema", type=int, required=True)
    cli.add_argument("--key", type=Path, required=True)
    cli.add_argument("--days", type=int, default=7)
    cli.add_argument("--standby-safe", action="store_true", help="Reviewed for a fenced same-schema rolling update")
    args = cli.parse_args()
    if not (1 <= args.days <= 30 and args.sequence > 0 and args.schema > 0):
        cli.error("Invalid sequence, schema or lifetime")
    if args.key.stat().st_mode & 0o077:
        cli.error("Signing key must be private")
    folder = args.destination / args.channel
    folder.mkdir(parents=True, exist_ok=False)
    deb = folder / "controller.deb"
    shutil.copyfile(args.deb, deb)

    def field(name):
        return sp.check_output(["dpkg-deb", "-f", deb, name], text=True).strip()

    if field("Package") != "zentrust-controller":
        cli.error("Expected the controller Debian package")
    with deb.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    metadata = folder / "release.json"
    metadata.write_text(json.dumps(dict(channel=args.channel, sequence=args.sequence,
        product=field("Package"), arch=field("Architecture"), standby_safe=args.standby_safe,
        schema=args.schema, version=field("Version"), sha256=digest,
        expires=int(time.time())+args.days*86400), sort_keys=True))
    sp.run(["openssl", "pkeyutl", "-sign", "-inkey", args.key, "-rawin",
            "-in", metadata, "-out", folder / "release.sig"], check=True)


if __name__ == "__main__":
    main()
