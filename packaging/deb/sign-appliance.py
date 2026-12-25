"""Offline release builder. Provide an Ed25519 private key via an offline key file."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess as sp
import sys
import time


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("deb", type=Path)
    cli.add_argument("destination", type=Path)
    cli.add_argument("--channel", choices=["lab", "pilot", "stable"], required=True)
    cli.add_argument("--sequence", type=int, required=True)
    cli.add_argument("--schema", type=int, required=True, help="Database version the package runs on")
    cli.add_argument("--schema-from", type=int, help="Only for a release that upgrades the database: the one version it starts from")
    cli.add_argument("--key", type=Path, required=True)
    cli.add_argument("--days", type=int, default=7)
    cli.add_argument("--standby-safe", action="store_true", help="Reviewed for a fenced same-schema rolling update")
    cli.add_argument("--ubuntu", choices=["26.04"], help="Sign an approved Ubuntu package")
    cli.add_argument("--ubuntu-sha256", help="Digest from the authenticated Ubuntu package index")
    args = cli.parse_args()
    if bool(args.ubuntu) != bool(args.ubuntu_sha256) or (args.ubuntu and args.standby_safe):
        cli.error("Ubuntu packages require a trusted SHA-256 and standalone maintenance")
    if args.schema_from is not None and (args.ubuntu or args.standby_safe or not 0 < args.schema_from < args.schema):
        cli.error("A database upgrade is a standalone controller release that starts from an older schema")
    if not (1 <= args.days <= 30 and args.sequence > 0 and args.schema > 0):
        cli.error("Invalid sequence, schema or lifetime")
    if args.key.stat().st_mode & 0o077:
        cli.error("Signing key must be private")
    folder = args.destination / args.channel
    folder.mkdir(parents=True, exist_ok=False)
    deb = folder / ("package.deb" if args.ubuntu else "controller.deb")
    shutil.copyfile(args.deb, deb)

    def field(name):
        return sp.check_output(["dpkg-deb", "-f", deb, name], text=True).strip()

    package = field("Package")
    if args.ubuntu:
        if package not in ("wget", "patch", "xxd") or field("Architecture") != "amd64":
            cli.error("Unsupported Ubuntu package")
    elif package != "zentrust-controller":
        cli.error("Expected the controller Debian package")
    elif sp.run([sys.executable, Path(__file__).with_name("check-migrations.py"), deb,
                 "--schema", str(args.schema)]).returncode:
        shutil.rmtree(folder)
        cli.error("The migrations in this package do not match what was released")
    with deb.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    metadata = folder / "release.json"
    record = dict(channel=args.channel, sequence=args.sequence,
        product=field("Package"), arch=field("Architecture"), standby_safe=args.standby_safe,
        schema=args.schema, version=field("Version"), sha256=digest,
        expires=int(time.time())+args.days*86400)
    if args.schema_from is not None:
        record.update(schema_from=args.schema_from)
    if args.ubuntu:
        if args.ubuntu_sha256 != digest:
            cli.error("Ubuntu index digest mismatch")
        record.update(product="zentrust-os", package=package, ubuntu=args.ubuntu)
    metadata.write_text(json.dumps(record, sort_keys=True))
    sp.run(["openssl", "pkeyutl", "-sign", "-inkey", args.key, "-rawin",
            "-in", metadata, "-out", folder / "release.sig"], check=True)


if __name__ == "__main__":
    main()
