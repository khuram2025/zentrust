"""Read-only discovery of signed releases. Never download or apply the payload."""

import importlib.util
import json
import os
import subprocess
import sys
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.serialization import load_pem_public_key


def validate(metadata, signature, public, channel, arch, sequence, installed):
    load_pem_public_key(public).verify(signature, metadata)
    record = json.loads(metadata)
    now = time.time()
    if (
        channel not in ("lab", "pilot", "stable")
        or record["channel"] != channel
        or record["product"] != "zentrust-controller"
        or record["arch"] != arch
        or type(record["expires"]) is not int
        or not now < record["expires"] <= now + 31 * 86400
        or type(record["sequence"]) is not int
        or record["sequence"] < sequence
        or not isinstance(record["version"], str)
    ):
        raise ValueError("Release metadata rejected")
    if record["sequence"] == sequence:
        if record["version"] != installed:
            raise ValueError("Consumed sequence does not match installed version")
        return "Installed release is current"
    subprocess.run(
        ["dpkg", "--compare-versions", record["version"], "gt", installed], check=True
    )
    return "Signed release available for operator review"


def check():
    folder = Path(os.environ["CREDENTIALS_DIRECTORY"])
    spec = importlib.util.spec_from_file_location(
        "connector", Path(__file__).with_name("connector.py")
    )
    client = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(client)
    cfg = client.config()
    channel = (folder / "channel").read_text().strip()
    if channel not in ("lab", "pilot", "stable"):
        raise ValueError("Unknown release channel")

    def get(name, limit):
        with client.request(
            cfg, f"/feed/controller/{channel}/{name}", stream=True
        ) as response:
            data = b""
            for chunk in response.iter_content(limit + 1):
                if len(data) + len(chunk) > limit:
                    raise ValueError("File too large")
                data += chunk
            if not data:
                raise ValueError("Invalid file length")
            return data

    arch = subprocess.check_output(["dpkg", "--print-architecture"], text=True).strip()
    print(
        validate(
            get("release.json", 8192),
            get("release.sig", 256),
            (folder / "release.pub").read_bytes(),
            channel,
            arch,
            int((folder / "sequence").read_text()),
            client.version(),
        )
    )


if __name__ == "__main__":
    try:
        check()
    except RuntimeError as error:
        if str(error) == "gateway returned 404":
            print("No release offered to this node")
            sys.exit(0)
        print("Release check unavailable", file=sys.stderr)
        sys.exit(1)
    except (
        InvalidSignature,
        KeyError,
        OSError,
        ValueError,
        TypeError,
        subprocess.SubprocessError,
    ) as error:
        print(
            "Release check unavailable or rejected:",
            type(error).__name__,
            file=sys.stderr,
        )
        sys.exit(1)
