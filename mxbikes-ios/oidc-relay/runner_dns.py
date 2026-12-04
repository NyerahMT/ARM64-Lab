"""Keep a GitHub-hosted Mac runner's Ethernet resolver across Tailscale join."""

import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys


NETWORK_SETUP = "/usr/sbin/networksetup"
SERVICE = "Ethernet"
FIELDS = {"dnsservers": "DNS Servers", "searchdomains": "Search Domains"}


def validate(field, values):
    if values == ["Empty"]:
        return
    if not isinstance(values, list) or not values:
        raise ValueError("missing resolver settings")
    for value in values:
        if not isinstance(value, str) or not value or value.startswith("-") or any(
            char.isspace() for char in value
        ):
            raise ValueError("invalid resolver setting")
        if field == "dnsservers":
            ipaddress.ip_address(value)


def capture(path):
    config = {}
    for field, label in FIELDS.items():
        output = subprocess.run(
            [NETWORK_SETUP, "-get" + field, SERVICE], capture_output=True,
            text=True, check=True,
        ).stdout.strip()
        unset = f"There aren't any {label} set on {SERVICE}."
        values = ["Empty"] if output.casefold() == unset.casefold() else output.splitlines()
        validate(field, values)
        config[field] = values
    with path.open("x", encoding="utf-8") as file:
        json.dump(config, file)


def restore(path):
    config = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(config, dict) or config.keys() != FIELDS.keys():
        raise ValueError("invalid resolver snapshot")
    for field, values in config.items():
        validate(field, values)

    failed = False
    for field, values in config.items():
        result = subprocess.run(
            ["/usr/bin/sudo", "-n", NETWORK_SETUP, "-set" + field, SERVICE, *values],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
        )
        failed = result.returncode != 0 or failed
    if failed:
        raise OSError("resolver restore failed")


if __name__ == "__main__":
    try:
        path = Path(os.environ["RUNNER_TEMP"]) / "mxb-tailnet-ethernet-resolver.json"
        {"capture": capture, "restore": restore}[sys.argv[1]](path)
    except (KeyError, IndexError, OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit("Could not preserve or restore the runner's Ethernet resolver.") from None
