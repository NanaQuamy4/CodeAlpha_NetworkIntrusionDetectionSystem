"""Find this computer's address and its router."""

import ipaddress
import re
import subprocess
import sys


def parse_windows_routes(text):
    """Find the default route in the output of `route print`.

    The line we want has five columns, the same in every language:
        0.0.0.0   0.0.0.0   <router>   <this computer>   <metric>
    The lowest metric is the route Windows prefers.
    """
    routes = re.findall(
        r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+([\d.]+)\s+([\d.]+)\s+(\d+)\s*$",
        text, re.MULTILINE)
    if not routes:
        return None, None
    router, own, _metric = min(routes, key=lambda route: int(route[2]))
    return own, router


def parse_linux_routes(text):
    """Find the addresses in the output of `ip route get`."""
    own = re.search(r"\bsrc ([\d.]+)", text)
    router = re.search(r"\bvia ([\d.]+)", text)
    return own and own[1], router and router[1]


def own_address_and_router():
    """Return (this computer's address, the router's address)."""
    if sys.platform == "win32":
        command, parse = ["route", "print", "-4"], parse_windows_routes
    else:
        # This only asks which way a packet would go. Nothing is sent.
        command, parse = ["ip", "route", "get", "192.0.2.1"], parse_linux_routes
    try:
        output = subprocess.run(command, capture_output=True, text=True,
                                errors="replace", check=False).stdout
    except OSError:
        return None, None
    return parse(output)


def read_allowlist(path):
    """Read addresses and networks from a text file, one per line."""
    networks = []
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            entry = line.split("#")[0].strip()
            if entry:
                networks.append(ipaddress.ip_network(entry, strict=False))
    return networks
