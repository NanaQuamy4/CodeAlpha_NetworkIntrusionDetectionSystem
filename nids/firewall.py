"""Block and unblock addresses with Windows Firewall."""

import ipaddress
import json
import subprocess
import sys


class FirewallError(Exception):
    """Windows Firewall refused a change."""


def is_admin():
    if sys.platform != "win32":
        return False
    import ctypes
    return bool(ctypes.windll.shell32.IsUserAnAdmin())


def run_netsh(arguments):
    result = subprocess.run(["netsh", "advfirewall", "firewall", *arguments],
                            capture_output=True, text=True, errors="replace",
                            check=False)
    if result.returncode != 0:
        raise FirewallError((result.stdout + result.stderr).strip())


class Firewall:
    """Remembers what it blocked in a file, so a crash leaves nothing behind.

    `run` does the real work. The tests replace it with a pretend version.
    """

    def __init__(self, record, run=run_netsh):
        self.record = record
        self.run = run
        self.blocked = set()
        if record.exists():
            self.blocked = set(json.loads(record.read_text(encoding="utf-8")))

    def save(self):
        self.record.parent.mkdir(parents=True, exist_ok=True)
        self.record.write_text(json.dumps(sorted(self.blocked)),
                               encoding="utf-8")

    @staticmethod
    def rule_name(address):
        return f"CodeAlpha NIDS block {address}"

    def block(self, address):
        address = str(ipaddress.ip_address(address))  # refuses anything else
        if address in self.blocked:
            return
        self.blocked.add(address)
        self.save()  # written first, so it can be undone even after a crash
        try:
            for direction in ("in", "out"):
                self.run(["add", "rule", f"name={self.rule_name(address)}",
                          f"dir={direction}", "action=block",
                          f"remoteip={address}"])
        except (FirewallError, OSError):
            self.unblock(address)
            raise

    def unblock(self, address):
        try:
            # One delete removes both rules, because they share a name.
            self.run(["delete", "rule", f"name={self.rule_name(address)}"])
        except (FirewallError, OSError) as error:
            # netsh also fails if the rule is already gone, which is fine.
            print(f"Note: could not remove the block on {address}: {error}")
            if not is_admin():
                return  # keep it on record, to try again as administrator
        self.blocked.discard(address)
        self.save()

    def unblock_all(self):
        for address in sorted(self.blocked):
            self.unblock(address)
