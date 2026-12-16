"""Decide what to do about each alert.

  High severity                        -> block the source straight away
  3 alerts from one source in a minute -> block the source
  anything else                        -> keep a record and watch

By default nothing is really blocked: it only says what it would have done.
A wrong block can cut off a site you need, so try the rules out first.
"""

import ipaddress
import time
from collections import defaultdict, deque

REPEATS = 3            # this many alerts...
WITHIN_SECONDS = 60    # ...in this time means a block
BLOCK_MINUTES = 10     # then the block is lifted again


class Responder:
    def __init__(self, protected=(), firewall=None, clock=time.time):
        """protected: networks never to block. firewall: None for a dry run."""
        self.protected = [ipaddress.ip_network(p) for p in protected]
        self.firewall = firewall
        self.clock = clock
        self.recent = defaultdict(deque)  # source -> times of its alerts
        self.handled = {}                 # source -> when the block ends

    def is_protected(self, address):
        ip = ipaddress.ip_address(address)
        return (ip.is_loopback or ip.is_multicast or ip.is_unspecified
                or ip.is_link_local or str(ip) == "255.255.255.255"
                or any(ip in network for network in self.protected))

    def reason_to_block(self, alert):
        if alert.severity == 1:
            return f"High severity: {alert.name}"
        times = self.recent[alert.source]
        times.append(alert.time)
        while times and times[0] < alert.time - WITHIN_SECONDS:
            times.popleft()
        if len(times) >= REPEATS:
            return f"{len(times)} alerts within {WITHIN_SECONDS} seconds"
        return None

    def handle(self, alert):
        """Return a dictionary describing the response, or None."""
        reason = self.reason_to_block(alert)
        if reason is None or alert.source in self.handled:
            return None
        try:
            protected = self.is_protected(alert.source)
        except ValueError:
            return None  # not an IP address, so there is nothing to block

        self.handled[alert.source] = self.clock() + BLOCK_MINUTES * 60
        if protected:
            action = "Not blocked (protected address)"
        elif self.firewall is None:
            action = "Would block (dry run)"
        else:
            try:
                self.firewall.block(alert.source)
                action = f"Blocked for {BLOCK_MINUTES} minutes"
            except Exception as error:  # keep monitoring whatever happens
                action = f"Block failed: {error}"
        return {"time": alert.time, "source": alert.source,
                "action": action, "reason": reason}

    def lift_expired(self):
        """Unblock sources whose time is up, and return their addresses."""
        now = self.clock()
        expired = [s for s, ends in self.handled.items() if ends <= now]
        for source in expired:
            del self.handled[source]
            self.recent.pop(source, None)
            if self.firewall and source in self.firewall.blocked:
                self.firewall.unblock(source)
        return expired
