"""Read the alerts that Suricata writes.

Suricata adds one line of JSON to a file called eve.json for everything it
notices. We keep the alerts, and the packet counter that shows it is working.
"""

import json
import time
from dataclasses import asdict, dataclass
from datetime import datetime

SEVERITIES = {1: "High", 2: "Medium", 3: "Low"}


@dataclass
class Alert:
    time: float        # seconds since 1970
    rule: int          # the sid of the rule that matched
    name: str
    category: str
    severity: int      # 1 is the most serious
    source: str
    source_port: int | None
    target: str
    target_port: int | None
    protocol: str
    detail: str = ""   # the web address or DNS name, if there was one

    def as_dict(self):
        return asdict(self)


def parse_time(text):
    # Suricata writes +0000, and Python 3.10 only understands +00:00.
    if len(text) > 5 and text[-5] in "+-":
        text = text[:-2] + ":" + text[-2:]
    return datetime.fromisoformat(text).timestamp()


def find_detail(event):
    """Say what was asked for. This text comes from the attacker."""
    if "http" in event:
        http = event["http"]
        return f"{http.get('http_method', '')} {http.get('url', '')}".strip()
    dns = event.get("dns", {})
    queries = dns.get("queries") or dns.get("query") or []
    if queries and isinstance(queries, list):
        return f"DNS {queries[0].get('rrname', '')}"
    return ""


def parse_alert(event):
    alert = event["alert"]
    return Alert(
        time=parse_time(event["timestamp"]),
        rule=alert["signature_id"],
        name=alert["signature"].removeprefix("NIDS "),
        category=alert.get("category", ""),
        severity=alert.get("severity", 3),
        source=event.get("src_ip", "?"),
        source_port=event.get("src_port"),
        target=event.get("dest_ip", "?"),
        target_port=event.get("dest_port"),
        protocol=event.get("proto", "?"),
        detail=find_detail(event)[:300],
    )


def read_line(line):
    """Return an Alert, a packet count (int), or None for anything else."""
    try:
        event = json.loads(line)
        kind = event.get("event_type")
        if kind == "alert":
            return parse_alert(event)
        if kind == "stats":
            return int(event["stats"]["decoder"]["pkts"])
    except (ValueError, KeyError, TypeError, AttributeError):
        pass  # one damaged line must not stop the monitoring
    return None


def follow(path, keep_going, pause=0.5):
    """Yield new lines as they are added to a file, until told to stop.

    Suricata may be halfway through writing a line when we read it, so the
    unfinished part is kept until the rest arrives.
    """
    while not path.exists():
        if not keep_going():
            return
        time.sleep(pause)

    unfinished = ""
    with path.open(encoding="utf-8", errors="replace") as file:
        while True:
            # Ask first, then read, so the last lines are never missed.
            still_going = keep_going()
            text = file.read()
            if text:
                *lines, unfinished = (unfinished + text).split("\n")
                yield from lines
            elif not still_going:
                return
            else:
                time.sleep(pause)
