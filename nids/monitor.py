"""Collect alerts and responses, for the terminal and the dashboard."""

import json
import threading
from collections import Counter, deque
from datetime import datetime

from nids.events import SEVERITIES, Alert, read_line

KEEP = 5000  # the newest alerts kept in memory for the charts


class Monitor:
    def __init__(self, mode, responder, log_folder):
        self.mode = mode
        self.responder = responder
        self.response_log = log_folder / "responses.jsonl"
        self.lock = threading.Lock()  # the dashboard reads from other threads
        self.alerts = deque(maxlen=KEEP)
        self.responses = deque(maxlen=KEEP)
        self.severities = Counter()
        self.rules = Counter()
        self.sources = Counter()
        self.packets = 0
        self.running = True

    def add_line(self, line):
        item = read_line(line)
        if isinstance(item, Alert):
            self.add_alert(item)
        elif isinstance(item, int):
            self.packets = item

    def add_alert(self, alert):
        response = self.responder.handle(alert)
        with self.lock:
            self.alerts.append(alert)
            self.severities[alert.severity] += 1
            self.rules[alert.name] += 1
            self.sources[alert.source] += 1
            if response:
                self.responses.append(response)
        self.show(alert, response)
        if response:
            with self.response_log.open("a", encoding="utf-8") as file:
                file.write(json.dumps(response) + "\n")

    @staticmethod
    def show(alert, response):
        when = datetime.fromtimestamp(alert.time).strftime("%H:%M:%S")
        level = SEVERITIES.get(alert.severity, "Low").upper()
        print(f"{when}  {level:<6}  {alert.source:<15} -> "
              f"{alert.target:<15}  {alert.name}", flush=True)
        if response:
            print(f"{'':10}RESPONSE  {response['action']}: "
                  f"{response['source']}  ({response['reason']})", flush=True)

    def snapshot(self):
        """Everything the dashboard needs, as plain data."""
        with self.lock:
            return {
                "mode": self.mode,
                "running": self.running,
                "packets": self.packets,
                "total": sum(self.severities.values()),
                "high": self.severities[1],
                "source_count": len(self.sources),
                "blocking": self.responder.firewall is not None,
                "times": [alert.time for alert in self.alerts],
                "rules": self.rules.most_common(8),
                "sources": self.sources.most_common(8),
                "alerts": [a.as_dict() for a in list(self.alerts)[-100:]][::-1],
                "responses": list(self.responses)[-50:][::-1],
            }
