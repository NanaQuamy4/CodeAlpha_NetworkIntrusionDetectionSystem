"""Tests. None of them touch the network or the real firewall."""

import http.client
import json
from collections import Counter

import pytest

import main
from nids import suricata
from nids.dashboard import our_names, start_dashboard
from nids.events import Alert, follow, parse_time, read_line
from nids.firewall import Firewall, FirewallError
from nids.monitor import Monitor
from nids.network import (parse_linux_routes, parse_windows_routes,
                          read_allowlist)
from nids.response import BLOCK_MINUTES, Responder

ATTACKER = "203.0.113.5"


def alert(source=ATTACKER, severity=1, time=1000.0, name="Test", detail=""):
    return Alert(time, 1, name, "", severity, source, 1234,
                 "192.168.56.10", 80, "TCP", detail)


class PretendFirewall:
    def __init__(self):
        self.blocked = set()

    def block(self, address):
        self.blocked.add(address)

    def unblock(self, address):
        self.blocked.discard(address)


# ---- Reading what Suricata writes ----------------------------------------

def test_reads_an_alert():
    line = json.dumps({
        "timestamp": "2026-12-15T12:00:00.500000+0000", "event_type": "alert",
        "src_ip": ATTACKER, "src_port": 5, "dest_ip": "192.168.56.10",
        "dest_port": 80, "proto": "TCP",
        "alert": {"signature_id": 1000030, "signature": "NIDS SQL injection",
                  "category": "Web Application Attack", "severity": 1},
        "http": {"http_method": "GET", "url": "/?id=1"}})
    found = read_line(line)
    assert (found.name, found.severity) == ("SQL injection", 1)
    assert found.detail == "GET /?id=1"
    assert found.time == parse_time("2026-12-15T12:00:00.500000+00:00")


@pytest.mark.parametrize("line", [
    "", "not json", "[]", "null", "{}", '{"event_type": "alert"}',
    '{"event_type": "dns"}'])
def test_ignores_other_and_damaged_lines(line):
    assert read_line(line) is None


def test_follow_waits_for_the_rest_of_a_line(tmp_path):
    path = tmp_path / "eve.json"
    path.write_text("one\ntw")
    checks = iter([True, True, False, False])

    def keep_going():
        answer = next(checks)
        if answer and path.read_text().endswith("tw"):
            got.append("checked")
            if len(got) == 2:
                with path.open("a") as file:
                    file.write("o\n")
        return answer

    got = []
    assert list(follow(path, keep_going, pause=0)) == ["one", "two"]


# ---- Deciding what to do -------------------------------------------------

def test_high_severity_is_blocked_at_once_and_only_once():
    firewall = PretendFirewall()
    responder = Responder(firewall=firewall)
    assert responder.handle(alert())["action"].startswith("Blocked")
    assert responder.handle(alert()) is None
    assert firewall.blocked == {ATTACKER}


def test_dry_run_blocks_nothing():
    assert "dry run" in Responder().handle(alert())["action"]


def test_medium_needs_three_alerts_in_a_minute():
    responder = Responder()
    assert responder.handle(alert(severity=2, time=0)) is None
    assert responder.handle(alert(severity=2, time=50)) is None
    assert responder.handle(alert(severity=2, time=100)) is None  # too spread out
    assert responder.handle(alert(severity=2, time=105)) is not None


@pytest.mark.parametrize("address", [
    "192.168.1.5", "8.8.8.8", "127.0.0.1", "224.0.0.251", "255.255.255.255"])
def test_protected_addresses_are_never_blocked(address):
    firewall = PretendFirewall()
    responder = Responder(["192.168.1.0/24", "8.8.8.8"], firewall)
    assert "protected" in responder.handle(alert(address))["action"]
    assert not firewall.blocked


def test_blocks_are_lifted_when_time_is_up():
    now = [0]
    firewall = PretendFirewall()
    responder = Responder(firewall=firewall, clock=lambda: now[0])
    responder.handle(alert())
    now[0] = BLOCK_MINUTES * 60 - 1
    assert responder.lift_expired() == []
    now[0] += 1
    assert responder.lift_expired() == [ATTACKER]
    assert not firewall.blocked


# ---- The firewall --------------------------------------------------------

def test_firewall_commands_and_record(tmp_path):
    record, commands = tmp_path / "blocked.json", []
    Firewall(record, commands.append).block(ATTACKER)
    assert [c[3] for c in commands] == ["dir=in", "dir=out"]
    assert all(f"remoteip={ATTACKER}" in c for c in commands)

    after_a_crash = Firewall(record, commands.append)
    assert after_a_crash.blocked == {ATTACKER}
    after_a_crash.unblock_all()
    assert commands[-1][0] == "delete"
    assert json.loads(record.read_text()) == []


def test_firewall_only_accepts_addresses(tmp_path):
    commands = []
    with pytest.raises(ValueError):
        Firewall(tmp_path / "b.json", commands.append).block("any")
    assert not commands


def test_a_firewall_failure_does_not_stop_monitoring(tmp_path):
    def refuse(_arguments):
        raise FirewallError("no permission")
    responder = Responder(firewall=Firewall(tmp_path / "b.json", refuse))
    assert "Block failed" in responder.handle(alert())["action"]


# ---- The network ---------------------------------------------------------

def test_windows_routes_prefer_the_lowest_metric():
    text = """
          0.0.0.0          0.0.0.0      10.0.0.1       10.0.0.7     50
          0.0.0.0          0.0.0.0   192.168.1.1   192.168.1.20     35
        127.0.0.0        255.0.0.0      On-link      127.0.0.1    331
    """
    assert parse_windows_routes(text) == ("192.168.1.20", "192.168.1.1")
    assert parse_windows_routes("") == (None, None)


def test_linux_routes():
    text = "192.0.2.1 via 10.0.0.1 dev eth0 src 10.0.0.7 uid 0"
    assert parse_linux_routes(text) == ("10.0.0.7", "10.0.0.1")


def test_the_allowlist_file_is_valid():
    assert len(read_allowlist(main.PROJECT / "allowlist.txt")) == 4


# ---- The dashboard -------------------------------------------------------

def test_dashboard_answers_only_this_computer(tmp_path):
    monitor = Monitor("demo", Responder(), tmp_path)
    monitor.add_alert(alert(detail="GET /?q=<script>"))
    server = start_dashboard(monitor, 0)
    port = server.server_port

    def get(path, host):
        connection = http.client.HTTPConnection("127.0.0.1", port)
        connection.request("GET", path, headers={"Host": host})
        answer = connection.getresponse()
        return answer.status, answer.read()

    status, body = get("/api/state", f"127.0.0.1:{port}")
    assert status == 200 and json.loads(body)["total"] == 1
    assert get("/", f"localhost:{port}")[0] == 200
    assert get("/api/state", "evil.example")[0] == 403
    assert get("/../main.py", f"127.0.0.1:{port}")[0] == 404
    server.shutdown()


def test_dashboard_names_on_the_usual_port():
    # Browsers leave out port 80, and only port 80.
    assert "localhost" in our_names(80)
    assert "localhost" not in our_names(8600)


# ---- The rules, using the real Suricata ----------------------------------

def suricata_is_installed():
    try:
        suricata.find_program()
    except suricata.SuricataError:
        return False
    return True


# Which address each rule must blame in samples/sample.pcap, and nothing else.
# The ordinary user 192.168.56.20, and 198.51.100.50, an innocent address an
# attacker wrote on connections that were never completed, are in none.
# 203.0.113.78 sends the web attacks written in ways meant to slip by.
EXPECTED = {
    1000001: {"203.0.113.5"},                   # port scan
    1000002: {"203.0.113.6"},                   # NULL scan
    1000003: {"203.0.113.6"},                   # XMAS scan
    1000010: {"203.0.113.99"},                  # ping flood
    1000020: {"203.0.113.22"},                  # SSH guessing
    1000021: {"203.0.113.33"},                  # Remote Desktop guessing
    1000022: {"203.0.113.44"},                  # Telnet
    1000023: {"203.0.113.44"},                  # file sharing
    1000030: {"203.0.113.77", "203.0.113.78"},  # UNION SELECT
    1000031: {"203.0.113.77", "203.0.113.78"},  # ' OR 1=1
    1000032: {"203.0.113.77"},                  # <script>
    1000033: {"203.0.113.77", "203.0.113.78"},  # ../
    1000034: {"203.0.113.77"},                  # sqlmap
    1000040: {"192.168.56.30"},                 # DNS tunnelling
}


@pytest.mark.skipif(not suricata_is_installed(), reason="needs Suricata")
def test_every_rule_blames_the_right_address_once(tmp_path):
    suricata.inspect_file(main.SAMPLE, tmp_path)
    lines = (tmp_path / "eve.json").read_text(encoding="utf-8").splitlines()
    alerts = [a for a in map(read_line, lines) if isinstance(a, Alert)]

    rules = [line for line in suricata.RULES.read_text(encoding="utf-8")
             .splitlines() if line.startswith("alert ")]
    assert {int(rule.split("sid:")[1].split(";")[0]) for rule in rules} \
        == set(EXPECTED)
    assert Counter((a.rule, a.source) for a in alerts) == Counter(
        {(rule, source): 1 for rule, sources in EXPECTED.items()
         for source in sources})
