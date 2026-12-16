"""Network intrusion detection system. Run `python main.py --help`."""

import argparse
import ipaddress
import sys
import time
import webbrowser
from datetime import datetime
from pathlib import Path

from nids import suricata
from nids.dashboard import start_dashboard
from nids.events import Alert, follow, read_line
from nids.firewall import Firewall, is_admin
from nids.monitor import Monitor
from nids.network import own_address_and_router, read_allowlist
from nids.response import Responder

PROJECT = Path(__file__).resolve().parent
LOGS = PROJECT / "logs"
SAMPLE = PROJECT / "samples" / "sample.pcap"
BLOCK_RECORD = LOGS / "blocked.json"


def ip_address(text):
    return str(ipaddress.IPv4Address(text))


def read_options():
    parser = argparse.ArgumentParser(
        description="Detect attacks with Suricata, respond, and show them on "
        "a dashboard. Only monitor a network you own or may monitor.")
    commands = parser.add_subparsers(dest="command", required=True)

    commands.add_parser("check", help="check that everything is ready")
    commands.add_parser("unblock", help="remove every block we have added")

    demo = commands.add_parser("demo", help="replay the simulated attacks")
    live = commands.add_parser("live", help="watch the real network")
    for command in (demo, live):
        command.add_argument("--port", type=int, default=8600,
                             help="dashboard port (default 8600)")
        command.add_argument("--no-browser", action="store_true",
                             help="don't open the dashboard automatically")
    demo.add_argument("--pause", type=float, default=1.0,
                      help="seconds between alerts (default 1)")
    live.add_argument("-i", "--interface", type=ip_address, metavar="ADDRESS",
                      help="this computer's address on the network to watch "
                      "(found automatically if left out)")
    live.add_argument("--block", action="store_true",
                      help="really block attackers with Windows Firewall "
                      "(needs a terminal opened as administrator)")
    return parser.parse_args()


def new_log_folder():
    folder = LOGS / datetime.now().strftime("%Y-%m-%d_%H%M%S")
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def open_dashboard(monitor, options):
    server = start_dashboard(monitor, options.port)
    address = f"http://127.0.0.1:{server.server_port}"
    print(f"Dashboard: {address}\nPress Ctrl+C to stop.\n", flush=True)
    if not options.no_browser:
        webbrowser.open(address)


def check():
    print(suricata.version())
    suricata.test_rules(new_log_folder())
    print("Rules: OK")
    own, router = own_address_and_router()
    print(f"This computer: {own or 'not found'}   Router: {router or 'not found'}")
    print("Ready. Try: python main.py demo")


def demo(options):
    """Let Suricata inspect the sample, then show its alerts one by one."""
    folder = new_log_folder()
    print("Suricata is inspecting the sample capture...", flush=True)
    suricata.inspect_file(SAMPLE, folder)

    found = [read_line(line) for line in
             (folder / "eve.json").read_text(encoding="utf-8").splitlines()]
    alerts = sorted((a for a in found if isinstance(a, Alert)),
                    key=lambda alert: alert.time)
    monitor = Monitor("demo", Responder(), folder)
    monitor.packets = max((n for n in found if isinstance(n, int)), default=0)
    open_dashboard(monitor, options)
    for alert in alerts:
        monitor.add_alert(alert)
        time.sleep(options.pause)
    monitor.running = False
    print(f"\nReplay finished: {len(alerts)} alerts. "
          "The dashboard stays open until you press Ctrl+C.", flush=True)
    while True:
        time.sleep(1)


def live(options):
    own, router = own_address_and_router()
    address = options.interface or own
    if not address:
        raise suricata.SuricataError(
            "Could not find this computer's address. Give it with -i.")
    if options.block and not is_admin():
        raise suricata.SuricataError(
            "--block needs Windows and a terminal opened as administrator.")

    # Never block ourselves, the router, or anything on the allowlist.
    protected = [a for a in (address, own, router) if a]
    protected += read_allowlist(PROJECT / "allowlist.txt")
    firewall = Firewall(BLOCK_RECORD) if options.block else None
    if firewall:
        firewall.unblock_all()  # in case the last run ended badly

    folder = new_log_folder()
    responder = Responder(protected, firewall)
    monitor = Monitor("live", responder, folder)
    process = suricata.start_live(address, folder)
    try:
        print(f"Watching {address}. Blocking is "
              f"{'ON' if firewall else 'off (dry run)'}.")
        open_dashboard(monitor, options)

        def keep_going():
            for source in responder.lift_expired():
                if firewall:
                    print(f"{'':10}UNBLOCKED  {source}", flush=True)
            return process.poll() is None

        for line in follow(folder / "eve.json", keep_going):
            monitor.add_line(line)

        # We only get here if Suricata stopped by itself.
        raise suricata.SuricataError(
            "Suricata stopped:\n" + (folder / "console.txt").read_text(
                encoding="utf-8", errors="replace")[-1500:])
    finally:
        monitor.running = False
        suricata.stop(process)
        if firewall:
            firewall.unblock_all()
            print("All blocks removed.")


def unblock():
    firewall = Firewall(BLOCK_RECORD)
    if not firewall.blocked:
        print("Nothing is blocked.")
        return
    if not is_admin():
        raise suricata.SuricataError("Open the terminal as administrator first.")
    firewall.unblock_all()
    print("All blocks removed.")


def main():
    options = read_options()
    try:
        if options.command == "check":
            check()
        elif options.command == "demo":
            demo(options)
        elif options.command == "live":
            live(options)
        else:
            unblock()
    except KeyboardInterrupt:
        print("\nStopped.")
    except (suricata.SuricataError, ValueError, OSError) as error:
        sys.exit(f"Error: {error}")


if __name__ == "__main__":
    main()
