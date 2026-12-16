# Network Intrusion Detection System

CodeAlpha Cyber Security Internship, Task 4.

Suricata inspects network traffic using 14 rules written for this project. A Python program follows its alerts, decides how to respond, and shows everything on a live dashboard.

Only monitor a network you own or have permission to monitor.

| Task 4 asks for | Where it is |
|---|---|
| A network intrusion detection system | Suricata, started by `nids/suricata.py` |
| Rules and alerts | `rules/local.rules` |
| Continuous monitoring | `python main.py live` |
| Response to intrusions | `nids/response.py` and `nids/firewall.py` |
| Dashboard (optional) | `nids/dashboard.py` and `nids/web/` |

## What it detects

- **Scanning:** port scans, NULL scans, XMAS scans, probes of Windows file sharing
- **Password guessing:** SSH and Remote Desktop
- **Flooding:** ping floods
- **Web attacks:** SQL injection, cross-site scripting, path traversal, known attack tools
- **Other:** Telnet connections, possible DNS tunnelling

## Setup on Windows

1. Install Npcap from https://npcap.com
2. Install Suricata (Windows 64-bit) from https://suricata.io/download/
3. Check that everything is ready:

```
python main.py check
```

Needs Python 3.10 or newer. There are no Python packages to install.

## Use

```
python main.py demo                  # replay simulated attacks, nothing is sent
python main.py live                  # watch the real network, block nothing
python main.py live --block          # also block attackers (as administrator)
python main.py unblock               # remove any blocks left behind
```

The dashboard opens at http://127.0.0.1:8600. Press Ctrl+C to stop.

## How it responds

| Alert | Response |
|---|---|
| High severity | Block the source straight away |
| 3 medium or low alerts from one source in a minute | Block the source |
| Anything else | Record it and keep watching |

Blocks use Windows Firewall, last 10 minutes, and are removed when the program stops. Without `--block` it only shows what it would have done. This computer, its router and the addresses in `allowlist.txt` are never blocked.

## Test it live

Use a second device on the same network, such as your phone.

1. Start a small web server in an empty folder: `python -m http.server 8000`
2. In a second terminal, run `python main.py live`
3. On the phone, open `http://<laptop address>:8000/?q=<script>`

A "Cross-site scripting" alert should appear. Stop the web server afterwards, because it lets other devices on the network open the files in that folder.

If the phone is connected to this laptop's own Windows hotspot, its traffic never reaches the main network connection. Watch the hotspot instead, and use the hotspot address on the phone:

```
python main.py live -i 192.168.137.1
```

Then open `http://192.168.137.1:8000/?q=%3Cscript%3E` on the phone. `%3Cscript%3E` is `<script>` written so that the phone's keyboard and browser leave it unchanged. Chrome may first ask for permission to reach nearby devices.

## Tests

```
python -m pip install -r requirements.txt
python -m pytest
```

One test runs the real Suricata over `samples/sample.pcap` and checks that every rule blames the right address exactly once. The sample also holds web attacks written to slip past simple patterns, ordinary addresses that look a little like attacks (such as `/reunion?selection=2024`), and connections sent from a faked address. None of the ordinary or faked addresses may be blamed. The test is skipped if Suricata is not installed.

Suricata reads the sample with a single thread. With several threads, the counting rules sometimes counted too much, and the result changed from run to run.

## Limits

- It only sees traffic that reaches this computer. Watching a whole network needs a mirror port on the switch.
- Web rules only work on plain HTTP. HTTPS hides the web address.
- The port scan rule counts connection attempts, not different ports. A slow scan stays under its limit.
- An attacker can fake the source address of a ping flood or a scan, so automatic blocking could block an innocent address. That is why it is off by default. The SSH and Remote Desktop rules, which block at once, count only connections that were really made, and a faked address can't complete one.
- Suricata sees packets before Windows Firewall does, so alerts can continue after a source is blocked.
- Live mode uses several threads, so a counting rule may occasionally fire a little below its limit.
- The SSH rule allows up to 20 logins a minute from one address, so tools that log in often (git, scp, VS Code) are not blocked. A slower guesser stays under it.
- The rules were tested on simulated attacks. Real traffic will need some tuning.
