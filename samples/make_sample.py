"""Build sample.pcap: simulated attacks mixed with normal traffic.

Nothing is sent on the network. The packets are only written to a file, which
Suricata then reads as if it had captured them. The outside addresses come from
203.0.113.0/24 and 198.51.100.0/24, which are reserved for documentation.

Only needed if you want to change the sample:
    pip install scapy
    python samples/make_sample.py
"""

from pathlib import Path

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

OUTPUT = Path(__file__).with_name("sample.pcap")

SERVER = "192.168.56.10"     # the machine being protected
LAPTOP = "192.168.56.20"     # an ordinary user, also on our network
DNS_SERVER = "192.168.56.1"
WEBSITE = "198.51.100.80"    # an ordinary website
FORGED = "198.51.100.50"     # an innocent address that an attacker pretends to be

packets = []
clock = 1_797_336_000.0      # 15 December 2026, 12:00 in Ghana
next_port = 40000


def add(packet, gap=0.01):
    """Put a packet in the list, `gap` seconds after the one before."""
    global clock
    clock += gap
    frame = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / packet
    frame.time = clock
    packets.append(frame)


def new_port():
    global next_port
    next_port += 1
    return next_port


def syn(src, dst, port, flags="S", gap=0.01):
    add(IP(src=src, dst=dst) / TCP(sport=new_port(), dport=port, flags=flags,
                                   seq=1000), gap)


def conversation(src, dst, server_port, request, reply, gap=0.5):
    """A complete TCP conversation: handshake, request, reply, close."""
    port = new_port()

    def client(flags, seq, ack, data=b"", wait=0.01):
        packet = IP(src=src, dst=dst) / TCP(
            sport=port, dport=server_port, flags=flags, seq=seq, ack=ack)
        add(packet / Raw(data) if data else packet, wait)

    def server(flags, seq, ack, data=b""):
        packet = IP(src=dst, dst=src) / TCP(
            sport=server_port, dport=port, flags=flags, seq=seq, ack=ack)
        add(packet / Raw(data) if data else packet)

    after_request, after_reply = 101 + len(request), 501 + len(reply)
    client("S", 100, 0, wait=gap)
    server("SA", 500, 101)
    client("A", 101, 501)
    client("PA", 101, 501, request)
    server("PA", 501, after_request, reply)
    client("FA", after_request, after_reply)
    server("FA", after_reply, after_request + 1)
    client("A", after_request + 1, after_reply + 1)


def web_request(src, dst, path, agent="Mozilla/5.0", gap=0.5):
    request = (f"GET {path} HTTP/1.1\r\nHost: shop.example\r\n"
               f"User-Agent: {agent}\r\n\r\n").encode()
    reply = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"
    conversation(src, dst, 80, request, reply, gap)


def ssh_login(src, dst, gap=0.8):
    """The start of an SSH login: both sides say which version they speak."""
    conversation(src, dst, 22, b"SSH-2.0-OpenSSH_9.6\r\n",
                 b"SSH-2.0-OpenSSH_8.9p1\r\n", gap)


def rdp_login(src, dst, gap=0.8):
    """The start of a Remote Desktop login: a connection request and reply."""
    request = bytes.fromhex("0300002b26e00000000000") + \
        b"Cookie: mstshash=admin\r\n" + bytes.fromhex("0100080003000000")
    reply = bytes.fromhex("030000130ed00000123400020f080001000000")
    conversation(src, dst, 3389, request, reply, gap)


def dns_lookup(src, name, gap=0.3):
    port = new_port()
    question = DNSQR(qname=name)
    add(IP(src=src, dst=DNS_SERVER) / UDP(sport=port, dport=53)
        / DNS(id=port, rd=1, qd=question), gap)
    add(IP(src=DNS_SERVER, dst=src) / UDP(sport=53, dport=port)
        / DNS(id=port, qr=1, qd=question,
              an=DNSRR(rrname=name, rdata=WEBSITE)))


def normal_traffic():
    """None of this should raise an alert."""
    for name in ("example.com", "www.example.org", "mail.example.net"):
        dns_lookup(LAPTOP, name)
    for path in ("/", "/products?id=7", "/search?q=student+union+events",
                 "/select-a-size", "/reunion?selection=2024",
                 "/docs/v1..v2/changes", "/about"):
        web_request(LAPTOP, SERVER, path)
    web_request(LAPTOP, WEBSITE, "/news")
    for _ in range(4):
        add(IP(src=LAPTOP, dst=SERVER) / ICMP(type=8) / Raw(b"ping"), 1)
        add(IP(src=SERVER, dst=LAPTOP) / ICMP(type=0) / Raw(b"ping"))
    ssh_login(LAPTOP, SERVER, gap=1)    # one ordinary SSH login


def attacks():
    for port in range(1, 101):          # port scan
        syn("203.0.113.5", SERVER, port + 1000, gap=0.02)
    normal_traffic()

    syn("203.0.113.6", SERVER, 80, flags="", gap=2)       # NULL scan
    syn("203.0.113.6", SERVER, 80, flags="FPU", gap=1)    # XMAS scan

    for _ in range(25):                 # SSH password guessing
        ssh_login("203.0.113.22", SERVER)
    for _ in range(12):                 # Remote Desktop password guessing
        rdp_login("203.0.113.33", SERVER)

    # Someone sends connection requests with an innocent address written in.
    # The replies go to that address, so no connection is ever completed,
    # and the innocent address must not be blamed.
    # 24 in all, so they can never reach the port scan rule's 30.
    for _ in range(12):
        syn(FORGED, SERVER, 22, gap=0.8)
    for _ in range(12):
        syn(FORGED, SERVER, 3389, gap=0.8)
    normal_traffic()

    syn("203.0.113.44", SERVER, 23, gap=2)
    syn("203.0.113.44", SERVER, 445, gap=1)

    attacker = "203.0.113.77"           # attacks on the website
    web_request(attacker, SERVER, "/", agent="sqlmap/1.8", gap=2)
    web_request(attacker, SERVER,
                "/products?id=1%20UNION%20SELECT%20name,pass%20FROM%20users")
    web_request(attacker, SERVER, "/login?user=admin'%20OR%201=1--")
    web_request(attacker, SERVER, "/search?q=%3Cscript%3Ealert(1)%3C/script%3E")
    web_request(attacker, SERVER, "/files?name=../../../../etc/passwd")

    sneaky = "203.0.113.78"             # the same attacks, written to slip by
    web_request(sneaky, SERVER, "/products?id=1/**/union/**/select/**/pass")
    web_request(sneaky, SERVER, "/login?user=admin'+or+1=1--")
    web_request(sneaky, SERVER, "/files?name=.%2e/.%2e/etc/passwd")

    for _ in range(120):                # ping flood
        add(IP(src="203.0.113.99", dst=SERVER) / ICMP(type=8)
            / Raw(b"x" * 56), 0.02)

    for number in range(10):            # DNS tunnelling from our own network
        hidden = f"{number:02d}" + "a1b2c3d4e5" * 5
        dns_lookup("192.168.56.30", f"{hidden}.{hidden}.t.example", 0.5)
    normal_traffic()


if __name__ == "__main__":
    normal_traffic()
    attacks()
    wrpcap(str(OUTPUT), packets)
    print(f"Wrote {len(packets)} packets to {OUTPUT}")
