# Network Intrusion Detection System: Design notes

## The task

- Set up a network-based intrusion detection system using a tool like Snort or Suricata
- Configure rules and alerts to detect suspicious or malicious activity
- Monitor network traffic continuously for potential threats
- Implement response mechanisms for detected intrusions
- Optionally, visualise detected attacks using dashboards or graphs

## How it fits together

```
Network card -> Npcap -> Suricata + local.rules -> eve.json
                                                      |
                               events.py reads each new line
                                                      |
                               response.py decides -> firewall.py blocks
                                                      |
                               monitor.py keeps count -> dashboard
```

## Decisions

| Choice | Why |
|---|---|
| Suricata, not Snort | Has a Windows installer and writes alerts as JSON, which is easy to read from Python |
| Our own rules, not a downloaded set | Every rule can be explained, and there are few false alarms |
| Dry run unless `--block` is given | A wrong block can cut off a site you need |
| Blocks end after 10 minutes | A mistake undoes itself |
| A simulated capture for the demo | Safe, repeatable, and needs no attacker |
| No Python packages | Less to install, and less that can break |

## Questions worth being ready for

- **What is the difference between an IDS and an IPS?** An IDS watches and alerts. An IPS sits in the path of the traffic and stops it. This is an IDS with a response added: the first packets still get through.
- **What is the difference between signature and anomaly detection?** Signatures look for known patterns, as the web rules do. Anomaly detection looks for unusual behaviour. The counting rules are a simple step in that direction.
- **What is a false positive here?** Someone mistyping an SSH password many times looks like password guessing.
- **Why not block on every alert?** Source addresses can be faked, so an attacker could trick us into blocking someone else.

## Still open

- [x] Install Suricata on the laptop and run `check`, `demo` and `live`
- [x] Test live from a second device (phone on the laptop's hotspot, caught by the cross-site scripting rule)
- [ ] Record the video and submit
